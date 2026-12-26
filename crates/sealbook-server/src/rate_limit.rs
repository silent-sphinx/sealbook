use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use uuid::Uuid;

/// Most distinct buckets each table holds at once. Reaching it means a flood of
/// unique keys, so a bucket is evicted to make room.
const MAX_KEYS: usize = 10_000;
/// How often the whole table is pruned of expired buckets. Time-based rather
/// than call-count based, so a low-traffic server still sheds stale entries and
/// a flood cannot outrun the sweep.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// Slots in each row of a table's `EvictionMemory`.
const EVICTION_MEMORY_SLOTS: usize = 32_768;

/// Most attempts on one endpoint for one username, from any address, per window.
const USERNAME_ATTEMPTS_PER_WINDOW: usize = 30;
const USERNAME_WINDOW: Duration = Duration::from_secs(300);
/// Per-username ceiling on proven `recover/start` calls. Small, because a
/// genuine recovery needs only a few.
const RECOVERY_START_ATTEMPTS_PER_WINDOW: usize = 10;

/// Most attempts on one endpoint from one IPv4 address or IPv6 /64, per minute.
pub(crate) const IP_ATTEMPTS_PER_MINUTE: usize = 20;
/// How many times the limit of one /64 its whole /48 is allowed. A single
/// customer is routinely given a /48, so the /64 limit alone let one network
/// act as 65,536 separate callers.
const IPV6_SLASH_48_ALLOWANCE: usize = 10;

/// One key's recent calls, and the window they are counted over.
///
/// The window belongs to the bucket rather than to the call doing the pruning,
/// because the table holds windows of different lengths at once: 60s for object
/// writes and the login endpoints, 300s for rotations and account operations.
/// The sweeps below run on whichever call happens to trigger them, and pruning
/// every bucket with that call's window threw away timestamps the longer buckets
/// still needed. Object writes are allowed 1,200 per 60s, so in practice a 60s
/// caller triggered nearly every sweep and the 300s limits counted only the last
/// 60 seconds.
struct Bucket {
    window: Duration,
    stamps: Vec<Instant>,
}

impl Bucket {
    /// Drops the calls that have aged out of *this* bucket's window.
    fn prune(&mut self, now: Instant) {
        self.stamps
            .retain(|stamp| now.duration_since(*stamp) < self.window);
    }

    /// The most recent call, for picking the least recently used bucket.
    fn newest(&self) -> Option<Instant> {
        self.stamps.iter().max().copied()
    }
}

/// What a table remembers of the buckets it evicts, so that evicting one never
/// resets its limit (audit finding 3).
///
/// Evicting the fewest-calls bucket alone only raised the price: anyone over
/// enough addresses could still fill the table with fuller buckets and push a
/// saturated username out. Each evicted bucket now leaves its call count and
/// the time its last call expires in one slot of each of two rows, under
/// independently keyed hashes, and a key that comes back starts from the least
/// of its two slots. A slot keeps the larger of whatever lands in it, so it
/// never holds less than any one key left there and a returning key is never
/// let off. Two rows rather than one keep an innocent key from inheriting
/// another's calls unless it collides in both, which takes the table
/// overflowing and still lasts one window at most. The rows are fixed size, so
/// remembering costs no memory an attacker can grow.
struct EvictionMemory {
    hashers: [RandomState; 2],
    rows: [Vec<Remembered>; 2],
}

#[derive(Clone, Copy, Default)]
struct Remembered {
    calls: usize,
    until: Option<Instant>,
}

impl EvictionMemory {
    fn new() -> Self {
        Self {
            hashers: [RandomState::new(), RandomState::new()],
            rows: [
                vec![Remembered::default(); EVICTION_MEMORY_SLOTS],
                vec![Remembered::default(); EVICTION_MEMORY_SLOTS],
            ],
        }
    }

    fn slot(&self, row: usize, key: &str) -> usize {
        (self.hashers[row].hash_one(key) % EVICTION_MEMORY_SLOTS as u64) as usize
    }

    fn remember(&mut self, key: &str, bucket: &Bucket) {
        let Some(until) = bucket.newest().map(|newest| newest + bucket.window) else {
            return;
        };
        for row in 0..2 {
            let slot = self.slot(row, key);
            let remembered = &mut self.rows[row][slot];
            // An expired record says nothing about the calls now landing here.
            if remembered.until.is_none_or(|old| old <= Instant::now()) {
                *remembered = Remembered::default();
            }
            remembered.calls = remembered.calls.max(bucket.stamps.len());
            remembered.until = remembered.until.max(Some(until));
        }
    }

    /// Stamps standing for the calls `key` had when it was evicted, all
    /// counted until the latest of them expires.
    fn recall(&self, key: &str, now: Instant, window: Duration) -> Vec<Instant> {
        let mut calls = usize::MAX;
        let mut until = None::<Instant>;
        for row in 0..2 {
            let remembered = self.rows[row][self.slot(row, key)];
            match remembered.until {
                Some(expiry) if expiry > now => {
                    calls = calls.min(remembered.calls);
                    until = Some(until.map_or(expiry, |u| u.min(expiry)));
                }
                _ => return Vec::new(),
            }
        }
        let Some(until) = until else {
            return Vec::new();
        };
        // A stamp counts for `window` after it, so this one lasts until `until`.
        // A clock too young to go back that far gets `now`, which lasts longer.
        let stamp = until.checked_sub(window).unwrap_or(now);
        vec![stamp; calls]
    }
}

struct Table {
    by_key: HashMap<String, Bucket>,
    last_sweep: Instant,
    memory: EvictionMemory,
}

impl Table {
    fn new() -> Self {
        Self {
            by_key: HashMap::new(),
            last_sweep: Instant::now(),
            memory: EvictionMemory::new(),
        }
    }

    /// Prunes every bucket against its own window and drops the empty ones.
    fn prune_all(&mut self, now: Instant) {
        self.by_key.retain(|_, bucket| {
            bucket.prune(now);
            !bucket.stamps.is_empty()
        });
    }

    fn admit(&mut self, key: &str, cost: usize, limit: usize, window: Duration) -> bool {
        let now = Instant::now();

        if now.duration_since(self.last_sweep) >= SWEEP_INTERVAL {
            self.prune_all(now);
            self.last_sweep = now;
        }

        // A full table must never turn into a lockout: an attacker cycling
        // through unique keys would otherwise deny service to every caller the
        // server has not seen before. Drop expired buckets, then evict, rather
        // than refusing the newcomer.
        if self.by_key.len() >= MAX_KEYS && !self.by_key.contains_key(key) {
            self.prune_all(now);
            while self.by_key.len() >= MAX_KEYS {
                // The bucket holding the fewest calls, oldest first among
                // equals, so a spent one, which an attacker most wants gone, is
                // the last to go. The small counts this leaves in the memory
                // also cost little to a key that happens to collide with them.
                let victim = self
                    .by_key
                    .iter()
                    .min_by_key(|(_, bucket)| (bucket.stamps.len(), bucket.newest()))
                    .map(|(key, _)| key.clone());
                let Some(victim) = victim else {
                    break;
                };
                if let Some(bucket) = self.by_key.remove(&victim) {
                    self.memory.remember(&victim, &bucket);
                }
            }
        }

        let memory = &self.memory;
        let bucket = self
            .by_key
            .entry(key.to_string())
            .or_insert_with(|| Bucket {
                window,
                stamps: memory.recall(key, now, window),
            });
        // The caller's window is this key's current one, so a limit changed in
        // configuration takes effect instead of staying pinned to whatever the
        // first call after startup asked for.
        bucket.window = window;
        bucket.prune(now);
        if bucket.stamps.len() + cost > limit {
            return false;
        }
        // One stamp per unit of cost, so the calls a batch stands for age out of
        // the window together with it rather than all at once at some later time.
        bucket.stamps.extend(std::iter::repeat_n(now, cost));
        true
    }
}

/// Buckets keyed on a caller's address, and buckets keyed on who is being acted
/// on (a username or an account), in separate tables.
///
/// With one shared table, anyone holding enough addresses could mint fresh
/// address keys until a username's bucket was evicted, resetting the
/// per-username ceiling on password guesses. Address keys now only ever evict
/// each other.
struct Tables {
    by_address: Table,
    by_subject: Table,
}

pub struct RateLimiter {
    inner: Mutex<Tables>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Tables {
                by_address: Table::new(),
                by_subject: Table::new(),
            }),
        }
    }

    /// Rate limit keyed on the caller's address.
    pub async fn allow(&self, key: &str, limit: usize, window: Duration) -> bool {
        self.allow_cost(key, 1, limit, window).await
    }

    /// `allow`, for a call that does the work of `cost` of them.
    ///
    /// A batch write carries up to `MAX_BATCH_OBJECTS` objects in one request, so
    /// counting it as a single call would turn the per-minute object limit into a
    /// per-minute *request* limit and let one token write 256 times as much. The
    /// cost is the object count, which keeps the ceiling on objects written per
    /// window the same however they are packed into requests.
    pub async fn allow_cost(&self, key: &str, cost: usize, limit: usize, window: Duration) -> bool {
        self.inner
            .lock()
            .await
            .by_address
            .admit(key, cost, limit, window)
    }

    async fn allow_subject(&self, key: &str, cost: usize, limit: usize, window: Duration) -> bool {
        self.inner
            .lock()
            .await
            .by_subject
            .admit(key, cost, limit, window)
    }

    /// Rate limit keyed on an authenticated account rather than a username and
    /// address.
    ///
    /// The unauthenticated endpoints were the only ones metered, which left every
    /// authenticated route — object writes, rotations, account changes — unbounded
    /// for anyone holding a session token. A stolen token could then write until
    /// the disk filled.
    pub async fn allow_account(
        &self,
        endpoint: &str,
        account_id: &str,
        limit: usize,
        window: Duration,
    ) -> bool {
        self.allow_account_cost(endpoint, account_id, 1, limit, window)
            .await
    }

    /// `allow_account`, for a call worth `cost` of them. See `allow_cost`.
    pub async fn allow_account_cost(
        &self,
        endpoint: &str,
        account_id: &str,
        cost: usize,
        limit: usize,
        window: Duration,
    ) -> bool {
        self.allow_subject(
            &format!("account:{endpoint}:{account_id}"),
            cost,
            limit,
            window,
        )
        .await
    }

    pub async fn allow_endpoint(&self, endpoint: &str, username: &str, ip: Option<IpAddr>) -> bool {
        self.allow_address(endpoint, username, ip).await
            && self
                .allow_username(endpoint, username, USERNAME_ATTEMPTS_PER_WINDOW)
                .await
    }

    /// The per-username ceiling on `recover/start`, kept apart from login's and
    /// charged only for a start the phrase signed. Charged before that, anyone
    /// who knew a username could hold recovery closed for it (audit finding 5).
    pub async fn allow_proven_recovery_start(&self, username: &str) -> bool {
        self.allow_username(
            "recover-start",
            username,
            RECOVERY_START_ATTEMPTS_PER_WINDOW,
        )
        .await
    }

    /// The per-username ceiling on `recover/finish`, charged once the phrase
    /// proof has verified, for the same reason as `allow_proven_recovery_start`.
    pub async fn allow_proven_recovery_finish(&self, username: &str) -> bool {
        self.allow_username("recover-finish", username, USERNAME_ATTEMPTS_PER_WINDOW)
            .await
    }

    /// The ceiling on sign-in from one of an account's devices, charged only once
    /// the caller has proved it holds that device. Charged before that, anyone
    /// who knew a username could hold it full and keep the owner out (audit
    /// finding 5). Shared between the account's devices, a stolen one could hold
    /// it full and keep the owner from signing in to revoke it.
    pub async fn allow_proven_login(&self, username: &str, device_id: Uuid) -> bool {
        self.allow_subject(
            &format!("device:login:{username}:{device_id}"),
            1,
            USERNAME_ATTEMPTS_PER_WINDOW,
            USERNAME_WINDOW,
        )
        .await
    }

    async fn allow_username(&self, ceiling: &str, username: &str, limit: usize) -> bool {
        self.allow_subject(
            &format!("name:{ceiling}:{username}"),
            1,
            limit,
            USERNAME_WINDOW,
        )
        .await
    }

    /// The per-address limits of `allow_endpoint`, without its per-username
    /// ceiling.
    pub async fn allow_address(&self, endpoint: &str, username: &str, ip: Option<IpAddr>) -> bool {
        if let Some(ip) = ip {
            if !self.allow_ip(endpoint, ip, IP_ATTEMPTS_PER_MINUTE).await {
                return false;
            }
        }
        let user_key = match ip.map(rate_limit_ip) {
            Some(ip) => format!("user:{endpoint}:{username}:{ip}"),
            None => format!("user:{endpoint}:{username}"),
        };
        self.allow(&user_key, 5, Duration::from_secs(60)).await
    }

    /// At most `limit` calls a minute from one caller, whoever they name. Over
    /// IPv6 a caller is a /64, with a wider ceiling on the /48 around it.
    pub async fn allow_ip(&self, endpoint: &str, ip: IpAddr, limit: usize) -> bool {
        let window = Duration::from_secs(60);
        let caller = rate_limit_ip(ip);
        if !self
            .allow(&format!("ip:{endpoint}:{caller}"), limit, window)
            .await
        {
            return false;
        }
        if ip.is_ipv4() {
            return true;
        }
        let slash_48 = network(ip);
        self.allow(
            &format!("ip48:{endpoint}:{slash_48}"),
            limit * IPV6_SLASH_48_ALLOWANCE,
            window,
        )
        .await
    }
}

/// The most one customer is routinely given: an IPv4 address or an IPv6 /48.
pub(crate) fn network(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => IpAddr::V4(ip),
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) & (!0u128 << 80))),
    }
}

fn rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => IpAddr::V4(ip),
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) & (!0u128 << 64))),
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_flood_of_unique_keys_does_not_lock_out_a_newcomer() {
        let limiter = RateLimiter::new();
        // Fill the table past capacity with keys nobody will use again.
        for index in 0..(MAX_KEYS + 500) {
            limiter
                .allow(&format!("flood:{index}"), 5, Duration::from_secs(60))
                .await;
        }
        // The table is capped, and a caller the server has never seen still
        // gets through rather than being refused because the table is full.
        {
            let buckets = limiter.inner.lock().await;
            assert!(buckets.by_address.by_key.len() <= MAX_KEYS);
        }
        assert!(
            limiter
                .allow("legitimate:newcomer", 5, Duration::from_secs(60))
                .await
        );
    }

    #[tokio::test]
    async fn expired_buckets_are_swept_and_stop_counting() {
        let limiter = RateLimiter::new();
        // A one-shot window: the stamp is already outside it on the next call.
        for _ in 0..5 {
            assert!(limiter.allow("alice", 5, Duration::from_nanos(1)).await);
        }
        assert!(limiter.allow("alice", 5, Duration::from_nanos(1)).await);
    }

    #[tokio::test]
    async fn the_sweep_prunes_each_bucket_by_its_own_window() {
        let limiter = RateLimiter::new();
        let long = Duration::from_secs(300);
        for _ in 0..5 {
            assert!(limiter.allow("rotate:alice", 5, long).await);
        }
        assert!(
            !limiter.allow("rotate:alice", 5, long).await,
            "five calls must exhaust a limit of five"
        );

        {
            let mut buckets = limiter.inner.lock().await;
            // Age every call in the long bucket past a 60s window, while leaving
            // it well inside its own 300s one. This is the state the bug needed:
            // with fresh stamps, pruning by the wrong window drops nothing.
            let aged = Instant::now()
                .checked_sub(Duration::from_secs(120))
                .expect("the monotonic clock must be at least two minutes old");
            buckets
                .by_address
                .by_key
                .get_mut("rotate:alice")
                .expect("the bucket must exist")
                .stamps
                .fill(aged);
            // And make the next call due a sweep.
            buckets.by_address.last_sweep = Instant::now()
                .checked_sub(SWEEP_INTERVAL)
                .expect("the monotonic clock must be older than one sweep interval");
        }

        assert!(
            limiter
                .allow("put-object:alice", 1_200, Duration::from_secs(60))
                .await
        );
        assert!(
            !limiter.allow("rotate:alice", 5, long).await,
            "a sweep run by a 60s caller shortened the 300s window"
        );
    }

    /// The same for the eviction path, which prunes the whole table when it is
    /// full rather than on a timer.
    #[tokio::test]
    async fn evicting_a_full_table_prunes_each_bucket_by_its_own_window() {
        let limiter = RateLimiter::new();
        let long = Duration::from_secs(300);

        for index in 0..(MAX_KEYS - 1) {
            limiter
                .allow(&format!("flood:{index}"), 5, Duration::from_secs(60))
                .await;
        }
        for _ in 0..5 {
            assert!(limiter.allow("rotate:alice", 5, long).await);
        }

        // Age every call in the table past 60s while leaving it inside 300s, so
        // the two windows disagree about what has expired.
        {
            let mut buckets = limiter.inner.lock().await;
            let aged = Instant::now()
                .checked_sub(Duration::from_secs(120))
                .expect("the monotonic clock must be at least two minutes old");
            for bucket in buckets.by_address.by_key.values_mut() {
                bucket.stamps.fill(aged);
            }
        }

        // The table is full, so a key it has not seen takes the eviction path.
        assert!(limiter.allow("newcomer", 5, Duration::from_secs(60)).await);

        let buckets = limiter.inner.lock().await;
        assert_eq!(
            buckets
                .by_address
                .by_key
                .get("rotate:alice")
                .map(|b| b.stamps.len()),
            Some(5),
            "the eviction prune shortened or dropped the 300s bucket"
        );
        assert!(
            !buckets.by_address.by_key.contains_key("flood:0"),
            "the 60s buckets have aged out and should have been dropped"
        );
    }

    /// A batch write is charged for every object it carries, so packing writes
    /// into fewer requests does not buy a larger quota.
    #[tokio::test]
    async fn a_costly_call_is_charged_for_every_unit_of_work() {
        let limiter = RateLimiter::new();
        let window = Duration::from_secs(60);
        assert!(limiter.allow_cost("batch:alice", 4, 10, window).await);
        assert!(limiter.allow_cost("batch:alice", 4, 10, window).await);
        assert!(
            !limiter.allow_cost("batch:alice", 4, 10, window).await,
            "twelve objects must not fit under a limit of ten"
        );
        // And the two it has left are still there for smaller calls.
        assert!(limiter.allow_cost("batch:alice", 2, 10, window).await);
        assert!(!limiter.allow("batch:alice", 10, window).await);
    }

    /// A single call worth more than the whole limit can never be let through,
    /// rather than being admitted because the bucket happens to be empty.
    #[tokio::test]
    async fn a_call_costing_more_than_the_limit_is_refused() {
        let limiter = RateLimiter::new();
        assert!(
            !limiter
                .allow_cost("batch:bob", 11, 10, Duration::from_secs(60))
                .await
        );
    }

    /// Audit finding 3: a caller with many addresses could mint enough fresh keys
    /// to evict a username's bucket and reset its ceiling on password guesses.
    #[tokio::test]
    async fn a_flood_of_fresh_keys_does_not_reset_a_username_ceiling() {
        let limiter = RateLimiter::new();
        for index in 0..USERNAME_ATTEMPTS_PER_WINDOW {
            let ip: IpAddr = format!("10.0.{}.{}", index / 200, index % 200 + 1)
                .parse()
                .unwrap();
            assert!(limiter.allow_endpoint("login", "alice", Some(ip)).await);
        }
        for index in 0..(MAX_KEYS + 500) {
            // One /48 each, so neither address ceiling stops the flood.
            let ip: IpAddr = format!("2001:db8:{index:x}::1").parse().unwrap();
            limiter
                .allow_endpoint("login", &format!("flood-{index}"), Some(ip))
                .await;
        }
        let fresh: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(
            !limiter.allow_endpoint("login", "alice", Some(fresh)).await,
            "the flood evicted alice's username bucket and reset her ceiling"
        );
    }

    /// Audit finding 3: filling the subject table with buckets that each hold
    /// more calls than a saturated username bucket evicts it, and that must not
    /// reset its ceiling.
    #[tokio::test]
    async fn evicting_a_saturated_username_bucket_does_not_reset_it() {
        let limiter = RateLimiter::new();
        for _ in 0..RECOVERY_START_ATTEMPTS_PER_WINDOW {
            assert!(limiter.allow_proven_recovery_start("alice").await);
        }
        let heavy = RECOVERY_START_ATTEMPTS_PER_WINDOW + 1;
        for index in 0..MAX_KEYS {
            limiter
                .allow_account_cost("flood", &index.to_string(), heavy, heavy, USERNAME_WINDOW)
                .await;
        }
        {
            let tables = limiter.inner.lock().await;
            assert!(
                !tables
                    .by_subject
                    .by_key
                    .contains_key("name:recover-start:alice"),
                "the flood should have evicted alice's bucket"
            );
        }
        assert!(
            !limiter.allow_proven_recovery_start("alice").await,
            "evicting alice's bucket reset her ceiling"
        );
        assert!(limiter.allow_proven_recovery_start("bob").await);
    }

    /// An address could mint fresh keys until its own spent bucket was evicted,
    /// and so start over on every per-address limit.
    #[tokio::test]
    async fn a_flood_of_fresh_keys_does_not_reset_an_address_limit() {
        let limiter = RateLimiter::new();
        let attacker: IpAddr = "192.0.2.1".parse().unwrap();
        for index in 0..IP_ATTEMPTS_PER_MINUTE {
            assert!(
                limiter
                    .allow_address("login", &format!("user-{index}"), Some(attacker))
                    .await
            );
        }
        for index in 0..(MAX_KEYS + 500) {
            limiter
                .allow(&format!("flood:{index}"), 5, Duration::from_secs(60))
                .await;
        }
        assert!(
            !limiter
                .allow_address("login", "another", Some(attacker))
                .await,
            "the flood evicted the attacker's own bucket and reset its limit"
        );
        let newcomer: IpAddr = "192.0.2.2".parse().unwrap();
        assert!(
            limiter
                .allow_address("login", "newcomer", Some(newcomer))
                .await
        );
    }

    #[test]
    fn remembered_calls_are_forgotten_once_they_expire() {
        let mut memory = EvictionMemory::new();
        let window = Duration::from_secs(300);
        let now = Instant::now();
        let aged = now
            .checked_sub(Duration::from_secs(400))
            .expect("the monotonic clock must be older than 400 seconds");
        let recent = now
            .checked_sub(Duration::from_secs(100))
            .expect("the monotonic clock must be older than 100 seconds");
        memory.remember(
            "old",
            &Bucket {
                window,
                stamps: vec![aged; 7],
            },
        );
        memory.remember(
            "live",
            &Bucket {
                window,
                stamps: vec![recent; 7],
            },
        );
        assert!(memory.recall("old", now, window).is_empty());
        let recalled = memory.recall("live", now, window);
        assert_eq!(recalled.len(), 7);
        let mut bucket = Bucket {
            window,
            stamps: recalled,
        };
        bucket.prune(now);
        assert_eq!(bucket.stamps.len(), 7, "recalled calls must still count");
        bucket.prune(recent + window);
        assert!(bucket.stamps.is_empty(), "and expire with the originals");
    }

    #[tokio::test]
    async fn a_flood_of_address_keys_does_not_evict_an_account_bucket() {
        let limiter = RateLimiter::new();
        let window = Duration::from_secs(300);
        for _ in 0..5 {
            assert!(limiter.allow_account("rotate", "alice", 5, window).await);
        }
        for index in 0..(MAX_KEYS + 500) {
            limiter
                .allow(&format!("ip:flood:{index}"), 5, Duration::from_secs(60))
                .await;
        }
        assert!(!limiter.allow_account("rotate", "alice", 5, window).await);
    }

    #[tokio::test]
    async fn ipv6_addresses_share_a_slash_48_ceiling() {
        let limiter = RateLimiter::new();
        for index in 0..IP_ATTEMPTS_PER_MINUTE * IPV6_SLASH_48_ALLOWANCE {
            let ip: IpAddr = format!("2001:db8:1:{index:x}::1").parse().unwrap();
            assert!(
                limiter
                    .allow_endpoint("login", &format!("user-{index}"), Some(ip))
                    .await
            );
        }
        let other_64: IpAddr = "2001:db8:1:ffff::1".parse().unwrap();
        assert!(
            !limiter
                .allow_endpoint("login", "next", Some(other_64))
                .await
        );
        let other_48: IpAddr = "2001:db8:2::1".parse().unwrap();
        assert!(
            limiter
                .allow_endpoint("login", "next", Some(other_48))
                .await
        );
    }

    fn spread_address(index: usize) -> IpAddr {
        format!("10.0.{}.{}", index / 200, index % 200 + 1)
            .parse()
            .unwrap()
    }

    /// Audit finding 5: unproven login attempts pass the per-address limits
    /// only, so they cannot use up the owner's sign-in ceiling.
    #[tokio::test]
    async fn address_checks_leave_the_proven_login_ceiling_alone() {
        let limiter = RateLimiter::new();
        for index in 0..USERNAME_ATTEMPTS_PER_WINDOW + 10 {
            assert!(
                limiter
                    .allow_address("login", "alice", Some(spread_address(index)))
                    .await
            );
        }
        let device = Uuid::new_v4();
        for _ in 0..USERNAME_ATTEMPTS_PER_WINDOW {
            assert!(limiter.allow_proven_login("alice", device).await);
        }
        assert!(!limiter.allow_proven_login("alice", device).await);
        assert!(
            limiter.allow_proven_login("alice", Uuid::new_v4()).await,
            "one device must not use up another's sign-ins"
        );
    }

    /// `recover-start` has a small ceiling of its own, and filling it leaves
    /// sign-in untouched.
    #[tokio::test]
    async fn recovery_start_has_a_small_ceiling_of_its_own() {
        let limiter = RateLimiter::new();
        for _ in 0..RECOVERY_START_ATTEMPTS_PER_WINDOW {
            assert!(limiter.allow_proven_recovery_start("alice").await);
        }
        assert!(!limiter.allow_proven_recovery_start("alice").await);
        assert!(limiter.allow_proven_recovery_start("bob").await);
        assert!(limiter.allow_proven_login("alice", Uuid::new_v4()).await);
    }

    #[tokio::test]
    async fn endpoint_buckets_are_isolated() {
        let limiter = RateLimiter::new();
        for _ in 0..5 {
            assert!(limiter.allow_endpoint("login", "alice", None).await);
        }
        assert!(!limiter.allow_endpoint("login", "alice", None).await);
        assert!(limiter.allow_endpoint("recover", "alice", None).await);
    }

    #[tokio::test]
    async fn a_username_is_capped_across_many_addresses() {
        let limiter = RateLimiter::new();
        for index in 0..USERNAME_ATTEMPTS_PER_WINDOW {
            let ip: IpAddr = format!("10.0.{}.{}", index / 200, index % 200 + 1)
                .parse()
                .unwrap();
            assert!(limiter.allow_endpoint("login", "alice", Some(ip)).await);
        }
        let fresh: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(
            !limiter.allow_endpoint("login", "alice", Some(fresh)).await,
            "guesses spread over many addresses must hit the username ceiling"
        );
        assert!(limiter.allow_endpoint("login", "bob", Some(fresh)).await);
    }

    #[tokio::test]
    async fn rejected_ip_does_not_consume_username_bucket() {
        let limiter = RateLimiter::new();
        let blocked: IpAddr = "127.0.0.1".parse().unwrap();
        let allowed: IpAddr = "127.0.0.2".parse().unwrap();
        for index in 0..20 {
            assert!(
                limiter
                    .allow_endpoint("login", &format!("user-{index}"), Some(blocked))
                    .await
            );
        }
        assert!(
            !limiter
                .allow_endpoint("login", "alice", Some(blocked))
                .await
        );
        assert!(
            limiter
                .allow_endpoint("login", "alice", Some(allowed))
                .await
        );
    }

    #[tokio::test]
    async fn ipv6_addresses_share_a_slash_64_bucket() {
        let limiter = RateLimiter::new();
        for index in 0..20 {
            let ip: IpAddr = format!("2001:db8:1:2:{index:x}::1").parse().unwrap();
            assert!(
                limiter
                    .allow_endpoint("login", &format!("user-{index}"), Some(ip))
                    .await
            );
        }
        let next: IpAddr = "2001:db8:1:2:ffff::1".parse().unwrap();
        assert!(!limiter.allow_endpoint("login", "next", Some(next)).await);
    }
}
