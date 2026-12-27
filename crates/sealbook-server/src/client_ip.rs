//! Proxy-based rate limiting
//!
//! Rate limiting keys off the client address, so taking it from the TCP peer is
//! correct only when clients connect directly. Behind a reverse proxy every
//! request shares the proxy's address and the whole deployment collapses into
//! one bucket. `X-Forwarded-For` fixes that, but it is caller-supplied and
//! trivially spoofed, so it is honoured only for peers the operator has named
//! in `SEALBOOK_TRUSTED_PROXIES`. With nothing configured the header is ignored
//! entirely and behaviour is unchanged.

use std::net::{IpAddr, SocketAddr};

use anyhow::Context;
use axum::http::HeaderMap;

/// One entry from `SEALBOOK_TRUSTED_PROXIES`: a bare address, or a CIDR block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cidr {
    base: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn parse(text: &str) -> Option<Self> {
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, bits)) => (addr, Some(bits.parse::<u8>().ok()?)),
            None => (text, None),
        };
        let base = normalize(addr.parse::<IpAddr>().ok()?);
        let width = if base.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(width);
        if prefix > width {
            return None;
        }
        Some(Self { base, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize(ip);
        match (self.base, ip) {
            (IpAddr::V4(base), IpAddr::V4(ip)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix);
                (u32::from(base) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(base), IpAddr::V6(ip)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix);
                (u128::from(base) & mask) == (u128::from(ip) & mask)
            }
            // A v4 block never matches a v6 address, or the reverse.
            _ => false,
        }
    }
}

/// Collapses IPv4-mapped IPv6 addresses (`::ffff:10.0.0.1`) to plain IPv4, so a
/// proxy reaching a dual-stack socket still matches a v4 entry.
pub(crate) fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// One `X-Forwarded-For` entry. Some proxies append the client's port.
fn parse_hop(entry: &str) -> Option<IpAddr> {
    let entry = entry.trim();
    entry
        .parse::<IpAddr>()
        .or_else(|_| entry.parse::<SocketAddr>().map(|addr| addr.ip()))
        .ok()
        .map(normalize)
}

#[derive(Default)]
pub(crate) struct TrustedProxies {
    nets: Vec<Cidr>,
}

impl TrustedProxies {
    pub(crate) fn from_env() -> anyhow::Result<Self> {
        match crate::settings::read("SEALBOOK_TRUSTED_PROXIES")? {
            Some(raw) => Self::parse(&raw),
            None => Ok(Self::default()),
        }
    }

    pub(crate) fn parse(raw: &str) -> anyhow::Result<Self> {
        let nets = raw
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                Cidr::parse(entry).with_context(|| {
                    format!(
                        "invalid entry {entry:?} in SEALBOOK_TRUSTED_PROXIES; expected an \
                         address or a CIDR block, separated by commas"
                    )
                })
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self { nets })
    }

    pub(crate) fn len(&self) -> usize {
        self.nets.len()
    }

    pub(crate) fn trusts(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|net| net.contains(ip))
    }

    /// The address to attribute this request to.
    ///
    /// Returns the TCP peer unless it is a trusted proxy, in which case
    /// `X-Forwarded-For` is read right to left and the first address that is
    /// not itself a trusted proxy wins — that is the nearest hop the operator
    /// has not vouched for, and the furthest left an attacker cannot forge.
    ///
    /// A client whose own address is trusted can still claim any other, which is
    /// why only the proxies themselves belong in the setting.
    pub(crate) fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let peer = normalize(peer);
        if self.nets.is_empty() || !self.trusts(peer) {
            return peer;
        }
        let mut nearest = peer;
        for value in headers.get_all("x-forwarded-for").iter().rev() {
            // A trusted hop wrote the unreadable entry, but anything further
            // left could be the client's, so the chain ends here.
            let Ok(value) = value.to_str() else {
                return nearest;
            };
            for entry in value.rsplit(',') {
                let Some(hop) = parse_hop(entry) else {
                    return nearest;
                };
                if !self.trusts(hop) {
                    return hop;
                }
                nearest = hop;
            }
        }
        nearest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xff(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append("x-forwarded-for", value.parse().unwrap());
        }
        headers
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn without_configuration_the_header_is_ignored() {
        let proxies = TrustedProxies::default();
        assert_eq!(
            proxies.client_ip(ip("203.0.113.9"), &xff(&["1.2.3.4"])),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn an_untrusted_peer_cannot_spoof_its_address() {
        let proxies = TrustedProxies::parse("10.0.0.1").unwrap();
        assert_eq!(
            proxies.client_ip(ip("203.0.113.9"), &xff(&["1.2.3.4"])),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn a_trusted_proxy_reveals_the_real_client() {
        let proxies = TrustedProxies::parse("10.0.0.1").unwrap();
        assert_eq!(
            proxies.client_ip(ip("10.0.0.1"), &xff(&["198.51.100.7"])),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn forged_entries_to_the_left_are_ignored() {
        // The client claims a chain of its own before reaching the proxy; only
        // the rightmost untrusted hop is believable.
        let proxies = TrustedProxies::parse("10.0.0.1").unwrap();
        assert_eq!(
            proxies.client_ip(ip("10.0.0.1"), &xff(&["9.9.9.9, 8.8.8.8, 198.51.100.7"])),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn chained_trusted_proxies_are_skipped() {
        let proxies = TrustedProxies::parse("10.0.0.0/8").unwrap();
        assert_eq!(
            proxies.client_ip(ip("10.0.0.1"), &xff(&["198.51.100.7, 10.0.0.9, 10.0.0.1"])),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn repeated_headers_are_treated_as_one_chain() {
        let proxies = TrustedProxies::parse("10.0.0.0/8").unwrap();
        assert_eq!(
            proxies.client_ip(ip("10.0.0.1"), &xff(&["198.51.100.7", "10.0.0.9"])),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn a_trusted_proxy_without_the_header_falls_back_to_the_peer() {
        let proxies = TrustedProxies::parse("10.0.0.1").unwrap();
        assert_eq!(
            proxies.client_ip(ip("10.0.0.1"), &HeaderMap::new()),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn an_entry_that_is_not_an_address_ends_the_chain() {
        let proxies = TrustedProxies::parse("10.0.0.0/8").unwrap();
        let peer = ip("10.0.0.2");
        for unreadable in ["unknown", "", "_hidden", "198.51.100.7:port"] {
            // Whatever is left of it may be the client's own invention.
            assert_eq!(
                proxies.client_ip(peer, &xff(&[&format!("1.2.3.4, {unreadable}")])),
                peer,
                "{unreadable:?}"
            );
            assert_eq!(
                proxies.client_ip(peer, &xff(&["1.2.3.4", unreadable, "10.0.0.9"])),
                ip("10.0.0.9"),
                "{unreadable:?}"
            );
        }
        let mut headers = xff(&["1.2.3.4"]);
        headers.append(
            "x-forwarded-for",
            axum::http::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert_eq!(proxies.client_ip(peer, &headers), peer);
    }

    #[test]
    fn an_entry_with_a_port_is_still_the_client() {
        let proxies = TrustedProxies::parse("10.0.0.0/8").unwrap();
        for (entry, client) in [
            ("198.51.100.7:4433", "198.51.100.7"),
            ("[2001:db8::7]:4433", "2001:db8::7"),
        ] {
            assert_eq!(
                proxies.client_ip(ip("10.0.0.2"), &xff(&[&format!("1.2.3.4, {entry}")])),
                ip(client)
            );
        }
    }

    #[test]
    fn cidr_blocks_match_on_prefix() {
        let proxies = TrustedProxies::parse("172.16.0.0/12, 2001:db8::/32").unwrap();
        assert!(proxies.trusts(ip("172.16.5.5")));
        assert!(proxies.trusts(ip("172.31.255.254")));
        assert!(!proxies.trusts(ip("172.32.0.1")));
        assert!(proxies.trusts(ip("2001:db8:1::1")));
        assert!(!proxies.trusts(ip("2001:db9::1")));
    }

    #[test]
    fn a_v4_block_does_not_match_a_v6_peer() {
        let proxies = TrustedProxies::parse("10.0.0.0/8").unwrap();
        assert!(!proxies.trusts(ip("::1")));
    }

    #[test]
    fn ipv4_mapped_v6_peers_match_v4_entries() {
        let proxies = TrustedProxies::parse("10.0.0.1").unwrap();
        assert!(proxies.trusts(ip("::ffff:10.0.0.1")));
        assert_eq!(
            proxies.client_ip(ip("::ffff:10.0.0.1"), &xff(&["198.51.100.7"])),
            ip("198.51.100.7")
        );
    }

    /// Dropping one left that proxy untrusted, so everyone behind it shared one
    /// rate limit and nothing said why.
    #[test]
    fn a_malformed_entry_is_refused() {
        for entry in ["not-an-ip", "10.0.0.0/99", "10.0.0.0/x", "10.0.0.3:443"] {
            let error = TrustedProxies::parse(&format!("10.0.0.1, {entry}"))
                .err()
                .expect("the entry is refused")
                .to_string();
            assert!(error.contains(entry), "{error}");
        }
        assert_eq!(TrustedProxies::parse("10.0.0.1, ").unwrap().len(), 1);
    }

    #[test]
    fn a_zero_prefix_trusts_everything_it_covers() {
        let proxies = TrustedProxies::parse("0.0.0.0/0").unwrap();
        assert!(proxies.trusts(ip("203.0.113.9")));
        assert!(!proxies.trusts(ip("2001:db8::1")));
    }
}
