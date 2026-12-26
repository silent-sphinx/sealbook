pub mod attachment;
mod base64url;
pub mod envelope;
pub mod profile;
#[cfg(feature = "schema")]
pub mod schema;
pub mod version;

pub use attachment::{
    AttachmentListEntry, AttachmentMetaResponse, AttachmentOpAuth, AttachmentUsageResponse,
    CommitAttachmentResponse, CreateAttachmentRequest, CreateAttachmentResponse,
    ListAttachmentsResponse, ATTACHMENT_CHUNK_SIZE, ATTACHMENT_CHUNK_TAG_LEN,
    ATTACHMENT_STATE_COMMITTED, ATTACHMENT_STATE_PENDING, ATTACHMENT_SWEEP_HEADER,
    ATTACHMENT_SWEEP_VERSION, ATTACHMENT_UPLOAD_HEADER, MAX_ATTACHMENT_SIZE,
    MAX_EMBEDDED_ATTACHMENT_SIZE, MAX_PADDED_ATTACHMENT_SIZE,
};

use base64url::b64;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use version::{
    merge_payload, payload_schema_readable, route, speaks_protocol, ProtocolReport,
    PAYLOAD_SCHEMA_VERSION, PROTOCOL_VERSION, RETIRED_ROUTE_MESSAGE, RETIRED_ROUTE_PREFIX,
    ROUTE_PREFIX, SUPPORTED_PROTOCOL_VERSIONS,
};

pub const SEALED_CONTENT_TYPE: &str = "application/vnd.sealbook.sealed";

pub const JSCONTACT_CONTENT_TYPE: &str = "application/jscontact+json";
pub const ADDRESS_BOOK_CONTENT_TYPE: &str = "application/sealbook.addressbook+json";
pub const CALENDAR_EVENT_CONTENT_TYPE: &str = "application/sealbook.calendar-event+json";
pub const CALENDAR_CONTENT_TYPE: &str = "application/sealbook.calendar+json";
pub const NOTE_CONTENT_TYPE: &str = "application/sealbook.note+json";
pub const NOTEBOOK_CONTENT_TYPE: &str = "application/sealbook.notebook+json";
pub const BOOKMARK_CONTENT_TYPE: &str = "application/sealbook.bookmark+json";
pub const BOOKMARK_COLLECTION_CONTENT_TYPE: &str = "application/sealbook.bookmark-collection+json";
pub const TASK_CONTENT_TYPE: &str = "application/sealbook.task+json";
pub const TASK_LIST_CONTENT_TYPE: &str = "application/sealbook.task-list+json";
pub const DEVICE_LABEL_CONTENT_TYPE: &str = "application/sealbook.device+json";
pub const DRIVE_FOLDER_CONTENT_TYPE: &str = "application/sealbook.drive-folder+json";
pub const DRIVE_FILE_CONTENT_TYPE: &str = "application/sealbook.drive-file+json";
pub const CHAT_CONVERSATION_CONTENT_TYPE: &str = "application/sealbook.chat+json";
pub const CHAT_PART_CONTENT_TYPE: &str = "application/sealbook.chat-part+json";
pub const CHAT_COLLECTION_CONTENT_TYPE: &str = "application/sealbook.chat-collection+json";
pub const ADDRESS_BOOK_ID_PROP: &str = "sealbook:addressBookId";

/// The `@type` and `version` of a full account export, the one file that carries
/// a whole vault decrypted. Every client that writes one writes these, so an
/// export from any client is the same document.
pub const ACCOUNT_EXPORT_TYPE: &str = "SealbookAccountExport";
pub const ACCOUNT_EXPORT_VERSION: &str = "1.1";

/// Smallest and largest padded plaintext an object may carry.
///
/// These are part of the wire contract rather than a server detail: a client
/// that pads beyond `MAX_PADDED_OBJECT_SIZE` will be rejected, and the padding
/// buckets in `sealbook-crypto` start at `MIN_PADDED_OBJECT_SIZE`.
///
/// Both must be powers of two. `pad` in `sealbook-crypto` rounds up to a bucket
/// and every bucket is a power of two, so a ceiling that is not one has a top
/// slice no client can ever reach.
///
/// The maximum is deliberately consistent with the per-route request limits the
/// server applies: `MAX_OBJECT_BODY` in `sealbook-server` has to cover this many
/// bytes plus an AEAD tag, base64url-expanded, plus a signed manifest. The real
/// constraint on a vault is not this number but the per-account `max_bytes`,
/// which the server owns and states in terms of this ceiling.
pub const MIN_PADDED_OBJECT_SIZE: usize = 256;
pub const MAX_PADDED_OBJECT_SIZE: usize = 8 * 1024 * 1024;
pub const DEFAULT_ADDRESS_BOOK_NAME: &str = "Default Address Book";
pub const DEFAULT_NOTEBOOK_NAME: &str = "Default Notebook";
pub const DEFAULT_CALENDAR_NAME: &str = "Default Calendar";
pub const DEFAULT_BOOKMARK_COLLECTION_NAME: &str = "Default Collection";
pub const DEFAULT_TASK_LIST_NAME: &str = "Default Task List";
pub const DEFAULT_CHAT_COLLECTION_NAME: &str = "Default Collection";
/// The top level of the Drive. Clients show its contents, not the folder itself.
pub const DEFAULT_DRIVE_FOLDER_NAME: &str = "Drive";

/// Colour the default calendar is created with. Unlike a name, a calendar's
/// colour is part of its payload, so the clients have to agree on one for the
/// container they each create independently.
pub const DEFAULT_CALENDAR_COLOR: &str = "#7aa2f7";

/// Reserved object ids: 1 is the default address book, 2 the default notebook,
/// 3 the default calendar, 4 the account settings object, 5 the default
/// bookmark collection, 6 the default task list, 7 the root drive folder, 8 the default message
/// collection. A new feature takes the next free number rather than reusing one: the settings object sat on 3 in the web
/// client before the default calendar existed, and the two writers then
/// overwrote each other. Ids are listed here even when only one client writes
/// the object, so the next one cannot pick a number that is taken.
pub const DEFAULT_ADDRESS_BOOK_ID: Uuid = Uuid::from_u128(1);
pub const DEFAULT_NOTEBOOK_ID: Uuid = Uuid::from_u128(2);
pub const DEFAULT_CALENDAR_ID: Uuid = Uuid::from_u128(3);
pub const ACCOUNT_SETTINGS_ID: Uuid = Uuid::from_u128(4);
pub const DEFAULT_BOOKMARK_COLLECTION_ID: Uuid = Uuid::from_u128(5);
pub const DEFAULT_TASK_LIST_ID: Uuid = Uuid::from_u128(6);
pub const DEFAULT_DRIVE_FOLDER_ID: Uuid = Uuid::from_u128(7);
pub const DEFAULT_CHAT_COLLECTION_ID: Uuid = Uuid::from_u128(8);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ErrorBody {
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RegisterStartRequest {
    pub username: String,
    #[serde(with = "b64")]
    pub request: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RegisterStartResponse {
    #[serde(with = "b64")]
    pub response: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DevicePublicKeys {
    pub device_id: Uuid,
    #[serde(with = "b64")]
    pub mldsa_pk: Vec<u8>,
    #[serde(with = "b64")]
    pub ed25519_pk: Vec<u8>,
    #[serde(with = "b64")]
    pub xwing_hpke_pk: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct KeyWrapBody {
    pub recipient_kind: String,
    pub recipient_id: String,
    #[serde(with = "b64")]
    pub hpke_enc: Vec<u8>,
    #[serde(with = "b64")]
    pub wrapped_ck: Vec<u8>,
    pub ciphersuite: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DualSignatureBody {
    #[serde(with = "b64")]
    pub mldsa: Vec<u8>,
    #[serde(with = "b64")]
    pub ed25519: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RosterSignerBody {
    Device { device_id: Uuid },
    Phrase,
}

/// The account's device set and phrase recovery key at one sequence number.
///
/// Signed by a member of the previous roster and MAC'd under the collection key,
/// so a client never has to take the server's word for which devices exist. See
/// `sealbook_crypto::roster`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RosterBody {
    pub roster_seq: u64,
    pub key_epoch: u64,
    pub devices: Vec<DevicePublicKeys>,
    #[serde(with = "b64")]
    pub phrase_mldsa_pk: Vec<u8>,
    #[serde(with = "b64")]
    pub phrase_ed25519_pk: Vec<u8>,
    pub signer: RosterSignerBody,
    /// Commits to this epoch's collection key under the signature. Absent on
    /// rosters sealed before it existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "b64")]
    pub key_commitment: Vec<u8>,
    /// Sealed by protocol v2, under its own transcript label. The signed marker
    /// that the account has migrated: the chain refuses an older roster after one.
    /// Absent on rosters sealed by protocol v1.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub migrated: bool,
    pub signature: DualSignatureBody,
    #[serde(with = "b64")]
    pub mac: Vec<u8>,
}

impl RosterBody {
    pub fn to_roster(&self) -> sealbook_crypto::Roster {
        sealbook_crypto::Roster {
            roster_seq: self.roster_seq,
            key_epoch: self.key_epoch,
            devices: self
                .devices
                .iter()
                .map(|device| sealbook_crypto::RosterDevice {
                    device_id: device.device_id,
                    mldsa_pk: device.mldsa_pk.clone(),
                    ed25519_pk: device.ed25519_pk.clone(),
                    xwing_hpke_pk: device.xwing_hpke_pk.clone(),
                })
                .collect(),
            phrase_mldsa_pk: self.phrase_mldsa_pk.clone(),
            phrase_ed25519_pk: self.phrase_ed25519_pk.clone(),
            signer: match self.signer {
                RosterSignerBody::Device { device_id } => {
                    sealbook_crypto::RosterSigner::Device(device_id)
                }
                RosterSignerBody::Phrase => sealbook_crypto::RosterSigner::Phrase,
            },
            key_commitment: self.key_commitment.clone(),
            migrated: self.migrated,
            signature: sealbook_crypto::DualSignature {
                mldsa: self.signature.mldsa.clone(),
                ed25519: self.signature.ed25519.clone(),
            },
            mac: self.mac.clone(),
        }
    }

    /// Signs and MACs a roster over `devices`, committing to `key` as the key of
    /// `key_epoch`. Always sealed as migrated: protocol v1 rosters are only read.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        collection_id: Uuid,
        roster_seq: u64,
        key_epoch: u64,
        devices: Vec<DevicePublicKeys>,
        phrase_mldsa_pk: Vec<u8>,
        phrase_ed25519_pk: Vec<u8>,
        signer: RosterSignerBody,
        secrets: &sealbook_crypto::DeviceSigningSecrets,
        key: &sealbook_crypto::CollectionKey,
    ) -> Result<Self, sealbook_crypto::CryptoError> {
        let mut body = Self {
            roster_seq,
            key_epoch,
            devices,
            phrase_mldsa_pk,
            phrase_ed25519_pk,
            signer,
            key_commitment: sealbook_crypto::key_commitment(key, collection_id, key_epoch)?
                .to_vec(),
            migrated: true,
            signature: DualSignatureBody {
                mldsa: Vec::new(),
                ed25519: Vec::new(),
            },
            mac: Vec::new(),
        };
        let transcript = body.to_roster().transcript(collection_id);
        let signature = sealbook_crypto::sign(secrets, &transcript)?;
        body.signature = DualSignatureBody {
            mldsa: signature.mldsa,
            ed25519: signature.ed25519,
        };
        body.mac = sealbook_crypto::roster_mac(key, &transcript)?.to_vec();
        Ok(body)
    }

    /// Verifies a served roster history and returns the newest, which must list
    /// `self_device`. See `sealbook_crypto::verify_roster_chain` for the rules.
    pub fn verify_chain(
        collection_id: Uuid,
        pin: Option<sealbook_crypto::RosterPin>,
        chain: Vec<RosterBody>,
        key: Option<(&sealbook_crypto::CollectionKey, u64)>,
        self_device: Uuid,
    ) -> Result<RosterBody, sealbook_crypto::CryptoError> {
        let rosters: Vec<sealbook_crypto::Roster> =
            chain.iter().map(RosterBody::to_roster).collect();
        sealbook_crypto::verify_roster_chain(collection_id, pin, &rosters, key)?;
        let latest = chain
            .into_iter()
            .last()
            .expect("verified chain is non-empty");
        if !latest
            .devices
            .iter()
            .any(|device| device.device_id == self_device)
        {
            return Err(sealbook_crypto::CryptoError::Roster(
                "this device is not in the account's roster".into(),
            ));
        }
        Ok(latest)
    }

    /// The pin a client keeps once it has accepted this roster.
    pub fn pin(&self, collection_id: Uuid) -> sealbook_crypto::RosterPin {
        sealbook_crypto::RosterPin {
            roster_seq: self.roster_seq,
            transcript: self.to_roster().transcript(collection_id),
        }
    }

    pub fn from_roster(roster: sealbook_crypto::Roster) -> Self {
        Self {
            roster_seq: roster.roster_seq,
            key_epoch: roster.key_epoch,
            devices: roster
                .devices
                .into_iter()
                .map(|device| DevicePublicKeys {
                    device_id: device.device_id,
                    mldsa_pk: device.mldsa_pk,
                    ed25519_pk: device.ed25519_pk,
                    xwing_hpke_pk: device.xwing_hpke_pk,
                })
                .collect(),
            phrase_mldsa_pk: roster.phrase_mldsa_pk,
            phrase_ed25519_pk: roster.phrase_ed25519_pk,
            signer: match roster.signer {
                sealbook_crypto::RosterSigner::Device(device_id) => {
                    RosterSignerBody::Device { device_id }
                }
                sealbook_crypto::RosterSigner::Phrase => RosterSignerBody::Phrase,
            },
            key_commitment: roster.key_commitment,
            migrated: roster.migrated,
            signature: DualSignatureBody {
                mldsa: roster.signature.mldsa,
                ed25519: roster.signature.ed25519,
            },
            mac: roster.mac,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RosterQuery {
    /// Return every roster from this sequence on, inclusive. Omitted, only the
    /// newest is returned.
    pub from: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RosterResponse {
    /// Oldest first.
    pub rosters: Vec<RosterBody>,
    #[serde(default)]
    pub floor: u64,
}

/// Hybrid recovery-phrase material.
///
/// `lookup_id` is an opaque handle derived from the phrase; it is what a client
/// presents to fetch its phrase key wrap. The verification keys are separate so
/// the server never has to hand them out before a proof is supplied.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PhraseRecoveryBody {
    #[serde(with = "b64")]
    pub mldsa_pk: Vec<u8>,
    #[serde(with = "b64")]
    pub ed25519_pk: Vec<u8>,
    #[serde(with = "b64")]
    pub lookup_id: Vec<u8>,
    pub scheme: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RegisterFinishRequest {
    pub username: String,
    #[serde(with = "b64")]
    pub upload: Vec<u8>,
    pub device: DevicePublicKeys,
    /// Chosen by the client, like the device id, so that the initial manifest can
    /// be signed over it before the account exists. A duplicate is a `409`.
    pub collection_id: Uuid,
    pub enrollment_signature: DualSignatureBody,
    pub key_wraps: Vec<KeyWrapBody>,
    pub phrase_recovery: PhraseRecoveryBody,
    /// Manifest for the empty collection, so an account has a signed manifest
    /// from the moment it exists and a client never has to accept an unsigned
    /// "your vault is empty" from the server.
    pub manifest: ManifestBody,
    /// Genesis roster: this device alone, signed by itself.
    pub roster: RosterBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RegisterFinishResponse {
    pub account_id: Uuid,
    pub collection_id: Uuid,
}

/// Step 1 of login: ask for a device-sealed challenge.
///
/// This step is unauthenticated and reveals nothing: an unknown username or
/// device gets a challenge sealed to a dummy key of the same shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LoginChallengeRequest {
    pub username: String,
    pub device_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LoginChallengeResponse {
    pub challenge_id: Uuid,
    #[serde(with = "b64")]
    pub challenge_enc: Vec<u8>,
    #[serde(with = "b64")]
    pub challenge_ct: Vec<u8>,
}

/// Step 2 of login: prove device possession, then receive the OPAQUE response.
///
/// The server releases no OPAQUE credential response until the opened challenge
/// and `device_signature` both check out. Without this, anyone could harvest an
/// OPRF evaluation for any username and attack the password offline.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LoginStartRequest {
    pub challenge_id: Uuid,
    pub username: String,
    pub device_id: Uuid,
    #[serde(with = "b64")]
    pub challenge: Vec<u8>,
    #[serde(with = "b64")]
    pub request: Vec<u8>,
    pub device_signature: DualSignatureBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LoginStartResponse {
    pub login_id: Uuid,
    #[serde(with = "b64")]
    pub response: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LoginFinishRequest {
    pub login_id: Uuid,
    pub username: String,
    pub device_id: Uuid,
    #[serde(with = "b64")]
    pub finalization: Vec<u8>,
    pub device_signature: DualSignatureBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LoginFinishResponse {
    pub account_id: Uuid,
    pub collection_id: Uuid,
    pub session_token: String,
    pub key_wraps: Vec<KeyWrapBody>,
    /// The epoch these wraps belong to, so a client starts in sync and only
    /// re-fetches its wrap when a rotation actually happens.
    pub key_epoch: u64,
    /// Set when the collection key must be rotated before the account can be
    /// written to again, and why, so the client shows the right message. It is a
    /// hint: the client's own roster check decides whether a rotation is owed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_owed: Option<RotationOwed>,
}

/// Why a rotation is owed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RotationOwed {
    /// A recovery enrolled a device and the key has not been rotated, so the
    /// phrase used then, and any other copy of it, can still open this vault.
    Recovery,
    /// The account has not yet moved to this protocol version.
    Upgrade,
}

/// One object as the manifest commits to it.
///
/// `content_digest` is `SHA-256(nonce || ciphertext)`. Committing to the content
/// as well as the revision is what makes a rollback detectable: without it a
/// server could serve an old ciphertext under the current revision number and
/// every check would still pass.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ManifestEntry {
    pub id: Uuid,
    pub revision: u64,
    pub tombstone: bool,
    #[serde(with = "b64")]
    pub content_digest: Vec<u8>,
}

/// A device's signed statement of what the collection contained when it wrote.
///
/// The server recomputes `digest`, `object_count` and `latest_revision` from its
/// own tables and rejects a manifest that does not match, so a stored manifest is
/// always a device-signed commitment to the server's true state. A client
/// re-derives the digest from what it is served and compares, which is what
/// detects a withheld, rolled-back or substituted object.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ManifestBody {
    /// Monotonic per collection. A write must present exactly current + 1, which
    /// serialises concurrent writers and stops a manifest being replayed.
    pub manifest_seq: u64,
    pub key_epoch: u64,
    pub latest_revision: u64,
    pub object_count: u64,
    #[serde(with = "b64")]
    pub digest: Vec<u8>,
    /// The device that signed, so a reader knows which public key to check.
    pub device_id: Uuid,
    pub signature: DualSignatureBody,
}

/// The current manifest plus the entries it commits to.
///
/// A client that holds no local state fetches this, verifies the signature and
/// the digest, and can then trust the entry set as the collection's true shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ManifestResponse {
    pub manifest: Option<ManifestBody>,
    pub entries: Vec<ManifestEntry>,
}

/// Which buckets of the manifest a caller wants the entries of.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ManifestBucketQuery {
    /// The buckets to serve, as concatenated two-digit hex: `manifest_bucket_of`
    /// of each object the caller is about to write, so `03` for one and `031f`
    /// for two. Omitted asks for the digests alone.
    ///
    /// A list rather than a single bucket because a batch write touches one
    /// bucket per object, and asking for them one request at a time would undo
    /// what batching is for.
    pub buckets: Option<String>,
}

/// Renders a bucket list for `ManifestBucketQuery::buckets`.
pub fn bucket_query(buckets: &[u8]) -> String {
    buckets
        .iter()
        .map(|bucket| format!("{bucket:02x}"))
        .collect()
}

/// Parses a `ManifestBucketQuery::buckets` list, rejecting anything malformed.
pub fn parse_bucket_query(buckets: &str) -> Option<Vec<u8>> {
    if !buckets.len().is_multiple_of(2) {
        return None;
    }
    let bytes = buckets.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let text = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(text, 16).ok()?);
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

/// The manifest as a write needs to see it.
///
/// `ManifestResponse` carries every entry in the collection, so a write that
/// fetched it moved bytes proportional to the whole vault and importing *n*
/// objects cost O(n squared). The root is a hash of 256 bucket digests, and a
/// write changes one bucket per object, so this serves the digests plus the
/// entries of the buckets asked for: enough to check the manifest and to compute
/// the next one.
///
/// Verifying it is the same work as before, in two steps rather than one. The
/// served entries of each bucket must hash to that bucket's digest, and `buckets`
/// with `object_count` must produce the root the manifest signature covers. A
/// server withholding an object from a served bucket fails the first check, and
/// one editing a bucket digest fails the second.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ManifestBucketsResponse {
    pub manifest: Option<ManifestBody>,
    /// The 256 bucket digests concatenated, 32 bytes each.
    #[serde(with = "b64")]
    pub buckets: Vec<u8>,
    pub object_count: u64,
    /// The buckets whose entries follow, parsed back from the request and in
    /// ascending order. A caller checks its own list against this rather than
    /// trusting that every bucket it asked for was served.
    pub served: Vec<u8>,
    /// Every entry in every bucket of `served`, or empty if none was asked for.
    pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PutObjectRequest {
    pub id: Uuid,
    /// The revision this write claims, which must be the collection's next one.
    /// Take it from `ManifestBody::latest_revision + 1`; a mismatch is a `409`
    /// and means another device wrote first.
    pub revision: u64,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "b64")]
    pub ciphertext: Vec<u8>,
    pub padded_size: usize,
    pub content_type: String,
    pub tombstone: bool,
    /// The collection as it will stand once this write is applied.
    pub manifest: ManifestBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PutObjectResponse {
    pub revision: u64,
}

/// Most objects one batch write may carry.
///
/// The body limit is the other bound and the tighter one for large objects: a
/// batch of notes at the per-object ceiling is refused long before it reaches
/// this many. It is small objects that this caps, which is what an import of
/// contacts is.
pub const MAX_BATCH_OBJECTS: usize = 256;

/// Most padded bytes one batch write may carry.
///
/// The count cap alone is not enough: 256 objects of any real size is a request
/// far past the server's `MAX_OBJECT_BODY`, which is how an import of a vault of
/// large notes once died on a broken pipe. A caller batching writes adds objects
/// until either bound is reached.
///
/// Set to `MAX_PADDED_OBJECT_SIZE` so that a batch is never larger than the
/// single largest object the server must already accept, which is the one body
/// size `the_object_body_limit_covers_a_maximum_object` pins down. A batch whose
/// first object is bigger than this is still sent: one object has to go
/// somewhere, and that single write is within the limit by the same argument.
pub const MAX_BATCH_BYTES: usize = MAX_PADDED_OBJECT_SIZE;

/// One object inside a batch write.
///
/// The same fields `PutObjectRequest` carries per object, without the manifest:
/// a batch signs one manifest for the state all of them together produce.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BatchObject {
    pub id: Uuid,
    /// Revisions a batch assigns, which must run consecutively from the
    /// collection's next revision in the order the objects are sent.
    pub revision: u64,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "b64")]
    pub ciphertext: Vec<u8>,
    pub padded_size: usize,
    pub content_type: String,
    pub tombstone: bool,
}

/// Several objects written under one manifest.
///
/// A single `PutObjectRequest` costs a round trip and a manifest signature each,
/// so importing *n* objects meant *n* requests against the per-minute write cap
/// with nothing else able to write in between. This applies them in one
/// transaction under one signature instead.
///
/// It does not relax the sequence rule: the manifest still has to be the
/// collection's next one, so two devices writing at the same time still collide.
/// What it changes is how much one request can carry, which is what an import
/// needs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PutObjectsRequest {
    /// At least one and at most `MAX_BATCH_OBJECTS`, each id appearing once.
    pub objects: Vec<BatchObject>,
    /// The collection as it will stand once every object in `objects` is
    /// applied.
    pub manifest: ManifestBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PutObjectsResponse {
    /// The revision the first object in the batch took.
    pub first_revision: u64,
    /// The revision the last one took, which is the collection's latest.
    pub latest_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ChangesQuery {
    pub after: Option<u64>,
    /// Most objects to return. Clamped to `MAX_CHANGES_LIMIT`; defaults to
    /// `DEFAULT_CHANGES_LIMIT`.
    pub limit: Option<usize>,
    /// Walk the collection's current state rather than the revision log.
    ///
    /// Set after a `resync`, and kept set for the rest of that walk. A snapshot
    /// walk pages through live objects, so it completes whatever has been pruned
    /// from the log; an incremental walk needs the log and can therefore be told
    /// its watermark is too old. Tombstones are rows in the live state, so a
    /// snapshot is complete rather than merely current.
    pub snapshot: Option<bool>,
}

/// Page size for the change feed when a client does not ask for one.
pub const DEFAULT_CHANGES_LIMIT: usize = 500;
/// Largest page a client may ask for.
pub const MAX_CHANGES_LIMIT: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ObjectChange {
    pub id: Uuid,
    pub revision: u64,
    pub tombstone: bool,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "b64")]
    pub ciphertext: Vec<u8>,
    pub padded_size: usize,
    pub content_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ChangesResponse {
    pub latest_revision: u64,
    /// Bumped whenever the collection key is rotated. A client whose cached key
    /// predates this must re-fetch its wrap before it can decrypt.
    pub key_epoch: u64,
    pub objects: Vec<ObjectChange>,
    /// True when more objects remain above the highest revision in `objects`.
    /// Continue with `after` set to that revision.
    pub has_more: bool,
    /// The collection's current signed manifest, for the client to verify what
    /// it has been served against. `None` only for a collection that has never
    /// been written by a v3 client.
    pub manifest: Option<ManifestBody>,
    /// True when the server could not serve the requested `after` incrementally,
    /// because the revisions between it and now have aged out of the revision log.
    /// `objects` is then the collection's full current state, tombstones included,
    /// and the client must replace its local state with it rather than merging.
    ///
    /// A resync pages like any other answer: keep following `has_more` with
    /// `after` set to the highest revision seen, collect the whole walk, and
    /// replace local state with the result once it completes.
    ///
    /// `#[serde(default)]` so a client built before this field existed still
    /// deserializes a response carrying it.
    #[serde(default)]
    pub resync: bool,
    #[serde(default)]
    pub tombstone_floor: u64,
}

/// The requesting device's current collection-key wrap.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CollectionKeysResponse {
    pub key_epoch: u64,
    pub key_wraps: Vec<KeyWrapBody>,
}

/// One object re-encrypted under the new collection key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RotatedObject {
    pub id: Uuid,
    /// Revisions a rotation assigns, which must run consecutively from the
    /// collection's next revision in the order the objects are sent.
    pub revision: u64,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "b64")]
    pub ciphertext: Vec<u8>,
    pub padded_size: usize,
    pub content_type: String,
    pub tombstone: bool,
}

/// Replaces the collection key, re-wrapping it for everyone who keeps access and
/// re-encrypting every object under it.
///
/// Every operation that must invalidate the old key goes through this one
/// request, because they all require the same work and only a client can do it:
///
/// * revoking devices (`revoke_device_ids`), which already hold the old key;
/// * changing the recovery phrase, since a rotation always issues a new one;
/// * finishing a recovery, where the phrase that was just used — and anyone who
///   has ever seen it — must stop being able to decrypt.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RotateRequest {
    /// Must be exactly one greater than the collection's current epoch.
    pub key_epoch: u64,
    /// The devices to revoke as part of this rotation, strictly ascending. None may
    /// be the device making the request. Empty means nothing is revoked, as in a
    /// phrase or migration rotation.
    pub revoke_device_ids: Vec<Uuid>,
    /// One wrap per device that keeps access, plus `phrase`.
    pub key_wraps: Vec<KeyWrapBody>,
    /// Rotating the key invalidates the old recovery phrase, so a new one is
    /// issued as part of the same operation.
    pub phrase_recovery: PhraseRecoveryBody,
    pub objects: Vec<RotatedObject>,
    pub manifest: ManifestBody,
    pub rotation_signature: DualSignatureBody,
    /// The remaining devices and the new phrase key, at the new epoch, signed by
    /// the rotating device.
    pub roster: RosterBody,
    /// Tombstones this rotation retires, which must each be below the
    /// collection's `tombstone_floor`.
    ///
    /// Not covered by `rotation_signature` and it does not need to be: `manifest`
    /// commits to the entry set the rotation leaves behind, and the server
    /// recomputes that from its own rows afterwards. Adding an id here or taking
    /// one away changes the rows and the manifest stops matching, so the signed
    /// manifest is what pins this list.
    #[serde(default)]
    pub drop_tombstones: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RotateResponse {
    pub key_epoch: u64,
    pub latest_revision: u64,
}

pub fn valid_username(username: &str) -> bool {
    (3..=64).contains(&username.len())
        && username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// A pairing has two devices talking through the server: the joining device,
/// which shows an eight-word code, and an approving device the user types or
/// scans it into. The server sees only the code's first three words, the
/// nameplate. The other five are the password for a CPace run whose two shares
/// travel in these bodies, and the joining device's keys are bound into it, so
/// everything sealed under the run's keys proves both devices hold the same code
/// and the same keys. See `sealbook_crypto::pairing`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PairJoinRequest {
    pub username: String,
    pub device: DevicePublicKeys,
    pub enrollment_signature: DualSignatureBody,
    /// The code's first three words, hyphen-joined.
    pub nameplate: String,
    /// The CPace session id the joining device picked.
    #[serde(with = "b64")]
    pub sid: Vec<u8>,
    /// The joining device's CPace share.
    #[serde(with = "b64")]
    pub share: Vec<u8>,
}

/// The same for every username, including one with no account: nothing in it
/// depends on the account, so it cannot be used to test usernames.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PairJoinResponse {
    pub pair_id: Uuid,
}

/// A pairing as the server holds it, from either side.
///
/// `status` is `pending` until the approving device has sent its share,
/// `responded` until the joining device has answered with `hello`, `confirmed`
/// until the approval, and `ready` after it. The approving device, looking up
/// by nameplate with a session on the account, is served the joining device's
/// half; the joining device, polling by pair id, is served the approving
/// device's. Empty byte fields are absent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PairStatusResponse {
    pub pair_id: Uuid,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DevicePublicKeys>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "b64")]
    pub sid: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "b64")]
    pub joiner_share: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "b64")]
    pub approver_share: Vec<u8>,
    /// Sealed by the joining device for the approving one.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "b64")]
    pub hello: Vec<u8>,
    /// Sealed by the approving device for the joining one: the roster pin to
    /// trust from.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "b64")]
    pub sealed_pin: Vec<u8>,
}

/// The approving device's CPace share. Accepted once per pairing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PairRespondRequest {
    #[serde(with = "b64")]
    pub share: Vec<u8>,
}

/// The joining device's answer once it has the approving device's share.
/// Accepted once per pairing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PairConfirmRequest {
    #[serde(with = "b64")]
    pub hello: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PairApproveRequest {
    pub wrap: KeyWrapBody,
    pub grant: DualSignatureBody,
    /// The current roster plus the new device, signed by the approver.
    pub roster: RosterBody,
    /// The pin of `roster`, sealed for the joining device.
    #[serde(with = "b64")]
    pub sealed_pin: Vec<u8>,
}

/// Step 1 of recovery: fetch the phrase's key wrap and begin a password reset.
///
/// A recovery exists for the case where the password is what was lost, so it
/// replaces the password rather than asking for it. That needs an OPAQUE
/// registration round trip, which is what `opaque_request` starts.
///
/// Unauthenticated, like `login/challenge`, and it reveals nothing: an unknown
/// username, a `lookup_id` that does not match, or a `phrase_proof` that does
/// not verify gets a decoy wrap and a registration response of the same shape.
///
/// The registration response is evaluated under the OPRF key the existing
/// password is registered under, so it is a password-guessing oracle. Only a
/// request whose `phrase_proof` verifies is evaluated under the username;
/// anything else is evaluated under a name no account can hold.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RecoverStartRequest {
    pub username: String,
    #[serde(with = "b64")]
    pub lookup_id: Vec<u8>,
    #[serde(with = "b64")]
    pub opaque_request: Vec<u8>,
    /// The phrase's recovery key over `phrase_recovery_start_transcript`.
    pub phrase_proof: DualSignatureBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RecoverStartResponse {
    pub wrap: KeyWrapBody,
    pub recovery_id: Uuid,
    #[serde(with = "b64")]
    pub challenge: Vec<u8>,
    /// The current roster and the collection it belongs to. A recovering device
    /// checks them with the collection key the phrase wrap opens; a lookup that
    /// matched nothing is answered with a decoy, so their presence says nothing
    /// about whether the account exists. Optional for the benefit of a server
    /// that predates the decoy.
    pub roster: Option<RosterBody>,
    pub collection_id: Option<Uuid>,
    #[serde(with = "b64")]
    pub opaque_response: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RecoverFinishRequest {
    pub username: String,
    pub recovery_id: Uuid,
    #[serde(with = "b64")]
    pub challenge: Vec<u8>,
    pub phrase_proof: DualSignatureBody,
    pub device: DevicePublicKeys,
    pub enrollment_signature: DualSignatureBody,
    pub wrap: KeyWrapBody,
    /// The current roster plus the recovering device, signed by the phrase key.
    pub roster: RosterBody,
    /// The replacement password, as an OPAQUE registration upload. `phrase_proof`
    /// covers it, so it cannot be substituted in flight.
    #[serde(with = "b64")]
    pub upload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RecoverFinishResponse {
    pub account_id: Uuid,
    pub collection_id: Uuid,
}

/// A server-issued nonce for an account mutation.
///
/// Account changes are authorised by a device signature over a transcript that
/// includes this challenge, not by the age of a session. A bearer token alone is
/// no longer enough to change the password, rename the account or delete it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AccountChallengeResponse {
    pub challenge_id: Uuid,
    #[serde(with = "b64")]
    pub challenge: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ChangeUsernameRequest {
    pub new_username: String,
    #[serde(with = "b64")]
    pub upload: Vec<u8>,
    pub challenge_id: Uuid,
    #[serde(with = "b64")]
    pub challenge: Vec<u8>,
    pub signature: DualSignatureBody,
}

/// Deleting an account needs a device signature too, so that a stolen token
/// cannot destroy the vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DeleteAccountRequest {
    pub challenge_id: Uuid,
    #[serde(with = "b64")]
    pub challenge: Vec<u8>,
    pub signature: DualSignatureBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ChangePasswordRequest {
    pub password_change_id: Uuid,
    #[serde(with = "b64")]
    pub challenge: Vec<u8>,
    pub signature: DualSignatureBody,
    #[serde(with = "b64")]
    pub upload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ChangePasswordStartRequest {
    #[serde(with = "b64")]
    pub request: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ChangePasswordStartResponse {
    pub password_change_id: Uuid,
    #[serde(with = "b64")]
    pub response: Vec<u8>,
    /// Doubles as the account-operation challenge, so changing a password is
    /// still two round trips rather than three.
    #[serde(with = "b64")]
    pub challenge: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SimpleStatusResponse {
    pub status: String,
}

/// The most sessions one [`EndSessionsRequest`] may name.
pub const MAX_ENDED_SESSIONS: usize = 64;

/// A session named by the SHA-256 of its token. That can end the session but not
/// use it, so a device may keep it where the token itself must not be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SessionRef {
    #[serde(with = "b64")]
    pub token_hash: Vec<u8>,
}

/// Ends sessions without holding their tokens, for a device that signed out
/// while it was locked or offline.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EndSessionsRequest {
    pub sessions: Vec<SessionRef>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bucket_list_round_trips() {
        let buckets = [0u8, 3, 0x1f, 0xff];
        assert_eq!(bucket_query(&buckets), "00031fff");
        assert_eq!(parse_bucket_query("00031fff"), Some(buckets.to_vec()));
        // Sorted and deduplicated, so a caller's own sorted list can be compared
        // against the echo without reordering either.
        assert_eq!(
            parse_bucket_query("ff03ff00"),
            Some(vec![0u8, 3, 0xff]),
            "a bucket list must come back sorted and deduplicated"
        );
        assert_eq!(parse_bucket_query(""), Some(Vec::new()));
    }

    #[test]
    fn a_malformed_bucket_list_is_rejected() {
        // An odd number of digits would silently drop or shift a bucket.
        assert_eq!(parse_bucket_query("0"), None);
        assert_eq!(parse_bucket_query("031"), None);
        assert_eq!(parse_bucket_query("zz"), None);
        // Multi-byte characters, which are not two hex digits however they chunk.
        assert_eq!(parse_bucket_query("é"), None);
    }

    #[test]
    fn default_address_book_id_is_stable() {
        assert_eq!(
            DEFAULT_ADDRESS_BOOK_ID.to_string(),
            "00000000-0000-0000-0000-000000000001"
        );
    }

    #[test]
    fn default_notebook_id_is_stable() {
        assert_eq!(
            DEFAULT_NOTEBOOK_ID.to_string(),
            "00000000-0000-0000-0000-000000000002"
        );
    }

    #[test]
    fn default_calendar_id_is_stable() {
        assert_eq!(
            DEFAULT_CALENDAR_ID.to_string(),
            "00000000-0000-0000-0000-000000000003"
        );
    }

    #[test]
    fn account_settings_id_is_stable() {
        assert_eq!(
            ACCOUNT_SETTINGS_ID.to_string(),
            "00000000-0000-0000-0000-000000000004"
        );
    }

    #[test]
    fn default_bookmark_collection_id_is_stable() {
        assert_eq!(
            DEFAULT_BOOKMARK_COLLECTION_ID.to_string(),
            "00000000-0000-0000-0000-000000000005"
        );
    }

    #[test]
    fn the_object_ceiling_is_a_padding_bucket() {
        // `pad` only ever produces powers of two, so a bound that is not one
        // declares capacity no client can use.
        assert!(MIN_PADDED_OBJECT_SIZE.is_power_of_two());
        assert!(MAX_PADDED_OBJECT_SIZE.is_power_of_two());
    }

    #[test]
    fn the_reserved_object_ids_are_distinct() {
        let ids = [
            DEFAULT_ADDRESS_BOOK_ID,
            DEFAULT_NOTEBOOK_ID,
            DEFAULT_CALENDAR_ID,
            ACCOUNT_SETTINGS_ID,
            DEFAULT_BOOKMARK_COLLECTION_ID,
            DEFAULT_TASK_LIST_ID,
            DEFAULT_DRIVE_FOLDER_ID,
            DEFAULT_CHAT_COLLECTION_ID,
        ];
        let distinct: std::collections::BTreeSet<_> = ids.iter().collect();
        assert_eq!(distinct.len(), ids.len());
        assert_eq!(
            DEFAULT_TASK_LIST_ID.to_string(),
            "00000000-0000-0000-0000-000000000006"
        );
    }

    #[test]
    fn the_content_types_are_distinct() {
        let types = [
            JSCONTACT_CONTENT_TYPE,
            ADDRESS_BOOK_CONTENT_TYPE,
            CALENDAR_EVENT_CONTENT_TYPE,
            CALENDAR_CONTENT_TYPE,
            NOTE_CONTENT_TYPE,
            NOTEBOOK_CONTENT_TYPE,
            BOOKMARK_CONTENT_TYPE,
            BOOKMARK_COLLECTION_CONTENT_TYPE,
            TASK_CONTENT_TYPE,
            TASK_LIST_CONTENT_TYPE,
            DEVICE_LABEL_CONTENT_TYPE,
            DRIVE_FOLDER_CONTENT_TYPE,
            DRIVE_FILE_CONTENT_TYPE,
            CHAT_CONVERSATION_CONTENT_TYPE,
            CHAT_PART_CONTENT_TYPE,
            CHAT_COLLECTION_CONTENT_TYPE,
        ];
        let distinct: std::collections::BTreeSet<_> = types.iter().collect();
        assert_eq!(distinct.len(), types.len());
        assert_eq!(TASK_CONTENT_TYPE, "application/sealbook.task+json");
        assert_eq!(
            TASK_LIST_CONTENT_TYPE,
            "application/sealbook.task-list+json"
        );
    }
}
