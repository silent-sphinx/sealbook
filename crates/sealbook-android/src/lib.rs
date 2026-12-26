use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sealbook_client::memory::WipeOnFree;
use sealbook_crypto::{
    content_digest, decrypt_object, encrypt_object, key_rotation_transcript, key_wraps_digest,
    manifest_digest, object_aad, rotated_objects_digest, rotation_phrase_payload, sign,
    unwrap_for_device, wrap_for_device, CollectionKey, DeviceHpkePublic, DeviceHpkeSecret,
    DeviceHpkeWrap, DeviceSigningSecrets, EncryptedObject, ManifestDigestEntry, ObjectDigestEntry,
    WrapBinding, WrapDigestEntry, WrapForm, XWING_CIPHERSUITE,
};
use sealbook_protocol::envelope::{open_envelope, seal_envelope, Unsealed};
use sealbook_protocol::{DevicePublicKeys, RosterBody, RosterSignerBody, SEALED_CONTENT_TYPE};
use uuid::Uuid;

#[global_allocator]
static ALLOCATOR: WipeOnFree = WipeOnFree(std::alloc::System);

uniffi::setup_scaffolding!();

// sealbook-core carries its own uniffi namespace. Without this the linker drops
// its scaffolding from the cdylib and bindgen emits no Kotlin for it.
sealbook_core::uniffi_reexport_scaffolding!();

/// The sealbook commit this library was built from, with `-dirty` when the
/// tree had uncommitted changes.
#[uniffi::export]
pub fn sealbook_commit() -> String {
    env!("SEALBOOK_COMMIT").into()
}

// ── Helpers ──

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(s: &str) -> Result<Vec<u8>, CryptoError> {
    URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|e| CryptoError::General { msg: e.to_string() })
}

fn parse_uuid(s: &str) -> Result<Uuid, CryptoError> {
    Uuid::parse_str(s).map_err(|e| CryptoError::General { msg: e.to_string() })
}

fn ck_from_b64(s: &str) -> Result<CollectionKey, CryptoError> {
    let bytes = unb64(s)?;
    if bytes.len() != 32 {
        return Err(CryptoError::General {
            msg: "collection key must be 32 bytes".into(),
        });
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(CollectionKey::from_bytes(key))
}

// ── Error ──

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CryptoError {
    #[error("{msg}")]
    General { msg: String },
}

impl From<sealbook_crypto::CryptoError> for CryptoError {
    fn from(e: sealbook_crypto::CryptoError) -> Self {
        CryptoError::General { msg: e.to_string() }
    }
}

// ── OPAQUE Registration ──

// ── Enrollment ──

// ── OPAQUE Login ──

// ── Collection Key Unwrap ──

/// A collection key opened from a device wrap, and whether the wrap was the
/// unbound form, which the roster check refuses once an account has migrated.
#[derive(uniffi::Record)]
pub struct UnwrappedKey {
    pub collection_key: String,
    pub legacy_wrap: bool,
}

#[uniffi::export]
pub fn unwrap_ck(
    hpke_sk_b64: String,
    device_id: String,
    collection_id: String,
    key_epoch: u64,
    wraps_json: String,
) -> Result<UnwrappedKey, CryptoError> {
    #[derive(serde::Deserialize)]
    struct WrapIn {
        recipient_kind: String,
        recipient_id: String,
        hpke_enc: String,
        wrapped_ck: String,
    }

    let wraps: Vec<WrapIn> = serde_json::from_str(&wraps_json)
        .map_err(|e| CryptoError::General { msg: e.to_string() })?;
    let device = wraps
        .iter()
        .find(|w| w.recipient_kind == "device" && w.recipient_id == device_id)
        .ok_or_else(|| CryptoError::General {
            msg: "no collection key wrap found".into(),
        })?;
    let (key, form) = unwrap_for_device(
        &DeviceHpkeSecret::from_bytes(unb64(&hpke_sk_b64)?),
        &DeviceHpkeWrap {
            enc: unb64(&device.hpke_enc)?,
            ciphertext: unb64(&device.wrapped_ck)?,
            ciphersuite: XWING_CIPHERSUITE,
        },
        &WrapBinding {
            collection_id: parse_uuid(&collection_id)?,
            key_epoch,
        },
    )?;
    Ok(UnwrappedKey {
        collection_key: b64(key.as_bytes()),
        legacy_wrap: form == WrapForm::Legacy,
    })
}

// ── Encrypt / Decrypt ──

#[derive(uniffi::Record)]
pub struct EncryptedResult {
    pub nonce: String,
    pub ciphertext: String,
    pub padded_size: u64,
}

#[uniffi::export]
pub fn encrypt_contact(
    ck_b64: String,
    object_id: String,
    collection_id: String,
    plaintext: String,
) -> Result<EncryptedResult, CryptoError> {
    let oid = parse_uuid(&object_id)?;
    let cid = parse_uuid(&collection_id)?;
    let aad = object_aad(oid.as_bytes(), cid.as_bytes());
    let enc = encrypt_object(&ck_from_b64(&ck_b64)?, plaintext.as_bytes(), &aad)?;
    Ok(EncryptedResult {
        nonce: b64(&enc.nonce),
        ciphertext: b64(&enc.ciphertext),
        padded_size: enc.padded_size as u64,
    })
}

#[uniffi::export]
pub fn decrypt_contact(
    ck_b64: String,
    object_id: String,
    collection_id: String,
    nonce_b64: String,
    ciphertext_b64: String,
    padded_size: u64,
) -> Result<String, CryptoError> {
    text(decrypt_object_bytes(
        &ck_b64,
        &object_id,
        &collection_id,
        &nonce_b64,
        &ciphertext_b64,
        padded_size,
    )?)
}

fn decrypt_object_bytes(
    ck_b64: &str,
    object_id: &str,
    collection_id: &str,
    nonce_b64: &str,
    ciphertext_b64: &str,
    padded_size: u64,
) -> Result<Vec<u8>, CryptoError> {
    let oid = parse_uuid(object_id)?;
    let cid = parse_uuid(collection_id)?;
    let nonce_bytes = unb64(nonce_b64)?;
    if nonce_bytes.len() != 24 {
        return Err(CryptoError::General {
            msg: "nonce must be 24 bytes".into(),
        });
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_bytes);
    let aad = object_aad(oid.as_bytes(), cid.as_bytes());
    Ok(decrypt_object(
        &ck_from_b64(ck_b64)?,
        &EncryptedObject {
            nonce,
            ciphertext: unb64(ciphertext_b64)?,
            padded_size: padded_size as usize,
        },
        &aad,
    )?)
}

/// What `content_type` every object must be `PUT` under. The real type goes in
/// the envelope instead, so the server is told the same thing about all of them.
#[uniffi::export]
pub fn sealed_content_type() -> String {
    SEALED_CONTENT_TYPE.to_string()
}

#[derive(uniffi::Record)]
pub struct OpenedObject {
    /// Authenticated by the AEAD along with the payload, so it is the type a
    /// caller parses by rather than the label the server serves.
    pub content_type: String,
    pub tombstone: bool,
    pub payload: String,
}

/// Seals `payload` under `content_type` and encrypts the envelope.
///
/// Callers use this rather than `encrypt_contact` plus an envelope of their own:
/// one implementation of the format, shared with the Rust client.
#[uniffi::export]
pub fn seal_object(
    ck_b64: String,
    object_id: String,
    collection_id: String,
    content_type: String,
    payload: String,
) -> Result<EncryptedResult, CryptoError> {
    let oid = parse_uuid(&object_id)?;
    let cid = parse_uuid(&collection_id)?;
    let aad = object_aad(oid.as_bytes(), cid.as_bytes());
    let plain = seal_envelope(&content_type, payload.as_bytes());
    let enc = encrypt_object(&ck_from_b64(&ck_b64)?, &plain, &aad)?;
    Ok(EncryptedResult {
        nonce: b64(&enc.nonce),
        ciphertext: b64(&enc.ciphertext),
        padded_size: enc.padded_size as u64,
    })
}

/// Decrypts an object and opens its envelope.
#[uniffi::export]
pub fn open_object(
    ck_b64: String,
    object_id: String,
    collection_id: String,
    nonce_b64: String,
    ciphertext_b64: String,
    padded_size: u64,
) -> Result<OpenedObject, CryptoError> {
    let plain = decrypt_object_bytes(
        &ck_b64,
        &object_id,
        &collection_id,
        &nonce_b64,
        &ciphertext_b64,
        padded_size,
    )?;
    match open_envelope(&plain) {
        Unsealed::Envelope {
            content_type,
            tombstone,
            payload,
        } => Ok(OpenedObject {
            content_type,
            tombstone,
            payload: text(payload)?,
        }),
        Unsealed::Unreadable => Err(CryptoError::General {
            msg: "object has an envelope this build cannot read".into(),
        }),
    }
}

fn text(bytes: Vec<u8>) -> Result<String, CryptoError> {
    String::from_utf8(bytes).map_err(|_| CryptoError::General {
        msg: "object payload is not valid UTF-8".into(),
    })
}

// ── Device Creation ──

// ── Collection Key Wrapping ──

#[derive(uniffi::Record)]
pub struct WrapResult {
    pub enc: String,
    pub wrapped_ck: String,
    pub ciphersuite: String,
}

#[uniffi::export]
pub fn wrap_ck_for_device(
    ck_b64: String,
    hpke_pk_b64: String,
    collection_id: String,
    key_epoch: u64,
) -> Result<WrapResult, CryptoError> {
    let wrap = wrap_for_device(
        &DeviceHpkePublic(unb64(&hpke_pk_b64)?),
        &ck_from_b64(&ck_b64)?,
        &WrapBinding {
            collection_id: parse_uuid(&collection_id)?,
            key_epoch,
        },
    )?;
    Ok(WrapResult {
        enc: b64(&wrap.enc),
        wrapped_ck: b64(&wrap.ciphertext),
        ciphersuite: XWING_CIPHERSUITE.to_string(),
    })
}

// ── Phrase Recovery ──

// ── Pair Grant Signing ──

#[derive(uniffi::Record)]
pub struct DualSigResult {
    pub mldsa: String,
    pub ed25519: String,
}

// ── Utility ──

/// A fresh random collection key, for rotating the vault on device revocation.
#[uniffi::export]
pub fn new_collection_key() -> String {
    b64(CollectionKey::generate().as_bytes())
}

#[uniffi::export]
pub fn new_uuid() -> String {
    Uuid::new_v4().to_string()
}

// ── Collection Key Rotation ──

#[derive(uniffi::Record)]
pub struct RotationWrap {
    pub recipient_kind: String,
    pub recipient_id: String,
    pub hpke_enc: String,
    pub wrapped_ck: String,
    pub ciphersuite: String,
}

#[derive(uniffi::Record)]
pub struct RotationObject {
    pub id: String,
    pub revision: u64,
    pub nonce: String,
    pub ciphertext: String,
    pub padded_size: u64,
    pub content_type: String,
    pub tombstone: bool,
}

/// The phrase record a rotation installs, as the signature covers it. The three
/// byte fields are base64url.
#[derive(uniffi::Record)]
pub struct RotationRecovery {
    pub phrase_mldsa_pk: String,
    pub phrase_ed25519_pk: String,
    pub phrase_lookup_id: String,
    pub phrase_scheme: String,
}

/// Signs a collection-key rotation.
///
/// The canonical, length-prefixed digests are computed here rather than on the
/// Kotlin side, so the caller cannot get the framing wrong. Both lists must be
/// in the exact order they will be sent to the server.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn rotation_sign(
    mldsa_seed_b64: String,
    ed25519_sk_b64: String,
    collection_id: String,
    // Empty to rotate without revoking a device, which is how a phrase change and
    // a migration rotate. Strictly ascending, as the transcript covers them in order.
    revoked_device_ids: Vec<String>,
    key_epoch: u64,
    wraps: Vec<RotationWrap>,
    objects: Vec<RotationObject>,
    manifest_digest_b64: String,
    // The phrase record this rotation installs. Signed so that a modified request
    // body cannot swap in recovery material the account holder never produced.
    recovery: RotationRecovery,
) -> Result<DualSigResult, CryptoError> {
    let wrap_bytes = wraps
        .iter()
        .map(|wrap| Ok((unb64(&wrap.hpke_enc)?, unb64(&wrap.wrapped_ck)?)))
        .collect::<Result<Vec<_>, CryptoError>>()?;
    let wrap_entries: Vec<WrapDigestEntry<'_>> = wraps
        .iter()
        .zip(wrap_bytes.iter())
        .map(|(wrap, (enc, ct))| WrapDigestEntry {
            recipient_kind: &wrap.recipient_kind,
            recipient_id: &wrap.recipient_id,
            hpke_enc: enc,
            wrapped_ck: ct,
            ciphersuite: &wrap.ciphersuite,
        })
        .collect();

    let object_bytes = objects
        .iter()
        .map(|object| {
            Ok((
                parse_uuid(&object.id)?,
                unb64(&object.nonce)?,
                unb64(&object.ciphertext)?,
            ))
        })
        .collect::<Result<Vec<_>, CryptoError>>()?;
    let object_entries: Vec<ObjectDigestEntry<'_>> = objects
        .iter()
        .zip(object_bytes.iter())
        .map(|(object, (id, nonce, ciphertext))| ObjectDigestEntry {
            id: *id,
            revision: object.revision,
            nonce,
            ciphertext,
            padded_size: object.padded_size,
            content_type: &object.content_type,
            tombstone: object.tombstone,
        })
        .collect();

    let revoked = revoked_device_ids
        .iter()
        .map(|id| parse_uuid(id))
        .collect::<Result<Vec<_>, CryptoError>>()?;
    let transcript = key_rotation_transcript(
        parse_uuid(&collection_id)?,
        &revoked,
        key_epoch,
        &key_wraps_digest(&wrap_entries),
        &rotated_objects_digest(&object_entries),
        &digest32(&manifest_digest_b64)?,
        &rotation_phrase_payload(
            &unb64(&recovery.phrase_mldsa_pk)?,
            &unb64(&recovery.phrase_ed25519_pk)?,
            &unb64(&recovery.phrase_lookup_id)?,
            &recovery.phrase_scheme,
        ),
    );
    let secrets = DeviceSigningSecrets {
        mldsa_seed: unb64(&mldsa_seed_b64)?,
        ed25519_sk: unb64(&ed25519_sk_b64)?,
    };
    let sig = sign(&secrets, &transcript)?;
    Ok(DualSigResult {
        mldsa: b64(&sig.mldsa),
        ed25519: b64(&sig.ed25519),
    })
}

// ── Signed manifest ──
//
// The same Rust every other client calls, so all compute the same digests and
// signatures.

fn digest32(b64_value: &str) -> Result<[u8; 32], CryptoError> {
    let bytes = unb64(b64_value)?;
    if bytes.len() != 32 {
        return Err(CryptoError::General {
            msg: "digest must be 32 bytes".into(),
        });
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[derive(uniffi::Record)]
pub struct ManifestEntryIn {
    pub id: String,
    pub revision: u64,
    pub tombstone: bool,
    pub content_digest: String,
}

fn manifest_entries(entries: &[ManifestEntryIn]) -> Result<Vec<ManifestDigestEntry>, CryptoError> {
    entries
        .iter()
        .map(|entry| {
            Ok(ManifestDigestEntry {
                id: parse_uuid(&entry.id)?,
                revision: entry.revision,
                tombstone: entry.tombstone,
                content_digest: digest32(&entry.content_digest)?,
            })
        })
        .collect()
}

/// `SHA-256(nonce || ciphertext)`, the per-object commitment inside a manifest.
#[uniffi::export]
pub fn object_content_digest(
    nonce_b64: String,
    ciphertext_b64: String,
) -> Result<String, CryptoError> {
    Ok(b64(&content_digest(
        &unb64(&nonce_b64)?,
        &unb64(&ciphertext_b64)?,
    )))
}

/// Digest of a whole collection, for a manifest.
#[uniffi::export]
pub fn manifest_digest_of(entries: Vec<ManifestEntryIn>) -> Result<String, CryptoError> {
    Ok(b64(&manifest_digest(&manifest_entries(&entries)?)))
}

// ── Device roster ──

fn roster_err(e: impl std::fmt::Display) -> CryptoError {
    CryptoError::General { msg: e.to_string() }
}

fn devices_from(devices_json: &str) -> Result<Vec<DevicePublicKeys>, CryptoError> {
    serde_json::from_str(devices_json).map_err(roster_err)
}

/// Signs a device roster with this device's keys and MACs it under the
/// collection key. `devices_json` is the full device list in wire format; the
/// result is the roster JSON to send with a registration, approval or rotation.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn roster_seal_device(
    collection_id: String,
    roster_seq: u64,
    key_epoch: u64,
    devices_json: String,
    phrase_mldsa_pk_b64: String,
    phrase_ed25519_pk_b64: String,
    signer_device_id: String,
    mldsa_seed_b64: String,
    ed25519_sk_b64: String,
    ck_b64: String,
) -> Result<String, CryptoError> {
    let roster = RosterBody::seal(
        parse_uuid(&collection_id)?,
        roster_seq,
        key_epoch,
        devices_from(&devices_json)?,
        unb64(&phrase_mldsa_pk_b64)?,
        unb64(&phrase_ed25519_pk_b64)?,
        RosterSignerBody::Device {
            device_id: parse_uuid(&signer_device_id)?,
        },
        &DeviceSigningSecrets {
            mldsa_seed: unb64(&mldsa_seed_b64)?,
            ed25519_sk: unb64(&ed25519_sk_b64)?,
        },
        &ck_from_b64(&ck_b64)?,
    )?;
    serde_json::to_string(&roster).map_err(roster_err)
}

// ── HTTP transport ──
//
// Sealbook servers negotiate TLS 1.3 with X25519MLKEM768 and refuse every other
// key exchange. Android's platform TLS does not offer that group, so a request
// made through the platform stack is rejected at the ClientHello and the app
// cannot reach a server at all. Routing requests through rustls here means the
// app speaks the same TLS as every other client, built from the same Rust and
// the same policy, rather than depending on what a given device happens to
// support.
//
// Deliberately a transport and nothing more: status and body come back exactly
// as the server sent them, and the Kotlin above keeps its own idea of what an
// error means. Anything richer would be a second implementation of the protocol
// living alongside the one the app already has.

use std::sync::Arc;

use sealbook_client::{
    certificate_from_pem, pq_tls_config_noting_public, PublicCertificates, TrustAnchors,
};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum HttpError {
    /// The request never completed: DNS, connection, timeout, or a handshake the
    /// server refused. A failed PQ handshake arrives here.
    #[error("{msg}")]
    Transport { msg: String },
    /// The client could not be built, so no request was attempted.
    #[error("{msg}")]
    Tls { msg: String },
}

/// What the server answered, whatever the status.
///
/// A 4xx or 5xx is a response, not an error: the caller parses the body for the
/// server's own message and decides what it means. Only a request that never got
/// an answer is an `Err`.
#[derive(uniffi::Record)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// One request or response header, for [`HttpClient::request_bytes`].
#[derive(uniffi::Record)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

/// As [`HttpResponse`], with the body as bytes and the one header asked for.
#[derive(uniffi::Record)]
pub struct HttpBytesResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub header: Option<String>,
}

/// The certificate a response arrived over.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct ServerCertificate {
    /// SHA-256, formatted as the server logs it.
    pub fingerprint: String,
    /// Whether it chains to a public root or the device's system store, as
    /// opposed to a certificate the user chose or the debug build's own. A
    /// publicly trusted certificate is left to the CA system: pinning its leaf
    /// would refuse the server at every renewal.
    pub publicly_trusted: bool,
}

#[derive(uniffi::Object)]
pub struct HttpClient {
    inner: reqwest::blocking::Client,
    /// The certificate on the last completed request.
    last_certificate: std::sync::Mutex<Option<ServerCertificate>>,
    public: Arc<PublicCertificates>,
}

impl HttpClient {
    fn note_certificate(&self, response: &reqwest::blocking::Response) {
        let seen = response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|info| info.peer_certificate())
            .map(|der| ServerCertificate {
                fingerprint: certificate_fingerprint(der),
                publicly_trusted: self.public.contains(der),
            });
        if let Some(seen) = seen {
            if let Ok(mut slot) = self.last_certificate.lock() {
                *slot = Some(seen);
            }
        }
    }
}

/// The certificate's SHA-256 fingerprint, formatted as the server logs it
/// (upper-case hex pairs joined by colons) so the two can be compared by eye.
fn certificate_fingerprint(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[uniffi::export]
impl HttpClient {
    /// The certificate seen on the last request, or `None` before any.
    ///
    /// Read right after the pre-auth profile fetch: the app compares it to what
    /// it trusts for this server and stops before sending a credential, as the
    /// native client does over its own transport.
    pub fn server_certificate(&self) -> Option<ServerCertificate> {
        self.last_certificate
            .lock()
            .ok()
            .and_then(|slot| slot.clone())
    }

    /// Trusts only `chosen_roots`, the DER of the certificates the user chose
    /// for the server, when there are any. Otherwise trusts the public roots,
    /// plus `extra_trust_pem` (a development server's certificate, debug builds
    /// only) and `platform_roots`, the DER certificates of the device's own
    /// trust store. Only the public and platform roots make a certificate count
    /// as publicly trusted.
    #[uniffi::constructor]
    pub fn new(
        extra_trust_pem: Option<String>,
        platform_roots: Vec<Vec<u8>>,
        chosen_roots: Vec<Vec<u8>>,
        timeout_seconds: u32,
    ) -> Result<Arc<Self>, HttpError> {
        let trust = if chosen_roots.is_empty() {
            TrustAnchors::WebPkiPlus {
                extra: extra_trust_pem
                    .map(|pem| certificate_from_pem(&pem))
                    .transpose()
                    .map_err(|e| HttpError::Tls { msg: e.to_string() })?,
                platform: platform_roots.into_iter().map(Into::into).collect(),
            }
        } else {
            TrustAnchors::Chosen(chosen_roots.into_iter().map(Into::into).collect())
        };
        let (config, public) = pq_tls_config_noting_public(trust)
            .map_err(|e| HttpError::Tls { msg: e.to_string() })?;
        let timeout = std::time::Duration::from_secs(timeout_seconds as u64);
        let inner = reqwest::blocking::Client::builder()
            .use_preconfigured_tls(config)
            // Cleartext would undo the point of the transport, and the app's
            // network security config refused it before this existed.
            .https_only(true)
            // The API never redirects, and following one would send the request
            // to, and record the certificate of, a server the user did not name.
            .redirect(reqwest::redirect::Policy::none())
            .tls_info(true)
            .connect_timeout(timeout)
            .timeout(timeout)
            .build()
            .map_err(|e| HttpError::Tls { msg: e.to_string() })?;
        Ok(Arc::new(Self {
            inner,
            last_certificate: std::sync::Mutex::new(None),
            public,
        }))
    }

    /// One request, blocking. Callers are already on a background thread.
    pub fn request(
        &self,
        method: String,
        url: String,
        body: Option<String>,
        bearer: Option<String>,
    ) -> Result<HttpResponse, HttpError> {
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| HttpError::Transport { msg: e.to_string() })?;
        let mut req = self.inner.request(method, &url);
        if let Some(body) = body {
            req = req
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/json; charset=utf-8",
                )
                .body(body);
        }
        if let Some(token) = bearer {
            req = req.bearer_auth(token);
        }
        let response = req.send().map_err(|e| HttpError::Transport {
            msg: transport_message(&e),
        })?;
        self.note_certificate(&response);
        let status = response.status().as_u16();
        let body = response
            .text()
            .map_err(|e| HttpError::Transport { msg: e.to_string() })?;
        Ok(HttpResponse { status, body })
    }

    /// One request with a byte body, for attachment chunks and the requests
    /// core builds for them. The body is octet-stream unless `headers` says
    /// otherwise.
    ///
    /// `read_header` names the response header handed back, which is where a
    /// chunk's nonce travels.
    pub fn request_bytes(
        &self,
        method: String,
        url: String,
        body: Option<Vec<u8>>,
        headers: Vec<HttpHeader>,
        read_header: Option<String>,
        bearer: Option<String>,
    ) -> Result<HttpBytesResponse, HttpError> {
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| HttpError::Transport { msg: e.to_string() })?;
        let typed = headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("content-type"));
        let mut req = self.inner.request(method, &url);
        for header in headers {
            req = req.header(header.name, header.value);
        }
        if let Some(body) = body {
            if !typed {
                req = req.header(reqwest::header::CONTENT_TYPE, "application/octet-stream");
            }
            req = req.body(body);
        }
        if let Some(token) = bearer {
            req = req.bearer_auth(token);
        }
        let response = req.send().map_err(|e| HttpError::Transport {
            msg: transport_message(&e),
        })?;
        self.note_certificate(&response);
        let status = response.status().as_u16();
        let header = read_header.and_then(|name| {
            response
                .headers()
                .get(name.as_str())
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        });
        let body = response
            .bytes()
            .map_err(|e| HttpError::Transport { msg: e.to_string() })?
            .to_vec();
        Ok(HttpBytesResponse {
            status,
            body,
            header,
        })
    }
}

/// A message that names the cause rather than stopping at the outermost layer.
///
/// `reqwest`'s own `Display` for a failed handshake says only that a connection
/// failed, which is exactly the case where the reason — no shared key exchange —
/// is the whole diagnosis.
fn transport_message(err: &reqwest::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        parts.push(cause.to_string());
        source = cause.source();
    }
    parts.join(": ")
}

/// Severity of a server-safety finding, mirroring `sealbook_protocol::Severity`.
#[derive(uniffi::Enum)]
pub enum SafetySeverity {
    Fatal,
    Warn,
}

/// One thing wrong with a server's advertised crypto posture.
#[derive(uniffi::Record)]
pub struct SafetyFinding {
    pub field: String,
    pub severity: SafetySeverity,
    pub expected: String,
    pub reported: String,
    pub message: String,
}

/// The outcome of checking a server's `/health/crypto` profile before auth.
#[derive(uniffi::Record)]
pub struct SafetyVerdict {
    pub findings: Vec<SafetyFinding>,
    /// True when at least one finding blocks: the app must refuse and send nothing.
    pub fatal: bool,
}

/// Checks a server's advertised crypto posture before anything identifying is
/// sent. Android drives the post-quantum rustls transport above, so this is a
/// native check. `pinned_pq_required` and `pinned_device_proof` are the posture
/// this device accepted for the server before, if any; both `None` is first
/// contact.
///
/// A profile that cannot be parsed is one with every field absent, which the
/// evaluator reports as warnings rather than refusing outright.
#[uniffi::export]
pub fn server_safety_check(
    profile_json: String,
    pinned_pq_required: Option<bool>,
    pinned_device_proof: Option<bool>,
) -> SafetyVerdict {
    use sealbook_protocol::profile::{
        evaluate_crypto_profile, has_fatal, CryptoProfile, PinnedPosture, Severity,
    };

    let profile: CryptoProfile = serde_json::from_str(&profile_json).unwrap_or_default();
    let pinned =
        (pinned_pq_required.is_some() || pinned_device_proof.is_some()).then(|| PinnedPosture {
            tls_kx_pq_required: pinned_pq_required.unwrap_or(false),
            opaque_requires_device_proof: pinned_device_proof.unwrap_or(false),
        });
    let findings = evaluate_crypto_profile(&profile, pinned);
    let fatal = has_fatal(&findings);
    SafetyVerdict {
        findings: findings
            .into_iter()
            .map(|finding| SafetyFinding {
                field: finding.field,
                severity: match finding.severity {
                    Severity::Fatal => SafetySeverity::Fatal,
                    Severity::Warn => SafetySeverity::Warn,
                },
                expected: finding.expected,
                reported: finding.reported,
                message: finding.message,
            })
            .collect(),
        fatal,
    }
}

// ── Password check ──

const PASSWORD_CHECK_VERSION: u8 = 1;
const PASSWORD_CHECK_RECORD: &str = "password-check";
const PASSWORD_CHECK_PLAINTEXT: &[u8] = b"sealbook";
const PASSWORD_CHECK_SALT_LEN: usize = 16;

#[derive(serde::Serialize, serde::Deserialize)]
struct PasswordCheckRecord {
    v: u8,
    suite: String,
    salt: String,
    sealed: String,
}

/// A record that tells whether a typed password is the one this device last
/// signed in with, so the vault copy can be opened before the server answers.
///
/// Stretched with the same Argon2id suite desktop seals its records under.
/// `context` binds the record to one account and device: pass the same text to
/// [`password_check_matches`]. Slow on purpose, so call it off the main thread.
#[uniffi::export]
pub fn password_check_seal(password: String, context: String) -> Result<String, CryptoError> {
    use rand::RngCore;
    let mut salt = [0u8; PASSWORD_CHECK_SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let key = zeroize::Zeroizing::new(sealbook_crypto::local_storage_key(
        password.as_bytes(),
        &salt,
        sealbook_crypto::LOCAL_STORAGE_KDF,
    )?);
    let sealed = sealbook_crypto::local_seal(
        &key,
        PASSWORD_CHECK_RECORD,
        context.as_bytes(),
        PASSWORD_CHECK_PLAINTEXT,
    )?;
    let record = PasswordCheckRecord {
        v: PASSWORD_CHECK_VERSION,
        suite: sealbook_crypto::LOCAL_STORAGE_KDF.to_string(),
        salt: b64(&salt),
        sealed: b64(&sealed),
    };
    serde_json::to_string(&record).map_err(|e| CryptoError::General { msg: e.to_string() })
}

/// Whether `password` is the one `record` was sealed under for `context`. An
/// unreadable record or an unknown suite is no match, never an error, so the
/// caller falls back to asking the server.
#[uniffi::export]
pub fn password_check_matches(record: String, password: String, context: String) -> bool {
    let Ok(parsed) = serde_json::from_str::<PasswordCheckRecord>(&record) else {
        return false;
    };
    if parsed.v != PASSWORD_CHECK_VERSION {
        return false;
    }
    let (Ok(salt), Ok(sealed)) = (unb64(&parsed.salt), unb64(&parsed.sealed)) else {
        return false;
    };
    let Ok(key) = sealbook_crypto::local_storage_key(password.as_bytes(), &salt, &parsed.suite)
        .map(zeroize::Zeroizing::new)
    else {
        return false;
    };
    sealbook_crypto::local_open(&key, PASSWORD_CHECK_RECORD, context.as_bytes(), &sealed)
        .is_ok_and(|opened| opened == PASSWORD_CHECK_PLAINTEXT)
}

#[cfg(test)]
mod password_check_tests {
    use super::*;

    const CONTEXT: &str = "account\ndevice";

    #[test]
    fn the_password_it_was_sealed_under_matches() {
        let record = password_check_seal("correct horse".into(), CONTEXT.into()).unwrap();
        assert!(password_check_matches(
            record,
            "correct horse".into(),
            CONTEXT.into()
        ));
    }

    #[test]
    fn another_password_or_account_does_not_match() {
        let record = password_check_seal("correct horse".into(), CONTEXT.into()).unwrap();
        assert!(!password_check_matches(
            record.clone(),
            "correct horsf".into(),
            CONTEXT.into()
        ));
        assert!(!password_check_matches(
            record,
            "correct horse".into(),
            "account\nother".into()
        ));
    }

    #[test]
    fn an_unreadable_record_does_not_match() {
        assert!(!password_check_matches(
            "".into(),
            "pw".into(),
            CONTEXT.into()
        ));
        assert!(!password_check_matches(
            r#"{"v":1,"suite":"argon2id-m8-t1-p1","salt":"AAAA","sealed":"AAAA"}"#.into(),
            "pw".into(),
            CONTEXT.into(),
        ));
    }
}

#[cfg(test)]
mod safety_tests {
    use super::*;

    #[test]
    fn a_fingerprint_is_colon_separated_upper_case_hex() {
        let fingerprint = certificate_fingerprint(b"cert");
        assert_eq!(fingerprint.len(), 32 * 3 - 1);
        assert!(fingerprint.split(':').all(|pair| pair.len() == 2
            && pair
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())));
    }

    #[test]
    fn an_unreadable_profile_warns_and_does_not_block() {
        let verdict = server_safety_check("not json".into(), None, None);
        assert!(!verdict.fatal);
        assert!(!verdict.findings.is_empty());
    }

    #[test]
    fn a_dropped_pinned_requirement_is_fatal() {
        let profile = r#"{"protocol":"sealbook-v2","object_aead":"XChaCha20-Poly1305-256",
            "signature_algorithms":["ML-DSA-65","Ed25519"],
            "hpke_ciphersuite":"hpke-xwing-draft06-sha256-chacha20poly1305",
            "opaque_ksf":"argon2id-m65536-t3-p1","tls_kx_pq_required":true,
            "opaque_requires_device_proof":false}"#;
        assert!(!server_safety_check(profile.into(), None, None).fatal);
        assert!(server_safety_check(profile.into(), Some(true), Some(true)).fatal);
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    use rcgen::{
        BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };

    struct Authority {
        der: Vec<u8>,
        issuer: Issuer<'static, KeyPair>,
    }

    impl Authority {
        fn new() -> Self {
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let der = params.self_signed(&key).unwrap().der().to_vec();
            Self {
                der,
                issuer: Issuer::new(params, key),
            }
        }
    }

    /// A loopback server on a certificate from one authority, answering every
    /// request with `answer` and keeping the request lines it was sent.
    struct Server {
        url: String,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl Server {
        fn start(authority: &Authority, answer: String) -> Self {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let leaf = CertificateParams::new(vec!["127.0.0.1".to_string()])
                .unwrap()
                .signed_by(&key, &authority.issuer)
                .unwrap();
            let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
            let config = Arc::new(
                rustls::ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![leaf.der().clone()], key)
                    .unwrap(),
            );
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("https://{}", listener.local_addr().unwrap());
            let asked = Arc::new(Mutex::new(Vec::new()));
            let log = asked.clone();
            std::thread::spawn(move || {
                for tcp in listener.incoming() {
                    let connection = rustls::ServerConnection::new(config.clone()).unwrap();
                    let mut tls = rustls::StreamOwned::new(connection, tcp.unwrap());
                    let mut request = Vec::new();
                    let mut byte = [0u8; 1];
                    // A client that refuses the certificate leaves before asking.
                    while !request.ends_with(b"\r\n\r\n") && matches!(tls.read(&mut byte), Ok(1)) {
                        request.push(byte[0]);
                    }
                    if request.is_empty() {
                        continue;
                    }
                    let line = String::from_utf8_lossy(&request)
                        .lines()
                        .next()
                        .unwrap()
                        .to_string();
                    log.lock().unwrap().push(line);
                    let _ = tls.write_all(answer.as_bytes());
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                }
            });
            Self { url, asked }
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";

    fn get(client: &HttpClient, url: &str) -> Result<HttpResponse, HttpError> {
        client.request("GET".into(), url.into(), None, None)
    }

    fn client(platform: Vec<Vec<u8>>, chosen: Vec<Vec<u8>>) -> Arc<HttpClient> {
        HttpClient::new(None, platform, chosen, 5).unwrap()
    }

    #[test]
    fn a_chosen_authority_shuts_out_the_public_ones() {
        let (public, own) = (Authority::new(), Authority::new());
        let server = Server::start(&public, OK.into());

        let refused = get(
            &client(vec![public.der.clone()], vec![own.der.clone()]),
            &server.url,
        );

        assert!(refused
            .err()
            .expect("a public certificate was accepted in place of the chosen one")
            .to_string()
            .contains("certificate"));
        assert!(server.asked().is_empty());
    }

    #[test]
    fn a_server_on_the_chosen_authority_is_reached_and_is_not_public() {
        let (public, own) = (Authority::new(), Authority::new());
        let server = Server::start(&own, OK.into());
        let client = client(vec![public.der], vec![own.der]);

        assert_eq!(get(&client, &server.url).unwrap().body, "ok");
        assert!(!client.server_certificate().unwrap().publicly_trusted);
    }

    #[test]
    fn without_a_chosen_authority_the_public_ones_are_trusted() {
        let public = Authority::new();
        let server = Server::start(&public, OK.into());
        let client = client(vec![public.der], Vec::new());

        assert_eq!(get(&client, &server.url).unwrap().body, "ok");
        assert!(client.server_certificate().unwrap().publicly_trusted);
    }

    /// Falling back to the public roots would undo the choice without a word.
    #[test]
    fn a_chosen_certificate_that_cannot_be_used_trusts_nothing() {
        assert!(matches!(
            HttpClient::new(None, Vec::new(), vec![vec![0u8; 8]], 5),
            Err(HttpError::Tls { .. })
        ));
    }

    #[test]
    fn a_redirect_is_handed_back_and_not_followed() {
        let own = Authority::new();
        let elsewhere = Server::start(&own, OK.into());
        let server = Server::start(
            &own,
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nlocation: {}/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                elsewhere.url
            ),
        );

        let client = client(Vec::new(), vec![own.der]);
        assert_eq!(get(&client, &server.url).unwrap().status, 307);
        let chunk = client
            .request_bytes(
                "PUT".into(),
                server.url.clone(),
                Some(vec![1]),
                Vec::new(),
                None,
                Some("token".into()),
            )
            .unwrap();
        assert_eq!(chunk.status, 307);
        assert!(elsewhere.asked().is_empty());
    }
}
