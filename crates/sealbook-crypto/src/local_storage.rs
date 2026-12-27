use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use p256::elliptic_curve::hash2curve::{ExpandMsgXmd, GroupDigest};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::NistP256;
use rand::RngCore;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;

pub const LOCAL_STORAGE_KEY_LEN: usize = 32;

/// Current key-stretching suite for what a host keeps at rest under the
/// password (the device record, the offline copy, the attachment cache). The
/// cost is part of the name so a record made under an older suite stays
/// readable after the default is raised.
pub const LOCAL_STORAGE_KDF: &str = "argon2id-m65536-t3-p1";

/// Suites this build will derive for. Add to this list when raising the
/// default; never remove an entry while records using it may still exist.
pub const SUPPORTED_LOCAL_STORAGE_KDFS: &[&str] = &[LOCAL_STORAGE_KDF];

const HKDF_INFO: &[u8] = b"sealbook-local-storage-v1";

const HARDWARE_SUFFIX: &str = "+p256-hw";

/// As [`LOCAL_STORAGE_KDF`], and every guess at the password also needs an answer
/// from a P-256 key that cannot leave the device's security chip.
pub const LOCAL_STORAGE_HARDWARE_KDF: &str = "argon2id-m65536-t3-p1+p256-hw";

/// An uncompressed SEC1 point.
pub const HARDWARE_POINT_LEN: usize = 65;
/// The x coordinate that a P-256 key agreement gives.
pub const HARDWARE_SECRET_LEN: usize = 32;

const HARDWARE_HKDF_INFO: &[u8] = b"sealbook-local-storage-p256-hw-v1";
const HARDWARE_POINT_DST: &[u8] = b"sealbook-local-storage-p256-hw-v1_P256_XMD:SHA-256_SSWU_RO_";

fn params_from_suite(name: &str) -> Result<Params, CryptoError> {
    if !SUPPORTED_LOCAL_STORAGE_KDFS.contains(&name) {
        return Err(CryptoError::Kdf);
    }
    let mut parts = name
        .strip_prefix("argon2id-")
        .ok_or(CryptoError::Kdf)?
        .split('-');
    let m_cost = parse_cost(parts.next(), 'm')?;
    let t_cost = parse_cost(parts.next(), 't')?;
    let p_cost = parse_cost(parts.next(), 'p')?;
    if parts.next().is_some() {
        return Err(CryptoError::Kdf);
    }
    Params::new(m_cost, t_cost, p_cost, Some(LOCAL_STORAGE_KEY_LEN)).map_err(|_| CryptoError::Kdf)
}

fn parse_cost(part: Option<&str>, prefix: char) -> Result<u32, CryptoError> {
    part.and_then(|value| value.strip_prefix(prefix))
        .and_then(|value| value.parse().ok())
        .ok_or(CryptoError::Kdf)
}

/// The AES-256 key a host seals its at-rest records under. Argon2id makes a
/// stolen record expensive to guess against, and the HKDF step separates this
/// key from any other key stretched from the same password the same way.
pub fn local_storage_key(
    password: &[u8],
    salt: &[u8],
    suite: &str,
) -> Result<[u8; LOCAL_STORAGE_KEY_LEN], CryptoError> {
    let stretched = stretch(password, salt, suite)?;
    let mut key = [0u8; LOCAL_STORAGE_KEY_LEN];
    Hkdf::<Sha256>::new(None, stretched.as_slice())
        .expand(HKDF_INFO, &mut key)
        .map_err(|_| CryptoError::Hkdf)?;
    Ok(key)
}

fn stretch(
    password: &[u8],
    salt: &[u8],
    suite: &str,
) -> Result<Zeroizing<[u8; LOCAL_STORAGE_KEY_LEN]>, CryptoError> {
    let argon = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        params_from_suite(suite)?,
    );
    let mut stretched = Zeroizing::new([0u8; LOCAL_STORAGE_KEY_LEN]);
    argon
        .hash_password_into(password, salt, stretched.as_mut_slice())
        .map_err(|_| CryptoError::Kdf)?;
    Ok(stretched)
}

/// Whether records under `suite` need [`HardwareStretch`] and not
/// [`local_storage_key`], which refuses them.
pub fn needs_hardware(suite: &str) -> bool {
    suite.ends_with(HARDWARE_SUFFIX)
}

/// The storage key of a hardware suite, half made: the password is stretched and
/// the chip has yet to answer.
///
/// The chip does a key agreement with [`Self::point`]. That point is hashed to the
/// curve (RFC 9380), so nobody knows its discrete logarithm and the chip's public
/// key is no help in working out the answer. Multiplying the base point by a number
/// made from the password would let anyone work it out from that public key.
pub struct HardwareStretch {
    stretched: Zeroizing<[u8; LOCAL_STORAGE_KEY_LEN]>,
}

impl HardwareStretch {
    pub fn new(password: &[u8], salt: &[u8], suite: &str) -> Result<Self, CryptoError> {
        let argon = suite
            .strip_suffix(HARDWARE_SUFFIX)
            .ok_or(CryptoError::Kdf)?;
        Ok(Self {
            stretched: stretch(password, salt, argon)?,
        })
    }

    /// Give this to nothing but the chip: it lets a guess be checked without one.
    pub fn point(&self) -> Result<Zeroizing<[u8; HARDWARE_POINT_LEN]>, CryptoError> {
        hash_to_point(self.stretched.as_slice(), HARDWARE_POINT_DST)
    }

    /// `secret` is the chip's answer for [`Self::point`].
    pub fn finish(
        self,
        secret: &[u8; HARDWARE_SECRET_LEN],
    ) -> Result<[u8; LOCAL_STORAGE_KEY_LEN], CryptoError> {
        let mut input = Zeroizing::new([0u8; LOCAL_STORAGE_KEY_LEN + HARDWARE_SECRET_LEN]);
        input[..LOCAL_STORAGE_KEY_LEN].copy_from_slice(self.stretched.as_slice());
        input[LOCAL_STORAGE_KEY_LEN..].copy_from_slice(secret);
        let mut key = [0u8; LOCAL_STORAGE_KEY_LEN];
        Hkdf::<Sha256>::new(None, input.as_slice())
            .expand(HARDWARE_HKDF_INFO, &mut key)
            .map_err(|_| CryptoError::Hkdf)?;
        Ok(key)
    }
}

fn hash_to_point(
    message: &[u8],
    dst: &[u8],
) -> Result<Zeroizing<[u8; HARDWARE_POINT_LEN]>, CryptoError> {
    let point = NistP256::hash_from_bytes::<ExpandMsgXmd<Sha256>>(&[message], &[dst])
        .map_err(|_| CryptoError::Kdf)?;
    let encoded = point.to_affine().to_encoded_point(false);
    let mut out = Zeroizing::new([0u8; HARDWARE_POINT_LEN]);
    // The identity is the one point with a shorter encoding.
    if encoded.len() != out.len() {
        return Err(CryptoError::Kdf);
    }
    out.copy_from_slice(encoded.as_bytes());
    Ok(out)
}

const RECORD_VERSION: u8 = 1;
const RECORD_SALT_LEN: usize = 16;
const RECORD_NONCE_LEN: usize = 24;
const RECORD_HEADER_LEN: usize = 1 + RECORD_SALT_LEN + RECORD_NONCE_LEN;
const RECORD_INFO: &[u8] = b"sealbook-local-record-v1";

fn record_cipher(
    key: &[u8; LOCAL_STORAGE_KEY_LEN],
    salt: &[u8],
    name: &str,
) -> Result<XChaCha20Poly1305, CryptoError> {
    let mut info = RECORD_INFO.to_vec();
    info.extend_from_slice(name.as_bytes());
    let mut subkey = [0u8; LOCAL_STORAGE_KEY_LEN];
    Hkdf::<Sha256>::new(Some(salt), key)
        .expand(&info, &mut subkey)
        .map_err(|_| CryptoError::Hkdf)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&subkey));
    subkey.zeroize();
    Ok(cipher)
}

/// The additional data a record is bound to: its name, then what the caller says
/// places it, so one file cannot be swapped for another or moved to another
/// account.
fn record_aad(name: &str, context: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(name.len() + context.len() + 8);
    aad.extend_from_slice(&(name.len() as u32).to_be_bytes());
    aad.extend_from_slice(name.as_bytes());
    aad.extend_from_slice(&(context.len() as u32).to_be_bytes());
    aad.extend_from_slice(context);
    aad
}

/// Seals one at-rest record under `key` (from [`local_storage_key`]).
///
/// Each record draws its own salt, from which an HKDF subkey is made together
/// with `name`, so no two records share a key or a nonce space. `context` is
/// authenticated but not stored: pass the same bytes to [`local_open`].
pub fn local_seal(
    key: &[u8; LOCAL_STORAGE_KEY_LEN],
    name: &str,
    context: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut salt = [0u8; RECORD_SALT_LEN];
    let mut nonce = [0u8; RECORD_NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);
    let cipher = record_cipher(key, &salt, name)?;
    let aad = record_aad(name, context);
    let sealed = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AeadEncrypt)?;
    let mut out = Vec::with_capacity(RECORD_HEADER_LEN + sealed.len());
    out.push(RECORD_VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Opens what [`local_seal`] wrote. A wrong key, a different `name` or
/// `context`, or any change to the bytes is [`CryptoError::AeadDecrypt`].
pub fn local_open(
    key: &[u8; LOCAL_STORAGE_KEY_LEN],
    name: &str,
    context: &[u8],
    record: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if record.len() < RECORD_HEADER_LEN + 16 || record[0] != RECORD_VERSION {
        return Err(CryptoError::AeadDecrypt);
    }
    let salt = &record[1..1 + RECORD_SALT_LEN];
    let nonce = &record[1 + RECORD_SALT_LEN..RECORD_HEADER_LEN];
    let cipher = record_cipher(key, salt, name)?;
    let aad = record_aad(name, context);
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &record[RECORD_HEADER_LEN..],
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AeadDecrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT: [u8; 16] = [7; 16];

    #[test]
    fn the_same_inputs_give_the_same_key() {
        let a = local_storage_key(b"correct horse", &SALT, LOCAL_STORAGE_KDF).unwrap();
        let b = local_storage_key(b"correct horse", &SALT, LOCAL_STORAGE_KDF).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn a_different_password_or_salt_gives_another_key() {
        let base = local_storage_key(b"correct horse", &SALT, LOCAL_STORAGE_KDF).unwrap();
        assert_ne!(
            base,
            local_storage_key(b"correct horsf", &SALT, LOCAL_STORAGE_KDF).unwrap()
        );
        assert_ne!(
            base,
            local_storage_key(b"correct horse", &[8; 16], LOCAL_STORAGE_KDF).unwrap()
        );
    }

    #[test]
    fn it_is_not_the_raw_argon2id_output() {
        // Same password, salt and Argon2id cost: only the HKDF step keeps this key
        // apart from the bare stretch, which a caller could derive for something
        // else.
        let local = local_storage_key(b"correct horse", &SALT, LOCAL_STORAGE_KDF).unwrap();
        let stretched = {
            let mut out = [0u8; LOCAL_STORAGE_KEY_LEN];
            let params = Params::new(65536, 3, 1, Some(LOCAL_STORAGE_KEY_LEN)).unwrap();
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(b"correct horse", &SALT, &mut out)
                .unwrap();
            out
        };
        assert_ne!(local, stretched);
    }

    #[test]
    fn an_unlisted_suite_is_refused() {
        for suite in [
            "",
            "argon2id",
            "argon2id-m8-t1-p1",
            "argon2id-m65536-t3-p1-extra",
            "pbkdf2-sha256-600000",
        ] {
            assert!(local_storage_key(b"pw", &SALT, suite).is_err(), "{suite}");
        }
    }

    /// RFC 9380, appendix J.1.1.
    #[test]
    fn hashing_to_the_curve_matches_the_standard() {
        let dst = b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_";
        for (message, x, y) in [
            (
                "",
                "2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4",
                "8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415",
            ),
            (
                "abc",
                "0bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f",
                "5c41b3d0731a27a7b14bc0bf0ccded2d8751f83493404c84a88e71ffd424212e",
            ),
        ] {
            let point = hash_to_point(message.as_bytes(), dst).unwrap();
            assert_eq!(hex::encode(point.as_slice()), format!("04{x}{y}"));
        }
    }

    fn hardware(password: &[u8], salt: &[u8]) -> HardwareStretch {
        HardwareStretch::new(password, salt, LOCAL_STORAGE_HARDWARE_KDF).unwrap()
    }

    #[test]
    fn a_hardware_key_depends_on_the_password_the_salt_and_the_chip() {
        let point = |password, salt| *hardware(password, salt).point().unwrap();
        assert_eq!(point(b"pw", &SALT), point(b"pw", &SALT));
        assert_ne!(point(b"pw", &SALT), point(b"pX", &SALT));
        assert_ne!(point(b"pw", &SALT), point(b"pw", &[8; 16]));

        let key = |password, secret| hardware(password, &SALT).finish(&[secret; 32]).unwrap();
        assert_eq!(key(b"pw", 1), key(b"pw", 1));
        assert_ne!(key(b"pw", 1), key(b"pw", 2));
        assert_ne!(key(b"pw", 1), key(b"pX", 1));
        assert_ne!(
            key(b"pw", 1),
            local_storage_key(b"pw", &SALT, LOCAL_STORAGE_KDF).unwrap()
        );
    }

    /// Records depend on these bytes: a change here locks people out.
    #[test]
    fn the_hardware_derivation_has_not_moved() {
        assert_eq!(
            hex::encode(
                hardware(b"correct horse", &SALT)
                    .point()
                    .unwrap()
                    .as_slice()
            ),
            "040fbe893b259b40ec80669f2a2c0b3e0ccc00689ec916d0bd5fb6d62f2563a5d69144671c653a1669dbbed2aaa209478504e84f1b4ba356a0afdc3ea9f66c5416"
        );
        assert_eq!(
            hex::encode(hardware(b"correct horse", &SALT).finish(&[9; 32]).unwrap()),
            "8f8183c5ee3a735377b897c0c3c20d0ac965df961f908488a2321f528ce1954e"
        );
    }

    #[test]
    fn neither_derivation_takes_the_other_ones_suite() {
        assert!(needs_hardware(LOCAL_STORAGE_HARDWARE_KDF));
        assert!(!needs_hardware(LOCAL_STORAGE_KDF));
        assert!(local_storage_key(b"pw", &SALT, LOCAL_STORAGE_HARDWARE_KDF).is_err());
        for suite in [LOCAL_STORAGE_KDF, "argon2id-m8-t1-p1+p256-hw", "+p256-hw"] {
            assert!(
                HardwareStretch::new(b"pw", &SALT, suite).is_err(),
                "{suite}"
            );
        }
    }

    #[test]
    fn a_sealed_record_opens_with_the_same_key_name_and_context() {
        let key = [3u8; LOCAL_STORAGE_KEY_LEN];
        let sealed = local_seal(&key, "vault", b"acct", b"hello").unwrap();
        assert_eq!(
            local_open(&key, "vault", b"acct", &sealed).unwrap(),
            b"hello"
        );
        let again = local_seal(&key, "vault", b"acct", b"hello").unwrap();
        assert_ne!(sealed, again, "each record draws its own salt and nonce");
    }

    #[test]
    fn a_record_is_refused_under_another_key_name_context_or_after_a_change() {
        let key = [3u8; LOCAL_STORAGE_KEY_LEN];
        let sealed = local_seal(&key, "vault", b"acct", b"hello").unwrap();
        assert!(local_open(&[4u8; LOCAL_STORAGE_KEY_LEN], "vault", b"acct", &sealed).is_err());
        assert!(local_open(&key, "outbox", b"acct", &sealed).is_err());
        assert!(local_open(&key, "vault", b"other", &sealed).is_err());
        let mut flipped = sealed.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(local_open(&key, "vault", b"acct", &flipped).is_err());
        assert!(local_open(&key, "vault", b"acct", &sealed[..10]).is_err());
    }

    #[test]
    fn an_empty_record_round_trips() {
        let key = [3u8; LOCAL_STORAGE_KEY_LEN];
        let sealed = local_seal(&key, "n", b"", b"").unwrap();
        assert!(local_open(&key, "n", b"", &sealed).unwrap().is_empty());
    }
}
