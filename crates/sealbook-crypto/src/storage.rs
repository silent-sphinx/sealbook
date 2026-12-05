//! The server's at-rest layer for attachment chunk files.
//!
//! Chunks arrive already sealed by the client. This second layer exists so that
//! deleting an attachment destroys its files at once (the per-attachment
//! [`BlobKey`] goes with the database row) and so that the files on disk are
//! useless without the [`StorageKey`], which is kept outside the database.
//!
//! Only symmetric primitives with 256-bit keys are used, so nothing here adds a
//! quantum-vulnerable step.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::aead::NONCE_LEN;
use crate::error::CryptoError;

pub const STORAGE_KEY_LEN: usize = 32;
pub const BLOB_ID_LEN: usize = 16;
const TAG_LEN: usize = 16;
const BLOB_MAGIC: &[u8; 4] = b"SBB1";
/// Bytes a sealed blob file adds to its plaintext.
pub const BLOB_OVERHEAD: usize = BLOB_MAGIC.len() + NONCE_LEN + TAG_LEN;
/// A wrapped blob key: nonce, key, tag.
pub const BLOB_KEY_WRAP_LEN: usize = NONCE_LEN + STORAGE_KEY_LEN + TAG_LEN;

const BLOB_LABEL: &[u8] = b"sealbook-blob-v1";
const WRAP_LABEL: &[u8] = b"sealbook-blob-key-v1";
const CHECK_LABEL: &[u8] = b"sealbook-smk-check";

/// The storage master key, which wraps every blob key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StorageKey([u8; STORAGE_KEY_LEN]);

impl StorageKey {
    pub fn generate() -> Self {
        let mut key = [0u8; STORAGE_KEY_LEN];
        rand::thread_rng().fill_bytes(&mut key);
        Self(key)
    }

    pub fn from_bytes(bytes: [u8; STORAGE_KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; STORAGE_KEY_LEN] {
        &self.0
    }

    /// A value a database can keep to tell whether it was given the same key as
    /// last time, without learning anything about the key.
    pub fn check_value(&self) -> Result<[u8; 32], CryptoError> {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.0).map_err(|_| CryptoError::Hkdf)?;
        mac.update(CHECK_LABEL);
        Ok(mac.finalize().into_bytes().into())
    }
}

/// The key one attachment's chunk files are sealed under.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BlobKey([u8; STORAGE_KEY_LEN]);

impl BlobKey {
    pub fn generate() -> Self {
        let mut key = [0u8; STORAGE_KEY_LEN];
        rand::thread_rng().fill_bytes(&mut key);
        Self(key)
    }

    pub fn from_bytes(bytes: [u8; STORAGE_KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; STORAGE_KEY_LEN] {
        &self.0
    }
}

/// The attachment a blob key or file belongs to. Bound into both, so neither
/// can be moved to another row and still open.
#[derive(Clone, Copy, Debug)]
pub struct BlobOwner<'a> {
    pub account_id: &'a str,
    pub collection_id: &'a str,
    pub attachment_id: &'a str,
}

impl BlobOwner<'_> {
    fn extend_aad(&self, aad: &mut Vec<u8>) {
        // Length-prefixed, so no two sets of ids encode to the same bytes.
        for id in [self.account_id, self.collection_id, self.attachment_id] {
            aad.extend_from_slice(&(id.len() as u32).to_be_bytes());
            aad.extend_from_slice(id.as_bytes());
        }
    }
}

fn wrap_aad(owner: &BlobOwner) -> Vec<u8> {
    let mut aad = WRAP_LABEL.to_vec();
    owner.extend_aad(&mut aad);
    aad
}

fn blob_aad(owner: &BlobOwner, blob_id: &[u8; BLOB_ID_LEN], chunk_index: u32) -> Vec<u8> {
    let mut aad = BLOB_LABEL.to_vec();
    aad.extend_from_slice(blob_id);
    owner.extend_aad(&mut aad);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad
}

fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

pub fn wrap_blob_key(
    master: &StorageKey,
    key: &BlobKey,
    owner: &BlobOwner,
) -> Result<Vec<u8>, CryptoError> {
    wrap_blob_key_with_nonce(master, key, owner, &random_nonce())
}

/// For known answers. The nonce must never repeat under one master key.
#[doc(hidden)]
pub fn wrap_blob_key_with_nonce(
    master: &StorageKey,
    key: &BlobKey,
    owner: &BlobOwner,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let sealed = XChaCha20Poly1305::new(Key::from_slice(&master.0))
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &key.0,
                aad: &wrap_aad(owner),
            },
        )
        .map_err(|_| CryptoError::AeadEncrypt)?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn unwrap_blob_key(
    master: &StorageKey,
    wrap: &[u8],
    owner: &BlobOwner,
) -> Result<BlobKey, CryptoError> {
    if wrap.len() != BLOB_KEY_WRAP_LEN {
        return Err(CryptoError::AeadDecrypt);
    }
    let (nonce, sealed) = wrap.split_at(NONCE_LEN);
    let mut opened = XChaCha20Poly1305::new(Key::from_slice(&master.0))
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: &wrap_aad(owner),
            },
        )
        .map_err(|_| CryptoError::AeadDecrypt)?;
    let key = <[u8; STORAGE_KEY_LEN]>::try_from(opened.as_slice());
    opened.zeroize();
    key.map(BlobKey).map_err(|_| CryptoError::AeadDecrypt)
}

/// Seals one chunk file: magic, nonce, ciphertext.
pub fn seal_blob(
    key: &BlobKey,
    owner: &BlobOwner,
    blob_id: &[u8; BLOB_ID_LEN],
    chunk_index: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    seal_blob_with_nonce(key, owner, blob_id, chunk_index, plaintext, &random_nonce())
}

/// For known answers. The nonce must never repeat under one blob key.
#[doc(hidden)]
pub fn seal_blob_with_nonce(
    key: &BlobKey,
    owner: &BlobOwner,
    blob_id: &[u8; BLOB_ID_LEN],
    chunk_index: u32,
    plaintext: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let sealed = XChaCha20Poly1305::new(Key::from_slice(&key.0))
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: &blob_aad(owner, blob_id, chunk_index),
            },
        )
        .map_err(|_| CryptoError::AeadEncrypt)?;
    let mut out = Vec::with_capacity(BLOB_MAGIC.len() + NONCE_LEN + sealed.len());
    out.extend_from_slice(BLOB_MAGIC);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn open_blob(
    key: &BlobKey,
    owner: &BlobOwner,
    blob_id: &[u8; BLOB_ID_LEN],
    chunk_index: u32,
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let rest = sealed
        .strip_prefix(BLOB_MAGIC.as_slice())
        .filter(|rest| rest.len() >= NONCE_LEN + TAG_LEN)
        .ok_or(CryptoError::AeadDecrypt)?;
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    XChaCha20Poly1305::new(Key::from_slice(&key.0))
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &blob_aad(owner, blob_id, chunk_index),
            },
        )
        .map_err(|_| CryptoError::AeadDecrypt)
}
