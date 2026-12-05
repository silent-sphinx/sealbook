//! The server's attachment storage layer. Stored files depend on these exact
//! encodings, so they are held to `fixtures/crypto/storage.json`.

use std::path::PathBuf;

use sealbook_crypto::{
    open_blob, seal_blob, seal_blob_with_nonce, unwrap_blob_key, wrap_blob_key,
    wrap_blob_key_with_nonce, BlobKey, BlobOwner, StorageKey, BLOB_KEY_WRAP_LEN, BLOB_OVERHEAD,
};
use serde_json::Value;

fn fixture() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../sealbook-protocol/fixtures/crypto/storage.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn bytes(fixture: &Value, key: &str) -> Vec<u8> {
    hex::decode(fixture[key].as_str().unwrap()).unwrap()
}

fn array<const N: usize>(fixture: &Value, key: &str) -> [u8; N] {
    bytes(fixture, key).try_into().unwrap()
}

fn owner() -> BlobOwner<'static> {
    BlobOwner {
        account_id: "11111111-1111-1111-1111-111111111111",
        collection_id: "22222222-2222-2222-2222-222222222222",
        attachment_id: "33333333-3333-3333-3333-333333333333",
    }
}

#[test]
fn the_wrap_blob_and_check_value_match_the_known_answers() {
    let f = fixture();
    let master = StorageKey::from_bytes(array(&f, "storage_key"));
    let key = BlobKey::from_bytes(array(&f, "blob_key"));
    let blob_id = array(&f, "blob_id");
    let index = f["chunk_index"].as_u64().unwrap() as u32;

    let wrap = wrap_blob_key_with_nonce(&master, &key, &owner(), &array(&f, "wrap_nonce")).unwrap();
    assert_eq!(wrap, bytes(&f, "wrapped_blob_key"));
    assert_eq!(wrap.len(), BLOB_KEY_WRAP_LEN);
    let sealed = seal_blob_with_nonce(
        &key,
        &owner(),
        &blob_id,
        index,
        &bytes(&f, "plaintext"),
        &array(&f, "blob_nonce"),
    )
    .unwrap();
    assert_eq!(sealed, bytes(&f, "sealed_blob"));
    assert_eq!(sealed.len(), bytes(&f, "plaintext").len() + BLOB_OVERHEAD);
    assert_eq!(master.check_value().unwrap(), array(&f, "check_value"));

    let unwrapped = unwrap_blob_key(&master, &wrap, &owner()).unwrap();
    assert_eq!(unwrapped.as_bytes(), key.as_bytes());
    let opened = open_blob(&unwrapped, &owner(), &blob_id, index, &sealed).unwrap();
    assert_eq!(opened, bytes(&f, "plaintext"));
}

#[test]
fn a_wrap_opens_only_under_its_own_master_key_and_owner() {
    let master = StorageKey::generate();
    let wrap = wrap_blob_key(&master, &BlobKey::generate(), &owner()).unwrap();

    assert!(unwrap_blob_key(&StorageKey::generate(), &wrap, &owner()).is_err());
    for moved in [
        BlobOwner {
            account_id: "other",
            ..owner()
        },
        BlobOwner {
            collection_id: "other",
            ..owner()
        },
        BlobOwner {
            attachment_id: "other",
            ..owner()
        },
    ] {
        assert!(unwrap_blob_key(&master, &wrap, &moved).is_err());
    }
    let mut tampered = wrap.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(unwrap_blob_key(&master, &tampered, &owner()).is_err());
    assert!(unwrap_blob_key(&master, &wrap[1..], &owner()).is_err());
}

#[test]
fn a_blob_does_not_open_in_another_place() {
    let key = BlobKey::generate();
    let blob_id = [7u8; 16];
    let sealed = seal_blob(&key, &owner(), &blob_id, 0, b"chunk").unwrap();

    assert!(open_blob(&BlobKey::generate(), &owner(), &blob_id, 0, &sealed).is_err());
    assert!(open_blob(&key, &owner(), &[8u8; 16], 0, &sealed).is_err());
    assert!(open_blob(&key, &owner(), &blob_id, 1, &sealed).is_err());
    let moved = BlobOwner {
        attachment_id: "other",
        ..owner()
    };
    assert!(open_blob(&key, &moved, &blob_id, 0, &sealed).is_err());
    for position in [0, 4, sealed.len() - 1] {
        let mut tampered = sealed.clone();
        tampered[position] ^= 1;
        assert!(open_blob(&key, &owner(), &blob_id, 0, &tampered).is_err());
    }
    assert!(open_blob(&key, &owner(), &blob_id, 0, &sealed[..10]).is_err());
}
