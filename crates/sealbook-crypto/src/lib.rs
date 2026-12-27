#![forbid(unsafe_code)]

pub mod aead;
pub mod cpace;
pub mod decoy;
pub mod error;
pub mod hpke_wrap;
pub mod local_storage;
pub mod opaque;
pub mod pairing;
pub mod phrase;
pub mod roster;
pub mod sign;
pub mod storage;
pub mod transcript;

pub use aead::{
    attachment_chunk_aad, decrypt_chunk, decrypt_object, encrypt_chunk, encrypt_object, object_aad,
    padded_len, padme_len, AttachmentHasher, AttachmentKey, CollectionKey, EncryptedChunk,
    EncryptedObject, ATTACHMENT_KEY_LEN, COLLECTION_KEY_LEN, NONCE_LEN,
};
pub use decoy::{decoy_seed, DECOY_KEY_LEN, DECOY_SEED_LEN};
pub use error::CryptoError;
pub use hpke_wrap::{
    ct_eq, device_hpke_keypair_from_ikm, device_hpke_public_from_ikm, generate_device_hpke,
    generate_login_challenge, hybrid_session_key, open_login_challenge, seal_login_challenge,
    unwrap_for_device, validate_device_hpke_public, wrap_for_device, wrap_for_device_legacy,
    DeviceHpkePublic, DeviceHpkeSecret, DeviceHpkeWrap, WrapBinding, WrapForm, HPKE_AEAD_TAG_LEN,
    XWING_CIPHERSUITE, XWING_ENCAPSULATED_KEY_LEN, XWING_PUBLIC_KEY_LEN,
};
pub use local_storage::{
    local_open, local_seal, local_storage_key, needs_hardware, HardwareStretch, HARDWARE_POINT_LEN,
    HARDWARE_SECRET_LEN, LOCAL_STORAGE_HARDWARE_KDF, LOCAL_STORAGE_KDF, LOCAL_STORAGE_KEY_LEN,
    SUPPORTED_LOCAL_STORAGE_KDFS,
};
pub use pairing::{
    pair_respond, PairCode, PairInitiator, PairKeys, PAIR_CODE_WORDS, PAIR_NAMEPLATE_WORDS,
    PAIR_QR_PREFIX, PAIR_SID_LEN,
};
pub use phrase::{
    dummy_phrase_recovery_public, entropy_from_phrase, generate_phrase, phrase_lookup_id,
    phrase_recovery_keys, phrase_recovery_public, sign_phrase_recovery, unwrap_for_phrase,
    verify_phrase_recovery, wrap_for_phrase, wrap_for_phrase_legacy_with_nonce,
    wrap_for_phrase_with_nonce, PhraseWrap, PHRASE_CIPHERSUITE, PHRASE_ENTROPY_LEN,
    PHRASE_LOOKUP_ID_LEN, PHRASE_SCHEME,
};
pub use roster::{
    key_commitment, roster_mac, roster_transcript, verify_roster_chain, verify_roster_key,
    verify_roster_mac, verify_roster_step, Roster, RosterDevice, RosterPin, RosterSigner,
    KEY_COMMITMENT_LEN, ROSTER_MAC_LEN,
};
pub use sign::{
    generate_device_signing, sign, signing_from_seeds, verify, DeviceSigningPublic,
    DeviceSigningSecrets, DualSignature, ED25519_PUBLIC_KEY_LEN, MLDSA65_PUBLIC_KEY_LEN,
    SIGNING_SEED_LEN,
};
pub use storage::{
    open_blob, seal_blob, seal_blob_with_nonce, unwrap_blob_key, wrap_blob_key,
    wrap_blob_key_with_nonce, BlobKey, BlobOwner, StorageKey, BLOB_ID_LEN, BLOB_KEY_WRAP_LEN,
    BLOB_OVERHEAD, STORAGE_KEY_LEN,
};
pub use transcript::{
    account_op_transcript, attachment_op_payload, content_digest, delete_account_payload,
    enrollment_transcript, key_rotation_transcript, key_wraps_digest, login_start_transcript,
    login_transcript, manifest_bucket_digest, manifest_bucket_of, manifest_digest, manifest_root,
    manifest_transcript, pair_grant_transcript, password_change_payload,
    phrase_recovery_start_transcript, phrase_recovery_transcript, recovery_password_payload,
    rotated_objects_digest, rotation_phrase_payload, username_change_payload, ManifestDigestEntry,
    ObjectDigestEntry, WrapDigestEntry, MANIFEST_BUCKETS,
};
