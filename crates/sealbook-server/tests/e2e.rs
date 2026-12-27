use std::collections::BTreeMap;
use std::net::SocketAddr;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use rustls::version::TLS13;
use rustls::{ClientConfig, RootCertStore};
use sealbook_client::{
    CoreCalendarDraft, CoreCalendarEventDraft, ExportedObject, PairJoinPoll, SealbookClient,
};
use sealbook_crypto::opaque::{
    client_login_start, client_register_finish, client_register_start, SealbookCipherSuite,
};
use sealbook_crypto::{
    decrypt_object, enrollment_transcript, entropy_from_phrase, generate_device_hpke,
    generate_device_signing, login_start_transcript, object_aad, open_login_challenge,
    phrase_lookup_id, phrase_recovery_transcript, sign, sign_phrase_recovery, wrap_for_device,
    CollectionKey, DeviceHpkeSecret, DeviceHpkeWrap, DeviceSigningSecrets, EncryptedObject,
    WrapBinding, PHRASE_SCHEME, XWING_CIPHERSUITE,
};
use sealbook_protocol::{
    DualSignatureBody, KeyWrapBody, LoginChallengeRequest, LoginChallengeResponse,
    LoginStartRequest, PairJoinRequest, RecoverFinishRequest, RecoverStartRequest,
    RecoverStartResponse, SEALED_CONTENT_TYPE,
};
use sqlx::Row;
use uuid::Uuid;

/// The replacement-password material a recovery carries, and the payload digest
/// the phrase proof must cover.
struct RecoveryPassword {
    upload: Vec<u8>,
    payload: [u8; 32],
}

/// Finishes the OPAQUE registration a `recover/start` began, as a recovering
/// client would. The password no longer wraps the collection key, so the proof
/// covers only the upload.
fn recovery_password(
    password: &str,
    opaque_response: &[u8],
    registration: sealbook_crypto::opaque::ClientRegistration<SealbookCipherSuite>,
    _ck: &CollectionKey,
) -> RecoveryPassword {
    let upload =
        client_register_finish(registration, password.as_bytes(), opaque_response).unwrap();
    let payload = sealbook_crypto::recovery_password_payload(&upload);
    RecoveryPassword { upload, payload }
}

/// A `recover/start` body signed by the phrase `entropy` came from, as a
/// recovering client sends it. The lookup id is passed separately so a test can
/// send one that misses.
fn signed_start(
    username: &str,
    entropy: &[u8; 32],
    lookup_id: Vec<u8>,
    opaque_request: Vec<u8>,
) -> RecoverStartRequest {
    let proof = sign_phrase_recovery(
        entropy,
        &sealbook_crypto::phrase_recovery_start_transcript(username, &lookup_id, &opaque_request),
    )
    .unwrap();
    RecoverStartRequest {
        username: username.into(),
        lookup_id,
        opaque_request,
        phrase_proof: DualSignatureBody {
            mldsa: proof.mldsa,
            ed25519: proof.ed25519,
        },
    }
}

/// Signs and MACs the roster a hand-built request has to carry.
#[allow(clippy::too_many_arguments)]
fn hand_roster(
    collection_id: Uuid,
    roster_seq: u64,
    key_epoch: u64,
    devices: Vec<sealbook_protocol::DevicePublicKeys>,
    phrase_mldsa_pk: Vec<u8>,
    phrase_ed25519_pk: Vec<u8>,
    signer: sealbook_crypto::RosterSigner,
    secrets: &DeviceSigningSecrets,
    key: &CollectionKey,
) -> sealbook_protocol::RosterBody {
    let mut roster = sealbook_crypto::Roster {
        roster_seq,
        key_epoch,
        devices: devices
            .into_iter()
            .map(|device| sealbook_crypto::RosterDevice {
                device_id: device.device_id,
                mldsa_pk: device.mldsa_pk,
                ed25519_pk: device.ed25519_pk,
                xwing_hpke_pk: device.xwing_hpke_pk,
            })
            .collect(),
        phrase_mldsa_pk,
        phrase_ed25519_pk,
        signer,
        key_commitment: sealbook_crypto::key_commitment(key, collection_id, key_epoch)
            .unwrap()
            .to_vec(),
        migrated: true,
        signature: sealbook_crypto::DualSignature {
            mldsa: Vec::new(),
            ed25519: Vec::new(),
        },
        mac: Vec::new(),
    };
    let transcript = roster.transcript(collection_id);
    roster.signature = sign(secrets, &transcript).unwrap();
    roster.mac = sealbook_crypto::roster_mac(key, &transcript)
        .unwrap()
        .to_vec();
    sealbook_protocol::RosterBody::from_roster(roster)
}

/// The roster a phrase-signed recovery of `device` onto the account would carry.
fn recovery_roster(
    start: &RecoverStartResponse,
    entropy: &[u8; 32],
    device: &sealbook_protocol::DevicePublicKeys,
    key: &CollectionKey,
) -> sealbook_protocol::RosterBody {
    let current = start
        .roster
        .clone()
        .expect("a matched recovery serves the roster");
    let mut devices = current.devices.clone();
    devices.push(device.clone());
    let (phrase_secrets, phrase_public) = sealbook_crypto::phrase_recovery_keys(entropy).unwrap();
    hand_roster(
        start.collection_id.expect("and the collection"),
        current.roster_seq + 1,
        current.key_epoch,
        devices,
        phrase_public.mldsa_pk,
        phrase_public.ed25519_pk,
        sealbook_crypto::RosterSigner::Phrase,
        &phrase_secrets,
        key,
    )
}

/// Pairs a new device into `username`'s account through every step the two
/// devices take on their own: the join, the owner's answer to the code, the
/// joining device's reply, the preview, the approval, and the joining device
/// opening the roster pin the approval sealed for it.
async fn pair_device(
    joiner: &mut SealbookClient,
    owner: &mut SealbookClient,
    base: &str,
    username: &str,
) -> Result<(), sealbook_client::ClientError> {
    let pairing = joiner.pair_join(base, username).await?;
    let response = owner.pair_respond(&pairing.code).await?;
    assert_eq!(
        joiner.pair_join_step(&pairing, "test device").await?,
        PairJoinPoll::Confirm
    );
    let preview = owner
        .pair_preview_step(&response)
        .await?
        .expect("the joining device has replied");
    owner.pair_approve(&response, &preview).await?;
    assert_eq!(
        joiner.pair_join_step(&pairing, "test device").await?,
        PairJoinPoll::Ready
    );
    Ok(())
}

async fn spawn_http(db_path: &str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = sealbook_server::app(db_path).await.unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn register_put_list_and_server_cannot_read_plaintext() {
    let dir = std::env::temp_dir().join(format!("sealbook-e2e-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();
    let base = spawn_http(&db_path).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "alice", "correct horse battery")
        .await
        .expect("register");

    let marker = "Ada Lovelace MUST NOT APPEAR IN SQLITE";
    let json = format!(r#"{{"@type":"Card","name":{{"full":"{marker}"}}}}"#);
    client
        .put_contact(Uuid::new_v4(), &json)
        .await
        .expect("put");

    let listed = client.list_contacts().await.expect("list");
    assert_eq!(listed.len(), 1);
    assert!(listed[0].1.contains("Ada Lovelace"));

    let raw = std::fs::read(&db).expect("read sqlite");
    let hay = String::from_utf8_lossy(&raw);
    assert!(
        !hay.contains("Ada Lovelace"),
        "server database leaked contact plaintext"
    );
    assert!(
        !hay.contains("MUST NOT APPEAR"),
        "server database leaked contact plaintext"
    );
}

#[tokio::test]
async fn pair_second_device_then_login() {
    let dir = std::env::temp_dir().join(format!("sealbook-pair-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    let _phrase = owner
        .register(&base, "pairalice", "correct horse battery")
        .await
        .expect("register");

    let mut joiner = SealbookClient::plaintext_http();
    let pairing = joiner.pair_join(&base, "pairalice").await.expect("join");
    assert_eq!(pairing.code.split(' ').count(), 8);
    // The server sees the nameplate and nothing else of the code.
    let response = owner.pair_respond(&pairing.code).await.expect("respond");
    assert_eq!(
        joiner
            .pair_join_step(&pairing, "CLI on Linux")
            .await
            .expect("reply"),
        PairJoinPoll::Confirm
    );
    let preview = owner
        .pair_preview_step(&response)
        .await
        .expect("preview")
        .expect("the reply has arrived");
    assert_eq!(preview.description, "CLI on Linux");
    assert_eq!(
        preview.device.device_id,
        joiner.state.as_ref().unwrap().device_id
    );
    owner
        .pair_approve(&response, &preview)
        .await
        .expect("approve");
    assert_eq!(
        joiner
            .pair_join_step(&pairing, "CLI on Linux")
            .await
            .expect("ready"),
        PairJoinPoll::Ready
    );

    joiner
        .login("correct horse battery")
        .await
        .expect("joiner login");
    let listed = joiner.list_contacts().await.expect("list");
    assert!(listed.is_empty());
}

/// Each step of a pairing happens once, and only the device that answered the
/// code can approve it: the run's keys are on that device and nowhere else. The
/// joining device picks the nameplate, so a second join under one that is in
/// use is refused rather than sharing a lookup. A cancelled pairing is gone for
/// the joining device too.
#[tokio::test]
async fn each_pairing_step_happens_once_and_only_from_the_answering_device() {
    let dir = std::env::temp_dir().join(format!("sealbook-pair-steps-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let password = "correct horse battery";

    let mut owner = SealbookClient::plaintext_http();
    owner.register(&base, "stepalice", password).await.unwrap();
    let mut second = SealbookClient::plaintext_http();
    pair_device(&mut second, &mut owner, &base, "stepalice")
        .await
        .expect("pair a second device");
    second.login(password).await.expect("second login");

    let http = reqwest::Client::new();
    let mut joiner = SealbookClient::plaintext_http();
    let pairing = joiner.pair_join(&base, "stepalice").await.expect("join");
    let nameplate = pairing
        .code
        .split(' ')
        .take(3)
        .collect::<Vec<_>>()
        .join("-");

    // A second join under the same nameplate.
    let device = sealbook_core::new_device().unwrap();
    let secrets = sealbook_crypto::DeviceSigningSecrets {
        mldsa_seed: URL_SAFE_NO_PAD.decode(&device.mldsa_seed).unwrap(),
        ed25519_sk: URL_SAFE_NO_PAD.decode(&device.ed25519_sk).unwrap(),
    };
    let started = sealbook_core::pair_start("stepalice", &device.device, &secrets).unwrap();
    let mut colliding: serde_json::Value = serde_json::from_str(&started.body).unwrap();
    colliding["nameplate"] = serde_json::json!(nameplate);
    let status = http
        .post(format!("{base}/v2/pair/join"))
        .json(&colliding)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, 409, "a nameplate in use must not be shared");

    // Answered once, by the owner; the second device cannot answer it again.
    let response = owner.pair_respond(&pairing.code).await.expect("respond");
    assert!(
        second.pair_respond(&pairing.code).await.is_err(),
        "a pairing is answered once"
    );
    let second_token = second
        .state
        .as_ref()
        .unwrap()
        .session_token
        .clone()
        .unwrap();
    let status = http
        .post(format!("{base}/v2/pair/{nameplate}/respond"))
        .bearer_auth(&second_token)
        .json(&serde_json::json!({ "share": URL_SAFE_NO_PAD.encode([1u8; 32]) }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, 409, "the server refuses a second answer");

    // Replied to once.
    assert_eq!(
        joiner.pair_join_step(&pairing, "test").await.unwrap(),
        PairJoinPoll::Confirm
    );
    let status = http
        .post(format!("{base}/v2/pair/{}/confirm", pairing.pair_id))
        .json(&serde_json::json!({ "hello": URL_SAFE_NO_PAD.encode([2u8; 64]) }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, 409, "the server refuses a second reply");

    // Approved only by the device that answered. The body only has to reach
    // the check, so it reuses the account's current roster.
    let collection_id = owner.state.as_ref().unwrap().collection_id;
    let rosters: serde_json::Value = http
        .get(format!(
            "{base}/v2/collections/{collection_id}/roster?from=1"
        ))
        .bearer_auth(&second_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let roster = rosters["rosters"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    let zeros = |len: usize| URL_SAFE_NO_PAD.encode(vec![0u8; len]);
    let response_body = http
        .post(format!("{base}/v2/pair/{nameplate}/approve"))
        .bearer_auth(&second_token)
        .json(&serde_json::json!({
            "wrap": {
                "recipient_kind": "device",
                "recipient_id": Uuid::new_v4().to_string(),
                "hpke_enc": zeros(32),
                "wrapped_ck": zeros(48),
                "ciphersuite": XWING_CIPHERSUITE,
            },
            "grant": { "mldsa": zeros(8), "ed25519": zeros(8) },
            "roster": roster,
            "sealed_pin": zeros(80),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response_body.status(), 409);
    assert!(response_body
        .text()
        .await
        .unwrap()
        .contains("answered by another device"));

    // Cancelled by the owner, and gone for the joining device.
    owner.pair_cancel(&response).await.expect("cancel");
    assert_eq!(
        joiner.pair_join_step(&pairing, "test").await.unwrap(),
        PairJoinPoll::Expired
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Puts every session past the server's recent-login window. Blocking, so that a
/// phrase check, which is not async, can call it.
fn age_sessions(db: &std::path::Path) {
    let url = format!("sqlite://{}", db.display());
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
                sqlx::query("UPDATE sessions SET created_at = created_at - 301")
                    .execute(&pool)
                    .await
                    .unwrap();
                pool.close().await;
            });
    })
    .join()
    .unwrap();
}

/// The CLI signs in and then waits at its prompt for the new phrase, for as long
/// as writing it down takes.
#[tokio::test]
async fn a_slow_phrase_check_does_not_fail_a_rotation() {
    let dir = std::env::temp_dir().join(format!("sealbook-slow-phrase-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let password = "correct horse battery";
    let mut slow_check = |_: &str| {
        age_sessions(&db);
        Ok(())
    };

    let mut outcomes = Vec::new();
    for path in ["phrase", "revoke", "owed"] {
        let username = format!("slow{path}alice");
        let mut owner = SealbookClient::plaintext_http();
        owner.register(&base, &username, password).await.unwrap();
        let epoch = owner.server_key_epoch().await.unwrap();
        let result = match path {
            "phrase" => {
                owner
                    .rotate_confirmed(&[], Some(password), &mut slow_check)
                    .await
            }
            "revoke" => {
                let mut joiner = SealbookClient::plaintext_http();
                let pairing = joiner.pair_join(&base, &username).await.unwrap();
                let response = owner.pair_respond(&pairing.code).await.unwrap();
                joiner.pair_join_step(&pairing, "test").await.unwrap();
                let preview = owner.pair_preview_step(&response).await.unwrap().unwrap();
                owner.pair_approve(&response, &preview).await.unwrap();
                owner
                    .revoke_devices(&[preview.device.device_id], Some(password), &mut slow_check)
                    .await
            }
            _ => {
                owner
                    .complete_rotation(password, &[], &mut slow_check)
                    .await
            }
        };
        let rotated = owner.server_key_epoch().await.unwrap() == epoch + 1;
        outcomes.push((path, rotated, result.map(|_| ()).map_err(|e| e.to_string())));
    }
    assert!(
        outcomes
            .iter()
            .all(|(_, rotated, result)| *rotated && result.is_ok()),
        "{outcomes:#?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Approving hands over the vault key, so a stolen device that is still signed
/// in must not be able to do it without the password.
#[tokio::test]
async fn approving_a_device_needs_a_recent_login() {
    let dir = std::env::temp_dir().join(format!("sealbook-pair-recent-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "recentalice", password)
        .await
        .unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE sessions SET created_at = created_at - 301")
        .execute(&pool)
        .await
        .unwrap();

    let mut joiner = SealbookClient::plaintext_http();
    let pairing = joiner.pair_join(&base, "recentalice").await.unwrap();
    let response = owner.pair_respond(&pairing.code).await.expect("respond");
    assert_eq!(
        joiner.pair_join_step(&pairing, "test").await.unwrap(),
        PairJoinPoll::Confirm
    );
    let preview = owner.pair_preview_step(&response).await.unwrap().unwrap();
    let refused = owner
        .pair_approve(&response, &preview)
        .await
        .expect_err("an old login cannot approve a device");
    assert_eq!(refused.http_status(), Some(401));
    assert!(
        refused.to_string().contains("recent login required"),
        "{refused}"
    );
    let devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(devices, 1);

    // The refusal does not spend the pairing.
    owner.login(password).await.expect("sign in again");
    owner
        .pair_approve(&response, &preview)
        .await
        .expect("a recent login approves");
    assert_eq!(
        joiner.pair_join_step(&pairing, "test").await.unwrap(),
        PairJoinPoll::Ready
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn recover_with_phrase_on_new_device() {
    let dir = std::env::temp_dir().join(format!("sealbook-recover-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    let phrase = owner
        .register(&base, "recalice", "correct horse battery")
        .await
        .expect("register");
    let marker = "PhraseRecovered Contact";
    owner
        .put_contact(
            Uuid::new_v4(),
            &format!(r#"{{"@type":"Card","name":{{"full":"{marker}"}}}}"#),
        )
        .await
        .expect("put");

    let mut recovered = SealbookClient::plaintext_http();
    recovered
        .recover(&base, "recalice", &phrase, "correct horse battery")
        .await
        .expect("recover");
    assert!(
        owner.list_contacts().await.is_err(),
        "recovery must revoke old sessions"
    );
    let listed = recovered.list_contacts().await.expect("list");
    assert_eq!(listed.len(), 1);
    assert!(listed[0].1.contains(marker));

    let raw = std::fs::read(&db).expect("read sqlite");
    let hay = String::from_utf8_lossy(&raw);
    assert!(!hay.contains(marker), "phrase leaked contact plaintext");
    assert!(
        !hay.contains(phrase.as_str()),
        "full recovery phrase stored in sqlite"
    );
}

#[tokio::test]
async fn recovery_challenge_cannot_be_replayed() {
    let dir = std::env::temp_dir().join(format!("sealbook-replay-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut owner = SealbookClient::plaintext_http();
    let phrase = owner
        .register(&base, "replayalice", "correct horse battery")
        .await
        .expect("register");
    let columns = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let account_columns = sqlx::query("PRAGMA table_info(accounts)")
        .fetch_all(&columns)
        .await
        .unwrap();
    assert!(account_columns
        .iter()
        .all(|row| row.get::<String, _>("name") != "phrase_verifier"));
    assert!(account_columns
        .iter()
        .any(|row| row.get::<String, _>("name") == "phrase_mldsa_pk"));
    columns.close().await;
    let (opaque_request, registration) = client_register_start(b"correct horse battery").unwrap();
    let response: RecoverStartResponse = reqwest::Client::new()
        .post(format!("{base}/v2/recover/start"))
        .json(&{
            let entropy = entropy_from_phrase(&phrase).unwrap();
            signed_start(
                "replayalice",
                &entropy,
                phrase_lookup_id(&entropy).unwrap().to_vec(),
                opaque_request,
            )
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let entropy = entropy_from_phrase(&phrase).unwrap();
    let (hpke_sk, hpke_pk) = generate_device_hpke().unwrap();
    let (sign_sk, sign_pk) = generate_device_signing().unwrap();
    let device_id = Uuid::new_v4();
    let enrollment = enrollment_transcript(
        device_id,
        &sign_pk.mldsa_pk,
        &sign_pk.ed25519_pk,
        &hpke_pk.0,
    );
    let enrollment_sig = sign(&sign_sk, &enrollment).unwrap();
    let wrap = wrap_for_device(
        &hpke_pk,
        owner.collection_key().unwrap(),
        &WrapBinding {
            collection_id: owner.state.as_ref().unwrap().collection_id,
            key_epoch: owner.cached_key_epoch(),
        },
    )
    .unwrap();
    let pw = recovery_password(
        "correct horse battery",
        &response.opaque_response,
        registration,
        owner.collection_key().unwrap(),
    );
    let transcript = phrase_recovery_transcript(
        "replayalice",
        response.recovery_id,
        &response.challenge,
        device_id,
        &sign_pk.mldsa_pk,
        &sign_pk.ed25519_pk,
        &hpke_pk.0,
        &pw.payload,
    );
    let device = sealbook_protocol::DevicePublicKeys {
        device_id,
        mldsa_pk: sign_pk.mldsa_pk.clone(),
        ed25519_pk: sign_pk.ed25519_pk.clone(),
        xwing_hpke_pk: hpke_pk.0.clone(),
    };
    let roster = recovery_roster(
        &response,
        &entropy,
        &device,
        owner.collection_key().unwrap(),
    );
    let finish = RecoverFinishRequest {
        username: "replayalice".into(),
        recovery_id: response.recovery_id,
        challenge: response.challenge,
        phrase_proof: {
            let proof = sign_phrase_recovery(&entropy, &transcript).unwrap();
            DualSignatureBody {
                mldsa: proof.mldsa,
                ed25519: proof.ed25519,
            }
        },
        device: sealbook_protocol::DevicePublicKeys {
            device_id,
            mldsa_pk: sign_pk.mldsa_pk,
            ed25519_pk: sign_pk.ed25519_pk,
            xwing_hpke_pk: hpke_pk.0,
        },
        enrollment_signature: DualSignatureBody {
            mldsa: enrollment_sig.mldsa,
            ed25519: enrollment_sig.ed25519,
        },
        wrap: KeyWrapBody {
            recipient_kind: "device".into(),
            recipient_id: device_id.to_string(),
            hpke_enc: wrap.enc,
            wrapped_ck: wrap.ciphertext,
            ciphersuite: XWING_CIPHERSUITE.into(),
        },
        roster,
        upload: pw.upload.clone(),
    };
    let http = reqwest::Client::new();
    let first = http
        .post(format!("{base}/v2/recover/finish"))
        .json(&finish)
        .send()
        .await
        .unwrap();
    assert!(first.error_for_status().is_ok());
    let replay = http
        .post(format!("{base}/v2/recover/finish"))
        .json(&finish)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), reqwest::StatusCode::UNAUTHORIZED);
    drop(hpke_sk);
    drop(sign_sk);
}

#[tokio::test]
async fn password_change_completion_requires_transaction() {
    let dir = std::env::temp_dir().join(format!("sealbook-password-change-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "passwordalice", "correct horse battery")
        .await
        .expect("register");
    let token = owner
        .state
        .as_ref()
        .and_then(|state| state.session_token.as_deref())
        .unwrap();
    let response = reqwest::Client::new()
        .post(format!("{base}/v2/account/password"))
        .bearer_auth(token)
        .json(&serde_json::json!({
            "password_change_id": Uuid::new_v4(),
            "challenge": URL_SAFE_NO_PAD.encode([0u8; 32]),
            "signature": { "mldsa": "", "ed25519": "" },
            "upload": "",
            "kdf_salt": "AAAAAAAAAAAAAAAAAAAAAA",
            "recovery_nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "recovery_wrapped_ck": "",
            "recovery_ciphersuite": "aead-recovery-argon2id"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn address_books_are_encrypted_and_hidden_from_contact_list() {
    let dir = std::env::temp_dir().join(format!("sealbook-books-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "bookalice", "correct horse battery")
        .await
        .expect("register");

    let default_id = client
        .ensure_default_address_book()
        .await
        .expect("default book");
    assert_eq!(default_id, sealbook_client::DEFAULT_ADDRESS_BOOK_ID);

    let work_id = Uuid::new_v4();
    client
        .put_address_book(
            work_id,
            &sealbook_client::CoreAddressBookDraft {
                name: "Work".into(),
                ..Default::default()
            },
        )
        .await
        .expect("work book");

    let default_json = format!(
        r#"{{"@type":"Card","name":{{"full":"Ada Default"}},"{}":"{default_id}"}}"#,
        sealbook_client::ADDRESS_BOOK_ID_PROP
    );
    let work_json = format!(
        r#"{{"@type":"Card","name":{{"full":"Ada Work"}},"{}":"{work_id}"}}"#,
        sealbook_client::ADDRESS_BOOK_ID_PROP
    );
    client
        .put_contact(Uuid::new_v4(), &default_json)
        .await
        .expect("default contact");
    client
        .put_contact(Uuid::new_v4(), &work_json)
        .await
        .expect("work contact");

    let books = client.list_address_books().await.expect("books");
    assert_eq!(books.len(), 2);
    assert_eq!(books[0].0, default_id);
    assert_eq!(books[0].1, "Default Address Book");
    assert!(books
        .iter()
        .any(|(id, name)| *id == work_id && name == "Work"));

    let contacts = client.list_contacts().await.expect("list");
    assert_eq!(contacts.len(), 2);
    assert!(contacts
        .iter()
        .any(|(_, json)| json.contains("Ada Default")));
    assert!(contacts.iter().any(|(_, json)| json.contains("Ada Work")));
    assert!(contacts
        .iter()
        .all(|(_, json)| !json.contains("AddressBook")));

    let raw = std::fs::read(&db).expect("read sqlite");
    let hay = String::from_utf8_lossy(&raw);
    assert!(
        !hay.contains("Default Address Book"),
        "address book name leaked"
    );
    assert!(!hay.contains("Ada Default"), "contact plaintext leaked");
    assert!(!hay.contains("Ada Work"), "contact plaintext leaked");
}

/// The decrypted `body` of one note, so a test compares what the user typed
/// rather than its JSON escaping.
fn note_body(notes: &[(Uuid, String)], id: Uuid) -> String {
    let json = notes
        .iter()
        .find(|(candidate, _)| *candidate == id)
        .map(|(_, json)| json.as_str())
        .expect("note stored");
    serde_json::from_str::<serde_json::Value>(json)
        .expect("note json")
        .get("body")
        .and_then(|body| body.as_str())
        .expect("note body")
        .to_string()
}

/// Through core's writer, not a hand-built payload, so what travels the wire in
/// this suite is what the clients actually write.
fn note_json(title: &str, body: &str, notebook: Uuid) -> String {
    sealbook_client::note_write(
        &sealbook_client::CoreNoteDraft {
            title: title.to_string(),
            body: body.to_string(),
            notebook_id: notebook.to_string(),
            ..Default::default()
        },
        "2026-10-28T12:00:00Z",
    )
    .expect("writes")
}

#[tokio::test]
async fn notes_and_notebooks_are_encrypted_and_hidden_from_the_contact_list() {
    let dir = std::env::temp_dir().join(format!("sealbook-notes-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "notealice", "correct horse battery")
        .await
        .expect("register");

    let default_id = client
        .ensure_default_notebook()
        .await
        .expect("default notebook");
    assert_eq!(default_id, sealbook_client::DEFAULT_NOTEBOOK_ID);

    let work_id = Uuid::new_v4();
    client
        .put_notebook(work_id, "Field Notes", None)
        .await
        .expect("work notebook");

    // Multi-line, so the padding round trip is proven for the shape a note
    // actually has rather than for a single line.
    let plan = "# Monday\n\n- ship notes\n- Zanzibar hummingbird\n";
    let idea = "Tuesday: Quetzalcoatlus sketches\n\n> and a quote\n";
    let plan_id = Uuid::new_v4();
    let idea_id = Uuid::new_v4();
    client
        .put_note(plan_id, &note_json("Weekly plan", plan, default_id))
        .await
        .expect("plan note");
    client
        .put_note(idea_id, &note_json("Ideas", idea, work_id))
        .await
        .expect("idea note");

    let notebooks = client.list_notebooks().await.expect("notebooks");
    assert_eq!(notebooks.len(), 2);
    assert_eq!(notebooks[0].0, default_id);
    assert_eq!(notebooks[0].1, "Default Notebook");
    assert!(notebooks
        .iter()
        .any(|(id, name)| *id == work_id && name == "Field Notes"));

    let notes = client.list_notes().await.expect("notes");
    assert_eq!(notes.len(), 2);
    assert_eq!(
        note_body(&notes, plan_id),
        plan,
        "the note body did not survive the round trip byte for byte"
    );
    assert_eq!(note_body(&notes, idea_id), idea);
    assert!(notes
        .iter()
        .all(|(_, json)| !json.contains("\"@type\":\"Notebook\"")));

    // A note is not a contact. A client whose type dispatch falls back to
    // "anything else is a contact" would show it as one, so this is the
    // assertion that catches a content type going astray.
    let contacts = client.list_contacts().await.expect("contacts");
    assert!(contacts.is_empty(), "a note was listed as a contact");

    let raw = std::fs::read(&db).expect("read sqlite");
    let hay = String::from_utf8_lossy(&raw);
    assert!(!hay.contains("Field Notes"), "notebook name leaked");
    assert!(!hay.contains("Weekly plan"), "note title leaked");
    assert!(!hay.contains("Zanzibar"), "note body leaked");
    assert!(!hay.contains("Quetzalcoatlus"), "note body leaked");
}

fn bookmark_json(url: &str, title: &str, collection: Uuid) -> String {
    serde_json::json!({
        "@type": "Bookmark",
        "version": "1.0",
        "url": url,
        "title": title,
        "collectionId": collection.to_string(),
    })
    .to_string()
}

/// The decrypted `url` of one bookmark, so a test compares what the user saved
/// rather than its JSON escaping.
fn bookmark_url(bookmarks: &[(Uuid, String)], id: Uuid) -> String {
    let json = bookmarks
        .iter()
        .find(|(candidate, _)| *candidate == id)
        .map(|(_, json)| json.as_str())
        .expect("bookmark stored");
    serde_json::from_str::<serde_json::Value>(json)
        .expect("bookmark json")
        .get("url")
        .and_then(|url| url.as_str())
        .expect("bookmark url")
        .to_string()
}

#[tokio::test]
async fn bookmarks_and_collections_are_encrypted_and_hidden_from_the_other_lists() {
    let dir = std::env::temp_dir().join(format!("sealbook-bookmarks-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "markalice", "correct horse battery")
        .await
        .expect("register");

    let default_id = client
        .ensure_default_bookmark_collection()
        .await
        .expect("default collection");
    assert_eq!(default_id, sealbook_client::DEFAULT_BOOKMARK_COLLECTION_ID);

    let recipes_id = Uuid::new_v4();
    client
        .put_bookmark_collection(recipes_id, "Zanzibar Recipes", None)
        .await
        .expect("recipes collection");

    let rust_id = Uuid::new_v4();
    let pasta_id = Uuid::new_v4();
    client
        .put_bookmark(
            rust_id,
            &bookmark_json(
                "https://doc.rust-lang.org/book/",
                "Quetzalcoatlus Book",
                default_id,
            ),
        )
        .await
        .expect("rust bookmark");
    client
        .put_bookmark(
            pasta_id,
            &bookmark_json("https://example.com/carbonara", "Carbonara", recipes_id),
        )
        .await
        .expect("pasta bookmark");

    let collections = client
        .list_bookmark_collections()
        .await
        .expect("collections");
    assert_eq!(collections.len(), 2);
    assert_eq!(collections[0].0, default_id);
    assert_eq!(collections[0].1, "Default Collection");
    assert!(collections
        .iter()
        .any(|(id, name)| *id == recipes_id && name == "Zanzibar Recipes"));

    let bookmarks = client.list_bookmarks().await.expect("bookmarks");
    assert_eq!(bookmarks.len(), 2);
    assert_eq!(
        bookmark_url(&bookmarks, rust_id),
        "https://doc.rust-lang.org/book/"
    );
    assert_eq!(
        bookmark_url(&bookmarks, pasta_id),
        "https://example.com/carbonara"
    );
    assert!(bookmarks
        .iter()
        .all(|(_, json)| !json.contains("\"@type\":\"BookmarkCollection\"")));

    // A bookmark is not a contact and not a note. Each client dispatches on the
    // content type sealed inside the envelope, so this is the assertion that
    // catches one going astray.
    let contacts = client.list_contacts().await.expect("contacts");
    assert!(contacts.is_empty(), "a bookmark was listed as a contact");
    let notes = client.list_notes().await.expect("notes");
    assert!(notes.is_empty(), "a bookmark was listed as a note");

    let raw = std::fs::read(&db).expect("read sqlite");
    let hay = String::from_utf8_lossy(&raw);
    assert!(!hay.contains("Zanzibar"), "collection name leaked");
    assert!(!hay.contains("Quetzalcoatlus"), "bookmark title leaked");
    assert!(!hay.contains("carbonara"), "bookmark url leaked");
    assert!(!hay.contains("rust-lang"), "bookmark url leaked");
}

/// The default collection is keyed by its reserved id, so a second client
/// joining an existing account adopts the one that is there instead of creating
/// a rival. This is the whole migration story for accounts that predate
/// bookmarks.
#[tokio::test]
async fn the_default_bookmark_collection_is_created_once_and_keyed_by_id() {
    let dir = std::env::temp_dir().join(format!("sealbook-defcoll-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "collalice", "correct horse battery")
        .await
        .expect("register");

    let first = client
        .ensure_default_bookmark_collection()
        .await
        .expect("default collection");
    let second = client
        .ensure_default_bookmark_collection()
        .await
        .expect("default collection again");
    assert_eq!(first, second);
    assert_eq!(first, sealbook_client::DEFAULT_BOOKMARK_COLLECTION_ID);
    assert_eq!(
        client
            .list_bookmark_collections()
            .await
            .expect("collections")
            .len(),
        1,
        "ensure created a second default collection"
    );

    // A renamed default is still the default: it is the id that is reserved, not
    // the name, so ensure must not resurrect a second one beside it.
    client
        .put_bookmark_collection(first, "Reading list", None)
        .await
        .expect("rename default");
    assert_eq!(
        client
            .ensure_default_bookmark_collection()
            .await
            .expect("ensure after rename"),
        first
    );
    let collections = client
        .list_bookmark_collections()
        .await
        .expect("collections");
    assert_eq!(collections.len(), 1);
    assert_eq!(collections[0].1, "Reading list");

    // A bookmark that names no collection is the default's, which is what lets a
    // payload written by a build that predates collections still resolve.
    let loose = Uuid::new_v4();
    client
        .put_bookmark(
            loose,
            r#"{"@type":"Bookmark","version":"1.0","url":"https://example.com/"}"#,
        )
        .await
        .expect("loose bookmark");
    let bookmarks = client.list_bookmarks().await.expect("bookmarks");
    assert_eq!(bookmarks.len(), 1);
    assert!(!bookmarks[0].1.contains("collectionId"));
}

/// A full account export has to see the whole vault, not the parts any one
/// typed helper filters to, and must leave out what was deleted.
#[tokio::test]
async fn an_account_export_carries_every_live_object_and_no_deleted_one() {
    let dir = std::env::temp_dir().join(format!("sealbook-export-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "exportalice", "correct horse battery")
        .await
        .expect("register");

    let book = client
        .ensure_default_address_book()
        .await
        .expect("default address book");
    let notebook = client
        .ensure_default_notebook()
        .await
        .expect("default notebook");
    let calendar = client
        .ensure_default_calendar()
        .await
        .expect("default calendar");
    let collection = client
        .ensure_default_bookmark_collection()
        .await
        .expect("default collection");

    let contact_id = Uuid::new_v4();
    client
        .put_contact(
            contact_id,
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .expect("contact");
    let note_id = Uuid::new_v4();
    client
        .put_note(note_id, &note_json("Weekly plan", "- ship\n", notebook))
        .await
        .expect("note");
    let event_id = Uuid::new_v4();
    client
        .put_calendar_event(
            event_id,
            &CoreCalendarEventDraft {
                title: "Launch".into(),
                start: "2026-10-10T09:00:00Z".into(),
                ..Default::default()
            },
        )
        .await
        .expect("event");
    let bookmark_id = Uuid::new_v4();
    client
        .put_bookmark(
            bookmark_id,
            &bookmark_json("https://example.com/rust", "Rust docs", collection),
        )
        .await
        .expect("bookmark");
    let deleted_id = Uuid::new_v4();
    client
        .put_note(deleted_id, &note_json("Draft", "scratch", notebook))
        .await
        .expect("draft note");
    client.delete_note(deleted_id).await.expect("delete note");

    let exported = client.export_objects().await.expect("export").objects;
    let ids: Vec<Uuid> = exported.iter().map(|object| object.id).collect();
    assert_eq!(
        ids.len(),
        8,
        "export missed an object: {:?}",
        exported
            .iter()
            .map(|object| (object.id, object.content_type.clone()))
            .collect::<Vec<_>>()
    );
    for expected in [
        book,
        notebook,
        calendar,
        collection,
        contact_id,
        note_id,
        event_id,
        bookmark_id,
    ] {
        assert!(
            ids.contains(&expected),
            "{expected} is missing from the export"
        );
    }
    assert!(
        !ids.contains(&deleted_id),
        "a deleted object was carried into the export"
    );

    let note = exported
        .iter()
        .find(|object| object.id == note_id)
        .expect("note exported");
    assert_eq!(note.content_type, "application/sealbook.note+json");
    assert!(note.payload.contains("Weekly plan"));

    // Sorted by content type then id, so two exports of one vault are the same
    // bytes and a diff between them means the vault changed.
    let mut sorted = exported
        .iter()
        .map(|object| (object.content_type.clone(), object.id))
        .collect::<Vec<_>>();
    sorted.sort();
    assert_eq!(
        sorted,
        exported
            .iter()
            .map(|object| (object.content_type.clone(), object.id))
            .collect::<Vec<_>>()
    );
}

/// An export is only a backup if it goes back in. The restore is into a second,
/// empty account, which is also the migration path: ids come from the file, so
/// the objects arrive as themselves rather than as copies.
#[tokio::test]
async fn an_account_export_imports_into_another_account_whole() {
    let dir = std::env::temp_dir().join(format!("sealbook-import-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut source = SealbookClient::plaintext_http();
    source
        .register(&base, "importalice", "correct horse battery")
        .await
        .expect("register source");
    let notebook = source
        .ensure_default_notebook()
        .await
        .expect("default notebook");
    source
        .ensure_default_address_book()
        .await
        .expect("default address book");
    let contact_id = Uuid::new_v4();
    source
        .put_contact(
            contact_id,
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .expect("contact");
    let note_id = Uuid::new_v4();
    source
        .put_note(note_id, &note_json("Weekly plan", "- ship\n", notebook))
        .await
        .expect("note");
    // A content type this build has no helper for still has to arrive.
    let future_id = Uuid::new_v4();
    source
        .import_objects(&[ExportedObject {
            id: future_id,
            content_type: "application/sealbook.future+json".to_string(),
            payload: r#"{"keep":"me"}"#.to_string(),
        }])
        .await
        .expect("future object");
    let exported = source.export_objects().await.expect("export").objects;

    let mut target = SealbookClient::plaintext_http();
    target
        .register(&base, "importbob", "correct horse battery")
        .await
        .expect("register target");
    target.import_objects(&exported).await.expect("import");

    let imported = target.export_objects().await.expect("re-export").objects;
    let as_tuples = |objects: &[ExportedObject]| {
        objects
            .iter()
            .map(|object| {
                (
                    object.id,
                    object.content_type.clone(),
                    object.payload.clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        as_tuples(&imported),
        as_tuples(&exported),
        "the imported vault is not the exported one"
    );

    // Importing the same file again is a restore, not a duplication: the ids are
    // fixed, so the objects take a new revision and the count holds.
    target.import_objects(&exported).await.expect("reimport");
    let again = target.export_objects().await.expect("third export").objects;
    assert_eq!(as_tuples(&again), as_tuples(&exported));
}

/// Signing in to a new instance before importing creates the default containers,
/// which hold the reserved ids a backup also carries. Whether to keep the live
/// one is the caller's policy (`split_for_import` in the CLI); what this layer
/// has to provide is the write that replaces it, which is what an overwriting
/// import is built on.
#[tokio::test]
async fn importing_over_a_live_container_replaces_it() {
    let dir = std::env::temp_dir().join(format!("sealbook-defaults-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "defaults", "correct horse battery")
        .await
        .expect("register");
    let book = client
        .ensure_default_address_book()
        .await
        .expect("the app's first sign-in creates this");

    // The backup renamed its default address book, as a user would have.
    let backup = vec![ExportedObject {
        id: book,
        content_type: "application/sealbook.addressbook+json".to_string(),
        payload: r#"{"@type":"AddressBook","version":"1.0","name":"Work"}"#.to_string(),
    }];

    client.import_objects(&backup).await.expect("import");

    let books = client.list_address_books().await.expect("books");
    // One container, not two: the id came from the file, so the write landed on
    // the container that was already there instead of adding a second default.
    assert_eq!(books.len(), 1);
    assert_eq!(
        books
            .iter()
            .find(|(id, _)| *id == book)
            .map(|(_, name)| name.as_str()),
        Some("Work"),
    );
}

/// A backup written by the released v1.0.0 build, restored onto a server and an
/// account that have never seen it: the self-hosting migration path.
///
/// The fixture is that release's own output, so this fails if the import drifts
/// away from what is already in the wild.
#[tokio::test]
async fn a_v1_release_backup_restores_onto_a_new_instance() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../sealbook-protocol/fixtures/v1.0.0-account-export.json"
    );
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fixture).expect("the v1.0.0 fixture"))
            .expect("the fixture is JSON");
    // Read straight out of the file rather than through the CLI's parser, which
    // is a private helper of that binary and tested there.
    let from_file: Vec<ExportedObject> = document["objects"]
        .as_array()
        .expect("objects")
        .iter()
        .map(|entry| ExportedObject {
            id: Uuid::parse_str(entry["id"].as_str().unwrap()).unwrap(),
            content_type: entry["contentType"].as_str().unwrap().to_string(),
            payload: match entry["text"].as_str() {
                Some(text) => text.to_string(),
                None => serde_json::to_string(&entry["payload"]).unwrap(),
            },
        })
        .collect();
    assert_eq!(from_file.len(), 6);

    // A new instance: its own database, and an account registered on it now.
    let dir = std::env::temp_dir().join(format!("sealbook-v1restore-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "restored", "correct horse battery")
        .await
        .expect("register on the new instance");
    client
        .import_objects(&from_file)
        .await
        .expect("a v1.0.0 backup must restore");

    let restored = client.export_objects().await.expect("re-export").objects;
    let as_tuples = |objects: &[ExportedObject]| {
        let mut out = objects
            .iter()
            .map(|object| {
                (
                    object.id,
                    object.content_type.clone(),
                    object.payload.clone(),
                )
            })
            .collect::<Vec<_>>();
        out.sort();
        out
    };
    assert_eq!(
        as_tuples(&restored),
        as_tuples(&from_file),
        "the restored vault is not the backup"
    );

    // The objects are reachable as themselves, not just as rows: the contact and
    // the note come back through the typed helpers this build reads them with.
    let contacts = client.list_contacts().await.expect("contacts");
    assert!(
        contacts
            .iter()
            .any(|(_, card)| card.contains("Ada Lovelace")),
        "the restored contact is not readable as a contact"
    );
    let notes = client.list_notes().await.expect("notes");
    assert!(
        notes.iter().any(|(_, note)| note.contains("Weekly plan")),
        "the restored note is not readable as a note"
    );
}

/// The restore that matters most: a backup going back into the account it came
/// from, after something was deleted. The deleted id is a tombstone, not a live
/// object, so the import has to write over it.
#[tokio::test]
async fn an_import_restores_an_object_that_was_deleted_since_the_export() {
    let dir = std::env::temp_dir().join(format!("sealbook-undelete-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "undelete", "correct horse battery")
        .await
        .expect("register");
    let notebook = client
        .ensure_default_notebook()
        .await
        .expect("default notebook");
    let note_id = Uuid::new_v4();
    client
        .put_note(note_id, &note_json("Weekly plan", "- ship\n", notebook))
        .await
        .expect("note");

    let exported = client.export_objects().await.expect("export").objects;
    client.delete_note(note_id).await.expect("delete");
    assert!(
        !client
            .export_objects()
            .await
            .expect("export after delete")
            .objects
            .iter()
            .any(|object| object.id == note_id),
        "the note is still live, so the restore below proves nothing"
    );

    client.import_objects(&exported).await.expect("import");

    let restored = client
        .export_objects()
        .await
        .expect("export after import")
        .objects;
    let note = restored
        .iter()
        .find(|object| object.id == note_id)
        .expect("the deleted note was not restored");
    assert!(note.payload.contains("Weekly plan"));
}

/// A vault of large notes exports fine and has to import fine too: batching on
/// count alone sends a request the server's body limit refuses.
#[tokio::test]
async fn an_account_export_of_large_objects_imports() {
    let dir = std::env::temp_dir().join(format!("sealbook-bigimport-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut source = SealbookClient::plaintext_http();
    source
        .register(&base, "bigalice", "correct horse battery")
        .await
        .expect("register source");
    let notebook = source
        .ensure_default_notebook()
        .await
        .expect("default notebook");
    // Twenty notes of roughly a megabyte: well inside the per-object ceiling and
    // inside any sane account quota, but far past a 12 MiB request if they go in
    // one batch.
    for index in 0..20 {
        source
            .put_note(
                Uuid::new_v4(),
                &note_json(&format!("Big {index}"), &"x".repeat(1024 * 1024), notebook),
            )
            .await
            .expect("big note");
    }
    let exported = source.export_objects().await.expect("export").objects;

    let mut target = SealbookClient::plaintext_http();
    target
        .register(&base, "bigbob", "correct horse battery")
        .await
        .expect("register target");
    target.import_objects(&exported).await.expect("import");

    let imported = target.export_objects().await.expect("re-export").objects;
    assert_eq!(imported.len(), exported.len());
}

/// A note is the first content type that can realistically exceed what used to
/// be the per-object ceiling, which is why the ceiling moved. This is the test
/// that fails on the old constant.
#[tokio::test]
async fn a_note_larger_than_the_old_object_limit_round_trips() {
    let dir = std::env::temp_dir().join(format!("sealbook-bignote-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "bignote", "correct horse battery")
        .await
        .expect("register");
    let notebook = client
        .ensure_default_notebook()
        .await
        .expect("default notebook");

    // Over the old 1 MiB ceiling once padded, and under the current 8 MiB one.
    let body = format!("Okapi{}", "m".repeat(5 * 1024 * 1024));
    let id = Uuid::new_v4();
    client
        .put_note(id, &note_json("Long", &body, notebook))
        .await
        .expect("a note over the old ceiling must be accepted");

    let notes = client.list_notes().await.expect("notes");
    assert_eq!(
        note_body(&notes, id),
        body,
        "the long body did not round trip"
    );

    // Padded sizes are powers of two above the bucket table, so a body of this
    // size lands on exactly 8 MiB.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .expect("open db");
    let padded: i64 = sqlx::query_scalar("SELECT padded_size FROM objects WHERE id = ?")
        .bind(id.to_string())
        .fetch_one(&pool)
        .await
        .expect("padded size");
    assert_eq!(padded, 8 * 1024 * 1024);
    pool.close().await;

    let raw = std::fs::read(&db).expect("read sqlite");
    assert!(
        !String::from_utf8_lossy(&raw).contains("Okapi"),
        "note body leaked"
    );
}

/// Deliberately does not assert on the error message. Padded sizes are powers of
/// two, so an object past the 8 MiB ceiling makes a request body past
/// `MAX_OBJECT_BODY` and axum rejects it before `validate_object` runs. The
/// `padded_size` range check is covered by a unit test instead.
#[tokio::test]
async fn a_note_past_the_object_size_limit_is_refused() {
    let dir = std::env::temp_dir().join(format!("sealbook-hugenote-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "hugenote", "correct horse battery")
        .await
        .expect("register");
    let notebook = client
        .ensure_default_notebook()
        .await
        .expect("default notebook");

    let body = format!("Pangolin{}", "m".repeat(9 * 1024 * 1024));
    let result = client
        .put_note(Uuid::new_v4(), &note_json("Too long", &body, notebook))
        .await;
    assert!(result.is_err(), "a note past the ceiling must be refused");

    let notes = client.list_notes().await.expect("notes");
    assert!(
        notes.iter().all(|(_, json)| !json.contains("Pangolin")),
        "a refused note must not be stored"
    );
}

#[tokio::test]
async fn https_tls13_round_trip() {
    let dir = std::env::temp_dir().join(format!("sealbook-tls-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();

    let material = sealbook_server::tls::generate_self_signed().unwrap();
    let cert = material.cert_der.clone();
    let app = sealbook_server::app(&db_path).await.unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let handle = axum_server::Handle::new();
    let handle2 = handle.clone();
    let config = axum_server::tls_rustls::RustlsConfig::from_config(material.server_config);
    tokio::spawn(async move {
        axum_server::bind_rustls(addr, config)
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    let bound = loop {
        if let Some(a) = handle2.listening().await {
            break a;
        }
    };

    let mut client = SealbookClient::https(Some(cert)).unwrap();
    client
        .register(
            &format!("https://127.0.0.1:{}", bound.port()),
            "bob",
            "correct horse battery",
        )
        .await
        .expect("https register");
}

/// Pinning does not skip name verification, so the handshake is the only thing
/// that proves a configured SAN is served. The negative half keeps this from
/// passing on a certificate that happens to match any name.
#[tokio::test]
async fn a_configured_san_completes_a_handshake_and_an_unconfigured_one_does_not() {
    let dir = std::env::temp_dir().join(format!("sealbook-san-tls-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");

    let sans = sealbook_server::tls::TlsSans::parse("sealbook.lan").unwrap();
    let material = sealbook_server::tls::generate_self_signed_for(&sans).unwrap();
    let cert = material.cert_der.clone();
    let app = sealbook_server::app(db.to_str().unwrap()).await.unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let handle = axum_server::Handle::new();
    let handle2 = handle.clone();
    let config = axum_server::tls_rustls::RustlsConfig::from_config(material.server_config);
    tokio::spawn(async move {
        axum_server::bind_rustls(addr, config)
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    let bound = loop {
        if let Some(address) = handle2.listening().await {
            break address;
        }
    };

    // Each client reaches the loopback listener under the name being verified,
    // which is what serving on an address other than loopback looks like to
    // rustls without needing one in the test environment.
    let probe = |name: &str| {
        let tls =
            sealbook_client::pq_tls_config(sealbook_client::TrustAnchors::Pinned(cert.clone()))
                .unwrap();
        reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .resolve(name, SocketAddr::from(([127, 0, 0, 1], bound.port())))
            .build()
            .unwrap()
            .get(format!("https://{name}:{}/health", bound.port()))
            .send()
    };

    let configured = probe("sealbook.lan").await;
    assert!(
        configured.is_ok(),
        "a configured SAN must verify: {:?}",
        configured.err()
    );
    assert!(probe("sealbook.other").await.is_err());

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn classical_tls_client_is_rejected() {
    let dir = std::env::temp_dir().join(format!("sealbook-pq-only-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let material = sealbook_server::tls::generate_self_signed().unwrap();
    let cert = material.cert_der.clone();
    let app = sealbook_server::app(db.to_str().unwrap()).await.unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let handle = axum_server::Handle::new();
    let handle2 = handle.clone();
    let config = axum_server::tls_rustls::RustlsConfig::from_config(material.server_config);
    tokio::spawn(async move {
        axum_server::bind_rustls(addr, config)
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    let bound = loop {
        if let Some(address) = handle2.listening().await {
            break address;
        }
    };

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519);
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(cert.to_vec())).unwrap();
    let client_config = ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(client_config)
        .build()
        .unwrap();

    let result = client
        .get(format!("https://127.0.0.1:{}/health", bound.port()))
        .send()
        .await;
    assert!(
        result.is_err(),
        "classical-only TLS client unexpectedly connected"
    );
}

#[test]
fn rustls_prefers_post_quantum_kx() {
    assert!(sealbook_server::tls::preferred_kx_is_pq());
}

/// The mirror of `classical_tls_client_is_rejected`: the client must also
/// refuse a classical-only *server*, so that a TLS-terminating proxy cannot
/// silently downgrade the connection and reopen harvest-now-decrypt-later.
#[tokio::test]
async fn sealbook_client_refuses_a_classical_only_server() {
    let dir = std::env::temp_dir().join(format!("sealbook-client-pq-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let material = sealbook_server::tls::generate_self_signed().unwrap();
    let cert = material.cert_der.clone();
    let app = sealbook_server::app(db.to_str().unwrap()).await.unwrap();

    // Stand up a server that offers only classical X25519, imitating a proxy
    // that has not been configured for the hybrid group.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519);
    let key =
        rustls::pki_types::PrivateKeyDer::from_pem_slice(material.key_pem.as_bytes()).unwrap();
    let classical_config = rustls::ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();

    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let handle = axum_server::Handle::new();
    let handle2 = handle.clone();
    let config =
        axum_server::tls_rustls::RustlsConfig::from_config(std::sync::Arc::new(classical_config));
    tokio::spawn(async move {
        let _ = axum_server::bind_rustls(addr, config)
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await;
    });
    let bound = loop {
        if let Some(address) = handle2.listening().await {
            break address;
        }
    };

    let mut client = SealbookClient::https(Some(cert)).unwrap();
    let result = client
        .register(
            &format!("https://127.0.0.1:{}", bound.port()),
            "downgrade",
            "correct horse battery",
        )
        .await;
    let error = result.expect_err("sealbook-client accepted a classical-only TLS server");
    assert!(error.is_refused_handshake(), "{error:?}");
    assert!(!error.is_untrusted_certificate(), "{error:?}");
}

#[tokio::test]
async fn security_headers_are_present_on_all_responses() {
    let dir = std::env::temp_dir().join(format!("sealbook-sec-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();
    let base = spawn_http(&db_path).await;

    let resp = reqwest::Client::new()
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let h = resp.headers();
    assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(
        h.get("referrer-policy").unwrap(),
        "strict-origin-when-cross-origin"
    );
    assert_eq!(h.get("cross-origin-opener-policy").unwrap(), "same-origin");
    assert_eq!(
        h.get("cross-origin-resource-policy").unwrap(),
        "same-origin"
    );
    assert!(h
        .get("strict-transport-security")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("max-age=31536000"));
    assert!(h
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("default-src 'self'"));
}

#[tokio::test]
async fn crypto_profile_reports_hybrid_algorithms() {
    let dir = std::env::temp_dir().join(format!("sealbook-crypto-profile-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let profile: serde_json::Value = reqwest::Client::new()
        .get(format!("{base}/health/crypto"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(profile["server_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(profile["tls_version"], "TLS1.3");
    assert_eq!(profile["tls_kx_preferred"], "X25519MLKEM768");
    assert_eq!(profile["hpke_ciphersuite"], XWING_CIPHERSUITE);
    assert_eq!(profile["signature_algorithms"][0], "ML-DSA-65");
    assert_eq!(profile["signature_algorithms"][1], "Ed25519");
    assert_eq!(profile["phrase_recovery_scheme"], PHRASE_SCHEME);
    assert_eq!(profile["opaque_requires_device_proof"], true);
    // The Argon2 cost parameters must be visible, not just the algorithm name.
    assert!(profile["opaque_ksf"].as_str().unwrap().contains("m65536"));
}

#[tokio::test]
async fn a_client_tells_a_sealbook_server_from_anything_else() {
    use axum::http::StatusCode;
    use axum::routing::get;

    let dir = std::env::temp_dir().join(format!("sealbook-server-profile-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let base = spawn_http(dir.join("sealbook.db").to_str().unwrap()).await;
    let client = SealbookClient::plaintext_http();
    let profile = client.server_profile(&base).await.expect("a profile");
    assert_eq!(
        profile.server_version.as_deref(),
        Some(env!("CARGO_PKG_VERSION"))
    );

    let app = axum::Router::new()
        .route("/page/health/crypto", get(|| async { "<html></html>" }))
        .route(
            "/json/health/crypto",
            get(|| async { r#"{"status":"ok"}"# }),
        )
        .route(
            "/other/health/crypto",
            get(|| async { r#"{"protocol":"h2"}"# }),
        )
        .route(
            "/moved/health/crypto",
            get(move || async move {
                axum::response::Redirect::temporary(&format!("{base}/health/crypto"))
            }),
        )
        .route(
            "/down/health/crypto",
            get(|| async { StatusCode::BAD_GATEWAY }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for path in ["page", "json", "other", "moved", "missing"] {
        let error = client
            .server_profile(&format!("{other}/{path}"))
            .await
            .unwrap_err();
        assert!(
            matches!(error, sealbook_client::ClientError::NotSealbook),
            "{path}: {error}"
        );
    }
    let error = client
        .server_profile(&format!("{other}/down"))
        .await
        .unwrap_err();
    assert_eq!(error.http_status(), Some(502));
}

/// The central fix for the OPAQUE finding: an attacker who cannot sign as a
/// registered device must not be able to pull an OPAQUE credential response
/// out of the server, because that response is what enables an offline
/// password attack once Ristretto255 falls.
#[tokio::test]
async fn login_start_releases_no_opaque_response_without_a_device_proof() {
    let dir = std::env::temp_dir().join(format!("sealbook-login-proof-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "proofalice", "correct horse battery")
        .await
        .expect("register");
    let device_id = owner.state.as_ref().unwrap().device_id;

    let http = reqwest::Client::new();
    let challenge: LoginChallengeResponse = http
        .post(format!("{base}/v2/opaque/login/challenge"))
        .json(&LoginChallengeRequest {
            username: "proofalice".into(),
            device_id,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // The attacker sees the sealed challenge but cannot open it, so it guesses.
    let (request, _state) = client_login_start(b"guessed password").unwrap();
    let forged = LoginStartRequest {
        challenge_id: challenge.challenge_id,
        username: "proofalice".into(),
        device_id,
        challenge: vec![0u8; 32],
        request,
        device_signature: DualSignatureBody {
            mldsa: vec![0u8; 3309],
            ed25519: vec![0u8; 64],
        },
    };
    let response = http
        .post(format!("{base}/v2/opaque/login/start"))
        .json(&forged)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    let body = response.text().await.unwrap();
    assert!(
        !body.contains("response"),
        "login/start leaked an OPAQUE credential response: {body}"
    );
    // The happy path is covered by the register/login tests above; repeating a
    // genuine login here would exceed the per-username login rate limit.
}

/// Even with the correct challenge, the ML-DSA half of the signature must be
/// checked; an Ed25519-only forgery is exactly what a quantum attacker could
/// produce.
#[tokio::test]
async fn login_start_rejects_a_classically_valid_but_pq_forged_proof() {
    let dir = std::env::temp_dir().join(format!("sealbook-login-forge-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "forgealice", "correct horse battery")
        .await
        .expect("register");
    let (device_id, hpke_sk, ed25519_sk) = {
        let state = owner.state.as_ref().unwrap();
        (
            state.device_id,
            state.hpke_sk.clone(),
            state.ed25519_sk.clone(),
        )
    };

    let http = reqwest::Client::new();
    let challenge: LoginChallengeResponse = http
        .post(format!("{base}/v2/opaque/login/challenge"))
        .json(&LoginChallengeRequest {
            username: "forgealice".into(),
            device_id,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let opened = open_login_challenge(
        &DeviceHpkeSecret::from_bytes(hpke_sk),
        &DeviceHpkeWrap {
            enc: challenge.challenge_enc,
            ciphertext: challenge.challenge_ct,
            ciphersuite: XWING_CIPHERSUITE,
        },
    )
    .unwrap();

    let (request, _state) = client_login_start(b"correct horse battery").unwrap();
    let transcript = login_start_transcript(
        challenge.challenge_id,
        "forgealice",
        device_id,
        &opened,
        &request,
    );
    // Sign with the real Ed25519 key but an unrelated ML-DSA key.
    let (rogue_sk, _) = generate_device_signing().unwrap();
    let real_ed = sign(
        &DeviceSigningSecrets {
            mldsa_seed: rogue_sk.mldsa_seed.clone(),
            ed25519_sk,
        },
        &transcript,
    )
    .unwrap();
    let rogue = sign(&rogue_sk, &transcript).unwrap();

    let response = http
        .post(format!("{base}/v2/opaque/login/start"))
        .json(&LoginStartRequest {
            challenge_id: challenge.challenge_id,
            username: "forgealice".into(),
            device_id,
            challenge: opened.to_vec(),
            request,
            device_signature: DualSignatureBody {
                mldsa: rogue.mldsa,
                ed25519: real_ed.ed25519,
            },
        })
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
}

async fn post_auth(base: &str, request: &sealbook_core::AuthRequest) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{base}{}", request.path))
        .header("content-type", "application/json")
        .body(request.body.clone())
        .send()
        .await
        .unwrap()
}

/// Runs a login up to its last message and returns that message unsent.
async fn park_login(
    base: &str,
    state: &sealbook_core::CoreDeviceState,
    password: &str,
) -> sealbook_core::AuthRequest {
    let challenge =
        sealbook_core::login_challenge_request(&state.username, state.device_id).unwrap();
    let response = post_auth(base, &challenge).await;
    assert_eq!(response.status(), 200);
    let challenged = response.text().await.unwrap();

    let opaque = sealbook_core::opaque_login_start(password).unwrap();
    let starting = sealbook_core::login_start_request(state, &opaque.request, &challenged).unwrap();
    let response = post_auth(base, &starting.request).await;
    assert_eq!(response.status(), 200);
    let started = response.text().await.unwrap();

    sealbook_core::login_finish_request(
        state,
        &opaque.state,
        password,
        &starting.challenge,
        &started,
    )
    .unwrap()
}

/// Changing the password deletes every session, so a login started with the old
/// password must not be able to finish afterwards and mint a new one.
#[tokio::test]
async fn a_login_started_before_a_password_change_cannot_finish_after_it() {
    let dir = std::env::temp_dir().join(format!("sealbook-parked-change-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let old_password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "parkalice", old_password)
        .await
        .expect("register");
    let state = owner.core_state().unwrap();

    // Without a change in between, the same delayed finish is a normal login.
    let undisturbed = park_login(&base, &state, old_password).await;
    assert_eq!(post_auth(&base, &undisturbed).await.status(), 200);

    let parked = park_login(&base, &state, old_password).await;
    owner
        .change_password(old_password, "a different passphrase")
        .await
        .expect("password change");
    assert_eq!(post_auth(&base, &parked).await.status(), 401);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Recovery replaces the password too, so it has to end parked logins as well.
#[tokio::test]
async fn a_login_started_before_a_recovery_cannot_finish_after_it() {
    let dir = std::env::temp_dir().join(format!("sealbook-parked-recover-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let old_password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    let phrase = owner
        .register(&base, "parkbob", old_password)
        .await
        .expect("register");
    let state = owner.core_state().unwrap();

    let parked = park_login(&base, &state, old_password).await;
    SealbookClient::plaintext_http()
        .recover(&base, "parkbob", &phrase, "a different passphrase")
        .await
        .expect("recover");
    assert_eq!(post_auth(&base, &parked).await.status(), 401);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A recovery proof must satisfy both signature schemes. Forging only Ed25519,
/// which is what a quantum attacker could do, must not enroll a device.
#[tokio::test]
async fn recovery_rejects_a_proof_with_a_foreign_mldsa_signature() {
    let dir = std::env::temp_dir().join(format!("sealbook-recover-forge-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    let phrase = owner
        .register(&base, "forgebob", "correct horse battery")
        .await
        .expect("register");
    let entropy = entropy_from_phrase(&phrase).unwrap();

    let http = reqwest::Client::new();
    let (opaque_request, registration) = client_register_start(b"correct horse battery").unwrap();
    let start: RecoverStartResponse = http
        .post(format!("{base}/v2/recover/start"))
        .json(&signed_start(
            "forgebob",
            &entropy,
            phrase_lookup_id(&entropy).unwrap().to_vec(),
            opaque_request,
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let (hpke_sk, hpke_pk) = generate_device_hpke().unwrap();
    let (sign_sk, sign_pk) = generate_device_signing().unwrap();
    let device_id = Uuid::new_v4();
    let enrollment = enrollment_transcript(
        device_id,
        &sign_pk.mldsa_pk,
        &sign_pk.ed25519_pk,
        &hpke_pk.0,
    );
    let enrollment_sig = sign(&sign_sk, &enrollment).unwrap();
    let wrap = wrap_for_device(
        &hpke_pk,
        owner.collection_key().unwrap(),
        &WrapBinding {
            collection_id: owner.state.as_ref().unwrap().collection_id,
            key_epoch: owner.cached_key_epoch(),
        },
    )
    .unwrap();
    let pw = recovery_password(
        "correct horse battery",
        &start.opaque_response,
        registration,
        owner.collection_key().unwrap(),
    );
    let transcript = phrase_recovery_transcript(
        "forgebob",
        start.recovery_id,
        &start.challenge,
        device_id,
        &sign_pk.mldsa_pk,
        &sign_pk.ed25519_pk,
        &hpke_pk.0,
        &pw.payload,
    );
    let roster = recovery_roster(
        &start,
        &entropy,
        &sealbook_protocol::DevicePublicKeys {
            device_id,
            mldsa_pk: sign_pk.mldsa_pk.clone(),
            ed25519_pk: sign_pk.ed25519_pk.clone(),
            xwing_hpke_pk: hpke_pk.0.clone(),
        },
        owner.collection_key().unwrap(),
    );
    let genuine = sign_phrase_recovery(&entropy, &transcript).unwrap();
    // Swap in an ML-DSA signature derived from a different phrase.
    let foreign = sign_phrase_recovery(&[9u8; 32], &transcript).unwrap();

    let response = http
        .post(format!("{base}/v2/recover/finish"))
        .json(&RecoverFinishRequest {
            username: "forgebob".into(),
            recovery_id: start.recovery_id,
            challenge: start.challenge,
            phrase_proof: DualSignatureBody {
                mldsa: foreign.mldsa,
                ed25519: genuine.ed25519,
            },
            device: sealbook_protocol::DevicePublicKeys {
                device_id,
                mldsa_pk: sign_pk.mldsa_pk,
                ed25519_pk: sign_pk.ed25519_pk,
                xwing_hpke_pk: hpke_pk.0,
            },
            enrollment_signature: DualSignatureBody {
                mldsa: enrollment_sig.mldsa,
                ed25519: enrollment_sig.ed25519,
            },
            wrap: KeyWrapBody {
                recipient_kind: "device".into(),
                recipient_id: device_id.to_string(),
                hpke_enc: wrap.enc,
                wrapped_ck: wrap.ciphertext,
                ciphersuite: XWING_CIPHERSUITE.into(),
            },
            roster,
            upload: pw.upload,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    drop(hpke_sk);
}

/// `recover/start` must not hand out the recovery verification keys; only an
/// opaque lookup handle is accepted, and the wrap comes back without them.
#[tokio::test]
async fn recover_start_does_not_disclose_recovery_public_keys() {
    let dir = std::env::temp_dir().join(format!("sealbook-recover-disclose-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    let phrase = owner
        .register(&base, "lookupbob", "correct horse battery")
        .await
        .expect("register");
    let entropy = entropy_from_phrase(&phrase).unwrap();
    let public = sealbook_crypto::phrase_recovery_public(&entropy).unwrap();

    let body = reqwest::Client::new()
        .post(format!("{base}/v2/recover/start"))
        .json(&signed_start(
            "lookupbob",
            &entropy,
            phrase_lookup_id(&entropy).unwrap().to_vec(),
            client_register_start(b"correct horse battery").unwrap().0,
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();

    let encoded = URL_SAFE_NO_PAD.encode(&public.mldsa_pk);
    assert!(
        !body.contains(&encoded),
        "recover/start disclosed the ML-DSA recovery key"
    );
    let encoded = URL_SAFE_NO_PAD.encode(&public.ed25519_pk);
    assert!(
        !body.contains(&encoded),
        "recover/start disclosed the Ed25519 recovery key"
    );
}

/// A lookup that matched nothing must be answered like one that matched: the
/// handler takes trouble over an indistinguishable OPAQUE evaluation and phrase
/// wrap, which a response missing the collection and roster gives away. Anyone
/// holding a lookup id but not the phrase it came from could otherwise ask which
/// username it belongs to.
#[tokio::test]
async fn a_recovery_lookup_that_matched_nothing_is_answered_like_one_that_did() {
    let dir = std::env::temp_dir().join(format!("sealbook-recover-decoy-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    let phrase = owner
        .register(&base, "decoybob", "correct horse battery")
        .await
        .expect("register");
    let entropy = entropy_from_phrase(&phrase).unwrap();

    let http = reqwest::Client::new();
    let start = |username: &'static str, lookup_id: Vec<u8>| {
        let http = http.clone();
        let base = base.clone();
        async move {
            http.post(format!("{base}/v2/recover/start"))
                .json(&signed_start(
                    username,
                    &entropy,
                    lookup_id,
                    client_register_start(b"correct horse battery").unwrap().0,
                ))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json::<RecoverStartResponse>()
                .await
                .unwrap()
        }
    };

    let hit = start("decoybob", phrase_lookup_id(&entropy).unwrap().to_vec()).await;
    // A real username with a lookup id that is not its own, and a username that
    // does not exist at all.
    let wrong_lookup = start("decoybob", vec![1u8; 32]).await;
    let no_account = start("decoynobody", vec![1u8; 32]).await;

    for (case, username, miss) in [
        ("wrong lookup id", "decoybob", &wrong_lookup),
        ("no account", "decoynobody", &no_account),
    ] {
        let roster = miss
            .roster
            .as_ref()
            .unwrap_or_else(|| panic!("{case}: the miss withheld the roster the hit carried"));
        assert!(
            miss.collection_id.is_some(),
            "{case}: the miss withheld the collection id the hit carried"
        );
        // The dummy wrap used to name itself "dummy"; a real one names the
        // account the caller asked about.
        assert_eq!(miss.wrap.recipient_id, username);
        assert_eq!(hit.wrap.recipient_id, "decoybob");
        assert_eq!(miss.wrap.recipient_kind, hit.wrap.recipient_kind);
        assert_eq!(miss.wrap.ciphersuite, hit.wrap.ciphersuite);
        assert_eq!(miss.wrap.hpke_enc.len(), hit.wrap.hpke_enc.len());
        assert_eq!(miss.wrap.wrapped_ck.len(), hit.wrap.wrapped_ck.len());
        assert_eq!(miss.opaque_response.len(), hit.opaque_response.len());
        // Stripped from both, so neither helps anyone guessing phrases.
        assert!(roster.phrase_mldsa_pk.is_empty());
        assert!(roster.phrase_ed25519_pk.is_empty());
        assert_eq!(
            roster.signature.mldsa.len(),
            hit.roster.as_ref().unwrap().signature.mldsa.len()
        );
        for device in &roster.devices {
            sealbook_crypto::validate_device_hpke_public(&sealbook_crypto::DeviceHpkePublic(
                device.xwing_hpke_pk.clone(),
            ))
            .unwrap_or_else(|_| {
                panic!("{case}: the decoy's keys are not real ones, which is checkable")
            });
        }
    }

    // Neither of the two ways of telling a decoy apart from an account: a decoy
    // the whole server shares would be recognised from a lookup already known to
    // be a miss, and one made up per request would be caught by asking twice.
    assert_ne!(wrong_lookup.collection_id, no_account.collection_id);
    let again = start("decoynobody", vec![1u8; 32]).await;
    assert_eq!(no_account.collection_id, again.collection_id);
    assert_eq!(
        no_account.roster.as_ref().unwrap().mac,
        again.roster.as_ref().unwrap().mac
    );
    assert_eq!(no_account.wrap.wrapped_ck, again.wrap.wrapped_ck);

    // What the decoy must not change: the error for a phrase typed wrong is
    // still the phrase, not a roster that failed to verify.
    let (other_phrase, _) = sealbook_crypto::generate_phrase().unwrap();
    let mut mistaken = SealbookClient::plaintext_http();
    let error = mistaken
        .recover(&base, "decoybob", &other_phrase, "new password please")
        .await
        .expect_err("a recovery under the wrong phrase must fail");
    let message = error.to_string();
    assert!(
        !message.contains("roster"),
        "a wrong phrase reported a roster problem: {message}"
    );

    // And the account still recovers under the right phrase.
    let mut recovered = SealbookClient::plaintext_http();
    recovered
        .recover(&base, "decoybob", &phrase, "new password please")
        .await
        .expect("recover");
}

/// `pair/join` must not say whether a username exists. Its answer is a pair id
/// and nothing else, whatever the username, and a joining device's poll shows
/// nothing of the account either.
#[tokio::test]
async fn a_pairing_join_for_an_unknown_username_is_answered_like_one_for_an_account() {
    let dir = std::env::temp_dir().join(format!("sealbook-pair-decoy-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "pairbob", "correct horse battery")
        .await
        .expect("register");

    let http = reqwest::Client::new();
    let join = |username: &'static str| {
        let http = http.clone();
        let base = base.clone();
        async move {
            let device = sealbook_core::new_device().unwrap();
            let secrets = sealbook_crypto::DeviceSigningSecrets {
                mldsa_seed: URL_SAFE_NO_PAD.decode(&device.mldsa_seed).unwrap(),
                ed25519_sk: URL_SAFE_NO_PAD.decode(&device.ed25519_sk).unwrap(),
            };
            let started = sealbook_core::pair_start(username, &device.device, &secrets).unwrap();
            let joined: serde_json::Value = http
                .post(format!("{base}/v2/pair/join"))
                .header("content-type", "application/json")
                .body(started.body)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            let pair_id = joined["pair_id"].as_str().unwrap().to_string();
            let polled: serde_json::Value = http
                .get(format!("{base}/v2/pair/{pair_id}"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            (joined, polled)
        }
    };
    let keys = |value: &serde_json::Value| {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };

    let (hit, hit_poll) = join("pairbob").await;
    let (miss, miss_poll) = join("pairnobody").await;
    assert_eq!(keys(&hit), vec!["pair_id".to_string()]);
    assert_eq!(
        keys(&miss),
        keys(&hit),
        "a join told an unknown username apart"
    );
    assert_eq!(
        keys(&miss_poll),
        keys(&hit_poll),
        "a poll told an unknown username apart"
    );
    assert_eq!(miss_poll["status"], hit_poll["status"]);
    assert!(hit_poll.get("username").is_none() && hit_poll.get("device").is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

/// The OPAQUE evaluation is under the account's username, the OPRF key its
/// password is registered under, only for a start the phrase signed (audit
/// finding 4). Without that, anyone could evaluate password guesses here.
///
/// Everything else is evaluated under a name of the server's own, so it also
/// says nothing about the lookup: someone holding the account's lookup id but
/// not its phrase gets exactly what a wrong lookup id gets.
#[tokio::test]
async fn a_recovery_start_evaluates_the_password_oprf_only_for_the_phrase_holder() {
    let dir = std::env::temp_dir().join(format!("sealbook-recover-oprf-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    let phrase = owner
        .register(&base, "oprfbob", "correct horse battery")
        .await
        .expect("register");
    let entropy = entropy_from_phrase(&phrase).unwrap();
    let (_, other_entropy) = sealbook_crypto::generate_phrase().unwrap();
    let lookup_id = phrase_lookup_id(&entropy).unwrap().to_vec();

    // One registration request, reused: the response is a function of the
    // request and the name the server evaluates it under, so holding the request
    // still is what exposes the name.
    let (opaque_request, _) = client_register_start(b"correct horse battery").unwrap();
    let http = reqwest::Client::new();
    let start = |signer: [u8; 32], lookup_id: Vec<u8>| {
        let (http, base, opaque_request) = (http.clone(), base.clone(), opaque_request.clone());
        async move {
            http.post(format!("{base}/v2/recover/start"))
                .json(&signed_start("oprfbob", &signer, lookup_id, opaque_request))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json::<RecoverStartResponse>()
                .await
                .unwrap()
        }
    };

    let proven = start(entropy, lookup_id.clone()).await;
    let unproven = start(other_entropy, lookup_id.clone()).await;
    let miss = start(entropy, vec![1u8; 32]).await;
    let other_miss = start(other_entropy, vec![2u8; 32]).await;
    assert_ne!(
        proven.opaque_response, unproven.opaque_response,
        "a start without the phrase was evaluated under the username"
    );
    assert_ne!(
        unproven.collection_id, proven.collection_id,
        "a start without the phrase was answered from the account"
    );
    assert_eq!(
        unproven.opaque_response, miss.opaque_response,
        "the account's lookup id without its phrase is told apart from a miss"
    );
    assert_eq!(miss.opaque_response, other_miss.opaque_response);
}

/// Splitting login into a challenge request plus a start request must not halve
/// how many login attempts a user gets per minute: the two steps use separate
/// rate-limit buckets.
#[tokio::test]
async fn three_message_login_does_not_halve_the_login_rate_limit() {
    let dir = std::env::temp_dir().join(format!("sealbook-login-rate-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();
    let base = spawn_http(&db_path).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "ratealice", "correct horse battery")
        .await
        .expect("register");

    // register performs one login; three more must still succeed inside the
    // same window, which fails if challenge and start share a bucket.
    for attempt in 0..3 {
        client
            .login("correct horse battery")
            .await
            .unwrap_or_else(|err| panic!("login attempt {attempt} rejected: {err}"));
    }
}

/// The core of the fix: after revocation the removed device must not be able
/// to read anything, even data it had already synced. Marking it revoked is
/// not enough, because it still holds the old collection key.
#[tokio::test]
async fn revoking_a_device_rotates_the_collection_key() {
    let dir = std::env::temp_dir().join(format!("sealbook-rotate-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();
    let base = spawn_http(&db_path).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "rotalice", "correct horse battery")
        .await
        .expect("register");
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .expect("put");

    // Pair a second device, which then holds the same collection key.
    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "rotalice")
        .await
        .expect("approve");
    joiner
        .login("correct horse battery")
        .await
        .expect("joiner login");
    let stolen_key = joiner.collection_key().unwrap().as_bytes().to_vec();
    let joiner_device = joiner.state.as_ref().unwrap().device_id;
    assert_eq!(joiner.list_contacts().await.expect("joiner list").len(), 1);

    let epoch_before = owner.server_key_epoch().await.expect("epoch");
    assert_eq!(
        owner.cached_key_epoch(),
        epoch_before,
        "login must report the epoch its key wraps belong to"
    );

    // Revoke it from the owner device.
    let new_phrase = owner.revoke_device(joiner_device).await.expect("revoke");
    assert_eq!(new_phrase.split_whitespace().count(), 24);

    // The key actually changed, and the epoch advanced.
    let rotated_key = owner.collection_key().unwrap().as_bytes().to_vec();
    assert_ne!(
        rotated_key, stolen_key,
        "collection key was not rotated on revocation"
    );
    assert_eq!(
        owner.server_key_epoch().await.expect("epoch"),
        epoch_before + 1
    );
    assert_eq!(owner.cached_key_epoch(), epoch_before + 1);

    // The owner can still read its data, re-encrypted under the new key.
    let listed = owner.list_contacts().await.expect("owner list");
    assert_eq!(listed.len(), 1);
    assert!(listed[0].1.contains("Ada Lovelace"));

    // The revoked device's session is gone and it cannot log back in.
    assert!(
        joiner.list_contacts().await.is_err(),
        "revoked device still had a working session"
    );
    assert!(
        joiner.login("correct horse battery").await.is_err(),
        "revoked device was able to log back in"
    );

    // The property that actually matters: holding the old collection key is no
    // longer enough to read the stored ciphertext.
    let collection_id = owner.state.as_ref().unwrap().collection_id;
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let row = sqlx::query(
        "SELECT id, nonce, ciphertext, padded_size FROM objects WHERE tombstone = 0 LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;

    let object_id = Uuid::parse_str(&row.get::<String, _>("id")).unwrap();
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&row.get::<Vec<u8>, _>("nonce"));
    let encrypted = EncryptedObject {
        nonce,
        ciphertext: row.get("ciphertext"),
        padded_size: row.get::<i64, _>("padded_size") as usize,
    };
    let aad = object_aad(object_id.as_bytes(), collection_id.as_bytes());

    let old_key = CollectionKey::from_bytes(stolen_key.clone().try_into().unwrap());
    assert!(
        decrypt_object(&old_key, &encrypted, &aad).is_err(),
        "the revoked device's key still decrypts stored objects"
    );
    let new_key = CollectionKey::from_bytes(rotated_key.clone().try_into().unwrap());
    decrypt_object(&new_key, &encrypted, &aad)
        .expect("the rotated key must still open the re-encrypted object");

    let raw = std::fs::read(&db).expect("read sqlite");
    let hay = String::from_utf8_lossy(&raw);
    assert!(!hay.contains("Ada Lovelace"));
}

/// The old wrap must be deleted, not merely orphaned: if it survived, anyone
/// who recovered the revoked device's key could still unwrap the new key.
#[tokio::test]
async fn revocation_removes_the_old_key_wraps() {
    let dir = std::env::temp_dir().join(format!("sealbook-rotate-wraps-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();
    let base = spawn_http(&db_path).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "wrapalice", "correct horse battery")
        .await
        .expect("register");
    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "wrapalice")
        .await
        .expect("approve");
    joiner.login("correct horse battery").await.expect("login");
    let joiner_device = joiner.state.as_ref().unwrap().device_id;

    owner.revoke_device(joiner_device).await.expect("revoke");

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let wraps = sqlx::query("SELECT recipient_kind, recipient_id FROM key_wraps")
        .fetch_all(&pool)
        .await
        .unwrap();
    pool.close().await;
    assert!(
        !wraps
            .iter()
            .any(|row| row.get::<String, _>("recipient_id") == joiner_device.to_string()),
        "the revoked device's key wrap survived the rotation"
    );
    // Still exactly one wrap each for the remaining device and the phrase.
    assert_eq!(wraps.len(), 2);
}

/// The new phrase must work and the old one must not, since the collection key
/// it protected no longer exists.
#[tokio::test]
async fn rotation_issues_a_working_new_recovery_phrase() {
    let dir = std::env::temp_dir().join(format!("sealbook-rotate-phrase-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();
    let base = spawn_http(&db_path).await;

    let mut owner = SealbookClient::plaintext_http();
    let old_phrase = owner
        .register(&base, "phralice", "correct horse battery")
        .await
        .expect("register");
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Grace Hopper"}}"#,
        )
        .await
        .expect("put");
    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "phralice")
        .await
        .expect("approve");
    joiner.login("correct horse battery").await.expect("login");
    let joiner_device = joiner.state.as_ref().unwrap().device_id;

    let new_phrase = owner.revoke_device(joiner_device).await.expect("revoke");
    assert_ne!(new_phrase, old_phrase);

    let mut stale = SealbookClient::plaintext_http();
    assert!(
        stale
            .recover(&base, "phralice", &old_phrase, "correct horse battery")
            .await
            .is_err(),
        "the superseded recovery phrase still worked"
    );

    let mut fresh = SealbookClient::plaintext_http();
    fresh
        .recover(&base, "phralice", &new_phrase, "correct horse battery")
        .await
        .expect("recover with the new phrase");
    let listed = fresh.list_contacts().await.expect("list");
    assert_eq!(listed.len(), 1);
    assert!(listed[0].1.contains("Grace Hopper"));
}

/// A rotation carries the whole vault, so it must not be held to the small
/// request limit the rest of the API uses.
///
/// Under the previous blanket 256 KiB limit this failed with `413`, which meant
/// revocation did not happen at all: the device being removed kept a collection
/// key that still opened everything it had synced.
#[tokio::test]
async fn revoking_a_device_works_on_a_vault_larger_than_the_default_body_limit() {
    let dir = std::env::temp_dir().join(format!("sealbook-big-rotate-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();
    let base = spawn_http(&db_path).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "bigalice", "correct horse battery")
        .await
        .expect("register");

    // Roughly 4 KiB of plaintext each, so the rotation payload comfortably
    // exceeds the 256 KiB limit that applies to every other route.
    let filler = "x".repeat(3900);
    for index in 0..80 {
        owner
            .put_contact(
                Uuid::new_v4(),
                &format!(
                    r#"{{"@type":"Card","name":{{"full":"Contact {index}"}},"notes":"{filler}"}}"#
                ),
            )
            .await
            .expect("put");
    }

    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "bigalice")
        .await
        .expect("approve");
    joiner
        .login("correct horse battery")
        .await
        .expect("joiner login");
    let stolen_key = joiner.collection_key().unwrap().as_bytes().to_vec();
    let joiner_device = joiner.state.as_ref().unwrap().device_id;

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let stored: i64 = sqlx::query_scalar("SELECT SUM(padded_size) FROM objects")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        stored > 256 * 1024,
        "test is not exercising the limit: vault is only {stored} bytes"
    );

    owner
        .revoke_device(joiner_device)
        .await
        .expect("revoke a device holding a large vault");

    assert_ne!(
        owner.collection_key().unwrap().as_bytes().to_vec(),
        stolen_key,
        "collection key was not rotated"
    );
    let listed = owner.list_contacts().await.expect("owner list");
    assert_eq!(listed.len(), 80, "every object must survive the rotation");
    assert!(listed.iter().all(|(_, body)| body.contains("Contact")));
    assert!(
        joiner.list_contacts().await.is_err(),
        "revoked device still had a working session"
    );

    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The container health check has to negotiate the same PQ-only TLS the server
/// insists on, which is why it is built into the binary rather than done with
/// `curl`.
#[tokio::test]
async fn the_health_check_probes_a_live_pq_tls_server() {
    let dir = std::env::temp_dir().join(format!("sealbook-health-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();

    let material = sealbook_server::tls::generate_self_signed().unwrap();
    let app = sealbook_server::app(&db_path).await.unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let handle = axum_server::Handle::new();
    let listening = handle.clone();
    let config = axum_server::tls_rustls::RustlsConfig::from_config(material.server_config);
    tokio::spawn(async move {
        axum_server::bind_rustls(addr, config)
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    let bound = loop {
        if let Some(bound) = listening.listening().await {
            break bound;
        }
    };

    let target = format!("127.0.0.1:{}", bound.port());
    // The probe is synchronous, so it has to run off the runtime thread or the
    // server it is probing can never answer.
    tokio::task::spawn_blocking(move || sealbook_server::healthcheck::run(&target))
        .await
        .unwrap()
        .expect("health check should pass against a live server");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_health_check_fails_when_nothing_is_listening() {
    // Bind and drop, so the port is almost certainly free and definitely unserved.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let target = format!("127.0.0.1:{port}");
    let result = tokio::task::spawn_blocking(move || sealbook_server::healthcheck::run(&target))
        .await
        .unwrap();
    assert!(result.is_err(), "probe reported a dead server as healthy");
}

// ── Signed manifest: what a lying server looks like from the client side ──

/// Helper: a client registered with one contact, and the paths to its database.
async fn account_with_contacts(
    label: &str,
    count: usize,
) -> (std::path::PathBuf, String, SealbookClient) {
    let dir = std::env::temp_dir().join(format!("sealbook-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();
    let base = spawn_http(&db_path).await;
    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "manifestalice", "correct horse battery")
        .await
        .expect("register");
    for index in 0..count {
        client
            .put_contact(
                Uuid::new_v4(),
                &format!(r#"{{"@type":"Card","name":{{"full":"Contact {index}"}}}}"#),
            )
            .await
            .expect("put");
    }
    (db, base, client)
}

/// Withholding an object is what a server does to hide a contact's existence.
/// The manifest commits to the object count and to every id, so the client notices.
#[tokio::test]
async fn a_withheld_object_is_detected() {
    let (db, _base, mut client) = account_with_contacts("withhold", 3).await;
    assert_eq!(client.list_contacts().await.expect("list").len(), 3);

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query("DELETE FROM objects WHERE id = (SELECT id FROM objects LIMIT 1)")
        .execute(&pool)
        .await
        .unwrap();

    let error = client
        .list_contacts()
        .await
        .expect_err("a withheld object must not pass verification");
    assert!(
        error.to_string().contains("manifest"),
        "wrong error: {error}"
    );
    pool.close().await;
}

/// Serving an old ciphertext under the current revision number is the rollback
/// the content digest exists to catch: the revision still matches, the bytes do not.
#[tokio::test]
async fn a_substituted_ciphertext_is_detected() {
    let (db, _base, mut client) = account_with_contacts("rollback", 2).await;

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    // Swap in the other object's ciphertext, leaving every other column alone.
    let rows: Vec<(String, Vec<u8>, Vec<u8>)> =
        sqlx::query("SELECT id, nonce, ciphertext FROM objects ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.get("id"), row.get("nonce"), row.get("ciphertext")))
            .collect();
    sqlx::query("UPDATE objects SET nonce = ?, ciphertext = ? WHERE id = ?")
        .bind(&rows[1].1)
        .bind(&rows[1].2)
        .bind(&rows[0].0)
        .execute(&pool)
        .await
        .unwrap();

    let error = client
        .list_contacts()
        .await
        .expect_err("substituted ciphertext must not pass verification");
    assert!(
        error.to_string().contains("manifest"),
        "wrong error: {error}"
    );
    pool.close().await;
}

/// Rolling an object back to a genuinely earlier revision changes the revision the
/// manifest committed to, so it is caught as well.
#[tokio::test]
async fn a_rolled_back_revision_is_detected() {
    let (db, _base, mut client) = account_with_contacts("revision", 2).await;

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE objects SET revision = 1 WHERE revision = (SELECT MAX(revision) FROM objects)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let error = client
        .list_contacts()
        .await
        .expect_err("a rolled-back revision must not pass verification");
    assert!(
        error.to_string().contains("manifest"),
        "wrong error: {error}"
    );
    pool.close().await;
}

/// A write has to present the next manifest sequence, which is what serialises
/// two devices writing at once instead of letting one silently overwrite the other.
#[tokio::test]
async fn a_replayed_manifest_sequence_is_refused() {
    let (db, base, client) = account_with_contacts("replay", 1).await;
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let state = client.state.as_ref().unwrap();
    let token = state.session_token.clone().unwrap();
    let collection = state.collection_id;

    // Replay the stored manifest verbatim alongside a fresh object.
    let row = sqlx::query(
        "SELECT manifest_seq, key_epoch, latest_revision, object_count, digest, device_id,
                mldsa_sig, ed25519_sig FROM manifests",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let response = reqwest::Client::new()
        .put(format!("{base}/v2/collections/{collection}/objects"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "id": Uuid::new_v4(),
            "revision": row.get::<i64, _>("latest_revision") + 1,
            "nonce": URL_SAFE_NO_PAD.encode([7u8; 24]),
            "ciphertext": URL_SAFE_NO_PAD.encode([0u8; 272]),
            "padded_size": 256,
            "content_type": SEALED_CONTENT_TYPE,
            "tombstone": false,
            "manifest": {
                "manifest_seq": row.get::<i64, _>("manifest_seq"),
                "key_epoch": row.get::<i64, _>("key_epoch"),
                "latest_revision": row.get::<i64, _>("latest_revision") + 1,
                "object_count": row.get::<i64, _>("object_count"),
                "digest": URL_SAFE_NO_PAD.encode(row.get::<Vec<u8>, _>("digest")),
                "device_id": row.get::<String, _>("device_id"),
                "signature": {
                    "mldsa": URL_SAFE_NO_PAD.encode(row.get::<Vec<u8>, _>("mldsa_sig")),
                    "ed25519": URL_SAFE_NO_PAD.encode(row.get::<Vec<u8>, _>("ed25519_sig")),
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    pool.close().await;
}

/// A manifest that does not describe what the server now holds is refused, so a
/// stored manifest can always be handed to another device as the truth.
#[tokio::test]
async fn a_manifest_that_does_not_match_the_write_is_refused() {
    let (db, base, client) = account_with_contacts("mismatch", 1).await;
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let state = client.state.as_ref().unwrap();
    let token = state.session_token.clone().unwrap();
    let collection = state.collection_id;
    let row = sqlx::query("SELECT manifest_seq, key_epoch, latest_revision FROM manifests")
        .fetch_one(&pool)
        .await
        .unwrap();

    let response = reqwest::Client::new()
        .put(format!("{base}/v2/collections/{collection}/objects"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "id": Uuid::new_v4(),
            "revision": row.get::<i64, _>("latest_revision") + 1,
            "nonce": URL_SAFE_NO_PAD.encode([7u8; 24]),
            "ciphertext": URL_SAFE_NO_PAD.encode([0u8; 272]),
            "padded_size": 256,
            "content_type": SEALED_CONTENT_TYPE,
            "tombstone": false,
            "manifest": {
                "manifest_seq": row.get::<i64, _>("manifest_seq") + 1,
                "key_epoch": row.get::<i64, _>("key_epoch"),
                "latest_revision": row.get::<i64, _>("latest_revision") + 1,
                "object_count": 99,
                "digest": URL_SAFE_NO_PAD.encode([0u8; 32]),
                "device_id": state.device_id.to_string(),
                "signature": { "mldsa": "", "ed25519": "" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    pool.close().await;
}

// ── Account mutations need a device signature, not just a fresh token ──

/// A bearer token is no longer enough to replace the recovery wrap, which is how a
/// stolen token could destroy password-based recovery while looking legitimate.
#[tokio::test]
async fn a_password_change_without_a_device_signature_is_refused() {
    let dir = std::env::temp_dir().join(format!("sealbook-pwsig-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "pwsigalice", "correct horse battery")
        .await
        .expect("register");
    let token = owner
        .state
        .as_ref()
        .and_then(|state| state.session_token.clone())
        .unwrap();

    // Start a real transaction, so only the signature is missing.
    let (request, _state) =
        sealbook_crypto::opaque::client_register_start(b"attacker password").unwrap();
    let start: serde_json::Value = reqwest::Client::new()
        .post(format!("{base}/v2/account/password/start"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "request": URL_SAFE_NO_PAD.encode(&request) }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let response = reqwest::Client::new()
        .post(format!("{base}/v2/account/password"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "password_change_id": start["password_change_id"],
            "challenge": start["challenge"],
            "signature": { "mldsa": "", "ed25519": "" },
            "upload": URL_SAFE_NO_PAD.encode([0u8; 32]),
            "kdf_salt": URL_SAFE_NO_PAD.encode([0u8; 16]),
            "recovery_nonce": URL_SAFE_NO_PAD.encode([0u8; 24]),
            "recovery_wrapped_ck": URL_SAFE_NO_PAD.encode([0u8; 48]),
            "recovery_ciphersuite": "aead-recovery-argon2id-m65536-t3-p1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);

    // And the real thing still works.
    owner
        .change_password("correct horse battery", "a different passphrase")
        .await
        .expect("legitimate password change");
    assert!(owner.list_contacts().await.is_ok());
}

async fn authed_post(url: String, token: &str, body: String) -> String {
    reqwest::Client::new()
        .post(url)
        .bearer_auth(token)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap()
}

/// A request can pass its first checks and then wait for the write lock behind
/// the very change that locks its device out. It must not take effect after it.
#[tokio::test]
async fn an_operation_waiting_behind_its_own_revocation_is_refused() {
    let dir = std::env::temp_dir().join(format!("sealbook-revoke-race-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "racealice", password)
        .await
        .expect("register");
    let state = owner.core_state().unwrap();
    let token = state.session_token.clone().unwrap();
    let (collection, attachment) = (state.collection_id, Uuid::new_v4());
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query("CREATE TABLE saved_sessions AS SELECT * FROM sessions")
        .execute(&pool)
        .await
        .unwrap();

    let mut outcomes = Vec::new();
    // The account deletion is last, since nothing could follow it if it worked.
    for op in [
        "attachment-create",
        "attachment-commit",
        "attachment-delete",
        "username",
        "password",
        "delete",
    ] {
        for lockout in [
            "UPDATE devices SET revoked_at = 1",
            // What a password change, a rename or a recovery does.
            "DELETE FROM sessions",
        ] {
            let challenge = |kind: &str| {
                authed_post(format!("{base}/v2/{kind}/challenge"), &token, "{}".into())
            };
            let (method, path, body) = match op {
                "attachment-create" => {
                    let plan = sealbook_core::AttachmentPlan {
                        attachment_id: attachment,
                        key: String::new(),
                        byte_size: 1000,
                        padded_size: 1024,
                        chunk_size: 1024,
                        chunk_count: 1,
                    };
                    let request = sealbook_core::attachment_create_request(
                        &state,
                        collection,
                        &plan,
                        &challenge("attachments").await,
                    )
                    .unwrap();
                    ("POST", request.path, request.body)
                }
                "attachment-commit" => {
                    let request = sealbook_core::attachment_commit_request(
                        &state,
                        collection,
                        attachment,
                        &challenge("attachments").await,
                    )
                    .unwrap();
                    ("POST", request.path, request.body)
                }
                "attachment-delete" => {
                    let request = sealbook_core::attachment_delete_request(
                        &state,
                        collection,
                        attachment,
                        &challenge("attachments").await,
                    )
                    .unwrap();
                    ("DELETE", request.path, request.body)
                }
                "delete" => {
                    let request =
                        sealbook_core::delete_account_request(&state, &challenge("account").await)
                            .unwrap();
                    ("DELETE", request.path, request.body.into_bytes())
                }
                _ => {
                    let opaque = sealbook_core::opaque_register_start(password).unwrap();
                    let start =
                        sealbook_core::password_change_start_request(&opaque.request).unwrap();
                    let started = sealbook_core::password_change_start_accept(
                        &authed_post(format!("{base}{}", start.path), &token, start.body).await,
                    )
                    .unwrap();
                    let upload = sealbook_core::opaque_register_upload(
                        &opaque.state,
                        password,
                        &started.opaque_response,
                    )
                    .unwrap();
                    let request = if op == "password" {
                        sealbook_core::change_password_request(&state, &upload, &started)
                            .unwrap()
                            .request
                    } else {
                        sealbook_core::change_username_request(
                            &state,
                            "racebob",
                            &upload,
                            &challenge("account").await,
                        )
                        .unwrap()
                    };
                    ("POST", request.path, request.body.into_bytes())
                }
            };

            let mut revocation = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
            let request = tokio::spawn(
                reqwest::Client::new()
                    .request(method.parse().unwrap(), format!("{base}{path}"))
                    .bearer_auth(&token)
                    .header("content-type", "application/json")
                    .body(body)
                    .send(),
            );
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            assert!(!request.is_finished(), "{op} waits for the write lock");
            sqlx::query(lockout)
                .execute(&mut *revocation)
                .await
                .unwrap();
            revocation.commit().await.unwrap();

            let status = request.await.unwrap().unwrap().status().as_u16();
            outcomes.push((op, lockout, status));
            if op == "delete" && status != 401 {
                break;
            }
            for restore in [
                "UPDATE devices SET revoked_at = NULL",
                "INSERT OR REPLACE INTO sessions SELECT * FROM saved_sessions",
            ] {
                sqlx::query(restore).execute(&pool).await.unwrap();
            }
        }
    }
    let allowed: Vec<_> = outcomes
        .iter()
        .filter(|(_, _, status)| *status != 401)
        .collect();
    assert!(allowed.is_empty(), "not refused: {allowed:#?}");
    assert_eq!(outcomes.len(), 12);

    // Nothing was applied, so the account still opens as it was.
    owner.login(password).await.expect("login");
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same for a rotation, which would otherwise replace the collection key and
/// the recovery phrase from a session the account holder had just ended.
#[tokio::test]
async fn a_rotation_waiting_behind_its_own_lockout_is_refused() {
    let dir = std::env::temp_dir().join(format!("sealbook-rotate-race-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "rotateracealice", "correct horse battery")
        .await
        .expect("register");
    let epoch = owner.server_key_epoch().await.unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query("CREATE TABLE saved_sessions AS SELECT * FROM sessions")
        .execute(&pool)
        .await
        .unwrap();

    let mut outcomes = Vec::new();
    for lockout in ["UPDATE devices SET revoked_at = 1", "DELETE FROM sessions"] {
        let mut revocation = None;
        let result = owner
            // The gate runs once the rotation is signed, just before it is sent.
            .rotate_gated(&[], None, async |_| {
                let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
                revocation = Some(tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    sqlx::query(lockout).execute(&mut *tx).await.unwrap();
                    tx.commit().await.unwrap();
                }));
                Ok(())
            })
            .await;
        let revocation = revocation.expect("the rotation reached its gate");
        assert!(
            revocation.is_finished(),
            "the rotation waits for the write lock"
        );
        revocation.await.unwrap();
        outcomes.push((lockout, result.map(|_| ()).map_err(|e| e.to_string())));
        for restore in [
            "UPDATE devices SET revoked_at = NULL",
            "INSERT OR REPLACE INTO sessions SELECT * FROM saved_sessions",
        ] {
            sqlx::query(restore).execute(&pool).await.unwrap();
        }
    }
    assert!(
        outcomes
            .iter()
            .all(|(_, result)| matches!(result, Err(e) if e.contains("invalid token"))),
        "not refused as locked out: {outcomes:#?}"
    );
    assert_eq!(owner.server_key_epoch().await.unwrap(), epoch);

    // With its session intact, the same rotation goes through.
    owner
        .rotate_gated(&[], None, async |_| Ok(()))
        .await
        .expect("rotate");
    assert_eq!(owner.server_key_epoch().await.unwrap(), epoch + 1);
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same for a pairing approval, which would otherwise add a device to the
/// account from a session the account holder had just ended.
#[tokio::test]
async fn a_pairing_approval_waiting_behind_its_own_lockout_is_refused() {
    let dir = std::env::temp_dir().join(format!("sealbook-pair-race-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "pairracealice", "correct horse battery")
        .await
        .expect("register");
    let mut joiner = SealbookClient::plaintext_http();
    let pairing = joiner.pair_join(&base, "pairracealice").await.unwrap();
    let response = owner.pair_respond(&pairing.code).await.unwrap();
    joiner
        .pair_join_step(&pairing, "test device")
        .await
        .unwrap();
    let preview = owner
        .pair_preview_step(&response)
        .await
        .unwrap()
        .expect("the joining device has replied");
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query("CREATE TABLE saved_sessions AS SELECT * FROM sessions")
        .execute(&pool)
        .await
        .unwrap();

    let mut outcomes = Vec::new();
    for lockout in ["UPDATE devices SET revoked_at = 1", "DELETE FROM sessions"] {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let revocation = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            sqlx::query(lockout).execute(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
        });
        let result = owner.pair_approve(&response, &preview).await;
        assert!(
            revocation.is_finished(),
            "the approval waits for the write lock"
        );
        revocation.await.unwrap();
        let devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(&pool)
            .await
            .unwrap();
        outcomes.push((
            lockout,
            devices,
            result.map(|_| ()).map_err(|e| e.to_string()),
        ));
        for restore in [
            "UPDATE devices SET revoked_at = NULL",
            "INSERT OR REPLACE INTO sessions SELECT * FROM saved_sessions",
        ] {
            sqlx::query(restore).execute(&pool).await.unwrap();
        }
    }
    assert!(
        outcomes.iter().all(|(_, devices, result)| *devices == 1
            && matches!(result, Err(e) if e.contains("invalid token"))),
        "not refused as locked out: {outcomes:#?}"
    );

    // With its session intact, the same approval goes through.
    owner
        .pair_approve(&response, &preview)
        .await
        .expect("approve");
    assert_eq!(
        joiner
            .pair_join_step(&pairing, "test device")
            .await
            .unwrap(),
        PairJoinPoll::Ready
    );
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same for object writes, sent one at a time and as a batch.
#[tokio::test]
async fn an_object_write_waiting_behind_its_own_lockout_is_refused() {
    let dir = std::env::temp_dir().join(format!("sealbook-write-race-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "writeracealice", "correct horse battery")
        .await
        .expect("register");
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query("CREATE TABLE saved_sessions AS SELECT * FROM sessions")
        .execute(&pool)
        .await
        .unwrap();
    let card = r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#;

    let mut outcomes = Vec::new();
    for op in ["single", "batch"] {
        for lockout in ["UPDATE devices SET revoked_at = 1", "DELETE FROM sessions"] {
            let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
            let revocation = tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                sqlx::query(lockout).execute(&mut *tx).await.unwrap();
                tx.commit().await.unwrap();
            });
            let result = if op == "single" {
                owner.put_contact(Uuid::new_v4(), card).await
            } else {
                owner
                    .put_contacts(&[(Uuid::new_v4(), card), (Uuid::new_v4(), card)])
                    .await
            };
            assert!(
                revocation.is_finished(),
                "the {op} write waits for the write lock"
            );
            revocation.await.unwrap();
            outcomes.push((op, lockout, result.map_err(|e| e.to_string())));
            for restore in [
                "UPDATE devices SET revoked_at = NULL",
                "INSERT OR REPLACE INTO sessions SELECT * FROM saved_sessions",
            ] {
                sqlx::query(restore).execute(&pool).await.unwrap();
            }
        }
    }
    assert!(
        outcomes
            .iter()
            .all(|(_, _, result)| matches!(result, Err(e) if e.contains("invalid token"))),
        "not refused as locked out: {outcomes:#?}"
    );
    assert!(owner.list_contacts().await.unwrap().is_empty());

    // With its session intact, the same writes go through.
    owner.put_contact(Uuid::new_v4(), card).await.expect("put");
    owner
        .put_contacts(&[(Uuid::new_v4(), card), (Uuid::new_v4(), card)])
        .await
        .expect("batch");
    assert_eq!(owner.list_contacts().await.unwrap().len(), 3);
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Deleting an account needs a device signature too.
#[tokio::test]
async fn deleting_an_account_without_a_device_signature_is_refused() {
    let dir = std::env::temp_dir().join(format!("sealbook-delsig-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "delsigalice", "correct horse battery")
        .await
        .expect("register");
    let token = owner
        .state
        .as_ref()
        .and_then(|state| state.session_token.clone())
        .unwrap();

    let challenge: serde_json::Value = reqwest::Client::new()
        .post(format!("{base}/v2/account/challenge"))
        .bearer_auth(&token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let response = reqwest::Client::new()
        .delete(format!("{base}/v2/account"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "challenge_id": challenge["challenge_id"],
            "challenge": challenge["challenge"],
            "signature": { "mldsa": "", "ed25519": "" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert!(
        owner.list_contacts().await.is_ok(),
        "the account should still exist"
    );

    // The account holder's own device can still delete it.
    owner.delete_account().await.expect("delete");
}

/// An attachment challenge cannot authorise an account change, or the
/// attachment route's far higher rate limit would stand in for the account one.
#[tokio::test]
async fn an_attachment_challenge_cannot_authorise_an_account_change() {
    let dir = std::env::temp_dir().join(format!("sealbook-purpose-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "purposealice", "correct horse battery")
        .await
        .expect("register");
    let token = owner
        .state
        .as_ref()
        .and_then(|state| state.session_token.clone())
        .unwrap();
    let http = reqwest::Client::new();

    let challenge = attachment_challenge(&http, &base, &token).await;
    let request =
        sealbook_core::delete_account_request(&owner.core_state().unwrap(), &challenge).unwrap();
    let response = http
        .delete(format!("{base}{}", request.path))
        .bearer_auth(&token)
        .header("content-type", "application/json")
        .body(request.body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert!(
        owner.list_contacts().await.is_ok(),
        "the account should still exist"
    );
}

/// Renaming an account is signed, and the signature covers the new name.
#[tokio::test]
async fn renaming_an_account_is_signed_and_keeps_the_vault_readable() {
    let dir = std::env::temp_dir().join(format!("sealbook-rename-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "renamealice", "correct horse battery")
        .await
        .expect("register");
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .expect("put");

    owner
        .change_username("renamedalice", "correct horse battery")
        .await
        .expect("rename");
    assert_eq!(owner.list_contacts().await.expect("list").len(), 1);
}

// ── Rotation on phrase change and recovery ──

/// Changing the phrase rotates the key, so the phrase it replaces cannot open the
/// vault any more — the wrap an old holder captured no longer decrypts.
#[tokio::test]
async fn changing_the_phrase_rotates_the_key_and_retires_the_old_one() {
    let dir = std::env::temp_dir().join(format!("sealbook-phrase-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut owner = SealbookClient::plaintext_http();
    let old_phrase = owner
        .register(&base, "phrasealice", "correct horse battery")
        .await
        .expect("register");
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .expect("put");
    let key_before = owner.collection_key().unwrap().as_bytes().to_vec();

    let new_phrase = owner.change_phrase().await.expect("change phrase");
    assert_ne!(new_phrase, old_phrase);
    assert_ne!(
        owner.collection_key().unwrap().as_bytes().to_vec(),
        key_before,
        "changing the phrase must rotate the collection key"
    );
    assert_eq!(owner.list_contacts().await.expect("list").len(), 1);

    // The retired phrase cannot recover any more.
    let mut stale = SealbookClient::plaintext_http();
    assert!(
        stale
            .recover(&base, "phrasealice", &old_phrase, "correct horse battery")
            .await
            .is_err(),
        "the replaced phrase must no longer recover the account"
    );

    // The new one can.
    let mut fresh = SealbookClient::plaintext_http();
    fresh
        .recover(&base, "phrasealice", &new_phrase, "correct horse battery")
        .await
        .expect("recover with the new phrase");
    assert_eq!(fresh.list_contacts().await.expect("list").len(), 1);
}

/// Recovery rotates too, so a phrase someone else has a copy of stops working the
/// moment it is used once.
#[tokio::test]
async fn recovery_rotates_the_key_so_the_used_phrase_stops_working() {
    let dir = std::env::temp_dir().join(format!("sealbook-recrot-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut owner = SealbookClient::plaintext_http();
    let phrase = owner
        .register(&base, "recrotalice", "correct horse battery")
        .await
        .expect("register");
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .expect("put");

    let mut recovered = SealbookClient::plaintext_http();
    let replacement = recovered
        .recover(&base, "recrotalice", &phrase, "correct horse battery")
        .await
        .expect("recover");
    assert_eq!(recovered.list_contacts().await.expect("list").len(), 1);
    assert_ne!(replacement, phrase, "recovery must issue a new phrase");

    // Someone else holding a copy of the phrase that was just used gets nothing.
    let mut attacker = SealbookClient::plaintext_http();
    assert!(
        attacker
            .recover(&base, "recrotalice", &phrase, "correct horse battery")
            .await
            .is_err(),
        "the used phrase must not work a second time"
    );
}

// ── Quotas and pagination ──

#[tokio::test]
async fn a_write_past_the_object_quota_is_refused() {
    let dir = std::env::temp_dir().join(format!("sealbook-quota-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = sealbook_server::app_with_limits(
        db.to_str().unwrap(),
        sealbook_server::Limits {
            max_objects: 2,
            max_bytes: 1024 * 1024,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let base = format!("http://{addr}");

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "quotaalice", "correct horse battery")
        .await
        .expect("register");
    for index in 0..2 {
        owner
            .put_contact(
                Uuid::new_v4(),
                &format!(r#"{{"@type":"Card","name":{{"full":"Contact {index}"}}}}"#),
            )
            .await
            .expect("put within quota");
    }
    let error = owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"One too many"}}"#,
        )
        .await
        .expect_err("a third object must be refused");
    assert!(error.to_string().contains("quota"), "wrong error: {error}");

    // Updating an object that already exists is still allowed at the ceiling.
    let existing = owner.list_contacts().await.expect("list")[0].0;
    owner
        .put_contact(
            existing,
            r#"{"@type":"Card","name":{"full":"Contact edited"}}"#,
        )
        .await
        .expect("an update must not count as a new object");
}

/// The log keeps a full copy of every write, so it has to be held to its budget
/// as the writes land: the periodic sweep is minutes apart, which is long enough
/// to fill a disk.
#[tokio::test]
async fn rewriting_an_object_does_not_grow_the_revision_log_past_its_budget() {
    let dir = std::env::temp_dir().join(format!("sealbook-log-budget-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let max_bytes = 256 * 1024;
    let app = sealbook_server::app_with_limits(
        db.to_str().unwrap(),
        sealbook_server::Limits {
            max_bytes,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(
            &format!("http://{addr}"),
            "logalice",
            "correct horse battery",
        )
        .await
        .expect("register");
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let id = Uuid::new_v4();
    let filler = "x".repeat(40_000);
    // The first half one object at a time, the rest through the batch route.
    for edit in 0..40 {
        let card =
            format!(r#"{{"@type":"Card","name":{{"full":"Edit {edit}"}},"filler":"{filler}"}}"#);
        if edit < 20 {
            owner.put_contact(id, &card).await.expect("put");
        } else {
            owner.put_contacts(&[(id, &card)]).await.expect("put batch");
        }
        let (logged, largest, newest): (i64, i64, i64) = sqlx::query_as(
            "SELECT SUM(padded_size), MAX(padded_size), MAX(revision) FROM object_revisions",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            logged <= max_bytes + max_bytes / 4 + largest,
            "edit {edit}: the log holds {logged} bytes against a budget of {max_bytes}"
        );
        let live: i64 = sqlx::query_scalar("SELECT revision FROM objects WHERE id = ?")
            .bind(id.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(newest, live, "the newest revision is never the one dropped");
    }
    let listed = owner.list_contacts().await.expect("list");
    assert!(listed[0].1.contains("Edit 39"));

    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// One IPv6 customer holds a whole /64, so a limit on the full address is none.
#[tokio::test]
async fn pairing_limits_count_an_ipv6_network_as_one_caller() {
    use tower::ServiceExt;

    let dir = std::env::temp_dir().join(format!("sealbook-pair-limit-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let app = sealbook_server::app(dir.join("sealbook.db").to_str().unwrap())
        .await
        .unwrap();
    let reply = serde_json::json!({ "hello": URL_SAFE_NO_PAD.encode([0u8; 64]) }).to_string();
    let call = |method: &'static str, path: String, address: String| {
        let app = app.clone();
        let reply = reply.clone();
        async move {
            let mut request = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(reply))
                .unwrap();
            let peer = SocketAddr::new(address.parse().unwrap(), 1);
            request
                .extensions_mut()
                .insert(axum::extract::ConnectInfo(peer));
            app.oneshot(request).await.unwrap().status()
        }
    };

    let id = Uuid::new_v4();
    for (method, path, limit) in [
        ("GET", format!("/v2/pair/{id}"), 240),
        ("POST", format!("/v2/pair/{id}/confirm"), 30),
    ] {
        for host in 1..=limit {
            let status = call(method, path.clone(), format!("2001:db8:1:2::{host:x}")).await;
            assert_eq!(status, 404, "{method} {path} number {host}");
        }
        let same_network = call(method, path.clone(), "2001:db8:1:2:ffff::1".into()).await;
        assert_eq!(same_network, 429, "{method} {path}");
        let elsewhere = call(method, path.clone(), "2001:db8:2:2::1".into()).await;
        assert_eq!(elsewhere, 404, "{method} {path}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Deleting an object has to give its quota slot back.
///
/// A tombstone stays a row, and nothing compacts it, so counting one against
/// `max_objects` meant a vault that had been filled and emptied was permanently
/// full: every further write was refused although the account held nothing.
#[tokio::test]
async fn a_deleted_object_frees_its_quota_slot() {
    let dir = std::env::temp_dir().join(format!("sealbook-churn-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = sealbook_server::app_with_limits(
        db.to_str().unwrap(),
        sealbook_server::Limits {
            max_objects: 2,
            max_bytes: 1024 * 1024,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let base = format!("http://{addr}");

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "churnalice", "correct horse battery")
        .await
        .expect("register");

    let first = Uuid::new_v4();
    owner
        .put_contact(first, r#"{"@type":"Card","name":{"full":"First"}}"#)
        .await
        .expect("put first");
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Second"}}"#,
        )
        .await
        .expect("put second");
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"One too many"}}"#,
        )
        .await
        .expect_err("the vault is full");

    owner.delete_contact(first).await.expect("delete");

    // The tombstone still occupies a row, but the account holds one object, so
    // there is room for another.
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Replacement"}}"#,
        )
        .await
        .expect("a deleted object must free its slot");
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Still too many"}}"#,
        )
        .await
        .expect_err("the live ceiling still applies");

    let listed = owner.list_contacts().await.expect("list");
    assert_eq!(listed.len(), 2, "wrong live contents: {listed:?}");

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn the_change_feed_paginates() {
    let (_db, base, mut client) = account_with_contacts("paginate", 5).await;
    let state = client.state.as_ref().unwrap();
    let token = state.session_token.clone().unwrap();
    let collection = state.collection_id;

    let page: serde_json::Value = reqwest::Client::new()
        .get(format!(
            "{base}/v2/collections/{collection}/changes?after=0&limit=2"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page["objects"].as_array().unwrap().len(), 2);
    assert_eq!(page["has_more"], serde_json::json!(true));

    // Walking the pages reaches everything, which is what the client does.
    assert_eq!(client.list_contacts().await.expect("list").len(), 5);
}

#[tokio::test]
async fn a_changes_page_is_bounded_by_bytes_and_not_only_by_count() {
    let dir = std::env::temp_dir().join(format!("sealbook-bytecap-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "bytecap", "correct horse battery")
        .await
        .expect("register");
    let notebook = owner
        .ensure_default_notebook()
        .await
        .expect("default notebook");

    // Padded sizes are powers of two, so each of these pads to 4 MiB and three
    // of them cannot share one 8 MiB page.
    for index in 0..3 {
        owner
            .put_note(
                Uuid::new_v4(),
                &note_json(
                    &format!("big {index}"),
                    &"m".repeat(3 * 1024 * 1024),
                    notebook,
                ),
            )
            .await
            .expect("put a large note");
    }

    let state = owner.state.as_ref().unwrap();
    let token = state.session_token.clone().unwrap();
    let collection = state.collection_id;
    // `limit` well past the object count, so a page cut can only be the byte
    // ceiling doing it.
    let page: serde_json::Value = reqwest::Client::new()
        .get(format!(
            "{base}/v2/collections/{collection}/changes?after=0&limit=2000&snapshot=true"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let served = page["objects"].as_array().unwrap();
    assert_eq!(
        page["has_more"],
        serde_json::json!(true),
        "a page holding the whole vault was not cut"
    );
    let bytes: u64 = served
        .iter()
        .map(|object| object["padded_size"].as_u64().unwrap())
        .sum();
    assert!(
        bytes <= 8 * 1024 * 1024,
        "a page carried {bytes} bytes of ciphertext"
    );
    let large = served
        .iter()
        .filter(|object| object["padded_size"].as_u64().unwrap() == 4 * 1024 * 1024)
        .count();
    assert!(
        (1..3).contains(&large),
        "the page served {large} of the three large notes"
    );

    assert_eq!(owner.list_notes().await.expect("notes").len(), 3);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn authenticated_reads_are_metered_per_account_and_route() {
    let (dir, base, client) = account_with_contacts("readcap", 1).await;
    let state = client.state.as_ref().unwrap();
    let token = state.session_token.clone().unwrap();
    let collection = state.collection_id;
    let http = reqwest::Client::new();

    let mut refused_after = None;
    for attempt in 1..=700 {
        let status = http
            .get(format!(
                "{base}/v2/collections/{collection}/changes?after=0&limit=1"
            ))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .status();
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            refused_after = Some(attempt);
            break;
        }
        assert!(status.is_success(), "unexpected {status} on read {attempt}");
    }
    let refused_after = refused_after.expect("an unmetered read route must become metered");
    assert!(
        refused_after > 100,
        "the budget has to leave room for a full sync, refused after {refused_after}"
    );

    // Per route, so exhausting the change feed does not take the manifest with
    // it: a client that has been throttled on one read can still check another.
    let manifest = http
        .get(format!("{base}/v2/collections/{collection}/manifest"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert!(manifest.status().is_success(), "{}", manifest.status());

    let _ = std::fs::remove_dir_all(&dir);
}

/// A rotation installs a new password KDF salt and a new recovery-phrase record.
#[tokio::test]
async fn the_incremental_manifest_digest_matches_a_full_rebuild() {
    use sealbook_crypto::{manifest_digest, ManifestDigestEntry};

    let dir = std::env::temp_dir().join(format!("sealbook-digest-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_file = dir.join("sealbook.db");
    let base = spawn_http(db_file.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "digestalice", "correct horse battery")
        .await
        .expect("register");

    // Ids with a chosen first byte, so objects deliberately share buckets: three
    // in bucket 0x11, three in 0x11 again after replacement, and some spread out.
    let id_in_bucket = |bucket: u8, tail: u8| {
        let mut bytes = [0u8; 16];
        bytes[0] = bucket;
        bytes[15] = tail;
        Uuid::from_bytes(bytes)
    };

    let mut ids = Vec::new();
    for tail in 0..6u8 {
        ids.push(id_in_bucket(0x11, tail));
    }
    for tail in 0..4u8 {
        ids.push(id_in_bucket(0xff, tail));
    }
    ids.push(id_in_bucket(0x00, 1));
    for (index, id) in ids.iter().enumerate() {
        owner
            .put_contact(
                *id,
                &format!(r#"{{"@type":"Card","name":{{"full":"Contact {index}"}}}}"#),
            )
            .await
            .expect("put");
    }

    // Replacements inside a shared bucket, then deletes, then a write after the
    // deletes — each one exercises a different branch of the bucket update.
    owner
        .put_contact(
            ids[0],
            r#"{"@type":"Card","name":{"full":"Edited nought"}}"#,
        )
        .await
        .expect("replace");
    owner
        .put_contact(ids[7], r#"{"@type":"Card","name":{"full":"Edited seven"}}"#)
        .await
        .expect("replace");
    owner.delete_contact(ids[2]).await.expect("delete");
    owner.delete_contact(ids[8]).await.expect("delete");
    owner
        .put_contact(
            id_in_bucket(0x11, 99),
            r#"{"@type":"Card","name":{"full":"Late"}}"#,
        )
        .await
        .expect("put after delete");

    // What the digest should be, computed the way a client does: one pass over
    // every entry, tombstones included.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_file.display()))
        .await
        .unwrap();
    let rows = sqlx::query("SELECT id, revision, tombstone, content_digest FROM objects")
        .fetch_all(&pool)
        .await
        .unwrap();
    let entries: Vec<ManifestDigestEntry> = rows
        .iter()
        .map(|row| {
            let mut content_digest = [0u8; 32];
            content_digest.copy_from_slice(&row.get::<Vec<u8>, _>("content_digest"));
            ManifestDigestEntry {
                id: Uuid::parse_str(&row.get::<String, _>("id")).unwrap(),
                revision: row.get::<i64, _>("revision") as u64,
                tombstone: row.get::<i64, _>("tombstone") != 0,
                content_digest,
            }
        })
        .collect();
    let expected = manifest_digest(&entries);

    let stored: Vec<u8> = sqlx::query_scalar("SELECT digest FROM manifests")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        stored,
        expected.to_vec(),
        "the stored manifest digest drifted from the objects"
    );

    // And the state's own count has to match the rows, since the root binds it.
    let (counted, real): (i64, i64) = (
        sqlx::query_scalar("SELECT object_count FROM manifest_digest_state")
            .fetch_one(&pool)
            .await
            .unwrap(),
        sqlx::query_scalar("SELECT COUNT(*) FROM objects")
            .fetch_one(&pool)
            .await
            .unwrap(),
    );
    assert_eq!(counted, real, "the bucket state's object count drifted");
    assert_eq!(real, 12, "wrong number of rows: {real}");
    pool.close().await;

    // A rotation rebuilds the state from scratch; the digest must land in the
    // same place the incremental path would have.
    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "digestalice")
        .await
        .expect("approve");
    joiner.login("correct horse battery").await.expect("login");
    let joiner_device = joiner.state.as_ref().unwrap().device_id;
    owner.revoke_device(joiner_device).await.expect("revoke");

    // Still writable, which means the rebuilt state still agrees with the client.
    owner
        .put_contact(
            id_in_bucket(0x11, 200),
            r#"{"@type":"Card","name":{"full":"After rotation"}}"#,
        )
        .await
        .expect("a write after a rotation must agree with the rebuilt state");

    let listed = owner.list_contacts().await.expect("list");
    assert_eq!(listed.len(), 11, "wrong live contents: {listed:?}");

    let _ = std::fs::remove_dir_all(dir);
}

/// A rotation must not be able to tombstone an object it is re-encrypting.
#[tokio::test]
async fn a_rotation_that_tombstones_a_live_object_is_refused() {
    use sealbook_crypto::{
        generate_phrase, phrase_lookup_id, phrase_recovery_public, wrap_for_device,
        wrap_for_phrase, DeviceHpkePublic, PHRASE_CIPHERSUITE, PHRASE_SCHEME,
    };
    use sealbook_protocol::{ManifestBody, PhraseRecoveryBody, RotateRequest, RotatedObject};

    let dir = std::env::temp_dir().join(format!("sealbook-rot-tomb-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner.register(&base, "tombalice", password).await.unwrap();
    let object_id = Uuid::new_v4();
    owner
        .put_contact(
            object_id,
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .expect("put");

    let state = owner.state.as_ref().unwrap();
    let (collection_id, device_id, token) = (
        state.collection_id,
        state.device_id,
        state.session_token.clone().unwrap(),
    );
    let http = reqwest::Client::new();
    let device = owner
        .list_devices()
        .await
        .expect("roster")
        .into_iter()
        .find(|candidate| candidate.device_id == device_id)
        .expect("the registering device must be enrolled");

    // Wraps the server will accept, so that the request reaches the object checks
    // rather than being turned away earlier.
    let new_ck = CollectionKey::generate();
    let (_phrase, entropy) = generate_phrase().unwrap();
    let device_wrap = wrap_for_device(
        &DeviceHpkePublic(device.xwing_hpke_pk.clone()),
        &new_ck,
        &WrapBinding {
            collection_id,
            key_epoch: owner.server_key_epoch().await.unwrap() + 1,
        },
    )
    .expect("wrap for device");
    let phrase_wrap = wrap_for_phrase(
        &entropy,
        &new_ck,
        &WrapBinding {
            collection_id,
            key_epoch: owner.server_key_epoch().await.unwrap() + 1,
        },
    )
    .expect("wrap for phrase");
    let phrase_public = phrase_recovery_public(&entropy).unwrap();
    let key_epoch = owner.server_key_epoch().await.unwrap() + 1;

    // The live object, re-sent as a tombstone. Empty ciphertext and a zero padded
    // size are the shape a tombstone is allowed to have, so only the flag itself
    // is wrong.
    let request = RotateRequest {
        key_epoch,
        revoke_device_ids: Vec::new(),
        key_wraps: vec![
            KeyWrapBody {
                recipient_kind: "device".into(),
                recipient_id: device_id.to_string(),
                hpke_enc: device_wrap.enc,
                wrapped_ck: device_wrap.ciphertext,
                ciphersuite: XWING_CIPHERSUITE.into(),
            },
            KeyWrapBody {
                recipient_kind: "phrase".into(),
                recipient_id: "tombalice".into(),
                hpke_enc: phrase_wrap.nonce.to_vec(),
                wrapped_ck: phrase_wrap.ciphertext,
                ciphersuite: PHRASE_CIPHERSUITE.into(),
            },
        ],
        phrase_recovery: PhraseRecoveryBody {
            mldsa_pk: phrase_public.mldsa_pk.clone(),
            ed25519_pk: phrase_public.ed25519_pk.clone(),
            lookup_id: phrase_lookup_id(&entropy).unwrap().to_vec(),
            scheme: PHRASE_SCHEME.into(),
        },
        objects: vec![RotatedObject {
            id: object_id,
            revision: 2,
            nonce: Vec::new(),
            ciphertext: Vec::new(),
            padded_size: 0,
            content_type: SEALED_CONTENT_TYPE.into(),
            tombstone: true,
        }],
        manifest: ManifestBody {
            manifest_seq: 3,
            key_epoch,
            latest_revision: 2,
            object_count: 1,
            digest: vec![0u8; 32],
            device_id,
            signature: DualSignatureBody {
                mldsa: Vec::new(),
                ed25519: Vec::new(),
            },
        },
        rotation_signature: DualSignatureBody {
            mldsa: Vec::new(),
            ed25519: Vec::new(),
        },
        roster: hand_roster(
            collection_id,
            2,
            key_epoch,
            vec![device.clone()],
            phrase_public.mldsa_pk.clone(),
            phrase_public.ed25519_pk.clone(),
            sealbook_crypto::RosterSigner::Device(device_id),
            &DeviceSigningSecrets {
                mldsa_seed: owner.state.as_ref().unwrap().mldsa_seed.clone(),
                ed25519_sk: owner.state.as_ref().unwrap().ed25519_sk.clone(),
            },
            &new_ck,
        ),
        drop_tombstones: Vec::new(),
    };

    let response = http
        .post(format!("{base}/v2/collections/{collection_id}/rotate"))
        .bearer_auth(&token)
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    let body = response.text().await.unwrap();
    assert!(
        body.contains("tombstone"),
        "refused for the wrong reason: {body}"
    );

    // And the two tables still agree: the object is live in both.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let live: i64 = sqlx::query_scalar("SELECT tombstone FROM objects WHERE id = ?")
        .bind(object_id.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(live, 0, "the object must still be live");
    let tombstoned_revisions: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM object_revisions WHERE tombstone = 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(tombstoned_revisions, 0, "a delete was logged anyway");
    pool.close().await;

    let _ = std::fs::remove_dir_all(dir);
}

/// able to modify a rotation body could therefore swap in a `lookup_id` and phrase
/// verification key it controlled, and then enrol a device of its own through the
/// recovery flow.
///
/// Built by hand rather than through the client, because the point is a body that
/// was modified *after* it was signed, which a client will never produce.
#[tokio::test]
async fn a_rotation_whose_recovery_material_was_modified_after_signing_is_refused() {
    use sealbook_crypto::{
        generate_phrase, key_rotation_transcript, key_wraps_digest, manifest_digest,
        manifest_transcript, phrase_lookup_id, phrase_recovery_public, rotated_objects_digest,
        rotation_phrase_payload, wrap_for_device, wrap_for_phrase, DeviceHpkePublic,
        ObjectDigestEntry, WrapDigestEntry, PHRASE_CIPHERSUITE, PHRASE_SCHEME,
    };
    use sealbook_protocol::{ManifestBody, PhraseRecoveryBody, RotateRequest};

    let dir = std::env::temp_dir().join(format!("sealbook-rot-tamper-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "tamperalice", password)
        .await
        .unwrap();

    let state = owner.state.as_ref().unwrap();
    let (collection_id, device_id, token) = (
        state.collection_id,
        state.device_id,
        state.session_token.clone().unwrap(),
    );
    let secrets = DeviceSigningSecrets {
        mldsa_seed: state.mldsa_seed.clone(),
        ed25519_sk: state.ed25519_sk.clone(),
    };
    let http = reqwest::Client::new();

    // The device's X-Wing public key, to wrap the new collection key to it.
    let device = owner
        .list_devices()
        .await
        .expect("roster")
        .into_iter()
        .find(|candidate| candidate.device_id == device_id)
        .expect("the registering device must be enrolled");

    // A rotation of an empty vault: no objects to re-encrypt, so the only moving
    // parts are the wraps, the recovery record and the manifest.
    let new_ck = CollectionKey::generate();
    let (_phrase, entropy) = generate_phrase().unwrap();
    let device_wrap = wrap_for_device(
        &DeviceHpkePublic(device.xwing_hpke_pk.clone()),
        &new_ck,
        &WrapBinding {
            collection_id,
            key_epoch: owner.server_key_epoch().await.unwrap() + 1,
        },
    )
    .expect("wrap for device");
    let phrase_wrap = wrap_for_phrase(
        &entropy,
        &new_ck,
        &WrapBinding {
            collection_id,
            key_epoch: owner.server_key_epoch().await.unwrap() + 1,
        },
    )
    .expect("wrap for phrase");
    let key_wraps = vec![
        KeyWrapBody {
            recipient_kind: "device".into(),
            recipient_id: device_id.to_string(),
            hpke_enc: device_wrap.enc,
            wrapped_ck: device_wrap.ciphertext,
            ciphersuite: XWING_CIPHERSUITE.into(),
        },
        KeyWrapBody {
            recipient_kind: "phrase".into(),
            recipient_id: "tamperalice".into(),
            hpke_enc: phrase_wrap.nonce.to_vec(),
            wrapped_ck: phrase_wrap.ciphertext,
            ciphersuite: PHRASE_CIPHERSUITE.into(),
        },
    ];
    let phrase_public = phrase_recovery_public(&entropy).unwrap();
    let phrase_recovery = PhraseRecoveryBody {
        mldsa_pk: phrase_public.mldsa_pk.clone(),
        ed25519_pk: phrase_public.ed25519_pk.clone(),
        lookup_id: phrase_lookup_id(&entropy).unwrap().to_vec(),
        scheme: PHRASE_SCHEME.into(),
    };

    // An empty collection still gets a signed manifest, at the next sequence.
    let key_epoch = owner.server_key_epoch().await.unwrap() + 1;
    let empty_digest = manifest_digest(&[]);
    let manifest_seq = 2;
    let manifest_sig = sign(
        &secrets,
        &manifest_transcript(collection_id, manifest_seq, key_epoch, 0, 0, &empty_digest),
    )
    .unwrap();
    let manifest = ManifestBody {
        manifest_seq,
        key_epoch,
        latest_revision: 0,
        object_count: 0,
        digest: empty_digest.to_vec(),
        device_id,
        signature: DualSignatureBody {
            mldsa: manifest_sig.mldsa,
            ed25519: manifest_sig.ed25519,
        },
    };

    let wrap_entries: Vec<WrapDigestEntry<'_>> = key_wraps
        .iter()
        .map(|wrap| WrapDigestEntry {
            recipient_kind: &wrap.recipient_kind,
            recipient_id: &wrap.recipient_id,
            hpke_enc: &wrap.hpke_enc,
            wrapped_ck: &wrap.wrapped_ck,
            ciphersuite: &wrap.ciphersuite,
        })
        .collect();
    let no_objects: Vec<ObjectDigestEntry<'_>> = Vec::new();
    let signature = sign(
        &secrets,
        &key_rotation_transcript(
            collection_id,
            &[],
            key_epoch,
            &key_wraps_digest(&wrap_entries),
            &rotated_objects_digest(&no_objects),
            &empty_digest,
            &rotation_phrase_payload(
                &phrase_recovery.mldsa_pk,
                &phrase_recovery.ed25519_pk,
                &phrase_recovery.lookup_id,
                &phrase_recovery.scheme,
            ),
        ),
    )
    .unwrap();
    let roster = hand_roster(
        collection_id,
        2,
        key_epoch,
        vec![device.clone()],
        phrase_recovery.mldsa_pk.clone(),
        phrase_recovery.ed25519_pk.clone(),
        sealbook_crypto::RosterSigner::Device(device_id),
        &secrets,
        &new_ck,
    );
    let valid = RotateRequest {
        key_epoch,
        revoke_device_ids: Vec::new(),
        key_wraps,
        phrase_recovery,
        objects: Vec::new(),
        manifest,
        rotation_signature: DualSignatureBody {
            mldsa: signature.mldsa,
            ed25519: signature.ed25519,
        },
        roster,
        drop_tombstones: Vec::new(),
    };
    let url = format!("{base}/v2/collections/{collection_id}/rotate");

    // Swap the phrase lookup id for one an attacker knows, leaving everything else
    // — including the signature — untouched. This is the request that used to be
    // accepted.
    let forged = RotateRequest {
        phrase_recovery: PhraseRecoveryBody {
            lookup_id: vec![0xAB; valid.phrase_recovery.lookup_id.len()],
            ..valid.phrase_recovery.clone()
        },
        ..valid.clone()
    };
    let response = http
        .post(&url)
        .bearer_auth(&token)
        .json(&forged)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        400,
        "a substituted phrase lookup id must be refused"
    );

    // The same for the phrase's Ed25519 key, which is what a later recovery
    // verifies against.
    let forged = RotateRequest {
        phrase_recovery: PhraseRecoveryBody {
            ed25519_pk: vec![0xCD; valid.phrase_recovery.ed25519_pk.len()],
            ..valid.phrase_recovery.clone()
        },
        ..valid.clone()
    };
    let response = http
        .post(&url)
        .bearer_auth(&token)
        .json(&forged)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        400,
        "a substituted phrase key must be refused"
    );

    // And the control: untouched, the same rotation is accepted. Without this the
    // assertions above would pass even if the request were malformed for some
    // unrelated reason.
    let response = http
        .post(&url)
        .bearer_auth(&token)
        .json(&valid)
        .send()
        .await
        .unwrap();
    let status = response.status();
    assert_eq!(
        status,
        200,
        "the unmodified rotation must be accepted: {}",
        response.text().await.unwrap_or_default()
    );
    assert_eq!(
        owner.server_key_epoch().await.unwrap(),
        key_epoch,
        "the accepted rotation must have advanced the key epoch"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Revisions age out, so a client can name a watermark whose successors are gone.
/// Serving the remaining tail would silently skip the writes in between, which is
/// the one thing a sync protocol must not do. The server answers with the full
/// current state and says so.
#[tokio::test]
async fn a_client_behind_the_retained_revisions_is_told_to_resync() {
    let dir = std::env::temp_dir().join(format!("sealbook-resync-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "resyncalice", "correct horse battery")
        .await
        .unwrap();
    for index in 0..4 {
        owner
            .put_contact(
                Uuid::new_v4(),
                &format!(r#"{{"@type":"Card","name":{{"full":"Contact {index}"}}}}"#),
            )
            .await
            .unwrap();
    }

    let state = owner.state.as_ref().unwrap();
    let (collection_id, token) = (state.collection_id, state.session_token.clone().unwrap());
    let http = reqwest::Client::new();
    let changes = |after: u64, snapshot: bool| {
        let (http, token, base) = (http.clone(), token.clone(), base.clone());
        async move {
            http.get(format!(
                "{base}/v2/collections/{collection_id}/changes?after={after}&snapshot={snapshot}"
            ))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
        }
    };

    // While the log is intact, an incremental request stays incremental.
    let page = changes(2, false).await;
    assert_eq!(page["resync"], serde_json::json!(false));
    assert_eq!(
        page["objects"].as_array().unwrap().len(),
        2,
        "revisions 3 and 4 should have been served incrementally"
    );

    // Age the log out from under the client, as the sweeper would.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE object_revisions SET created_at = 0")
        .execute(&pool)
        .await
        .unwrap();
    let pruned = sealbook_server::prune_old_revisions(&pool, std::time::Duration::from_secs(60))
        .await
        .unwrap();
    assert!(pruned > 0, "the sweep should have reclaimed something");
    pool.close().await;

    // The same request now cannot be answered incrementally, and says so rather
    // than serving the tail and quietly dropping what came before it.
    let page = changes(2, false).await;
    assert_eq!(
        page["resync"],
        serde_json::json!(true),
        "a client past the retained floor must be told to resync"
    );
    assert!(
        page["objects"].as_array().unwrap().is_empty(),
        "the resync signal must not carry a partial snapshot, which would look \
         like an answer while omitting everything below the stale watermark"
    );

    // Restarting as a snapshot walk gets the whole collection, from live objects,
    // so nothing depends on what the sweep reclaimed.
    let page = changes(0, true).await;
    assert_eq!(page["resync"], serde_json::json!(true));
    assert_eq!(
        page["objects"].as_array().unwrap().len(),
        4,
        "a snapshot walk must carry the whole collection"
    );

    // A caught-up client is not sent round a resync just because the log is empty.
    let latest = page["latest_revision"].as_u64().unwrap();
    let page = changes(latest, false).await;
    assert_eq!(
        page["resync"],
        serde_json::json!(false),
        "a client already at the newest revision has nothing to resync"
    );
    assert!(page["objects"].as_array().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

/// Every enrolled device gets a wrap in every rotation, and a rotation carries the
/// whole vault in one request, so an unbounded device list makes revocation
/// progressively more expensive. It is also how someone holding a session token
/// would quietly keep a foothold.
///
/// The filler devices go in directly, because the pairing rate limit is reached
/// long before the cap is and this test is about the cap.
#[tokio::test]
async fn an_account_cannot_enrol_devices_without_limit() {
    let dir = std::env::temp_dir().join(format!("sealbook-devcap-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner.register(&base, "capalice", password).await.unwrap();
    let owner_device = owner.state.as_ref().unwrap().device_id;

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let account_id: String = sqlx::query_scalar("SELECT id FROM accounts WHERE username = ?")
        .bind("capalice")
        .fetch_one(&pool)
        .await
        .unwrap();
    let template = sqlx::query("SELECT mldsa_pk, ed25519_pk, xwing_hpke_pk FROM devices LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();

    // Registration enrolled one, so fill to one short of the cap.
    for _ in 0..14 {
        sqlx::query(
            "INSERT INTO devices (id, account_id, mldsa_pk, ed25519_pk, xwing_hpke_pk, created_at)
             VALUES (?, ?, ?, ?, ?, 0)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&account_id)
        .bind(template.get::<Vec<u8>, _>("mldsa_pk"))
        .bind(template.get::<Vec<u8>, _>("ed25519_pk"))
        .bind(template.get::<Vec<u8>, _>("xwing_hpke_pk"))
        .execute(&pool)
        .await
        .unwrap();
    }
    // Devices written straight into the table have to be in the signed roster
    // too, or the next pairing's roster could not match the server's.
    let enrolled: Vec<sealbook_protocol::DevicePublicKeys> = sqlx::query(
        "SELECT id, mldsa_pk, ed25519_pk, xwing_hpke_pk FROM devices WHERE account_id = ?",
    )
    .bind(&account_id)
    .fetch_all(&pool)
    .await
    .unwrap()
    .into_iter()
    .map(|row| sealbook_protocol::DevicePublicKeys {
        device_id: Uuid::parse_str(&row.get::<String, _>("id")).unwrap(),
        mldsa_pk: row.get("mldsa_pk"),
        ed25519_pk: row.get("ed25519_pk"),
        xwing_hpke_pk: row.get("xwing_hpke_pk"),
    })
    .collect();
    let (collection_id, phrase_mldsa_pk, phrase_ed25519_pk): (String, Vec<u8>, Vec<u8>) =
        sqlx::query_as(
            "SELECT c.id, a.phrase_mldsa_pk, a.phrase_ed25519_pk
             FROM accounts a JOIN collections c ON c.account_id = a.id WHERE a.id = ?",
        )
        .bind(&account_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let owner_state = owner.state.as_ref().unwrap();
    let filled = hand_roster(
        Uuid::parse_str(&collection_id).unwrap(),
        2,
        1,
        enrolled,
        phrase_mldsa_pk,
        phrase_ed25519_pk,
        sealbook_crypto::RosterSigner::Device(owner_device),
        &DeviceSigningSecrets {
            mldsa_seed: owner_state.mldsa_seed.clone(),
            ed25519_sk: owner_state.ed25519_sk.clone(),
        },
        owner.collection_key().unwrap(),
    );
    sqlx::query("INSERT INTO device_rosters (collection_id, roster_seq, body) VALUES (?, 2, ?)")
        .bind(&collection_id)
        .bind(serde_json::to_string(&filled).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    // The sixteenth is accepted; it is the last slot.
    let mut sixteenth = SealbookClient::plaintext_http();
    pair_device(&mut sixteenth, &mut owner, &base, "capalice")
        .await
        .expect("the last free slot must be usable");
    assert_eq!(owner.list_devices().await.expect("list").len(), 16);

    // The seventeenth is refused, and says what to do about it.
    let mut seventeenth = SealbookClient::plaintext_http();
    let message = pair_device(&mut seventeenth, &mut owner, &base, "capalice")
        .await
        .expect_err("enrolling past the cap must be refused")
        .to_string();
    assert!(
        message.contains("maximum number of devices"),
        "the refusal should say what to do about it, got: {message}"
    );

    // Revoking frees the slot, and the account is otherwise untouched.
    let victim = owner
        .list_devices()
        .await
        .unwrap()
        .into_iter()
        .map(|device| device.device_id)
        .find(|id| *id != owner_device)
        .unwrap();
    owner.revoke_device(victim).await.expect("revoke");
    assert_eq!(owner.list_devices().await.expect("list").len(), 15);

    let mut replacement = SealbookClient::plaintext_http();
    pair_device(&mut replacement, &mut owner, &base, "capalice")
        .await
        .expect("a freed slot must be usable");

    let _ = std::fs::remove_dir_all(&dir);
}

/// #4: `recover_finish` enrolled its device as the first statement of its
/// transaction, so an account at the cap could not recover at all. Freeing a
/// slot needs a revocation, a revocation needs a session, and a session needs
/// the password the phrase exists to replace.
#[tokio::test]
async fn an_account_at_the_device_cap_can_still_recover() {
    let dir = std::env::temp_dir().join(format!("sealbook-caprecover-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let forgotten = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    let phrase = owner.register(&base, "capcarol", forgotten).await.unwrap();
    let owner_device = owner.state.as_ref().unwrap().device_id;
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .unwrap();

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let account_id: String = sqlx::query_scalar("SELECT id FROM accounts WHERE username = ?")
        .bind("capcarol")
        .fetch_one(&pool)
        .await
        .unwrap();
    let template = sqlx::query("SELECT mldsa_pk, ed25519_pk, xwing_hpke_pk FROM devices LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();

    // Registration enrolled one, so fill the remaining fifteen slots.
    for _ in 0..15 {
        sqlx::query(
            "INSERT INTO devices (id, account_id, mldsa_pk, ed25519_pk, xwing_hpke_pk, created_at)
             VALUES (?, ?, ?, ?, ?, 0)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&account_id)
        .bind(template.get::<Vec<u8>, _>("mldsa_pk"))
        .bind(template.get::<Vec<u8>, _>("ed25519_pk"))
        .bind(template.get::<Vec<u8>, _>("xwing_hpke_pk"))
        .execute(&pool)
        .await
        .unwrap();
    }
    let enrolled: Vec<sealbook_protocol::DevicePublicKeys> = sqlx::query(
        "SELECT id, mldsa_pk, ed25519_pk, xwing_hpke_pk FROM devices WHERE account_id = ?",
    )
    .bind(&account_id)
    .fetch_all(&pool)
    .await
    .unwrap()
    .into_iter()
    .map(|row| sealbook_protocol::DevicePublicKeys {
        device_id: Uuid::parse_str(&row.get::<String, _>("id")).unwrap(),
        mldsa_pk: row.get("mldsa_pk"),
        ed25519_pk: row.get("ed25519_pk"),
        xwing_hpke_pk: row.get("xwing_hpke_pk"),
    })
    .collect();
    assert_eq!(enrolled.len(), 16, "the account must start at the cap");
    let (collection_id, phrase_mldsa_pk, phrase_ed25519_pk): (String, Vec<u8>, Vec<u8>) =
        sqlx::query_as(
            "SELECT c.id, a.phrase_mldsa_pk, a.phrase_ed25519_pk
             FROM accounts a JOIN collections c ON c.account_id = a.id WHERE a.id = ?",
        )
        .bind(&account_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let owner_state = owner.state.as_ref().unwrap();
    let filled = hand_roster(
        Uuid::parse_str(&collection_id).unwrap(),
        2,
        1,
        enrolled,
        phrase_mldsa_pk,
        phrase_ed25519_pk,
        sealbook_crypto::RosterSigner::Device(owner_device),
        &DeviceSigningSecrets {
            mldsa_seed: owner_state.mldsa_seed.clone(),
            ed25519_sk: owner_state.ed25519_sk.clone(),
        },
        owner.collection_key().unwrap(),
    );
    sqlx::query("INSERT INTO device_rosters (collection_id, roster_seq, body) VALUES (?, 2, ?)")
        .bind(&collection_id)
        .bind(serde_json::to_string(&filled).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    // The cap really is reached: a pairing from the live session is refused.
    let mut extra = SealbookClient::plaintext_http();
    assert!(
        pair_device(&mut extra, &mut owner, &base, "capcarol")
            .await
            .is_err(),
        "a pairing past the cap must still be refused"
    );

    // The phrase gets in anyway, and the vault comes back decrypted.
    let chosen = "a different password entirely";
    let mut recovered = SealbookClient::plaintext_http();
    let next_phrase = recovered
        .recover(&base, "capcarol", &phrase, chosen)
        .await
        .expect("a full device list must not make an account unrecoverable");
    assert_eq!(next_phrase.split_whitespace().count(), 24);
    let contacts = recovered.list_contacts().await.expect("read the vault");
    assert_eq!(contacts.len(), 1);
    assert!(contacts[0].1.contains("Ada Lovelace"));
    assert_eq!(
        recovered.list_devices().await.expect("list").len(),
        17,
        "recovery takes a slot past the cap rather than being refused one"
    );

    // And the slot it took is reclaimable, from the session it just obtained.
    let victim = recovered
        .list_devices()
        .await
        .unwrap()
        .into_iter()
        .map(|device| device.device_id)
        .find(|id| *id != recovered.state.as_ref().unwrap().device_id)
        .unwrap();
    recovered.revoke_device(victim).await.expect("revoke");
    assert_eq!(recovered.list_devices().await.expect("list").len(), 16);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn roster_history_is_pruned_to_a_floor_a_stale_device_cannot_walk_back_past() {
    let dir = std::env::temp_dir().join(format!("sealbook-rosterfloor-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "flooralice", password)
        .await
        .expect("register");
    let owner_device = owner.state.as_ref().unwrap().device_id;
    assert_eq!(
        owner.state.as_ref().unwrap().roster_seq,
        1,
        "registration should pin the genesis roster"
    );

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let (account_id, collection_id, phrase_mldsa_pk, phrase_ed25519_pk): (
        String,
        String,
        Vec<u8>,
        Vec<u8>,
    ) = sqlx::query_as(
        "SELECT a.id, c.id, a.phrase_mldsa_pk, a.phrase_ed25519_pk
         FROM accounts a JOIN collections c ON c.account_id = a.id WHERE a.username = ?",
    )
    .bind("flooralice")
    .fetch_one(&pool)
    .await
    .unwrap();
    let enrolled: Vec<sealbook_protocol::DevicePublicKeys> = sqlx::query(
        "SELECT id, mldsa_pk, ed25519_pk, xwing_hpke_pk FROM devices WHERE account_id = ?",
    )
    .bind(&account_id)
    .fetch_all(&pool)
    .await
    .unwrap()
    .into_iter()
    .map(|row| sealbook_protocol::DevicePublicKeys {
        device_id: Uuid::parse_str(&row.get::<String, _>("id")).unwrap(),
        mldsa_pk: row.get("mldsa_pk"),
        ed25519_pk: row.get("ed25519_pk"),
        xwing_hpke_pk: row.get("xwing_hpke_pk"),
    })
    .collect();
    let owner_state = owner.state.as_ref().unwrap();
    let secrets = DeviceSigningSecrets {
        mldsa_seed: owner_state.mldsa_seed.clone(),
        ed25519_sk: owner_state.ed25519_sk.clone(),
    };

    // Seventy more rosters, each signed by the device the one before it lists,
    // so the chain is the one a long-lived account would really have.
    for roster_seq in 2..=71u64 {
        let body = hand_roster(
            Uuid::parse_str(&collection_id).unwrap(),
            roster_seq,
            1,
            enrolled.clone(),
            phrase_mldsa_pk.clone(),
            phrase_ed25519_pk.clone(),
            sealbook_crypto::RosterSigner::Device(owner_device),
            &secrets,
            owner.collection_key().unwrap(),
        );
        sqlx::query(
            "INSERT INTO device_rosters (collection_id, roster_seq, body) VALUES (?, ?, ?)",
        )
        .bind(&collection_id)
        .bind(roster_seq as i64)
        .bind(serde_json::to_string(&body).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    }
    pool.close().await;

    // A pairing is the next real roster write, and writing one is what prunes.
    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "flooralice")
        .await
        .expect("approve");

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let (kept, oldest, newest): (i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), MIN(roster_seq), MAX(roster_seq) FROM device_rosters
         WHERE collection_id = ?",
    )
    .bind(&collection_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    assert_eq!(
        newest, 72,
        "the pairing should have written the next roster"
    );
    assert_eq!(
        kept, 64,
        "the table should hold exactly the retention floor"
    );
    assert_eq!(oldest, 9, "and start at the newest 64");

    // The route says where the floor is, rather than quietly serving a chain
    // that starts above what was asked for.
    let token = owner.state.as_ref().unwrap().session_token.clone().unwrap();
    let served: serde_json::Value = reqwest::Client::new()
        .get(format!(
            "{base}/v2/collections/{collection_id}/roster?from=1"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(served["floor"], serde_json::json!(9));
    assert_eq!(served["rosters"].as_array().unwrap().len(), 64);

    // `pair_approve` moves the pin onto the roster it signed, so the approver
    // itself is current.
    assert_eq!(owner.state.as_ref().unwrap().roster_seq, 72);

    // A device that was offline across the pruning is not. Rewinding the pin to
    // the genesis roster, which is now below the floor, is what that device
    // comes back holding.
    owner.state.as_mut().unwrap().roster_seq = 1;
    let error = owner
        .sync_roster()
        .await
        .expect_err("a pin below the floor cannot be verified")
        .to_string();
    assert!(
        error.contains("pair this device again"),
        "the refusal should say how to recover, got: {error}"
    );

    // Pairing again is that remedy, approved here by the device that is still
    // current, and it leaves the stale device's replacement working.
    joiner.login(password).await.expect("joiner login");
    let mut repaired = SealbookClient::plaintext_http();
    pair_device(&mut repaired, &mut joiner, &base, "flooralice")
        .await
        .expect("a current device must still be able to approve");
    repaired.login(password).await.expect("re-paired login");
    assert!(repaired
        .list_contacts()
        .await
        .expect("a re-paired device syncs")
        .is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

/// The pages are served by hand so the race is deterministic: the first says the
/// collection is at manifest sequence 1 and the second says 2, which is exactly
/// what a write committing in between looks like. A walk that disagrees with
/// itself must restart before verification is attempted at all, since whatever
/// verification then said about an inconsistent set would be meaningless.
#[tokio::test]
async fn a_write_landing_mid_walk_restarts_the_sync_rather_than_crying_tamper() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let (dir, base, mut client) = account_with_contacts("midwalk", 1).await;
    let real_server = base.clone();

    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    let manifest = |seq: u64| sealbook_protocol::ManifestBody {
        manifest_seq: seq,
        key_epoch: 1,
        latest_revision: 1,
        object_count: 1,
        digest: Vec::new(),
        device_id: Uuid::new_v4(),
        signature: DualSignatureBody {
            mldsa: Vec::new(),
            ed25519: Vec::new(),
        },
    };
    let changes = move || {
        let counter = counter.clone();
        async move {
            // Two pages per walk: the first has more to come, the second ends it.
            let index = counter.fetch_add(1, Ordering::SeqCst);
            let first_page = index.is_multiple_of(2);
            axum::Json(sealbook_protocol::ChangesResponse {
                latest_revision: 1,
                key_epoch: 1,
                objects: if first_page {
                    vec![sealbook_protocol::ObjectChange {
                        id: Uuid::new_v4(),
                        revision: 1,
                        tombstone: false,
                        nonce: vec![0u8; 24],
                        ciphertext: Vec::new(),
                        padded_size: 256,
                        content_type: SEALED_CONTENT_TYPE.to_string(),
                    }]
                } else {
                    Vec::new()
                },
                has_more: first_page,
                manifest: Some(manifest(if first_page { 1 } else { 2 })),
                resync: false,
                tombstone_floor: 0,
            })
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let app =
            axum::Router::new().route("/v2/collections/{id}/changes", axum::routing::get(changes));
        axum::serve(listener, app).await.unwrap();
    });

    client.state.as_mut().unwrap().server = fake;
    let error = client
        .list_contacts()
        .await
        .expect_err("a collection that moves under the walk cannot be verified");
    assert!(
        matches!(error, sealbook_client::ClientError::CollectionBusy),
        "a benign race must be reported as transient, not sent down the manifest \
         verification path, got: {error}"
    );
    // Four walks of two pages: it restarted rather than failing on the first
    // disagreement, and stopped rather than restarting for ever.
    assert_eq!(requests.load(Ordering::SeqCst), 8);

    // And the real server, where the pages do agree, still syncs.
    client.state.as_mut().unwrap().server = real_server;
    assert_eq!(client.list_contacts().await.expect("real sync").len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

/// #12: registration was open with no way to close it, which for a server that
/// is usually one household is the most surprising default on offer.
#[tokio::test]
async fn a_closed_server_creates_no_accounts_but_still_serves_the_ones_it_has() {
    let dir = std::env::temp_dir().join(format!("sealbook-closed-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();

    // An account made while it was open, so the test can tell "closed" from
    // "broken".
    let open = spawn_http(&db_path).await;
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&open, "closedalice", "correct horse battery")
        .await
        .expect("register while open");
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .expect("write while open");

    // The same database, served with registration closed.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = sealbook_server::app_with(
        &db_path,
        sealbook_server::Limits::default(),
        sealbook_server::Registration::Closed,
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let closed = format!("http://{addr}");

    let mut newcomer = SealbookClient::plaintext_http();
    let refused = newcomer
        .register(&closed, "closedbob", "correct horse battery")
        .await
        .expect_err("a closed server must not create an account")
        .to_string();
    assert!(
        refused.contains("registration is closed"),
        "the refusal should say why, got: {refused}"
    );

    // Nothing was half-created either: the refusal is before any row is written.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    assert_eq!(accounts, 1, "a closed server created an account anyway");

    // And the account that already exists is untouched: closing registration is
    // not closing the server.
    let mut state = owner.state.clone().unwrap();
    state.server = closed.clone();
    let mut returning = SealbookClient::with_state(state);
    returning
        .login("correct horse battery")
        .await
        .expect("an existing account must still sign in");
    let contacts = returning.list_contacts().await.expect("read the vault");
    assert_eq!(contacts.len(), 1);
    assert!(contacts[0].1.contains("Ada Lovelace"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_quota_counters_never_drift_from_the_objects() {
    let dir = std::env::temp_dir().join(format!("sealbook-usage-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();
    let base = spawn_http(&db_path).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "usagealice", "correct horse battery")
        .await
        .expect("register");

    let check = |label: &'static str, path: String| async move {
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{path}"))
            .await
            .expect("open db");
        let row = sqlx::query(
            "SELECT r.object_count, r.byte_total, r.tombstone_count,
                    (SELECT COUNT(*) FROM objects o WHERE o.account_id = r.account_id)
                        AS real_count,
                    (SELECT COALESCE(SUM(padded_size), 0) FROM objects o
                      WHERE o.account_id = r.account_id) AS real_bytes,
                    (SELECT COALESCE(SUM(tombstone), 0) FROM objects o
                      WHERE o.account_id = r.account_id) AS real_tombstones
             FROM revision_seq r",
        )
        .fetch_one(&pool)
        .await
        .expect("read usage");
        pool.close().await;
        let (stored_count, stored_bytes, stored_tombstones): (i64, i64, i64) = (
            row.get("object_count"),
            row.get("byte_total"),
            row.get("tombstone_count"),
        );
        let (real_count, real_bytes, real_tombstones): (i64, i64, i64) = (
            row.get("real_count"),
            row.get("real_bytes"),
            row.get("real_tombstones"),
        );
        assert_eq!(
            (stored_count, stored_bytes, stored_tombstones),
            (real_count, real_bytes, real_tombstones),
            "counters drifted after {label}: stored {stored_count} objects / \
             {stored_bytes} bytes / {stored_tombstones} tombstones, objects say \
             {real_count} / {real_bytes} / {real_tombstones}"
        );
        real_count
    };

    // Three new objects.
    let mut ids = Vec::new();
    for index in 0..3 {
        let id = Uuid::new_v4();
        ids.push(id);
        owner
            .put_contact(
                id,
                &format!(r#"{{"@type":"Card","name":{{"full":"Contact {index}"}}}}"#),
            )
            .await
            .expect("put");
    }
    assert_eq!(check("three inserts", db_path.clone()).await, 3);

    // A replacement must not change the count.
    owner
        .put_contact(ids[0], r#"{"@type":"Card","name":{"full":"Edited"}}"#)
        .await
        .expect("replace");
    assert_eq!(check("a replacement", db_path.clone()).await, 3);

    // A replacement large enough to land in a different padding bucket.
    let bulky = format!(
        r#"{{"@type":"Card","name":{{"full":"{}"}}}}"#,
        "x".repeat(4096)
    );
    owner.put_contact(ids[1], &bulky).await.expect("grow");
    assert_eq!(check("a size change", db_path.clone()).await, 3);

    // A tombstone stays a row, so the count holds. :)
    owner.delete_contact(ids[2]).await.expect("delete");
    assert_eq!(check("a tombstone", db_path.clone()).await, 3);

    // A rotation re-pads every object, which moves the byte total, and now runs
    // with a tombstone already in the vault.
    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "usagealice")
        .await
        .expect("approve");
    joiner.login("correct horse battery").await.expect("login");
    let joiner_device = joiner.state.as_ref().unwrap().device_id;
    owner.revoke_device(joiner_device).await.expect("revoke");
    assert_eq!(check("a key rotation", db_path.clone()).await, 3);

    let _ = std::fs::remove_dir_all(dir);
}

/// Revoking a device must work on a vault that has had something deleted.
///
/// A rotation cannot re-encrypt a tombstone, there being no plaintext left, but
/// the manifest commits to every row in the collection. The client used to omit
/// tombstones from the manifest it signed, so the server found it one entry short
/// and refused the rotation. Revocation is the operation that most needs to work,
/// and every path that invalidates a collection key goes through it.
#[tokio::test]
async fn a_revocation_succeeds_with_a_tombstone_in_the_vault() {
    let dir = std::env::temp_dir().join(format!("sealbook-tombrot-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "tombalice", "correct horse battery")
        .await
        .expect("register");
    let keep = Uuid::new_v4();
    let doomed = Uuid::new_v4();
    owner
        .put_contact(keep, r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#)
        .await
        .expect("put keep");
    owner
        .put_contact(doomed, r#"{"@type":"Card","name":{"full":"Deleted Soon"}}"#)
        .await
        .expect("put doomed");
    owner.delete_contact(doomed).await.expect("delete");

    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "tombalice")
        .await
        .expect("approve");
    joiner.login("correct horse battery").await.expect("login");
    let stolen_key = joiner.collection_key().unwrap().as_bytes().to_vec();
    let joiner_device = joiner.state.as_ref().unwrap().device_id;

    owner
        .revoke_device(joiner_device)
        .await
        .expect("a tombstone must not block revocation");

    // The key really rotated, and the surviving object still reads back.
    assert_ne!(
        owner.collection_key().unwrap().as_bytes().to_vec(),
        stolen_key,
        "the collection key was not rotated"
    );
    let contacts = owner.list_contacts().await.expect("list");
    assert_eq!(
        contacts.len(),
        1,
        "the live object must survive: {contacts:?}"
    );
    assert_eq!(contacts[0].0, keep);
    assert!(contacts[0].1.contains("Ada Lovelace"));

    let _ = std::fs::remove_dir_all(dir);
}

/// Deleting an account must leave nothing of it behind, in any table.
///
/// The tables are read from the schema rather than listed here, so a table added
/// later without a cascade back to `accounts` fails this test instead of quietly
/// retaining rows after someone asks to be forgotten.
#[tokio::test]
async fn deleting_an_account_leaves_nothing_in_any_table() {
    let dir = std::env::temp_dir().join(format!("sealbook-erase-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "erasealice", "correct horse battery")
        .await
        .expect("register");

    // Something in every table that hangs off the account: objects and their
    // revisions, a tombstone, a second device, extra sessions and key wraps.
    let keep = Uuid::new_v4();
    let doomed = Uuid::new_v4();
    owner
        .put_contact(keep, r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#)
        .await
        .expect("put");
    owner
        .put_contact(doomed, r#"{"@type":"Card","name":{"full":"Gone"}}"#)
        .await
        .expect("put");
    owner.delete_contact(doomed).await.expect("delete contact");
    owner
        .put_contact(keep, r#"{"@type":"Card","name":{"full":"Ada, edited"}}"#)
        .await
        .expect("revise");

    // An attachment too: its chunks live outside the sealed-object set, so a
    // delete that cascaded everything else could still leave them behind.
    owner
        .upload_attachment(&vec![9u8; 2048])
        .await
        .expect("upload attachment");

    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "erasealice")
        .await
        .expect("approve");
    joiner.login("correct horse battery").await.expect("login");

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .expect("open db");
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
           AND name NOT IN ('meta', 'blob_gc')",
    )
    .fetch_all(&pool)
    .await
    .expect("list tables");
    assert!(tables.len() >= 9, "schema looks wrong: {tables:?}");

    // Everything is populated before the delete, or the test proves nothing.
    for table in &tables {
        let rows: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
                .fetch_one(&pool)
                .await
                .expect("count");
        assert!(
            rows > 0,
            "{table} was empty before the delete, so it proves nothing"
        );
    }

    owner.delete_account().await.expect("delete account");

    for table in &tables {
        let rows: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
                .fetch_one(&pool)
                .await
                .expect("count");
        assert_eq!(
            rows, 0,
            "{table} still holds {rows} row(s) after the account was deleted"
        );
    }

    // The attachment's file is queued for removal, which shows the cascade
    // reached it. The queue holds random names only, nothing of the account.
    let queued: Vec<String> = sqlx::query_scalar("SELECT blob_id FROM blob_gc")
        .fetch_all(&pool)
        .await
        .expect("queue");
    assert_eq!(
        queued,
        blob_files(&dir).into_keys().collect::<Vec<_>>(),
        "every file of the deleted account must be queued"
    );

    // The server's own secrets are not account data and must survive.
    let secrets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM meta")
        .fetch_one(&pool)
        .await
        .expect("count meta");
    assert!(secrets > 0, "deleting an account wiped the server keys");

    pool.close().await;
    let _ = std::fs::remove_dir_all(dir);
}

/// Writes a device the server controls straight into the account, as a malicious
/// or compromised server would. Returns its id.
async fn inject_device(db: &std::path::Path, username: &str) -> Uuid {
    let (_, hpke_pk) = generate_device_hpke().unwrap();
    let (_, sign_pk) = generate_device_signing().unwrap();
    let device_id = Uuid::new_v4();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO devices (id, account_id, mldsa_pk, ed25519_pk, xwing_hpke_pk, created_at)
         SELECT ?, id, ?, ?, ?, 0 FROM accounts WHERE username = ?",
    )
    .bind(device_id.to_string())
    .bind(&sign_pk.mldsa_pk)
    .bind(&sign_pk.ed25519_pk)
    .bind(&hpke_pk.0)
    .bind(username)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;
    device_id
}

/// The finding this roster exists for: a device the server adds on its own is
/// never handed the collection key, and its manifests are not believed.
#[tokio::test]
async fn a_device_the_server_injects_never_receives_the_collection_key() {
    let dir = std::env::temp_dir().join(format!("sealbook-inject-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "injectalice", password)
        .await
        .unwrap();
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .unwrap();

    let injected = inject_device(&db, "injectalice").await;
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let enrolled: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE id = ?")
        .bind(injected.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(enrolled, 1, "the server did enrol a device of its own");
    let verified = owner.list_devices().await.unwrap();
    assert!(
        verified.iter().all(|device| device.device_id != injected),
        "the verified roster must not list it"
    );

    // A rotation wraps only for the roster, so the server, which expects a wrap
    // for its device too, refuses it. Refusing is the safe failure: no key left.
    assert!(owner.change_phrase().await.is_err());
    let wraps: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM key_wraps WHERE recipient_kind = 'device' AND recipient_id = ?",
    )
    .bind(injected.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        wraps, 0,
        "the injected device was wrapped the collection key"
    );
    pool.close().await;

    let _ = std::fs::remove_dir_all(&dir);
}

/// The unsigned device list is gone rather than merely unused by this client.
///
/// While it was served, a client could still take the account's devices from the
/// server's own word for them, which is the substitution the roster exists to
/// catch.
#[tokio::test]
async fn the_server_serves_no_unsigned_device_list() {
    let dir = std::env::temp_dir().join(format!("sealbook-no-devlist-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "devlistalice", "correct horse battery")
        .await
        .unwrap();
    let token = owner.state.as_ref().unwrap().session_token.clone().unwrap();

    let response = reqwest::Client::new()
        .get(format!("{base}/v2/account/devices"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);

    // The signed answer to the same question is the one that remains.
    assert_eq!(owner.list_devices().await.unwrap().len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

/// With a device of its own it can sign for, a server could otherwise withhold
/// the whole vault behind a manifest that matches what it serves.
#[tokio::test]
async fn a_manifest_signed_by_an_injected_device_is_rejected() {
    let dir = std::env::temp_dir().join(format!("sealbook-inject-mf-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "withholdalice", "correct horse battery")
        .await
        .unwrap();
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .unwrap();
    assert_eq!(owner.list_contacts().await.unwrap().len(), 1);

    let (secrets, public) = generate_device_signing().unwrap();
    let (_, hpke_pk) = generate_device_hpke().unwrap();
    let injected = Uuid::new_v4();
    let collection_id = owner.state.as_ref().unwrap().collection_id;
    let empty = sealbook_crypto::manifest_digest(&[]);
    let signature = sign(
        &secrets,
        &sealbook_crypto::manifest_transcript(collection_id, 99, 1, 2, 0, &empty),
    )
    .unwrap();

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO devices (id, account_id, mldsa_pk, ed25519_pk, xwing_hpke_pk, created_at)
         SELECT ?, id, ?, ?, ?, 0 FROM accounts WHERE username = 'withholdalice'",
    )
    .bind(injected.to_string())
    .bind(&public.mldsa_pk)
    .bind(&public.ed25519_pk)
    .bind(&hpke_pk.0)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM objects WHERE collection_id = ?")
        .bind(collection_id.to_string())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE manifests SET manifest_seq = 99, latest_revision = 2, object_count = 0,
             digest = ?, device_id = ?, mldsa_sig = ?, ed25519_sig = ?
         WHERE collection_id = ?",
    )
    .bind(empty.to_vec())
    .bind(injected.to_string())
    .bind(&signature.mldsa)
    .bind(&signature.ed25519)
    .bind(collection_id.to_string())
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let error = owner
        .list_contacts()
        .await
        .expect_err("an empty vault signed by the server's device must not be believed")
        .to_string();
    assert!(
        error.contains("does not have"),
        "expected the signer to be unknown, got: {error}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Forging the roster history itself fails both ways: a pinned device sees a step
/// no member signed, and a device with no pin sees a MAC it cannot verify.
#[tokio::test]
async fn a_forged_roster_is_rejected_with_or_without_a_pin() {
    let dir = std::env::temp_dir().join(format!("sealbook-roster-forge-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner.register(&base, "forgealice", password).await.unwrap();
    let state = owner.state.clone().unwrap();

    let (attacker_secrets, attacker_public) = generate_device_signing().unwrap();
    let (_, attacker_hpke) = generate_device_hpke().unwrap();
    let attacker = sealbook_protocol::DevicePublicKeys {
        device_id: Uuid::new_v4(),
        mldsa_pk: attacker_public.mldsa_pk.clone(),
        ed25519_pk: attacker_public.ed25519_pk.clone(),
        xwing_hpke_pk: attacker_hpke.0.clone(),
    };
    let mut devices = owner.list_devices().await.unwrap();
    devices.push(attacker.clone());

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let (phrase_mldsa_pk, phrase_ed25519_pk): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT phrase_mldsa_pk, phrase_ed25519_pk FROM accounts WHERE username = 'forgealice'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    // Signed by the server's own device and MAC'd under a key it made up, since
    // it has neither a member's signing key nor the collection key.
    let forged = hand_roster(
        state.collection_id,
        2,
        1,
        devices,
        phrase_mldsa_pk,
        phrase_ed25519_pk,
        sealbook_crypto::RosterSigner::Device(attacker.device_id),
        &attacker_secrets,
        &CollectionKey::generate(),
    );
    sqlx::query(
        "INSERT INTO devices (id, account_id, mldsa_pk, ed25519_pk, xwing_hpke_pk, created_at)
         SELECT ?, id, ?, ?, ?, 0 FROM accounts WHERE username = 'forgealice'",
    )
    .bind(attacker.device_id.to_string())
    .bind(&attacker.mldsa_pk)
    .bind(&attacker.ed25519_pk)
    .bind(&attacker.xwing_hpke_pk)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO device_rosters (collection_id, roster_seq, body) VALUES (?, 2, ?)")
        .bind(state.collection_id.to_string())
        .bind(serde_json::to_string(&forged).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    assert!(
        owner.list_devices().await.is_err(),
        "a pinned device accepted a roster step no member signed"
    );
    assert!(owner.change_phrase().await.is_err());

    let mut unpinned_state = state.clone();
    unpinned_state.roster_seq = 0;
    unpinned_state.roster_transcript.clear();
    let mut unpinned = SealbookClient::with_state(unpinned_state);
    let error = unpinned
        .login(password)
        .await
        .expect_err("a device with no pin accepted a roster the server made up")
        .to_string();
    assert!(error.contains("roster"), "got: {error}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Bug #2: the pin that makes a rollback detectable has to actually advance.
///
/// Rolls the server back to an *earlier manifest it really signed*, with the
/// objects that match it. Everything a client checks within a single response
/// agrees: the digest covers the entries served, the signature verifies, and the
/// signer is enrolled. The only thing that can catch it is the device
/// remembering a higher sequence, so this is the test that fails if the pin
/// stops advancing.
#[tokio::test]
async fn a_genuine_but_older_manifest_is_refused_once_a_newer_one_was_seen() {
    let dir = std::env::temp_dir().join(format!("sealbook-pin-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "pinalice", "correct horse battery")
        .await
        .expect("register");
    // Registration signs the collection's first manifest.
    assert_eq!(client.state.as_ref().unwrap().manifest_seq, 1);

    client
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .expect("first put");
    assert_eq!(
        client.state.as_ref().unwrap().manifest_seq,
        2,
        "a write must pin the manifest sequence it signed"
    );

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    // The collection exactly as it stands at manifest 2.
    let saved_objects = sqlx::query(
        "SELECT id, collection_id, account_id, revision, tombstone, ciphertext, nonce,
                padded_size, content_type, content_digest FROM objects",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let saved_manifest = sqlx::query(
        "SELECT manifest_seq, key_epoch, latest_revision, object_count, digest, device_id,
                mldsa_sig, ed25519_sig, collection_id FROM manifests",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    client
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Grace Hopper"}}"#,
        )
        .await
        .expect("second put");
    assert_eq!(client.state.as_ref().unwrap().manifest_seq, 3);
    // A read of the current state leaves the pin where it is.
    assert_eq!(client.list_contacts().await.expect("list").len(), 2);
    assert_eq!(client.state.as_ref().unwrap().manifest_seq, 3);

    // Now wind the vault back to manifest 2, Grace Hopper and all.
    sqlx::query("DELETE FROM objects")
        .execute(&pool)
        .await
        .unwrap();
    for row in &saved_objects {
        sqlx::query(
            "INSERT INTO objects (id, collection_id, account_id, revision, tombstone, ciphertext,
                 nonce, padded_size, content_type, content_digest)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(row.get::<String, _>("id"))
        .bind(row.get::<String, _>("collection_id"))
        .bind(row.get::<String, _>("account_id"))
        .bind(row.get::<i64, _>("revision"))
        .bind(row.get::<i64, _>("tombstone"))
        .bind(row.get::<Vec<u8>, _>("ciphertext"))
        .bind(row.get::<Vec<u8>, _>("nonce"))
        .bind(row.get::<i64, _>("padded_size"))
        .bind(row.get::<String, _>("content_type"))
        .bind(row.get::<Vec<u8>, _>("content_digest"))
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "UPDATE manifests SET manifest_seq = ?, key_epoch = ?, latest_revision = ?,
             object_count = ?, digest = ?, device_id = ?, mldsa_sig = ?, ed25519_sig = ?
         WHERE collection_id = ?",
    )
    .bind(saved_manifest.get::<i64, _>("manifest_seq"))
    .bind(saved_manifest.get::<i64, _>("key_epoch"))
    .bind(saved_manifest.get::<i64, _>("latest_revision"))
    .bind(saved_manifest.get::<i64, _>("object_count"))
    .bind(saved_manifest.get::<Vec<u8>, _>("digest"))
    .bind(saved_manifest.get::<String, _>("device_id"))
    .bind(saved_manifest.get::<Vec<u8>, _>("mldsa_sig"))
    .bind(saved_manifest.get::<Vec<u8>, _>("ed25519_sig"))
    .bind(saved_manifest.get::<String, _>("collection_id"))
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let error = client
        .list_contacts()
        .await
        .expect_err("a manifest older than the one this device has seen must be refused")
        .to_string();
    assert!(
        error.contains("went backwards"),
        "expected a rollback to be named as such, got: {error}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A fresh device, with no pin of its own yet, still has to end up pinned by the
/// state it is handed, or the first thing it does is trust a replay.
#[tokio::test]
async fn a_paired_device_pins_the_manifest_it_syncs() {
    let dir = std::env::temp_dir().join(format!("sealbook-pin-pair-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner.register(&base, "pinbob", password).await.unwrap();
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .unwrap();

    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "pinbob")
        .await
        .unwrap();
    joiner.login(password).await.unwrap();
    // The pin carries the approver's manifest sequence, so the joiner starts
    // where the owner is and not at zero.
    assert_eq!(
        joiner.state.as_ref().unwrap().manifest_seq,
        owner.state.as_ref().unwrap().manifest_seq
    );

    assert_eq!(joiner.list_contacts().await.expect("list").len(), 1);
    assert_eq!(
        joiner.state.as_ref().unwrap().manifest_seq,
        2,
        "reading the vault must pin the manifest the server served"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Bug #3: a recovery enrols a device but cannot rotate the collection key, so
/// until a client does, the phrase it used still opens the vault. The server
/// records the debt and holds the account to it.
#[tokio::test]
async fn an_interrupted_recovery_blocks_writes_until_the_key_is_rotated() {
    let dir = std::env::temp_dir().join(format!("sealbook-owed-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner.register(&base, "owedalice", password).await.unwrap();
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .expect("a write before the recovery");

    // The state a recovery leaves behind when the client dies before rotating.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE accounts SET rotation_owed = 'recovery' WHERE username = 'owedalice'")
        .execute(&pool)
        .await
        .unwrap();

    let error = owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Grace Hopper"}}"#,
        )
        .await
        .expect_err("writing with a rotation owed must be refused")
        .to_string();
    assert!(
        error.contains("unfinished recovery"),
        "the refusal should say what is owed, got: {error}"
    );

    // Reading has to keep working, because a rotation re-encrypts what it reads.
    assert_eq!(owner.list_contacts().await.expect("read").len(), 1);

    let phrase = owner
        .complete_rotation(password, &[], &mut |_| Ok(()))
        .await
        .expect("finishing the recovery");
    assert_eq!(phrase.split_whitespace().count(), 24);

    let pending: Option<String> =
        sqlx::query_scalar("SELECT rotation_owed FROM accounts WHERE username = 'owedalice'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(pending, None, "the rotation must settle the debt");
    pool.close().await;

    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Grace Hopper"}}"#,
        )
        .await
        .expect("writing again once the key has been rotated");
    assert_eq!(owner.list_contacts().await.expect("read").len(), 2);

    let _ = std::fs::remove_dir_all(&dir);
}

/// The same interruption, driven through the real recovery endpoints: enrol a
/// device and stop, exactly where a crashed client would. The phrase used stays
/// live until the rotation, so the next login must refuse to carry on quietly.
#[tokio::test]
async fn a_recovery_that_never_rotated_is_caught_at_the_next_login() {
    let dir = std::env::temp_dir().join(format!("sealbook-owed-e2e-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    let first_phrase = owner.register(&base, "owedbob", password).await.unwrap();
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .unwrap();
    let entropy = entropy_from_phrase(&first_phrase).unwrap();

    // Recover onto a new device and go no further.
    let http = reqwest::Client::new();
    let (opaque_request, registration) = client_register_start(password.as_bytes()).unwrap();
    let start: RecoverStartResponse = http
        .post(format!("{base}/v2/recover/start"))
        .json(&signed_start(
            "owedbob",
            &entropy,
            phrase_lookup_id(&entropy).unwrap().to_vec(),
            opaque_request,
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let (hpke_sk, hpke_pk) = generate_device_hpke().unwrap();
    let (sign_sk, sign_pk) = generate_device_signing().unwrap();
    let device_id = Uuid::new_v4();
    let device = sealbook_protocol::DevicePublicKeys {
        device_id,
        mldsa_pk: sign_pk.mldsa_pk.clone(),
        ed25519_pk: sign_pk.ed25519_pk.clone(),
        xwing_hpke_pk: hpke_pk.0.clone(),
    };
    let enrollment = sign(
        &sign_sk,
        &enrollment_transcript(
            device_id,
            &sign_pk.mldsa_pk,
            &sign_pk.ed25519_pk,
            &hpke_pk.0,
        ),
    )
    .unwrap();
    let wrap = wrap_for_device(
        &hpke_pk,
        owner.collection_key().unwrap(),
        &WrapBinding {
            collection_id: owner.state.as_ref().unwrap().collection_id,
            key_epoch: owner.cached_key_epoch(),
        },
    )
    .unwrap();
    let pw = recovery_password(
        password,
        &start.opaque_response,
        registration,
        owner.collection_key().unwrap(),
    );
    let proof = sign_phrase_recovery(
        &entropy,
        &phrase_recovery_transcript(
            "owedbob",
            start.recovery_id,
            &start.challenge,
            device_id,
            &sign_pk.mldsa_pk,
            &sign_pk.ed25519_pk,
            &hpke_pk.0,
            &pw.payload,
        ),
    )
    .unwrap();
    let roster = recovery_roster(&start, &entropy, &device, owner.collection_key().unwrap());
    http.post(format!("{base}/v2/recover/finish"))
        .json(&RecoverFinishRequest {
            username: "owedbob".into(),
            recovery_id: start.recovery_id,
            challenge: start.challenge.clone(),
            phrase_proof: DualSignatureBody {
                mldsa: proof.mldsa,
                ed25519: proof.ed25519,
            },
            device,
            enrollment_signature: DualSignatureBody {
                mldsa: enrollment.mldsa,
                ed25519: enrollment.ed25519,
            },
            wrap: KeyWrapBody {
                recipient_kind: "device".into(),
                recipient_id: device_id.to_string(),
                hpke_enc: wrap.enc,
                wrapped_ck: wrap.ciphertext,
                ciphersuite: XWING_CIPHERSUITE.into(),
            },
            roster,
            upload: pw.upload,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .expect("the recovery itself must succeed");
    drop(hpke_sk);
    drop(sign_sk);

    // This is the crash point. The key is untouched, so the phrase still opens it.
    let error = owner
        .login(password)
        .await
        .expect_err("a login must not quietly continue with a recovery outstanding")
        .to_string();
    assert!(
        error.contains("unfinished recovery"),
        "wrong error: {error}"
    );

    let second_phrase = owner
        .complete_rotation(password, &[], &mut |_| Ok(()))
        .await
        .expect("finishing the recovery");
    assert_ne!(second_phrase, first_phrase);
    assert_eq!(owner.list_contacts().await.expect("read").len(), 1);

    // The phrase that was used, and every copy of it, is now dead.
    let mut stale = SealbookClient::plaintext_http();
    assert!(
        stale
            .recover(&base, "owedbob", &first_phrase, password)
            .await
            .is_err(),
        "the phrase used for the interrupted recovery must stop working"
    );

    let mut fresh = SealbookClient::plaintext_http();
    fresh
        .recover(&base, "owedbob", &second_phrase, password)
        .await
        .expect("the phrase the rotation issued must work");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Bug #4: the phrase has to recover an account whose password is the thing that
/// was lost. Before this, recovery still asked for the password, so forgetting it
/// meant the vault was gone however carefully the 24 words had been kept.
#[tokio::test]
async fn the_phrase_recovers_an_account_whose_password_was_forgotten() {
    let dir = std::env::temp_dir().join(format!("sealbook-pwreset-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let forgotten = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    let phrase = owner
        .register(&base, "resetalice", forgotten)
        .await
        .unwrap();
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .unwrap();

    // A new device, the 24 words, and a password chosen now. The old one is
    // neither known nor asked for.
    let chosen = "a different password entirely";
    let mut recovered = SealbookClient::plaintext_http();
    let next_phrase = recovered
        .recover(&base, "resetalice", &phrase, chosen)
        .await
        .expect("the phrase alone must recover the account");
    assert_eq!(next_phrase.split_whitespace().count(), 24);
    assert_ne!(next_phrase, phrase);

    // The vault came back, decrypted.
    let contacts = recovered.list_contacts().await.expect("read the vault");
    assert_eq!(contacts.len(), 1);
    assert!(contacts[0].1.contains("Ada Lovelace"));

    // The password that was set works for a fresh sign-in, and writes are allowed,
    // so the rotation that recovery owes really did complete.
    let state = recovered.state.clone().unwrap();
    let mut again = SealbookClient::with_state(state);
    again
        .login(chosen)
        .await
        .expect("the password set during recovery must sign in");
    again
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Grace Hopper"}}"#,
        )
        .await
        .expect("write after recovery");
    assert_eq!(again.list_contacts().await.unwrap().len(), 2);

    // The forgotten password is gone, not merely unused.
    let mut stale = SealbookClient::with_state(recovered.state.clone().unwrap());
    assert!(
        stale.login(forgotten).await.is_err(),
        "the password replaced during recovery must stop working"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The phrase proof covers the credentials the recovery installs, so a proxy that
/// rewrites the body cannot swap in a password of its own and take the account.
#[tokio::test]
async fn a_recovery_whose_new_password_was_modified_after_signing_is_refused() {
    let dir = std::env::temp_dir().join(format!("sealbook-pwtamper-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    let phrase = owner.register(&base, "tamperbob", password).await.unwrap();
    let entropy = entropy_from_phrase(&phrase).unwrap();

    let http = reqwest::Client::new();
    let (opaque_request, registration) = client_register_start(password.as_bytes()).unwrap();
    let start: RecoverStartResponse = http
        .post(format!("{base}/v2/recover/start"))
        .json(&signed_start(
            "tamperbob",
            &entropy,
            phrase_lookup_id(&entropy).unwrap().to_vec(),
            opaque_request,
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let (_hpke_sk, hpke_pk) = generate_device_hpke().unwrap();
    let (sign_sk, sign_pk) = generate_device_signing().unwrap();
    let device_id = Uuid::new_v4();
    let device = sealbook_protocol::DevicePublicKeys {
        device_id,
        mldsa_pk: sign_pk.mldsa_pk.clone(),
        ed25519_pk: sign_pk.ed25519_pk.clone(),
        xwing_hpke_pk: hpke_pk.0.clone(),
    };
    let enrollment = sign(
        &sign_sk,
        &enrollment_transcript(
            device_id,
            &sign_pk.mldsa_pk,
            &sign_pk.ed25519_pk,
            &hpke_pk.0,
        ),
    )
    .unwrap();
    let wrap = wrap_for_device(
        &hpke_pk,
        owner.collection_key().unwrap(),
        &WrapBinding {
            collection_id: owner.state.as_ref().unwrap().collection_id,
            key_epoch: owner.cached_key_epoch(),
        },
    )
    .unwrap();
    let pw = recovery_password(
        password,
        &start.opaque_response,
        registration,
        owner.collection_key().unwrap(),
    );
    let proof = sign_phrase_recovery(
        &entropy,
        &phrase_recovery_transcript(
            "tamperbob",
            start.recovery_id,
            &start.challenge,
            device_id,
            &sign_pk.mldsa_pk,
            &sign_pk.ed25519_pk,
            &hpke_pk.0,
            &pw.payload,
        ),
    )
    .unwrap();
    let roster = recovery_roster(&start, &entropy, &device, owner.collection_key().unwrap());
    let valid = RecoverFinishRequest {
        username: "tamperbob".into(),
        recovery_id: start.recovery_id,
        challenge: start.challenge.clone(),
        phrase_proof: DualSignatureBody {
            mldsa: proof.mldsa,
            ed25519: proof.ed25519,
        },
        device,
        enrollment_signature: DualSignatureBody {
            mldsa: enrollment.mldsa,
            ed25519: enrollment.ed25519,
        },
        wrap: KeyWrapBody {
            recipient_kind: "device".into(),
            recipient_id: device_id.to_string(),
            hpke_enc: wrap.enc,
            wrapped_ck: wrap.ciphertext,
            ciphersuite: XWING_CIPHERSUITE.into(),
        },
        roster,
        upload: pw.upload,
    };

    // Substitute the password upload, leaving the signature untouched.
    let forged = RecoverFinishRequest {
        upload: vec![0xCD; valid.upload.len()],
        ..valid.clone()
    };
    let response = http
        .post(format!("{base}/v2/recover/finish"))
        .json(&forged)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        401,
        "a substituted password upload must be refused"
    );

    // The challenge is single use, so a fresh one is needed for the control. That
    // the unmodified request is accepted is what makes the rejection meaningful.
    let (opaque_request, registration) = client_register_start(password.as_bytes()).unwrap();
    let start: RecoverStartResponse = http
        .post(format!("{base}/v2/recover/start"))
        .json(&signed_start(
            "tamperbob",
            &entropy,
            phrase_lookup_id(&entropy).unwrap().to_vec(),
            opaque_request,
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let pw = recovery_password(
        password,
        &start.opaque_response,
        registration,
        owner.collection_key().unwrap(),
    );
    let proof = sign_phrase_recovery(
        &entropy,
        &phrase_recovery_transcript(
            "tamperbob",
            start.recovery_id,
            &start.challenge,
            device_id,
            &sign_pk.mldsa_pk,
            &sign_pk.ed25519_pk,
            &hpke_pk.0,
            &pw.payload,
        ),
    )
    .unwrap();
    let roster = recovery_roster(
        &start,
        &entropy,
        &valid.device,
        owner.collection_key().unwrap(),
    );
    let control = RecoverFinishRequest {
        recovery_id: start.recovery_id,
        challenge: start.challenge,
        phrase_proof: DualSignatureBody {
            mldsa: proof.mldsa,
            ed25519: proof.ed25519,
        },
        roster,
        upload: pw.upload,
        ..valid
    };
    let response = http
        .post(format!("{base}/v2/recover/finish"))
        .json(&control)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        200,
        "the unmodified recovery must be accepted: {}",
        response.text().await.unwrap_or_default()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_joining_device_refuses_a_roster_it_did_not_confirm() {
    let dir = std::env::temp_dir().join(format!("sealbook-anchor-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "anchoralice", password)
        .await
        .unwrap();
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .unwrap();

    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "anchoralice")
        .await
        .expect("pair");
    let anchored = joiner.state.as_ref().unwrap();
    assert_eq!(
        anchored.roster_seq, 2,
        "pairing must pin the joining device on the roster the approval signed"
    );
    assert_eq!(anchored.roster_transcript.len(), 32);
    let joiner_device_id = anchored.device_id;

    // The vault a malicious server would rather the new device saw: its own
    // collection key in the pairing wrap, and a roster under that key naming a
    // device it holds the signing seed for.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let collection_id: String = sqlx::query_scalar("SELECT id FROM collections")
        .fetch_one(&pool)
        .await
        .unwrap();
    let collection_uuid = Uuid::parse_str(&collection_id).unwrap();
    let joiner_hpke_pk: Vec<u8> =
        sqlx::query_scalar("SELECT xwing_hpke_pk FROM devices WHERE id = ?")
            .bind(joiner_device_id.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    let account = sqlx::query("SELECT phrase_mldsa_pk, phrase_ed25519_pk FROM accounts")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (server_secrets, server_public) = generate_device_signing().unwrap();
    let (_, server_hpke_pk) = generate_device_hpke().unwrap();
    let server_device = sealbook_protocol::DevicePublicKeys {
        device_id: Uuid::new_v4(),
        mldsa_pk: server_public.mldsa_pk.clone(),
        ed25519_pk: server_public.ed25519_pk.clone(),
        xwing_hpke_pk: server_hpke_pk.0.clone(),
    };
    let server_ck = CollectionKey::generate();
    let forged = hand_roster(
        collection_uuid,
        2,
        1,
        vec![
            server_device.clone(),
            sealbook_protocol::DevicePublicKeys {
                device_id: joiner_device_id,
                mldsa_pk: sqlx::query_scalar("SELECT mldsa_pk FROM devices WHERE id = ?")
                    .bind(joiner_device_id.to_string())
                    .fetch_one(&pool)
                    .await
                    .unwrap(),
                ed25519_pk: sqlx::query_scalar("SELECT ed25519_pk FROM devices WHERE id = ?")
                    .bind(joiner_device_id.to_string())
                    .fetch_one(&pool)
                    .await
                    .unwrap(),
                xwing_hpke_pk: joiner_hpke_pk.clone(),
            },
        ],
        account.get("phrase_mldsa_pk"),
        account.get("phrase_ed25519_pk"),
        sealbook_crypto::RosterSigner::Device(server_device.device_id),
        &server_secrets,
        &server_ck,
    );
    sqlx::query("DELETE FROM device_rosters WHERE collection_id = ?")
        .bind(&collection_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO device_rosters (collection_id, roster_seq, body) VALUES (?, 2, ?)")
        .bind(&collection_id)
        .bind(serde_json::to_string(&forged).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let server_wrap = wrap_for_device(
        &sealbook_crypto::DeviceHpkePublic(joiner_hpke_pk),
        &server_ck,
        &WrapBinding {
            collection_id: collection_uuid,
            key_epoch: owner.cached_key_epoch(),
        },
    )
    .unwrap();
    sqlx::query(
        "UPDATE key_wraps SET hpke_enc = ?, wrapped_ck = ?
         WHERE collection_id = ? AND recipient_kind = 'device' AND recipient_id = ?",
    )
    .bind(&server_wrap.enc)
    .bind(&server_wrap.ciphertext)
    .bind(&collection_id)
    .bind(joiner_device_id.to_string())
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let error = joiner
        .login(password)
        .await
        .expect_err("a roster the user never confirmed must not be accepted")
        .to_string();
    assert!(
        error.contains("pinned"),
        "the refusal should name the pin the pairing established, got: {error}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A rotation landing while a pairing waits does not break it. The approval
/// extends the roster the approver verifies when the user agrees, and wraps the
/// key it holds then, so the new device joins on the current key.
#[tokio::test]
async fn a_pairing_survives_a_rotation_in_the_middle() {
    let dir = std::env::temp_dir().join(format!("sealbook-mid-rotation-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner.register(&base, "midalice", password).await.unwrap();
    owner
        .put_contact(Uuid::new_v4(), r#"{"@type":"Card","name":{"full":"Ada"}}"#)
        .await
        .unwrap();

    let mut joiner = SealbookClient::plaintext_http();
    let pairing = joiner.pair_join(&base, "midalice").await.expect("join");
    let response = owner.pair_respond(&pairing.code).await.expect("respond");
    // A new phrase rotates the key and advances the roster.
    owner.change_phrase().await.expect("rotate");
    assert_eq!(
        joiner.pair_join_step(&pairing, "test").await.unwrap(),
        PairJoinPoll::Confirm
    );
    let preview = owner
        .pair_preview_step(&response)
        .await
        .expect("preview")
        .expect("the reply has arrived");
    owner
        .pair_approve(&response, &preview)
        .await
        .expect("approve");
    assert_eq!(
        joiner.pair_join_step(&pairing, "test").await.unwrap(),
        PairJoinPoll::Ready
    );
    joiner
        .login(password)
        .await
        .expect("login on the current key");
    assert_eq!(joiner.list_contacts().await.expect("list").len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

/// The default calendar is reserved by id, so it is created once and a rename
/// does not produce a second one. An event lands in it without being told which
/// calendar to use, which is the point: a new account can hold an event before
/// the user has made a calendar.
#[tokio::test]
async fn the_default_calendar_is_created_once_and_keyed_by_id() {
    let dir = std::env::temp_dir().join(format!("sealbook-calendar-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "calalice", "correct horse battery")
        .await
        .expect("register");

    let default_id = client
        .ensure_default_calendar()
        .await
        .expect("default calendar");
    assert_eq!(default_id, sealbook_client::DEFAULT_CALENDAR_ID);

    let calendars = client.list_calendars().await.expect("calendars");
    assert_eq!(calendars.len(), 1);
    assert_eq!(
        calendars[0].1,
        sealbook_client::DEFAULT_CALENDAR_NAME,
        "the default calendar carries its reserved name"
    );
    // The listing is names now, so the colour is checked against the payload
    // itself: it is what the other clients draw the dot from, and it is one of
    // the keys the CLI used to drop whenever it wrote a calendar.
    let stored = client
        .export_objects()
        .await
        .expect("export")
        .objects
        .into_iter()
        .find(|object| object.id == default_id)
        .expect("the default calendar is in the vault");
    let parsed = sealbook_client::calendar_parse(&default_id.to_string(), &stored.payload);
    assert_eq!(parsed.color, sealbook_client::DEFAULT_CALENDAR_COLOR);
    assert_eq!(parsed.name, sealbook_client::DEFAULT_CALENDAR_NAME);
    assert!(!parsed.favorite);
    assert!(!parsed.archived);

    // A second ensure is a no-op rather than a second container.
    assert_eq!(
        client.ensure_default_calendar().await.expect("second"),
        default_id
    );
    assert_eq!(client.list_calendars().await.expect("calendars").len(), 1);

    // Renamed, it is still the default: the identity is the id, not the name.
    client
        .put_calendar(
            default_id,
            &CoreCalendarDraft {
                name: "Work".into(),
                color: "#ff0000".into(),
                ..Default::default()
            },
        )
        .await
        .expect("rename");
    assert_eq!(
        client
            .ensure_default_calendar()
            .await
            .expect("after rename"),
        default_id
    );
    let calendars = client.list_calendars().await.expect("calendars");
    assert_eq!(calendars.len(), 1);
    assert_eq!(calendars[0].1, "Work");

    // An event written without a calendar of its own is readable from the
    // default one.
    client
        .put_calendar_event(
            Uuid::new_v4(),
            &CoreCalendarEventDraft {
                title: "Standup".into(),
                start: "2026-10-07T09:00:00Z".into(),
                calendar_id: Some(default_id.to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("event");
    let events = client.list_calendar_events().await.expect("events");
    assert_eq!(events.len(), 1);
    assert!(events[0].1.contains(&default_id.to_string()));

    let _ = std::fs::remove_dir_all(&dir);
}

/// The server is told one content type for every object, so it cannot tell a
/// contact from a calendar event from a note, and a tombstone does not say what
/// kind of object it replaced. The real type is sealed inside the ciphertext.
#[tokio::test]
async fn the_server_never_learns_what_kind_of_object_it_holds() {
    let dir = std::env::temp_dir().join(format!("sealbook-opaque-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "opaquealice", "correct horse battery")
        .await
        .expect("register");
    client.ensure_default_address_book().await.expect("book");
    client
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Ada Lovelace"}}"#,
        )
        .await
        .expect("contact");
    client
        .put_note(Uuid::new_v4(), r#"{"@type":"Note","title":"Okapi"}"#)
        .await
        .expect("note");
    let doomed = Uuid::new_v4();
    client
        .put_calendar_event(
            doomed,
            &CoreCalendarEventDraft {
                title: "Standup".into(),
                ..Default::default()
            },
        )
        .await
        .expect("event");
    client.delete_calendar_event(doomed).await.expect("delete");

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .expect("open db");
    let types: Vec<String> = sqlx::query_scalar("SELECT DISTINCT content_type FROM objects")
        .fetch_all(&pool)
        .await
        .expect("content types");
    assert_eq!(
        types,
        vec![SEALED_CONTENT_TYPE.to_string()],
        "the stored label must not distinguish the kinds"
    );
    let revision_types: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT content_type FROM object_revisions")
            .fetch_all(&pool)
            .await
            .expect("revision content types");
    assert_eq!(
        revision_types,
        vec![SEALED_CONTENT_TYPE.to_string()],
        "the change feed must not distinguish them either"
    );
    pool.close().await;

    // The sealed types are not anywhere else in the file, so nothing recovers
    // them from a stolen database.
    let raw = std::fs::read(&db).expect("read sqlite");
    let hay = String::from_utf8_lossy(&raw);
    for leaked in [
        "application/jscontact+json",
        "application/sealbook.note+json",
        "application/sealbook.calendar-event+json",
    ] {
        assert!(!hay.contains(leaked), "{leaked} leaked into the database");
    }

    // The client still reads each object back as its own kind.
    assert_eq!(client.list_contacts().await.expect("contacts").len(), 1);
    assert_eq!(client.list_notes().await.expect("notes").len(), 1);
    assert!(client
        .list_calendar_events()
        .await
        .expect("events")
        .is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

/// A per-kind label is refused rather than stored, so a client cannot put the
/// type back in the clear by sending one.
#[tokio::test]
async fn a_per_kind_content_type_is_refused() {
    let (db, base, client) = account_with_contacts("perkind", 1).await;
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let state = client.state.as_ref().unwrap();
    let token = state.session_token.clone().unwrap();
    let collection = state.collection_id;
    let row = sqlx::query(
        "SELECT manifest_seq, key_epoch, latest_revision, object_count, digest, device_id,
                mldsa_sig, ed25519_sig FROM manifests",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    let response = reqwest::Client::new()
        .put(format!("{base}/v2/collections/{collection}/objects"))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "id": Uuid::new_v4(),
            "revision": row.get::<i64, _>("latest_revision") + 1,
            "nonce": URL_SAFE_NO_PAD.encode([7u8; 24]),
            "ciphertext": URL_SAFE_NO_PAD.encode([0u8; 272]),
            "padded_size": 256,
            "content_type": "application/jscontact+json",
            "tombstone": false,
            "manifest": {
                "manifest_seq": row.get::<i64, _>("manifest_seq") + 1,
                "key_epoch": row.get::<i64, _>("key_epoch"),
                "latest_revision": row.get::<i64, _>("latest_revision") + 1,
                "object_count": row.get::<i64, _>("object_count"),
                "digest": URL_SAFE_NO_PAD.encode(row.get::<Vec<u8>, _>("digest")),
                "device_id": row.get::<String, _>("device_id"),
                "signature": {
                    "mldsa": URL_SAFE_NO_PAD.encode(row.get::<Vec<u8>, _>("mldsa_sig")),
                    "ed25519": URL_SAFE_NO_PAD.encode(row.get::<Vec<u8>, _>("ed25519_sig")),
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    pool.close().await;
    let _ = std::fs::remove_dir_all(db.parent().unwrap());
}

/// Tombstones are rows the manifest commits to, and only a device can sign a
/// manifest, so nothing but a rotation can ever retire one. Before this, nothing
/// did: an account that deleted `max_objects` distinct objects could never delete
/// again. A rotation now drops the ones the change feed can no longer carry.
#[tokio::test]
async fn a_rotation_retires_tombstones_the_change_feed_can_no_longer_carry() {
    let dir = std::env::temp_dir().join(format!("sealbook-tombstones-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "tombalice", password)
        .await
        .expect("register");
    let doomed: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();
    for (index, id) in doomed.iter().enumerate() {
        client
            .put_contact(
                *id,
                &format!(r#"{{"@type":"Card","name":{{"full":"Gone {index}"}}}}"#),
            )
            .await
            .expect("put");
    }
    for id in &doomed {
        client.delete_contact(*id).await.expect("delete");
    }
    // A live write last, so the newest revision the sweep keeps is not itself a
    // tombstone and all three fall below the floor.
    let survivor = Uuid::new_v4();
    client
        .put_contact(survivor, r#"{"@type":"Card","name":{"full":"Still here"}}"#)
        .await
        .expect("put survivor");

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .expect("open db");
    assert_eq!(
        tombstone_rows(&pool).await,
        3,
        "three deletes should leave three tombstone rows"
    );

    // Age the revision log out from under them. A client behind this point is
    // told to resync, and the live state it is then served already lacks the
    // deleted objects, so the rows have nothing left to say.
    sqlx::query("UPDATE object_revisions SET created_at = 0")
        .execute(&pool)
        .await
        .expect("age the log");
    sealbook_server::prune_old_revisions(&pool, std::time::Duration::from_secs(1))
        .await
        .expect("prune");

    // Rotating is the only thing that can retire them, because it is the only
    // thing that signs a new manifest over the whole collection.
    client.change_phrase().await.expect("rotate");

    assert_eq!(
        tombstone_rows(&pool).await,
        0,
        "the rotation should have retired every tombstone below the floor"
    );
    let counted: i64 = sqlx::query_scalar("SELECT tombstone_count FROM revision_seq")
        .fetch_one(&pool)
        .await
        .expect("tombstone_count");
    assert_eq!(counted, 0, "the quota counter must follow the rows");
    pool.close().await;

    // The vault is still readable and still writable, including deletes, which is
    // what the ceiling used to block for good.
    let contacts = client.list_contacts().await.expect("list");
    assert_eq!(
        contacts.len(),
        1,
        "the surviving contact must still be there"
    );
    assert_eq!(contacts[0].0, survivor);
    client.delete_contact(survivor).await.expect("delete again");
    assert!(client.list_contacts().await.expect("list").is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

/// The other direction: while the feed can still carry a delete, its row has to
/// stay. Retiring it would leave a lagging device verifying a set the manifest no
/// longer describes, which that device sees as tampering and refuses.
#[tokio::test]
async fn a_rotation_keeps_tombstones_the_change_feed_can_still_carry() {
    let dir = std::env::temp_dir().join(format!("sealbook-tombkeep-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "keepalice", password)
        .await
        .expect("register");
    let doomed = Uuid::new_v4();
    client
        .put_contact(doomed, r#"{"@type":"Card","name":{"full":"Gone"}}"#)
        .await
        .expect("put");
    client.delete_contact(doomed).await.expect("delete");

    // No pruning, so the delete is still in the log and still reachable.
    client.change_phrase().await.expect("rotate");

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .expect("open db");
    assert_eq!(
        tombstone_rows(&pool).await,
        1,
        "a tombstone the feed can still carry must survive the rotation"
    );
    pool.close().await;

    // And the rotated collection still verifies against its manifest, which is
    // what would break if the counts and the rows had drifted apart.
    assert!(client.list_contacts().await.expect("list").is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

async fn tombstone_rows(pool: &sqlx::SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE tombstone = 1")
        .fetch_one(pool)
        .await
        .expect("count tombstones")
}

/// The client decides which tombstones to retire, so the server checks the list
/// against its own floor. Without that check a client could retire a delete the
/// feed still carries, and every lagging device would then refuse to sync.
#[tokio::test]
async fn a_rotation_that_retires_a_tombstone_above_the_floor_is_refused() {
    use sealbook_crypto::{
        content_digest, generate_phrase, key_rotation_transcript, key_wraps_digest,
        manifest_digest, manifest_transcript, phrase_lookup_id, phrase_recovery_public,
        rotated_objects_digest, rotation_phrase_payload, sign, wrap_for_device, wrap_for_phrase,
        CollectionKey, DeviceHpkePublic, DeviceSigningSecrets, ManifestDigestEntry,
        ObjectDigestEntry, WrapDigestEntry, PHRASE_CIPHERSUITE, PHRASE_SCHEME, XWING_CIPHERSUITE,
    };
    use sealbook_protocol::{ManifestBody, PhraseRecoveryBody, RotateRequest};

    let dir = std::env::temp_dir().join(format!("sealbook-tombfloor-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner.register(&base, "flooralice", password).await.unwrap();
    // One delete and nothing live, so the rotation has no object to re-encrypt
    // and the only entry in its manifest is the tombstone.
    let doomed = Uuid::new_v4();
    owner
        .put_contact(doomed, r#"{"@type":"Card","name":{"full":"Gone"}}"#)
        .await
        .expect("put");
    owner.delete_contact(doomed).await.expect("delete");

    let state = owner.state.as_ref().unwrap();
    let (collection_id, device_id, token) = (
        state.collection_id,
        state.device_id,
        state.session_token.clone().unwrap(),
    );
    let secrets = DeviceSigningSecrets {
        mldsa_seed: state.mldsa_seed.clone(),
        ed25519_sk: state.ed25519_sk.clone(),
    };
    let http = reqwest::Client::new();

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let tombstone_revision: i64 =
        sqlx::query_scalar("SELECT revision FROM objects WHERE tombstone = 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    let next_revision: i64 = sqlx::query_scalar("SELECT next_revision FROM revision_seq")
        .fetch_one(&pool)
        .await
        .unwrap();
    let manifest_seq: i64 = sqlx::query_scalar("SELECT manifest_seq FROM manifests")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;

    let device = owner
        .list_devices()
        .await
        .expect("roster")
        .into_iter()
        .find(|candidate| candidate.device_id == device_id)
        .expect("the registering device must be enrolled");

    let new_ck = CollectionKey::generate();
    let (_phrase, entropy) = generate_phrase().unwrap();
    let device_wrap = wrap_for_device(
        &DeviceHpkePublic(device.xwing_hpke_pk.clone()),
        &new_ck,
        &WrapBinding {
            collection_id,
            key_epoch: owner.server_key_epoch().await.unwrap() + 1,
        },
    )
    .unwrap();
    let phrase_wrap = wrap_for_phrase(
        &entropy,
        &new_ck,
        &WrapBinding {
            collection_id,
            key_epoch: owner.server_key_epoch().await.unwrap() + 1,
        },
    )
    .unwrap();
    let key_wraps = vec![
        KeyWrapBody {
            recipient_kind: "device".into(),
            recipient_id: device_id.to_string(),
            hpke_enc: device_wrap.enc,
            wrapped_ck: device_wrap.ciphertext,
            ciphersuite: XWING_CIPHERSUITE.into(),
        },
        KeyWrapBody {
            recipient_kind: "phrase".into(),
            recipient_id: "flooralice".into(),
            hpke_enc: phrase_wrap.nonce.to_vec(),
            wrapped_ck: phrase_wrap.ciphertext,
            ciphersuite: PHRASE_CIPHERSUITE.into(),
        },
    ];
    let phrase_public = phrase_recovery_public(&entropy).unwrap();
    let phrase_recovery = PhraseRecoveryBody {
        mldsa_pk: phrase_public.mldsa_pk.clone(),
        ed25519_pk: phrase_public.ed25519_pk.clone(),
        lookup_id: phrase_lookup_id(&entropy).unwrap().to_vec(),
        scheme: PHRASE_SCHEME.into(),
    };

    // A tombstone row carries no ciphertext, so its content digest is the digest
    // of two empty byte strings.
    let kept = ManifestDigestEntry {
        id: doomed,
        revision: tombstone_revision as u64,
        tombstone: true,
        content_digest: content_digest(&[], &[]),
    };
    let digest = manifest_digest(&[kept]);
    let key_epoch = owner.server_key_epoch().await.unwrap() + 1;
    let latest_revision = (next_revision - 1) as u64;
    let seq = (manifest_seq + 1) as u64;
    let manifest_sig = sign(
        &secrets,
        &manifest_transcript(collection_id, seq, key_epoch, latest_revision, 1, &digest),
    )
    .unwrap();
    let manifest = ManifestBody {
        manifest_seq: seq,
        key_epoch,
        latest_revision,
        object_count: 1,
        digest: digest.to_vec(),
        device_id,
        signature: DualSignatureBody {
            mldsa: manifest_sig.mldsa,
            ed25519: manifest_sig.ed25519,
        },
    };

    let wrap_entries: Vec<WrapDigestEntry<'_>> = key_wraps
        .iter()
        .map(|wrap| WrapDigestEntry {
            recipient_kind: &wrap.recipient_kind,
            recipient_id: &wrap.recipient_id,
            hpke_enc: &wrap.hpke_enc,
            wrapped_ck: &wrap.wrapped_ck,
            ciphersuite: &wrap.ciphersuite,
        })
        .collect();
    let no_objects: Vec<ObjectDigestEntry<'_>> = Vec::new();
    let signature = sign(
        &secrets,
        &key_rotation_transcript(
            collection_id,
            &[],
            key_epoch,
            &key_wraps_digest(&wrap_entries),
            &rotated_objects_digest(&no_objects),
            &digest,
            &rotation_phrase_payload(
                &phrase_recovery.mldsa_pk,
                &phrase_recovery.ed25519_pk,
                &phrase_recovery.lookup_id,
                &phrase_recovery.scheme,
            ),
        ),
    )
    .unwrap();
    let roster = hand_roster(
        collection_id,
        2,
        key_epoch,
        vec![device.clone()],
        phrase_recovery.mldsa_pk.clone(),
        phrase_recovery.ed25519_pk.clone(),
        sealbook_crypto::RosterSigner::Device(device_id),
        &secrets,
        &new_ck,
    );
    let valid = RotateRequest {
        key_epoch,
        revoke_device_ids: Vec::new(),
        key_wraps,
        phrase_recovery,
        objects: Vec::new(),
        manifest,
        rotation_signature: DualSignatureBody {
            mldsa: signature.mldsa,
            ed25519: signature.ed25519,
        },
        roster,
        drop_tombstones: Vec::new(),
    };
    let url = format!("{base}/v2/collections/{collection_id}/rotate");

    // The delete is still in the log, so this tombstone is above the floor and
    // must not be retirable. Everything else about the request is valid.
    let forged = RotateRequest {
        drop_tombstones: vec![doomed],
        ..valid.clone()
    };
    let response = http
        .post(&url)
        .bearer_auth(&token)
        .json(&forged)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    let body: sealbook_protocol::ErrorBody = response.json().await.unwrap();
    assert!(
        body.error.contains("tombstone floor"),
        "the refusal should name the floor, got: {}",
        body.error
    );

    // The control: the same rotation, retiring nothing, is accepted. Without it
    // the assertion above would pass on any unrelated malformation.
    let response = http
        .post(&url)
        .bearer_auth(&token)
        .json(&valid)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        200,
        "the same rotation without a retirement must be accepted: {}",
        response.text().await.unwrap_or_default()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Bug #12. A write used to fetch every entry in the collection, so importing
/// *n* objects moved O(n^2) bytes. The root is a hash of 256 bucket digests and
/// a write changes one of them, so a write now reads that bucket and the digests.
#[tokio::test]
async fn a_write_reads_one_bucket_not_the_whole_collection() {
    use sealbook_crypto::{manifest_bucket_of, manifest_root, MANIFEST_BUCKETS};
    use sealbook_protocol::ManifestBucketsResponse;

    let count = 400;
    let (db, base, mut client) = account_with_contacts("buckets", count).await;
    let state = client.state.as_ref().unwrap();
    let token = state.session_token.clone().unwrap();
    let collection = state.collection_id;

    let ids: Vec<Uuid> = client
        .list_contacts()
        .await
        .expect("list")
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(ids.len(), count);
    let bucket = manifest_bucket_of(ids[0]);

    let http = reqwest::Client::new();
    let response: ManifestBucketsResponse = http
        .get(format!(
            "{base}/v2/collections/{collection}/manifest/buckets?buckets={bucket:02x}"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(response.served, vec![bucket]);
    assert_eq!(response.buckets.len(), MANIFEST_BUCKETS * 32);
    assert_eq!(response.object_count, count as u64);
    // One bucket of a 400-object collection, not all 400. Ids spread over 256
    // buckets, so the mean is under two and this bound is far above it.
    assert!(
        response.entries.len() * 10 < count,
        "a single bucket of {count} objects should hold a fraction of them, got {}",
        response.entries.len()
    );
    assert!(
        !response.entries.is_empty(),
        "the bucket of a known object must not come back empty"
    );
    for entry in &response.entries {
        assert_eq!(
            manifest_bucket_of(entry.id),
            bucket,
            "an entry was served in the wrong bucket"
        );
    }

    // And the digests rebuild exactly the root the manifest is signed over, which
    // is what lets a client check the 255 buckets it was not served.
    let mut buckets = [[0u8; 32]; MANIFEST_BUCKETS];
    for (slot, chunk) in buckets.iter_mut().zip(response.buckets.chunks(32)) {
        slot.copy_from_slice(chunk);
    }
    let manifest = response.manifest.expect("the collection has a manifest");
    assert_eq!(
        manifest.digest,
        manifest_root(&buckets, response.object_count).to_vec(),
        "the bucket digests must rebuild the signed root"
    );

    let _ = std::fs::remove_dir_all(db.parent().unwrap());
}

/// The bucket digests are what a client checks the buckets it was *not* served
/// against, so editing one has to be refused rather than silently accepted.
#[tokio::test]
async fn a_write_refuses_an_edited_bucket_digest() {
    let (db, _base, mut client) = account_with_contacts("badbucket", 3).await;
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    // Flip a byte in the stored digests. Whichever bucket it lands in, the root
    // the client rebuilds stops matching the manifest it is served.
    let mut blob: Vec<u8> = sqlx::query_scalar("SELECT buckets FROM manifest_digest_state")
        .fetch_one(&pool)
        .await
        .expect("bucket state");
    blob[0] ^= 0xff;
    sqlx::query("UPDATE manifest_digest_state SET buckets = ?")
        .bind(&blob)
        .execute(&pool)
        .await
        .expect("corrupt the bucket state");
    pool.close().await;

    let error = client
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"After"}}"#,
        )
        .await
        .expect_err("a write against edited bucket digests must be refused")
        .to_string();
    // The new object's bucket is random. When it lands in the edited bucket 0,
    // the served entries fail their own digest before the root check runs.
    assert!(
        error.contains("do not match the signed manifest")
            || error.contains("do not match its digest"),
        "the refusal should name the mismatch, got: {error}"
    );

    let _ = std::fs::remove_dir_all(db.parent().unwrap());
}

/// And an object withheld from the bucket that *is* served fails the other half
/// of the check: the entries must hash to their bucket's digest.
#[tokio::test]
async fn a_write_refuses_an_object_withheld_from_its_bucket() {
    let (db, _base, mut client) = account_with_contacts("withheld", 6).await;
    let target = client
        .list_contacts()
        .await
        .expect("list")
        .first()
        .map(|(id, _)| *id)
        .expect("a contact to withhold");

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    // Drop the row but leave the bucket digests alone, which is what a server
    // withholding one object from an otherwise honest answer looks like.
    sqlx::query("DELETE FROM objects WHERE id = ?")
        .bind(target.to_string())
        .execute(&pool)
        .await
        .expect("withhold the object");
    pool.close().await;

    // Write into the same bucket, so that bucket is the one served.
    let error = client
        .put_contact(target, r#"{"@type":"Card","name":{"full":"Replacement"}}"#)
        .await
        .expect_err("a withheld object must be refused")
        .to_string();
    assert!(
        error.contains("do not match its digest") || error.contains("do not match the signed"),
        "the refusal should name the mismatch, got: {error}"
    );

    let _ = std::fs::remove_dir_all(db.parent().unwrap());
}

/// The roster is cached per session now, because fetching it per write was the
/// second of the two reads every write made. A manifest signed by a device the
/// cache does not hold has to refetch rather than be refused, which is what a
/// pairing on another device looks like from here.
#[tokio::test]
async fn a_cached_roster_still_accepts_a_manifest_from_a_newly_paired_device() {
    let dir = std::env::temp_dir().join(format!("sealbook-rostercache-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner.register(&base, "cachealice", password).await.unwrap();
    // Two writes, so the owner has a roster cached from before the pairing.
    for index in 0..2 {
        owner
            .put_contact(
                Uuid::new_v4(),
                &format!(r#"{{"@type":"Card","name":{{"full":"Before {index}"}}}}"#),
            )
            .await
            .expect("owner writes");
    }

    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "cachealice")
        .await
        .expect("approve");
    joiner.login(password).await.expect("joiner login");

    // The joiner signs the next manifest. The owner's cached roster predates it,
    // so verifying that manifest has to go back for the roster.
    joiner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"From the new device"}}"#,
        )
        .await
        .expect("joiner writes");
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"After"}}"#,
        )
        .await
        .expect("the owner must accept a manifest signed by the paired device");
    assert_eq!(owner.list_contacts().await.expect("list").len(), 4);

    // And a rotation moves the epoch, which is what a revocation looks like, so
    // the cache has to be dropped for that too.
    owner.change_phrase().await.expect("rotate");
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"After the rotation"}}"#,
        )
        .await
        .expect("writes must work after the epoch moves");
    assert_eq!(owner.list_contacts().await.expect("list").len(), 5);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A batch is one request, one manifest signature and one sequence number for
/// however many objects it carries. Writing them one at a time is what made an
/// import cost a round trip and a signature each, and left nothing else able to
/// write in between.
#[tokio::test]
async fn a_batch_write_lands_every_object_under_one_manifest() {
    let dir = std::env::temp_dir().join(format!("sealbook-batch-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "batchalice", "correct horse battery")
        .await
        .expect("register");

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let manifest_seq_before: i64 = sqlx::query_scalar("SELECT manifest_seq FROM manifests")
        .fetch_optional(&pool)
        .await
        .expect("manifest")
        .unwrap_or(0);
    let next_revision_before: i64 = sqlx::query_scalar("SELECT next_revision FROM revision_seq")
        .fetch_one(&pool)
        .await
        .expect("revision_seq");

    let count = 40;
    let bodies: Vec<(Uuid, String)> = (0..count)
        .map(|index| {
            (
                Uuid::new_v4(),
                format!(r#"{{"@type":"Card","name":{{"full":"Imported {index}"}}}}"#),
            )
        })
        .collect();
    let batch: Vec<(Uuid, &str)> = bodies
        .iter()
        .map(|(id, body)| (*id, body.as_str()))
        .collect();
    let latest = client.put_contacts(&batch).await.expect("batch write");

    // Every object landed, and the whole-collection manifest check `list_contacts`
    // does still passes over the result.
    let listed = client.list_contacts().await.expect("list");
    assert_eq!(listed.len(), count);
    for (id, body) in &bodies {
        let found = listed
            .iter()
            .find(|(listed_id, _)| listed_id == id)
            .expect("every batched contact must be listed");
        assert_eq!(&found.1, body);
    }

    // One sequence number for the batch, and one revision per object in it.
    let manifest_seq_after: i64 = sqlx::query_scalar("SELECT manifest_seq FROM manifests")
        .fetch_one(&pool)
        .await
        .expect("manifest");
    let next_revision_after: i64 = sqlx::query_scalar("SELECT next_revision FROM revision_seq")
        .fetch_one(&pool)
        .await
        .expect("revision_seq");
    assert_eq!(
        manifest_seq_after,
        manifest_seq_before + 1,
        "a batch must advance the manifest sequence once, not once per object"
    );
    assert_eq!(
        next_revision_after,
        next_revision_before + count as i64,
        "every object in a batch takes its own revision"
    );
    assert_eq!(latest, (next_revision_after - 1) as u64);
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM object_revisions")
        .fetch_one(&pool)
        .await
        .expect("log");
    assert_eq!(
        rows, count as i64,
        "the change feed must carry one log row per batched object"
    );
    pool.close().await;

    // And the collection is still writable both ways afterwards: a single write
    // has to verify the manifest the batch signed, and a second batch has to
    // verify the one the single write signed.
    client
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"After the batch"}}"#,
        )
        .await
        .expect("a single write after a batch");
    let more = [(
        Uuid::new_v4(),
        r#"{"@type":"Card","name":{"full":"Second batch"}}"#,
    )];
    client.put_contacts(&more).await.expect("second batch");
    assert_eq!(client.list_contacts().await.expect("list").len(), count + 2);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Two objects of a batch in one bucket, and one of them replacing a row that is
/// already there.
///
/// The digests are per bucket, so a batch has to rehash each touched bucket once
/// over every entry that ends up in it. Rehashing per object, or counting a
/// replacement as a new object, leaves the client's root disagreeing with what the
/// server recomputes and the write is refused.
#[tokio::test]
async fn a_batch_rehashes_a_shared_bucket_once() {
    use sealbook_crypto::manifest_bucket_of;

    let dir = std::env::temp_dir().join(format!("sealbook-batchbucket-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "batchbob", "correct horse battery")
        .await
        .expect("register");

    // Three ids in one bucket, which random uuids reach in a few hundred draws.
    let mut by_bucket: std::collections::HashMap<u8, Vec<Uuid>> = std::collections::HashMap::new();
    let shared = loop {
        let id = Uuid::new_v4();
        let slot = by_bucket.entry(manifest_bucket_of(id)).or_default();
        slot.push(id);
        if slot.len() == 3 {
            break slot.clone();
        }
    };
    let elsewhere = {
        let bucket = manifest_bucket_of(shared[0]);
        loop {
            let id = Uuid::new_v4();
            if manifest_bucket_of(id) != bucket {
                break id;
            }
        }
    };

    // One of the three is written first, so the batch below replaces a row rather
    // than adding one and the object count must not move for it.
    client
        .put_contact(shared[0], r#"{"@type":"Card","name":{"full":"First"}}"#)
        .await
        .expect("seed the bucket");

    let batch = [
        (shared[0], r#"{"@type":"Card","name":{"full":"Replaced"}}"#),
        (
            shared[1],
            r#"{"@type":"Card","name":{"full":"Same bucket"}}"#,
        ),
        (
            shared[2],
            r#"{"@type":"Card","name":{"full":"Same again"}}"#,
        ),
        (
            elsewhere,
            r#"{"@type":"Card","name":{"full":"Another bucket"}}"#,
        ),
    ];
    client
        .put_contacts(&batch)
        .await
        .expect("a batch sharing a bucket must be accepted");

    let listed = client.list_contacts().await.expect("list");
    assert_eq!(listed.len(), 4, "the replacement must not have added a row");
    let replaced = listed
        .iter()
        .find(|(id, _)| *id == shared[0])
        .expect("the replaced contact");
    assert!(replaced.1.contains("Replaced"));

    // The next write reads one of those buckets back and checks it against the
    // digest the batch left behind.
    client
        .put_contact(shared[1], r#"{"@type":"Card","name":{"full":"Edited"}}"#)
        .await
        .expect("a write into a bucket a batch rehashed");

    let _ = std::fs::remove_dir_all(&dir);
}

/// A batch is one transaction, so one that would end over the quota is refused
/// entire rather than filling the vault to the ceiling and failing partway.
#[tokio::test]
async fn a_batch_past_the_object_quota_is_refused_entire() {
    let dir = std::env::temp_dir().join(format!("sealbook-batchquota-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = sealbook_server::app_with_limits(
        db.to_str().unwrap(),
        sealbook_server::Limits {
            max_objects: 2,
            max_bytes: 1024 * 1024,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let base = format!("http://{addr}");

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "batchquota", "correct horse battery")
        .await
        .expect("register");

    let batch = [
        (Uuid::new_v4(), r#"{"@type":"Card","name":{"full":"One"}}"#),
        (Uuid::new_v4(), r#"{"@type":"Card","name":{"full":"Two"}}"#),
        (
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Three"}}"#,
        ),
    ];
    let error = client
        .put_contacts(&batch)
        .await
        .expect_err("a batch past the quota must be refused");
    assert!(error.to_string().contains("quota"), "wrong error: {error}");
    assert!(
        client.list_contacts().await.expect("list").is_empty(),
        "a refused batch must leave nothing behind"
    );

    // And the same objects fit once the batch is inside the quota.
    client
        .put_contacts(&batch[..2])
        .await
        .expect("a batch within the quota");
    assert_eq!(client.list_contacts().await.expect("list").len(), 2);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Two writes for one object in a batch would leave the collection holding one
/// row while the signed manifest committed to whichever was folded in last, so
/// both sides refuse it.
#[tokio::test]
async fn a_batch_naming_one_object_twice_is_refused() {
    use sealbook_protocol::{BatchObject, ManifestBody, PutObjectsRequest};

    let dir = std::env::temp_dir().join(format!("sealbook-batchdupe-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "batchdupe", "correct horse battery")
        .await
        .expect("register");

    let id = Uuid::new_v4();
    let error = client
        .put_contacts(&[
            (id, r#"{"@type":"Card","name":{"full":"First"}}"#),
            (id, r#"{"@type":"Card","name":{"full":"Second"}}"#),
        ])
        .await
        .expect_err("the client must refuse a duplicate id");
    assert!(
        error.to_string().contains("each object once"),
        "wrong error: {error}"
    );

    // And the server refuses it too, for a client that does not check. The batch
    // is shape-checked before anything is read, so a manifest that would never
    // verify is enough to show which check fires.
    let state = client.state.as_ref().unwrap();
    let token = state.session_token.clone().unwrap();
    let collection = state.collection_id;
    let device_id = state.device_id;
    let object = BatchObject {
        id,
        revision: 1,
        nonce: vec![0u8; 24],
        ciphertext: vec![0u8; 256 + 16],
        padded_size: 256,
        content_type: SEALED_CONTENT_TYPE.into(),
        tombstone: false,
    };
    let response = reqwest::Client::new()
        .put(format!("{base}/v2/collections/{collection}/objects/batch"))
        .bearer_auth(&token)
        .json(&PutObjectsRequest {
            objects: vec![object.clone(), object],
            manifest: ManifestBody {
                manifest_seq: 1,
                key_epoch: 1,
                latest_revision: 2,
                object_count: 1,
                digest: vec![0u8; 32],
                device_id,
                signature: DualSignatureBody {
                    mldsa: Vec::new(),
                    ed25519: Vec::new(),
                },
            },
        })
        .send()
        .await
        .expect("send");
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: sealbook_protocol::ErrorBody = response.json().await.expect("error body");
    assert!(
        body.error.contains("each object once"),
        "wrong error: {}",
        body.error
    );
    assert!(client.list_contacts().await.expect("list").is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

/// A device that has not noticed another device's rotation must not seal a write
/// under the key it still holds.
///
/// The epoch a write signs comes from the server's manifest while the ciphertext
/// is sealed with the cached key, so without a check between them the write
/// stored a row under the retired key: unreadable to every device, and
/// unrotatable, because a rotation has to re-encrypt that row and only a rotation
/// could remove it. The client refreshes its wrap inside the write instead.
#[tokio::test]
async fn a_write_after_someone_else_rotated_is_not_sealed_under_the_old_key() {
    let dir = std::env::temp_dir().join(format!("sealbook-epoch-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner.register(&base, "epochalice", password).await.unwrap();
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"Before"}}"#,
        )
        .await
        .expect("first write");

    // A second device, which will do the rotating. The first one is left holding
    // the key of the epoch before it.
    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "epochalice")
        .await
        .expect("approve");
    joiner.login(password).await.expect("joiner login");
    let stale_epoch = owner.cached_key_epoch();
    joiner.change_phrase().await.expect("rotate");
    assert_eq!(
        owner.cached_key_epoch(),
        stale_epoch,
        "the owner must still be holding the pre-rotation key for this to test anything"
    );

    // The write that used to go out under the stale key.
    owner
        .put_contact(
            Uuid::new_v4(),
            r#"{"@type":"Card","name":{"full":"After the rotation"}}"#,
        )
        .await
        .expect("a write across a rotation must still land");
    assert_eq!(
        owner.cached_key_epoch(),
        stale_epoch + 1,
        "the write should have refreshed this device's key"
    );

    // Both objects open, from both devices, which is what a row sealed under the
    // retired key would have broken.
    for client in [&mut owner, &mut joiner] {
        let listed = client.list_contacts().await.expect("list");
        assert_eq!(listed.len(), 2, "both contacts must still be readable");
    }

    // And the vault is still rotatable, which is the failure that cannot be
    // recovered from: a rotation re-encrypts every live object under the current
    // key, so one row sealed under an older one wedges it for good.
    owner
        .change_phrase()
        .await
        .expect("the vault must still be rotatable");
    assert_eq!(owner.list_contacts().await.expect("list").len(), 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_root_serves_a_status_page_and_its_logo() {
    let dir = std::env::temp_dir().join(format!("sealbook-landing-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let host = base.trim_start_matches("http://").to_string();

    let resp = reqwest::Client::new().get(&base).send().await.unwrap();

    assert_eq!(resp.status(), 200);
    assert!(resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("text/html"));

    let body = resp.text().await.unwrap();
    assert!(body.contains("Server running"));
    assert!(body.contains(&format!("<code>{host}</code>")));
    assert!(body.contains("sealbook-desktop"));
    // A client is the only way in, and the page has to say so.
    assert!(body.contains("you need a Sealbook client"));

    let logo = reqwest::Client::new()
        .get(format!("{base}/logo.png"))
        .send()
        .await
        .unwrap();

    assert_eq!(logo.status(), 200);
    assert_eq!(logo.headers().get("content-type").unwrap(), "image/png");
    assert_eq!(logo.bytes().await.unwrap()[..4], [0x89, b'P', b'N', b'G']);
}

/// A `Host` the server would have to escape is dropped instead, taking the
/// block that would have shown it.
#[tokio::test]
async fn the_root_refuses_a_host_that_is_not_a_host() {
    let dir = std::env::temp_dir().join(format!("sealbook-landing-host-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let body = reqwest::Client::new()
        .get(&base)
        .header("host", "a\"><script>alert(1)</script>b")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert!(!body.contains("<script"));
    assert!(!body.contains("Server address"));
    assert!(body.contains("Server running"));
}

/// A server reporting a protocol generation this build does not know is refused
/// before any account material is sent.
#[tokio::test]
async fn a_server_speaking_another_protocol_is_refused_up_front() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let reached = Arc::new(AtomicUsize::new(0));
    let counted = reached.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/health/crypto",
            axum::routing::get(move || {
                let counted = counted.clone();
                async move {
                    counted.fetch_add(1, Ordering::SeqCst);
                    axum::Json(serde_json::json!({ "protocol": "sealbook-v99" }))
                }
            }),
        );
        axum::serve(listener, app).await.unwrap();
    });

    let mut client = SealbookClient::plaintext_http();
    let error = client
        .register(&fake, "ada", "correct horse battery staple")
        .await
        .expect_err("a protocol this build does not speak must not be registered against");
    match error {
        sealbook_client::ClientError::ProtocolVersion(reported) => {
            assert_eq!(reported, "sealbook-v99");
            // Named in the message, so the person reading it knows which side to
            // update rather than seeing a decode failure from some later field.
            let shown = sealbook_client::ClientError::ProtocolVersion(reported).to_string();
            assert!(shown.contains("sealbook-v99"), "got: {shown}");
            assert!(
                shown.contains(sealbook_protocol::PROTOCOL_VERSION),
                "got: {shown}"
            );
        }
        other => panic!("expected a protocol mismatch, got: {other}"),
    }
    // The stub serves nothing else: had the check come later, registration would
    // have 404'd on an OPAQUE route instead, after sending a username.
    assert_eq!(reached.load(Ordering::SeqCst), 1);
}

// --- Attachments -----------------------------------------------------------

/// A photo larger than one chunk round-trips byte-for-byte through the chunked
/// upload, commit and download, and the server never sees plaintext.
#[tokio::test]
async fn an_attachment_round_trips_through_chunked_upload_and_download() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "attalice", "correct horse battery")
        .await
        .expect("register");

    // Just over two chunks, with a recognizable marker so a plaintext leak would
    // show up in the database file.
    let marker = b"ATTACHMENT-PLAINTEXT-MUST-NOT-LEAK";
    let mut photo = vec![0u8; sealbook_protocol::ATTACHMENT_CHUNK_SIZE * 2 + 4096];
    for (i, b) in photo.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    photo[..marker.len()].copy_from_slice(marker);

    let reference = client.upload_attachment(&photo).await.expect("upload");
    assert_eq!(reference.chunk_count, 3);

    let meta = client
        .get_attachment_meta(reference.attachment_id, reference.chunk_count)
        .await
        .expect("meta");
    assert_eq!(meta.state, "committed");
    assert_eq!(meta.chunk_count, 3);

    let fetched = client
        .download_attachment(&reference)
        .await
        .expect("download");
    assert_eq!(
        fetched, photo,
        "attachment did not round-trip byte-for-byte"
    );

    let raw = std::fs::read(&db).expect("read sqlite");
    assert!(
        !raw.windows(marker.len()).any(|w| w == marker),
        "server database leaked attachment plaintext"
    );
}

/// Once a client that reads references from every kind has used an account, an
/// older one can no longer list attachments, so it cannot sweep away files it
/// does not know are used.
#[tokio::test]
async fn an_older_sweep_is_refused_after_a_newer_client_has_used_the_account() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-floor-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "floorbob", "correct horse battery")
        .await
        .expect("register");
    let state = client.state.as_ref().expect("state");
    let token = state.session_token.clone().expect("token");
    let url = format!("{base}/v2/collections/{}/attachments", state.collection_id);
    let http = reqwest::Client::new();
    let list = |version: Option<&str>| {
        let mut request = http.get(&url).bearer_auth(&token);
        if let Some(version) = version {
            request = request.header(sealbook_protocol::ATTACHMENT_SWEEP_HEADER, version);
        }
        async move { request.send().await.unwrap().status() }
    };

    assert_eq!(list(None).await, reqwest::StatusCode::OK);

    client.upload_attachment(b"a file").await.expect("upload");

    assert_eq!(list(None).await, reqwest::StatusCode::CONFLICT);
    assert_eq!(list(Some("1")).await, reqwest::StatusCode::CONFLICT);
    assert_eq!(client.list_attachments().await.expect("list").len(), 1);
    // The floor is held at the version the server knows.
    assert_eq!(list(Some("99")).await, reqwest::StatusCode::OK);
    assert_eq!(list(Some("2")).await, reqwest::StatusCode::OK);
}

/// An attachment whose chunks are all present but uncommitted is not downloadable,
/// and committing with a chunk missing is refused.
#[tokio::test]
async fn an_uncommitted_or_incomplete_attachment_is_not_served() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-inc-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "incalice", "correct horse battery")
        .await
        .expect("register");

    let (server, collection_id, token) = {
        let s = client.state.as_ref().unwrap();
        (
            s.server.clone(),
            s.collection_id,
            s.session_token.clone().unwrap(),
        )
    };
    let http = reqwest::Client::new();
    let attachment_id = Uuid::new_v4();
    let plan = sealbook_core::AttachmentPlan {
        attachment_id,
        key: String::new(),
        byte_size: 3 * sealbook_protocol::ATTACHMENT_CHUNK_SIZE as u64,
        padded_size: 3 * sealbook_protocol::ATTACHMENT_CHUNK_SIZE as u64,
        chunk_size: sealbook_protocol::ATTACHMENT_CHUNK_SIZE as u32,
        chunk_count: 3,
    };

    // Declare three chunks but upload none, then try to commit: refused as
    // incomplete.
    let state = client.core_state().unwrap();
    let challenge = attachment_challenge(&http, &server, &token).await;
    let create =
        sealbook_core::attachment_create_request(&state, collection_id, &plan, &challenge).unwrap();
    http.post(format!("{server}{}", create.path))
        .bearer_auth(&token)
        .header("content-type", "application/json")
        .body(create.body)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .expect("create");

    let challenge = attachment_challenge(&http, &server, &token).await;
    let commit_request =
        sealbook_core::attachment_commit_request(&state, collection_id, attachment_id, &challenge)
            .unwrap();
    let commit = http
        .post(format!("{server}{}", commit_request.path))
        .bearer_auth(&token)
        .header("content-type", "application/json")
        .body(commit_request.body)
        .send()
        .await
        .unwrap();
    assert_eq!(commit.status(), reqwest::StatusCode::CONFLICT);

    // A chunk of a pending attachment is not served.
    let chunk = http
        .get(format!(
            "{server}/v2/collections/{collection_id}/attachments/{attachment_id}/chunks/0"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(chunk.status(), reqwest::StatusCode::NOT_FOUND);
}

async fn attachment_challenge(http: &reqwest::Client, server: &str, token: &str) -> String {
    http.post(format!("{server}/v2/attachments/challenge"))
        .bearer_auth(token)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .expect("challenge")
        .text()
        .await
        .unwrap()
}

/// A session token alone cannot create, commit or delete an attachment: each
/// needs the device's signature over a fresh single-use challenge, bound to the
/// operation and the attachment.
#[tokio::test]
async fn attachment_changes_need_a_device_signature() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-sig-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "sigalice", "correct horse battery")
        .await
        .expect("register");
    let uploaded = client
        .upload_attachment(&[9u8; 1000])
        .await
        .expect("a signed upload works");

    let (server, collection_id, token) = {
        let s = client.state.as_ref().unwrap();
        (
            s.server.clone(),
            s.collection_id,
            s.session_token.clone().unwrap(),
        )
    };
    let http = reqwest::Client::new();
    let state = client.core_state().unwrap();
    let attachments = format!("{server}/v2/collections/{collection_id}/attachments");
    let one = format!("{attachments}/{}", uploaded.attachment_id);

    // A bare token (an empty or unsigned body) cannot delete or commit.
    for (method, url) in [
        (reqwest::Method::DELETE, one.clone()),
        (reqwest::Method::POST, format!("{one}/commit")),
    ] {
        let resp = http
            .request(method, url)
            .bearer_auth(&token)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_client_error(), "{}", resp.status());
    }
    // Nor create, with the old body shape.
    let resp = http
        .post(&attachments)
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "attachment_id": Uuid::new_v4(),
            "total_plaintext_size": 10,
            "chunk_size": 10,
            "chunk_count": 1,
        }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error(), "{}", resp.status());

    // A signature made for commit is not accepted for delete.
    let challenge = attachment_challenge(&http, &server, &token).await;
    let commit = sealbook_core::attachment_commit_request(
        &state,
        collection_id,
        uploaded.attachment_id,
        &challenge,
    )
    .unwrap();
    let resp = http
        .delete(&one)
        .bearer_auth(&token)
        .header("content-type", "application/json")
        .body(commit.body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // A properly signed delete works once; replaying its challenge does not.
    let challenge = attachment_challenge(&http, &server, &token).await;
    let delete = sealbook_core::attachment_delete_request(
        &state,
        collection_id,
        uploaded.attachment_id,
        &challenge,
    )
    .unwrap();
    let send = |body: Vec<u8>| {
        http.delete(&one)
            .bearer_auth(&token)
            .header("content-type", "application/json")
            .body(body)
            .send()
    };
    assert!(send(delete.body.clone())
        .await
        .unwrap()
        .status()
        .is_success());
    assert_eq!(
        send(delete.body).await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
}

/// Storing more attachment bytes than the account's quota allows is refused with
/// 507, and deleting an attachment frees that quota and removes its chunk rows.
#[tokio::test]
async fn attachment_quota_is_enforced_and_freed_on_delete() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-quota-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap().to_string();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = sealbook_server::app_with_limits(
        &db_path,
        sealbook_server::Limits {
            // Room for exactly one full chunk's ciphertext, so a second attachment
            // of the same size cannot fit.
            max_attachment_bytes: (sealbook_protocol::ATTACHMENT_CHUNK_SIZE
                + sealbook_protocol::ATTACHMENT_CHUNK_TAG_LEN)
                as i64,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let base = format!("http://{addr}");

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "quotaalice", "correct horse battery")
        .await
        .expect("register");

    let one_chunk = vec![7u8; sealbook_protocol::ATTACHMENT_CHUNK_SIZE];
    let first = client
        .upload_attachment(&one_chunk)
        .await
        .expect("first fits");

    // A second identical attachment cannot be reserved.
    let second = client.upload_attachment(&one_chunk).await;
    assert!(
        second.is_err(),
        "second attachment exceeded quota but was accepted"
    );

    // Deleting the first frees the quota, so an upload of the same size now fits.
    client
        .delete_attachment(first.attachment_id)
        .await
        .expect("delete");
    let chunk_rows: i64 = {
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
            .await
            .unwrap();
        let n = sqlx::query_scalar("SELECT COUNT(*) FROM attachment_chunks")
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        n
    };
    assert_eq!(chunk_rows, 0, "delete left orphaned chunk rows behind");

    client
        .upload_attachment(&one_chunk)
        .await
        .expect("upload fits again after delete freed the quota");
}

/// Every attachment file in the blob store beside `dir`'s database, by name.
///
/// A file or directory that disappears between being listed and being read is
/// left out: a test may walk the store while the server is still removing a
/// chunk whose sender hung up.
fn blob_files(dir: &std::path::Path) -> BTreeMap<String, Vec<u8>> {
    fn gone(error: &std::io::Error) -> bool {
        error.kind() == std::io::ErrorKind::NotFound
    }
    fn walk(dir: &std::path::Path, into: &mut BTreeMap<String, Vec<u8>>) {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if gone(&error) => return,
            Err(error) => panic!("reading {}: {error}", dir.display()),
        };
        for entry in entries {
            let entry = entry.unwrap();
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(error) if gone(&error) => continue,
                Err(error) => panic!("reading {}: {error}", entry.path().display()),
            };
            if file_type.is_dir() {
                walk(&entry.path(), into);
            } else if entry.file_name() != "store-id" {
                let bytes = match std::fs::read(entry.path()) {
                    Ok(bytes) => bytes,
                    Err(error) if gone(&error) => continue,
                    Err(error) => panic!("reading {}: {error}", entry.path().display()),
                };
                into.insert(entry.file_name().into_string().unwrap(), bytes);
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(&dir.join("blobs"), &mut files);
    files
}

/// The wrapped server keys, as stored.
async fn storage_wraps(db: &std::path::Path) -> Vec<Vec<u8>> {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let wraps = sqlx::query_scalar("SELECT storage_wrap FROM attachments ORDER BY attachment_id")
        .fetch_all(&pool)
        .await
        .unwrap();
    pool.close().await;
    wraps
}

fn session_of(client: &SealbookClient) -> (String, Uuid, String) {
    let state = client.state.as_ref().unwrap();
    (
        state.server.clone(),
        state.collection_id,
        state.session_token.clone().unwrap(),
    )
}

/// The architectural invariant: a revocation or a recovery re-encrypts records
/// and rewraps keys, but never rewrites an attachment file or its server key,
/// and the attachment still downloads afterward.
#[tokio::test]
async fn rotation_and_recovery_never_touch_attachment_files() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-rot-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "attrotalice", "correct horse battery")
        .await
        .expect("register");

    let photo = {
        let mut v = vec![0u8; sealbook_protocol::ATTACHMENT_CHUNK_SIZE + 128];
        for (i, b) in v.iter_mut().enumerate() {
            *b = (i % 97) as u8;
        }
        v
    };
    let reference = owner.upload_attachment(&photo).await.expect("upload");
    let files = blob_files(&dir);
    let wraps = storage_wraps(&db).await;
    assert_eq!(files.len(), 2);

    // Pair and revoke a second device, which forces a full key rotation.
    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "attrotalice")
        .await
        .expect("approve");
    joiner.login("correct horse battery").await.expect("login");
    let joiner_device = joiner.state.as_ref().unwrap().device_id;
    let (server, collection_id, revoked_token) = session_of(&joiner);
    let phrase = owner.revoke_device(joiner_device).await.expect("revoke");

    assert!(files == blob_files(&dir), "rotation rewrote an attachment");
    assert_eq!(wraps, storage_wraps(&db).await);
    assert_eq!(
        owner
            .download_attachment(&reference)
            .await
            .expect("download"),
        photo
    );

    // The revoked device is refused, whatever it still remembers.
    let refused = reqwest::Client::new()
        .get(format!(
            "{server}/v2/collections/{collection_id}/attachments/{}/chunks/0",
            reference.attachment_id
        ))
        .bearer_auth(&revoked_token)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), reqwest::StatusCode::UNAUTHORIZED);

    // A recovery, with the rotation it forces and the new phrase it issues.
    let mut recovered = SealbookClient::plaintext_http();
    recovered
        .recover(&base, "attrotalice", &phrase, "correct horse battery")
        .await
        .expect("recover");
    assert!(files == blob_files(&dir), "recovery rewrote an attachment");
    assert_eq!(wraps, storage_wraps(&db).await);
    assert_eq!(
        recovered
            .download_attachment(&reference)
            .await
            .expect("download"),
        photo
    );
}

/// An altered or missing file is a server fault, not data and not "not found".
/// The client's own content hash check stands behind it.
#[tokio::test]
async fn a_tampered_or_missing_file_is_never_served() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-tamper-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "tamperalice", "correct horse battery")
        .await
        .expect("register");

    let photo = vec![42u8; 2048];
    let reference = client.upload_attachment(&photo).await.expect("upload");

    let mut wrong_hash = reference.clone();
    wrong_hash.content_hash_b64 = URL_SAFE_NO_PAD.encode([0u8; 32]);
    let result = client.download_attachment(&wrong_hash).await;
    assert!(
        matches!(
            result,
            Err(sealbook_client::ClientError::AttachmentIntegrity(_))
        ),
        "content that does not match the record was accepted: {result:?}"
    );

    let (server, collection_id, token) = session_of(&client);
    let chunk = format!(
        "{server}/v2/collections/{collection_id}/attachments/{}/chunks/0",
        reference.attachment_id
    );
    let status = || async {
        reqwest::Client::new()
            .get(&chunk)
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .status()
    };
    let (name, mut bytes) = blob_files(&dir).pop_first().unwrap();
    let path = dir
        .join("blobs")
        .join(&name[..2])
        .join(&name[2..4])
        .join(&name);
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(status().await, reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(status().await, reqwest::StatusCode::INTERNAL_SERVER_ERROR);
}

/// The files hold nothing the client sent in a readable form, and neither their
/// names nor their times say whose they are.
#[tokio::test]
async fn attachment_files_reveal_neither_content_nor_ownership() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-opaque-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "opaquealice", "correct horse battery")
        .await
        .expect("register");
    let reference = client
        .upload_attachment(&[5u8; 4096])
        .await
        .expect("upload");

    let (server, collection_id, token) = session_of(&client);
    let served = reqwest::Client::new()
        .get(format!(
            "{server}/v2/collections/{collection_id}/attachments/{}/chunks/0",
            reference.attachment_id
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let nonce = URL_SAFE_NO_PAD
        .decode(served.headers()["x-sealbook-nonce"].to_str().unwrap())
        .unwrap();
    let ciphertext = served.bytes().await.unwrap().to_vec();

    let (name, bytes) = blob_files(&dir).pop_first().unwrap();
    for secret in [&nonce[..], &ciphertext[..32]] {
        assert!(!bytes.windows(secret.len()).any(|window| window == secret));
    }
    for id in [collection_id, reference.attachment_id] {
        assert!(!name.contains(&id.simple().to_string()));
    }
    let path = dir
        .join("blobs")
        .join(&name[..2])
        .join(&name[2..4])
        .join(&name);
    assert_eq!(
        std::fs::metadata(path).unwrap().modified().unwrap(),
        std::time::UNIX_EPOCH
    );
}

/// A session reaches only its own account's attachments, and cannot even learn
/// that another account's id exists.
#[tokio::test]
async fn another_account_cannot_reach_an_attachment() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-other-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut alice = SealbookClient::plaintext_http();
    alice
        .register(&base, "ownalice", "correct horse battery")
        .await
        .expect("register");
    let photo = vec![3u8; 2048];
    let reference = alice.upload_attachment(&photo).await.expect("upload");
    let (server, alice_collection, _) = session_of(&alice);
    let files = blob_files(&dir);

    let mut bob = SealbookClient::plaintext_http();
    bob.register(&base, "otherbob", "correct horse battery")
        .await
        .expect("register");
    let (_, bob_collection, token) = session_of(&bob);
    let http = reqwest::Client::new();
    let state = bob.core_state().unwrap();

    for collection in [alice_collection, bob_collection] {
        let attachments = format!("{server}/v2/collections/{collection}/attachments");
        for suffix in ["", "/chunks/0"] {
            let mut answers = Vec::new();
            for id in [reference.attachment_id, Uuid::new_v4()] {
                let response = http
                    .get(format!("{attachments}/{id}{suffix}"))
                    .bearer_auth(&token)
                    .send()
                    .await
                    .unwrap();
                answers.push((response.status(), response.bytes().await.unwrap()));
            }
            assert_eq!(answers[0].0, reqwest::StatusCode::NOT_FOUND);
            assert_eq!(
                answers[0], answers[1],
                "\"not yours\" must look like \"does not exist\""
            );
        }
        let put = http
            .put(format!(
                "{attachments}/{}/chunks/0",
                reference.attachment_id
            ))
            .bearer_auth(&token)
            .header("x-sealbook-nonce", URL_SAFE_NO_PAD.encode([0u8; 24]))
            .body(vec![0u8; 32])
            .send()
            .await
            .unwrap();
        assert_eq!(put.status(), reqwest::StatusCode::NOT_FOUND);

        let challenge = attachment_challenge(&http, &server, &token).await;
        let commit = sealbook_core::attachment_commit_request(
            &state,
            collection,
            reference.attachment_id,
            &challenge,
        )
        .unwrap();
        let committed = http
            .post(format!("{server}{}", commit.path))
            .bearer_auth(&token)
            .header("content-type", "application/json")
            .body(commit.body)
            .send()
            .await
            .unwrap();
        assert_eq!(committed.status(), reqwest::StatusCode::NOT_FOUND);

        // A delete is idempotent, so it answers as for any absent id.
        let challenge = attachment_challenge(&http, &server, &token).await;
        let delete = sealbook_core::attachment_delete_request(
            &state,
            collection,
            reference.attachment_id,
            &challenge,
        )
        .unwrap();
        http.delete(format!("{server}{}", delete.path))
            .bearer_auth(&token)
            .header("content-type", "application/json")
            .body(delete.body)
            .send()
            .await
            .unwrap();
    }

    assert!(bob.list_attachments().await.expect("list").is_empty());
    assert!(files == blob_files(&dir));
    assert_eq!(
        alice
            .download_attachment(&reference)
            .await
            .expect("download"),
        photo
    );
}

/// A session token alone cannot write into an upload in progress: chunks need
/// the secret that only a device-signed create is given.
#[tokio::test]
async fn a_chunk_upload_needs_the_secret_from_a_signed_create() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-cap-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "capalice", "correct horse battery")
        .await
        .expect("register");
    let (server, collection_id, token) = session_of(&client);
    let http = reqwest::Client::new();
    let state = client.core_state().unwrap();
    let plan = sealbook_core::attachment_plan(100).unwrap();
    let create = || async {
        let challenge = attachment_challenge(&http, &server, &token).await;
        let request =
            sealbook_core::attachment_create_request(&state, collection_id, &plan, &challenge)
                .unwrap();
        let body = http
            .post(format!("{server}{}", request.path))
            .bearer_auth(&token)
            .header("content-type", "application/json")
            .body(request.body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .expect("create")
            .text()
            .await
            .unwrap();
        sealbook_core::attachment_upload_secret(&body)
            .unwrap()
            .expect("a pending create issues a secret")
    };
    let chunk = format!(
        "{server}{}",
        sealbook_core::attachment_chunk_path(collection_id, plan.attachment_id, 0)
    );
    let put = |secret: Option<String>| {
        let mut request = http
            .put(&chunk)
            .bearer_auth(&token)
            .header("x-sealbook-nonce", URL_SAFE_NO_PAD.encode([1u8; 24]))
            .body(vec![2u8; 116]);
        if let Some(secret) = secret {
            request = request.header(sealbook_core::attachment_upload_header(), secret);
        }
        async move { request.send().await.unwrap().status() }
    };

    let first = create().await;
    assert_eq!(put(None).await, reqwest::StatusCode::FORBIDDEN);
    let guess = URL_SAFE_NO_PAD.encode([0u8; 32]);
    assert_eq!(put(Some(guess)).await, reqwest::StatusCode::FORBIDDEN);
    assert!(blob_files(&dir).is_empty(), "a refused chunk was written");
    assert!(put(Some(first.clone())).await.is_success());

    // A retry replaces the file rather than adding one.
    let written = blob_files(&dir);
    assert!(put(Some(first.clone())).await.is_success());
    let rewritten = blob_files(&dir);
    assert_eq!(rewritten.len(), 1);
    assert_ne!(written.keys().next(), rewritten.keys().next());

    // Resuming issues a new secret and retires the old one.
    let second = create().await;
    assert_ne!(first, second);
    assert_eq!(put(Some(first)).await, reqwest::StatusCode::FORBIDDEN);
    assert!(put(Some(second.clone())).await.is_success());

    let challenge = attachment_challenge(&http, &server, &token).await;
    let commit = sealbook_core::attachment_commit_request(
        &state,
        collection_id,
        plan.attachment_id,
        &challenge,
    )
    .unwrap();
    http.post(format!("{server}{}", commit.path))
        .bearer_auth(&token)
        .header("content-type", "application/json")
        .body(commit.body)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .expect("commit");
    assert_eq!(put(Some(second)).await, reqwest::StatusCode::CONFLICT);
}

/// A device revoked while its chunk is being written adds nothing, and the file
/// already written goes with it.
#[tokio::test]
async fn a_chunk_is_refused_when_its_session_ends_while_it_is_written() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-revoked-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "midchunk", "correct horse battery")
        .await
        .expect("register");
    let (_, collection_id, token) = session_of(&client);
    let http = reqwest::Client::new();
    let plan = sealbook_core::attachment_plan(100).unwrap();
    let challenge = attachment_challenge(&http, &base, &token).await;
    let create = sealbook_core::attachment_create_request(
        &client.core_state().unwrap(),
        collection_id,
        &plan,
        &challenge,
    )
    .unwrap();
    let created = http
        .post(format!("{base}{}", create.path))
        .bearer_auth(&token)
        .header("content-type", "application/json")
        .body(create.body)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .expect("create")
        .text()
        .await
        .unwrap();
    let secret = sealbook_core::attachment_upload_secret(&created)
        .unwrap()
        .unwrap();

    // Holding the write lock keeps the chunk waiting between its file and its row.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let mut revoking = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let path = sealbook_core::attachment_chunk_path(collection_id, plan.attachment_id, 0);
    let upload = tokio::spawn(
        http.put(format!("{base}{path}"))
            .bearer_auth(&token)
            .header("x-sealbook-nonce", URL_SAFE_NO_PAD.encode([1u8; 24]))
            .header(sealbook_core::attachment_upload_header(), &secret)
            .body(vec![2u8; 116])
            .send(),
    );
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        while blob_files(&dir).is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the chunk's file is written");
    sqlx::query("DELETE FROM sessions")
        .execute(&mut *revoking)
        .await
        .unwrap();
    revoking.commit().await.unwrap();

    let status = upload.await.unwrap().unwrap().status();
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attachment_chunks")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    assert!(
        blob_files(&dir).is_empty(),
        "the refused chunk's file stays"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An upload accepted while there was room stops when the room has gone, and a
/// chunk whose sender hangs up leaves no file without a row.
#[tokio::test]
async fn a_chunk_is_refused_on_a_full_disk_and_counted_when_its_sender_hangs_up() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-chunk-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "chunkalice", "correct horse battery")
        .await
        .expect("register");
    let (_, collection_id, token) = session_of(&client);
    let http = reqwest::Client::new();
    let count = 20;
    let chunk_size = sealbook_protocol::ATTACHMENT_CHUNK_SIZE;
    let plan = sealbook_core::file_attachment_plan(count * chunk_size as u64).unwrap();
    let challenge = attachment_challenge(&http, &base, &token).await;
    let create = sealbook_core::attachment_create_request(
        &client.core_state().unwrap(),
        collection_id,
        &plan,
        &challenge,
    )
    .unwrap();
    let created = http
        .post(format!("{base}{}", create.path))
        .bearer_auth(&token)
        .header("content-type", "application/json")
        .body(create.body)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .expect("create")
        .text()
        .await
        .unwrap();
    let secret = sealbook_core::attachment_upload_secret(&created)
        .unwrap()
        .unwrap();
    let path =
        |index| sealbook_core::attachment_chunk_path(collection_id, plan.attachment_id, index);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let full = listener.local_addr().unwrap();
    let app = sealbook_server::app_with_storage(
        db.to_str().unwrap(),
        sealbook_server::Limits::default(),
        sealbook_server::Registration::Open,
        sealbook_server::StorageConfig {
            min_free_bytes: u64::MAX,
            ..sealbook_server::StorageConfig::beside(db.to_str().unwrap())
        },
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let refused = http
        .put(format!("http://{full}{}", path(0)))
        .bearer_auth(&token)
        .header("x-sealbook-nonce", URL_SAFE_NO_PAD.encode([1u8; 24]))
        .header(sealbook_core::attachment_upload_header(), &secret)
        .body(vec![2u8; chunk_size + 16])
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), reqwest::StatusCode::INSUFFICIENT_STORAGE);
    assert!(blob_files(&dir).is_empty(), "a refused chunk was written");

    let addr = base.strip_prefix("http://").unwrap();
    for index in 0..count as u32 {
        use tokio::io::AsyncWriteExt;
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\
             x-sealbook-nonce: {}\r\n{}: {secret}\r\nContent-Length: {}\r\n\r\n",
            path(index),
            URL_SAFE_NO_PAD.encode([1u8; 24]),
            sealbook_core::attachment_upload_header(),
            chunk_size + 16
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&vec![2u8; chunk_size + 16]).await.unwrap();
        // Hung up at a different point of the write each time.
        tokio::time::sleep(std::time::Duration::from_millis(index as u64 * 3)).await;
    }
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let mut settled = 0;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let (mut files, mut rows) = (0, 0);
    while settled < 5 && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        files = blob_files(&dir).len();
        rows = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM attachment_chunks")
            .fetch_one(&pool)
            .await
            .unwrap() as usize;
        settled = if files == rows && files > 0 {
            settled + 1
        } else {
            0
        };
    }
    assert_eq!(files, rows, "files on disk that no row counts");
    assert!(files > 0, "no chunk was stored at all");
}

/// With the volume nearly full, new attachments are refused before they can
/// starve the database.
#[tokio::test]
async fn a_new_attachment_is_refused_when_the_disk_is_nearly_full() {
    let dir = std::env::temp_dir().join(format!("sealbook-att-full-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = sealbook_server::app_with_storage(
        db_path,
        sealbook_server::Limits::default(),
        sealbook_server::Registration::Open,
        sealbook_server::StorageConfig {
            min_free_bytes: u64::MAX,
            ..sealbook_server::StorageConfig::beside(db_path)
        },
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let mut client = SealbookClient::plaintext_http();
    client
        .register(
            &format!("http://{addr}"),
            "fullalice",
            "correct horse battery",
        )
        .await
        .expect("register");
    let error = client
        .upload_attachment(&[1u8; 100])
        .await
        .expect_err("a full disk must refuse the upload");
    assert!(
        error.to_string().contains("507") || error.to_string().contains("storage"),
        "{error}"
    );
}

/// Each device seals its own label; any device can rename another; and a
/// revoke leaves no label behind for the device it removed.
#[tokio::test]
async fn devices_label_themselves_and_lose_the_label_on_revoke() {
    let dir = std::env::temp_dir().join(format!("sealbook-labels-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let password = "correct horse battery";

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "labelled", password)
        .await
        .expect("register");
    let owner_id = owner.state.as_ref().unwrap().device_id;
    let owner_name = owner
        .ensure_device_label(sealbook_client::CoreDeviceKind::Cli, "macOS")
        .await
        .expect("label owner");
    assert_eq!(owner_name, sealbook_client::device_default_name(owner_id));

    let mut joiner = SealbookClient::plaintext_http();
    pair_device(&mut joiner, &mut owner, &base, "labelled")
        .await
        .expect("approve");
    joiner.login(password).await.expect("joiner login");
    let joiner_id = joiner.state.as_ref().unwrap().device_id;

    let entries = owner.device_entries().await.expect("entries");
    assert_eq!(entries.len(), 2);
    assert!(entries[0].is_current);
    assert_eq!(entries[0].detail, "CLI · macOS");
    assert_eq!(entries[1].detail, sealbook_client::UNREPORTED_DEVICE_DETAIL);

    joiner
        .ensure_device_label(sealbook_client::CoreDeviceKind::Cli, "Linux")
        .await
        .expect("label joiner");
    owner
        .rename_device(joiner_id, "Build box")
        .await
        .expect("rename");
    let joiner_entry = owner
        .device_entries()
        .await
        .expect("entries")
        .into_iter()
        .find(|entry| entry.device_id == joiner_id)
        .unwrap();
    assert_eq!(joiner_entry.name, "Build box");
    assert_eq!(joiner_entry.detail, "CLI · Linux");

    // An unchanged label is not written again.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let revisions = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM object_revisions")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let before = revisions().await;
    joiner
        .ensure_device_label(sealbook_client::CoreDeviceKind::Cli, "Linux")
        .await
        .expect("relabel");
    assert_eq!(revisions().await, before);

    owner.revoke_device(joiner_id).await.expect("revoke");
    let after = owner.device_entries().await.expect("entries");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].device_id, owner_id);
    assert_eq!(owner.remove_stale_device_labels().await.expect("sweep"), 0);
}

/// Sends `body` to `path` on `app` as if from `from`, so one test can play many
/// callers while the real client talks to the same server over TCP.
async fn post_as(
    app: &axum::Router,
    from: std::net::IpAddr,
    path: &str,
    body: &impl serde::Serialize,
) -> reqwest::StatusCode {
    use tower::ServiceExt;
    let mut request = axum::http::Request::post(path)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::new(from, 40000)));
    let status = app.clone().oneshot(request).await.unwrap().status();
    reqwest::StatusCode::from_u16(status.as_u16()).unwrap()
}

/// Audit finding 5: someone who knows a username, but holds none of its
/// devices, must not be able to keep that account from signing in by sending
/// login challenges, failed `login/start` or `recover/start` requests from many
/// addresses.
#[tokio::test]
async fn failed_logins_from_outsiders_do_not_lock_the_owner_out() {
    let dir = std::env::temp_dir().join(format!("sealbook-lockout-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let app = sealbook_server::app(db.to_str().unwrap()).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let served = app.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            served.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "lockalice", "correct horse battery")
        .await
        .expect("register");
    let device_id = owner.state.as_ref().unwrap().device_id;

    for index in 0..40u8 {
        let from = std::net::IpAddr::from([10, 0, 0, index]);
        let challenge = LoginChallengeRequest {
            username: "lockalice".into(),
            device_id,
        };
        post_as(&app, from, "/v2/opaque/login/challenge", &challenge).await;

        let (request, _state) = client_login_start(b"guessed password").unwrap();
        let forged = LoginStartRequest {
            challenge_id: Uuid::new_v4(),
            username: "lockalice".into(),
            device_id,
            challenge: vec![0u8; 32],
            request: request.clone(),
            device_signature: DualSignatureBody {
                mldsa: vec![0u8; 3309],
                ed25519: vec![0u8; 64],
            },
        };
        let status = post_as(&app, from, "/v2/opaque/login/start", &forged).await;
        assert_eq!(status, 401, "forged login/start {index}");

        let recover = RecoverStartRequest {
            username: "lockalice".into(),
            lookup_id: vec![0u8; 32],
            opaque_request: request,
            phrase_proof: DualSignatureBody {
                mldsa: vec![0u8; 3309],
                ed25519: vec![0u8; 64],
            },
        };
        post_as(&app, from, "/v2/recover/start", &recover).await;
    }

    owner
        .login("correct horse battery")
        .await
        .expect("the owner must still be able to sign in");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs a login on `app` as if from `from`, up to the `login/start` that proves
/// the device, and returns that request's status.
async fn prove_device_as(
    app: &axum::Router,
    from: std::net::IpAddr,
    state: &sealbook_core::CoreDeviceState,
) -> reqwest::StatusCode {
    use tower::ServiceExt;
    let send = |request: sealbook_core::AuthRequest| {
        let mut http = axum::http::Request::post(request.path)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(request.body))
            .unwrap();
        http.extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::new(from, 40000)));
        app.clone().oneshot(http)
    };

    let challenge =
        sealbook_core::login_challenge_request(&state.username, state.device_id).unwrap();
    let response = send(challenge).await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let challenged = std::str::from_utf8(&body).unwrap();

    let opaque = sealbook_core::opaque_login_start("guessed password").unwrap();
    let starting = sealbook_core::login_start_request(state, &opaque.request, challenged).unwrap();
    let status = send(starting.request).await.unwrap().status();
    reqwest::StatusCode::from_u16(status.as_u16()).unwrap()
}

/// A thief holding a device's keys but not the password can still prove that
/// device over and over. That must not use up the sign-ins the owner needs to
/// revoke it.
#[tokio::test]
async fn a_stolen_device_cannot_hold_off_its_own_revocation() {
    let dir = std::env::temp_dir().join(format!("sealbook-stolen-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let app = sealbook_server::app(db.to_str().unwrap()).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let served = app.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            served.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let password = "correct horse battery";
    let mut owner = SealbookClient::plaintext_http();
    owner
        .register(&base, "stolenalice", password)
        .await
        .expect("register");
    owner.login(password).await.expect("owner login");
    let mut stolen = SealbookClient::plaintext_http();
    pair_device(&mut stolen, &mut owner, &base, "stolenalice")
        .await
        .expect("pair");
    let stolen = stolen.core_state().unwrap();

    let mut refused = false;
    for index in 0..40u8 {
        let from = std::net::IpAddr::from([10, 0, 2, index]);
        refused = prove_device_as(&app, from, &stolen).await == 429;
    }
    assert!(refused, "one device's sign-ins must still be capped");

    owner
        .login(password)
        .await
        .expect("the owner must still be able to sign in");
    owner
        .revoke_device(stolen.device_id)
        .await
        .expect("the owner must be able to revoke the stolen device");
    let remaining = owner.device_entries().await.expect("entries");
    assert!(remaining
        .iter()
        .all(|entry| entry.device_id != stolen.device_id));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Audit finding 5: someone who knows a username, but not its phrase, must not
/// be able to hold recovery or pairing closed for it by sending unproven
/// `recover/start`, `recover/finish` and `pair/join` requests from many
/// addresses.
#[tokio::test]
async fn outsiders_cannot_hold_recovery_or_pairing_closed() {
    let dir = std::env::temp_dir().join(format!("sealbook-recover-lockout-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let app = sealbook_server::app(db.to_str().unwrap()).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let served = app.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            served.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let mut owner = SealbookClient::plaintext_http();
    let phrase = owner
        .register(&base, "holdalice", "correct horse battery")
        .await
        .expect("register");

    let forged_proof = || DualSignatureBody {
        mldsa: vec![0u8; 3309],
        ed25519: vec![0u8; 64],
    };
    let (opaque_request, _) = client_register_start(b"guessed password").unwrap();
    let start = RecoverStartRequest {
        username: "holdalice".into(),
        lookup_id: vec![0u8; 32],
        opaque_request,
        phrase_proof: forged_proof(),
    };
    // Any roster will do for the forged finishes, which never get as far as
    // reading it.
    let roster = reqwest::Client::new()
        .post(format!("{base}/v2/recover/start"))
        .json(&start)
        .send()
        .await
        .unwrap()
        .json::<RecoverStartResponse>()
        .await
        .unwrap()
        .roster
        .unwrap();
    let device = sealbook_protocol::DevicePublicKeys {
        device_id: Uuid::new_v4(),
        mldsa_pk: vec![0u8; 1952],
        ed25519_pk: vec![0u8; 32],
        xwing_hpke_pk: vec![0u8; 1216],
    };

    for index in 0..40u8 {
        let from = std::net::IpAddr::from([10, 0, 1, index]);
        post_as(&app, from, "/v2/recover/start", &start).await;

        let finish = RecoverFinishRequest {
            username: "holdalice".into(),
            recovery_id: Uuid::new_v4(),
            challenge: vec![0u8; 32],
            phrase_proof: forged_proof(),
            device: device.clone(),
            enrollment_signature: forged_proof(),
            wrap: KeyWrapBody {
                recipient_kind: "device".into(),
                recipient_id: device.device_id.to_string(),
                hpke_enc: vec![0u8; 32],
                wrapped_ck: vec![0u8; 48],
                ciphersuite: XWING_CIPHERSUITE.into(),
            },
            roster: roster.clone(),
            upload: vec![0u8; 32],
        };
        let status = post_as(&app, from, "/v2/recover/finish", &finish).await;
        assert_eq!(status, 401, "forged recover/finish {index}");

        let join = PairJoinRequest {
            username: "holdalice".into(),
            device: device.clone(),
            enrollment_signature: forged_proof(),
            nameplate: "hold-on-tight".into(),
            sid: vec![0u8; 16],
            share: vec![0u8; 32],
        };
        post_as(&app, from, "/v2/pair/join", &join).await;
    }

    let mut joiner = SealbookClient::plaintext_http();
    joiner
        .pair_join(&base, "holdalice")
        .await
        .expect("the owner must still be able to start pairing");
    let mut recovered = SealbookClient::plaintext_http();
    recovered
        .recover(&base, "holdalice", &phrase, "correct horse battery")
        .await
        .expect("the owner must still be able to recover");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An account whose latest roster is not a migrated one owes the upgrade
/// rotation whatever the server says: it may be read, nothing but the rotation
/// may be written, and the rotation migrates it.
///
/// The legacy account is made by hand: the stored genesis roster is resealed
/// under the v1 transcript, the device's pin moved onto it, and the account
/// marked as the migration marks every account, as a device enrolled before
/// protocol v2 would find it.
#[tokio::test]
async fn an_unmigrated_account_reads_and_owes_one_rotation() {
    let dir = std::env::temp_dir().join(format!("sealbook-legacy-roster-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "legacyalice", password)
        .await
        .unwrap();
    client
        .put_contact(Uuid::new_v4(), r#"{"@type":"Card","name":{"full":"Ada"}}"#)
        .await
        .unwrap();
    assert_eq!(client.rotation_owed(), None);

    let state = client.state.clone().unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let wrap =
        sqlx::query("SELECT hpke_enc, wrapped_ck FROM key_wraps WHERE recipient_kind = 'device'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let key = sealbook_crypto::unwrap_for_device(
        &DeviceHpkeSecret::from_bytes(state.hpke_sk.clone()),
        &DeviceHpkeWrap {
            enc: wrap.get("hpke_enc"),
            ciphertext: wrap.get("wrapped_ck"),
            ciphersuite: XWING_CIPHERSUITE,
        },
        &WrapBinding {
            collection_id: state.collection_id,
            key_epoch: 1,
        },
    )
    .unwrap()
    .0;
    let stored: String = sqlx::query_scalar("SELECT body FROM device_rosters WHERE roster_seq = 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut legacy = serde_json::from_str::<sealbook_protocol::RosterBody>(&stored)
        .unwrap()
        .to_roster();
    legacy.key_commitment.clear();
    legacy.migrated = false;
    let transcript = legacy.transcript(state.collection_id);
    legacy.signature = sign(
        &DeviceSigningSecrets {
            mldsa_seed: state.mldsa_seed.clone(),
            ed25519_sk: state.ed25519_sk.clone(),
        },
        &transcript,
    )
    .unwrap();
    legacy.mac = sealbook_crypto::roster_mac(&key, &transcript)
        .unwrap()
        .to_vec();
    sqlx::query("UPDATE device_rosters SET body = ? WHERE roster_seq = 1")
        .bind(serde_json::to_string(&sealbook_protocol::RosterBody::from_roster(legacy)).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE accounts SET rotation_owed = 'upgrade' WHERE username = 'legacyalice'")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let mut legacy_pinned = state;
    legacy_pinned.roster_seq = 1;
    legacy_pinned.roster_transcript = transcript.to_vec();
    let mut client = SealbookClient::with_state(legacy_pinned);
    let owed = client
        .login(password)
        .await
        .expect_err("an unmigrated account owes a rotation");
    assert!(
        matches!(owed, sealbook_client::ClientError::UpgradeRotationPending),
        "{owed:?}"
    );
    assert_eq!(
        client.rotation_owed(),
        Some(sealbook_core::CoreRotationOwed::Upgrade)
    );
    // Reads still work: the rotation has to read every object.
    assert_eq!(client.list_contacts().await.unwrap().len(), 1);
    // Writes are refused until it lands.
    assert!(client
        .put_contact(Uuid::new_v4(), r#"{"@type":"Card","name":{"full":"Bob"}}"#)
        .await
        .is_err());

    client
        .complete_rotation(password, &[], &mut |_| Ok(()))
        .await
        .expect("rotate");
    assert_eq!(client.rotation_owed(), None);
    client.login(password).await.unwrap();
    assert_eq!(client.rotation_owed(), None);
    assert_eq!(client.list_contacts().await.unwrap().len(), 1);
    client
        .put_contact(Uuid::new_v4(), r#"{"@type":"Card","name":{"full":"Bob"}}"#)
        .await
        .expect("writes resume once the account has migrated");

    let _ = std::fs::remove_dir_all(&dir);
}

/// A server that seals a key of its own to a device cannot get it adopted at
/// sign-in. Swapping the wrap alone breaks the roster MAC; re-MACing the roster
/// under the substituted key, which the server can do because the MAC sits
/// outside the signature, is caught by the signed key commitment.
#[tokio::test]
async fn a_substituted_device_wrap_is_refused_at_login() {
    let dir = std::env::temp_dir().join(format!("sealbook-swapped-wrap-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let password = "correct horse battery";
    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "swappedalice", password)
        .await
        .unwrap();
    client
        .put_contact(Uuid::new_v4(), r#"{"@type":"Card","name":{"full":"Ada"}}"#)
        .await
        .unwrap();
    client.login(password).await.unwrap();

    let state = client.state.clone().unwrap();
    let key_epoch = client.cached_key_epoch();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let device_hpke_pk: Vec<u8> =
        sqlx::query_scalar("SELECT xwing_hpke_pk FROM devices WHERE id = ?")
            .bind(state.device_id.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
    let server_ck = CollectionKey::generate();
    let server_wrap = wrap_for_device(
        &sealbook_crypto::DeviceHpkePublic(device_hpke_pk),
        &server_ck,
        &WrapBinding {
            collection_id: state.collection_id,
            key_epoch,
        },
    )
    .unwrap();
    sqlx::query(
        "UPDATE key_wraps SET hpke_enc = ?, wrapped_ck = ?
         WHERE recipient_kind = 'device' AND recipient_id = ?",
    )
    .bind(&server_wrap.enc)
    .bind(&server_wrap.ciphertext)
    .bind(state.device_id.to_string())
    .execute(&pool)
    .await
    .unwrap();

    client
        .login(password)
        .await
        .expect_err("a key the roster was not sealed for must not be adopted");

    let stored: String =
        sqlx::query_scalar("SELECT body FROM device_rosters ORDER BY roster_seq DESC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut roster = serde_json::from_str::<sealbook_protocol::RosterBody>(&stored)
        .unwrap()
        .to_roster();
    assert!(!roster.key_commitment.is_empty());
    let seq = roster.roster_seq;
    roster.mac = sealbook_crypto::roster_mac(&server_ck, &roster.transcript(state.collection_id))
        .unwrap()
        .to_vec();
    sqlx::query("UPDATE device_rosters SET body = ? WHERE roster_seq = ?")
        .bind(serde_json::to_string(&sealbook_protocol::RosterBody::from_roster(roster)).unwrap())
        .bind(seq as i64)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let error = client
        .login(password)
        .await
        .expect_err("a re-MACed roster must not vouch for the server's key")
        .to_string();
    assert!(
        error.contains("commits to"),
        "the refusal should come from the key commitment, got: {error}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_trashed_notebook_takes_its_notes_and_brings_them_back() {
    let dir = std::env::temp_dir().join(format!("sealbook-trash-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "trash", "correct horse battery")
        .await
        .expect("register");
    let notebook = Uuid::new_v4();
    client
        .put_notebook(notebook, "Work", None)
        .await
        .expect("notebook");
    let (parent, child) = (Uuid::new_v4(), Uuid::new_v4());
    client
        .put_note(parent, &note_json("Plan", "", notebook))
        .await
        .expect("note");
    let nested = sealbook_client::note_write(
        &sealbook_client::CoreNoteDraft {
            title: "Detail".into(),
            notebook_id: notebook.to_string(),
            parent_id: Some(parent.to_string()),
            ..Default::default()
        },
        "2026-10-28T12:00:00Z",
    )
    .expect("writes");
    client.put_note(child, &nested).await.expect("nested note");

    let objects = client.trashable_objects().await.expect("objects");
    let book = objects.iter().find(|object| object.id == notebook).unwrap();
    client
        .trash_object(book, "2026-11-01T00:00:00Z")
        .await
        .expect("trash");

    let objects = client.trashable_objects().await.expect("objects");
    let nodes = sealbook_client::trash_nodes(&objects);
    let hidden = sealbook_client::trash_hidden(&nodes);
    for id in [notebook, parent, child] {
        assert!(hidden.contains(&id.to_string()), "{id} should be hidden");
    }
    let roots = sealbook_client::trash_roots(&nodes, 1_793_491_200);
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].contained, 2);

    let book = objects.iter().find(|object| object.id == notebook).unwrap();
    client
        .restore_object(&objects, book)
        .await
        .expect("restore");
    let objects = client.trashable_objects().await.expect("objects");
    assert!(sealbook_client::trash_hidden(&sealbook_client::trash_nodes(&objects)).is_empty());

    let book = objects.iter().find(|object| object.id == notebook).unwrap();
    client
        .trash_object(book, "2026-11-01T00:00:00Z")
        .await
        .expect("trash again");
    let objects = client.trashable_objects().await.expect("objects");
    let purged = client
        .purge_objects(&objects, &[notebook])
        .await
        .expect("purge");
    assert_eq!(purged, 3);
    let left = client.trashable_objects().await.expect("objects");
    assert!(!left
        .iter()
        .any(|object| [notebook, parent, child].contains(&object.id)));

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Protocol v2 ──

/// A request on the retired prefix is told why, in the error shape an old
/// client already parses, rather than getting a bare not-found.
#[tokio::test]
async fn a_v1_request_gets_the_retired_error() {
    let dir = std::env::temp_dir().join(format!("sealbook-retired-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let base = spawn_http(dir.join("sealbook.db").to_str().unwrap()).await;
    let http = reqwest::Client::new();
    for path in ["/v1/opaque/login/challenge", "/v1/session"] {
        let response = http.post(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(response.status(), 410, "{path}");
        let body: sealbook_protocol::ErrorBody = response.json().await.unwrap();
        assert_eq!(body.error, sealbook_protocol::RETIRED_ROUTE_MESSAGE);
    }
    // The unprefixed health routes are not part of the versioned surface.
    let health = http.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(health.status(), 200);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The password no longer wraps the collection key, so a register request that
/// still carries a `recovery` wrap is refused as an unknown recipient kind.
#[tokio::test]
async fn a_register_request_carrying_a_recovery_wrap_is_refused() {
    let dir = std::env::temp_dir().join(format!("sealbook-no-recovery-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let base = spawn_http(dir.join("sealbook.db").to_str().unwrap()).await;
    let http = reqwest::Client::new();
    let password = "correct horse battery";

    let identity = sealbook_core::new_registration().unwrap();
    let opaque = sealbook_core::opaque_register_start(password).unwrap();
    let start = sealbook_core::register_start_request("wrapalice", &opaque.request).unwrap();
    let served = http
        .post(format!("{base}{}", start.path))
        .body(start.body)
        .header("content-type", "application/json")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let response = sealbook_core::register_start_accept(&served).unwrap();
    let upload = sealbook_core::opaque_register_upload(&opaque.state, password, &response).unwrap();
    let registering =
        sealbook_core::register_finish_request("wrapalice", &upload, &identity).unwrap();

    let mut body: serde_json::Value = serde_json::from_str(&registering.request.body).unwrap();
    body["key_wraps"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "recipient_kind": "recovery",
            "recipient_id": "wrapalice",
            "hpke_enc": URL_SAFE_NO_PAD.encode([0u8; 24]),
            "wrapped_ck": URL_SAFE_NO_PAD.encode([0u8; 48]),
            "ciphersuite": "xchacha20poly1305-argon2id-v1",
        }));
    let refused = http
        .post(format!("{base}{}", registering.request.path))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 400);

    let accepted = http
        .post(format!("{base}{}", registering.request.path))
        .body(registering.request.body.clone())
        .header("content-type", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(
        accepted.status(),
        200,
        "the unmodified request is the control"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A rotation refuses to revoke the nil device id, so a device enrolled under it
/// could never be removed. Every way of enrolling one has to refuse it.
#[tokio::test]
async fn no_enrolment_accepts_the_nil_device_id() {
    async fn answer(base: &str, request: &sealbook_core::AuthRequest) -> (String, u16, String) {
        let response = post_auth(base, request).await;
        let status = response.status().as_u16();
        (request.path.clone(), status, response.text().await.unwrap())
    }

    let dir = std::env::temp_dir().join(format!("sealbook-nil-device-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let base = spawn_http(dir.join("sealbook.db").to_str().unwrap()).await;
    let password = "correct horse battery";
    let mut nil_device = sealbook_core::new_device().unwrap();
    nil_device.device.device_id = Uuid::nil();

    let identity = sealbook_core::new_registration().unwrap();
    let opaque = sealbook_core::opaque_register_start(password).unwrap();
    let start = sealbook_core::register_start_request("nilalice", &opaque.request).unwrap();
    let served = post_auth(&base, &start).await.text().await.unwrap();
    let response = sealbook_core::register_start_accept(&served).unwrap();
    let upload = sealbook_core::opaque_register_upload(&opaque.state, password, &response).unwrap();
    let registering =
        sealbook_core::register_finish_request("nilalice", &upload, &identity).unwrap();
    assert_eq!(post_auth(&base, &registering.request).await.status(), 200);

    let secrets = DeviceSigningSecrets {
        mldsa_seed: URL_SAFE_NO_PAD.decode(&nil_device.mldsa_seed).unwrap(),
        ed25519_sk: URL_SAFE_NO_PAD.decode(&nil_device.ed25519_sk).unwrap(),
    };
    let pairing = sealbook_core::pair_start("nilalice", &nil_device.device, &secrets).unwrap();
    let join = sealbook_core::AuthRequest {
        path: "/v2/pair/join".into(),
        body: pairing.body,
    };

    let opaque = sealbook_core::opaque_register_start(password).unwrap();
    let start = sealbook_core::recover_start_request("nilalice", &identity.phrase, &opaque.request)
        .unwrap();
    let served = post_auth(&base, &start).await.text().await.unwrap();
    let started = sealbook_core::recover_start_accept(&identity.phrase, &served).unwrap();
    let upload =
        sealbook_core::opaque_register_upload(&opaque.state, password, &started.opaque_response)
            .unwrap();
    let recovering = sealbook_core::recover_finish_request(
        "nilalice",
        &identity.phrase,
        &started,
        &nil_device,
        &upload,
    )
    .unwrap();

    let nil_identity = sealbook_core::RegisterIdentity {
        device: nil_device,
        ..sealbook_core::new_registration().unwrap()
    };
    let registering =
        sealbook_core::register_finish_request("nilbob", &upload, &nil_identity).unwrap();

    let mut answers = Vec::new();
    for request in [&join, &recovering.request, &registering.request] {
        answers.push(answer(&base, request).await);
    }
    assert!(
        answers
            .iter()
            .all(|(_, status, body)| *status == 400 && body.contains("invalid device id")),
        "{answers:#?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// One rotation revokes two devices. A list that repeats an id, is out of order or
/// names the nil id is refused before any row changes, and a client behind the
/// rotation is told to resync rather than handed an error.
#[tokio::test]
async fn a_rotation_revokes_several_devices_and_refuses_a_malformed_list() {
    let dir = std::env::temp_dir().join(format!("sealbook-multi-revoke-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let password = "correct horse battery";

    let mut owner = SealbookClient::plaintext_http();
    owner.register(&base, "multialice", password).await.unwrap();
    let contact = Uuid::new_v4();
    for name in ["Ada", "Ada Lovelace", "Ada King"] {
        owner
            .put_contact(
                contact,
                &format!(r#"{{"@type":"Card","name":{{"full":"{name}"}}}}"#),
            )
            .await
            .unwrap();
    }
    let mut first = SealbookClient::plaintext_http();
    pair_device(&mut first, &mut owner, &base, "multialice")
        .await
        .unwrap();
    let mut second = SealbookClient::plaintext_http();
    pair_device(&mut second, &mut owner, &base, "multialice")
        .await
        .unwrap();
    first.login(password).await.unwrap();
    second.login(password).await.unwrap();
    let mut revoke = [
        first.state.as_ref().unwrap().device_id,
        second.state.as_ref().unwrap().device_id,
    ];
    revoke.sort_unstable();
    let (low, high) = (revoke[0], revoke[1]);

    let state = owner.state.clone().unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let epoch_before = owner.server_key_epoch().await.unwrap();
    let revisions_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM object_revisions")
        .fetch_one(&pool)
        .await
        .unwrap();

    // The list is checked before anything is read or signed, so a body with an
    // otherwise empty rotation is enough to reach the check.
    let roster_json: String =
        sqlx::query_scalar("SELECT body FROM device_rosters ORDER BY roster_seq DESC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    let skeleton = |ids: Vec<Uuid>| {
        serde_json::json!({
            "key_epoch": epoch_before + 1,
            "revoke_device_ids": ids,
            "key_wraps": [],
            "phrase_recovery": {
                "mldsa_pk": URL_SAFE_NO_PAD.encode(vec![0u8; sealbook_crypto::MLDSA65_PUBLIC_KEY_LEN]),
                "ed25519_pk": URL_SAFE_NO_PAD.encode([0u8; 32]),
                "lookup_id": URL_SAFE_NO_PAD.encode([0u8; sealbook_crypto::PHRASE_LOOKUP_ID_LEN]),
                "scheme": PHRASE_SCHEME,
            },
            "objects": [],
            "manifest": {
                "manifest_seq": 99, "key_epoch": epoch_before + 1, "latest_revision": 0,
                "object_count": 0, "digest": URL_SAFE_NO_PAD.encode([0u8; 32]),
                "device_id": state.device_id,
                "signature": {"mldsa": "", "ed25519": ""},
            },
            "rotation_signature": {"mldsa": "", "ed25519": ""},
            "roster": serde_json::from_str::<serde_json::Value>(&roster_json).unwrap(),
            "drop_tombstones": [],
        })
    };
    let http = reqwest::Client::new();
    let url = format!("{base}/v2/collections/{}/rotate", state.collection_id);
    let token = state.session_token.clone().unwrap();
    for (list, why) in [
        (vec![low, low], "a repeated id"),
        (vec![high, low], "a descending list"),
        (vec![Uuid::nil()], "the nil id"),
    ] {
        let response = http
            .post(&url)
            .bearer_auth(&token)
            .json(&skeleton(list))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400, "{why}");
    }
    let revoked: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE revoked_at IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(revoked, 0, "a refused list changed a device row");
    assert_eq!(owner.server_key_epoch().await.unwrap(), epoch_before);

    owner
        .revoke_devices(&[low, high], None, &mut |_| Ok(()))
        .await
        .expect("a two-device revoke");

    let on_roster = owner.list_devices().await.unwrap();
    assert_eq!(
        on_roster.len(),
        1,
        "neither revoked device stays on the roster"
    );
    assert_eq!(on_roster[0].device_id, state.device_id);
    let device_wraps: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM key_wraps WHERE recipient_kind = 'device'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(device_wraps, 1, "neither revoked device holds a wrap");
    assert!(first.login(password).await.is_err());
    assert!(second.login(password).await.is_err());

    // Nothing sealed under the retired key is left in the revision log.
    let floor: i64 = sqlx::query_scalar("SELECT MIN(revision) FROM objects WHERE tombstone = 0")
        .fetch_one(&pool)
        .await
        .unwrap();
    let older: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM object_revisions WHERE revision < ?")
        .bind(floor)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(older, 0, "revisions older than the rotation survived it");
    assert!(revisions_before > 1, "the fixture had history to delete");

    // A client behind the new floor is told to resync, not given an error.
    let changes: serde_json::Value = http
        .get(format!(
            "{base}/v2/collections/{}/changes?after=1&limit=10",
            state.collection_id
        ))
        .bearer_auth(owner.state.as_ref().unwrap().session_token.clone().unwrap())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(changes["resync"], true, "{changes}");

    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Turns the account's stored roster into one from before protocol v2 and seals
/// `forged` to the device in place of its key, as a server that held a copy of the
/// vault key could. The roster MAC is outside the signature, so the server can
/// recompute it under the key it chose.
async fn forge_unmigrated_account(
    db: &std::path::Path,
    username: &str,
    state: &sealbook_client::LocalState,
    forged: &CollectionKey,
) -> [u8; 32] {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let wrap = wrap_for_device(
        &sealbook_crypto::DeviceHpkePublic(
            sqlx::query_scalar("SELECT xwing_hpke_pk FROM devices WHERE id = ?")
                .bind(state.device_id.to_string())
                .fetch_one(&pool)
                .await
                .unwrap(),
        ),
        forged,
        &WrapBinding {
            collection_id: state.collection_id,
            key_epoch: 1,
        },
    )
    .unwrap();
    sqlx::query(
        "UPDATE key_wraps SET hpke_enc = ?, wrapped_ck = ?
         WHERE recipient_kind = 'device' AND recipient_id = ?",
    )
    .bind(&wrap.enc)
    .bind(&wrap.ciphertext)
    .bind(state.device_id.to_string())
    .execute(&pool)
    .await
    .unwrap();
    let stored: String = sqlx::query_scalar("SELECT body FROM device_rosters WHERE roster_seq = 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut earlier = serde_json::from_str::<sealbook_protocol::RosterBody>(&stored)
        .unwrap()
        .to_roster();
    earlier.key_commitment.clear();
    earlier.migrated = false;
    let transcript = earlier.transcript(state.collection_id);
    earlier.signature = sign(
        &DeviceSigningSecrets {
            mldsa_seed: state.mldsa_seed.clone(),
            ed25519_sk: state.ed25519_sk.clone(),
        },
        &transcript,
    )
    .unwrap();
    earlier.mac = sealbook_crypto::roster_mac(forged, &transcript)
        .unwrap()
        .to_vec();
    sqlx::query("UPDATE device_rosters SET body = ? WHERE roster_seq = 1")
        .bind(serde_json::to_string(&sealbook_protocol::RosterBody::from_roster(earlier)).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE accounts SET rotation_owed = 'upgrade' WHERE username = ?")
        .bind(username)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    transcript
}

/// A roster from before commitments vouches for the key by a MAC the server can
/// recompute, so the vault is the only witness. A forged key over an empty vault
/// has nothing to contradict it, is read-only, and the rotation replaces it; over
/// a vault with objects it is refused as what it is, not as corruption.
#[tokio::test]
async fn a_forged_key_under_an_unmigrated_roster_is_checked_against_the_vault() {
    let password = "correct horse battery";
    for (username, objects) in [("forgedempty", 0), ("forgedfull", 1)] {
        let dir = std::env::temp_dir().join(format!("sealbook-forged-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("sealbook.db");
        let base = spawn_http(db.to_str().unwrap()).await;
        let mut client = SealbookClient::plaintext_http();
        client.register(&base, username, password).await.unwrap();
        for _ in 0..objects {
            client
                .put_contact(Uuid::new_v4(), r#"{"@type":"Card","name":{"full":"Ada"}}"#)
                .await
                .unwrap();
        }
        let state = client.state.clone().unwrap();
        let forged = CollectionKey::generate();
        let transcript = forge_unmigrated_account(&db, username, &state, &forged).await;

        let mut pinned = state;
        pinned.roster_seq = 1;
        pinned.roster_transcript = transcript.to_vec();
        let mut victim = SealbookClient::with_state(pinned);
        let error = victim
            .login(password)
            .await
            .expect_err("an unmigrated account never signs straight in");
        if objects == 0 {
            assert!(
                matches!(error, sealbook_client::ClientError::UpgradeRotationPending),
                "{username}: {error:?}"
            );
            assert_eq!(
                victim.collection_key().map(|key| key.as_bytes().to_vec()),
                Some(forged.as_bytes().to_vec()),
                "an empty vault leaves the forged key adopted for reading"
            );
            assert_eq!(
                victim.rotation_owed(),
                Some(sealbook_core::CoreRotationOwed::Upgrade)
            );
        } else {
            assert!(
                matches!(error, sealbook_client::ClientError::KeyMismatch),
                "{username}: {error:?}"
            );
            assert!(victim.collection_key().is_none(), "the forged key was kept");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A vault written before payload 1.1 comes out of its next rotation entirely
/// 1.1, once, and a payload this build cannot read comes out untouched. The
/// padded size the rotation reports is the one the server stores.
#[tokio::test]
async fn a_rotation_moves_the_vault_to_the_current_payload_schema() {
    let dir = std::env::temp_dir().join(format!("sealbook-upgrade-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let password = "correct horse battery";

    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, "upgradeada", password)
        .await
        .unwrap();

    let note = Uuid::new_v4();
    let future = Uuid::new_v4();
    client
        .put_note(
            note,
            r#"{"@type":"Note","version":"1.0","title":"Old","body":"b","notebookId":"00000000-0000-0000-0000-000000000002","keepMe":{"deep":[1]}}"#,
        )
        .await
        .unwrap();
    client
        .put_note(
            future,
            r#"{"@type":"Note","version":"2.0","title":"From later"}"#,
        )
        .await
        .unwrap();
    let card = Uuid::new_v4();
    client
        .put_contact(
            card,
            r#"{"@type":"Card","version":"1.0","fullName":"Ada Lovelace","sealbook:addressBookId":"00000000-0000-0000-0000-000000000001"}"#,
        )
        .await
        .unwrap();

    client.rotate(&[]).await.expect("rotate");
    assert_eq!(
        client.last_rotation_upgraded(),
        2,
        "the note and the card, and not the one from a later major"
    );

    let notes = client.list_notes().await.unwrap();
    let read = |id: Uuid| -> serde_json::Value {
        let (_, payload) = notes.iter().find(|(found, _)| *found == id).unwrap();
        serde_json::from_str(payload).unwrap()
    };
    let upgraded = read(note);
    assert_eq!(upgraded["version"], "1.1");
    assert_eq!(upgraded["keepMe"]["deep"][0], 1);
    assert_eq!(read(future)["version"], "2.0");
    let cards = client.list_contacts().await.unwrap();
    let card_payload: serde_json::Value =
        serde_json::from_str(&cards.iter().find(|(id, _)| *id == card).unwrap().1).unwrap();
    assert_eq!(card_payload["version"], "1.0");
    assert_eq!(card_payload["sealbook:version"], "1.1");
    assert_eq!(card_payload["name"]["full"], "Ada Lovelace");
    assert!(card_payload.get("fullName").is_none());

    client.rotate(&[]).await.expect("rotate again");
    assert_eq!(
        client.last_rotation_upgraded(),
        0,
        "a second rotation has nothing left to move"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// -- The flush path a long-running host drives: catch up, plan, send one batch, settle. --

const FLUSH_DATE: &str = "2026-11-25";

fn note_at(title: &str, body: &str, notebook: Uuid, at: &str) -> String {
    sealbook_client::note_write(
        &sealbook_client::CoreNoteDraft {
            title: title.to_string(),
            body: body.to_string(),
            notebook_id: notebook.to_string(),
            ..Default::default()
        },
        at,
    )
    .expect("writes")
}

/// Queues an edit the way a host does: on top of the object as the device holds it.
fn queue_note(
    outbox: &sealbook_core::Outbox,
    vault: &sealbook_core::LocalVault,
    id: Uuid,
    payload: String,
    tombstone: bool,
) -> sealbook_core::Outbox {
    let base = vault
        .objects
        .iter()
        .find(|object| object.id == id.to_string() && !object.tombstone)
        .cloned();
    sealbook_core::outbox_push(
        outbox,
        sealbook_core::PendingWrite {
            id: id.to_string(),
            content_type: sealbook_protocol::NOTE_CONTENT_TYPE.into(),
            tombstone,
            payload: if tombstone { String::new() } else { payload },
            base,
            queued_at: "2026-11-25T10:00:00.000Z".into(),
        },
    )
}

fn note_title(vault: &sealbook_core::LocalVault, id: Uuid) -> Option<String> {
    let object = vault
        .objects
        .iter()
        .find(|object| object.id == id.to_string() && !object.tombstone)?;
    let json: serde_json::Value = serde_json::from_str(&object.payload).ok()?;
    json["title"].as_str().map(str::to_string)
}

/// One flush as the vault crate will run it: catch up, plan, send a batch, settle,
/// and again until the queue is empty. Returns the notices the flush raised.
async fn flush_queue(
    client: &mut SealbookClient,
    vault: &mut sealbook_core::LocalVault,
    outbox: &mut sealbook_core::Outbox,
) -> Vec<String> {
    let mut notices = Vec::new();
    let mut attempt = 0;
    for _ in 0..16 {
        let caught = client
            .catch_up(vault.latest_revision)
            .await
            .expect("catch up");
        *vault = caught.apply(vault);
        if outbox.writes.is_empty() {
            return notices;
        }
        let plan = sealbook_core::flush_plan(
            outbox,
            vault,
            FLUSH_DATE,
            client.collection_key().expect("a key"),
        );
        if !plan.dropped.is_empty() {
            let ids: Vec<String> = plan.dropped.iter().map(|drop| drop.id.clone()).collect();
            *outbox = sealbook_core::outbox_settle(outbox, &ids);
            notices.extend(plan.dropped.iter().filter_map(|drop| drop.notice.clone()));
            continue;
        }
        let len = sealbook_core::flush_batch_len(&plan.writes) as usize;
        match client
            .send_flush_batch(&plan.writes[..len], attempt)
            .await
            .expect("send a batch")
        {
            sealbook_client::FlushSend::Moved { .. } => attempt += 1,
            sealbook_client::FlushSend::Sent(sent) => {
                *vault = sent.apply(vault);
                *outbox = sealbook_core::outbox_settle_sent(
                    outbox,
                    &outbox.clone(),
                    vault,
                    &sent.settles,
                );
                notices.extend(sent.notices);
            }
        }
    }
    panic!("the queue did not empty in 16 rounds");
}

async fn two_devices(name: &str) -> (String, SealbookClient, SealbookClient) {
    let dir = std::env::temp_dir().join(format!("sealbook-{name}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let base = spawn_http(dir.join("sealbook.db").to_str().unwrap()).await;
    let password = "correct horse battery";
    let mut first = SealbookClient::plaintext_http();
    first
        .register(&base, name, password)
        .await
        .expect("register");
    let mut second = SealbookClient::plaintext_http();
    pair_device(&mut second, &mut first, &base, name)
        .await
        .expect("pair");
    second.login(password).await.expect("login");
    (base, first, second)
}

#[tokio::test]
async fn a_flushed_edit_reaches_another_device_through_an_incremental_catch_up() {
    let (_base, mut a, mut b) = two_devices("flushab").await;
    let notebook = Uuid::new_v4();
    let (plan_id, other_id) = (Uuid::new_v4(), Uuid::new_v4());
    let (mut vault_a, mut outbox_a) = Default::default();
    let mut vault_b = sealbook_core::LocalVault::default();

    let before = a.state.as_ref().unwrap().fingerprint();
    for (id, title) in [(plan_id, "Plan"), (other_id, "Other")] {
        let payload = note_at(title, "one\ntwo", notebook, "2026-11-25T09:00:00.000Z");
        outbox_a = queue_note(&outbox_a, &vault_a, id, payload, false);
    }
    flush_queue(&mut a, &mut vault_a, &mut outbox_a).await;
    assert!(outbox_a.writes.is_empty());
    assert_eq!(note_title(&vault_a, plan_id).as_deref(), Some("Plan"));
    assert_ne!(
        a.state.as_ref().unwrap().fingerprint(),
        before,
        "a write moves the manifest sequence the device must save"
    );

    // The second device has seen nothing, so its first read is the whole collection.
    let first_read = b.catch_up(0).await.expect("first catch up");
    assert!(first_read.full);
    assert_eq!(first_read.unreadable, 0);
    vault_b = first_read.apply(&vault_b);
    assert_eq!(note_title(&vault_b, plan_id).as_deref(), Some("Plan"));
    assert_eq!(note_title(&vault_b, other_id).as_deref(), Some("Other"));

    let edited = note_at("Plan v2", "one\ntwo", notebook, "2026-11-25T09:30:00.000Z");
    outbox_a = queue_note(&outbox_a, &vault_a, plan_id, edited, false);
    flush_queue(&mut a, &mut vault_a, &mut outbox_a).await;

    let read = b.catch_up(vault_b.latest_revision).await.expect("catch up");
    assert!(!read.full, "only what changed since the mark is read");
    assert_eq!(read.rows.len(), 1);
    vault_b = read.apply(&vault_b);
    assert_eq!(note_title(&vault_b, plan_id).as_deref(), Some("Plan v2"));
    assert_eq!(note_title(&vault_b, other_id).as_deref(), Some("Other"));

    outbox_a = queue_note(&outbox_a, &vault_a, other_id, String::new(), true);
    flush_queue(&mut a, &mut vault_a, &mut outbox_a).await;
    let read = b.catch_up(vault_b.latest_revision).await.expect("catch up");
    assert_eq!(read.rows.len(), 1);
    assert!(read.rows[0].tombstone && read.rows[0].payload.is_empty());
    vault_b = read.apply(&vault_b);
    assert_eq!(note_title(&vault_b, other_id), None);
}

#[tokio::test]
async fn a_batch_planned_before_another_device_wrote_is_not_sent_and_the_edits_merge() {
    let (_base, mut a, mut b) = two_devices("flushmoved").await;
    let notebook = Uuid::new_v4();
    let id = Uuid::new_v4();
    let (mut vault_a, mut outbox_a) = Default::default();
    let (mut vault_b, mut outbox_b) = (
        sealbook_core::LocalVault::default(),
        sealbook_core::Outbox::default(),
    );

    let created = note_at(
        "Plan",
        "one\ntwo\nthree\nfour",
        notebook,
        "2026-11-25T09:00:00.000Z",
    );
    outbox_a = queue_note(&outbox_a, &vault_a, id, created, false);
    flush_queue(&mut a, &mut vault_a, &mut outbox_a).await;
    vault_b = b.catch_up(0).await.expect("read").apply(&vault_b);

    // B edits the body and plans its write; A then renames the note first.
    let body_edit = note_at(
        "Plan",
        "one\ntwo\nthree\nFOUR",
        notebook,
        "2026-11-25T10:00:00.000Z",
    );
    outbox_b = queue_note(&outbox_b, &vault_b, id, body_edit, false);
    let stale_plan =
        sealbook_core::flush_plan(&outbox_b, &vault_b, FLUSH_DATE, b.collection_key().unwrap());
    let rename = note_at(
        "Plan (renamed)",
        "one\ntwo\nthree\nfour",
        notebook,
        "2026-11-25T10:05:00.000Z",
    );
    outbox_a = queue_note(&outbox_a, &vault_a, id, rename, false);
    flush_queue(&mut a, &mut vault_a, &mut outbox_a).await;

    let held = b.state.as_ref().unwrap().manifest_seq;
    match b
        .send_flush_batch(&stale_plan.writes, 0)
        .await
        .expect("send")
    {
        sealbook_client::FlushSend::Moved { moved } => assert_eq!(moved, vec![id.to_string()]),
        other => panic!("a write planned on a stale copy must not be sent: {other:?}"),
    }
    assert!(
        b.state.as_ref().unwrap().manifest_seq >= held,
        "reading the buckets only ever moves the pinned sequence forward"
    );
    // Past the restart limit a collection that keeps moving is busy, not an error to retry blindly.
    let busy = b
        .send_flush_batch(&stale_plan.writes, sealbook_core::SYNC_RESTART_LIMIT)
        .await
        .expect_err("a plan made too many times is refused");
    assert!(
        matches!(busy, sealbook_client::ClientError::CollectionBusy),
        "{busy}"
    );

    flush_queue(&mut b, &mut vault_b, &mut outbox_b).await;
    assert!(outbox_b.writes.is_empty());
    let merged: serde_json::Value = serde_json::from_str(
        &vault_b
            .objects
            .iter()
            .find(|object| object.id == id.to_string())
            .unwrap()
            .payload,
    )
    .unwrap();
    assert_eq!(
        merged["title"], "Plan (renamed)",
        "the other device's rename landed"
    );
    assert_eq!(
        merged["body"], "one\ntwo\nthree\nFOUR",
        "and so did this device's body edit"
    );
}

#[tokio::test]
async fn edits_to_the_same_line_on_two_devices_keep_both_as_a_conflicted_copy() {
    let (_base, mut a, mut b) = two_devices("flushcopy").await;
    let notebook = Uuid::new_v4();
    let id = Uuid::new_v4();
    let (mut vault_a, mut outbox_a) = Default::default();
    let (mut vault_b, mut outbox_b) = (
        sealbook_core::LocalVault::default(),
        sealbook_core::Outbox::default(),
    );

    let created = note_at("Plan", "one\ntwo", notebook, "2026-11-25T09:00:00.000Z");
    outbox_a = queue_note(&outbox_a, &vault_a, id, created, false);
    flush_queue(&mut a, &mut vault_a, &mut outbox_a).await;
    vault_b = b.catch_up(0).await.expect("read").apply(&vault_b);

    let theirs = note_at("Plan", "one\nTWO", notebook, "2026-11-25T10:00:00.000Z");
    let ours = note_at("Plan", "one\n2", notebook, "2026-11-25T10:01:00.000Z");
    outbox_a = queue_note(&outbox_a, &vault_a, id, theirs, false);
    outbox_b = queue_note(&outbox_b, &vault_b, id, ours, false);
    flush_queue(&mut a, &mut vault_a, &mut outbox_a).await;
    let notices = flush_queue(&mut b, &mut vault_b, &mut outbox_b).await;

    assert!(
        outbox_b.writes.is_empty(),
        "the pair settles the one queued write"
    );
    assert_eq!(
        notices.len(),
        1,
        "the conflicted copy is announced once: {notices:?}"
    );
    let live: Vec<&sealbook_core::LocalObject> = vault_b
        .objects
        .iter()
        .filter(|object| !object.tombstone)
        .collect();
    assert_eq!(live.len(), 2, "the note and its conflicted copy");
    let bodies: Vec<String> = live
        .iter()
        .map(|object| {
            serde_json::from_str::<serde_json::Value>(&object.payload).unwrap()["body"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert!(bodies.contains(&"one\nTWO".to_string()) && bodies.contains(&"one\n2".to_string()));
}

#[tokio::test]
async fn an_edit_made_while_a_write_was_in_flight_is_sent_on_top_of_it() {
    let (_base, mut a, _b) = two_devices("flushinflight").await;
    let notebook = Uuid::new_v4();
    let id = Uuid::new_v4();
    let (mut vault, mut outbox) = Default::default();

    let created = note_at("Plan", "one", notebook, "2026-11-25T09:00:00.000Z");
    outbox = queue_note(&outbox, &vault, id, created, false);
    flush_queue(&mut a, &mut vault, &mut outbox).await;

    let second = note_at("Plan v2", "one", notebook, "2026-11-25T09:10:00.000Z");
    outbox = queue_note(&outbox, &vault, id, second, false);
    let planned = outbox.clone();
    let plan = sealbook_core::flush_plan(&outbox, &vault, FLUSH_DATE, a.collection_key().unwrap());
    let len = sealbook_core::flush_batch_len(&plan.writes) as usize;
    let sealbook_client::FlushSend::Sent(sent) = a
        .send_flush_batch(&plan.writes[..len], 0)
        .await
        .expect("send")
    else {
        panic!("nothing moved, so the batch is sent");
    };

    // The person edits again before the send is taken out of the queue.
    let third = note_at("Plan v3", "one", notebook, "2026-11-25T09:11:00.000Z");
    outbox = queue_note(&outbox, &vault, id, third, false);
    vault = sent.apply(&vault);
    outbox = sealbook_core::outbox_settle_sent(&outbox, &planned, &vault, &sent.settles);
    assert_eq!(outbox.writes.len(), 1, "the newer edit is still queued");
    assert_eq!(
        outbox.writes[0].base.as_ref().map(|base| base.revision),
        vault
            .objects
            .iter()
            .find(|object| object.id == id.to_string())
            .map(|object| object.revision),
        "rebased on what was just written"
    );

    let notices = flush_queue(&mut a, &mut vault, &mut outbox).await;
    assert!(
        notices.is_empty(),
        "no conflict with its own earlier write: {notices:?}"
    );
    assert_eq!(
        vault
            .objects
            .iter()
            .filter(|object| !object.tombstone)
            .count(),
        1
    );
    assert_eq!(note_title(&vault, id).as_deref(), Some("Plan v3"));
}

/// One account with two notes written and then one edited, and the revision a
/// reader had reached before that edit, so the edit is what an incremental
/// catch-up has to read.
async fn account_with_an_unread_edit(
    name: &str,
) -> (std::path::PathBuf, SealbookClient, u64, Uuid) {
    let dir = std::env::temp_dir().join(format!("sealbook-{name}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let base = spawn_http(db.to_str().unwrap()).await;
    let mut client = SealbookClient::plaintext_http();
    client
        .register(&base, name, "correct horse battery")
        .await
        .expect("register");
    let notebook = Uuid::new_v4();
    let (edited, other) = (Uuid::new_v4(), Uuid::new_v4());
    let (mut vault, mut outbox) = Default::default();
    for (id, title) in [(edited, "Plan"), (other, "Other")] {
        let payload = note_at(title, "one", notebook, "2026-11-25T09:00:00.000Z");
        outbox = queue_note(&outbox, &vault, id, payload, false);
    }
    flush_queue(&mut client, &mut vault, &mut outbox).await;
    let mark = vault.latest_revision;
    let payload = note_at("Plan v2", "one", notebook, "2026-11-25T09:30:00.000Z");
    outbox = queue_note(&outbox, &vault, edited, payload, false);
    flush_queue(&mut client, &mut vault, &mut outbox).await;
    (db, client, mark, edited)
}

/// The incremental feed reads the revision log, not the live table the manifest
/// buckets are built from, so the manifest is honest while the rows are not. The
/// whole-collection check cannot see this: it only covers a full read.
async fn forge_the_logged_row(db: &std::path::Path, edited: Uuid, change: &str) {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE object_revisions SET {change} WHERE object_id = ?1 AND revision =
             (SELECT MAX(revision) FROM object_revisions WHERE object_id = ?1)"
    )))
    .bind(edited.to_string())
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;
}

#[tokio::test]
async fn an_incremental_catch_up_refuses_a_row_whose_ciphertext_the_manifest_does_not_commit_to() {
    let (db, mut client, mark, edited) = account_with_an_unread_edit("tamperrow").await;
    // The first revision of the same object: the older ciphertext under the current revision.
    forge_the_logged_row(
        &db,
        edited,
        "ciphertext = (SELECT ciphertext FROM object_revisions o
                       WHERE o.object_id = object_revisions.object_id ORDER BY o.revision LIMIT 1),
         nonce = (SELECT nonce FROM object_revisions o
                  WHERE o.object_id = object_revisions.object_id ORDER BY o.revision LIMIT 1)",
    )
    .await;

    let error = client
        .catch_up(mark)
        .await
        .expect_err("a relabelled older ciphertext must not be accepted");
    assert!(
        matches!(&error, sealbook_client::ClientError::Manifest(detail) if detail.0.contains("differs from the vault manifest")),
        "{error}"
    );
}

#[tokio::test]
async fn an_incremental_catch_up_refuses_a_forged_tombstone() {
    let (db, mut client, mark, edited) = account_with_an_unread_edit("tombstone").await;
    forge_the_logged_row(&db, edited, "tombstone = 1").await;

    let error = client
        .catch_up(mark)
        .await
        .expect_err("a forged delete must not be accepted");
    assert!(
        matches!(&error, sealbook_client::ClientError::Manifest(detail) if detail.0.contains("differs from the vault manifest")),
        "{error}"
    );
}

#[tokio::test]
async fn a_failed_request_reports_the_status_core_sorts_it_by() {
    let (_base, mut client, _b) = two_devices("statuses").await;
    let notebook = Uuid::new_v4();
    let write = |payload: String| sealbook_core::FlushWrite {
        id: Uuid::new_v4().to_string(),
        content_type: sealbook_protocol::NOTE_CONTENT_TYPE.into(),
        tombstone: false,
        payload,
        expect_revision: None,
        settles: "w".into(),
        copy: false,
        notice: None,
    };

    // Past the object ceiling: refused for good. The server would drop the connection while
    // the body was still being sent, so the client refuses it itself.
    let huge = format!(
        "{}{}",
        "x".repeat(9 * 1024 * 1024),
        note_at("t", "b", notebook, "2026-11-25T09:00:00.000Z")
    );
    let error = client
        .send_flush_batch(&[write(huge)], 0)
        .await
        .expect_err("too large");
    let status = error.http_status().expect("a refusal has a status");
    assert_eq!(status, 413, "{error}");
    assert_eq!(
        sealbook_core::flush_failure(status),
        sealbook_core::FlushFailure::Refused
    );

    // An expired session: sign in again, keep the writes.
    let token = client.state.as_ref().unwrap().session_token.clone();
    client.state.as_mut().unwrap().session_token = Some("not a session".into());
    let error = client.catch_up(0).await.expect_err("signed out");
    assert_eq!(error.http_status(), Some(401), "{error}");
    assert_eq!(
        sealbook_core::flush_failure(401),
        sealbook_core::FlushFailure::SignIn
    );
    client.state.as_mut().unwrap().session_token = token;

    // No server at all: a status of 0, which is retried.
    let server = client.state.as_ref().unwrap().server.clone();
    client.state.as_mut().unwrap().server = "http://127.0.0.1:1".into();
    let error = client.catch_up(0).await.expect_err("unreachable");
    assert_eq!(error.http_status(), Some(0), "{error}");
    assert_eq!(
        sealbook_core::flush_failure(0),
        sealbook_core::FlushFailure::Retry
    );
    client.state.as_mut().unwrap().server = server;

    // A verification failure is not a request failure and must not read as one.
    let manifest =
        sealbook_client::ClientError::Manifest(sealbook_client::ManifestError("forged".into()));
    assert_eq!(manifest.http_status(), None);
}

#[tokio::test]
async fn sessions_end_by_token_hash_and_nothing_else_is_learned() {
    let (dir, base, mut client) = account_with_contacts("endhash", 1).await;
    let ended = client.state.as_ref().unwrap().session_ref().unwrap();
    client
        .login("correct horse battery")
        .await
        .expect("a second session");
    let http = reqwest::Client::new();
    let post = |sessions: Vec<sealbook_protocol::SessionRef>| {
        http.post(format!("{base}/v2/session/end"))
            .json(&sealbook_protocol::EndSessionsRequest { sessions })
            .send()
    };
    let named = |length| sealbook_protocol::SessionRef {
        token_hash: vec![7; length],
    };

    let unknown = post(vec![named(32)]).await.unwrap();
    let unknown = (unknown.status(), unknown.text().await.unwrap());
    client.list_contacts().await.expect("still signed in");

    let known = post(vec![named(32), ended.clone()]).await.unwrap();
    assert!(known.status().is_success());
    assert_eq!((known.status(), known.text().await.unwrap()), unknown);
    client.list_contacts().await.expect("only that one ended");

    let current = client.state.as_ref().unwrap().session_ref().unwrap();
    SealbookClient::end_sessions(&base, None, &[current])
        .await
        .expect("end the current session");
    let error = client.catch_up(0).await.expect_err("signed out");
    assert_eq!(error.http_status(), Some(401), "{error}");

    for refused in [
        vec![],
        vec![named(31)],
        vec![named(32); sealbook_protocol::MAX_ENDED_SESSIONS + 1],
    ] {
        assert_eq!(post(refused).await.unwrap().status(), 400);
    }

    let mut limited = false;
    for _ in 0..30 {
        limited |= post(vec![named(32)]).await.unwrap().status() == 429;
    }
    assert!(limited, "a caller must not be able to try without end");

    let _ = std::fs::remove_dir_all(&dir);
}
