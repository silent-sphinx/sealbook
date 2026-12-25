//! Requests with large bodies, from callers who are slow or not signed in.

use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Body;
use axum::http::Request;
use axum::response::Response;
use sealbook_client::SealbookClient;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tower::ServiceExt;
use uuid::Uuid;

const PROMPT: Duration = Duration::from_secs(15);

async fn serve() -> SocketAddr {
    serve_with_router().await.0
}

/// The router comes too, for requests whose answers are never read.
async fn serve_with_router() -> (SocketAddr, axum::Router) {
    serve_with_free_space_floor(None).await
}

async fn serve_with_free_space_floor(floor: Option<u64>) -> (SocketAddr, axum::Router) {
    let dir = std::env::temp_dir().join(format!("sealbook-large-bodies-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut storage = sealbook_server::StorageConfig::beside(db.to_str().unwrap());
    if let Some(floor) = floor {
        storage.min_free_bytes = floor;
    }
    let app = sealbook_server::app_with_storage(
        db.to_str().unwrap(),
        sealbook_server::Limits::default(),
        sealbook_server::Registration::Open,
        storage,
    )
    .await
    .unwrap();
    let router = app.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (addr, router)
}

async fn registered(addr: SocketAddr, username: &str) -> SealbookClient {
    let mut client = SealbookClient::plaintext_http();
    client
        .register(&format!("http://{addr}"), username, "correct horse battery")
        .await
        .expect("register");
    client
}

fn account(client: &SealbookClient) -> (Uuid, String) {
    let state = client.state.as_ref().unwrap();
    (state.collection_id, state.session_token.clone().unwrap())
}

/// Sends a request that declares `length` bytes and stops after the first.
async fn stall(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    length: usize,
) -> TcpStream {
    let auth = token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\n{auth}Content-Type: application/json\r\n\
         Content-Length: {length}\r\n\r\n{{"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream
}

async fn status(stream: &mut TcpStream) -> String {
    let mut answer = vec![0u8; 12];
    tokio::time::timeout(PROMPT, stream.read_exact(&mut answer))
        .await
        .expect("an answer in time")
        .expect("an answer");
    String::from_utf8(answer).unwrap()[9..].to_string()
}

#[tokio::test]
async fn a_stalled_rotation_from_a_stranger_does_not_hold_up_anyone_else() {
    let addr = serve().await;
    let mut owner = registered(addr, "rotateowner").await;
    let (collection, _) = account(&owner);
    let path = format!("/v2/collections/{collection}/rotate");
    let mut stranger = stall(addr, "POST", &path, None, 1_000_000).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    tokio::time::timeout(PROMPT, owner.change_phrase())
        .await
        .expect("the rotation does not wait for the stranger")
        .expect("rotate");
    assert_eq!(status(&mut stranger).await, "401");
}

#[tokio::test]
async fn a_stalled_rotation_does_not_hold_up_another_account() {
    let addr = serve().await;
    let stalling = registered(addr, "stalling").await;
    let mut other = registered(addr, "revoking").await;
    let (collection, token) = account(&stalling);
    let path = format!("/v2/collections/{collection}/rotate");
    let _stalled = stall(addr, "POST", &path, Some(&token), 100_000_000).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    tokio::time::timeout(PROMPT, other.change_phrase())
        .await
        .expect("the rotation does not wait for the stalled one")
        .expect("rotate");
}

#[tokio::test]
async fn a_rotation_goes_through_with_no_disk_space_to_spare() {
    let (addr, _) = serve_with_free_space_floor(Some(u64::MAX)).await;
    let mut owner = registered(addr, "fulldisk").await;
    owner.change_phrase().await.expect("rotate");
}

#[tokio::test]
async fn large_bodies_are_refused_without_a_session_before_they_arrive() {
    let addr = serve().await;
    let (collection, attachment) = (Uuid::new_v4(), Uuid::new_v4());
    let collection = format!("/v2/collections/{collection}");
    for (method, path, length) in [
        ("PUT", format!("{collection}/objects"), 12_000_000),
        ("PUT", format!("{collection}/objects/batch"), 12_000_000),
        (
            "PUT",
            format!("{collection}/attachments/{attachment}/chunks/0"),
            4_000_000,
        ),
        ("POST", format!("{collection}/rotate"), 100_000_000),
    ] {
        let mut stream = stall(addr, method, &path, None, length).await;
        assert_eq!(status(&mut stream).await, "401", "{method} {path}");
    }
}

#[tokio::test]
async fn one_account_cannot_take_every_slot() {
    let addr = serve().await;
    let greedy = registered(addr, "greedy").await;
    let (collection, token) = account(&greedy);
    let objects = format!("/v2/collections/{collection}/objects");
    let chunks = format!(
        "/v2/collections/{collection}/attachments/{}/chunks/0",
        Uuid::new_v4()
    );
    let mut held = Vec::new();
    for _ in 0..20 {
        held.push(stall(addr, "PUT", &objects, Some(&token), 12_000_000).await);
        held.push(stall(addr, "PUT", &chunks, Some(&token), 4_000_000).await);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut other = registered(addr, "patient").await;
    tokio::time::timeout(PROMPT, async {
        other
            .put_contact(Uuid::new_v4(), r#"{"@type":"Card","name":{"full":"A"}}"#)
            .await
            .expect("put");
        other.upload_attachment(&[9u8; 1000]).await.expect("upload");
    })
    .await
    .expect("another account is not held up");
}

async fn download(router: &axum::Router, path: &str, token: &str) -> Response {
    let request = Request::get(path)
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    router.clone().oneshot(request).await.unwrap()
}

#[tokio::test]
async fn unread_downloads_are_limited_per_account() {
    let (addr, router) = serve_with_router().await;
    let mut greedy = registered(addr, "greedyreader").await;
    let mut other = registered(addr, "otherreader").await;
    let mut paths = Vec::new();
    for client in [&mut greedy, &mut other] {
        let reference = client
            .upload_attachment(&[9u8; 1000])
            .await
            .expect("upload");
        let (collection, token) = account(client);
        let attachment = reference.attachment_id;
        let path = format!("/v2/collections/{collection}/attachments/{attachment}/chunks/0");
        paths.push((path, token));
    }
    let (path, token) = &paths[0];

    let mut unread = Vec::new();
    for _ in 0..4 {
        let response = download(&router, path, token).await;
        assert_eq!(response.status(), 200);
        unread.push(response);
    }
    let fifth = download(&router, path, token);
    tokio::pin!(fifth);
    tokio::time::timeout(Duration::from_millis(500), &mut fifth)
        .await
        .expect_err("a fifth download waits for one of the four");

    let (other_path, other_token) = &paths[1];
    let response = tokio::time::timeout(PROMPT, download(&router, other_path, other_token))
        .await
        .expect("another account is not held up");
    assert_eq!(response.status(), 200);

    let read = axum::body::to_bytes(unread.pop().unwrap().into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(!read.is_empty());
    let response = tokio::time::timeout(PROMPT, fifth)
        .await
        .expect("reading one lets the fifth in");
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn unread_vault_reads_are_limited_per_account() {
    let (addr, router) = serve_with_router().await;
    let (collection, token) = account(&registered(addr, "greedysync").await);
    let (other_collection, other_token) = account(&registered(addr, "othersync").await);
    let every_bucket: String = (0..=255u8).map(|bucket| format!("{bucket:02x}")).collect();
    let changes = format!("/v2/collections/{collection}/changes");
    let paths = [
        changes.clone(),
        format!("/v2/collections/{collection}/manifest"),
        format!("/v2/collections/{collection}/manifest/buckets?buckets={every_bucket}"),
    ];

    let mut unread = Vec::new();
    for path in paths.iter().chain([&changes]) {
        let response = download(&router, path, &token).await;
        assert_eq!(response.status(), 200, "{path}");
        assert_eq!(response.headers()["content-type"], "application/json");
        unread.push(response);
    }
    for path in &paths {
        tokio::time::timeout(Duration::from_millis(500), download(&router, path, &token))
            .await
            .expect_err("a fifth read waits for one of the four");
    }

    let other_path = format!("/v2/collections/{other_collection}/changes");
    let response = tokio::time::timeout(PROMPT, download(&router, &other_path, &other_token))
        .await
        .expect("another account is not held up");
    assert_eq!(response.status(), 200);

    let read = axum::body::to_bytes(unread.pop().unwrap().into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice::<sealbook_protocol::ChangesResponse>(&read).unwrap();
    let response = tokio::time::timeout(PROMPT, download(&router, &changes, &token))
        .await
        .expect("reading one lets another in");
    assert_eq!(response.status(), 200);
}
