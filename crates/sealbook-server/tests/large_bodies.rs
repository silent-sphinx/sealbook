//! Requests with large bodies, from callers who are slow or not signed in.

use std::net::SocketAddr;
use std::time::Duration;

use sealbook_client::SealbookClient;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;

const PROMPT: Duration = Duration::from_secs(15);

async fn serve() -> SocketAddr {
    let dir = std::env::temp_dir().join(format!("sealbook-large-bodies-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = sealbook_server::app(db.to_str().unwrap()).await.unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    addr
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
