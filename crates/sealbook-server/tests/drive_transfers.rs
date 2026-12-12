//! Large, resumable attachment transfers against a real server.

use std::net::SocketAddr;

use sealbook_client::{ChunkSource, ClientError, SealbookClient};
use sealbook_protocol::ATTACHMENT_CHUNK_SIZE;
use uuid::Uuid;

async fn serve(
    limits: sealbook_server::Limits,
    min_free_bytes: u64,
) -> (String, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("sealbook-transfers-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("sealbook.db");
    let db_path = db.to_str().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = sealbook_server::app_with_storage(
        db_path,
        limits,
        sealbook_server::Registration::Open,
        sealbook_server::StorageConfig {
            min_free_bytes,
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
    (format!("http://{addr}"), dir)
}

async fn registered(base: &str, username: &str) -> SealbookClient {
    let mut client = SealbookClient::plaintext_http();
    client
        .register(base, username, "correct horse battery")
        .await
        .expect("register");
    client
}

/// A file of `len` bytes that exists only as a pattern, so a test can stream
/// more than it would want to hold. Fails once `fail_from` is reached.
struct Pattern {
    len: u64,
    fail_from: Option<u64>,
    widest_read: u64,
}

impl Pattern {
    fn new(len: u64) -> Self {
        Self {
            len,
            fail_from: None,
            widest_read: 0,
        }
    }

    fn failing_from(len: u64, from: u64) -> Self {
        Self {
            fail_from: Some(from),
            ..Self::new(len)
        }
    }
}

fn byte_at(offset: u64) -> u8 {
    (offset.wrapping_mul(2_654_435_761) >> 13) as u8
}

impl ChunkSource for Pattern {
    async fn read(&mut self, start: u64, end: u64) -> std::io::Result<Vec<u8>> {
        if self.fail_from.is_some_and(|from| start >= from) {
            return Err(std::io::Error::other("the disk went away"));
        }
        assert!(end <= self.len);
        self.widest_read = self.widest_read.max(end - start);
        Ok((start..end).map(byte_at).collect())
    }
}

#[tokio::test]
async fn a_file_over_the_embedded_cap_streams_up_and_back_in_chunks() {
    let (base, _dir) = serve(Default::default(), 0).await;
    let mut client = registered(&base, "bigalice").await;
    let size = 201 * 1024 * 1024 + 12_345;
    assert!(sealbook_core::attachment_plan(size).is_err());
    let plan = sealbook_core::file_attachment_plan(size).expect("a drive file may be this big");

    let mut source = Pattern::new(size);
    let mut last = None;
    let uploaded = client
        .upload_file(&plan, &mut source, |progress| last = Some(progress))
        .await
        .expect("upload");
    assert_eq!(source.widest_read, ATTACHMENT_CHUNK_SIZE as u64);
    let last = last.unwrap();
    assert_eq!(
        (last.done, last.total, last.skipped),
        (plan.chunk_count, plan.chunk_count, 0)
    );

    let (mut received, mut widest) = (0u64, 0usize);
    let mut mismatch = false;
    client
        .download_file(
            &uploaded,
            |bytes| {
                widest = widest.max(bytes.len());
                mismatch |= bytes
                    .iter()
                    .enumerate()
                    .any(|(at, byte)| *byte != byte_at(received + at as u64));
                received += bytes.len() as u64;
                Ok(())
            },
            |_| {},
        )
        .await
        .expect("download");
    assert_eq!(received, size);
    assert!(!mismatch, "the download differs from the upload");
    assert!(widest <= ATTACHMENT_CHUNK_SIZE);

    let usage = client.attachment_usage().await.expect("usage");
    assert_eq!(usage.count, 1);
    assert!(usage.bytes >= size);
    assert_eq!(usage.max_bytes, None, "no quota by default");
    assert_eq!(usage.max_count, None);
    assert_eq!(usage.max_file_size, sealbook_protocol::MAX_ATTACHMENT_SIZE);
}

#[tokio::test]
async fn an_interrupted_upload_resumes_and_sends_only_what_is_missing() {
    let (base, _dir) = serve(Default::default(), 0).await;
    let mut client = registered(&base, "resumealice").await;
    let size = 4 * ATTACHMENT_CHUNK_SIZE as u64 + 1000;
    let plan = sealbook_core::file_attachment_plan(size).unwrap();
    assert!(plan.chunk_count >= 5);

    let mut failing = Pattern::failing_from(size, 3 * ATTACHMENT_CHUNK_SIZE as u64);
    let error = client
        .upload_file(&plan, &mut failing, |_| {})
        .await
        .expect_err("the source fails");
    assert!(matches!(error, ClientError::File(_)), "{error}");

    // The saved plan alone is enough to resume.
    let mut source = Pattern::new(size);
    let mut last = None;
    let uploaded = client
        .upload_file(&plan, &mut source, |progress| last = Some(progress))
        .await
        .expect("resume");
    assert_eq!(last.unwrap().skipped, 3);

    let mut bytes = Vec::new();
    client
        .download_file(
            &uploaded,
            |part| {
                bytes.extend_from_slice(part);
                Ok(())
            },
            |_| {},
        )
        .await
        .expect("download");
    assert_eq!(bytes.len() as u64, size);
    assert!(bytes
        .iter()
        .enumerate()
        .all(|(at, byte)| *byte == byte_at(at as u64)));

    // Once committed, running it again sends nothing.
    let mut last = None;
    client
        .upload_file(&plan, &mut Pattern::new(size), |progress| {
            last = Some(progress)
        })
        .await
        .expect("a finished upload is a no-op");
    assert_eq!(last.unwrap().skipped, plan.chunk_count);
}

fn free_bytes(dir: &std::path::Path) -> u64 {
    let out = std::process::Command::new("df")
        .arg("-k")
        .arg(dir)
        .output()
        .expect("df");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let row = text.lines().nth(1).expect("a df row");
    let available: u64 = row.split_whitespace().nth(3).unwrap().parse().unwrap();
    available * 1024
}

#[tokio::test]
async fn a_reservation_that_does_not_fit_the_disk_is_refused() {
    let probe = std::env::temp_dir();
    // Leaves room for small files and not for a 100 MiB reservation.
    let min_free = free_bytes(&probe).saturating_sub(50 * 1024 * 1024);
    let (base, _dir) = serve(Default::default(), min_free).await;
    let mut client = registered(&base, "lowalice").await;
    let size = 100 * 1024 * 1024;
    let plan = sealbook_core::file_attachment_plan(size).unwrap();
    let error = client
        .upload_file(&plan, &mut Pattern::new(size), |_| {})
        .await
        .expect_err("the reservation does not fit");
    assert!(
        error.to_string().contains("out of attachment storage"),
        "{error}"
    );
}

#[tokio::test]
async fn too_many_pending_uploads_are_refused_until_one_is_cancelled() {
    let (base, _dir) = serve(Default::default(), 0).await;
    let mut client = registered(&base, "manyalice").await;
    let mut plans = Vec::new();
    for _ in 0..16 {
        let plan = sealbook_core::file_attachment_plan(2 * ATTACHMENT_CHUNK_SIZE as u64).unwrap();
        let _ = client
            .upload_file(&plan, &mut Pattern::failing_from(plan.byte_size, 0), |_| {})
            .await;
        plans.push(plan);
    }
    let extra = sealbook_core::file_attachment_plan(1000).unwrap();
    let error = client
        .upload_file(&extra, &mut Pattern::new(1000), |_| {})
        .await
        .expect_err("a seventeenth reservation");
    assert!(error.to_string().contains("too many uploads"), "{error}");

    client
        .delete_attachment(plans[0].attachment_id)
        .await
        .expect("cancel");
    client
        .upload_file(&extra, &mut Pattern::new(1000), |_| {})
        .await
        .expect("room again");
}

#[tokio::test]
async fn a_folder_of_small_files_uploads_without_hitting_the_rate_limit() {
    let (base, _dir) = serve(Default::default(), 0).await;
    let mut client = registered(&base, "folderalice").await;
    for _ in 0..310 {
        let plan = sealbook_core::file_attachment_plan(10).unwrap();
        client
            .upload_file(&plan, &mut Pattern::new(10), |_| {})
            .await
            .expect("every file in the folder");
    }
}

#[tokio::test]
async fn uploading_and_deleting_in_turn_cannot_outgrow_the_quota() {
    let quota = 3 * (ATTACHMENT_CHUNK_SIZE as i64 + 16);
    let limits = sealbook_server::Limits {
        max_attachment_bytes: quota,
        ..Default::default()
    };
    let (base, dir) = serve(limits, 0).await;
    let mut client = registered(&base, "churnalice").await;
    let size = 2 * ATTACHMENT_CHUNK_SIZE as u64 + 1000;
    let mut refused = None;
    for _ in 0..6 {
        let plan = sealbook_core::file_attachment_plan(size).unwrap();
        if let Err(error) = client
            .upload_file(&plan, &mut Pattern::new(size), |_| {})
            .await
        {
            refused = Some(error.to_string());
            break;
        }
        client.delete_attachment(plan.attachment_id).await.unwrap();
    }
    assert!(
        refused.is_some_and(|error| error.contains("recently deleted files")),
        "deleted files were never counted"
    );
    let stored = stored_bytes(&dir.join("blobs"));
    assert!(stored <= 2 * quota as u64 + 1024, "{stored} on disk");
    // What the person is shown is still what they keep.
    assert_eq!(client.attachment_usage().await.unwrap().bytes, 0);
}

fn stored_bytes(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let metadata = entry.metadata().unwrap();
            if metadata.is_dir() {
                stored_bytes(&entry.path())
            } else {
                metadata.len()
            }
        })
        .sum()
}

#[tokio::test]
async fn unfinished_uploads_keep_the_space_they_reserved() {
    // Nothing is sent, so these can be far larger than what other tests write
    // to the same disk meanwhile.
    let free = free_bytes(&std::env::temp_dir());
    let room = free.min(6 * 1024 * 1024 * 1024);
    let (base, _dir) = serve(Default::default(), free - room).await;
    let mut client = registered(&base, "promisealice").await;
    let size = room / 3 * 2;
    for (attempt, expected) in ["the disk went away", "out of attachment storage"]
        .into_iter()
        .enumerate()
    {
        let plan = sealbook_core::file_attachment_plan(size).unwrap();
        let error = client
            .upload_file(&plan, &mut Pattern::failing_from(size, 0), |_| {})
            .await
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{attempt}: {error}");
    }
}
