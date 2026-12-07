//! Client-side attachment upload and download.
//!
//! Every decision is core's: how a file becomes chunks, what each round sends,
//! which nonce header a chunk travels under, whether the server is holding the
//! attachment the record references, and whether the chunks that arrived
//! reproduce the hash it committed to. This module moves bytes.
//!
//! The bytes are the reason the chunk rounds do not go through `send`: a sealed
//! chunk is multi-megabyte binary, so it is PUT and GET directly while core
//! supplies the path and the header name.

use uuid::Uuid;

use sealbook_core::AttachmentRow;

use crate::{ClientError, SealbookClient};

/// What an upload hands back for the owning record to store.
///
/// Everything a later download needs: the key to open the chunks, the hash to
/// verify them against, and the chunking the server was told. The bytes
/// themselves live only on the server.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UploadedAttachment {
    pub attachment_id: Uuid,
    /// Base64url of the 32-byte attachment key, as stored in the record.
    pub key_b64: String,
    /// Base64url of the rolled-up content hash.
    pub content_hash_b64: String,
    pub chunk_size: u32,
    pub chunk_count: u32,
    /// The file's true length, from the local plan and never from the server.
    /// The payload keeps it as `byteSize`; the padded length is not stored.
    pub byte_size: u64,
}

/// Where an upload reads the file from, a range at a time.
///
/// The client never holds more than one chunk, so the file is not read whole.
/// Padding is the client's: a source returns exactly the bytes asked for.
#[allow(async_fn_in_trait)]
pub trait ChunkSource {
    /// The bytes `start..end` of the file.
    async fn read(&mut self, start: u64, end: u64) -> std::io::Result<Vec<u8>>;
}

impl ChunkSource for &[u8] {
    async fn read(&mut self, start: u64, end: u64) -> std::io::Result<Vec<u8>> {
        self.get(start as usize..end as usize)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| std::io::ErrorKind::UnexpectedEof.into())
    }
}

/// How far a transfer has got, after each chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferProgress {
    /// Chunks handled so far.
    pub done: u32,
    pub total: u32,
    /// Of those, the ones an upload did not send because the server held them.
    pub skipped: u32,
}

impl SealbookClient {
    fn attachment_target(&self) -> Result<(String, Uuid, String), ClientError> {
        let local = self.state.as_ref().ok_or(ClientError::NoState)?;
        Ok((
            local.server.clone(),
            local.collection_id,
            local.session_token.clone().ok_or(ClientError::NoState)?,
        ))
    }

    /// A fresh challenge for one signed attachment operation.
    async fn attachment_challenge(&self, token: &str) -> Result<String, ClientError> {
        let served = self
            .send(&sealbook_core::attachment_challenge_request(), Some(token))
            .await?;
        Ok(text(&served.body))
    }

    /// Sends a signed attachment operation, waiting out a rate limit. A
    /// challenge is single use, so each attempt takes a new one.
    async fn send_signed(
        &self,
        token: &str,
        build: impl Fn(&str) -> Result<sealbook_core::HttpRequest, ClientError>,
    ) -> Result<sealbook_core::HttpResponse, ClientError> {
        retried(|| async {
            let challenge = self.attachment_challenge(token).await?;
            self.send(&build(&challenge)?, Some(token)).await
        })
        .await
    }

    /// Chunks `data`, seals each chunk, uploads them, and commits the
    /// attachment. Returns the reference the record must keep.
    ///
    /// The whole payload is held in memory, which the per-attachment ceiling
    /// bounds; a caller with a file larger than that streams it through
    /// [`SealbookClient::upload_file`].
    ///
    /// A failure part way through deletes the reservation rather than leaving a
    /// pending row for the sweep to find two days later.
    pub async fn upload_attachment(
        &mut self,
        data: &[u8],
    ) -> Result<UploadedAttachment, ClientError> {
        let plan = sealbook_core::attachment_plan(data.len() as u64)?;
        let mut source = data;
        match self.upload_file(&plan, &mut source, |_| {}).await {
            Ok(uploaded) => Ok(uploaded),
            Err(err) => {
                // The orphan sweep is the backstop if this also fails.
                let _ = self.delete_attachment(plan.attachment_id).await;
                Err(err)
            }
        }
    }

    /// Uploads the file `source` holds under `plan`, one chunk in memory at a
    /// time, and commits it.
    ///
    /// Calling it again with the same plan resumes: the server says which chunks
    /// it holds, and only the rest are sent. The source is read in full either
    /// way, since the content hash covers every chunk, so a resumed upload must
    /// be given the same bytes as before.
    ///
    /// A failure leaves the reservation in place for that resume, and nothing
    /// here deletes it. The caller cancels with [`SealbookClient::delete_attachment`],
    /// or by dropping the future between chunks and then doing the same.
    pub async fn upload_file<S: ChunkSource>(
        &mut self,
        plan: &sealbook_core::AttachmentPlan,
        source: &mut S,
        mut progress: impl FnMut(TransferProgress),
    ) -> Result<UploadedAttachment, ClientError> {
        let (server, collection_id, token) = self.attachment_target()?;
        let created = self
            .send_signed(&token, |challenge| {
                Ok(sealbook_core::attachment_create_request(
                    &self.core_state()?,
                    collection_id,
                    plan,
                    challenge,
                )?)
            })
            .await?;
        let committed = sealbook_core::attachment_create_resumed(plan, &text(&created.body))?;
        let upload_secret = sealbook_core::attachment_upload_secret(&text(&created.body))?;

        let meta = sealbook_core::attachment_meta_request(collection_id, plan.attachment_id);
        let held = sealbook_core::attachment_received_chunks(
            plan.attachment_id,
            plan.chunk_count,
            &text(&retried(|| self.send(&meta, Some(&token))).await?.body),
        )?;
        let held: std::collections::HashSet<u32> = held.into_iter().collect();

        let nonce_len = sealbook_core::attachment_limits().nonce_len as usize;
        let mut digests = Vec::with_capacity(plan.chunk_count as usize);
        let mut skipped = 0;
        for range in sealbook_core::attachment_ranges(plan) {
            let mut plaintext = if range.end > range.start {
                source.read(range.start, range.end).await?
            } else {
                Vec::new()
            };
            if plaintext.len() as u64 != range.end - range.start {
                return Err(ClientError::File(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the file changed size while it was being uploaded",
                )));
            }
            plaintext.resize(range.len as usize, 0);
            digests.push(sealbook_core::attachment_chunk_digest(&plaintext));
            if held.contains(&range.index) {
                skipped += 1;
            } else {
                let sealed = sealbook_core::seal_attachment_chunk(
                    &plan.key,
                    plan.attachment_id,
                    collection_id,
                    range.index,
                    plan.chunk_count,
                    &plaintext,
                )?;
                let (nonce, ciphertext) = sealed.split_at(nonce_len);
                let (nonce, url) = (
                    encode(nonce),
                    format!(
                        "{server}{}",
                        sealbook_core::attachment_chunk_path(
                            collection_id,
                            plan.attachment_id,
                            range.index
                        )
                    ),
                );
                retried(|| {
                    self.put_bytes(
                        &url,
                        &nonce,
                        upload_secret.as_deref(),
                        ciphertext.to_vec(),
                        &token,
                    )
                })
                .await?;
            }
            progress(TransferProgress {
                done: range.index + 1,
                total: plan.chunk_count,
                skipped,
            });
        }

        if !committed {
            let done = self
                .send_signed(&token, |challenge| {
                    Ok(sealbook_core::attachment_commit_request(
                        &self.core_state()?,
                        collection_id,
                        plan.attachment_id,
                        challenge,
                    )?)
                })
                .await?;
            sealbook_core::attachment_commit_accept(plan.attachment_id, &text(&done.body))?;
        }
        Ok(UploadedAttachment {
            attachment_id: plan.attachment_id,
            key_b64: plan.key.clone(),
            content_hash_b64: sealbook_core::attachment_content_hash(&digests)?,
            chunk_size: plan.chunk_size,
            chunk_count: plan.chunk_count,
            byte_size: plan.byte_size,
        })
    }

    /// Fetches and decrypts every chunk, verifying the result against the
    /// record's committed content hash before returning it.
    ///
    /// The file is assembled in memory: use [`SealbookClient::download_file`]
    /// for one that may be large.
    pub async fn download_attachment(
        &self,
        reference: &UploadedAttachment,
    ) -> Result<Vec<u8>, ClientError> {
        let mut out = Vec::new();
        self.download_file(
            reference,
            |bytes| {
                out.extend_from_slice(bytes);
                Ok(())
            },
            |_| {},
        )
        .await?;
        Ok(out)
    }

    /// Streams a file to `sink`, one chunk in memory at a time, and verifies it
    /// against the record's content hash once the last chunk is in.
    ///
    /// Every chunk is authentic when `sink` gets it, but only the whole is known
    /// to be the file: a chunk may be withheld or the file cut short. A caller
    /// that got `Err` discards what the sink was given, and keeps it only on
    /// `Ok`.
    pub async fn download_file(
        &self,
        reference: &UploadedAttachment,
        mut sink: impl FnMut(&[u8]) -> std::io::Result<()>,
        mut progress: impl FnMut(TransferProgress),
    ) -> Result<(), ClientError> {
        let mut digests = Vec::with_capacity(reference.chunk_count as usize);
        let mut decrypted = 0u64;
        for index in 0..reference.chunk_count {
            let (plaintext, digest) = self.fetch_chunk(reference, index).await?;
            digests.push(digest);
            decrypted += plaintext.len() as u64;
            sink(file_part(reference, index, &plaintext))?;
            progress(TransferProgress {
                done: index + 1,
                total: reference.chunk_count,
                skipped: 0,
            });
        }
        verify_download(reference, &digests, decrypted)
    }

    /// One chunk's bytes of the file, for a preview that needs only the start.
    ///
    /// The chunk is authentic: it was sealed for this attachment, in this place
    /// in it. It is not known to belong to a complete file, so it is never
    /// treated as one.
    pub async fn download_chunk(
        &self,
        reference: &UploadedAttachment,
        index: u32,
    ) -> Result<Vec<u8>, ClientError> {
        let (plaintext, _) = self.fetch_chunk(reference, index).await?;
        Ok(file_part(reference, index, &plaintext).to_vec())
    }

    /// One chunk fetched and opened, with its digest over the padded bytes.
    async fn fetch_chunk(
        &self,
        reference: &UploadedAttachment,
        index: u32,
    ) -> Result<(Vec<u8>, String), ClientError> {
        let sealed = self.download_sealed_chunk(reference, index).await?;
        let plaintext = self.open_sealed_chunk(reference, index, &sealed)?;
        let digest = sealbook_core::attachment_chunk_digest(&plaintext);
        Ok((plaintext, digest))
    }

    /// One chunk as the server holds it, for a host that keeps its own copy.
    pub async fn download_sealed_chunk(
        &self,
        reference: &UploadedAttachment,
        index: u32,
    ) -> Result<SealedChunk, ClientError> {
        let (server, collection_id, token) = self.attachment_target()?;
        let url = format!(
            "{server}{}",
            sealbook_core::attachment_chunk_path(collection_id, reference.attachment_id, index)
        );
        let (nonce, ciphertext) = retried(|| self.get_bytes(&url, &token)).await?;
        Ok(SealedChunk {
            nonce: sealbook_core::attachment_chunk_nonce(Some(nonce))?,
            ciphertext,
        })
    }

    /// Opens a chunk, padding included. A chunk that was sealed for another
    /// attachment, place or count, or altered anywhere, is refused.
    pub fn open_sealed_chunk(
        &self,
        reference: &UploadedAttachment,
        index: u32,
        sealed: &SealedChunk,
    ) -> Result<Vec<u8>, ClientError> {
        let (_, collection_id, _) = self.attachment_target()?;
        Ok(sealbook_core::open_attachment_chunk(
            &reference.key_b64,
            reference.attachment_id,
            collection_id,
            index,
            reference.chunk_count,
            &sealed.nonce,
            &sealed.ciphertext,
        )?)
    }

    /// What the account stores and may store.
    pub async fn attachment_usage(
        &self,
    ) -> Result<sealbook_protocol::AttachmentUsageResponse, ClientError> {
        let (_, collection_id, token) = self.attachment_target()?;
        let request = sealbook_core::attachment_usage_request(collection_id);
        let served = self.send(&request, Some(&token)).await?;
        Ok(sealbook_core::attachment_usage_accept(&text(&served.body))?)
    }

    /// The server's own record of an attachment, checked against the chunk count
    /// the caller's reference carries.
    pub async fn get_attachment_meta(
        &self,
        attachment_id: Uuid,
        chunk_count: u32,
    ) -> Result<sealbook_protocol::AttachmentMetaResponse, ClientError> {
        let (_, collection_id, token) = self.attachment_target()?;
        let request = sealbook_core::attachment_meta_request(collection_id, attachment_id);
        let served = self.send(&request, Some(&token)).await?;
        Ok(sealbook_core::attachment_meta_accept(
            attachment_id,
            chunk_count,
            &text(&served.body),
        )?)
    }

    pub async fn delete_attachment(&self, attachment_id: Uuid) -> Result<(), ClientError> {
        let (_, collection_id, token) = self.attachment_target()?;
        let challenge = self.attachment_challenge(&token).await?;
        let request = sealbook_core::attachment_delete_request(
            &self.core_state()?,
            collection_id,
            attachment_id,
            &challenge,
        )?;
        self.send(&request, Some(&token)).await?;
        Ok(())
    }

    /// [`SealbookClient::delete_attachment`] that waits out a rate limit, for a
    /// cancelled upload: a reservation left behind counts against the few an
    /// account may have open.
    pub async fn release_attachment(&self, attachment_id: Uuid) -> Result<(), ClientError> {
        let (_, collection_id, token) = self.attachment_target()?;
        self.send_signed(&token, |challenge| {
            Ok(sealbook_core::attachment_delete_request(
                &self.core_state()?,
                collection_id,
                attachment_id,
                challenge,
            )?)
        })
        .await?;
        Ok(())
    }

    /// Every attachment the server holds for this collection, paged through.
    ///
    /// The walk ends on a cursor it has already followed, so a server whose
    /// cursor does not advance cannot page this forever.
    pub async fn list_attachments(&self) -> Result<Vec<AttachmentRow>, ClientError> {
        let (_, collection_id, token) = self.attachment_target()?;
        let mut cursor = sealbook_core::sweep_start();
        let mut all = Vec::new();
        loop {
            let request = sealbook_core::sweep_request(collection_id, &cursor);
            let served = self.send(&request, Some(&token)).await?;
            let page = sealbook_core::sweep_page(&cursor, &text(&served.body))?;
            all.extend(page.rows);
            match page.next {
                Some(next) => cursor = next,
                None => break,
            }
        }
        Ok(all)
    }

    /// Deletes the attachments no record references any more.
    ///
    /// The server is content-blind and cannot know which attachments are still
    /// referenced, so the caller passes the ids its own decrypted records name.
    /// `now_secs` is the clock core does not have.
    pub async fn sweep_orphaned_attachments(
        &self,
        referenced: &[Uuid],
        now_secs: i64,
    ) -> Result<usize, ClientError> {
        let rows = self.list_attachments().await?;
        let mut removed = 0;
        for id in sealbook_core::sweep_orphans(&rows, referenced, now_secs) {
            // Leave it for the next sweep rather than failing the whole pass.
            if self.delete_attachment(id).await.is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// Checks a finished download: the digests of its padded chunks against the
/// record's content hash, then the length. Chunks are authentic one by one, so
/// only this says the whole is the file.
pub fn verify_download(
    reference: &UploadedAttachment,
    digests: &[String],
    decrypted_len: u64,
) -> Result<(), ClientError> {
    sealbook_core::attachment_verify(
        reference.attachment_id,
        &reference.content_hash_b64,
        digests,
    )?;
    // The digests cover the padded chunks, so the length is checked only after
    // they matched.
    sealbook_core::attachment_read_len(
        reference.attachment_id,
        reference.byte_size,
        decrypted_len,
    )?;
    Ok(())
}

/// A chunk's ciphertext and the nonce it was sealed with, as the server serves it.
#[derive(Debug, Clone)]
pub struct SealedChunk {
    pub nonce: String,
    pub ciphertext: Vec<u8>,
}

/// The bytes of the file in chunk `index`: the decrypted chunk without the
/// padding after the file's last byte.
pub fn file_part<'a>(reference: &UploadedAttachment, index: u32, chunk: &'a [u8]) -> &'a [u8] {
    let start = u64::from(index) * u64::from(reference.chunk_size);
    let wanted = reference.byte_size.saturating_sub(start);
    &chunk[..chunk
        .len()
        .min(usize::try_from(wanted).unwrap_or(usize::MAX))]
}

/// Tries `op` again after a pause when the failure is the network's or the
/// server's rate limit, which pass. Anything else is the caller's to handle.
async fn retried<T, Fut>(mut op: impl FnMut() -> Fut) -> Result<T, ClientError>
where
    Fut: std::future::Future<Output = Result<T, ClientError>>,
{
    let mut attempt = 0;
    loop {
        match op().await {
            Err(error) if attempt + 1 < attempts(&error) && passes(&error) => {
                let base = if rate_limited(&error) { 5 } else { 1 };
                let pause = (base << attempt.min(5)).min(30);
                tokio::time::sleep(std::time::Duration::from_secs(pause)).await;
                attempt += 1;
            }
            other => return other,
        }
    }
}

fn rate_limited(error: &ClientError) -> bool {
    matches!(error, ClientError::Status { status: 429, .. })
}

/// A rate limit gets enough tries to outlast the server's longest window, five
/// minutes. Giving up sooner would fail every file still queued behind it.
fn attempts(error: &ClientError) -> u32 {
    if rate_limited(error) {
        14
    } else {
        6
    }
}

fn passes(error: &ClientError) -> bool {
    match error {
        ClientError::Http(_) => true,
        // Waiting does not free a reservation: one has to be finished or
        // cancelled, and the queue that would do it is the one waiting.
        ClientError::Status {
            status: 429,
            message,
        } if message.contains("too many uploads") => false,
        ClientError::Status { status, .. } => matches!(status, 408 | 425 | 429 | 500..=504),
        _ => false,
    }
}

fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).into_owned()
}

fn encode(bytes: &[u8]) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(message: &str) -> ClientError {
        ClientError::Status {
            status: 429,
            message: message.into(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_rate_limit_is_waited_out_past_the_servers_window() {
        let started = tokio::time::Instant::now();
        let result = retried(|| async {
            if started.elapsed().as_secs() < 300 {
                Err(refused("rate limited"))
            } else {
                Ok(())
            }
        })
        .await;
        assert!(result.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_set_of_reservations_is_not_waited_on() {
        let started = tokio::time::Instant::now();
        let result: Result<(), _> =
            retried(|| async { Err(refused("too many uploads in progress")) }).await;
        assert!(result.is_err());
        assert_eq!(started.elapsed().as_secs(), 0);
    }
}
