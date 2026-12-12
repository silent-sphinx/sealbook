//! The XML of SMS Backup & Restore, read a chunk at a time.
//!
//! A backup with pictures can be gigabytes, so the reader keeps only the tag it
//! is in the middle of and hands each message over as it closes. It scans tags
//! itself: the app writes an emoji as two surrogate character references, which
//! an XML parser rejects, and the format needs nothing but start tags, their
//! attributes and two end tags.

use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};

use super::{Builder, CoreChatImport, FORMAT_SMS_BACKUP};
use crate::bookmark_file::rfc3339_from_epoch;
use crate::{CoreChatMessage, CoreChatMessageKind, CoreError};

/// One tag, which for an MMS part holds a whole file in base64.
const MAX_TAG_BYTES: usize = 96 * 1024 * 1024;
const MAX_COMMENT_BYTES: usize = 1024 * 1024;
const MAX_PARTS: usize = 100;
/// Every file of one message, which is handed over whole.
const MAX_MESSAGE_MEDIA_BYTES: usize = 2 * MAX_TAG_BYTES;
const MAX_ADDRESSES: usize = 1_000;
const SELF_NAME: &str = "Me";
const MMS_FROM: &str = "137";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreSmsMedia {
    /// Unique within the backup, and what the message's `media` holds.
    pub name: String,
    pub mime_type: String,
    /// Left empty by the host once it has stored the bytes.
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreSmsMessage {
    /// Everyone in the thread but the owner of the phone.
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_name: Option<String>,
    /// `None` for a message the owner sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    pub at: String,
    pub text: String,
    #[serde(default)]
    pub media: Vec<CoreSmsMedia>,
}

#[derive(Default)]
struct Mms {
    message: CoreSmsMessage,
    sent: bool,
    from: Option<String>,
}

#[derive(Default)]
pub struct SmsReader {
    buffer: Vec<u8>,
    /// How far into the open tag has been scanned, and the quote it is inside.
    scanned: usize,
    quote: Option<u8>,
    mms: Option<Mms>,
    parts: usize,
    seen_root: bool,
    closed_root: bool,
}

fn broken(detail: &str) -> CoreError {
    CoreError::malformed(format!("this SMS backup cannot be read: {detail}"))
}

/// Character references and the five named entities. A surrogate pair written
/// as two references is joined.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut high: Option<u32> = None;
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        if start > 0 {
            out.push_str(&rest[..start]);
            high = None;
        }
        rest = &rest[start..];
        let end = rest.bytes().take(12).position(|b| b == b';');
        let code = end.and_then(|end| match &rest[1..end] {
            "amp" => Some(u32::from('&')),
            "lt" => Some(u32::from('<')),
            "gt" => Some(u32::from('>')),
            "quot" => Some(u32::from('"')),
            "apos" => Some(u32::from('\'')),
            name => match name.strip_prefix("#x") {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => name.strip_prefix('#').and_then(|d| d.parse().ok()),
            },
        });
        let (Some(end), Some(code)) = (end, code) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        rest = &rest[end + 1..];
        match (high.take(), code) {
            (_, 0xD800..=0xDBFF) => high = Some(code),
            (Some(first), 0xDC00..=0xDFFF) => {
                let joined = 0x10000 + ((first - 0xD800) << 10) + (code - 0xDC00);
                out.extend(char::from_u32(joined));
            }
            _ => out.extend(char::from_u32(code)),
        }
    }
    out.push_str(rest);
    out
}

/// A tag's name and its attributes, still escaped.
fn parts_of(tag: &str) -> (&str, HashMap<&str, &str>) {
    let name_end = tag
        .find(|c: char| c.is_whitespace() || c == '/')
        .filter(|end| *end > 0)
        .unwrap_or(tag.len());
    let (name, mut rest) = tag.split_at(name_end);
    let mut attributes = HashMap::new();
    while let Some((key, after)) = rest.split_once('=') {
        let after = after.trim_start();
        let Some(quote) = after.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
            break;
        };
        let Some((value, next)) = after[1..].split_once(quote) else {
            break;
        };
        attributes.insert(key.trim(), value);
        rest = next;
    }
    (name, attributes)
}

/// An attribute's value, with the app's `null` read as absent.
fn value(attributes: &HashMap<&str, &str>, key: &str) -> Option<String> {
    attributes
        .get(key)
        .filter(|raw| !raw.is_empty() && **raw != "null")
        .map(|raw| unescape(raw))
}

fn tidy(address: &str) -> String {
    let compact: String = address
        .chars()
        .filter(|c| !c.is_whitespace() && !"-()".contains(*c))
        .collect();
    // An email or a sender name such as "BANK" is kept as written.
    if super::looks_like_phone(address) {
        compact
    } else {
        address.trim().to_string()
    }
}

fn addresses_of(joined: &str) -> Vec<String> {
    let mut list: Vec<String> = joined
        .split('~')
        .map(tidy)
        .filter(|a| !a.is_empty())
        .take(MAX_ADDRESSES)
        .collect();
    list.sort();
    list.dedup();
    list
}

fn when(attributes: &HashMap<&str, &str>) -> Option<String> {
    let millis: i64 = attributes.get("date")?.parse().ok()?;
    rfc3339_from_epoch(millis / 1000)
}

fn contact_name(attributes: &HashMap<&str, &str>) -> Option<String> {
    value(attributes, "contact_name").filter(|name| name != "(Unknown)")
}

impl SmsReader {
    pub fn new() -> Self {
        Self::default()
    }

    /// The messages that closed inside this chunk.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<CoreSmsMessage>, CoreError> {
        self.buffer.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut start = 0;
        loop {
            let Some(open) = self.buffer[start..].iter().position(|b| *b == b'<') else {
                start = self.buffer.len();
                break;
            };
            start += open;
            let tag = &self.buffer[start..];
            if tag.len() < 4 {
                break;
            }
            if tag.starts_with(b"<!--") {
                let Some(end) = tag.windows(3).position(|w| w == b"-->") else {
                    if tag.len() > MAX_COMMENT_BYTES {
                        return Err(broken("a comment is too long"));
                    }
                    break;
                };
                start += end + 3;
                continue;
            }
            // A DOCTYPE could define entities, and the app writes none.
            if tag.starts_with(b"<!") {
                return Err(broken("it declares a document type"));
            }
            let mut at = self.scanned.max(1);
            let mut end = None;
            while at < tag.len() {
                match (self.quote, tag[at]) {
                    (Some(quote), byte) if byte == quote => self.quote = None,
                    (Some(_), _) => {}
                    (None, byte @ (b'"' | b'\'')) => self.quote = Some(byte),
                    (None, b'>') => {
                        end = Some(at);
                        break;
                    }
                    (None, _) => {}
                }
                at += 1;
            }
            let Some(end) = end else {
                self.scanned = at;
                if tag.len() > MAX_TAG_BYTES {
                    return Err(broken("one entry is too large"));
                }
                break;
            };
            self.scanned = 0;
            let text = std::str::from_utf8(&self.buffer[start + 1..start + end])
                .map_err(|_| broken("it is not UTF-8"))?
                .to_string();
            start += end + 1;
            self.tag(&text, &mut out)?;
        }
        self.buffer.drain(..start);
        Ok(out)
    }

    fn tag(&mut self, text: &str, out: &mut Vec<CoreSmsMessage>) -> Result<(), CoreError> {
        if text.starts_with('?') {
            return Ok(());
        }
        let (name, attributes) = parts_of(text);
        if !self.seen_root {
            if name != "smses" {
                return Err(broken("it is not a message backup"));
            }
            self.seen_root = true;
            return Ok(());
        }
        match name {
            "/smses" => self.closed_root = true,
            "sms" => {
                // Type 1 is received, 3 is a draft, and the rest were sent.
                let kind = attributes.get("type").copied().unwrap_or_default();
                let addresses = addresses_of(&value(&attributes, "address").unwrap_or_default());
                let Some(at) = when(&attributes).filter(|_| kind != "3") else {
                    return Ok(());
                };
                let mut text = value(&attributes, "body").unwrap_or_default();
                super::cut(&mut text);
                out.push(CoreSmsMessage {
                    sender: (kind == "1").then(|| addresses.first().cloned()).flatten(),
                    contact_name: contact_name(&attributes),
                    addresses,
                    at,
                    text,
                    media: Vec::new(),
                });
            }
            "mms" => {
                let mms = when(&attributes).map(|at| Mms {
                    sent: attributes.get("msg_box").copied() != Some("1"),
                    from: None,
                    message: CoreSmsMessage {
                        addresses: addresses_of(&value(&attributes, "address").unwrap_or_default()),
                        contact_name: contact_name(&attributes),
                        at,
                        ..Default::default()
                    },
                });
                self.mms = mms.filter(|_| !text.ends_with('/'));
            }
            "part" => self.part(&attributes),
            "addr" => {
                if let Some(mms) = &mut self.mms {
                    if attributes.get("type").copied() == Some(MMS_FROM) {
                        mms.from = value(&attributes, "address").map(|a| tidy(&a));
                    }
                }
            }
            "/mms" => {
                if let Some(mut mms) = self.mms.take() {
                    if !mms.sent {
                        mms.message.sender =
                            mms.from.or_else(|| mms.message.addresses.first().cloned());
                    }
                    super::cut(&mut mms.message.text);
                    out.push(mms.message);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn part(&mut self, attributes: &HashMap<&str, &str>) {
        let Some(mms) = &mut self.mms else { return };
        let mime = value(attributes, "ct").unwrap_or_else(|| "application/octet-stream".into());
        if mime == "application/smil" {
            return;
        }
        if mime == "text/plain" {
            if let Some(text) = value(attributes, "text") {
                if mms.message.text.len() < super::CHAT_IMPORT_MAX_TEXT_BYTES {
                    if !mms.message.text.is_empty() {
                        mms.message.text.push('\n');
                    }
                    mms.message.text.push_str(&text);
                }
                return;
            }
        }
        if mms.message.media.len() >= MAX_PARTS {
            return;
        }
        let data = attributes.get("data").and_then(|data| {
            let compact: String = unescape(data)
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            STANDARD.decode(compact).ok()
        });
        let Some(data) = data else { return };
        let held: usize = mms.message.media.iter().map(|m| m.data.len()).sum();
        if held + data.len() > MAX_MESSAGE_MEDIA_BYTES {
            return;
        }
        self.parts += 1;
        let called = value(attributes, "cl")
            .or_else(|| value(attributes, "name"))
            .unwrap_or_else(|| "part".into());
        mms.message.media.push(CoreSmsMedia {
            name: format!("{}-{called}", self.parts),
            mime_type: mime,
            data,
        });
    }

    /// Errors when the file stopped part way.
    pub fn finish(&self) -> Result<(), CoreError> {
        if self.closed_root {
            Ok(())
        } else {
            Err(broken("it is cut short"))
        }
    }
}

/// Groups messages into one conversation per set of addresses. A backup is not
/// in time order, so the host collects every message first.
pub fn sms_conversations(messages: &[CoreSmsMessage]) -> Result<CoreChatImport, CoreError> {
    if messages.len() > super::CHAT_IMPORT_MAX_MESSAGES {
        return Err(broken("it has too many messages"));
    }
    let mut names: HashMap<&str, &str> = HashMap::new();
    for message in messages {
        if let ([address], Some(name)) = (&message.addresses[..], &message.contact_name) {
            names.insert(address, name);
        }
    }
    let name_of = |address: &str| names.get(address).copied().unwrap_or(address).to_string();

    let mut chats: Vec<Builder> = Vec::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    for message in messages {
        let key = message.addresses.join(",");
        let index = *by_key.entry(key.clone()).or_insert_with(|| {
            let title: Vec<String> = message.addresses.iter().map(|a| name_of(a)).collect();
            let mut chat = Builder::new(FORMAT_SMS_BACKUP, &key, &title.join(", "));
            for address in &message.addresses {
                chat.participant(address, &name_of(address), &[address], false);
            }
            chats.push(chat);
            chats.len() - 1
        });
        let chat = &mut chats[index];
        let from = match &message.sender {
            Some(sender) => chat.participant(sender, &name_of(sender), &[sender], false),
            None => chat.participant("\0self", SELF_NAME, &[], true),
        };
        let media: Vec<String> = message.media.iter().map(|m| m.name.clone()).collect();
        chat.push(CoreChatMessage {
            at: message.at.clone(),
            from,
            kind: if media.is_empty() {
                CoreChatMessageKind::Text
            } else {
                CoreChatMessageKind::Media
            },
            text: message.text.clone(),
            media,
            ..Default::default()
        })?;
    }
    Ok(CoreChatImport {
        chats: chats.into_iter().map(|c| c.sorted().build()).collect(),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BACKUP: &str = r#"<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<!--File Created By SMS Backup & Restore-->
<smses count="3">
  <sms address="+44 7700 900123" date="60000" type="2" body="a &gt; b &#55357;&#56832;" contact_name="Anna" />
  <sms address="+447700900123" date="0" type="1" body="x > y&#10;z" contact_name="Anna" />
  <mms date="120000" msg_box="1" address="+447700900123~+447700900999" contact_name="(Unknown)">
    <parts>
      <part ct="application/smil" text="&lt;smil/&gt;" />
      <part ct="text/plain" text="look" />
      <part ct="image/jpeg" cl="a.jpg" data="aGVsbG8=" />
    </parts>
    <addrs><addr address="+447700900999" type="137" /></addrs>
  </mms>
</smses>"#;

    #[test]
    fn reads_a_backup_fed_in_small_chunks() {
        let mut reader = SmsReader::new();
        let mut messages = Vec::new();
        for chunk in BACKUP.as_bytes().chunks(7) {
            messages.extend(reader.feed(chunk).unwrap());
        }
        reader.finish().unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].text, "a > b \u{1F600}");
        assert_eq!(messages[0].sender, None);
        assert_eq!(messages[1].text, "x > y\nz");
        assert_eq!(messages[2].sender.as_deref(), Some("+447700900999"));
        assert_eq!(messages[2].media[0].data, b"hello");
        assert_eq!(messages[2].text, "look");

        let import = sms_conversations(&messages).unwrap();
        assert_eq!(import.chats.len(), 2);
        let anna = &import.chats[0];
        assert_eq!(anna.title, "Anna");
        assert!(anna.messages[0].text.starts_with("x > y"));
        assert_eq!(import.chats[1].title, "Anna, +447700900999");
    }

    #[test]
    fn refuses_a_document_type_a_cut_file_and_other_xml() {
        let doctype = br#"<!DOCTYPE smses [<!ENTITY a "b">]><smses></smses>"#;
        assert!(SmsReader::new().feed(doctype).is_err());
        assert!(SmsReader::new().feed(b"<html></html>").is_err());
        let mut cut = SmsReader::new();
        cut.feed(&BACKUP.as_bytes()[..200]).unwrap();
        assert!(cut.finish().is_err());
    }

    #[test]
    fn an_endless_comment_is_refused_and_a_long_message_is_cut() {
        let mut reader = SmsReader::new();
        reader.feed(b"<smses><!--").unwrap();
        let block = vec![b' '; MAX_COMMENT_BYTES];
        assert!((0..3).any(|_| reader.feed(&block).is_err()));

        let body = "a".repeat(super::super::CHAT_IMPORT_MAX_TEXT_BYTES * 2);
        let sms = format!(r#"<smses><sms address="1" date="0" type="1" body="{body}" />"#);
        let messages = SmsReader::new().feed(sms.as_bytes()).unwrap();
        assert!(messages[0].text.len() <= super::super::CHAT_IMPORT_MAX_TEXT_BYTES);
    }
}
