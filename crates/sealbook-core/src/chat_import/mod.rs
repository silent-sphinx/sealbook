//! Reads chat exports from other apps into conversations and messages.
//!
//! Every parser returns the same shape. A message's `media` holds what the
//! export called each file, a name inside a zip or a path beside it; the host
//! uploads the bytes and swaps each name for its attachment id.

mod csv;
mod instagram;
mod instagram_html;
mod loose;
pub(crate) mod merge;
mod sms_backup;
mod stamp;
mod telegram;
mod whatsapp;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::{CoreChatMessage, CoreChatParticipant, CoreError};

pub use self::csv::{chat_csv_headers, chat_csv_parse, CoreChatCsvMapping};
pub use instagram::{instagram_parse, CoreInstagramThread};
pub use merge::{chat_import_merge, chat_split_parts, CoreChatMerge};
pub use sms_backup::{sms_conversations, CoreSmsMedia, CoreSmsMessage, SmsReader};
pub use telegram::telegram_parse;
pub use whatsapp::{whatsapp_parse, whatsapp_title};

/// The largest text export read whole. SMS backups are streamed instead.
pub const CHAT_IMPORT_MAX_BYTES: usize = 256 * 1024 * 1024;
pub const CHAT_IMPORT_MAX_MESSAGES: usize = 1_000_000;
pub const CHAT_IMPORT_MAX_TEXT_BYTES: usize = 64 * 1024;
pub const CHAT_IMPORT_MAX_PARTICIPANTS: usize = 1_000;
const CUT_MARKER: &str = " [cut]";

pub const FORMAT_WHATSAPP: &str = "whatsapp";
pub const FORMAT_TELEGRAM: &str = "telegram";
pub const FORMAT_INSTAGRAM: &str = "instagram";
pub const FORMAT_SMS_BACKUP: &str = "sms-backup";
pub const FORMAT_CSV: &str = "csv";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreImportedChat {
    pub title: String,
    pub format: String,
    /// The thread's identity in the app it came from.
    pub key: String,
    pub participants: Vec<CoreChatParticipant>,
    /// In time order, numbered from 1.
    pub messages: Vec<CoreChatMessage>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatImport {
    pub chats: Vec<CoreImportedChat>,
    /// Entries that could not be read.
    pub skipped: u32,
    /// True when no date in the file says whether the day or the month comes
    /// first, so the user should be asked.
    pub date_order_ambiguous: bool,
}

/// Collects one conversation, keeping every cap in one place.
pub(crate) struct Builder {
    chat: CoreImportedChat,
    ids: HashMap<String, String>,
}

impl Builder {
    pub(crate) fn new(format: &str, key: &str, title: &str) -> Self {
        Self {
            chat: CoreImportedChat {
                title: title.to_string(),
                format: format.to_string(),
                key: key.to_string(),
                participants: Vec::new(),
                messages: Vec::new(),
            },
            ids: HashMap::new(),
        }
    }

    /// The id of the participant `identity` names, added on first sight.
    /// `None` once the conversation is full.
    pub(crate) fn participant(
        &mut self,
        identity: &str,
        name: &str,
        addresses: &[&str],
        is_self: bool,
    ) -> Option<String> {
        if let Some(id) = self.ids.get(identity) {
            return Some(id.clone());
        }
        if self.chat.participants.len() >= CHAT_IMPORT_MAX_PARTICIPANTS {
            return None;
        }
        let id = format!("p{}", self.chat.participants.len() + 1);
        self.chat.participants.push(CoreChatParticipant {
            alias: None,
            id: id.clone(),
            name: name.to_string(),
            addresses: addresses.iter().map(|a| a.to_string()).collect(),
            contact_id: None,
            is_self,
            same_as: None,
            extra: None,
        });
        self.ids.insert(identity.to_string(), id.clone());
        Some(id)
    }

    pub(crate) fn push(&mut self, mut message: CoreChatMessage) -> Result<(), CoreError> {
        if self.chat.messages.len() >= CHAT_IMPORT_MAX_MESSAGES {
            return Err(too_many());
        }
        cut(&mut message.text);
        message.seq = self.chat.messages.len() as u64 + 1;
        self.chat.messages.push(message);
        Ok(())
    }

    /// For a source that says what the conversation is after its messages.
    pub(crate) fn name(&mut self, key: &str, title: &str) {
        self.chat.key = key.to_string();
        self.chat.title = title.to_string();
    }

    pub(crate) fn mark_self(&mut self, identity: &str) {
        let id = self.ids.get(identity);
        for person in &mut self.chat.participants {
            person.is_self |= Some(&person.id) == id;
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.chat.messages.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.chat.messages.is_empty()
    }

    pub(crate) fn participant_names(&self) -> Vec<&str> {
        self.chat
            .participants
            .iter()
            .map(|p| p.name.as_str())
            .collect()
    }

    /// Orders the messages by time and renumbers them, for a source that does
    /// not keep them in order.
    pub(crate) fn sorted(mut self) -> Self {
        self.chat.messages.sort_by(|a, b| a.at.cmp(&b.at));
        let renumbered: HashMap<u64, u64> = self
            .chat
            .messages
            .iter()
            .enumerate()
            .map(|(index, m)| (m.seq, index as u64 + 1))
            .collect();
        for message in &mut self.chat.messages {
            message.seq = renumbered[&message.seq];
            message.reply_to = message.reply_to.and_then(|r| renumbered.get(&r).copied());
        }
        self
    }

    pub(crate) fn build(self) -> CoreImportedChat {
        self.chat
    }
}

fn too_many() -> CoreError {
    CoreError::malformed("the export has too many messages")
}

fn cut(text: &mut String) {
    if text.len() <= CHAT_IMPORT_MAX_TEXT_BYTES {
        return;
    }
    let mut end = CHAT_IMPORT_MAX_TEXT_BYTES - CUT_MARKER.len();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push_str(CUT_MARKER);
}

pub(crate) fn check_size(text: &str, limit: usize) -> Result<(), CoreError> {
    if text.len() > limit {
        return Err(CoreError::malformed("the export is too large"));
    }
    Ok(())
}

/// Whether an export named a sender by their number.
pub(crate) fn looks_like_phone(name: &str) -> bool {
    name.chars().filter(char::is_ascii_digit).count() >= 6
        && name
            .chars()
            .all(|c| c.is_ascii_digit() || " +-().\u{a0}\u{202f}".contains(c))
}

#[cfg(feature = "uniffi")]
pub mod ffi {
    use std::sync::{Arc, Mutex, PoisonError};

    use super::*;

    #[uniffi::export(name = "whatsapp_parse")]
    pub fn whatsapp_parse(
        text: String,
        file_name: String,
        day_first: bool,
    ) -> Result<CoreChatImport, CoreError> {
        super::whatsapp_parse(&text, &file_name, day_first)
    }

    #[uniffi::export(name = "telegram_parse")]
    pub fn telegram_parse(json: String) -> Result<CoreChatImport, CoreError> {
        super::telegram_parse(&json)
    }

    #[uniffi::export(name = "instagram_parse")]
    pub fn instagram_parse(
        threads: Vec<CoreInstagramThread>,
        profile: Option<String>,
    ) -> Result<CoreChatImport, CoreError> {
        super::instagram_parse(&threads, profile.as_deref())
    }

    #[uniffi::export(name = "chat_csv_headers")]
    pub fn chat_csv_headers(text: String) -> CoreChatCsvMapping {
        super::chat_csv_headers(&text)
    }

    #[uniffi::export(name = "chat_csv_parse")]
    pub fn chat_csv_parse(
        text: String,
        mapping: CoreChatCsvMapping,
        title: String,
        day_first: bool,
    ) -> Result<CoreChatImport, CoreError> {
        super::chat_csv_parse(&text, &mapping, &title, day_first)
    }

    #[uniffi::export(name = "sms_conversations")]
    pub fn sms_conversations(messages: Vec<CoreSmsMessage>) -> Result<CoreChatImport, CoreError> {
        super::sms_conversations(&messages)
    }

    #[uniffi::export(name = "chat_import_merge")]
    pub fn chat_import_merge(
        existing: Vec<CoreChatParticipant>,
        archived: Vec<CoreChatMessage>,
        incoming: CoreImportedChat,
    ) -> CoreChatMerge {
        super::chat_import_merge(&existing, &archived, incoming)
    }

    #[uniffi::export(name = "chat_split_parts")]
    pub fn chat_split_parts(messages: Vec<CoreChatMessage>) -> Vec<u32> {
        super::chat_split_parts(&messages)
    }

    /// [`SmsReader`] for a host that feeds it a file a chunk at a time.
    #[derive(uniffi::Object)]
    pub struct SmsBackupReader(Mutex<SmsReader>);

    #[uniffi::export]
    impl SmsBackupReader {
        #[uniffi::constructor]
        pub fn new() -> Arc<Self> {
            Arc::new(Self(Mutex::new(SmsReader::new())))
        }

        pub fn feed(&self, chunk: Vec<u8>) -> Result<Vec<CoreSmsMessage>, CoreError> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .feed(&chunk)
        }

        pub fn finish(&self) -> Result<(), CoreError> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .finish()
        }
    }
}
