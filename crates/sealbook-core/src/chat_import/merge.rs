//! Adding a later export of a conversation to what is already archived, and
//! cutting messages into parts.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::CoreImportedChat;
use crate::order::name_key;
use crate::{
    CoreChatMessage, CoreChatParticipant, CHAT_PART_MAX_MEDIA, CHAT_PART_MAX_MESSAGES,
    CHAT_PART_MAX_TRANSCRIPT_BYTES,
};

/// Length of `YYYY-MM-DDTHH:MM`. Some exports carry seconds and some do not.
const MINUTE: usize = 16;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatMerge {
    /// The archived participants, with anyone new added.
    pub participants: Vec<CoreChatParticipant>,
    /// What to append, numbered after the archived messages.
    pub messages: Vec<CoreChatMessage>,
    /// How many messages of the export were already there.
    pub already: u32,
}

fn minute(at: &str) -> &str {
    at.get(..MINUTE).unwrap_or(at)
}

fn same_person(a: &CoreChatParticipant, b: &CoreChatParticipant) -> bool {
    a.is_self && b.is_self
        || a.addresses.iter().any(|x| b.addresses.contains(x))
        || name_key(&a.name) == name_key(&b.name)
}

fn fingerprint(message: &CoreChatMessage) -> (String, Option<String>, String) {
    (
        minute(&message.at).to_string(),
        message.from.clone(),
        message.text.clone(),
    )
}

/// `last_part` is the archived conversation's newest messages, empty for a new
/// one. Everything before its last minute counts as archived.
pub fn chat_import_merge(
    existing: &[CoreChatParticipant],
    last_part: &[CoreChatMessage],
    incoming: CoreImportedChat,
) -> CoreChatMerge {
    let mut participants = existing.to_vec();
    let mut ids: HashMap<String, String> = HashMap::new();
    let mut next = participants.len();
    for person in incoming.participants {
        let found = participants[..existing.len()]
            .iter()
            .position(|p| same_person(p, &person));
        let id = match found {
            Some(at) => {
                // What was chosen while importing fills a gap, never replaces.
                if person.is_self && !participants.iter().any(|p| p.is_self) {
                    participants[at].is_self = true;
                }
                if participants[at].contact_id.is_none() {
                    participants[at].contact_id = person.contact_id.clone();
                }
                participants[at].id.clone()
            }
            None => {
                let id = loop {
                    next += 1;
                    let id = format!("p{next}");
                    if participants.iter().all(|p| p.id != id) {
                        break id;
                    }
                };
                participants.push(CoreChatParticipant {
                    id: id.clone(),
                    ..person.clone()
                });
                id
            }
        };
        ids.insert(person.id, id);
    }

    let newest = last_part
        .iter()
        .map(|m| minute(&m.at))
        .max()
        .unwrap_or_default();
    let mut boundary: HashMap<_, u32> = HashMap::new();
    for message in last_part.iter().filter(|m| minute(&m.at) == newest) {
        *boundary.entry(fingerprint(message)).or_default() += 1;
    }

    let mut seq = last_part.iter().map(|m| m.seq).max().unwrap_or(0);
    let mut seqs: HashMap<u64, u64> = HashMap::new();
    let mut merge = CoreChatMerge {
        participants,
        ..Default::default()
    };
    for mut message in incoming.messages {
        message.from = message.from.and_then(|from| ids.get(&from).cloned());
        let old = !last_part.is_empty()
            && match minute(&message.at).cmp(newest) {
                std::cmp::Ordering::Less => true,
                std::cmp::Ordering::Greater => false,
                std::cmp::Ordering::Equal => match boundary.get_mut(&fingerprint(&message)) {
                    Some(left) if *left > 0 => {
                        *left -= 1;
                        true
                    }
                    _ => false,
                },
            };
        if old {
            merge.already += 1;
            continue;
        }
        seq += 1;
        seqs.insert(message.seq, seq);
        message.seq = seq;
        message.reply_to = message.reply_to.and_then(|r| seqs.get(&r).copied());
        merge.messages.push(message);
    }
    merge
}

/// How many messages go in each part, in order.
pub fn chat_split_parts(messages: &[CoreChatMessage]) -> Vec<u32> {
    // Room for the transcript's wrapper and the ids that replace file names.
    let room = CHAT_PART_MAX_TRANSCRIPT_BYTES as usize - 64 * 1024;
    let mut sizes = Vec::new();
    let (mut count, mut bytes, mut media) = (0u32, 0usize, 0usize);
    for message in messages {
        let size = serde_json::to_string(message).map_or(0, |text| text.len() + 1)
            + message.media.len() * 40;
        let full = count >= CHAT_PART_MAX_MESSAGES
            || bytes + size > room
            || media + message.media.len() > CHAT_PART_MAX_MEDIA as usize;
        if full && count > 0 {
            sizes.push(count);
            (count, bytes, media) = (0, 0, 0);
        }
        count += 1;
        bytes += size;
        media += message.media.len();
    }
    if count > 0 {
        sizes.push(count);
    }
    sizes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat_import::whatsapp_parse;

    fn parsed(text: &str) -> CoreImportedChat {
        whatsapp_parse(text, "WhatsApp Chat with Anna.txt", true)
            .unwrap()
            .chats
            .remove(0)
    }

    #[test]
    fn a_longer_export_adds_only_what_is_new() {
        let first = "13/01/2024, 10:00 - Anna: a\n13/01/2024, 10:01 - Anna: ok\n";
        let new = chat_import_merge(&[], &[], parsed(first));
        assert_eq!((new.messages.len(), new.already), (2, 0));

        let longer = format!("{first}13/01/2024, 10:01 - Anna: ok\n13/01/2024, 10:02 - Bo: hi\n");
        let merge = chat_import_merge(&new.participants, &new.messages, parsed(&longer));
        assert_eq!(merge.already, 2);
        let added: Vec<_> = merge
            .messages
            .iter()
            .map(|m| (m.seq, m.text.as_str(), m.from.as_deref()))
            .collect();
        assert_eq!(added, [(3, "ok", Some("p1")), (4, "hi", Some("p2"))]);
        assert_eq!(merge.participants.len(), 2);
    }

    #[test]
    fn a_choice_made_on_reimport_fills_only_what_was_empty() {
        let text = "13/01/2024, 10:00 - Anna: a\n13/01/2024, 10:01 - Bo: b\n";
        let mut first = chat_import_merge(&[], &[], parsed(text));
        first.participants[1].contact_id = Some("kept".into());

        let mut again = parsed(text);
        again.participants[0].is_self = true;
        again.participants[0].contact_id = Some("anna".into());
        again.participants[1].contact_id = Some("other".into());
        let merge = chat_import_merge(&first.participants, &first.messages, again);
        assert!(merge.participants[0].is_self);
        assert_eq!(merge.participants[0].contact_id.as_deref(), Some("anna"));
        assert_eq!(merge.participants[1].contact_id.as_deref(), Some("kept"));
    }

    #[test]
    fn parts_close_at_each_limit() {
        let message = CoreChatMessage::default();
        let many = vec![message.clone(); CHAT_PART_MAX_MESSAGES as usize + 1];
        assert_eq!(chat_split_parts(&many), [CHAT_PART_MAX_MESSAGES, 1]);
        let pictured = CoreChatMessage {
            media: vec!["a".into(); 150],
            ..Default::default()
        };
        assert_eq!(chat_split_parts(&vec![pictured; 5]), [2, 2, 1]);
        let long = CoreChatMessage {
            text: "x".repeat(60_000),
            ..Default::default()
        };
        assert!(chat_split_parts(&vec![long; 100]).len() > 1);
        assert!(chat_split_parts(&[]).is_empty());
    }
}
