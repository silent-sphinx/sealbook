//! Adding a later export of a conversation to what is already archived, and
//! cutting messages into parts.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::CoreImportedChat;
use crate::order::name_key;
use crate::{
    chat_thread_order, CoreChatMessage, CoreChatMessageKind, CoreChatParticipant,
    CHAT_PART_MAX_MEDIA, CHAT_PART_MAX_MESSAGES, CHAT_PART_MAX_TRANSCRIPT_BYTES,
};

/// Length of `YYYY-MM-DDTHH:MM`. Some exports carry seconds and some do not.
const MINUTE: usize = 16;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatMerge {
    /// The archived participants, with anyone new added.
    pub participants: Vec<CoreChatParticipant>,
    /// What to append, numbered after the archived messages. One with
    /// `replaces` set updates an archived message rather than adding one.
    pub messages: Vec<CoreChatMessage>,
    /// How many messages of the export were already there.
    pub already: u32,
}

pub(crate) fn minute(at: &str) -> &str {
    at.get(..MINUTE).unwrap_or(at)
}

pub(crate) fn same_person(a: &CoreChatParticipant, b: &CoreChatParticipant) -> bool {
    a.is_self && b.is_self
        || a.addresses.iter().any(|x| b.addresses.contains(x))
        || name_key(&a.name) == name_key(&b.name)
}

/// The text to compare. An export without media puts a placeholder where one
/// with media names the file, so neither counts.
pub(crate) fn body(message: &CoreChatMessage) -> &str {
    if message.kind != CoreChatMessageKind::Media {
        return &message.text;
    }
    let (first, rest) = message.text.split_once('\n').unwrap_or((&message.text, ""));
    if first == "<Media omitted>" || first.ends_with(" omitted") {
        rest
    } else {
        &message.text
    }
}

/// Which archived person each incoming one is, by position in the two lists.
fn match_people(
    existing: &[CoreChatParticipant],
    archived: &[CoreChatMessage],
    incoming: &CoreImportedChat,
) -> Vec<Option<usize>> {
    let mut found: Vec<Option<usize>> = incoming
        .participants
        .iter()
        .map(|person| existing.iter().position(|p| same_person(p, person)))
        .collect();

    // A contact renamed in the source app still said the same things.
    let mut said: HashMap<(&str, &str), &str> = HashMap::new();
    for message in archived {
        if let Some(from) = message.from.as_deref() {
            if !body(message).is_empty() {
                said.insert((minute(&message.at), body(message)), from);
            }
        }
    }
    // With several unknown, one chance match is not enough to tell them apart.
    let needed = if found.iter().filter(|each| each.is_none()).count() == 1 {
        1
    } else {
        2
    };
    for (index, person) in incoming.participants.iter().enumerate() {
        if found[index].is_some() {
            continue;
        }
        let mut votes: HashMap<&str, u32> = HashMap::new();
        for message in &incoming.messages {
            if message.from.as_deref() == Some(person.id.as_str()) {
                if let Some(from) = said.get(&(minute(&message.at), body(message))) {
                    *votes.entry(from).or_default() += 1;
                }
            }
        }
        let total: u32 = votes.values().sum();
        found[index] = votes
            .into_iter()
            .find(|(_, count)| *count >= needed && *count * 2 > total)
            .and_then(|(id, _)| existing.iter().position(|p| p.id == id))
            .filter(|at| !found.contains(&Some(*at)));
    }

    // In a chat between two, whoever is left over on each side is the same one.
    if existing.len() == 2 && incoming.participants.len() == 2 {
        if let Some(unknown) = found.iter().position(Option::is_none) {
            if let Some(Some(known)) = found.iter().find(|each| each.is_some()) {
                found[unknown] = Some(1 - known);
            }
        }
    }
    found
}

/// How closely a message has to match an archived one to be it, tried in this
/// order so that a copy that changed cannot take another's partner.
#[derive(Clone, Copy, PartialEq)]
enum Match {
    Same,
    Changed,
    /// Deleted here, which leaves nothing but the time and sender to go by.
    Removed,
}

/// What to do with one message of the export.
#[derive(Clone, Copy)]
enum Fate {
    New,
    Known(usize),
    Replaces(usize),
}

/// Pairs each incoming message with the archived one it is another copy of.
fn pair(archived: &[CoreChatMessage], incoming: &[CoreChatMessage]) -> Vec<Fate> {
    let mut by_time: HashMap<(&str, Option<&str>), Vec<usize>> = HashMap::new();
    for (index, message) in archived.iter().enumerate() {
        by_time
            .entry((minute(&message.at), message.from.as_deref()))
            .or_default()
            .push(index);
    }
    let mut taken: HashSet<usize> = HashSet::new();
    let mut fates = vec![Fate::New; incoming.len()];
    for step in [Match::Same, Match::Changed, Match::Removed] {
        for (message, fate) in incoming.iter().zip(&mut fates) {
            if !matches!(fate, Fate::New) {
                continue;
            }
            let Some(candidates) = by_time.get(&(minute(&message.at), message.from.as_deref()))
            else {
                continue;
            };
            let found = candidates
                .iter()
                .copied()
                .filter(|index| !taken.contains(index))
                .find(|&index| {
                    let old = &archived[index];
                    match step {
                        Match::Removed => old.removed,
                        _ if old.removed => false,
                        Match::Same => body(old) == body(message),
                        Match::Changed => {
                            message.edited
                                || old.edited
                                || message.kind == CoreChatMessageKind::Deleted
                                || old.kind == CoreChatMessageKind::Deleted
                        }
                    }
                });
            let Some(index) = found else { continue };
            taken.insert(index);
            let old = &archived[index];
            let better = match step {
                Match::Same => old.media.is_empty() && !message.media.is_empty(),
                // The archive keeps what was said when the source later
                // deletes it, and an older export cannot undo an edit.
                Match::Changed => {
                    message.kind != CoreChatMessageKind::Deleted
                        && (message.edited || old.kind == CoreChatMessageKind::Deleted)
                }
                Match::Removed => false,
            };
            *fate = if better {
                Fate::Replaces(index)
            } else {
                Fate::Known(index)
            };
        }
    }
    fates
}

/// `archived` is every stored message of the conversation, empty for a new one.
/// A later export adds what is missing, wherever in time it falls.
pub fn chat_import_merge(
    existing: &[CoreChatParticipant],
    archived: &[CoreChatMessage],
    mut incoming: CoreImportedChat,
) -> CoreChatMerge {
    let mut seq = archived.iter().map(|m| m.seq).max().unwrap_or(0);
    let archived = chat_thread_order(archived.to_vec());
    let found = match_people(existing, &archived, &incoming);

    let mut participants = existing.to_vec();
    let mut ids: HashMap<String, String> = HashMap::new();
    let mut next = participants.len();
    for (person, found) in std::mem::take(&mut incoming.participants)
        .into_iter()
        .zip(found)
    {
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
    for message in &mut incoming.messages {
        message.from = message.from.take().and_then(|from| ids.get(&from).cloned());
    }

    let fates = pair(&archived, &incoming.messages);
    let mut seqs: HashMap<u64, u64> = HashMap::new();
    let mut merge = CoreChatMerge {
        participants,
        ..Default::default()
    };
    for (mut message, fate) in incoming.messages.into_iter().zip(fates) {
        let source = message.seq;
        if let Fate::Known(index) = fate {
            seqs.insert(source, archived[index].seq);
            merge.already += 1;
            continue;
        }
        seq += 1;
        seqs.insert(source, seq);
        message.seq = seq;
        message.reply_to = message.reply_to.and_then(|r| seqs.get(&r).copied());
        if let Fate::Replaces(index) = fate {
            let old = &archived[index];
            message.replaces = Some(old.seq);
            message.at = old.at.clone();
            message.edited |= old.edited;
        }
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

    /// The thread after importing `later` on top of `first`, and what the
    /// second import added.
    fn topped_up(first: &str, later: &str) -> (Vec<String>, CoreChatMerge) {
        let first = chat_import_merge(&[], &[], parsed(first));
        let merge = chat_import_merge(&first.participants, &first.messages, parsed(later));
        let stored = [first.messages, merge.messages.clone()].concat();
        let thread = chat_thread_order(stored)
            .into_iter()
            .map(|m| m.text)
            .collect();
        (thread, merge)
    }

    #[test]
    fn a_message_deleted_here_stays_deleted_when_imported_again() {
        let export = "13/01/2024, 10:00 - Anna: a.jpg (file attached)\n\
                      13/01/2024, 10:00 - Anna: b\n13/01/2024, 10:00 - Anna: c\n";
        let first = chat_import_merge(&[], &[], parsed(export));
        let mut archived = first.messages;
        archived[1] = archived[1].removed();

        let longer = format!("{export}13/01/2024, 10:00 - Anna: d\n");
        let merge = chat_import_merge(&first.participants, &archived, parsed(&longer));
        assert_eq!(merge.already, 3);
        let added: Vec<_> = merge.messages.iter().map(|m| m.text.as_str()).collect();
        assert_eq!(added, ["d"]);

        // A file's message has no text either, and must not pass for this one.
        archived[0] = archived[0].removed();
        let merge = chat_import_merge(&first.participants, &archived, parsed(export));
        assert_eq!((merge.already, merge.messages.len()), (3, 0));
    }

    #[test]
    fn older_history_and_gaps_are_filled_in_time_order() {
        let (thread, merge) = topped_up(
            "13/01/2024, 10:00 - Anna: b\n13/01/2024, 10:05 - Anna: d\n",
            "12/01/2024, 09:00 - Anna: a\n13/01/2024, 10:00 - Anna: b\n\
             13/01/2024, 10:02 - Anna: c\n13/01/2024, 10:05 - Anna: d\n",
        );
        assert_eq!((merge.messages.len(), merge.already), (2, 2));
        assert_eq!(thread, ["a", "b", "c", "d"]);
    }

    #[test]
    fn a_later_export_with_media_adds_the_files_once() {
        let (_, merge) = topped_up(
            "13/01/2024, 10:00 - Anna: <Media omitted>\n13/01/2024, 10:00 - Anna: hi\n",
            "13/01/2024, 10:00 - Anna: IMG-1.jpg (file attached)\n\
             13/01/2024, 10:00 - Anna: hi\n",
        );
        assert_eq!((merge.messages.len(), merge.already), (1, 1));
        let update = &merge.messages[0];
        assert_eq!((update.replaces, update.media.len()), (Some(1), 1));

        let with = "13/01/2024, 10:00 - Anna: IMG-1.jpg (file attached)\n";
        let (_, again) = topped_up(with, "13/01/2024, 10:00 - Anna: <Media omitted>\n");
        assert_eq!((again.messages.len(), again.already), (0, 1));
    }

    #[test]
    fn an_edit_replaces_and_a_deletion_keeps_the_original() {
        let first = "13/01/2024, 10:00 - Anna: se you\n13/01/2024, 10:01 - Anna: secret\n\
                     13/01/2024, 10:02 - Anna: bye\n";
        let later = "13/01/2024, 10:00 - Anna: see you <This message was edited>\n\
                     13/01/2024, 10:01 - Anna: This message was deleted\n\
                     13/01/2024, 10:02 - Anna: bye\n";
        let (thread, merge) = topped_up(first, later);
        assert_eq!(thread, ["see you", "secret", "bye"]);
        assert_eq!((merge.messages.len(), merge.already), (1, 2));

        let (thread, merge) = topped_up(later, first);
        assert_eq!(thread, ["see you", "secret", "bye"]);
        assert_eq!((merge.messages.len(), merge.already), (1, 2));
    }

    #[test]
    fn someone_renamed_in_the_source_app_is_still_the_same_person() {
        let group = "13/01/2024, 10:00 - Anna: lunch?\n13/01/2024, 10:01 - Anna: today\n\
                     13/01/2024, 10:02 - Bo: yes\n13/01/2024, 10:03 - Cy: no\n";
        let (_, merge) = topped_up(group, &group.replace("Anna:", "Anna Smith:"));
        assert_eq!((merge.messages.len(), merge.participants.len()), (0, 3));

        let pair = "13/01/2024, 10:00 - Me: a\n13/01/2024, 10:01 - Bo: b\n";
        let later = "14/01/2024, 10:00 - Me: c\n14/01/2024, 10:01 - Robert: d\n";
        let (_, merge) = topped_up(pair, later);
        assert_eq!(merge.participants.len(), 2);
        assert_eq!(merge.messages[1].from.as_deref(), Some("p2"));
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
