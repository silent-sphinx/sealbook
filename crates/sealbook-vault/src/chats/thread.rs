//! Merged conversations as the hosts read them, and merging them.
//!
//! Core has the rules. What needs a time zone is here: exports write times
//! differently, so a merged thread's are all put into UTC before they are
//! compared.

use std::collections::{HashMap, HashSet};

use jiff::tz::TimeZone;
use jiff::Timestamp;
use sealbook_core::{
    chat_deleted_with, chat_thread_messages, chat_thread_shown, chat_threads,
    default_chat_collection_id, CoreChatConversation, CoreChatMessage, CoreChatPart,
    CoreChatThread, CoreError, PendingWrite,
};

use super::change;
use crate::edits::Editor;
use crate::model::{Item, VaultModel};

/// A thread ready to read. A conversation that nothing was merged into is one
/// too, and is read exactly as it is stored.
#[derive(Clone, Debug)]
pub struct ChatThread {
    pub conversation: CoreChatConversation,
    /// The conversations behind it, the kept one first.
    pub sources: Vec<CoreChatConversation>,
    /// Every source's parts, in the order of their first message.
    pub parts: Vec<CoreChatPart>,
    core: CoreChatThread,
}

fn zone_of(chat: &CoreChatConversation) -> TimeZone {
    chat.time_zone
        .as_deref()
        .and_then(|name| TimeZone::get(name).ok())
        .unwrap_or_else(TimeZone::system)
}

/// `at` as an instant in UTC. A time without an offset is in `zone`, and one
/// that cannot be read is left as it is.
fn utc(at: &str, zone: &TimeZone) -> String {
    let instant = at.parse::<Timestamp>().ok().or_else(|| {
        let local: jiff::civil::DateTime = at.parse().ok()?;
        Some(local.to_zoned_datetime(zone.clone()).ok()?.timestamp())
    });
    match instant {
        Some(instant) => instant.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
        None => at.to_string(),
    }
}

/// `at` in UTC, at the start or end of its minute. Some exports cut times to the
/// minute, so copies of one message can sit either side of a part's edge.
fn minute_edge(at: &str, zone: &TimeZone, seconds: &str) -> String {
    let at = utc(at, zone);
    match at.get(..17) {
        Some(minute) if at.ends_with('Z') => format!("{minute}{seconds}Z"),
        _ => at,
    }
}

/// The conversations that show, each as the thread it is part of, without their
/// parts. Those of a merged one have their first and last times in UTC.
pub fn grouped(model: &VaultModel) -> Vec<CoreChatThread> {
    let hidden = crate::trash::hidden(model);
    let shown: Vec<&CoreChatConversation> = model
        .chat_conversations()
        .filter(|chat| !hidden.contains(&chat.id))
        .collect();
    let merged: HashSet<String> = chat_threads(&shown)
        .iter()
        .filter(|thread| thread.sources.len() > 1)
        .flat_map(|thread| &thread.sources)
        .map(|chat| chat.id.clone())
        .collect();
    let level: Vec<CoreChatConversation> = shown
        .into_iter()
        .map(|chat| {
            let mut chat = chat.clone();
            if merged.contains(&chat.id) {
                let zone = zone_of(&chat);
                chat.first_at = chat.first_at.map(|at| utc(&at, &zone));
                chat.last_at = chat.last_at.map(|at| utc(&at, &zone));
            }
            chat
        })
        .collect();
    chat_threads(&level.iter().collect::<Vec<_>>())
}

/// Every thread that shows.
pub fn threads(model: &VaultModel) -> Vec<ChatThread> {
    grouped(model)
        .into_iter()
        .map(|core| ChatThread::new(model, core))
        .collect()
}

/// The thread `id` is kept or merged in, unless it is gone or in the trash.
pub fn thread(model: &VaultModel, id: &str) -> Option<ChatThread> {
    grouped(model)
        .into_iter()
        .find(|thread| thread.sources.iter().any(|chat| chat.id == id))
        .map(|core| ChatThread::new(model, core))
}

impl ChatThread {
    /// One of [`grouped`]'s threads, with its parts.
    pub fn new(model: &VaultModel, core: CoreChatThread) -> Self {
        let merged = core.sources.len() > 1;
        let mut parts: Vec<CoreChatPart> = Vec::new();
        for source in &core.sources {
            let zone = zone_of(source);
            parts.extend(model.chat_parts_of(&source.id).into_iter().map(|part| {
                let mut part = part.clone();
                if merged {
                    part.first_at = part.first_at.map(|at| minute_edge(&at, &zone, "00"));
                    part.last_at = part.last_at.map(|at| minute_edge(&at, &zone, "59"));
                }
                part
            }));
        }
        if merged {
            // A stable sort, so parts that start together stay in source order.
            parts.sort_by(|a, b| a.first_at.cmp(&b.first_at));
        }
        ChatThread {
            conversation: core.conversation.clone(),
            sources: core.sources.clone(),
            parts,
            core,
        }
    }

    /// Whether messages read through `other` come out the same as through this.
    pub fn reads_like(&self, other: &ChatThread) -> bool {
        let sources = |thread: &ChatThread| {
            thread
                .sources
                .iter()
                .map(|chat| (chat.id.clone(), chat.time_zone.clone()))
                .collect::<Vec<_>>()
        };
        self.core.people == other.core.people && sources(self) == sources(other)
    }

    pub fn is_merged(&self) -> bool {
        self.sources.len() > 1
    }

    /// The messages of one part's transcript, as the thread knows them.
    pub fn adopt(&self, part: &CoreChatPart, messages: &[CoreChatMessage]) -> Vec<CoreChatMessage> {
        let mut messages = messages.to_vec();
        let source = self
            .sources
            .iter()
            .position(|chat| chat.id == part.conversation_id);
        let Some(source) = source.filter(|_| self.is_merged()) else {
            return messages;
        };
        let zone = zone_of(&self.sources[source]);
        for message in &mut messages {
            message.at = utc(&message.at, &zone);
        }
        chat_thread_messages(&self.core, source, messages)
    }

    /// Adopted messages as the thread shows them. Parts whose times overlap
    /// have to be given together.
    pub fn order(&self, messages: Vec<CoreChatMessage>) -> Vec<CoreChatMessage> {
        chat_thread_shown(&self.core, messages)
    }

    /// Which of the thread's adopted messages, given in full, have to go for the
    /// `picked` ones it shows to be gone.
    pub(crate) fn deleted_with(
        &self,
        messages: &[CoreChatMessage],
        picked: &HashSet<u64>,
    ) -> HashSet<u64> {
        chat_deleted_with(&self.core, messages, picked)
    }

    /// The source entries behind one of the thread's people, as conversation
    /// and participant ids.
    fn entries(&self, person: &str) -> Vec<(&str, &str)> {
        self.sources
            .iter()
            .zip(&self.core.people)
            .flat_map(|(source, people)| {
                people
                    .iter()
                    .filter(|(_, known)| *known == person)
                    .map(|(own, _)| (source.id.as_str(), own.as_str()))
            })
            .collect()
    }

    /// The name that `sameAs` uses for one of the kept thread's people.
    fn key_of(&self, person: &str) -> String {
        let kept = &self.sources[0];
        match kept.participants.iter().any(|each| each.id == person) {
            true => format!("{}/{person}", kept.id),
            false => person.to_string(),
        }
    }
}

/// Who, in a thread being merged in, is someone the kept thread already has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SamePerson {
    /// The thread being merged in, by its id.
    pub thread: String,
    /// Their participant id there.
    pub person: String,
    /// The kept thread's participant id for them.
    pub kept: String,
}

/// Merges `others` into the thread of `into`. Nothing but the links is written,
/// and nothing to the conversation that is kept, unless it was left pointing at
/// one of those joining it.
pub fn merge(
    editor: &Editor<'_>,
    model: &VaultModel,
    into: &str,
    others: &[String],
    same: &[SamePerson],
) -> Result<Vec<PendingWrite>, CoreError> {
    let gone = || CoreError::Malformed {
        detail: "one of the conversations to merge is gone".into(),
    };
    let kept = thread(model, into).ok_or_else(gone)?;
    let root = kept.conversation.id.clone();

    let mut joining: Vec<ChatThread> = Vec::new();
    for id in others {
        let other = thread(model, id).ok_or_else(gone)?;
        if other.conversation.id != root
            && !joining
                .iter()
                .any(|each| each.conversation.id == other.conversation.id)
        {
            joining.push(other);
        }
    }
    if joining.is_empty() {
        return Ok(Vec::new());
    }

    let mut links: HashMap<(&str, &str), String> = HashMap::new();
    for each in same {
        let Some(other) = joining
            .iter()
            .find(|other| other.conversation.id == each.thread)
        else {
            continue;
        };
        let target = kept.key_of(&each.kept);
        for entry in other.entries(&each.person) {
            links.insert(entry, target.clone());
        }
    }

    let moved: HashSet<&str> = joining
        .iter()
        .flat_map(|other| &other.sources)
        .map(|chat| chat.id.as_str())
        .collect();
    let mut writes = Vec::new();
    for id in &moved {
        writes.extend(change(editor, model, id, |draft| {
            draft.merged_into = Some(root.clone());
            for person in &mut draft.participants {
                if let Some(target) = links.get(&(*id, person.id.as_str())) {
                    person.same_as = Some(target.clone());
                }
            }
        })?);
    }
    // A link the kept one should not have would now close into a loop.
    writes.extend(change(editor, model, &root, |draft| {
        draft.merged_into = None;
        for person in &mut draft.participants {
            let joining = person.same_as.as_deref().is_some_and(|same| {
                same.split_once('/')
                    .is_some_and(|(conversation, _)| moved.contains(conversation))
            });
            if joining {
                person.same_as = None;
            }
        }
    })?);
    Ok(writes)
}

/// Takes one conversation back out of the thread it was merged into.
pub fn unmerge(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
) -> Result<Option<PendingWrite>, CoreError> {
    let Some(of) = thread(model, id).filter(|of| of.conversation.id != id) else {
        return Ok(None);
    };
    let filed = model.get(id).and_then(|entry| match &entry.item {
        Item::ChatConversation(chat) => Some(chat.collection_id.clone()),
        _ => None,
    });
    // Its own collection may have been trashed or deleted while it was merged.
    let lost = filed.is_some_and(|collection| {
        collection != default_chat_collection_id()
            && (model.get(&collection).is_none()
                || crate::trash::hidden(model).contains(&collection))
    });
    change(editor, model, id, |draft| {
        draft.merged_into = None;
        for person in &mut draft.participants {
            person.same_as = None;
        }
        if lost {
            draft.collection_id = of.conversation.collection_id.clone();
        }
    })
}

/// Calls a participant something else. The exported name stays underneath, so a
/// later import still finds them; a blank name goes back to it. A thread titled
/// after them is retitled with them.
pub fn rename_participant(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
    participant: &str,
    name: &str,
) -> Result<Vec<PendingWrite>, CoreError> {
    let Some(of) = thread(model, id) else {
        return Ok(Vec::new());
    };
    let Some(before) = of
        .conversation
        .participants
        .iter()
        .find(|person| person.id == participant)
    else {
        return Ok(Vec::new());
    };
    let name = name.trim();
    let after = match name.is_empty() {
        true => &before.name,
        false => name,
    };
    let entries = of.entries(participant);
    let mut writes = Vec::new();
    for source in &of.sources {
        writes.extend(change(editor, model, &source.id, |draft| {
            for person in &mut draft.participants {
                if entries.contains(&(source.id.as_str(), person.id.as_str())) {
                    person.alias =
                        (!name.is_empty() && name != person.name).then(|| name.to_string());
                }
            }
            if source.id == of.conversation.id && draft.title == before.shown_name() {
                draft.title = after.to_string();
            }
        })?);
    }
    Ok(writes)
}

/// Links a participant to a contact, or unlinks them with `None`.
pub fn link_participant(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
    participant: &str,
    contact: Option<&str>,
) -> Result<Vec<PendingWrite>, CoreError> {
    let Some(of) = thread(model, id) else {
        return Ok(Vec::new());
    };
    let entries = of.entries(participant);
    let mut writes = Vec::new();
    for source in &of.sources {
        writes.extend(change(editor, model, &source.id, |draft| {
            for person in &mut draft.participants {
                if entries.contains(&(source.id.as_str(), person.id.as_str())) {
                    person.contact_id = contact.map(str::to_string);
                }
            }
        })?);
    }
    Ok(writes)
}

/// Says which participant is the account's owner, or that none is.
pub fn set_self(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
    participant: Option<&str>,
) -> Result<Vec<PendingWrite>, CoreError> {
    let Some(of) = thread(model, id) else {
        return Ok(Vec::new());
    };
    let entries = participant.map_or_else(Vec::new, |person| of.entries(person));
    let mut writes = Vec::new();
    for source in &of.sources {
        writes.extend(change(editor, model, &source.id, |draft| {
            for person in &mut draft.participants {
                person.is_self = entries.contains(&(source.id.as_str(), person.id.as_str()));
            }
        })?);
    }
    Ok(writes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sealbook_core::{
        chat_conversation_write, chat_part_page_start, chat_part_write, local_vault_apply,
        CoreChatPartDraft, LocalObject, LocalVault, Outbox,
    };
    use sealbook_protocol::{CHAT_CONVERSATION_CONTENT_TYPE, CHAT_PART_CONTENT_TYPE};

    const NOW: &str = "2026-12-13T10:00:00Z";

    fn row(id: &str, content_type: &str, payload: String) -> LocalObject {
        LocalObject {
            id: id.into(),
            content_type: content_type.into(),
            revision: 1,
            tombstone: false,
            payload,
        }
    }

    fn chat(id: &str, zone: &str, into: Option<&str>) -> LocalObject {
        let draft = sealbook_core::CoreChatConversationDraft {
            title: id.into(),
            time_zone: Some(zone.into()),
            merged_into: into.map(Into::into),
            ..Default::default()
        };
        let payload = chat_conversation_write(&draft, NOW).unwrap();
        row(id, CHAT_CONVERSATION_CONTENT_TYPE, payload)
    }

    fn part(id: &str, chat: &str, first: &str, last: &str) -> LocalObject {
        let draft = CoreChatPartDraft {
            conversation_id: chat.into(),
            first_at: Some(first.into()),
            last_at: Some(last.into()),
            ..Default::default()
        };
        row(
            id,
            CHAT_PART_CONTENT_TYPE,
            chat_part_write(&draft, NOW).unwrap(),
        )
    }

    #[test]
    fn parts_written_in_local_time_and_in_utc_are_paged_in_one_order() {
        let rows = [
            chat("kept", "Asia/Tokyo", None),
            chat("other", "Europe/London", Some("kept")),
            // 09:00 and then 10:00 to 10:05 in UTC.
            part("k1", "kept", "2026-01-01T18:00:00", "2026-01-01T18:30:00"),
            part("k2", "kept", "2026-01-01T19:00:00", "2026-01-01T19:05:00"),
            // Its last message is in the minute k2 starts in.
            part(
                "o1",
                "other",
                "2026-01-01T09:45:00Z",
                "2026-01-01T10:00:40Z",
            ),
        ];
        let vault = local_vault_apply(&LocalVault::default(), &rows, 1, 1);
        let model = VaultModel::rebuild(&vault, &Outbox::default());

        let found = thread(&model, "other").expect("in the kept thread");
        assert_eq!(found.conversation.id, "kept");
        let parts: Vec<&CoreChatPart> = found.parts.iter().collect();
        let order: Vec<&str> = parts.iter().map(|part| part.id.as_str()).collect();
        assert_eq!(order, ["k1", "o1", "k2"]);
        assert_eq!(chat_part_page_start(&parts, 2), 1);
        assert_eq!(chat_part_page_start(&parts, 1), 1);

        let said = CoreChatMessage {
            seq: 1,
            at: "2026-01-01T19:00:00".into(),
            ..Default::default()
        };
        assert_eq!(found.adopt(parts[2], &[said])[0].at, "2026-01-01T10:00:00Z");
    }
}
