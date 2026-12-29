//! Conversations the person merged, read as one thread.
//!
//! A merge is a link and nothing else: a conversation names the one it is part
//! of (`mergedInto`), and each of its people may name who they are elsewhere
//! (`sameAs`). Parts and transcripts stay as they were imported, so unmerging
//! is clearing those two, and everything here is worked out on reading.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::chat_import::merge::{body, minute, same_person};
use crate::contact_match::address_keys;
use crate::order::name_key;
use crate::{chat_thread_order, CoreChatConversation, CoreChatMessage, CoreChatParticipant};

/// A message of a thread's nth source has `n << 40` added to its `seq`, so two
/// sources cannot clash and the kept conversation's numbers do not change.
const SOURCE_SHIFT: u32 = 40;
const SEQ_MASK: u64 = (1 << SOURCE_SHIFT) - 1;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatThread {
    /// What the thread shows as: the kept conversation, with everyone's people
    /// and counts.
    pub conversation: CoreChatConversation,
    /// The conversations behind it, the kept one first and the rest by id.
    pub sources: Vec<CoreChatConversation>,
    /// For each source, its participant ids as the thread knows them.
    pub people: Vec<HashMap<String, String>>,
}

/// For each id that is merged, the one it ends up in. A link to something that
/// is not there, or round in a loop, is as good as none.
pub(crate) fn merge_roots<'a>(
    links: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
) -> HashMap<&'a str, &'a str> {
    let links: HashMap<&str, Option<&str>> = links.into_iter().collect();
    links
        .keys()
        .filter_map(|&id| {
            let mut seen = HashSet::from([id]);
            let mut at = id;
            while let Some(next) = links[at].filter(|next| links.contains_key(next)) {
                if !seen.insert(next) {
                    return None;
                }
                at = next;
            }
            (at != id).then_some((id, at))
        })
        .collect()
}

fn person_key(conversation: &str, participant: &str) -> String {
    format!("{conversation}/{participant}")
}

/// Who a participant is, following `sameAs` to the end. A loop leaves them as
/// themselves.
fn representative(people: &HashMap<String, (usize, &CoreChatParticipant)>, start: &str) -> String {
    let mut seen = HashSet::from([start.to_string()]);
    let mut at = start.to_string();
    while let Some(next) = people[&at]
        .1
        .same_as
        .as_ref()
        .filter(|next| people.contains_key(*next))
    {
        if !seen.insert(next.clone()) {
            return start.to_string();
        }
        at = next.clone();
    }
    at
}

type PeopleMaps = Vec<HashMap<String, String>>;

/// What two copies of a message share: the app, the minute, who sent it, the
/// kind and the words.
type Alike<'a> = (&'a str, String, Option<String>, u8, String);

fn thread_people(sources: &[CoreChatConversation]) -> (Vec<CoreChatParticipant>, PeopleMaps) {
    let all: HashMap<String, (usize, &CoreChatParticipant)> = sources
        .iter()
        .enumerate()
        .flat_map(|(index, source)| {
            source
                .participants
                .iter()
                .map(move |person| (person_key(&source.id, &person.id), (index, person)))
        })
        .collect();

    let mut people: Vec<CoreChatParticipant> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut maps = vec![HashMap::new(); sources.len()];
    for (index, source) in sources.iter().enumerate() {
        for person in &source.participants {
            let found = representative(&all, &person_key(&source.id, &person.id));
            let (home, first) = all[&found];
            let id = if home == 0 { first.id.clone() } else { found };
            maps[index].insert(person.id.clone(), id.clone());
            let position = *at.entry(id.clone()).or_insert_with(|| {
                people.push(CoreChatParticipant {
                    id,
                    same_as: None,
                    ..first.clone()
                });
                people.len() - 1
            });
            let shown = &mut people[position];
            if shown.alias.is_none() {
                shown.alias = person.alias.clone();
            }
            if shown.contact_id.is_none() {
                shown.contact_id = person.contact_id.clone();
            }
            shown.is_self |= person.is_self;
            for address in &person.addresses {
                if !shown.addresses.contains(address) {
                    shown.addresses.push(address.clone());
                }
            }
        }
    }
    (people, maps)
}

fn thread_of(sources: Vec<CoreChatConversation>) -> CoreChatThread {
    let mut conversation = sources[0].clone();
    if sources.len() == 1 {
        let own = conversation
            .participants
            .iter()
            .map(|person| (person.id.clone(), person.id.clone()))
            .collect();
        return CoreChatThread {
            conversation,
            sources,
            people: vec![own],
        };
    }

    let (participants, people) = thread_people(&sources);
    conversation.participants = participants;
    let sum = |count: fn(&CoreChatConversation) -> u32| {
        sources.iter().map(count).fold(0, u32::saturating_add)
    };
    conversation.message_count = sum(|source| source.message_count);
    conversation.media_count = sum(|source| source.media_count);
    conversation.first_at = sources.iter().filter_map(|s| s.first_at.clone()).min();
    if let Some(latest) = sources
        .iter()
        .filter(|source| source.last_at.is_some())
        .max_by(|a, b| a.last_at.cmp(&b.last_at))
    {
        conversation.last_at = latest.last_at.clone();
        conversation.last_preview = latest.last_preview.clone();
    }
    CoreChatThread {
        conversation,
        sources,
        people,
    }
}

/// The threads `conversations` make, in the order of their kept conversations.
/// `first_at` and `last_at` are compared as given, so a host passes them in one
/// form. Leave out any in the trash.
pub fn chat_threads(conversations: &[&CoreChatConversation]) -> Vec<CoreChatThread> {
    let roots = merge_roots(
        conversations
            .iter()
            .map(|chat| (chat.id.as_str(), chat.merged_into.as_deref())),
    );
    let mut merged: HashMap<&str, Vec<&CoreChatConversation>> = HashMap::new();
    for chat in conversations {
        if let Some(root) = roots.get(chat.id.as_str()) {
            merged.entry(root).or_default().push(chat);
        }
    }
    conversations
        .iter()
        .filter(|chat| !roots.contains_key(chat.id.as_str()))
        .map(|root| {
            let mut others = merged.remove(root.id.as_str()).unwrap_or_default();
            others.sort_by(|a, b| a.id.cmp(&b.id));
            thread_of(std::iter::once(*root).chain(others).cloned().collect())
        })
        .collect()
}

/// One source's transcript in the thread's terms. `at` is left alone: the host
/// puts it in one form first, having the time zones.
pub fn chat_thread_messages(
    thread: &CoreChatThread,
    source: usize,
    mut messages: Vec<CoreChatMessage>,
) -> Vec<CoreChatMessage> {
    let (Some(conversation), Some(people)) =
        (thread.sources.get(source), thread.people.get(source))
    else {
        return messages;
    };
    let space = |seq: u64| ((source as u64) << SOURCE_SHIFT) | (seq & SEQ_MASK);
    for message in &mut messages {
        message.seq = space(message.seq);
        message.reply_to = message.reply_to.map(space);
        message.replaces = message.replaces.map(space);
        message.from = message.from.take().map(|from| match people.get(&from) {
            Some(known) => known.clone(),
            None if source == 0 => from,
            None => person_key(&conversation.id, &from),
        });
    }
    messages
}

/// Which source of a thread a mapped `seq` belongs to.
pub fn chat_seq_source(seq: u64) -> usize {
    (seq >> SOURCE_SHIFT) as usize
}

/// The app a source's messages came through, which says whether two of them can
/// be copies of each other.
fn app_of(chat: &CoreChatConversation) -> String {
    match chat.platform_key() {
        Some(key) => key.to_string(),
        None => format!("format:{}", chat.source.format),
    }
}

/// Which copy of a message to keep: one with its files, then one whose time is
/// not cut to the minute.
fn worth(message: &CoreChatMessage) -> (bool, bool) {
    let precise = message
        .at
        .get(17..19)
        .is_some_and(|seconds| seconds != "00");
    (!message.media.is_empty(), precise)
}

/// Drops the second copy of a message that two sources from the same app both
/// hold. The same words sent through two apps are two messages. `messages` are
/// mapped, ordered, and have `at` in one form.
pub fn chat_hide_repeats(
    thread: &CoreChatThread,
    messages: Vec<CoreChatMessage>,
) -> Vec<CoreChatMessage> {
    let (mut shown, hidden) = without_repeats(thread, messages);
    for message in &mut shown {
        message.reply_to = message.reply_to.map(|seq| shown_copy(&hidden, seq));
    }
    shown
}

/// Mapped messages as the thread shows them: the latest version of each, in time
/// order, without repeats or what the person deleted.
pub fn chat_thread_shown(
    thread: &CoreChatThread,
    messages: Vec<CoreChatMessage>,
) -> Vec<CoreChatMessage> {
    chat_hide_repeats(thread, present(messages))
}

fn present(messages: Vec<CoreChatMessage>) -> Vec<CoreChatMessage> {
    let mut messages = chat_thread_order(messages);
    messages.retain(|message| !message.removed);
    messages
}

/// Every stored message that has to go for `picked`, which the thread shows, to
/// be gone: their earlier versions and hidden copies would show in their place.
/// `messages` are mapped and are the whole thread's.
pub fn chat_deleted_with(
    thread: &CoreChatThread,
    messages: &[CoreChatMessage],
    picked: &HashSet<u64>,
) -> HashSet<u64> {
    let earlier: HashMap<u64, u64> = messages
        .iter()
        .filter_map(|message| Some((message.seq, message.replaces?)))
        .collect();
    let present = present(messages.to_vec());
    let seqs: Vec<u64> = present.iter().map(|message| message.seq).collect();
    let (_, hidden) = without_repeats(thread, present);

    let mut going = HashSet::new();
    for seq in seqs {
        if !picked.contains(&shown_copy(&hidden, seq)) {
            continue;
        }
        let mut version = Some(seq);
        while let Some(seq) = version.filter(|seq| going.insert(*seq)) {
            version = earlier.get(&seq).copied();
        }
    }
    going
}

/// The message showing in place of `seq`, or itself. A copy is only ever swapped
/// for a better one, so this ends.
fn shown_copy(hidden: &HashMap<u64, u64>, mut seq: u64) -> u64 {
    while let Some(&shown) = hidden.get(&seq) {
        seq = shown;
    }
    seq
}

/// `messages` without repeats, and for each one hidden, the one kept.
fn without_repeats(
    thread: &CoreChatThread,
    messages: Vec<CoreChatMessage>,
) -> (Vec<CoreChatMessage>, HashMap<u64, u64>) {
    if thread.sources.len() < 2 {
        return (messages, HashMap::new());
    }
    let apps: Vec<String> = thread.sources.iter().map(app_of).collect();
    let mut kept: Vec<Option<(CoreChatMessage, Vec<usize>)>> = Vec::with_capacity(messages.len());
    let mut alike: HashMap<Alike<'_>, Vec<usize>> = HashMap::new();
    let mut hidden: HashMap<u64, u64> = HashMap::new();
    for message in messages {
        let source = chat_seq_source(message.seq);
        let key = (
            apps.get(source).map_or("", String::as_str),
            minute(&message.at).to_string(),
            message.from.clone(),
            message.kind as u8,
            body(&message).to_string(),
        );
        let places = alike.entry(key).or_default();
        // Each copy takes one partner, so a thing said twice stays said twice.
        let partner = places.iter().position(|&at| {
            kept[at]
                .as_ref()
                .is_some_and(|(_, sources)| !sources.contains(&source))
        });
        let Some(partner) = partner else {
            places.push(kept.len());
            kept.push(Some((message, vec![source])));
            continue;
        };
        let at = places[partner];
        let Some((old, mut sources)) = kept[at].take() else {
            continue;
        };
        sources.push(source);
        if worth(&message) > worth(&old) {
            hidden.insert(old.seq, message.seq);
            places[partner] = kept.len();
            kept.push(Some((message, sources)));
        } else {
            hidden.insert(message.seq, old.seq);
            kept[at] = Some((old, sources));
        }
    }
    let shown = kept
        .into_iter()
        .flatten()
        .map(|(message, _)| message)
        .collect();
    (shown, hidden)
}

/// The numbers and addresses a person goes by, for telling whether two are one.
fn reach(person: &CoreChatParticipant) -> Vec<String> {
    address_keys(
        person
            .addresses
            .iter()
            .map(String::as_str)
            .chain([person.name.as_str()]),
    )
}

fn looks_like(a: &CoreChatParticipant, b: &CoreChatParticipant) -> bool {
    let theirs = reach(b);
    same_person(a, b)
        || (a.contact_id.is_some() && a.contact_id == b.contact_id)
        || name_key(a.shown_name()) == name_key(b.shown_name())
        || reach(a).iter().any(|key| theirs.contains(key))
}

/// For each of `other`, in order, the id of the person in `kept` they look to
/// be. A suggestion for the person merging to settle.
pub fn chat_people_matches(
    kept: &[CoreChatParticipant],
    other: &[CoreChatParticipant],
) -> Vec<Option<String>> {
    let mut taken = HashSet::new();
    let mut found: Vec<Option<usize>> = other
        .iter()
        .map(|person| {
            let at =
                (0..kept.len()).find(|at| !taken.contains(at) && looks_like(&kept[*at], person))?;
            taken.insert(at);
            Some(at)
        })
        .collect();
    // In a chat between two, whoever is left over on each side is the same one.
    if kept.len() == 2 && other.len() == 2 {
        if let (Some(unknown), Some(Some(known))) = (
            found.iter().position(Option::is_none),
            found.iter().find(|each| each.is_some()),
        ) {
            found[unknown] = Some(1 - known);
        }
    }
    found
        .into_iter()
        .map(|at| at.map(|at| kept[at].id.clone()))
        .collect()
}

#[cfg(feature = "uniffi")]
pub mod ffi {
    use super::CoreChatThread;
    use crate::{CoreChatConversation, CoreChatMessage, CoreChatParticipant};

    #[uniffi::export(name = "chat_threads")]
    pub fn chat_threads(conversations: Vec<CoreChatConversation>) -> Vec<CoreChatThread> {
        super::chat_threads(&conversations.iter().collect::<Vec<_>>())
    }

    #[uniffi::export(name = "chat_thread_messages")]
    pub fn chat_thread_messages(
        thread: CoreChatThread,
        source: u32,
        messages: Vec<CoreChatMessage>,
    ) -> Vec<CoreChatMessage> {
        super::chat_thread_messages(&thread, source as usize, messages)
    }

    #[uniffi::export(name = "chat_seq_source")]
    pub fn chat_seq_source(seq: u64) -> u32 {
        super::chat_seq_source(seq) as u32
    }

    #[uniffi::export(name = "chat_hide_repeats")]
    pub fn chat_hide_repeats(
        thread: CoreChatThread,
        messages: Vec<CoreChatMessage>,
    ) -> Vec<CoreChatMessage> {
        super::chat_hide_repeats(&thread, messages)
    }

    #[uniffi::export(name = "chat_people_matches")]
    pub fn chat_people_matches(
        kept: Vec<CoreChatParticipant>,
        other: Vec<CoreChatParticipant>,
    ) -> Vec<Option<String>> {
        super::chat_people_matches(&kept, &other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CoreChatMessageKind, CoreChatSource};

    fn person(id: &str, name: &str) -> CoreChatParticipant {
        CoreChatParticipant {
            id: id.into(),
            name: name.into(),
            ..Default::default()
        }
    }

    fn same(id: &str, name: &str, as_whom: &str) -> CoreChatParticipant {
        CoreChatParticipant {
            same_as: Some(as_whom.into()),
            ..person(id, name)
        }
    }

    fn chat(
        id: &str,
        format: &str,
        into: Option<&str>,
        people: Vec<CoreChatParticipant>,
    ) -> CoreChatConversation {
        let draft = crate::CoreChatConversationDraft {
            title: id.to_uppercase(),
            source: CoreChatSource {
                format: format.into(),
                ..Default::default()
            },
            merged_into: into.map(Into::into),
            participants: people,
            message_count: 1,
            last_at: Some(format!("2026-01-0{}T00:00:00Z", id.len())),
            last_preview: Some(id.into()),
            ..Default::default()
        };
        let raw = crate::chat_conversation_write(&draft, "2026-12-13T00:00:00Z").unwrap();
        crate::chat_conversation_parse(id, &raw)
    }

    fn threads(chats: &[CoreChatConversation]) -> Vec<CoreChatThread> {
        chat_threads(&chats.iter().collect::<Vec<_>>())
    }

    fn ids(thread: &CoreChatThread) -> Vec<&str> {
        thread.sources.iter().map(|s| s.id.as_str()).collect()
    }

    #[test]
    fn a_chain_ends_in_one_thread_and_a_loop_or_a_missing_target_merges_nothing() {
        let found = threads(&[
            chat("a", "csv", None, vec![]),
            chat("b", "csv", Some("a"), vec![]),
            chat("c", "csv", Some("b"), vec![]),
            chat("x", "csv", Some("y"), vec![]),
            chat("y", "csv", Some("x"), vec![]),
            chat("z", "csv", Some("gone"), vec![]),
        ]);
        let shown: Vec<_> = found.iter().map(ids).collect();
        assert_eq!(
            shown,
            [vec!["a", "b", "c"], vec!["x"], vec!["y"], vec!["z"]]
        );
        assert_eq!(found[0].conversation.message_count, 3);
    }

    #[test]
    fn people_marked_the_same_become_one_and_the_rest_stay_apart() {
        let found = threads(&[
            chat(
                "kept",
                "whatsapp",
                None,
                vec![person("p1", "Me"), person("p2", "Anna")],
            ),
            chat(
                "sms",
                "sms-backup",
                Some("kept"),
                vec![same("p1", "+44 7700 900123", "kept/p2"), person("p2", "Bo")],
            ),
        ]);
        let thread = &found[0];
        let names: Vec<_> = thread
            .conversation
            .participants
            .iter()
            .map(|p| (p.id.as_str(), p.name.as_str()))
            .collect();
        assert_eq!(names, [("p1", "Me"), ("p2", "Anna"), ("sms/p2", "Bo")]);
        // The kept conversation was made with the longer id, so it is later.
        assert_eq!(thread.conversation.last_preview.as_deref(), Some("kept"));

        let message = CoreChatMessage {
            seq: 3,
            at: "2026-01-01T10:00:00Z".into(),
            from: Some("p1".into()),
            reply_to: Some(2),
            ..Default::default()
        };
        let mapped = chat_thread_messages(thread, 1, vec![message.clone()]).remove(0);
        assert_eq!(mapped.from.as_deref(), Some("p2"));
        assert_eq!(chat_seq_source(mapped.seq), 1);
        assert_eq!(mapped.reply_to, Some((1 << SOURCE_SHIFT) | 2));
        assert_eq!(chat_thread_messages(thread, 0, vec![message])[0].seq, 3);
    }

    fn said(source: u64, seq: u64, at: &str, text: &str) -> CoreChatMessage {
        CoreChatMessage {
            seq: (source << SOURCE_SHIFT) | seq,
            at: at.into(),
            from: Some("p1".into()),
            text: text.into(),
            kind: CoreChatMessageKind::Text,
            ..Default::default()
        }
    }

    fn texts(messages: &[CoreChatMessage]) -> Vec<&str> {
        messages.iter().map(|m| m.text.as_str()).collect()
    }

    #[test]
    fn copies_from_one_app_are_hidden_and_a_thing_said_twice_stays() {
        let found = threads(&[
            chat("a", "instagram", None, vec![person("p1", "Anna")]),
            chat("b", "instagram", Some("a"), vec![]),
        ]);
        let shown = chat_hide_repeats(
            &found[0],
            vec![
                said(1, 1, "2026-01-01T10:00:00Z", "ok"),
                said(1, 2, "2026-01-01T10:00:00Z", "ok"),
                said(0, 1, "2026-01-01T10:00:20Z", "ok"),
                said(0, 2, "2026-01-01T10:00:40Z", "ok"),
                said(0, 3, "2026-01-01T10:00:50Z", "only here"),
            ],
        );
        // The copies with seconds are the ones kept.
        assert_eq!(texts(&shown), ["ok", "ok", "only here"]);
        assert_eq!(shown[0].seq, 1);
        assert_eq!(shown[1].seq, 2);
    }

    #[test]
    fn a_deleted_message_takes_its_copies_and_earlier_versions() {
        let found = threads(&[
            chat("a", "instagram", None, vec![person("p1", "Anna")]),
            chat("b", "instagram", Some("a"), vec![]),
        ]);
        let other = |seq: u64| (1 << SOURCE_SHIFT) | seq;
        let mut stored = vec![
            said(0, 1, "2026-01-01T10:00:20Z", "helo"),
            said(0, 2, "2026-01-01T10:05:00Z", "stays"),
            CoreChatMessage {
                replaces: Some(1),
                ..said(0, 3, "2026-01-01T10:00:20Z", "hello")
            },
            said(1, 1, "2026-01-01T10:00:00Z", "hello"),
        ];
        let shown = chat_thread_shown(&found[0], stored.clone());
        assert_eq!(texts(&shown), ["hello", "stays"]);

        let going = chat_deleted_with(&found[0], &stored, &HashSet::from([shown[0].seq]));
        assert_eq!(going, HashSet::from([1, 3, other(1)]));
        for message in &mut stored {
            if going.contains(&message.seq) {
                *message = message.removed();
            }
        }
        let shown = chat_thread_shown(&found[0], stored.clone());
        assert_eq!(texts(&shown), ["stays"]);
        assert!(chat_deleted_with(&found[0], &stored, &going).is_empty());
    }

    #[test]
    fn the_same_words_through_two_apps_are_two_messages() {
        let found = threads(&[
            chat("a", "whatsapp", None, vec![]),
            chat("b", "sms-backup", Some("a"), vec![]),
        ]);
        let both = vec![
            said(0, 1, "2026-01-01T10:00:00Z", "ok"),
            said(1, 1, "2026-01-01T10:00:00Z", "ok"),
        ];
        assert_eq!(chat_hide_repeats(&found[0], both.clone()), both);
    }

    #[test]
    fn two_threads_people_are_paired_by_number_name_or_being_the_only_one_left() {
        let kept = [person("p1", "Henry"), person("p2", "+44 7700 900123")];
        let other = [person("a", "07700 900123"), person("b", "Me")];
        assert_eq!(
            chat_people_matches(&kept, &other),
            [Some("p2".to_string()), Some("p1".to_string())]
        );
        assert_eq!(
            chat_people_matches(&kept[..1], &[person("x", "Zed")]),
            [None]
        );
    }
}
