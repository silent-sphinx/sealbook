//! Finding cards that look like the same person, and joining two of them.
//!
//! A pair is only ever suggested. Nothing here decides that two cards are one
//! person: a shared landline is as likely to be a household as a duplicate, so
//! a host shows the pair and the person chooses.
//!
//! Merging keeps everything. The card the person picks as primary keeps its
//! single values (name, nickname, photo); anything it lacks is filled from the
//! other. Lists are joined without repeating an entry, and long text is joined
//! rather than chosen between. The other card is left whole for the host to put
//! in the trash, so a wrong merge can be undone by restoring it.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::chat_archive::{
    chat_conversation_parse, chat_conversation_write, CoreChatConversation,
    CoreChatConversationDraft,
};
use crate::contact_match::{email_key, phone_key};
use crate::contact_profile::{
    CoreContactProfile, CoreProfileCareer, CoreProfileCustom, CoreProfileFood,
    CoreProfileLifeEvent, CoreProfilePerson, CoreProfilePet, CoreProfileRelationship,
    MAX_PROFILE_ENTRIES,
};
use crate::contacts::{contact_parse, contact_write, CoreContact, CoreContactDraft};
use crate::error::CoreError;
use crate::order::name_key;
use crate::payload::{payload_kind, CorePayloadKind};

/// A phone number or address shared by more cards than this belongs to an
/// office or a household, and says nothing about any two of them.
const MAX_SHARED: usize = 25;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum CoreDuplicateStrength {
    /// A shared email address, or the same name and a shared number.
    Likely,
    /// A shared number alone, or the same name alone.
    Possible,
}

/// Two cards that may be one person, and what they have in common.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreDuplicatePair {
    pub first_id: String,
    pub second_id: String,
    pub strength: CoreDuplicateStrength,
    pub shared_email: bool,
    pub shared_phone: bool,
    pub same_name: bool,
}

#[derive(Default)]
struct Common {
    email: bool,
    phone: bool,
    name: bool,
}

pub(crate) fn considered(contact: &CoreContact) -> bool {
    contact.readable && !contact.archived && contact.trashed_at.is_none()
}

fn bucket_pairs(index: &BTreeMap<String, Vec<usize>>, mut note: impl FnMut(usize, usize)) {
    for members in index.values() {
        if members.len() < 2 || members.len() > MAX_SHARED {
            continue;
        }
        for (at, &a) in members.iter().enumerate() {
            for &b in &members[at + 1..] {
                note(a, b);
            }
        }
    }
}

/// The pairs of live cards that may be the same person, likeliest first.
pub fn contact_duplicates(contacts: &[CoreContact]) -> Vec<CoreDuplicatePair> {
    let mut emails: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut phones: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut names: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (at, contact) in contacts.iter().enumerate().filter(|(_, c)| considered(c)) {
        let mut seen = HashSet::new();
        for channel in &contact.emails {
            if let Some(key) = email_key(&channel.value).filter(|key| seen.insert(key.clone())) {
                emails.entry(key).or_default().push(at);
            }
        }
        for channel in &contact.phones {
            if let Some(key) = phone_key(&channel.value).filter(|key| seen.insert(key.clone())) {
                phones.entry(key).or_default().push(at);
            }
        }
        let name = name_key(contact.name.trim());
        if !name.is_empty() {
            names.entry(name).or_default().push(at);
        }
    }

    let mut found: BTreeMap<(usize, usize), Common> = BTreeMap::new();
    bucket_pairs(&emails, |a, b| {
        found.entry((a, b)).or_default().email = true
    });
    bucket_pairs(&phones, |a, b| {
        found.entry((a, b)).or_default().phone = true
    });
    bucket_pairs(&names, |a, b| found.entry((a, b)).or_default().name = true);

    let mut pairs: Vec<(String, CoreDuplicatePair)> = found
        .into_iter()
        .map(|((a, b), common)| {
            let (first, second) = {
                let key = |c: &CoreContact| (name_key(&c.display_name), c.id.clone());
                if key(&contacts[a]) <= key(&contacts[b]) {
                    (&contacts[a], &contacts[b])
                } else {
                    (&contacts[b], &contacts[a])
                }
            };
            let strength = if common.email || (common.name && common.phone) {
                CoreDuplicateStrength::Likely
            } else {
                CoreDuplicateStrength::Possible
            };
            let sort_name = name_key(&first.display_name);
            (
                sort_name,
                CoreDuplicatePair {
                    first_id: first.id.clone(),
                    second_id: second.id.clone(),
                    strength,
                    shared_email: common.email,
                    shared_phone: common.phone,
                    same_name: common.name,
                },
            )
        })
        .collect();
    pairs.sort_by(|(name_a, a), (name_b, b)| {
        let rank = |p: &CoreDuplicatePair| p.strength == CoreDuplicateStrength::Possible;
        (rank(a), name_a, &a.first_id, &a.second_id).cmp(&(
            rank(b),
            name_b,
            &b.first_id,
            &b.second_id,
        ))
    });
    pairs.into_iter().map(|(_, pair)| pair).collect()
}

/// The positions in `incoming` of cards that `existing` already holds, so an
/// import can leave them out and a second import of one file adds nothing.
///
/// A card is held when a live card has one of its email addresses, or has its
/// name and one of its numbers, or has its name and neither card has any
/// address or number to tell them apart. A name alone, or a number alone, is
/// not enough: that is two people who share a name or a household, and
/// leaving one out of an import would lose them without a word.
pub fn contact_import_matches(
    existing: &[CoreContact],
    incoming: &[CoreContactDraft],
) -> Vec<usize> {
    let mut emails = HashSet::new();
    let mut name_and_phone = HashSet::new();
    let mut bare_names = HashSet::new();
    for card in existing.iter().filter(|card| considered(card)) {
        let name = name_key(card.name.trim());
        let card_emails = card.emails.iter().filter_map(|c| email_key(&c.value));
        let card_phones: Vec<String> = card
            .phones
            .iter()
            .filter_map(|c| phone_key(&c.value))
            .collect();
        let mut any_channel = false;
        for key in card_emails {
            emails.insert(key);
            any_channel = true;
        }
        for key in card_phones {
            if !name.is_empty() {
                name_and_phone.insert((name.clone(), key));
            }
            any_channel = true;
        }
        if !any_channel && !name.is_empty() {
            bare_names.insert(name);
        }
    }

    incoming
        .iter()
        .enumerate()
        .filter(|(_, draft)| {
            let name = name_key(draft.name.trim());
            let draft_emails: Vec<String> = draft
                .emails
                .iter()
                .filter_map(|c| email_key(&c.value))
                .collect();
            let draft_phones: Vec<String> = draft
                .phones
                .iter()
                .filter_map(|c| phone_key(&c.value))
                .collect();
            draft_emails.iter().any(|key| emails.contains(key))
                || draft_phones
                    .iter()
                    .any(|key| name_and_phone.contains(&(name.clone(), key.clone())))
                || (draft_emails.is_empty()
                    && draft_phones.is_empty()
                    && bare_names.contains(&name))
        })
        .map(|(at, _)| at)
        .collect()
}

/// `a`, then each of `b` that `same` finds nothing like in what is already there.
fn joined<T: Clone>(a: &[T], b: &[T], same: impl Fn(&T, &T) -> bool) -> Vec<T> {
    let mut out = a.to_vec();
    for item in b {
        if !out.iter().any(|kept| same(kept, item)) {
            out.push(item.clone());
        }
    }
    out
}

fn same_text(a: &str, b: &str) -> bool {
    name_key(a.trim()) == name_key(b.trim())
}

fn same_opt(a: &Option<String>, b: &Option<String>) -> bool {
    same_text(a.as_deref().unwrap_or(""), b.as_deref().unwrap_or(""))
}

/// Two passages of text as one, unless one already holds the other.
fn joined_text(a: &Option<String>, b: &Option<String>) -> Option<String> {
    let clean = |text: &Option<String>| {
        text.as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string)
    };
    match (clean(a), clean(b)) {
        (Some(a), Some(b)) if name_key(&a).contains(&name_key(&b)) => Some(a),
        (Some(a), Some(b)) if name_key(&b).contains(&name_key(&a)) => Some(b),
        (Some(a), Some(b)) => Some(format!("{a}\n\n{b}")),
        (a, b) => a.or(b),
    }
}

fn same_person(a: &CoreProfilePerson, b: &CoreProfilePerson) -> bool {
    match (&a.contact_id, &b.contact_id) {
        (Some(a), Some(b)) => a == b,
        (None, None) => same_text(&a.name, &b.name),
        _ => false,
    }
}

fn joined_extra(a: &str, b: &str) -> String {
    let object = |text: &str| -> Map<String, Value> {
        serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default()
    };
    let mut merged = object(a);
    for (key, value) in object(b) {
        merged.entry(key).or_insert(value);
    }
    Value::Object(merged).to_string()
}

fn capped<T>(mut list: Vec<T>) -> Vec<T> {
    list.truncate(MAX_PROFILE_ENTRIES);
    list
}

fn merge_profile(a: &CoreContactProfile, b: &CoreContactProfile) -> CoreContactProfile {
    let tags = |a: &[String], b: &[String]| capped(joined(a, b, |x, y| same_text(x, y)));
    CoreContactProfile {
        how_we_met: joined_text(&a.how_we_met, &b.how_we_met),
        interests: tags(&a.interests, &b.interests),
        music: tags(&a.music, &b.music),
        food: capped(joined(&a.food, &b.food, |x: &CoreProfileFood, y| {
            x.polarity == y.polarity && same_text(&x.value, &y.value)
        })),
        pets: capped(joined(&a.pets, &b.pets, |x: &CoreProfilePet, y| {
            same_text(&x.name, &y.name)
        })),
        career: capped(joined(&a.career, &b.career, |x: &CoreProfileCareer, y| {
            same_text(&x.organization, &y.organization) && same_opt(&x.title, &y.title)
        })),
        relationships: capped(joined(
            &a.relationships,
            &b.relationships,
            |x: &CoreProfileRelationship, y| {
                same_text(&x.name, &y.name) && same_text(&x.kind, &y.kind)
            },
        )),
        timeline: capped(joined(
            &a.timeline,
            &b.timeline,
            |x: &CoreProfileLifeEvent, y| {
                same_text(&x.title, &y.title) && same_opt(&x.date, &y.date)
            },
        )),
        family: capped(joined(&a.family, &b.family, same_person)),
        friends: capped(joined(&a.friends, &b.friends, same_person)),
        colleagues: capped(joined(&a.colleagues, &b.colleagues, same_person)),
        custom: capped(joined(&a.custom, &b.custom, |x: &CoreProfileCustom, y| {
            same_text(&x.title, &y.title) && same_text(&x.text, &y.text)
        })),
        extra: joined_extra(&a.extra, &b.extra),
    }
}

/// `profile` without the links to either card of a merge, which would now be a
/// card linked to itself.
fn without_self_links(profile: &mut CoreContactProfile, ids: [&str; 2]) {
    for links in [
        &mut profile.family,
        &mut profile.friends,
        &mut profile.colleagues,
    ] {
        links.retain(|link| {
            link.contact_id
                .as_deref()
                .is_none_or(|id| !ids.contains(&id))
        });
    }
}

/// `primary` with everything `other` holds added to it, as a draft to write over
/// `primary`. `other` itself is not touched: the host trashes it.
///
/// The result is `primary`'s own record, so a field this build does not know
/// stays. A field only `other` carried that this build does not know is not
/// carried over; `other` is in the trash with it.
pub fn contact_merge(primary: &CoreContact, other: &CoreContact) -> CoreContactDraft {
    let mut draft = primary.draft();
    if draft.name.trim().is_empty() {
        draft.name.clone_from(&other.name);
    }
    draft.nickname = draft.nickname.or_else(|| other.nickname.clone());
    draft.pronouns = draft.pronouns.or_else(|| other.pronouns.clone());
    draft.avatar = draft.avatar.or_else(|| other.avatar.clone());
    draft.notes = joined_text(&draft.notes, &other.notes);
    draft.created_at = match (&draft.created_at, &other.created_at) {
        (Some(a), Some(b)) if b < a => Some(b.clone()),
        (None, b) => b.clone(),
        (a, _) => a.clone(),
    };

    let channel_key = |value: &str, key: fn(&str) -> Option<String>| {
        key(value).unwrap_or_else(|| name_key(value.trim()))
    };
    draft.emails = joined(&draft.emails, &other.emails, |a, b| {
        channel_key(&a.value, email_key) == channel_key(&b.value, email_key)
    });
    draft.phones = joined(&draft.phones, &other.phones, |a, b| {
        channel_key(&a.value, phone_key) == channel_key(&b.value, phone_key)
    });
    let others: Vec<_> = other
        .addresses
        .iter()
        .filter(|a| !a.is_blank())
        .cloned()
        .collect();
    draft.addresses = joined(&draft.addresses, &others, |a, b| {
        name_key(&a.lines().join(" ")) == name_key(&b.lines().join(" "))
    });
    draft.work = joined(&draft.work, &other.work, |a, b| {
        same_text(&a.organization, &b.organization) && same_opt(&a.title, &b.title)
    });
    draft.dates = joined(&draft.dates, &other.dates, |a, b| {
        a.kind == b.kind && a.date.trim() == b.date.trim() && same_opt(&a.label, &b.label)
    });
    draft.socials = joined(&draft.socials, &other.socials, |a, b| {
        same_text(&a.platform, &b.platform) && same_text(&a.handle, &b.handle)
    });
    draft.attachments = joined(&draft.attachments, &other.attachments, |a, b| a.id == b.id);

    draft.profile = match (&draft.profile, &other.profile) {
        (Some(a), Some(b)) => Some(merge_profile(a, b)),
        (a, b) => a.clone().or_else(|| b.clone()),
    };
    if let Some(profile) = draft.profile.as_mut() {
        without_self_links(profile, [&primary.id, &other.id]);
    }
    draft
}

/// `card` with its family, friend and colleague links to `from` pointing at
/// `to` instead, and a person it now links to twice kept once. `None` when it
/// had no link to `from`, so a host writes only the cards a merge touches.
pub fn contact_repoint(card: &CoreContact, from: &str, to: &str) -> Option<CoreContactDraft> {
    let mut draft = card.draft();
    let profile = draft.profile.as_mut()?;
    let mut changed = false;
    for links in [
        &mut profile.family,
        &mut profile.friends,
        &mut profile.colleagues,
    ] {
        if !links
            .iter()
            .any(|link| link.contact_id.as_deref() == Some(from))
        {
            continue;
        }
        changed = true;
        let mut seen_target = false;
        let mut kept: Vec<CoreProfilePerson> = Vec::with_capacity(links.len());
        for mut link in links.drain(..) {
            if link.contact_id.as_deref() == Some(from) {
                link.contact_id = Some(to.to_string());
            }
            if link.contact_id.as_deref() == Some(to) {
                if seen_target {
                    continue;
                }
                seen_target = true;
            }
            kept.push(link);
        }
        *links = kept;
    }
    changed.then_some(draft)
}

/// `chat` with the participants linked to `from` linked to `to` instead. `None`
/// when nobody in it was.
pub fn chat_repoint(
    chat: &CoreChatConversation,
    from: &str,
    to: &str,
) -> Option<CoreChatConversationDraft> {
    let mut draft = chat.draft();
    let mut changed = false;
    for person in &mut draft.participants {
        if person.contact_id.as_deref() == Some(from) {
            person.contact_id = Some(to.to_string());
            changed = true;
        }
    }
    changed.then_some(draft)
}

/// What a merge writes over one stored object, for a host that reads objects
/// as `(content type, payload)` and has no chat or contact model of its own.
///
/// `Some` is the new payload, for a readable card or conversation that pointed
/// at `from`; `None` leaves the object alone, as it does for anything else.
pub fn relink_payload(
    content_type: &str,
    id: &str,
    payload: &str,
    from: &str,
    to: &str,
    now: &str,
) -> Result<Option<String>, CoreError> {
    match payload_kind(content_type, payload) {
        CorePayloadKind::Contact => {
            let card = contact_parse(id, payload);
            if !card.readable {
                return Ok(None);
            }
            contact_repoint(&card, from, to)
                .map(|draft| contact_write(&draft, now))
                .transpose()
        }
        CorePayloadKind::ChatConversation => {
            let chat = chat_conversation_parse(id, payload);
            if !chat.readable {
                return Ok(None);
            }
            chat_repoint(&chat, from, to)
                .map(|draft| chat_conversation_write(&draft, now))
                .transpose()
        }
        _ => Ok(None),
    }
}

#[cfg(feature = "uniffi")]
pub mod ffi {
    use super::CoreDuplicatePair;
    use crate::{CoreContact, CoreContactDraft, CoreError};

    #[uniffi::export(name = "relink_payload")]
    pub fn relink_payload(
        content_type: String,
        id: String,
        payload: String,
        from: String,
        to: String,
        now: String,
    ) -> Result<Option<String>, CoreError> {
        super::relink_payload(&content_type, &id, &payload, &from, &to, &now)
    }

    #[uniffi::export(name = "contact_duplicates")]
    pub fn contact_duplicates(contacts: Vec<CoreContact>) -> Vec<CoreDuplicatePair> {
        super::contact_duplicates(&contacts)
    }

    #[uniffi::export(name = "contact_merge")]
    pub fn contact_merge(primary: CoreContact, other: CoreContact) -> CoreContactDraft {
        super::contact_merge(&primary, &other)
    }

    #[uniffi::export(name = "contact_import_matches")]
    pub fn contact_import_matches(
        existing: Vec<CoreContact>,
        incoming: Vec<CoreContactDraft>,
    ) -> Vec<u32> {
        super::contact_import_matches(&existing, &incoming)
            .into_iter()
            .map(|at| u32::try_from(at).unwrap_or(u32::MAX))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contacts::{
        contact_parse, contact_write, CoreChannelKind, CoreContactChannel, CoreContactDate,
        CoreContactDateKind,
    };

    fn channel(value: &str) -> CoreContactChannel {
        CoreContactChannel {
            kind: CoreChannelKind::Home,
            label: None,
            value: value.into(),
            extra: None,
        }
    }

    fn card(id: &str, name: &str, emails: &[&str], phones: &[&str]) -> CoreContact {
        let draft = CoreContactDraft {
            name: name.into(),
            emails: emails.iter().map(|v| channel(v)).collect(),
            phones: phones.iter().map(|v| channel(v)).collect(),
            ..Default::default()
        };
        parse(id, &draft)
    }

    fn parse(id: &str, draft: &CoreContactDraft) -> CoreContact {
        contact_parse(id, &contact_write(draft, "2026-01-01T00:00:00Z").unwrap())
    }

    fn pairs(contacts: &[CoreContact]) -> Vec<(String, String, CoreDuplicateStrength)> {
        contact_duplicates(contacts)
            .into_iter()
            .map(|p| (p.first_id, p.second_id, p.strength))
            .collect()
    }

    #[test]
    fn a_shared_email_is_likely_whatever_the_case_or_name() {
        let cards = [
            card("a", "Ada Lovelace", &["Ada@Example.com"], &[]),
            card("b", "A. Lovelace", &["ada@example.com "], &[]),
            card("c", "Charles", &["charles@example.com"], &[]),
        ];
        // A pair is ordered by display name, and "A. Lovelace" sorts first.
        assert_eq!(
            pairs(&cards),
            [("b".into(), "a".into(), CoreDuplicateStrength::Likely)]
        );
    }

    #[test]
    fn a_number_alone_is_only_possible_and_a_name_with_it_is_likely() {
        let cards = [
            card("a", "Ada", &[], &["07700 900123"]),
            card("b", "Mum", &[], &["+44 7700 900123"]),
            card("c", "ADA", &[], &["+447700900123"]),
        ];
        let found = pairs(&cards);
        assert_eq!(
            found[0],
            ("a".into(), "c".into(), CoreDuplicateStrength::Likely)
        );
        assert_eq!(found.len(), 3);
        assert!(found[1..]
            .iter()
            .all(|(_, _, strength)| *strength == CoreDuplicateStrength::Possible));
    }

    #[test]
    fn the_same_name_alone_is_possible_and_accents_and_case_are_ignored() {
        let cards = [
            card("a", "José Ruiz", &[], &[]),
            card("b", "jose ruiz", &[], &[]),
        ];
        assert_eq!(
            pairs(&cards),
            [("a".into(), "b".into(), CoreDuplicateStrength::Possible)]
        );
    }

    #[test]
    fn archived_trashed_nameless_and_crowded_cards_make_no_pairs() {
        let mut archived = card("b", "Ada", &["ada@example.com"], &[]).draft();
        archived.archived = true;
        let cards = [
            card("a", "Ada", &["ada@example.com"], &[]),
            parse("b", &archived),
            card("c", "", &[], &[]),
            card("d", "", &[], &[]),
        ];
        assert!(pairs(&cards).is_empty());

        let crowd: Vec<_> = (0..=MAX_SHARED)
            .map(|n| {
                card(
                    &format!("c{n}"),
                    &format!("Person {n}"),
                    &[],
                    &["020 7946 0000"],
                )
            })
            .collect();
        assert!(pairs(&crowd).is_empty(), "an office number says nothing");
    }

    fn draft(name: &str, emails: &[&str], phones: &[&str]) -> CoreContactDraft {
        CoreContactDraft {
            name: name.into(),
            emails: emails.iter().map(|v| channel(v)).collect(),
            phones: phones.iter().map(|v| channel(v)).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn an_import_leaves_out_a_card_with_a_held_email_or_a_held_name_and_number() {
        let held = [
            card("a", "Ada Lovelace", &["ada@example.com"], &[]),
            card("b", "Charles", &[], &["07700 900123"]),
        ];
        let incoming = [
            draft("A. Lovelace", &["ADA@example.com"], &[]),
            draft("charles", &[], &["+44 7700 900123"]),
            draft("Someone else", &["new@example.com"], &[]),
        ];
        assert_eq!(contact_import_matches(&held, &incoming), [0, 1]);
    }

    #[test]
    fn an_import_keeps_a_card_that_shares_only_a_name_or_only_a_number() {
        let held = [
            card("a", "Ada", &["ada@example.com"], &[]),
            card("b", "Mum", &[], &["01632 960001"]),
        ];
        let incoming = [
            draft("Ada", &["other@example.com"], &[]),
            draft("Dad", &[], &["01632 960001"]),
        ];
        assert!(contact_import_matches(&held, &incoming).is_empty());
    }

    #[test]
    fn a_name_with_nothing_else_matches_only_a_name_with_nothing_else() {
        let held = [
            card("a", "Ada", &[], &[]),
            card("b", "Bea", &["b@x.com"], &[]),
        ];
        let incoming = [
            draft("ada", &[], &[]),
            draft("Ada", &[], &["07700 900123"]),
            draft("Bea", &[], &[]),
            draft("", &[], &[]),
        ];
        assert_eq!(contact_import_matches(&held, &incoming), [0]);
    }

    #[test]
    fn an_import_ignores_held_cards_that_are_archived_or_trashed_and_repeats_in_the_file() {
        let mut archived = card("a", "Ada", &["ada@example.com"], &[]);
        archived.archived = true;
        let mut trashed = card("b", "Bea", &["bea@example.com"], &[]);
        trashed.trashed_at = Some("2026-01-01T00:00:00Z".into());
        let incoming = [
            draft("Ada", &["ada@example.com"], &[]),
            draft("Bea", &["bea@example.com"], &[]),
            draft("Cy", &["cy@example.com"], &[]),
            draft("Cy", &["cy@example.com"], &[]),
        ];
        assert!(contact_import_matches(&[archived, trashed], &incoming).is_empty());
    }

    #[test]
    fn a_merge_keeps_the_primary_and_fills_from_the_other_without_repeating() {
        let mut first = card("a", "Ada Lovelace", &["ada@example.com"], &["07700 900123"]).draft();
        first.nickname = Some("Ada".into());
        first.notes = Some("Met at the lab.".into());
        first.dates = vec![CoreContactDate {
            kind: CoreContactDateKind::Birthday,
            label: None,
            date: "1815-12-10".into(),
            extra: None,
        }];
        let mut second = card(
            "b",
            "Ada L",
            &["ADA@example.com", "ada@work.example"],
            &["+44 7700 900123", "020 7946 0000"],
        )
        .draft();
        second.nickname = Some("Countess".into());
        second.avatar = Some("data:image/jpeg;base64,AAAA".into());
        second.notes = Some("Likes engines.".into());
        second.dates = first.dates.clone();
        let merged = contact_merge(&parse("a", &first), &parse("b", &second));

        assert_eq!(merged.name, "Ada Lovelace");
        assert_eq!(merged.nickname.as_deref(), Some("Ada"));
        assert_eq!(
            merged.avatar.as_deref(),
            Some("data:image/jpeg;base64,AAAA")
        );
        let emails: Vec<_> = merged.emails.iter().map(|c| c.value.as_str()).collect();
        assert_eq!(emails, ["ada@example.com", "ada@work.example"]);
        let phones: Vec<_> = merged.phones.iter().map(|c| c.value.as_str()).collect();
        assert_eq!(phones, ["07700 900123", "020 7946 0000"]);
        assert_eq!(merged.dates.len(), 1);
        assert_eq!(
            merged.notes.as_deref(),
            Some("Met at the lab.\n\nLikes engines.")
        );
    }

    #[test]
    fn a_merge_into_a_nameless_card_takes_the_others_name_and_notes_are_not_doubled() {
        let mut first = card("a", "", &["x@example.com"], &[]).draft();
        first.notes = Some("Same note".into());
        let mut second = card("b", "Xavier", &["x@example.com"], &[]).draft();
        second.notes = Some("same note".into());
        let merged = contact_merge(&parse("a", &first), &parse("b", &second));
        assert_eq!(merged.name, "Xavier");
        assert_eq!(merged.notes.as_deref(), Some("Same note"));
    }

    fn person(name: &str, id: Option<&str>) -> CoreProfilePerson {
        CoreProfilePerson {
            name: name.into(),
            contact_id: id.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn a_merge_joins_profiles_and_drops_links_between_the_two_cards() {
        let mut first = card("a", "Ada", &[], &[]).draft();
        first.profile = Some(CoreContactProfile {
            how_we_met: Some("At a talk".into()),
            interests: vec!["Maths".into()],
            family: vec![person("Byron", Some("byron")), person("Bee", Some("b"))],
            extra: r#"{"keep":1}"#.into(),
            ..Default::default()
        });
        let mut second = card("b", "Ada", &[], &[]).draft();
        second.profile = Some(CoreContactProfile {
            how_we_met: Some("Through Charles".into()),
            interests: vec!["maths".into(), "Music".into()],
            family: vec![
                person("Byron", Some("byron")),
                person("Annabella", None),
                person("Ada", Some("a")),
            ],
            extra: r#"{"keep":2,"new":true}"#.into(),
            ..Default::default()
        });
        let merged = contact_merge(&parse("a", &first), &parse("b", &second));
        let profile = merged.profile.unwrap();
        assert_eq!(
            profile.how_we_met.as_deref(),
            Some("At a talk\n\nThrough Charles")
        );
        assert_eq!(profile.interests, ["Maths", "Music"]);
        let family: Vec<_> = profile.family.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(family, ["Byron", "Annabella"]);
        let extra: Value = serde_json::from_str(&profile.extra).unwrap();
        assert_eq!(extra, serde_json::json!({"keep": 1, "new": true}));
    }

    #[test]
    fn a_merge_keeps_what_the_primary_stored_that_this_build_does_not_know() {
        let raw =
            contact_write(&card("a", "Ada", &[], &[]).draft(), "2026-01-01T00:00:00Z").unwrap();
        let mut value: Value = serde_json::from_str(&raw).unwrap();
        value["vendor:thing"] = serde_json::json!("kept");
        let primary = contact_parse("a", &value.to_string());
        let merged = contact_merge(&primary, &card("b", "Ada", &[], &[]));
        let written: Value =
            serde_json::from_str(&contact_write(&merged, "2026-02-01T00:00:00Z").unwrap()).unwrap();
        assert_eq!(written["vendor:thing"], "kept");
    }

    fn linked(links: &[(&str, &str)]) -> CoreContactDraft {
        let mut profile = CoreContactProfile::default();
        for (relation, id) in links {
            let person = CoreProfilePerson {
                name: format!("person {id}"),
                contact_id: Some((*id).into()),
                ..Default::default()
            };
            match *relation {
                "family" => profile.family.push(person),
                "colleagues" => profile.colleagues.push(person),
                _ => profile.friends.push(person),
            }
        }
        CoreContactDraft {
            name: "Third".into(),
            profile: Some(profile),
            ..Default::default()
        }
    }

    #[test]
    fn repointing_moves_every_relation_and_keeps_a_person_once() {
        let third = parse(
            "third",
            &linked(&[
                ("family", "old"),
                ("colleagues", "old"),
                ("friends", "old"),
                ("friends", "new"),
                ("friends", "other"),
            ]),
        );

        let draft = contact_repoint(&third, "old", "new").unwrap();
        let profile = draft.profile.unwrap();
        let ids = |people: &[CoreProfilePerson]| -> Vec<String> {
            people
                .iter()
                .filter_map(|person| person.contact_id.clone())
                .collect()
        };
        assert_eq!(ids(&profile.family), ["new"]);
        assert_eq!(ids(&profile.colleagues), ["new"]);
        assert_eq!(ids(&profile.friends), ["new", "other"]);
    }

    #[test]
    fn a_card_with_no_link_to_the_merged_one_is_left_alone() {
        assert!(contact_repoint(&parse("a", &linked(&[("friends", "x")])), "old", "new").is_none());
        assert!(contact_repoint(&card("b", "No profile", &[], &[]), "old", "new").is_none());
    }

    fn conversation(links: &[Option<&str>]) -> String {
        let draft = CoreChatConversationDraft {
            title: "Chat".into(),
            participants: links
                .iter()
                .enumerate()
                .map(|(at, link)| crate::chat_archive::CoreChatParticipant {
                    id: format!("p{at}"),
                    name: format!("Person {at}"),
                    contact_id: link.map(str::to_string),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        chat_conversation_write(&draft, "2026-01-01T00:00:00Z").unwrap()
    }

    #[test]
    fn relinking_a_stored_card_or_chat_rewrites_only_what_pointed_at_the_old_card() {
        use sealbook_protocol::{CHAT_CONVERSATION_CONTENT_TYPE, JSCONTACT_CONTENT_TYPE};
        let now = "2026-02-01T00:00:00Z";

        let card = contact_write(&linked(&[("friends", "old")]), now).unwrap();
        let rewritten = relink_payload(JSCONTACT_CONTENT_TYPE, "third", &card, "old", "new", now)
            .unwrap()
            .unwrap();
        let profile = contact_parse("third", &rewritten).profile.unwrap();
        assert_eq!(profile.friends[0].contact_id.as_deref(), Some("new"));
        assert!(
            relink_payload(JSCONTACT_CONTENT_TYPE, "third", &card, "nobody", "new", now)
                .unwrap()
                .is_none()
        );

        let chat = conversation(&[Some("old"), None]);
        let rewritten = relink_payload(
            CHAT_CONVERSATION_CONTENT_TYPE,
            "chat",
            &chat,
            "old",
            "new",
            now,
        )
        .unwrap()
        .unwrap();
        let parsed = chat_conversation_parse("chat", &rewritten);
        assert_eq!(parsed.participants[0].contact_id.as_deref(), Some("new"));
        assert_eq!(parsed.participants[1].contact_id, None);
        assert!(relink_payload(
            CHAT_CONVERSATION_CONTENT_TYPE,
            "chat",
            &chat,
            "nobody",
            "new",
            now
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn relinking_leaves_other_kinds_of_object_alone() {
        let note = r#"{"@type":"Note","version":1,"title":"old"}"#;
        assert!(relink_payload(
            "application/sealbook.note+json",
            "n",
            note,
            "old",
            "new",
            "2026-02-01T00:00:00Z"
        )
        .unwrap()
        .is_none());
    }
}
