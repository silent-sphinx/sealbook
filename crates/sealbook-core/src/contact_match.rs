//! Suggests which contact a participant of an imported chat is.
//!
//! A match is offered only when exactly one contact fits, so an import never
//! picks between two people who share a number or a name.

use serde::{Deserialize, Serialize};

use crate::contact_search::digits;
use crate::order::name_key;
use crate::{contact_parse, CoreChatParticipant, CoreChatRow};

/// Digits compared from the end, so a number with a country code matches the
/// same number written locally.
const PHONE_SUFFIX: usize = 9;
/// Shorter than this is not a phone number.
const PHONE_MIN: usize = 6;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreContactMatch {
    pub participant_id: String,
    pub contact_id: String,
    /// True for a phone number or email address, false for a name alone.
    pub exact: bool,
}

fn phone_key(text: &str) -> Option<String> {
    let phone_like = text
        .chars()
        .all(|c| c.is_ascii_digit() || " +-().\u{a0}\u{202f}".contains(c));
    if !phone_like {
        return None;
    }
    let all = digits(text);
    let trimmed = all.trim_start_matches('0');
    if trimmed.len() < PHONE_MIN {
        return None;
    }
    let start = trimmed.len().saturating_sub(PHONE_SUFFIX);
    Some(trimmed[start..].to_string())
}

fn email_key(text: &str) -> Option<String> {
    let text = text.trim();
    text.split_once('@')
        .filter(|(local, domain)| !local.is_empty() && domain.contains('.'))
        .map(|_| text.to_lowercase())
}

fn address_keys<'a>(addresses: impl Iterator<Item = &'a str>) -> Vec<String> {
    addresses
        .filter_map(|address| email_key(address).or_else(|| phone_key(address)))
        .collect()
}

fn only<'a>(mut matching: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let first = matching.next()?;
    matching.next().is_none().then_some(first)
}

/// At most one suggestion per participant other than this account's owner.
pub fn chat_contact_matches(
    participants: &[CoreChatParticipant],
    contacts: &[CoreChatRow],
) -> Vec<CoreContactMatch> {
    let contacts: Vec<(String, String, Vec<String>)> = contacts
        .iter()
        .map(|row| {
            let contact = contact_parse(&row.id, &row.raw);
            let addresses = contact
                .emails
                .iter()
                .chain(&contact.phones)
                .map(|channel| channel.value.as_str());
            let keys = address_keys(addresses);
            (contact.id, name_key(&contact.name), keys)
        })
        .collect();

    participants
        .iter()
        .filter(|participant| !participant.is_self)
        .filter_map(|participant| {
            // An export names an unsaved sender by their number.
            let keys = address_keys(
                participant
                    .addresses
                    .iter()
                    .map(String::as_str)
                    .chain([participant.name.as_str()]),
            );
            let by_address = only(
                contacts
                    .iter()
                    .filter(|(_, _, theirs)| theirs.iter().any(|key| keys.contains(key)))
                    .map(|(id, _, _)| id.as_str()),
            );
            let name = name_key(&participant.name);
            let by_name = || {
                only(
                    contacts
                        .iter()
                        .filter(|(_, theirs, _)| !name.is_empty() && *theirs == name)
                        .map(|(id, _, _)| id.as_str()),
                )
            };
            let (contact, exact) = match by_address {
                Some(contact) => (contact, true),
                None => (by_name()?, false),
            };
            Some(CoreContactMatch {
                participant_id: participant.id.clone(),
                contact_id: contact.to_string(),
                exact,
            })
        })
        .collect()
}

#[cfg(feature = "uniffi")]
pub mod ffi {
    use super::CoreContactMatch;
    use crate::{CoreChatParticipant, CoreChatRow};

    #[uniffi::export(name = "chat_contact_matches")]
    pub fn chat_contact_matches(
        participants: Vec<CoreChatParticipant>,
        contacts: Vec<CoreChatRow>,
    ) -> Vec<CoreContactMatch> {
        super::chat_contact_matches(&participants, &contacts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact(id: &str, name: &str, phone: &str, email: &str) -> CoreChatRow {
        let raw = serde_json::json!({
            "@type": "Card",
            "version": "1.0",
            "name": { "full": name },
            "phones": { "p1": { "number": phone } },
            "emails": { "e1": { "address": email } },
        });
        CoreChatRow {
            id: id.into(),
            raw: raw.to_string(),
        }
    }

    fn participant(id: &str, name: &str, address: &str) -> CoreChatParticipant {
        CoreChatParticipant {
            alias: None,
            id: id.into(),
            name: name.into(),
            addresses: vec![address.into()],
            ..Default::default()
        }
    }

    #[test]
    fn matches_numbers_across_formats_and_refuses_a_shared_one() {
        let contacts = [
            contact("a", "Anna Berg", "07700 900123", "anna@example.com"),
            contact("b", "Bo", "+44 7700 900999", "bo@example.com"),
            contact("c", "Cy", "+44 7700 900999", "cy@example.com"),
        ];
        let participants = [
            participant("p1", "+44 7700 900123", ""),
            participant("p2", "someone", "+447700900999"),
            participant("p3", "BO", "BO@Example.com "),
            participant("p4", "anna berg", ""),
        ];
        let found = chat_contact_matches(&participants, &contacts);
        let summary: Vec<_> = found
            .iter()
            .map(|m| (m.participant_id.as_str(), m.contact_id.as_str(), m.exact))
            .collect();
        assert_eq!(
            summary,
            [("p1", "a", true), ("p3", "b", true), ("p4", "a", false)]
        );
    }
}
