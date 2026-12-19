//! vCard import and export.
//!
//! One reader and one writer for every client, so a file imports to the same
//! cards and a card exports to the same lines wherever it is done. The reader is
//! lenient: a line it does not know is skipped, a card with no usable name is
//! dropped, and a damaged profile line loses the profile and not the card.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::contact_profile::{profile_parse, profile_write};
use crate::contacts::{
    resolve_address_book_id, CoreChannelKind, CoreContactAddress, CoreContactChannel,
    CoreContactDate, CoreContactDateKind, CoreContactDraft, CoreContactSocial, CoreContactWork,
};

struct Prop {
    /// The `item1` of `item1.TEL`, which ties a line to its `X-ABLabel`.
    group: Option<String>,
    name: String,
    /// In the order first seen; a repeated key keeps its place and takes the later value.
    params: Vec<(String, String)>,
    value: String,
}

impl Prop {
    /// A parameter's value, where it has one that is not empty.
    fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
            .filter(|value| !value.is_empty())
    }
}

/// What a script engine's `trim` removes: Unicode space, plus the byte order mark.
pub(crate) fn trim(text: &str) -> &str {
    text.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}

pub(crate) fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n' | 'N') => out.push('\n'),
            Some(escaped @ (',' | ';' | '\\')) => out.push(escaped),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    trim(&out).to_string()
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace("\r\n", "\\n")
        .replace(['\n', '\r'], "\\n")
}

/// A value for a parameter such as `TYPE=`, where escaping cannot help: the
/// characters that end or split a parameter, or a line, are dropped.
fn param_value(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, ':' | ';' | ',' | '"' | '\\'))
        .collect()
}

fn normalize_date(raw: &str) -> String {
    let clean = trim(raw);
    if clean.len() == 8 && clean.bytes().all(|b| b.is_ascii_digit()) {
        return format!("{}-{}-{}", &clean[..4], &clean[4..6], &clean[6..]);
    }
    if let Some(rest) = clean.strip_prefix("--") {
        if rest.len() == 4 && rest.bytes().all(|b| b.is_ascii_digit()) {
            return format!("--{}-{}", &rest[..2], &rest[2..]);
        }
    }
    clean.to_string()
}

/// A date line's value. Apple writes a date with no year under a stand-in year,
/// which the parameter names.
fn date_of(prop: &Prop) -> String {
    let date = normalize_date(&unescape(&prop.value));
    prop.param("X-APPLE-OMIT-YEAR")
        .and_then(|year| date.strip_prefix(year))
        .filter(|rest| rest.starts_with('-'))
        .map(|rest| format!("-{rest}"))
        .unwrap_or(date)
}

/// The labels of a card's grouped lines, by group. Apple wraps its stock ones,
/// as in `_$!<Work>!$_`.
fn group_labels(props: &[Prop]) -> HashMap<&str, String> {
    props
        .iter()
        .filter(|prop| prop.name == "X-ABLABEL")
        .filter_map(|prop| {
            let text = unescape(&prop.value);
            let label = text
                .strip_prefix("_$!<")
                .and_then(|rest| rest.strip_suffix(">!$_"))
                .unwrap_or(&text);
            Some((prop.group.as_deref()?, some(trim(label))?))
        })
        .collect()
}

fn labelled_kind(label: &str) -> (CoreChannelKind, Option<String>) {
    match label.to_lowercase().as_str() {
        "work" => (CoreChannelKind::Work, None),
        "home" => (CoreChannelKind::Home, None),
        "mobile" => (CoreChannelKind::Mobile, None),
        _ => (CoreChannelKind::Custom, Some(label.to_string())),
    }
}

fn parse_line(raw: &str) -> Option<Prop> {
    let (left, value) = raw.split_once(':')?;
    let mut parts = left.split(';');
    let name = trim(parts.next().unwrap_or("")).to_uppercase();
    let (group, name) = match name.split_once('.') {
        Some((group, name)) => (Some(group.to_string()), name.to_string()),
        None => (None, name),
    };
    let mut params: Vec<(String, String)> = Vec::new();
    for part in parts {
        let part = trim(part);
        if part.is_empty() {
            continue;
        }
        let (key, value) = match part.split_once('=') {
            Some((key, value)) => (trim(key).to_uppercase(), trim(value).to_string()),
            None => (part.to_uppercase(), "true".to_string()),
        };
        // These say nothing about whose channel it is, and would replace a
        // `TYPE=HOME` before them.
        if key == "TYPE"
            && ["pref", "voice", "internet"]
                .iter()
                .any(|word| value.eq_ignore_ascii_case(word))
        {
            continue;
        }
        match params.iter_mut().find(|(name, _)| *name == key) {
            Some(slot) => slot.1 = value,
            None => params.push((key, value)),
        }
    }
    Some(Prop {
        group,
        name,
        params,
        value: value.to_string(),
    })
}

/// The unescaped fields of a `;` separated value, missing ones as empty text.
fn fields(value: &str) -> Vec<String> {
    value.split(';').map(unescape).collect()
}

fn field(parts: &[String], index: usize) -> &str {
    parts.get(index).map(String::as_str).unwrap_or("")
}

fn some(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_string())
}

fn channel(kind: CoreChannelKind, label: Option<String>, value: String) -> CoreContactChannel {
    CoreContactChannel {
        kind,
        label,
        value,
        extra: None,
    }
}

/// A card or row the file held that had nothing to name it by, so a host can say
/// how many were left out rather than lose them quietly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreContactSkipped {
    pub label: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreContactImport {
    pub contacts: Vec<CoreContactDraft>,
    pub skipped: Vec<CoreContactSkipped>,
}

pub(crate) const NO_NAME: &str = "it has no name, email or phone number";

/// The cards in a vCard file, as drafts for `address_book_id`.
pub fn vcard_parse(text: &str, address_book_id: &str) -> Vec<CoreContactDraft> {
    vcard_import(text, address_book_id).contacts
}

/// The cards in a vCard file, and the ones that could not be used.
pub fn vcard_import(text: &str, address_book_id: &str) -> CoreContactImport {
    if text.len() > crate::contact_json::MAX_IMPORT_BYTES {
        return crate::contact_json::too_large();
    }
    let unfolded = text
        .replace("\r\n ", "")
        .replace("\r\n\t", "")
        .replace("\n ", "")
        .replace("\n\t", "");
    let book = resolve_address_book_id(Some(address_book_id.to_string()));

    let mut cards = Vec::new();
    let mut skipped = Vec::new();
    let mut seen = 0;
    let mut in_card = false;
    let mut props: Vec<Prop> = Vec::new();

    for line in unfolded.split('\n') {
        let line = trim(line);
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("BEGIN:VCARD") {
            in_card = true;
            props.clear();
            continue;
        }
        if line.eq_ignore_ascii_case("END:VCARD") {
            if in_card && !props.is_empty() {
                seen += 1;
                if seen > crate::contact_json::MAX_IMPORTED_CONTACTS {
                    return crate::contact_json::too_many();
                }
                keep(&mut cards, &mut skipped, seen, build(&props, &book));
            }
            in_card = false;
            props.clear();
            continue;
        }
        if in_card {
            props.extend(parse_line(line));
        }
    }

    // A single card whose BEGIN and END lines are missing.
    if cards.is_empty() && skipped.is_empty() && !props.is_empty() {
        keep(&mut cards, &mut skipped, 1, build(&props, &book));
    }
    CoreContactImport {
        contacts: cards,
        skipped,
    }
}

fn keep(
    cards: &mut Vec<CoreContactDraft>,
    skipped: &mut Vec<CoreContactSkipped>,
    number: usize,
    card: Option<CoreContactDraft>,
) {
    match card {
        Some(card) => cards.push(card),
        None => skipped.push(CoreContactSkipped {
            label: format!("Card {number}"),
            reason: NO_NAME.to_string(),
        }),
    }
}

fn build(props: &[Prop], book: &str) -> Option<CoreContactDraft> {
    let mut full = String::new();
    let mut family = String::new();
    let mut given = String::new();
    let mut nickname = String::new();
    let mut pronouns = String::new();
    let mut notes = String::new();
    let mut avatar = None;
    let mut profile = None;
    let mut created_at = None;
    let mut emails = Vec::new();
    let mut phones = Vec::new();
    let mut dates = Vec::new();
    let mut socials = Vec::new();
    let mut addresses = Vec::new();
    let mut organization = String::new();
    let mut title = String::new();

    let labels = group_labels(props);

    for prop in props {
        let group_label = prop.group.as_deref().and_then(|group| labels.get(group));
        match prop.name.as_str() {
            "FN" => full = unescape(&prop.value),
            "N" => {
                let parts = fields(&prop.value);
                family = field(&parts, 0).to_string();
                given = field(&parts, 1).to_string();
            }
            "NICKNAME" => nickname = unescape(&prop.value),
            "X-PRONOUNS" | "PRONOUNS" => pronouns = unescape(&prop.value),
            "EMAIL" => {
                let value = unescape(&prop.value);
                if value.is_empty() {
                    continue;
                }
                let kind = prop
                    .param("TYPE")
                    .or_else(|| prop.params.first().map(|(key, _)| key.as_str()))
                    .unwrap_or("")
                    .to_lowercase();
                let (kind, label) = if let Some(label) = group_label {
                    labelled_kind(label)
                } else if kind.contains("work") {
                    (CoreChannelKind::Work, None)
                } else if kind.contains("home") || kind.is_empty() {
                    (CoreChannelKind::Home, None)
                } else {
                    (CoreChannelKind::Custom, Some(kind))
                };
                emails.push(channel(kind, label, value));
            }
            "TEL" => {
                let value = unescape(&prop.value);
                if value.is_empty() {
                    continue;
                }
                let kind = match prop.param("TYPE") {
                    Some(kind) => kind.to_string(),
                    None => prop
                        .params
                        .iter()
                        .map(|(key, _)| key.as_str())
                        .collect::<Vec<_>>()
                        .join(","),
                }
                .to_lowercase();
                let (kind, label) = if let Some(label) = group_label {
                    labelled_kind(label)
                } else if kind.contains("cell") || kind.contains("mobile") {
                    (CoreChannelKind::Mobile, None)
                } else if kind.contains("work") {
                    (CoreChannelKind::Work, None)
                } else if kind.contains("home") {
                    (CoreChannelKind::Home, None)
                } else if kind.is_empty() {
                    (CoreChannelKind::Mobile, None)
                } else {
                    (CoreChannelKind::Custom, Some(kind))
                };
                phones.push(channel(kind, label, value));
            }
            "BDAY" | "ANNIVERSARY" | "X-ANNIVERSARY" => {
                let date = date_of(prop);
                if !date.is_empty() {
                    let kind = if prop.name == "BDAY" {
                        CoreContactDateKind::Birthday
                    } else {
                        CoreContactDateKind::Anniversary
                    };
                    dates.push(CoreContactDate {
                        kind,
                        label: None,
                        date,
                        extra: None,
                    });
                }
            }
            "X-DATE" => {
                let date = date_of(prop);
                if !date.is_empty() {
                    let label = prop
                        .param("LABEL")
                        .or_else(|| prop.param("TYPE"))
                        .unwrap_or("Event");
                    dates.push(CoreContactDate {
                        kind: CoreContactDateKind::Custom,
                        label: some(&unescape(label)),
                        date,
                        extra: None,
                    });
                }
            }
            "X-ABDATE" => {
                let date = date_of(prop);
                if !date.is_empty() {
                    let label = group_label.map_or("Event", String::as_str);
                    let (kind, label) = if label.eq_ignore_ascii_case("anniversary") {
                        (CoreContactDateKind::Anniversary, None)
                    } else {
                        (CoreContactDateKind::Custom, Some(label.to_string()))
                    };
                    dates.push(CoreContactDate {
                        kind,
                        label,
                        date,
                        extra: None,
                    });
                }
            }
            "X-SOCIALPROFILE" => {
                let handle = unescape(&prop.value);
                if !handle.is_empty() {
                    let platform = prop
                        .param("TYPE")
                        .or_else(|| prop.param("SERVICE"))
                        .unwrap_or("Profile");
                    socials.push(CoreContactSocial {
                        platform: unescape(platform),
                        handle,
                        extra: None,
                    });
                }
            }
            "NOTE" => {
                let note = unescape(&prop.value);
                if !note.is_empty() {
                    notes = if notes.is_empty() {
                        note
                    } else {
                        format!("{notes}\n\n{note}")
                    };
                }
            }
            "ADR" => {
                // Post office box; extended; street; locality; region; code; country.
                let parts = fields(&prop.value);
                let street2 = field(&parts, 1);
                let street = field(&parts, 2);
                let street1 = if street.is_empty() { street2 } else { street };
                let street2 = if !street.is_empty() && !street2.is_empty() {
                    street2
                } else {
                    ""
                };
                let kind = prop
                    .param("TYPE")
                    .or_else(|| prop.params.first().map(|(key, _)| key.as_str()))
                    .unwrap_or("")
                    .to_lowercase();
                let (kind, label) = if let Some(label) = group_label {
                    labelled_kind(label)
                } else if kind.contains("work") {
                    (CoreChannelKind::Work, None)
                } else if kind.contains("home") || kind.is_empty() || kind == "postal" {
                    (CoreChannelKind::Home, None)
                } else {
                    (CoreChannelKind::Custom, Some(kind))
                };
                let row = CoreContactAddress {
                    kind,
                    label,
                    street1: some(street1),
                    street2: some(street2),
                    locality: some(field(&parts, 3)),
                    region: some(field(&parts, 4)),
                    postcode: some(field(&parts, 5)),
                    country: some(field(&parts, 6)),
                    ..Default::default()
                };
                if !row.is_blank() {
                    addresses.push(row);
                }
            }
            "ORG" => organization = field(&fields(&prop.value), 0).to_string(),
            "TITLE" => title = unescape(&prop.value),
            "X-CREATED" | "CREATED" => created_at = some(&unescape(&prop.value)),
            "X-SEALBOOK-PROFILE" => {
                if let Some(parsed) = profile_parse(&unescape(&prop.value)) {
                    profile = Some(parsed);
                }
            }
            "PHOTO" => {
                let raw = trim(&prop.value);
                if raw.is_empty() {
                    continue;
                }
                let lower = raw.to_lowercase();
                let value = if lower.starts_with("data:")
                    || lower.starts_with("http://")
                    || lower.starts_with("https://")
                {
                    raw.to_string()
                } else {
                    let kind = prop.param("TYPE").unwrap_or("jpeg").to_lowercase();
                    let mime = if kind.contains("png") {
                        "image/png"
                    } else if kind.contains("webp") {
                        "image/webp"
                    } else {
                        "image/jpeg"
                    };
                    let body: String = raw.split_whitespace().collect();
                    if !body
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                    {
                        continue;
                    }
                    format!("data:{mime};base64,{body}")
                };
                avatar = crate::contact_json::safe_avatar(value);
            }
            _ => {}
        }
    }

    let mut name = full;
    if name.is_empty() {
        name = trim(&format!("{given} {family}")).to_string();
    }
    if name.is_empty() {
        if let Some(first) = emails.first() {
            name = first.value.split('@').next().unwrap_or("").to_string();
        }
    }
    if name.is_empty() {
        if let Some(first) = phones.first() {
            name = first.value.clone();
        }
    }
    if name.is_empty() {
        return None;
    }

    let work = if organization.is_empty() && title.is_empty() {
        Vec::new()
    } else {
        vec![CoreContactWork {
            organization,
            title: some(&title),
            extra: None,
            ..Default::default()
        }]
    };

    Some(CoreContactDraft {
        name,
        nickname: some(&nickname),
        pronouns: some(&pronouns),
        emails,
        phones,
        addresses,
        work,
        dates,
        socials,
        notes: some(&notes),
        avatar,
        profile,
        address_book_id: book.to_string(),
        created_at,
        ..CoreContactDraft::default()
    })
}

/// A vCard 3.0 file holding `contacts`.
///
/// There is no standard spelling for the relationship sections, so they travel
/// as one vendor property: other readers ignore it, and a Sealbook round trip
/// keeps them.
pub fn vcard_write(contacts: &[CoreContactDraft]) -> String {
    contacts
        .iter()
        .map(card)
        .collect::<Vec<_>>()
        .join("\r\n\r\n")
}

fn card(c: &CoreContactDraft) -> String {
    let mut lines = vec![
        "BEGIN:VCARD".to_string(),
        "VERSION:3.0".to_string(),
        format!("FN:{}", escape(&c.name)),
    ];

    let words: Vec<&str> = trim(&c.name).split_whitespace().collect();
    if words.len() > 1 {
        lines.push(format!(
            "N:{};{};;;",
            escape(&words[1..].join(" ")),
            escape(words[0])
        ));
    } else {
        lines.push(format!("N:{};;;;", escape(&c.name)));
    }

    if let Some(nickname) = c.nickname.as_deref().filter(|v| !v.is_empty()) {
        lines.push(format!("NICKNAME:{}", escape(nickname)));
    }
    if let Some(pronouns) = c.pronouns.as_deref().filter(|v| !v.is_empty()) {
        lines.push(format!("X-PRONOUNS:{}", escape(pronouns)));
    }

    for email in &c.emails {
        let value = trim(&email.value);
        if value.is_empty() {
            continue;
        }
        let kind = match (&email.kind, email.label.as_deref()) {
            (CoreChannelKind::Work, _) => "WORK".to_string(),
            (CoreChannelKind::Custom, Some(label)) if !param_value(label).is_empty() => {
                param_value(label).to_uppercase()
            }
            _ => "HOME".to_string(),
        };
        lines.push(format!("EMAIL;TYPE={kind}:{}", escape(value)));
    }

    for phone in &c.phones {
        let value = trim(&phone.value);
        if value.is_empty() {
            continue;
        }
        let kind = match (&phone.kind, phone.label.as_deref()) {
            (CoreChannelKind::Mobile, _) => "CELL".to_string(),
            (CoreChannelKind::Work, _) => "WORK".to_string(),
            (CoreChannelKind::Custom, Some(label)) if !param_value(label).is_empty() => {
                param_value(label).to_uppercase()
            }
            _ => "HOME".to_string(),
        };
        lines.push(format!("TEL;TYPE={kind}:{}", escape(value)));
    }

    for date in &c.dates {
        if date.date.is_empty() {
            continue;
        }
        let value = escape(&date.date);
        lines.push(match date.kind {
            CoreContactDateKind::Birthday => format!("BDAY:{value}"),
            CoreContactDateKind::Anniversary => format!("ANNIVERSARY:{value}"),
            CoreContactDateKind::Custom => {
                let label = date.label.as_deref().filter(|v| !v.is_empty());
                let label = param_value(label.unwrap_or("Event"));
                let label = if label.is_empty() { "Event" } else { &label };
                format!("X-DATE;LABEL={label}:{value}")
            }
        });
    }

    for social in &c.socials {
        if social.handle.is_empty() {
            continue;
        }
        lines.push(format!(
            "X-SOCIALPROFILE;TYPE={}:{}",
            param_value(&social.platform),
            escape(&social.handle)
        ));
    }

    for address in &c.addresses {
        if address.is_blank() || !(address.current || address.end.is_none()) {
            continue;
        }
        let part = |value: &Option<String>| escape(value.as_deref().map(trim).unwrap_or(""));
        let (extended, street) = (part(&address.street2), part(&address.street1));
        let (locality, region) = (part(&address.locality), part(&address.region));
        let (postcode, country) = (part(&address.postcode), part(&address.country));
        let label: String = address
            .label
            .as_deref()
            .unwrap_or("")
            .chars()
            .filter(|c| c.is_alphanumeric() || *c == '-')
            .collect();
        let kind = match address.kind {
            CoreChannelKind::Work => "WORK".to_string(),
            CoreChannelKind::Custom if !label.is_empty() => label.to_uppercase(),
            _ => "HOME".to_string(),
        };
        lines.push(format!(
            "ADR;TYPE={kind}:;{extended};{street};{locality};{region};{postcode};{country}"
        ));
    }

    for work in c
        .work
        .iter()
        .filter(|work| work.current || work.end.is_none())
    {
        let organization = trim(&work.organization);
        if !organization.is_empty() {
            lines.push(format!("ORG:{}", escape(organization)));
        }
        if let Some(title) = work.title.as_deref().map(trim).filter(|v| !v.is_empty()) {
            lines.push(format!("TITLE:{}", escape(title)));
        }
    }

    if let Some(avatar) = c.avatar.as_deref().filter(|v| !v.is_empty()) {
        lines.push(photo(avatar));
    }

    if let Some(notes) = c.notes.as_deref().filter(|v| !v.is_empty()) {
        lines.push(format!("NOTE:{}", escape(notes)));
    }

    if let Some(profile) = c.profile.as_ref().and_then(profile_write) {
        lines.push(format!("X-SEALBOOK-PROFILE:{}", escape(&profile)));
    }

    if let Some(created) = c.created_at.as_deref().filter(|v| !v.is_empty()) {
        lines.push(format!("X-CREATED:{}", escape(created)));
    }

    lines.push("END:VCARD".to_string());
    lines.join("\r\n")
}

fn photo(avatar: &str) -> String {
    if !avatar.starts_with("data:") {
        return format!("PHOTO;VALUE=uri:{avatar}");
    }
    let image = avatar
        .strip_prefix("data:image/")
        .and_then(|rest| rest.split_once(";base64,"))
        .filter(|(format, body)| {
            !format.is_empty()
                && format
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
                && !body.is_empty()
                && !body.contains('\n')
        });
    match image {
        Some((format, body)) => format!("PHOTO;ENCODING=b;TYPE={}:{body}", format.to_uppercase()),
        None => format!("PHOTO:{avatar}"),
    }
}

/// Everything above, in the shapes the bindings can carry.
#[cfg(feature = "uniffi")]
pub mod ffi {
    use super::CoreContactImport;
    use crate::contacts::CoreContactDraft;

    #[uniffi::export(name = "vcard_import")]
    pub fn vcard_import(text: String, address_book_id: String) -> CoreContactImport {
        super::vcard_import(&text, &address_book_id)
    }

    #[uniffi::export(name = "vcard_write")]
    pub fn vcard_write(contacts: Vec<CoreContactDraft>) -> String {
        super::vcard_write(&contacts)
    }
}
