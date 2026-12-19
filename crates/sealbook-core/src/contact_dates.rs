//! Which birthdays, anniversaries and other dates on contact cards fall in a
//! range of days.

use serde::{Deserialize, Serialize};

use crate::contact_merge::considered;
use crate::contacts::{CoreContact, CoreContactDateKind};
use crate::recurrence::{civil_from_days, days_from_civil, month_length, parse_day, Day};

const MAX_RANGE_DAYS: i64 = 3_660;

/// A date on a card, on a day it falls in the range asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreContactDateOccurrence {
    pub contact_id: String,
    /// What a list shows for the card.
    pub contact_name: String,
    pub kind: CoreContactDateKind,
    /// `Birthday`, `Anniversary`, the custom date's own label, or `Event`.
    pub label: String,
    /// The date as the card stores it, which with the card tells two of its
    /// dates apart.
    pub stored: String,
    /// The day it falls on, `YYYY-MM-DD`.
    pub day: String,
    /// Years since the stored year, when one is stored and it is in the past.
    pub years: Option<i32>,
}

/// `(year, month, day)` of `YYYY-MM-DD` as the date input writes it, or of the
/// `--MM-DD` and `--MMDD` a vCard import leaves for a date stored without its
/// year. The year is `None` for those. Any other text is `None`.
fn stored_date(text: &str) -> Option<(Option<i64>, i64, i64)> {
    let text = text.trim();
    if !text.is_ascii() {
        return None;
    }
    let digits = |part: &str| {
        part.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| part.parse::<i64>().ok())
            .flatten()
    };
    let (year, rest) = match text.strip_prefix("--") {
        Some(rest) => (None, rest),
        None => {
            let year = digits(text.get(..4)?)?;
            let rest = &text[4..];
            (Some(year), rest.strip_prefix('-').unwrap_or(rest))
        }
    };
    let (month, day) = match rest.len() {
        4 => (&rest[..2], &rest[2..]),
        5 if rest.as_bytes()[2] == b'-' => (&rest[..2], &rest[3..]),
        _ => return None,
    };
    let (month, day) = (digits(month)?, digits(day)?);
    // 29 February is a real day: it is marked on the 28th in a year without one.
    ((1..=12).contains(&month) && day >= 1 && day <= month_length(2000, month))
        .then_some((year, month, day))
}

/// The day a month and day fall on in `year`, 29 February included.
fn on_year(year: i64, month: i64, day: i64) -> Day {
    Day(days_from_civil(
        year,
        month,
        day.min(month_length(year, month)),
    ))
}

fn label_of(kind: CoreContactDateKind, label: Option<&str>) -> String {
    match kind {
        CoreContactDateKind::Birthday => "Birthday".into(),
        CoreContactDateKind::Anniversary => "Anniversary".into(),
        CoreContactDateKind::Custom => label
            .map(str::trim)
            .filter(|label| !label.is_empty())
            .unwrap_or("Event")
            .into(),
    }
}

/// The dates on live cards that fall on a day from `first` to `last`, both
/// `YYYY-MM-DD` and both included, soonest first and by name within a day.
///
/// Archived, trashed and unreadable cards are left out, as are dates that are
/// not a real day. A date repeats every year, so one in a range that spans a
/// new year can fall twice. Nothing is returned for a range that is backwards,
/// not a pair of days, or longer than ten years.
pub fn contact_dates_between<'a>(
    contacts: impl IntoIterator<Item = &'a CoreContact>,
    first: &str,
    last: &str,
) -> Vec<CoreContactDateOccurrence> {
    let (Some(first), Some(last)) = (parse_day(first), parse_day(last)) else {
        return Vec::new();
    };
    if last < first || last.0 - first.0 > MAX_RANGE_DAYS {
        return Vec::new();
    }
    let (first_year, _, _) = civil_from_days(first.0);
    let (last_year, _, _) = civil_from_days(last.0);

    let mut found = Vec::new();
    for contact in contacts.into_iter().filter(|contact| considered(contact)) {
        for date in &contact.dates {
            let Some((stored_year, month, day)) = stored_date(&date.date) else {
                continue;
            };
            for year in first_year..=last_year {
                let falls = on_year(year, month, day);
                if falls < first || falls > last {
                    continue;
                }
                found.push(CoreContactDateOccurrence {
                    contact_id: contact.id.clone(),
                    contact_name: contact.display_name.clone(),
                    kind: date.kind,
                    label: label_of(date.kind, date.label.as_deref()),
                    stored: date.date.clone(),
                    day: crate::recurrence::format_day(falls),
                    years: stored_year
                        .map(|stored| year - stored)
                        .filter(|years| *years > 0)
                        .and_then(|years| i32::try_from(years).ok()),
                });
            }
        }
    }
    found.sort_by_cached_key(|date| {
        (
            date.day.clone(),
            date.contact_name.to_lowercase(),
            date.contact_id.clone(),
            date.stored.clone(),
        )
    });
    found
}

#[cfg(feature = "uniffi")]
pub mod ffi {
    use super::CoreContactDateOccurrence;
    use crate::CoreContact;

    #[uniffi::export(name = "contact_dates_between")]
    pub fn contact_dates_between(
        contacts: Vec<CoreContact>,
        first: String,
        last: String,
    ) -> Vec<CoreContactDateOccurrence> {
        super::contact_dates_between(&contacts, &first, &last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contacts::{contact_parse, contact_write, CoreContactDate, CoreContactDraft};

    fn dated(kind: CoreContactDateKind, label: Option<&str>, date: &str) -> CoreContactDate {
        CoreContactDate {
            kind,
            label: label.map(str::to_string),
            date: date.into(),
            extra: None,
        }
    }

    fn card(id: &str, name: &str, dates: Vec<CoreContactDate>) -> CoreContact {
        let draft = CoreContactDraft {
            name: name.into(),
            dates,
            ..Default::default()
        };
        contact_parse(id, &contact_write(&draft, "2026-01-01T00:00:00Z").unwrap())
    }

    fn birthday(id: &str, name: &str, date: &str) -> CoreContact {
        card(
            id,
            name,
            vec![dated(CoreContactDateKind::Birthday, None, date)],
        )
    }

    fn days(found: &[CoreContactDateOccurrence]) -> Vec<(&str, &str, Option<i32>)> {
        found
            .iter()
            .map(|d| (d.contact_id.as_str(), d.day.as_str(), d.years))
            .collect()
    }

    #[test]
    fn a_date_falls_on_its_day_in_the_range_with_the_years_since_its_year() {
        let cards = [birthday("a", "Ada", "1990-03-10")];
        let found = contact_dates_between(&cards, "2026-03-01", "2026-03-31");
        assert_eq!(days(&found), [("a", "2026-03-10", Some(36))]);
        assert_eq!(found[0].label, "Birthday");
        assert_eq!(found[0].contact_name, "Ada");
        assert_eq!(found[0].stored, "1990-03-10");
    }

    #[test]
    fn both_ends_of_the_range_count_and_nothing_outside_it() {
        let cards = [
            birthday("a", "Ada", "1990-03-10"),
            birthday("b", "Bea", "1990-03-12"),
            birthday("c", "Cy", "1990-03-13"),
            birthday("d", "Di", "1990-03-09"),
        ];
        let found = contact_dates_between(&cards, "2026-03-10", "2026-03-12");
        assert_eq!(
            days(&found),
            [("a", "2026-03-10", Some(36)), ("b", "2026-03-12", Some(36))]
        );
    }

    #[test]
    fn a_range_over_a_new_year_finds_dates_either_side_of_it() {
        let cards = [
            birthday("a", "Ada", "1990-12-30"),
            birthday("b", "Bea", "1990-01-02"),
        ];
        let found = contact_dates_between(&cards, "2026-12-28", "2027-01-05");
        assert_eq!(
            days(&found),
            [("a", "2026-12-30", Some(36)), ("b", "2027-01-02", Some(37))]
        );
    }

    #[test]
    fn a_29_february_falls_on_the_28th_unless_the_year_has_one() {
        let cards = [birthday("a", "Leap", "2000-02-29")];
        let plain = contact_dates_between(&cards, "2027-02-01", "2027-03-01");
        assert_eq!(days(&plain), [("a", "2027-02-28", Some(27))]);
        let leap = contact_dates_between(&cards, "2028-02-01", "2028-03-01");
        assert_eq!(days(&leap), [("a", "2028-02-29", Some(28))]);
    }

    #[test]
    fn a_date_without_a_year_has_no_years_and_the_import_forms_are_read() {
        let cards = [
            birthday("a", "Ada", "--03-10"),
            birthday("b", "Bea", "--0311"),
            birthday("c", "Cy", "1990-0312"),
        ];
        let found = contact_dates_between(&cards, "2026-03-01", "2026-03-31");
        assert_eq!(
            days(&found),
            [
                ("a", "2026-03-10", None),
                ("b", "2026-03-11", None),
                ("c", "2026-03-12", Some(36)),
            ]
        );
    }

    #[test]
    fn a_year_that_is_not_in_the_past_gives_no_years() {
        let cards = [
            birthday("a", "Ada", "2026-03-10"),
            birthday("b", "Bea", "2030-03-10"),
        ];
        let found = contact_dates_between(&cards, "2026-03-01", "2026-03-31");
        assert_eq!(
            days(&found),
            [("a", "2026-03-10", None), ("b", "2026-03-10", None)]
        );
    }

    #[test]
    fn dates_that_are_not_real_days_are_left_out() {
        let cards = [
            birthday("a", "Ada", "1990-02-30"),
            birthday("b", "Bea", "1990-13-01"),
            birthday("c", "Cy", "soon"),
            birthday("d", "Di", ""),
            birthday("e", "Ed", "--02-30"),
        ];
        assert!(contact_dates_between(&cards, "2026-01-01", "2026-12-31").is_empty());
    }

    #[test]
    fn archived_trashed_and_unreadable_cards_stay_quiet() {
        let mut archived = birthday("a", "Ada", "1990-03-10");
        archived.archived = true;
        let mut trashed = birthday("b", "Bea", "1990-03-10");
        trashed.trashed_at = Some("2026-01-01T00:00:00Z".into());
        let mut unreadable = birthday("c", "Cy", "1990-03-10");
        unreadable.readable = false;
        let live = birthday("d", "Di", "1990-03-10");
        let found = contact_dates_between(
            &[archived, trashed, unreadable, live],
            "2026-03-10",
            "2026-03-10",
        );
        assert_eq!(days(&found), [("d", "2026-03-10", Some(36))]);
    }

    #[test]
    fn a_day_lists_by_name_and_every_kind_of_date_is_labelled() {
        let cards = [
            card(
                "b",
                "bea",
                vec![dated(CoreContactDateKind::Anniversary, None, "2015-05-05")],
            ),
            card(
                "a",
                "Ada",
                vec![
                    dated(CoreContactDateKind::Custom, Some("  Moved in "), "--05-05"),
                    dated(CoreContactDateKind::Custom, None, "--05-04"),
                ],
            ),
        ];
        let found = contact_dates_between(&cards, "2026-05-04", "2026-05-05");
        let labels: Vec<_> = found
            .iter()
            .map(|d| (d.contact_name.as_str(), d.day.as_str(), d.label.as_str()))
            .collect();
        assert_eq!(
            labels,
            [
                ("Ada", "2026-05-04", "Event"),
                ("Ada", "2026-05-05", "Moved in"),
                ("bea", "2026-05-05", "Anniversary"),
            ]
        );
    }

    #[test]
    fn a_range_that_is_backwards_unreadable_or_too_long_finds_nothing() {
        let cards = [birthday("a", "Ada", "1990-03-10")];
        assert!(contact_dates_between(&cards, "2026-03-31", "2026-03-01").is_empty());
        assert!(contact_dates_between(&cards, "march", "2026-03-31").is_empty());
        assert!(contact_dates_between(&cards, "2026-03-01", "2046-03-31").is_empty());
        assert_eq!(
            contact_dates_between(&cards, "2026-03-10", "2026-03-10").len(),
            1
        );
    }
}
