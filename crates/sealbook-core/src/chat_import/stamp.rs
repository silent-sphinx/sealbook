//! The dates and times exports write, read into `YYYY-MM-DDTHH:MM:SS`.

use crate::recurrence::{civil_from_days, days_from_civil};

/// A date and time as written, before the day and month are told apart.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Written {
    pub first: u32,
    pub second: u32,
    pub third: u32,
    hour: u32,
    minute: u32,
    second_of_minute: u32,
}

impl Written {
    fn year_first(&self) -> bool {
        self.first > 31
    }

    /// What this date alone says about the order: `Some(true)` for day first.
    pub(crate) fn order(&self) -> Option<bool> {
        match (self.year_first(), self.first > 12, self.second > 12) {
            (false, true, false) => Some(true),
            (false, false, true) => Some(false),
            _ => None,
        }
    }

    pub(crate) fn is_ambiguous(&self) -> bool {
        !self.year_first() && self.order().is_none()
    }

    /// Seconds since 1970 as if the time were UTC, for ordering times written in
    /// one zone. Only for a date written year first.
    pub(crate) fn order_key(&self) -> i64 {
        days_from_civil(self.first.into(), self.second.into(), self.third.into()) * 86_400
            + i64::from(self.hour * 3_600 + self.minute * 60 + self.second_of_minute)
    }

    /// `None` for a date that does not exist.
    pub(crate) fn local(&self, day_first: bool) -> Option<String> {
        let (year, month, day) = if self.year_first() {
            (self.first, self.second, self.third)
        } else if day_first {
            (self.third, self.second, self.first)
        } else {
            (self.third, self.first, self.second)
        };
        let year = if year < 100 { year + 2000 } else { year };
        let (y, m, d) = (i64::from(year), i64::from(month), i64::from(day));
        let real = (1..=12).contains(&m)
            && d >= 1
            && year <= 9999
            && civil_from_days(days_from_civil(y, m, d)) == (y, m, d);
        real.then(|| {
            format!(
                "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
                self.hour, self.minute, self.second_of_minute
            )
        })
    }
}

fn number(text: &str, max_len: usize) -> Option<u32> {
    let plain =
        !text.is_empty() && text.len() <= max_len && text.bytes().all(|b| b.is_ascii_digit());
    plain.then(|| text.parse().ok()).flatten()
}

fn clock(text: &str) -> Option<(u32, u32, u32)> {
    let lower = text.trim().to_lowercase().replace('.', "");
    let (digits, half) = match (lower.strip_suffix("am"), lower.strip_suffix("pm")) {
        (Some(rest), _) => (rest, Some(false)),
        (_, Some(rest)) => (rest, Some(true)),
        _ => (lower.as_str(), None),
    };
    let mut parts = digits.trim().split(':');
    let mut hour = number(parts.next()?, 2)?;
    let minute = number(parts.next()?, 2)?;
    let second = match parts.next() {
        Some(part) => number(part, 2)?,
        None => 0,
    };
    if parts.next().is_some() || minute > 59 || second > 59 {
        return None;
    }
    if let Some(afternoon) = half {
        if !(1..=12).contains(&hour) {
            return None;
        }
        hour = hour % 12 + if afternoon { 12 } else { 0 };
    }
    (hour < 24).then_some((hour, minute, second))
}

/// Reads `d/m/y, h:mm[:ss] [am]` with `/`, `.` or `-` between the date's fields
/// and a comma, space or `T` before the time.
pub(crate) fn written(text: &str) -> Option<Written> {
    let text = text.trim().replace(['\u{a0}', '\u{202f}'], " ");
    let split = text.find([',', ' ', 'T'])?;
    let (date, time) = text.split_at(split);
    let mut fields = date.split(['/', '.', '-']);
    let first = number(fields.next()?, 4)?;
    let second = number(fields.next()?, 2)?;
    let third = number(fields.next()?, 4)?;
    if fields.next().is_some() {
        return None;
    }
    let (hour, minute, second_of_minute) = clock(&time[1..])?;
    Some(Written {
        first,
        second,
        third,
        hour,
        minute,
        second_of_minute,
    })
}

const MONTHS: [&str; 12] = [
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
];

/// Reads `Jan 5, 2021, 3:04 pm`, with the month in English, short or whole.
pub(crate) fn written_with_month(text: &str) -> Option<Written> {
    let text = text.trim().replace(['\u{a0}', '\u{202f}'], " ");
    let (month, rest) = text.split_once(' ')?;
    let (day, rest) = rest.split_once(',')?;
    let (year, time) = rest.trim_start().split_once([',', ' '])?;
    let month = month.trim_end_matches('.').to_lowercase();
    let month = MONTHS
        .iter()
        .position(|name| month.len() >= 3 && name.starts_with(&month))?;
    let year = number(year, 4).filter(|year| *year >= 1_000)?;
    let (hour, minute, second_of_minute) = clock(time)?;
    Some(Written {
        first: year,
        second: month as u32 + 1,
        third: number(day.trim(), 2)?,
        hour,
        minute,
        second_of_minute,
    })
}

/// The order every date of a file agrees on, and whether none of them says.
pub(crate) fn date_order<'a>(
    dates: impl Iterator<Item = &'a Written>,
    fallback_day_first: bool,
) -> (bool, bool) {
    let mut any_ambiguous = false;
    for date in dates {
        if let Some(order) = date.order() {
            return (order, false);
        }
        any_ambiguous |= date.is_ambiguous();
    }
    (fallback_day_first, any_ambiguous)
}
