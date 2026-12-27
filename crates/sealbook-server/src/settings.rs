//! Settings read from the environment.
//!
//! A value that cannot be read stops the server from starting. Falling back to
//! the default instead tells an operator nothing, and the default is often the
//! permissive choice: a mistyped quota used to mean no quota.

use std::env::VarError;

use anyhow::{bail, Context};

/// A setting's value, or `None` if it is unset or blank.
///
/// Blank counts as unset because that is what a compose file passes on for a
/// variable its own environment lacks.
pub(crate) fn read(name: &str) -> anyhow::Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value.trim().to_string()).filter(|value| !value.is_empty())),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => bail!("{name} is not valid text"),
    }
}

pub(crate) fn positive(name: &str, default: i64) -> anyhow::Result<i64> {
    match read(name)? {
        Some(value) => parse_positive(name, &value),
        None => Ok(default),
    }
}

pub(crate) fn flag(name: &str) -> anyhow::Result<bool> {
    match read(name)? {
        Some(value) => parse_flag(name, &value),
        None => Ok(false),
    }
}

fn parse_positive(name: &str, value: &str) -> anyhow::Result<i64> {
    value
        .parse::<i64>()
        .ok()
        .filter(|number| *number > 0)
        .with_context(|| {
            format!(
                "invalid {name}={value}; expected a whole number above 0 with no unit, \
                 or leave it unset for the default"
            )
        })
}

fn parse_flag(name: &str, value: &str) -> anyhow::Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("unknown {name}={value}; expected 1, true, yes or on, or 0, false, no or off"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_that_cannot_be_read_is_refused() {
        assert_eq!(parse_positive("LIMIT", "1024").unwrap(), 1024);
        for value in ["50G", "1_000", "1.5", "-1", "0", "99999999999999999999"] {
            let error = parse_positive("LIMIT", value).unwrap_err().to_string();
            assert!(error.contains(&format!("LIMIT={value}")), "{error}");
        }
    }

    #[test]
    fn a_flag_that_cannot_be_read_is_refused() {
        for value in ["1", "true", "YES", "on"] {
            assert!(parse_flag("FLAG", value).unwrap(), "{value}");
        }
        for value in ["0", "False", "no", "off"] {
            assert!(!parse_flag("FLAG", value).unwrap(), "{value}");
        }
        let error = parse_flag("FLAG", "maybe").unwrap_err().to_string();
        assert!(error.contains("FLAG=maybe"), "{error}");
    }
}
