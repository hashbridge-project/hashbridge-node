// SPDX-License-Identifier: MIT OR Apache-2.0

//! Consensus limits of this binary. The Hub commits the same tuple in
//! federation_id. Do not include these values in the genesis share hash.
use serde::Deserialize;

const fn parameter(value: Option<&str>, default: usize) -> usize {
    match value {
        None => default,
        Some(number) if number.is_empty() => default,
        Some(number) => match usize::from_str_radix(number, 10) {
            Ok(value) => value,
            Err(_) => panic!("invalid HashBridge consensus parameter"),
        },
    }
}

pub const RULESET_VERSION: usize = parameter(option_env!("HASHBRIDGE_RULESET_VERSION"), 2);
pub const MAX_PAYEES: usize = parameter(
    option_env!("HASHBRIDGE_MAX_PAYEES"),
    if RULESET_VERSION == 1 { 256 } else { 16 },
);
pub const MAX_UNCLES: usize = parameter(option_env!("HASHBRIDGE_MAX_UNCLES"), 3);

const _: () = {
    assert!(matches!((RULESET_VERSION, MAX_PAYEES), (1, 256) | (2, 16)));
    assert!(MAX_UNCLES <= 3);
    assert!(RULESET_VERSION != 1 || MAX_UNCLES == 3);
};

/// Optional operator assertions, never runtime overrides.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    pub ruleset_version: Option<usize>,
    pub max_payees: Option<usize>,
    pub max_uncles: Option<usize>,
}

impl Rules {
    pub fn check_build(&self) -> Result<(), config::ConfigError> {
        if self
            .ruleset_version
            .is_some_and(|value| value != RULESET_VERSION)
            || self.max_payees.is_some_and(|value| value != MAX_PAYEES)
            || self.max_uncles.is_some_and(|value| value != MAX_UNCLES)
        {
            return Err(config::ConfigError::Message(format!(
                "Consensus mismatch: binary requires ruleset_version={RULESET_VERSION}, max_payees={MAX_PAYEES}, max_uncles={MAX_UNCLES}"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_mismatched_network_at_startup() {
        assert!(Rules::default().check_build().is_ok());
        assert!(
            Rules {
                max_uncles: Some(4),
                ..Rules::default()
            }
            .check_build()
            .is_err()
        );
    }
}
