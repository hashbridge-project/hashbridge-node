// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use bitcoin::{Script, ScriptBuf};
use std::collections::{BTreeSet, HashMap};

const INITIAL_SIZE: usize = 1000;

/// We track the keys as indices of a `Vec<Option<ScriptBuf>>`, where each slot
/// holds either an output script or `None` if the slot is free.
///
/// The window interns every share's fallback script and every script on its
/// payee list (TDR 05), so `key_for` finds an existing script through a hash
/// index rather than a scan of the slots. A new script takes the lowest free
/// slot, or a new one when none is free.
pub(super) struct ScriptKeys {
    slots: Vec<Option<ScriptBuf>>,
    keys: HashMap<ScriptBuf, usize>,
    free_slots: BTreeSet<usize>,
}

impl Default for ScriptKeys {
    fn default() -> Self {
        Self {
            slots: Vec::with_capacity(INITIAL_SIZE),
            keys: HashMap::with_capacity(INITIAL_SIZE),
            free_slots: BTreeSet::new(),
        }
    }
}

impl ScriptKeys {
    /// Returns the index for the script, inserting it if not present.
    ///
    /// Reuses the lowest free slot if available, otherwise appends.
    pub(super) fn key_for(&mut self, script: &Script) -> usize {
        if let Some(index) = self.keys.get(script) {
            return *index;
        }
        let index = match self.free_slots.pop_first() {
            Some(index) => index,
            None => {
                self.slots.push(None);
                self.slots.len() - 1
            }
        };
        self.slots[index] = Some(script.to_owned());
        self.keys.insert(script.to_owned(), index);
        index
    }

    /// Return the number of slots in the backing vector.
    pub(super) fn len(&self) -> usize {
        self.slots.len()
    }

    /// Get the script at the index
    pub(super) fn value_for(&self, index: usize) -> Option<&ScriptBuf> {
        self.slots.get(index)?.as_ref()
    }

    /// Set None at index, freeing the slot. Freeing a free slot does nothing.
    pub(super) fn remove(&mut self, index: usize) {
        if let Some(script) = self.slots[index].take() {
            self.keys.remove(&script);
            self.free_slots.insert(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::parse_address_from_string;

    fn script_of(address: &str) -> ScriptBuf {
        parse_address_from_string(address).script_pubkey()
    }

    #[test]
    fn key_for_assigns_sequential_keys() {
        let mut script_keys = ScriptKeys::default();
        let script_a = script_of("bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr");
        let script_b = script_of("bcrt1qlk935ze2fsu86zjp395uvtegztrkaezawxx0wf");

        assert_eq!(script_keys.key_for(&script_a), 0);
        assert_eq!(script_keys.key_for(&script_b), 1);
    }

    #[test]
    fn key_for_returns_same_key_for_same_script() {
        let mut script_keys = ScriptKeys::default();
        let script = script_of("bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr");

        let key_first = script_keys.key_for(&script);
        let key_second = script_keys.key_for(&script);

        assert_eq!(key_first, key_second);
    }

    #[test]
    fn value_for_returns_inserted_script() {
        let mut script_keys = ScriptKeys::default();
        let script = script_of("bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr");

        let key = script_keys.key_for(&script);

        assert_eq!(script_keys.value_for(key), Some(&script));
    }

    #[test]
    fn value_for_returns_none_for_out_of_bounds() {
        let script_keys = ScriptKeys::default();

        assert_eq!(script_keys.value_for(0), None);
        assert_eq!(script_keys.value_for(999), None);
    }

    #[test]
    fn remove_frees_slot() {
        let mut script_keys = ScriptKeys::default();
        let script = script_of("bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr");

        let key = script_keys.key_for(&script);
        script_keys.remove(key);

        assert_eq!(script_keys.value_for(key), None);
    }

    #[test]
    fn removed_slot_is_reused() {
        let mut script_keys = ScriptKeys::default();
        let script_a = script_of("bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr");
        let script_b = script_of("bcrt1qlk935ze2fsu86zjp395uvtegztrkaezawxx0wf");
        let script_c = script_of("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080");

        let key_a = script_keys.key_for(&script_a);
        let _key_b = script_keys.key_for(&script_b);
        script_keys.remove(key_a);

        let key_c = script_keys.key_for(&script_c);
        assert_eq!(key_c, key_a);
    }

    /// A removed script is no longer found: interning it again gives it a
    /// slot of its own rather than the one now held by another script.
    #[test]
    fn removed_script_is_interned_again() {
        let mut script_keys = ScriptKeys::default();
        let script_a = script_of("bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr");
        let script_b = script_of("bcrt1qlk935ze2fsu86zjp395uvtegztrkaezawxx0wf");

        let key_a = script_keys.key_for(&script_a);
        script_keys.remove(key_a);
        let key_b = script_keys.key_for(&script_b);
        let key_a_again = script_keys.key_for(&script_a);

        assert_eq!(key_b, key_a);
        assert_ne!(key_a_again, key_b);
        assert_eq!(script_keys.value_for(key_a_again), Some(&script_a));
    }

    #[test]
    fn different_scripts_get_different_keys() {
        let mut script_keys = ScriptKeys::default();
        let script_a = script_of("bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr");
        let script_b = script_of("bcrt1qlk935ze2fsu86zjp395uvtegztrkaezawxx0wf");

        let key_a = script_keys.key_for(&script_a);
        let key_b = script_keys.key_for(&script_b);

        assert_ne!(key_a, key_b);
    }
}
