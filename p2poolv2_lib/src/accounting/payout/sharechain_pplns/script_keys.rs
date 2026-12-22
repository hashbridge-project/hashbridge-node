// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(test)]
use bitcoin::ScriptBuf;
use bitcoin::{Address, Network, Script};
use hashbrown::HashTable;
use std::cmp::Ordering;
use std::collections::{BTreeSet, hash_map::RandomState};
use std::hash::BuildHasher;
use std::sync::Arc;

pub(super) const PAGE: usize = 1024;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default, Ord, PartialOrd)]
pub(super) struct ScriptId(pub u32);

impl From<usize> for ScriptId {
    fn from(index: usize) -> Self {
        Self(u32::try_from(index).expect("window cannot hold 2^32 scripts"))
    }
}

impl From<ScriptId> for usize {
    fn from(id: ScriptId) -> Self {
        id.0 as usize
    }
}

/// Inline standard scripts. Prefix comparisons decide address order without
/// formatting on every fold. Ties always use the complete consensus string.
#[derive(Clone)]
pub(super) struct Slot {
    bytes: [u8; 42],
    len: u8,
    rank: [u8; 10],
    suffix: [u8; 8],
}

impl Slot {
    pub fn script(&self) -> &Script {
        Script::from_bytes(&self.bytes[..self.len as usize])
    }

    fn new(script: &Script, network: Network) -> Self {
        let mut slot = Self {
            bytes: [0; 42],
            len: script.len() as u8,
            rank: [0; 10],
            suffix: [0; 8],
        };
        slot.bytes[..script.len()].copy_from_slice(script.as_bytes());
        if let Ok(address) = Address::from_script(script, network) {
            let encoded = address.to_string();
            let bytes = encoded.as_bytes();
            slot.rank.copy_from_slice(&bytes[..10]);
            if script.is_witness_program() {
                slot.suffix[..6].copy_from_slice(&bytes[bytes.len() - 6..]);
            } else {
                // Base58 addresses have at most 35 characters. The script
                // occupies at most 25 bytes, leaving 17 unused in the slot.
                slot.suffix.copy_from_slice(&bytes[10..18]);
                slot.bytes[25..25 + bytes.len() - 18].copy_from_slice(&bytes[18..]);
            }
        }
        slot
    }

    /// A witness program already stores the packed five-bit address data.
    /// On a prefix tie compare its glyphs and the cached checksum. The HRP
    /// and version are necessarily identical. No address allocation or
    /// checksum computation is needed in the fold.
    fn witness_tail(&self) -> impl Iterator<Item = u8> + '_ {
        const GLYPHS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let program = &self.script().as_bytes()[2..];
        (0..(program.len() * 8).div_ceil(5))
            .map(move |index| {
                let bit = index * 5;
                let word = (u16::from(program[bit / 8]) << 8)
                    | u16::from(program.get(bit / 8 + 1).copied().unwrap_or(0));
                GLYPHS[((word >> (11 - bit % 8)) & 31) as usize]
            })
            .chain(self.suffix[..6].iter().copied())
    }

    pub(super) fn later(&self, other: &Self) -> bool {
        self.rank.cmp(&other.rank).then_with(|| {
            if self.script().is_witness_program() {
                self.witness_tail().cmp(other.witness_tail())
            } else {
                (self.suffix, &self.bytes[25..]).cmp(&(other.suffix, &other.bytes[25..]))
            }
        }) == Ordering::Greater
    }
}

#[derive(Clone, Default)]
pub(super) struct Scripts(pub Vec<Arc<Vec<Slot>>>);

impl Scripts {
    pub fn slot(&self, id: ScriptId) -> &Slot {
        let index = usize::from(id);
        &self.0[index / PAGE][index % PAGE]
    }
}

/// Store just the compact ID in the hash index. Snapshots share immutable
/// pages with the writer, including across eviction and slot reuse.
pub(super) struct ScriptKeys {
    pub scripts: Scripts,
    keys: HashTable<ScriptId>,
    hasher: RandomState,
    network: Network,
    free_slots: BTreeSet<usize>,
    len: usize,
}

impl Default for ScriptKeys {
    fn default() -> Self {
        Self::new(Network::Regtest)
    }
}

impl ScriptKeys {
    pub(super) fn new(network: Network) -> Self {
        Self {
            scripts: Scripts::default(),
            keys: HashTable::with_capacity(PAGE),
            hasher: RandomState::new(),
            network,
            free_slots: BTreeSet::new(),
            len: 0,
        }
    }

    pub(super) fn key_for(&mut self, script: &Script) -> usize {
        let hash = self.hasher.hash_one(script);
        if let Some(id) = self
            .keys
            .find(hash, |id| self.scripts.slot(*id).script() == script)
        {
            return (*id).into();
        }
        let slot = Slot::new(script, self.network);
        let index = if let Some(index) = self.free_slots.pop_first() {
            Arc::make_mut(&mut self.scripts.0[index / PAGE])[index % PAGE] = slot;
            index
        } else {
            let index = self.len;
            if index.is_multiple_of(PAGE) {
                self.scripts.0.push(Arc::new(Vec::with_capacity(PAGE)));
            }
            Arc::make_mut(&mut self.scripts.0[index / PAGE]).push(slot);
            self.len += 1;
            index
        };
        self.keys.insert_unique(hash, index.into(), |id| {
            self.hasher.hash_one(self.scripts.slot(*id).script())
        });
        index
    }

    pub(super) fn occupied(&self) -> usize {
        self.keys.len()
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn value_for(&self, index: usize) -> Option<&Script> {
        (index < self.len && !self.free_slots.contains(&index))
            .then(|| self.scripts.slot(index.into()).script())
    }

    pub(super) fn remove(&mut self, index: usize) {
        if self.free_slots.insert(index) {
            let hash = self
                .hasher
                .hash_one(self.scripts.slot(index.into()).script());
            self.keys
                .find_entry(hash, |id| usize::from(*id) == index)
                .expect("indexed script")
                .remove();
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
    fn address_rank_ties_include_checksum_and_different_program_lengths() {
        let mut long = vec![0, 32];
        long.extend([0; 32]);
        let mut short = vec![0, 20];
        short.extend([0; 20]);
        let long = ScriptBuf::from_bytes(long);
        let short = ScriptBuf::from_bytes(short);
        let left = Slot::new(&long, Network::Regtest);
        let right = Slot::new(&short, Network::Regtest);
        assert_eq!(left.rank, right.rank);
        assert_eq!(
            left.later(&right),
            Address::from_script(&long, Network::Regtest)
                .unwrap()
                .to_string()
                > Address::from_script(&short, Network::Regtest)
                    .unwrap()
                    .to_string()
        );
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

        assert_eq!(script_keys.value_for(key), Some(script.as_script()));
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
        assert_eq!(
            script_keys.value_for(key_a_again),
            Some(script_a.as_script())
        );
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
