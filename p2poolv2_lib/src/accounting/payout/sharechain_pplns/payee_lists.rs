// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::script_keys::{ScriptId, ScriptKeys};
use crate::shares::payee::{Payee, PayeeRoot};
use std::collections::HashMap;
use std::sync::Arc;

/// A payee of a cached share or uncle.
pub(super) struct PayeeEntry {
    /// Internal key of the payee's script in ScriptKeys.
    pub(super) internal_key: ScriptId,
    /// The payee's part of the share, in units of 2^-32 of it.
    pub(super) part: u32,
}

/// A cached payee list, shared by every cached share and uncle that carries
/// it.
pub(super) type PayeeList = Arc<[PayeeEntry]>;

/// The payee lists of the window's cached shares and uncles, each held once.
///
/// A hub derives one list per ledger snapshot and every share it mines on
/// that snapshot's jobs carries it, so many cached shares carry the same
/// list. A list is looked up by the `payee_root` it is read for, the one its
/// share's header commits, and a held list is shared only if it equals the
/// list read, entry by entry. So an entry always gets exactly the list the
/// store holds for its share: a list that does not match the root it is read
/// for, which validation keeps out of the store, is held beside the root's
/// list rather than mistaken for it.
///
/// Every script on a held list is interned in the window's `ScriptKeys`.
/// The window drops the lists no cached entry carries
/// (`remove_unreferenced`) before it frees the keys no cached entry or its
/// list references, so the keys of a list still held, which an entry
/// carries, are never freed.
#[derive(Default)]
pub(super) struct SharedPayeeLists {
    lists: HashMap<PayeeRoot, Vec<PayeeList>>,
}

impl SharedPayeeLists {
    /// The held list equal to `payees`, which was read for `payee_root`.
    /// A list not yet held is added, its scripts interned in `script_keys`.
    pub(super) fn list_for(
        &mut self,
        payee_root: PayeeRoot,
        payees: &[Payee],
        script_keys: &mut ScriptKeys,
    ) -> PayeeList {
        // A list read for its own root, as every validated list is, is the
        // only list held under that root.
        let lists = self
            .lists
            .entry(payee_root)
            .or_insert_with(|| Vec::with_capacity(1));
        if let Some(list) = lists
            .iter()
            .find(|list| is_interned_list(list, payees, script_keys))
        {
            return Arc::clone(list);
        }
        let list: PayeeList = payees
            .iter()
            .map(|payee| PayeeEntry {
                internal_key: script_keys.key_for(&payee.script).into(),
                part: payee.part,
            })
            .collect();
        lists.push(Arc::clone(&list));
        list
    }

    /// Drop the lists only this table holds: no cached share or uncle
    /// carries them any more.
    pub(super) fn remove_unreferenced(&mut self) {
        self.lists.retain(|_, lists| {
            lists.retain(|list| Arc::strong_count(list) > 1);
            !lists.is_empty()
        });
    }

    /// Every held list.
    #[cfg(test)]
    fn iter(&self) -> impl Iterator<Item = &PayeeList> {
        self.lists.values().flatten()
    }
}

/// Whether `list` is `payees` with its scripts interned in `script_keys`.
fn is_interned_list(list: &[PayeeEntry], payees: &[Payee], script_keys: &ScriptKeys) -> bool {
    list.len() == payees.len()
        && list.iter().zip(payees).all(|(entry, payee)| {
            entry.part == payee.part
                && script_keys.value_for(entry.internal_key.into())
                    == Some(payee.script.as_script())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shares::payee::payee_root;
    use bitcoin::ScriptBuf;

    /// A P2WPKH script whose program is twenty `byte`s.
    fn payee_script(byte: u8) -> ScriptBuf {
        let mut bytes = vec![0x00, 0x14];
        bytes.extend([byte; 20]);
        ScriptBuf::from_bytes(bytes)
    }

    fn payee(byte: u8, part: u32) -> Payee {
        Payee {
            script: payee_script(byte),
            part,
        }
    }

    #[test]
    fn test_equal_lists_share_one_copy() {
        let mut lists = SharedPayeeLists::default();
        let mut script_keys = ScriptKeys::default();
        let payees = vec![payee(0x11, 1 << 30), payee(0x22, 1 << 29)];
        let same_payees = vec![payee(0x11, 1 << 30), payee(0x22, 1 << 29)];
        let root = payee_root(&payees);

        let first = lists.list_for(root, &payees, &mut script_keys);
        let second = lists.list_for(root, &same_payees, &mut script_keys);

        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(lists.iter().count(), 1);
        assert_eq!(script_keys.len(), 2);
    }

    #[test]
    fn test_list_holds_interned_scripts_and_parts() {
        let mut lists = SharedPayeeLists::default();
        let mut script_keys = ScriptKeys::default();
        let payees = vec![payee(0x11, 7), payee(0x22, 9)];

        let list = lists.list_for(payee_root(&payees), &payees, &mut script_keys);

        assert!(is_interned_list(&list, &payees, &script_keys));
        assert_eq!(list[1].part, 9);
        assert_eq!(
            script_keys.value_for(list[1].internal_key.into()),
            Some(payee_script(0x22).as_script())
        );
    }

    /// A list read for a root it does not match is held beside the root's
    /// list, never given it.
    #[test]
    fn test_list_not_matching_its_root_is_held_apart() {
        let mut lists = SharedPayeeLists::default();
        let mut script_keys = ScriptKeys::default();
        let payees = vec![payee(0x11, 1 << 30)];
        let other_payees = vec![payee(0x11, 1 << 29)];
        let root = payee_root(&payees);

        let list = lists.list_for(root, &payees, &mut script_keys);
        let other = lists.list_for(root, &other_payees, &mut script_keys);

        assert!(!Arc::ptr_eq(&list, &other));
        assert!(is_interned_list(&other, &other_payees, &script_keys));
        assert!(Arc::ptr_eq(
            &lists.list_for(root, &other_payees, &mut script_keys),
            &other
        ));
        assert_eq!(lists.iter().count(), 2);
    }

    #[test]
    fn test_remove_unreferenced_drops_only_lists_nothing_carries() {
        let mut lists = SharedPayeeLists::default();
        let mut script_keys = ScriptKeys::default();
        let kept_payees = vec![payee(0x11, 1)];
        let dropped_payees = vec![payee(0x22, 1)];
        let kept = lists.list_for(payee_root(&kept_payees), &kept_payees, &mut script_keys);
        lists.list_for(
            payee_root(&dropped_payees),
            &dropped_payees,
            &mut script_keys,
        );

        lists.remove_unreferenced();

        let held: Vec<&PayeeList> = lists.iter().collect();
        assert_eq!(held.len(), 1);
        assert!(Arc::ptr_eq(held[0], &kept));
    }
}
