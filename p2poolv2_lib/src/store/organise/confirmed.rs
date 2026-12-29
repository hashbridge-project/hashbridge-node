// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::shares::validation::is_within_payout_depth;
use crate::store::block_tx_metadata::Status;
use crate::store::{
    ColumnFamily, Store,
    block_tx_metadata::{BlockMetadata, ChainMembership},
    writer::StoreError,
};
use bitcoin::{
    BlockHash,
    consensus::{self, encode},
};
use std::collections::HashMap;
use tracing::debug;

use super::{Chain, Height, TopResult, height_to_key_with_suffix};

const CONFIRMED_SUFFIX: &str = ":f";
const TOP_CONFIRMED_KEY: &str = "meta:top_confirmed_height";

impl Store {
    /// Check that every block in the list has its body stored and
    /// that all uncles referenced by each block also have their
    /// bodies stored. Skip blocks below `prune_height` in the check
    /// as they are organised by header only.
    ///
    /// Returns `Ok(false)` (with a debug log) on the first missing block
    /// body or uncle body. Returns `Err` if block metadata is missing or
    /// has no expected_height. Used by `should_extend_confirmed` and
    /// `reorg_confirmed` to ensure PPLNS can resolve all uncle data
    /// before a block is promoted, and by the BlockReceiver to hold a block
    /// back until its parent's body is stored.
    pub(crate) fn all_block_and_uncle_data_available(
        &self,
        blockhashes: &[BlockHash],
        prune_height: u32,
    ) -> Result<bool, StoreError> {
        for blockhash in blockhashes {
            let block_height = self.get_block_height_from_metadata(blockhash)?;
            if block_height < prune_height {
                continue;
            }
            if !self.share_block_exists(blockhash) {
                debug!("Block {blockhash} missing block data");
                return Ok(false);
            }
            let header = self.get_share_header(blockhash)?.ok_or_else(|| {
                StoreError::NotFound(format!(
                    "Header missing for {blockhash} in uncle data check"
                ))
            })?;
            for uncle in &header.uncles {
                let uncle_height = self.get_block_height_from_metadata(uncle)?;
                if uncle_height < prune_height {
                    continue;
                }
                if !self.share_block_exists(uncle) {
                    debug!("Uncle {uncle} of block {blockhash} missing block data");
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Check that every in-prune-depth block in the list is `BlockValid`.
    ///
    /// Mirrors the extend path's promotion gate
    /// (`contiguous_candidates_with_block_data`): within the prune depth
    /// (`height >= prune_height`) a block must have passed validation and been
    /// marked `BlockValid` before it can be confirmed. Blocks below
    /// `prune_height` are skipped -- they are promoted header-only (ASERT/PoW).
    ///
    /// Checks status only (not candidate membership): `reorg_confirmed` derives
    /// its branch by walking parent pointers, and a block being reorged in is
    /// about to become confirmed, so the gate is about validation, not chain
    /// membership.
    ///
    /// Already-confirmed blocks (the fork point) are skipped: they were
    /// validated when confirmed, and genesis and below-zone confirmed blocks are
    /// `HeaderValid`, not `BlockValid`. The gate applies only to the blocks the
    /// reorg newly confirms.
    ///
    /// Returns `Ok(false)` (with a debug log) on the first in-depth block that
    /// is not `BlockValid`. Used by `reorg_confirmed` so a deep reorg cannot
    /// confirm an unvalidated fork block that the gated `candidates` list did
    /// not cover.
    ///
    /// Iterates the blockhashes asked for rather than the pairs
    /// `get_block_metadata_batch` returns, and errors on any it did not.
    pub(super) fn all_in_zone_blocks_block_valid(
        &self,
        blockhashes: &[BlockHash],
        prune_height: u32,
    ) -> Result<bool, StoreError> {
        let metadata_by_hash: HashMap<BlockHash, BlockMetadata> = self
            .get_block_metadata_batch(blockhashes)?
            .into_iter()
            .collect();
        for blockhash in blockhashes {
            let metadata = metadata_by_hash.get(blockhash).ok_or_else(|| {
                StoreError::NotFound(format!(
                    "Block {blockhash} has no metadata in the reorg validation gate"
                ))
            })?;
            if metadata.chain == ChainMembership::Confirmed {
                continue;
            }
            let block_height = metadata.expected_height.ok_or_else(|| {
                StoreError::NotFound(format!("Block {blockhash} has no expected_height"))
            })?;
            if block_height < prune_height {
                continue;
            }
            if !metadata.status.accepted()
                || (metadata.status == Status::AssumedValid
                    && is_within_payout_depth(block_height, self.get_top_candidate_height()?))
            {
                debug!("Reorg block {blockhash} in prune depth is not BlockValid");
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Check if the candidate chain should reorg the confirmed chain.
    ///
    /// Returns true when the last candidate has more cumulative work
    /// than the current top confirmed AND the candidates are not a
    /// simple extension of the confirmed chain.
    pub(super) fn should_reorg_confirmed(
        &self,
        top_confirmed: &TopResult,
        candidates: &Chain,
    ) -> Result<bool, StoreError> {
        let Some((_, last_hash)) = candidates.last() else {
            return Ok(false);
        };

        let last_metadata = self.get_block_metadata(last_hash)?;

        // Last candidate must have more work than top confirmed
        if last_metadata.chain_work <= top_confirmed.work {
            debug!(
                "Candidate chain work {:?} <= confirmed work {:?}, no reorg",
                last_metadata.chain_work, top_confirmed.work
            );
            return Ok(false);
        }

        // Candidates must NOT be extending the confirmed chain
        let (first_height, first_hash) = &candidates[0];
        let first_header = self
            .get_share_header(first_hash)?
            .ok_or_else(|| StoreError::NotFound(format!("Missing fork header {first_hash}")))?;

        if first_header.prev_share_blockhash == top_confirmed.hash
            && top_confirmed.height + 1 == *first_height
        {
            debug!("Candidates extend confirmed chain, no reorg needed");
            return Ok(false);
        }

        debug!(
            "Confirmed reorg needed: candidate work {:?} > confirmed work {:?}",
            last_metadata.chain_work, top_confirmed.work
        );
        Ok(true)
    }

    /// Reorg confirmed chain to include the fork branch from the candidate chain.
    ///
    /// Walks from the candidate tip backward to the first confirmed ancestor
    /// (fork point), replaces the confirmed entries from fork point to top
    /// with the new branch, and cleans up the candidate index.
    pub(super) fn reorg_confirmed(
        &self,
        top_confirmed: &TopResult,
        candidates: &Chain,
        prune_height: u32,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<Option<Height>, StoreError> {
        let (_, tip_hash) = candidates
            .last()
            .ok_or_else(|| StoreError::NotFound("Empty candidates in reorg_confirmed".into()))?;

        // Walk from candidate tip backward to the confirmed chain
        let fork_branch = self.branch_to_membership(tip_hash, false)?.ok_or_else(|| {
            StoreError::NotFound(format!(
                "Fork point for {tip_hash} to reorg confirmed chain not found."
            ))
        })?;
        let fork_point = fork_branch.front().ok_or_else(|| {
            StoreError::NotFound("Empty branch returned from get_branch_to_chain.".into())
        })?;

        // Do not reorg if any block above the prune boundary lacks body data.
        let fork_hashes: Vec<BlockHash> = fork_branch.iter().copied().collect();
        if !self.all_block_and_uncle_data_available(&fork_hashes, prune_height)? {
            debug!("Reorg skipped: block or uncle missing block data");
            return Ok(None);
        }

        // Do not reorg if any block above the prune boundary is not BlockValid.
        if !self.all_in_zone_blocks_block_valid(&fork_hashes, prune_height)? {
            debug!("Reorg skipped: in-zone fork block not BlockValid");
            return Ok(None);
        }

        let reorged_out_chain = self.get_confirmed_chain(fork_point, Some(top_confirmed))?;

        // The fork branch heads with the already-confirmed fork point, which
        // the rewind removes and this rewrites; the rest are the blocks this
        // reorg newly confirms, in confirmation order.
        let fork_blocks_with_heights = self.blocks_with_heights(&fork_hashes)?;

        self.rewind_confirmed_entries(&reorged_out_chain, batch)?;
        let new_top_height = self.confirm_blocks(&fork_blocks_with_heights, batch)?;

        tracing::info!("Chain reorg completed to height {new_top_height:?}");
        Ok(new_top_height)
    }

    /// Pair each blockhash with its expected height, preserving order.
    ///
    /// Errors when a block has no metadata or no expected height: both are
    /// required to place it on the confirmed chain.
    fn blocks_with_heights(
        &self,
        blockhashes: &[BlockHash],
    ) -> Result<Vec<(Height, BlockHash)>, StoreError> {
        let mut blocks = Vec::with_capacity(blockhashes.len());
        for blockhash in blockhashes {
            let height = self
                .get_block_metadata(blockhash)?
                .expected_height
                .ok_or_else(|| {
                    StoreError::NotFound(format!(
                        "Block {blockhash} metadata missing expected_height for confirmation"
                    ))
                })?;
            blocks.push((height, *blockhash));
        }
        Ok(blocks)
    }

    /// Take `reorged_out_chain` off the confirmed chain: drop each confirmed
    /// index entry and clear its chain membership.
    ///
    /// Membership drops to `None` rather than `Candidate` because `Candidate`
    /// is reserved for blocks on the candidate chain; a block that is later
    /// reorged back into the candidate chain is marked then.
    fn rewind_confirmed_entries(
        &self,
        reorged_out_chain: &Chain,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        for (height, unconfirm) in reorged_out_chain {
            self.delete_confirmed_entry(*height, batch);
            let mut metadata = self.get_block_metadata(unconfirm)?;
            metadata.chain = ChainMembership::None;
            self.track_demoted(unconfirm, batch);
            self.update_block_metadata(unconfirm, &metadata, batch)?;
        }
        Ok(())
    }

    /// Confirm `blocks` in order: write each confirmed index entry, mark its
    /// metadata Confirmed, record any bitcoin blocks it or its uncles
    /// carry, and advance the top confirmed height to the last of
    /// them. Returns the new top confirmed height, or None when `blocks` is
    /// empty (nothing was confirmed, so the top is left alone).
    ///
    /// Shared by the extend and reorg paths, which differ only in which blocks
    /// they hand over.
    fn confirm_blocks(
        &self,
        blocks: &[(Height, BlockHash)],
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<Option<Height>, StoreError> {
        let mut new_top_height = None;
        for (height, blockhash) in blocks {
            self.put_confirmed_entry(*height, blockhash, batch)?;
            let mut metadata = self.get_block_metadata(blockhash)?;
            metadata.chain = ChainMembership::Confirmed;
            self.update_block_metadata(blockhash, &metadata, batch)?;
            self.record_found_blocks(blockhash, batch)?;
            new_top_height = Some(*height);
        }
        if let Some(top_height) = new_top_height {
            self.set_top_confirmed_height(top_height, batch);
        }
        Ok(new_top_height)
    }

    /// Write a confirmed index entry.
    ///
    /// This is the single point where "a block just became confirmed" is
    /// expressed in the height index.
    pub(super) fn put_confirmed_entry(
        &self,
        height: Height,
        blockhash: &BlockHash,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        let block_height_cf = self.db.cf_handle(&ColumnFamily::BlockHeight).unwrap();
        let key = height_to_key_with_suffix(height, CONFIRMED_SUFFIX);
        let serialized = consensus::serialize(blockhash);
        batch.put_cf(&block_height_cf, key, serialized);
        Ok(())
    }

    /// Delete a confirmed index entry from the batch.
    fn delete_confirmed_entry(&self, height: Height, batch: &mut rocksdb::WriteBatch) {
        let block_height_cf = self.db.cf_handle(&ColumnFamily::BlockHeight).unwrap();
        let key = height_to_key_with_suffix(height, CONFIRMED_SUFFIX);
        batch.delete_cf(&block_height_cf, key);
    }

    /// Set top confirmed height.
    /// The required height checks are already made in make_confirmed.
    pub(crate) fn set_top_confirmed_height(&self, height: Height, batch: &mut rocksdb::WriteBatch) {
        let block_height_cf = self.db.cf_handle(&ColumnFamily::BlockHeight).unwrap();
        let serialized_height = consensus::serialize(&height);
        batch.put_cf(
            &block_height_cf,
            TOP_CONFIRMED_KEY.as_bytes(),
            serialized_height,
        );
    }

    /// Get top confirmed height from confirmed index
    pub fn get_top_confirmed_height(&self) -> Result<Height, StoreError> {
        let block_height_cf = self.db.cf_handle(&ColumnFamily::BlockHeight).unwrap();
        match self
            .db
            .get_cf(&block_height_cf, TOP_CONFIRMED_KEY.as_bytes())
        {
            Ok(Some(height_bytes)) => Ok(encode::deserialize(&height_bytes)?),
            Ok(None) => Err(StoreError::NotFound("No confirmed found at top".into())),
            Err(e) => Err(e.into()),
        }
    }

    /// Get top confirmed after looking up top confirmed height
    pub(crate) fn get_top_confirmed(&self) -> Result<TopResult, StoreError> {
        let height = self.get_top_confirmed_height()?;
        let hash = self.get_confirmed_at_height(height)?;
        let metadata = self.get_block_metadata(&hash)?;
        Ok(TopResult {
            hash,
            height,
            work: metadata.chain_work,
        })
    }

    /// Get list of (height, blockhash) pairs from given blockhash up to top confirmed.
    /// The blockhash is known to be on the confirmed chain.
    pub(crate) fn get_confirmed_chain(
        &self,
        blockhash: &BlockHash,
        top_confirmed: Option<&TopResult>,
    ) -> Result<Chain, StoreError> {
        let metadata = self.get_block_metadata(blockhash)?;
        let Some(height) = metadata.expected_height else {
            return Err(StoreError::NotFound(
                "Block metadata doesn't have an expected height".into(),
            ));
        };
        let Some(top) = top_confirmed else {
            return Err(StoreError::NotFound(
                "No top confirmed height found when fetching confirmed chain".into(),
            ));
        };
        self.get_confirmed(height, top.height)
    }

    /// Fetch a list of (height, blockhash) pairs on the confirmed chain between
    /// the given heights, inclusive.
    pub(crate) fn get_confirmed(&self, from: Height, to: Height) -> Result<Chain, StoreError> {
        self.get_chain_range(from, to, CONFIRMED_SUFFIX)
    }

    /// Add blockhash as a confirmed at provided height.
    ///
    /// Only adds to the confirmed index if the height is one more than the
    /// current top confirmed height (or if there is no top yet).
    ///
    /// Also updates the metadata status to Confirmed.
    ///
    /// Returns error if height check fails.
    pub(crate) fn append_to_confirmed(
        &self,
        blockhash: &BlockHash,
        height: Height,
        metadata: &mut BlockMetadata,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        let current_top = match self.get_top_confirmed_height() {
            Ok(top) => top,
            Err(StoreError::NotFound(_)) => 0,
            Err(e) => return Err(e),
        };

        // Only add if this is the first entry or height is exactly one more than current top
        // Or if it is the first confirmation
        if height.saturating_sub(current_top) != 1 && !(height == 0 && current_top == 0) {
            return Err(StoreError::Database("Incorrect confirmation".into()));
        }

        self.put_confirmed_entry(height, blockhash, batch)?;
        self.set_top_confirmed_height(height, batch);

        metadata.chain = ChainMembership::Confirmed;
        self.update_block_metadata(blockhash, metadata, batch)?;
        Ok(())
    }

    /// Get the confirmed blockhash at a specific height
    pub fn get_confirmed_at_height(&self, height: Height) -> Result<BlockHash, StoreError> {
        let block_height_cf = self.db.cf_handle(&ColumnFamily::BlockHeight).unwrap();
        let key = height_to_key_with_suffix(height, CONFIRMED_SUFFIX);

        match self.db.get_cf::<&[u8]>(&block_height_cf, key.as_ref()) {
            Ok(Some(blockhash_bytes)) => Ok(encode::deserialize(&blockhash_bytes)?),
            Ok(None) => Err(StoreError::NotFound(format!(
                "No confirmed found at height {height}"
            ))),
            Err(e) => Err(e.into()),
        }
    }

    /// Check if a blockhash is on the confirmed chain.
    pub fn is_confirmed(&self, blockhash: &BlockHash) -> bool {
        self.get_block_metadata(blockhash)
            .map(|m| m.chain == ChainMembership::Confirmed)
            .unwrap_or(false)
    }

    /// Check if the confirmed chain can be extended by the local candidate chain.
    ///
    /// Returns true when the first candidate is a child of the top
    /// confirmed AND all candidates at or above `prune_height` (plus
    /// their uncles) have block body data available in the store.
    /// Candidates below `prune_height` are promoted header-only since
    /// their PoW was validated at header sync time.
    pub(super) fn should_extend_confirmed(
        &self,
        candidates: &Chain,
        top_confirmed_height: Height,
        top_confirmed_hash: BlockHash,
        prune_height: u32,
    ) -> Result<bool, StoreError> {
        debug!(
            "top confirmed height {}, top confirmed hash {}",
            top_confirmed_height, top_confirmed_hash
        );

        if candidates.is_empty() {
            debug!("No candidates found");
            return Ok(false);
        }

        let Some(first_candidate_header) = self.get_share_header(&candidates[0].1)? else {
            return Err(StoreError::NotFound(
                "No candidate header found in extending confirmed".into(),
            ));
        };

        debug!("First candidate header {:?}", first_candidate_header);

        if first_candidate_header.prev_share_blockhash != top_confirmed_hash
            || top_confirmed_height + 1 != candidates[0].0
        {
            return Ok(false);
        }

        let candidate_hashes: Vec<BlockHash> = candidates.iter().map(|(_, hash)| *hash).collect();
        self.all_block_and_uncle_data_available(&candidate_hashes, prune_height)
    }

    /// Promote candidates to confirmed.
    ///
    /// Writes each confirmed entry to the confirmed index and updates metadata
    /// to Confirmed status. The candidate chain is left intact so it coexists
    /// with the confirmed chain. Returns the new top confirmed height, or None
    /// when there are no candidates.
    pub(super) fn extend_confirmed(
        &self,
        candidates: &[(Height, BlockHash)],
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<Option<Height>, StoreError> {
        self.confirm_blocks(candidates, batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::block_tx_metadata::Status;
    use crate::test_utils::TestShareBlockBuilder;
    use tempfile::tempdir;

    // -- append_to_confirmed tests -----------------------------------------

    #[test]
    fn test_make_confirmed() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share1 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let share2 = TestShareBlockBuilder::new().nonce(0xe9695792).build();

        let mut batch = Store::get_write_batch();
        store.add_share_block(&share1, &mut batch).unwrap();
        let mut metadata1 = BlockMetadata {
            expected_height: Some(0),
            chain_work: share1.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share1.block_hash(), &metadata1, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share1.block_hash(), 0, &mut metadata1, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Verify we can retrieve it
        let confirmed = store.get_confirmed_at_height(0).unwrap();
        assert_eq!(confirmed, share1.block_hash());

        let mut batch = Store::get_write_batch();
        store.add_share_block(&share2, &mut batch).unwrap();
        let mut metadata2 = BlockMetadata {
            expected_height: Some(1),
            chain_work: share2.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share2.block_hash(), &metadata2, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share2.block_hash(), 1, &mut metadata2, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Verify both heights
        assert_eq!(
            store.get_confirmed_at_height(0).unwrap(),
            share1.block_hash()
        );
        assert_eq!(
            store.get_confirmed_at_height(1).unwrap(),
            share2.block_hash()
        );

        // Non-existent height should return None
        assert!(store.get_confirmed_at_height(999).is_err());

        // Top confirmed height is changed
        assert_eq!(store.get_top_confirmed_height().unwrap(), 1);

        // Top confirmed is changed
        let top_confirmed = store.get_top_confirmed().unwrap();
        assert_eq!(top_confirmed.hash, share2.block_hash());
        assert_eq!(top_confirmed.height, 1);
        assert_eq!(top_confirmed.work, share2.header.get_work());
    }

    #[test]
    fn test_make_confirmed_ignores_same_height() {
        // Confirming at the same height as current top is ignored
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share1 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let share2 = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        let share3 = TestShareBlockBuilder::new().nonce(0xe9695793).build();

        // Add all shares first
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share1, &mut batch).unwrap();
        store.add_share_block(&share2, &mut batch).unwrap();
        store.add_share_block(&share3, &mut batch).unwrap();
        let mut metadata1 = BlockMetadata {
            expected_height: Some(0),
            chain_work: share1.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share1.block_hash(), &metadata1, &mut batch)
            .unwrap();
        let mut metadata2 = BlockMetadata {
            expected_height: Some(1),
            chain_work: share2.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share2.block_hash(), &metadata2, &mut batch)
            .unwrap();
        let mut metadata3 = BlockMetadata {
            expected_height: Some(1),
            chain_work: share3.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share3.block_hash(), &metadata3, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share1.block_hash(), 0, &mut metadata1, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert_eq!(
            store.get_confirmed_at_height(0).unwrap(),
            share1.block_hash()
        );

        // Confirm share2
        let mut batch = Store::get_write_batch();
        store
            .append_to_confirmed(&share2.block_hash(), 1, &mut metadata2, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Confirm share3 at same height as share2, should error.
        let mut batch = Store::get_write_batch();
        assert!(
            store
                .append_to_confirmed(&share3.block_hash(), 1, &mut metadata3, &mut batch)
                .is_err()
        );
    }

    #[test]
    fn test_make_confirmed_does_not_update_top_when_height_skips() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share0 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let share2 = TestShareBlockBuilder::new().nonce(0xe9695792).build();

        // Add shares first
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share0, &mut batch).unwrap();
        store.add_share_block(&share2, &mut batch).unwrap();
        let mut metadata0 = BlockMetadata {
            expected_height: Some(0),
            chain_work: share0.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share0.block_hash(), &metadata0, &mut batch)
            .unwrap();
        let mut metadata2 = BlockMetadata {
            expected_height: Some(2),
            chain_work: share2.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share2.block_hash(), &metadata2, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share0.block_hash(), 0, &mut metadata0, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Verify top confirmed height is 0
        assert_eq!(store.get_top_confirmed_height().unwrap(), 0);

        // Make share2 confirmed at height 2 (skipping height 1) should error
        let mut batch = Store::get_write_batch();
        assert!(
            store
                .append_to_confirmed(&share2.block_hash(), 2, &mut metadata2, &mut batch)
                .is_err()
        );
    }

    // -- candidate_and_confirmed_are_independent ----------------------

    #[test]
    fn test_candidate_and_confirmed_are_independent() {
        // Candidate and confirmed should be stored separately at the same height
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let candidate_share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let confirmed_share = TestShareBlockBuilder::new().nonce(0xe9695792).build();

        // Add shares first
        let mut batch = Store::get_write_batch();
        store.add_share_block(&candidate_share, &mut batch).unwrap();
        store.add_share_block(&confirmed_share, &mut batch).unwrap();
        let mut candidate_metadata = BlockMetadata {
            expected_height: Some(0),
            chain_work: candidate_share.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(
                &candidate_share.block_hash(),
                &candidate_metadata,
                &mut batch,
            )
            .unwrap();
        let mut confirmed_metadata = BlockMetadata {
            expected_height: Some(0),
            chain_work: confirmed_share.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(
                &confirmed_share.block_hash(),
                &confirmed_metadata,
                &mut batch,
            )
            .unwrap();
        store
            .append_to_candidates(
                &candidate_share.block_hash(),
                0,
                &mut candidate_metadata,
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        let mut batch = Store::get_write_batch();
        store
            .append_to_confirmed(
                &confirmed_share.block_hash(),
                0,
                &mut confirmed_metadata,
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Both should be retrievable independently
        assert_eq!(
            store.get_candidate_at_height(0).unwrap(),
            candidate_share.block_hash()
        );
        assert_eq!(
            store.get_confirmed_at_height(0).unwrap(),
            confirmed_share.block_hash()
        );
    }

    // -- is_confirmed tests --------------------------------------------

    #[test]
    fn test_is_confirmed_returns_true_when_confirmed() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create and add a share to the store (this sets up block metadata)
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Add a child share and mark it confirmed
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share1).unwrap();
        let mut batch = Store::get_write_batch();
        let mut metadata = store.get_block_metadata(&share1.block_hash()).unwrap();
        store
            .append_to_confirmed(
                &share1.block_hash(),
                metadata.expected_height.unwrap(),
                &mut metadata,
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        // is_confirmed should return true
        assert!(store.is_confirmed(&share1.block_hash()));
    }

    #[test]
    fn test_is_confirmed_returns_true_for_genesis_after_setup() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create and add a share to the store (this sets up block metadata)
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Genesis is marked confirmed at setup
        assert!(store.is_confirmed(&genesis.block_hash()));
    }

    #[test]
    fn test_is_confirmed_returns_false_when_not_confirmed() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create and add a share to the store (this sets up block metadata)
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Create another share
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share2, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Don't mark it as confirmed - is_confirmed should return false
        assert!(!store.is_confirmed(&share2.block_hash()));
    }

    #[test]
    fn test_is_confirmed_returns_false_when_different_block_confirmed() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create genesis and add to store
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Create another share at the same height
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share2).unwrap();

        // Create a third share at the same height as share2
        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share3, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Mark share2 as confirmed at height 1
        let mut batch = Store::get_write_batch();
        let mut metadata2 = store.get_block_metadata(&share2.block_hash()).unwrap();
        store
            .append_to_confirmed(
                &share2.block_hash(),
                metadata2.expected_height.unwrap(),
                &mut metadata2,
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        // share2 should be confirmed, share3 should not
        assert!(store.is_confirmed(&share2.block_hash()));
        assert!(!store.is_confirmed(&share3.block_hash()));
    }

    #[test]
    fn test_is_confirmed_returns_false_when_no_metadata() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create a blockhash that doesn't exist in the store
        let fake_blockhash = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            .parse::<BlockHash>()
            .unwrap();

        // is_confirmed should return false because there's no metadata
        assert!(!store.is_confirmed(&fake_blockhash));
    }

    // -- get_confirmed / get_confirmed_chain tests -------------------

    #[test]
    fn test_get_confirmed_returns_blockhashes_in_range() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share0 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let share1 = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        let share2 = TestShareBlockBuilder::new().nonce(0xe9695793).build();

        // append_to_confirmed checks top height against DB, so commit between each
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share0, &mut batch).unwrap();
        let mut m0 = BlockMetadata {
            expected_height: Some(0),
            chain_work: share0.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share0.block_hash(), &m0, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share0.block_hash(), 0, &mut m0, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let mut batch = Store::get_write_batch();
        store.add_share_block(&share1, &mut batch).unwrap();
        let mut m1 = BlockMetadata {
            expected_height: Some(1),
            chain_work: share1.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share1.block_hash(), &m1, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share1.block_hash(), 1, &mut m1, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let mut batch = Store::get_write_batch();
        store.add_share_block(&share2, &mut batch).unwrap();
        let mut m2 = BlockMetadata {
            expected_height: Some(2),
            chain_work: share2.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share2.block_hash(), &m2, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share2.block_hash(), 2, &mut m2, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Full range
        let result = store.get_confirmed(0, 2).unwrap();
        assert_eq!(result.len(), 3);
        assert_eq!(result[0], (0, share0.block_hash()));
        assert_eq!(result[1], (1, share1.block_hash()));
        assert_eq!(result[2], (2, share2.block_hash()));

        // Sub-range
        let result = store.get_confirmed(1, 2).unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(result[0], (1, share1.block_hash()));
        assert_eq!(result[1], (2, share2.block_hash()));

        // Single height
        let result = store.get_confirmed(1, 1).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0], (1, share1.block_hash()));
    }

    #[test]
    fn test_get_confirmed_returns_empty_when_from_greater_than_to() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let result = store.get_confirmed(5, 3).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_get_confirmed_chain_returns_confirmed_from_blockhash_to_top() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(0xe9695793)
            .build();

        // append_to_confirmed checks top height against DB, so commit between each
        store.push_to_candidate_chain(&share1).unwrap();
        let mut batch = Store::get_write_batch();
        let mut m1 = store.get_block_metadata(&share1.block_hash()).unwrap();
        store
            .append_to_confirmed(
                &share1.block_hash(),
                m1.expected_height.unwrap(),
                &mut m1,
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        store.push_to_candidate_chain(&share2).unwrap();
        let mut batch = Store::get_write_batch();
        let mut m2 = store.get_block_metadata(&share2.block_hash()).unwrap();
        store
            .append_to_confirmed(
                &share2.block_hash(),
                m2.expected_height.unwrap(),
                &mut m2,
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        let top = store.get_top_confirmed().ok();
        let result = store
            .get_confirmed_chain(&share1.block_hash(), top.as_ref())
            .unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(result[0], (1, share1.block_hash()));
        assert_eq!(result[1], (2, share2.block_hash()));
    }

    #[test]
    fn test_get_confirmed_chain_errors_when_no_top_confirmed() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let result = store.get_confirmed_chain(&genesis.block_hash(), None);
        assert!(result.is_err());
    }

    // -- should_reorg_confirmed tests ---------------------------------

    #[test]
    fn test_should_reorg_confirmed_false_when_candidates_empty() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let top_confirmed = store.get_top_confirmed().unwrap();
        let candidates: Chain = Vec::new();

        assert!(
            !store
                .should_reorg_confirmed(&top_confirmed, &candidates)
                .unwrap()
        );
    }

    #[test]
    fn test_should_reorg_confirmed_false_when_less_work() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Confirm share1 with more work at h:1
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(3)
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share1).unwrap();
        let mut batch = Store::get_write_batch();
        let mut m1 = store.get_block_metadata(&share1.block_hash()).unwrap();
        store
            .append_to_confirmed(
                &share1.block_hash(),
                m1.expected_height.unwrap(),
                &mut m1,
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        let top_confirmed = store.get_top_confirmed().unwrap();

        // Candidate fork from genesis with less work
        let fork = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(0xe9695793)
            .build();
        store.push_to_candidate_chain(&fork).unwrap();

        let candidates = vec![(1, fork.block_hash())];
        assert!(
            !store
                .should_reorg_confirmed(&top_confirmed, &candidates)
                .unwrap()
        );
    }

    #[test]
    fn test_should_reorg_confirmed_false_when_equal_work() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Confirm share1 at h:1
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(5)
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share1).unwrap();
        let mut batch = Store::get_write_batch();
        let mut m1 = store.get_block_metadata(&share1.block_hash()).unwrap();
        store
            .append_to_confirmed(
                &share1.block_hash(),
                m1.expected_height.unwrap(),
                &mut m1,
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        let top_confirmed = store.get_top_confirmed().unwrap();

        // Candidate fork with equal work
        let fork = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(5)
            .nonce(0xe9695793)
            .build();
        store.push_to_candidate_chain(&fork).unwrap();

        let candidates = vec![(1, fork.block_hash())];
        assert!(
            !store
                .should_reorg_confirmed(&top_confirmed, &candidates)
                .unwrap()
        );
    }

    #[test]
    fn test_should_reorg_confirmed_false_when_extends_confirmed() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let top_confirmed = store.get_top_confirmed().unwrap();

        // Candidate is a child of confirmed at height+1 (extends, not reorg)
        let child = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(5)
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&child).unwrap();

        let candidates = vec![(1, child.block_hash())];
        assert!(
            !store
                .should_reorg_confirmed(&top_confirmed, &candidates)
                .unwrap()
        );
    }

    /// Candidate fork branches off genesis (not extending confirmed tip share1).
    ///
    /// Confirmed: genesis(h:0) -> share1(h:1)
    /// Candidates: fork(h:1, parent=genesis, more work)
    #[test]
    fn test_should_reorg_confirmed_true_when_more_work_and_not_extending() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Confirm share1 at h:1
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share1).unwrap();
        let mut batch = Store::get_write_batch();
        let mut m1 = store.get_block_metadata(&share1.block_hash()).unwrap();
        store
            .append_to_confirmed(
                &share1.block_hash(),
                m1.expected_height.unwrap(),
                &mut m1,
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        let top_confirmed = store.get_top_confirmed().unwrap();

        // Fork branches from genesis (NOT from share1), with more work
        let fork = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(4)
            .nonce(0xe9695793)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&fork, &mut batch).unwrap();
        let fork_metadata = BlockMetadata {
            expected_height: Some(1),
            chain_work: fork.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&fork.block_hash(), &fork_metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // fork's parent is genesis, not share1 (top confirmed), so not extending
        let candidates = vec![(1, fork.block_hash())];
        assert!(
            store
                .should_reorg_confirmed(&top_confirmed, &candidates)
                .unwrap()
        );
    }

    /// Multi-entry candidate chain with last entry having more work.
    ///
    /// Confirmed: genesis(h:0) -> share1(h:1) -> share2(h:2)
    /// Candidates: fork1(h:1, parent=genesis) -> fork2(h:2, more work)
    #[test]
    fn test_should_reorg_confirmed_true_for_deeper_fork() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Build confirmed: genesis -> share1(h:1) -> share2(h:2)
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share1).unwrap();
        let mut batch = Store::get_write_batch();
        let mut m1 = store.get_block_metadata(&share1.block_hash()).unwrap();
        store
            .append_to_confirmed(
                &share1.block_hash(),
                m1.expected_height.unwrap(),
                &mut m1,
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        store.push_to_candidate_chain(&share2).unwrap();
        let mut batch = Store::get_write_batch();
        let mut m2 = store.get_block_metadata(&share2.block_hash()).unwrap();
        store
            .append_to_confirmed(
                &share2.block_hash(),
                m2.expected_height.unwrap(),
                &mut m2,
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        let top_confirmed = store.get_top_confirmed().unwrap();

        // Build fork: genesis -> fork1(h:1) -> fork2(h:2, more work)
        let fork1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695794)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&fork1, &mut batch).unwrap();
        let fork1_metadata = BlockMetadata {
            expected_height: Some(1),
            chain_work: fork1.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&fork1.block_hash(), &fork1_metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let fork2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork1.block_hash().to_string())
            .work(4)
            .nonce(0xe9695795)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&fork2, &mut batch).unwrap();
        let fork2_metadata = BlockMetadata {
            expected_height: Some(2),
            chain_work: fork1_metadata.chain_work + fork2.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&fork2.block_hash(), &fork2_metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // fork1's parent is genesis, not share2 (top confirmed)
        let candidates = vec![(1, fork1.block_hash()), (2, fork2.block_hash())];
        assert!(
            store
                .should_reorg_confirmed(&top_confirmed, &candidates)
                .unwrap()
        );
    }

    // -- reorg_confirmed tests ---------------------------------------

    /// Simple reorg: fork replaces a single confirmed entry.
    ///
    /// Before: genesis(h:0, confirmed) -> A(h:1, confirmed)
    /// Fork:   genesis -> F(h:1, candidate, more work)
    /// After:  genesis(h:0, confirmed) -> F(h:1, confirmed)
    ///         A has Valid status, candidate chain still present
    #[test]
    fn test_reorg_confirmed_replaces_single_entry() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Confirm A at h:1
        let a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&a, &mut batch).unwrap();
        let mut metadata_a = BlockMetadata {
            expected_height: Some(1),
            chain_work: a.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&a.block_hash(), &metadata_a, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&a.block_hash(), 1, &mut metadata_a, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let top_confirmed = store.get_top_confirmed().unwrap();

        // Fork F from genesis with more work, stored as candidate.
        // BlockValid because reorg_confirmed only confirms validated in-zone blocks.
        let fork_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(3)
            .nonce(0xe9695793)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&fork_share, &mut batch).unwrap();
        let mut fork_metadata = BlockMetadata {
            expected_height: Some(1),
            chain_work: fork_share.header.get_work(),
            status: Status::BlockValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&fork_share.block_hash(), &fork_metadata, &mut batch)
            .unwrap();
        store
            .append_to_candidates(&fork_share.block_hash(), 1, &mut fork_metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Reorg confirmed
        let candidates = vec![(1, fork_share.block_hash())];
        let mut batch = Store::get_write_batch();
        let result = store
            .reorg_confirmed(&top_confirmed, &candidates, 0, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // New top confirmed is at h:1
        assert_eq!(result, Some(1));
        assert_eq!(store.get_top_confirmed_height().unwrap(), 1);
        assert_eq!(
            store.get_confirmed_at_height(1).unwrap(),
            fork_share.block_hash()
        );

        // Genesis still confirmed at h:0
        assert_eq!(
            store.get_confirmed_at_height(0).unwrap(),
            genesis.block_hash()
        );

        // A is reorged out with Valid status
        let updated_metadata_a = store.get_block_metadata(&a.block_hash()).unwrap();
        assert_eq!(updated_metadata_a.status, Status::HeaderValid);

        // F has Confirmed status
        assert!(store.is_confirmed(&fork_share.block_hash()));

        // Candidate chain coexists with confirmed
        assert!(store.get_top_candidate().is_ok());
        assert_eq!(
            store.get_candidate_at_height(1).unwrap(),
            fork_share.block_hash()
        );
    }

    /// Deeper reorg: fork replaces multiple confirmed entries.
    ///
    /// Before: genesis(h:0) -> A(h:1) -> B(h:2)  [all confirmed]
    /// Fork:   genesis -> F1(h:1) -> F2(h:2, more work)  [candidates]
    /// After:  genesis(h:0) -> F1(h:1) -> F2(h:2)  [all confirmed]
    ///         A, B have Valid status, candidate chain still present
    #[test]
    fn test_reorg_confirmed_replaces_multiple_entries() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Build confirmed: genesis -> A(h:1) -> B(h:2)
        let share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_a, &mut batch).unwrap();
        let mut metadata_a = BlockMetadata {
            expected_height: Some(1),
            chain_work: share_a.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share_a.block_hash(), &metadata_a, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share_a.block_hash(), 1, &mut metadata_a, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_b, &mut batch).unwrap();
        let mut metadata_b = BlockMetadata {
            expected_height: Some(2),
            chain_work: metadata_a.chain_work + share_b.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share_b.block_hash(), &metadata_b, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share_b.block_hash(), 2, &mut metadata_b, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let top_confirmed = store.get_top_confirmed().unwrap();

        // Build fork: genesis -> F1(h:1) -> F2(h:2, more work)
        let fork_1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695794)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&fork_1, &mut batch).unwrap();
        // BlockValid because reorg_confirmed only confirms validated in-zone blocks.
        let mut fork_1_metadata = BlockMetadata {
            expected_height: Some(1),
            chain_work: fork_1.header.get_work(),
            status: Status::BlockValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&fork_1.block_hash(), &fork_1_metadata, &mut batch)
            .unwrap();
        store
            .append_to_candidates(&fork_1.block_hash(), 1, &mut fork_1_metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let fork_2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_1.block_hash().to_string())
            .work(4)
            .nonce(0xe9695795)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&fork_2, &mut batch).unwrap();
        let mut fork_2_metadata = BlockMetadata {
            expected_height: Some(2),
            chain_work: fork_1_metadata.chain_work + fork_2.header.get_work(),
            status: Status::BlockValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&fork_2.block_hash(), &fork_2_metadata, &mut batch)
            .unwrap();
        store
            .append_to_candidates(&fork_2.block_hash(), 2, &mut fork_2_metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Reorg confirmed
        let candidates = vec![(1, fork_1.block_hash()), (2, fork_2.block_hash())];
        let mut batch = Store::get_write_batch();
        let result = store
            .reorg_confirmed(&top_confirmed, &candidates, 0, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert_eq!(result, Some(2));
        assert_eq!(store.get_top_confirmed_height().unwrap(), 2);
        assert_eq!(
            store.get_confirmed_at_height(1).unwrap(),
            fork_1.block_hash()
        );
        assert_eq!(
            store.get_confirmed_at_height(2).unwrap(),
            fork_2.block_hash()
        );

        // Genesis still confirmed
        assert_eq!(
            store.get_confirmed_at_height(0).unwrap(),
            genesis.block_hash()
        );

        // A and B reorged out with Valid status
        let reloaded_metadata_a = store.get_block_metadata(&share_a.block_hash()).unwrap();
        assert_eq!(reloaded_metadata_a.status, Status::HeaderValid);
        let reloaded_metadata_b = store.get_block_metadata(&share_b.block_hash()).unwrap();
        assert_eq!(reloaded_metadata_b.status, Status::HeaderValid);

        // F1 and F2 confirmed
        assert!(store.is_confirmed(&fork_1.block_hash()));
        assert!(store.is_confirmed(&fork_2.block_hash()));

        // Candidate chain coexists with confirmed
        assert!(store.get_top_candidate().is_ok());
        assert_eq!(
            store.get_candidate_at_height(1).unwrap(),
            fork_1.block_hash()
        );
        assert_eq!(
            store.get_candidate_at_height(2).unwrap(),
            fork_2.block_hash()
        );
    }

    /// Reorg to a shorter fork with more work.
    ///
    /// Before: genesis(h:0) -> A(h:1) -> B(h:2) -> C(h:3)  [confirmed]
    /// Fork:   genesis -> F(h:1, much more work)  [candidate]
    /// After:  genesis(h:0) -> F(h:1)  [confirmed]
    ///         A, B, C have Valid status, candidate chain still present
    #[test]
    fn test_reorg_confirmed_to_shorter_chain() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Build confirmed: genesis -> A -> B -> C
        let share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_a, &mut batch).unwrap();
        let mut metadata_a = BlockMetadata {
            expected_height: Some(1),
            chain_work: share_a.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share_a.block_hash(), &metadata_a, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share_a.block_hash(), 1, &mut metadata_a, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_b, &mut batch).unwrap();
        let mut metadata_b = BlockMetadata {
            expected_height: Some(2),
            chain_work: metadata_a.chain_work + share_b.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share_b.block_hash(), &metadata_b, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share_b.block_hash(), 2, &mut metadata_b, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_b.block_hash().to_string())
            .nonce(0xe9695794)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_c, &mut batch).unwrap();
        let mut metadata_c = BlockMetadata {
            expected_height: Some(3),
            chain_work: metadata_b.chain_work + share_c.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share_c.block_hash(), &metadata_c, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share_c.block_hash(), 3, &mut metadata_c, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let top_confirmed = store.get_top_confirmed().unwrap();

        // Fork F from genesis with much more work.
        // BlockValid because reorg_confirmed only confirms validated in-zone blocks.
        let fork_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(4)
            .nonce(0xe9695795)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&fork_share, &mut batch).unwrap();
        let mut fork_metadata = BlockMetadata {
            expected_height: Some(1),
            chain_work: fork_share.header.get_work(),
            status: Status::BlockValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&fork_share.block_hash(), &fork_metadata, &mut batch)
            .unwrap();
        store
            .append_to_candidates(&fork_share.block_hash(), 1, &mut fork_metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let candidates = vec![(1, fork_share.block_hash())];
        let mut batch = Store::get_write_batch();
        let result = store
            .reorg_confirmed(&top_confirmed, &candidates, 0, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // New confirmed chain is shorter: genesis -> F
        assert_eq!(result, Some(1));
        assert_eq!(store.get_top_confirmed_height().unwrap(), 1);
        assert_eq!(
            store.get_confirmed_at_height(1).unwrap(),
            fork_share.block_hash()
        );

        // Old entries at h:2 and h:3 are gone
        assert!(store.get_confirmed_at_height(2).is_err());
        assert!(store.get_confirmed_at_height(3).is_err());

        // A, B, C reorged out with Valid status
        for hash in [
            share_a.block_hash(),
            share_b.block_hash(),
            share_c.block_hash(),
        ] {
            let meta = store.get_block_metadata(&hash).unwrap();
            assert_eq!(meta.status, Status::HeaderValid);
        }

        // Candidate chain coexists with confirmed
        assert!(store.get_top_candidate().is_ok());
        assert_eq!(
            store.get_candidate_at_height(1).unwrap(),
            fork_share.block_hash()
        );
    }

    /// Partial reorg: fork branches from a middle confirmed share.
    ///
    /// Before: genesis(h:0) -> A(h:1) -> B(h:2)  [confirmed]
    /// Fork:   A -> F(h:2, more work)  [candidate]
    /// After:  genesis(h:0) -> A(h:1) -> F(h:2)  [confirmed]
    ///         B has Valid status, A stays Confirmed, candidate chain still present
    #[test]
    fn test_reorg_confirmed_partial_from_mid_chain() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Confirmed: genesis -> A(h:1) -> B(h:2)
        let share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_a, &mut batch).unwrap();
        let mut metadata_a = BlockMetadata {
            expected_height: Some(1),
            chain_work: share_a.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share_a.block_hash(), &metadata_a, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share_a.block_hash(), 1, &mut metadata_a, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_b, &mut batch).unwrap();
        let mut metadata_b = BlockMetadata {
            expected_height: Some(2),
            chain_work: metadata_a.chain_work + share_b.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&share_b.block_hash(), &metadata_b, &mut batch)
            .unwrap();
        store
            .append_to_confirmed(&share_b.block_hash(), 2, &mut metadata_b, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let top_confirmed = store.get_top_confirmed().unwrap();

        // Fork F from A (h:1, confirmed) with more work
        let fork_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .work(3)
            .nonce(0xe9695794)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&fork_share, &mut batch).unwrap();
        let mut fork_metadata = BlockMetadata {
            expected_height: Some(2),
            chain_work: metadata_a.chain_work + fork_share.header.get_work(),
            status: Status::BlockValid,
            chain: ChainMembership::None,
        };
        store
            .update_block_metadata(&fork_share.block_hash(), &fork_metadata, &mut batch)
            .unwrap();
        store
            .append_to_candidates(&fork_share.block_hash(), 2, &mut fork_metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let candidates = vec![(2, fork_share.block_hash())];
        let mut batch = Store::get_write_batch();
        let result = store
            .reorg_confirmed(&top_confirmed, &candidates, 0, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert_eq!(result, Some(2));
        assert_eq!(store.get_top_confirmed_height().unwrap(), 2);

        // A stays confirmed (fork_point's parent is still on confirmed)
        assert!(store.is_confirmed(&share_a.block_hash()));
        assert_eq!(
            store.get_confirmed_at_height(1).unwrap(),
            share_a.block_hash()
        );

        // F replaces B
        assert_eq!(
            store.get_confirmed_at_height(2).unwrap(),
            fork_share.block_hash()
        );
        assert!(store.is_confirmed(&fork_share.block_hash()));

        // B reorged out
        let reloaded_metadata_b = store.get_block_metadata(&share_b.block_hash()).unwrap();
        assert_eq!(reloaded_metadata_b.status, Status::HeaderValid);

        // Candidate chain coexists with confirmed
        assert!(store.get_top_candidate().is_ok());
        assert_eq!(
            store.get_candidate_at_height(2).unwrap(),
            fork_share.block_hash()
        );
    }

    /// Reorg confirmed with empty candidates returns error.
    #[test]
    fn test_reorg_confirmed_errors_on_empty_candidates() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let top_confirmed = store.get_top_confirmed().unwrap();
        let candidates: Chain = Vec::new();

        let mut batch = Store::get_write_batch();
        let result = store.reorg_confirmed(&top_confirmed, &candidates, 0, &mut batch);
        assert!(result.is_err());
    }

    /// When a block in the fork branch lacks block data, the reorg
    /// should not happen.
    ///
    /// Setup: genesis(confirmed h:0) -> share1(confirmed h:1)
    ///        fork(h:1, more work, parent=genesis) -- header only, no block data
    /// Action: call reorg_confirmed with fork as the candidate tip
    /// After:  reorg does not happen, confirmed chain unchanged
    #[test]
    fn test_reorg_confirmed_skipped_when_fork_branch_missing_block_data() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // share1: confirmed at h:1 (has block data)
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_confirmed_chain(&share1).unwrap();
        assert_eq!(store.get_top_confirmed_height().unwrap(), 1);

        // fork: child of genesis at h:1 with more work, header only (no block data)
        let fork = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(0xe9695793)
            .build();
        // Only store header and metadata, not block data
        store.create_valid_metadata_only(&fork);

        assert!(!store.share_block_exists(&fork.block_hash()));

        let top_confirmed = store.get_top_confirmed().unwrap();
        let candidates = vec![(1u32, fork.block_hash())];

        let mut batch = Store::get_write_batch();
        let result = store
            .reorg_confirmed(&top_confirmed, &candidates, 0, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Reorg should not have happened
        assert_eq!(result, None);
        assert_eq!(store.get_top_confirmed_height().unwrap(), 1);
        assert_eq!(
            store.get_confirmed_at_height(1).unwrap(),
            share1.block_hash()
        );
    }

    /// A reorg must not confirm an in-zone fork block that is not `BlockValid`,
    /// even when its body is present. This mirrors, on the reorg path, the
    /// extend path's promotion gate (`contiguous_candidates_with_block_data`).
    ///
    /// Setup: genesis(confirmed h:0) -> share1(confirmed h:1)
    ///        fork(h:1, more work, parent=genesis) -- body present but HeaderValid
    /// Action: call reorg_confirmed with fork as the candidate tip
    /// After:  reorg does not happen, confirmed chain unchanged
    ///
    /// Fail-first: before the status gate the fork's present body passed
    /// all_block_and_uncle_data_available and the reorg confirmed an unvalidated
    /// block.
    #[test]
    fn test_reorg_confirmed_skipped_when_fork_block_not_block_valid() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // share1: confirmed at h:1.
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_confirmed_chain(&share1).unwrap();
        assert_eq!(store.get_top_confirmed_height().unwrap(), 1);

        // fork: child of genesis at h:1 with more work, body present but only
        // HeaderValid (never chain-context validated).
        let fork = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(0xe9695793)
            .build();
        store.store_with_valid_metadata(&fork);
        assert!(store.share_block_exists(&fork.block_hash()));
        assert_eq!(
            store.get_block_metadata(&fork.block_hash()).unwrap().status,
            Status::HeaderValid
        );

        let top_confirmed = store.get_top_confirmed().unwrap();
        let candidates = vec![(1u32, fork.block_hash())];

        let mut batch = Store::get_write_batch();
        let result = store
            .reorg_confirmed(&top_confirmed, &candidates, 0, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Reorg refused: the fork is not BlockValid.
        assert_eq!(result, None);
        assert_eq!(store.get_top_confirmed_height().unwrap(), 1);
        assert_eq!(
            store.get_confirmed_at_height(1).unwrap(),
            share1.block_hash()
        );
    }

    // -- all_block_and_uncle_data_available prune_height tests --

    #[test]
    fn test_block_below_prune_height_passes_without_body() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Header-only block at height 1 (no body)
        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share).unwrap();
        assert!(!store.share_block_exists(&share.block_hash()));

        // prune_height = 2: block at height 1 is below, body not required
        let result = store
            .all_block_and_uncle_data_available(&[share.block_hash()], 2)
            .unwrap();
        assert!(result, "Block below prune_height should pass without body");
    }

    #[test]
    fn test_block_at_prune_height_fails_without_body() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Header-only block at height 1 (no body)
        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share).unwrap();

        // prune_height = 1: block at height 1 is at boundary, body required
        let result = store
            .all_block_and_uncle_data_available(&[share.block_hash()], 1)
            .unwrap();
        assert!(!result, "Block at prune_height should fail without body");
    }

    #[test]
    fn test_uncle_below_prune_height_passes_without_body() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Uncle at height 1 (header-only, no body)
        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        store.push_to_candidate_chain(&uncle).unwrap();

        // Main block at height 1 referencing the uncle, with full body
        let main_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .uncles(vec![uncle.block_hash()])
            .nonce(0xe9695792)
            .build();
        store.store_with_valid_metadata(&main_block);

        // prune_height = 2: both blocks at height 1 are below boundary
        let result = store
            .all_block_and_uncle_data_available(&[main_block.block_hash()], 2)
            .unwrap();
        assert!(result, "Uncle below prune_height should pass without body");
    }

    #[test]
    fn test_uncle_at_prune_height_fails_without_body() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Uncle at height 1 (header-only, no body)
        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        store.push_to_candidate_chain(&uncle).unwrap();

        // Main block at height 1 referencing the uncle, with full body
        let main_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .uncles(vec![uncle.block_hash()])
            .nonce(0xe9695792)
            .build();
        store.store_with_valid_metadata(&main_block);

        // prune_height = 1: uncle at height 1 is at boundary, body required
        let result = store
            .all_block_and_uncle_data_available(&[main_block.block_hash()], 1)
            .unwrap();
        assert!(!result, "Uncle at prune_height should fail without body");
    }
}
