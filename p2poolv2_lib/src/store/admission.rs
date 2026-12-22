// SPDX-License-Identifier: MIT OR Apache-2.0

//! Local side-body policy. Only the StoreWriter mutates the accounting
//! index. Updating it in the body batch makes quotas survive restarts.
use super::Store;
use super::block_tx_metadata::{ChainMembership, Status};
use super::dag_store::MAX_UNCLES_DEPTH;
use super::writer::StoreError;
use crate::shares::share_block::ShareBlock;
use bitcoin::{BlockHash, Work, consensus::serialize, hashes::Hash};
use libp2p::PeerId;
use rocksdb::{Direction, IteratorMode, WriteBatch};
use std::cmp::Reverse;
use std::collections::HashMap;

pub const UNSOLICITED_FORK_MAX_DEPTH: u32 = 144;
pub const MAX_SIDE_BODIES_PER_HEIGHT: usize = 8;
pub const GLOBAL_UNPROTECTED_BODY_BUDGET: usize = 256 * 1024 * 1024;
const PENDING_RESERVE: usize = 16 * 1024 * 1024;
const SIDE_PREFIX: &[u8] = b"side-body:";

struct SideBody {
    hash: BlockHash,
    height: u32,
    work: Work,
    bytes: usize,
    owner: Option<PeerId>,
    referenced: bool,
}

impl Store {
    /// A known candidate (including the common confirmed prefix) is always
    /// eligible. For a side parent, walk to the actual common ancestor.
    pub fn deep_fork(&self, hash: &BlockHash, parent: &BlockHash) -> Result<bool, StoreError> {
        let floor = self
            .get_top_confirmed_height()?
            .saturating_sub(UNSOLICITED_FORK_MAX_DEPTH);
        if floor == 0 || self.is_candidate(hash) || self.is_confirmed(hash) {
            return Ok(false);
        }
        let mut current = *parent;
        for _ in 0..=8640 {
            let metadata = match self.get_block_metadata(&current) {
                Ok(metadata) => metadata,
                Err(StoreError::NotFound(_)) => return Ok(false),
                Err(error) => return Err(error),
            };
            if let Some(height) = metadata.expected_height {
                if height < floor {
                    return Ok(true);
                }
                if metadata.chain == ChainMembership::Candidate
                    || self.get_candidate_at_height(height).ok() == Some(current)
                    || (metadata.chain == ChainMembership::Confirmed
                        && self.get_candidate_at_height(height).is_err())
                {
                    return Ok(false);
                }
            }
            let Some(header) = self.get_share_header(&current)? else {
                return Ok(false);
            };
            current = header.prev_share_blockhash;
        }
        Ok(true)
    }

    /// Requested bodies are allowed to finish sync even at capacity.
    /// Record side data so it is accounted for after the request ends.
    pub(crate) fn track_requested(&self, share: &ShareBlock, batch: &mut WriteBatch) {
        let hash = share.block_hash();
        if !self.is_candidate(&hash) && !self.is_confirmed(&hash) {
            Self::track_body(share, None, batch);
        }
    }

    /// Losing a chain position also loses the sync exemption. Header-only
    /// blocks need no entry. Live descendants still protect the body.
    pub(crate) fn track_demoted(&self, hash: &BlockHash, batch: &mut WriteBatch) {
        if let Some(share) = self.get_share(hash) {
            Self::track_body(&share, None, batch);
        }
    }

    fn track_body(share: &ShareBlock, owner: Option<PeerId>, batch: &mut WriteBatch) {
        let key = [SIDE_PREFIX, share.block_hash().as_byte_array()].concat();
        let mut value = ((serialize(share).len() + 512) as u32)
            .to_le_bytes()
            .to_vec();
        if let Some(peer) = owner {
            value.extend(peer.to_bytes());
        }
        batch.put(key, value);
    }

    pub(super) fn forget_side_body(hash: &BlockHash, batch: &mut WriteBatch) {
        batch.delete([SIDE_PREFIX, hash.as_byte_array()].concat());
    }

    fn side_bodies(&self, batch: &mut WriteBatch) -> Result<Vec<SideBody>, StoreError> {
        let mut bodies = Vec::with_capacity(64);
        for row in self
            .db
            .iterator(IteratorMode::From(SIDE_PREFIX, Direction::Forward))
        {
            let (key, value) = row?;
            if !key.starts_with(SIDE_PREFIX) {
                break;
            }
            let corrupt =
                || StoreError::Serialization("Malformed side-body accounting entry".into());
            let hash = BlockHash::from_slice(&key[SIDE_PREFIX.len()..]).map_err(|_| corrupt())?;
            let metadata = match self.get_block_metadata(&hash) {
                Ok(metadata) => metadata,
                Err(StoreError::NotFound(_)) => {
                    batch.delete(&key);
                    continue;
                }
                Err(error) => return Err(error),
            };
            if metadata.chain != ChainMembership::None
                || !self.share_block_exists(&hash)
                || metadata.expected_height.is_none()
            {
                batch.delete(&key);
            } else {
                let bytes = u32::from_le_bytes(
                    value
                        .get(..4)
                        .ok_or_else(corrupt)?
                        .try_into()
                        .map_err(|_| corrupt())?,
                ) as usize;
                let owner = if value.len() == 4 {
                    None
                } else {
                    Some(PeerId::from_bytes(&value[4..]).map_err(|_| corrupt())?)
                };
                // Keep the row and its original owner, but charge nothing
                // while any active nephew needs this uncle. Reading current
                // membership restores the charge on the first post-reorg scan.
                let children = self.get_children_blockhashes(&hash)?.unwrap_or_default();
                if children
                    .iter()
                    .any(|child| self.is_candidate(child) || self.is_confirmed(child))
                {
                    continue;
                }
                let referenced = children.iter().any(|child| self.share_block_exists(child));
                bodies.push(SideBody {
                    hash,
                    height: metadata.expected_height.ok_or_else(corrupt)?,
                    work: metadata.chain_work,
                    bytes,
                    owner,
                    referenced,
                });
            }
        }
        Ok(bodies)
    }

    /// Retain headers and proof branches for header-first recovery. Clear
    /// the body verdict and accounting index atomically with both body keys.
    fn evict_side(&self, body: &SideBody, batch: &mut WriteBatch) -> Result<(), StoreError> {
        let mut metadata = self.get_block_metadata(&body.hash)?;
        if metadata.status.accepted() {
            metadata.status = Status::HeaderValid;
            self.update_block_metadata(&body.hash, &metadata, batch)?;
        }
        self.delete_block_body_keys(&body.hash, batch);
        Ok(())
    }

    /// Only unrequested gossip is charged here. A false result is a local
    /// refusal and must never enqueue validation, relay or mark invalid.
    pub(crate) fn admit_gossip(
        &self,
        share: &ShareBlock,
        peer: PeerId,
    ) -> Result<bool, StoreError> {
        let hash = share.block_hash();
        let header = &share.header;
        if self.deep_fork(&hash, &header.prev_share_blockhash)? {
            return Ok(false);
        }
        if self.share_block_exists(&hash) {
            // Preserve the original charge and peer on duplicate delivery.
            return Ok(true);
        }
        let mut batch = Self::get_write_batch();
        let tip = match self.get_top_candidate() {
            Ok(top) => top,
            Err(StoreError::NotFound(_)) => self.get_top_confirmed()?,
            Err(error) => return Err(error),
        };
        if tip.hash == header.prev_share_blockhash
            || self.is_candidate(&hash)
            || self.is_confirmed(&hash)
        {
            self.add_share_block(share, &mut batch)?;
            self.organise_header(header, &mut batch)?;
            self.commit_batch(batch)?;
            return Ok(true);
        }
        let parent = self.get_block_metadata(&header.prev_share_blockhash)?;
        let height = parent
            .expected_height
            .ok_or_else(|| StoreError::NotFound("parent height".into()))?
            + 1;
        let work = parent.chain_work + header.get_work() + self.sum_uncles_work(header, &hash)?;
        let tip = self.get_top_confirmed_height()?;
        let floor = tip.saturating_sub(UNSOLICITED_FORK_MAX_DEPTH + u32::from(MAX_UNCLES_DEPTH));
        let mut bodies = self.side_bodies(&mut batch)?;
        let protected = |body: &SideBody| {
            body.referenced
                || body.hash == header.prev_share_blockhash
                || header.uncles.contains(&body.hash)
        };
        // Requested blocks and demotions can temporarily exceed a gossip
        // limit. Reconcile those records in descending work order before
        // admitting new gossip. A live dependency is never evicted.
        bodies.sort_unstable_by_key(|body| Reverse((body.work, body.hash)));
        let mut counts = HashMap::with_capacity(bodies.len());
        let mut retained = Vec::with_capacity(bodies.len());
        let mut charged = PENDING_RESERVE;
        for body in bodies {
            let count = counts.entry(body.height).or_insert(0usize);
            if !protected(&body)
                && (body.height < floor
                    || *count >= MAX_SIDE_BODIES_PER_HEIGHT
                    || charged + body.bytes > GLOBAL_UNPROTECTED_BODY_BUDGET)
            {
                self.evict_side(&body, &mut batch)?;
            } else {
                *count += 1;
                charged += body.bytes;
                retained.push(body);
            }
        }
        let bodies = retained;
        let mut same: Vec<_> = bodies.iter().filter(|body| body.height == height).collect();
        let mut displaced = None;
        if same.len() >= MAX_SIDE_BODIES_PER_HEIGHT {
            same.sort_unstable_by_key(|body| (body.work, body.hash));
            let Some(lowest) = same.iter().find(|body| !protected(body)) else {
                return Ok(false);
            };
            if work <= lowest.work {
                return Ok(false);
            }
            displaced = Some(lowest.hash);
            self.evict_side(lowest, &mut batch)?;
        }
        let bytes = serialize(share).len() + 512;
        let mut global = bytes + PENDING_RESERVE;
        let mut owned = bytes;
        for body in &bodies {
            if Some(body.hash) != displaced {
                global += body.bytes;
                if body.owner == Some(peer) {
                    owned += body.bytes;
                }
            }
        }
        if global > GLOBAL_UNPROTECTED_BODY_BUDGET || owned > GLOBAL_UNPROTECTED_BODY_BUDGET / 8 {
            return Ok(false);
        }
        Self::track_body(share, Some(peer), &mut batch);
        self.add_share_block(share, &mut batch)?;
        self.organise_header(header, &mut batch)?;
        self.commit_batch(batch)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::TestShareBlockBuilder;
    use bitcoin::CompactTarget;
    use tempfile::tempdir;

    #[test]
    fn deep_gossip_boundary_is_local_and_does_not_penalise_candidates() {
        let directory = tempdir().unwrap();
        let store = Store::new(directory.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().build();
        let parent = genesis.block_hash();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        let child = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent.to_string())
            .nonce(7)
            .build();
        store.push_to_candidate_chain(&child).unwrap();
        let side = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent.to_string())
            .nonce(8)
            .build();
        let mut batch = Store::get_write_batch();
        store.set_top_confirmed_height(144, &mut batch);
        store.commit_batch(batch).unwrap();
        assert!(!store.deep_fork(&side.block_hash(), &parent).unwrap());
        let mut batch = Store::get_write_batch();
        store.set_top_confirmed_height(145, &mut batch);
        store.commit_batch(batch).unwrap();
        assert!(store.deep_fork(&side.block_hash(), &parent).unwrap());
        assert!(!store.deep_fork(&child.block_hash(), &parent).unwrap());
        assert!(!store.admit_gossip(&side, PeerId::random()).unwrap());
        assert!(matches!(
            store.get_block_metadata(&side.block_hash()),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn paid_uncle_above_budget_is_free_until_the_nephew_is_demoted() {
        let directory = tempdir().unwrap();
        let store = Store::new(directory.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().build();
        let parent = genesis.block_hash().to_string();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        let candidate = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent.clone())
            .bits(CompactTarget::from_consensus(0x1b0377ae))
            .build();
        store.push_to_candidate_chain(&candidate).unwrap();
        let peer = PeerId::random();
        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent.clone())
            .nonce(1)
            .bits(CompactTarget::from_consensus(0x1f0377ae))
            .build();
        assert!(store.admit_gossip(&uncle, peer).unwrap());
        let nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(candidate.block_hash().to_string())
            .uncles(vec![uncle.block_hash()])
            .build();
        store.push_to_candidate_chain(&nephew).unwrap();
        // Model many paid uncles without allocating a quarter GiB.
        let mut batch = Store::get_write_batch();
        let mut charge = (GLOBAL_UNPROTECTED_BODY_BUDGET as u32 + 1)
            .to_le_bytes()
            .to_vec();
        charge.extend(peer.to_bytes());
        batch.put(
            [SIDE_PREFIX, uncle.block_hash().as_byte_array()].concat(),
            charge,
        );
        batch.put(
            [SIDE_PREFIX, BlockHash::all_zeros().as_byte_array()].concat(),
            [0; 4],
        );
        store.commit_batch(batch).unwrap();
        let side = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent)
            .nonce(2)
            .bits(CompactTarget::from_consensus(0x1f0377ae))
            .build();
        assert!(store.admit_gossip(&side, peer).unwrap());
        assert!(store.share_block_exists(&uncle.block_hash()));
        let mut metadata = store.get_block_metadata(&nephew.block_hash()).unwrap();
        metadata.chain = ChainMembership::None;
        let mut batch = Store::get_write_batch();
        store
            .update_block_metadata(&nephew.block_hash(), &metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();
        let bodies = store.side_bodies(&mut Store::get_write_batch()).unwrap();
        let restored = bodies
            .iter()
            .find(|body| body.hash == uncle.block_hash())
            .unwrap();
        assert_eq!(restored.owner, Some(peer));
        assert!(restored.bytes > GLOBAL_UNPROTECTED_BODY_BUDGET);
    }

    #[test]
    fn eight_highest_work_siblings_survive_gossip_and_header_is_retained() {
        let directory = tempdir().unwrap();
        let store = Store::new(directory.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().build();
        let parent = genesis.block_hash().to_string();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        let candidate = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent.clone())
            .bits(CompactTarget::from_consensus(0x1b0377ae))
            .build();
        store.push_to_candidate_chain(&candidate).unwrap();
        let peer = PeerId::random();
        let weakest = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent.clone())
            .nonce(1)
            .bits(CompactTarget::from_consensus(0x1f0377ae))
            .build();
        assert!(store.admit_gossip(&weakest, peer).unwrap());
        assert!(
            store
                .admit_gossip(
                    &TestShareBlockBuilder::new()
                        .prev_share_blockhash(parent.clone())
                        .nonce(2)
                        .build(),
                    peer
                )
                .unwrap()
        );
        assert!(
            store
                .admit_gossip(
                    &TestShareBlockBuilder::new()
                        .prev_share_blockhash(parent.clone())
                        .nonce(3)
                        .build(),
                    peer
                )
                .unwrap()
        );
        assert!(
            store
                .admit_gossip(
                    &TestShareBlockBuilder::new()
                        .prev_share_blockhash(parent.clone())
                        .nonce(4)
                        .build(),
                    peer
                )
                .unwrap()
        );
        assert!(
            store
                .admit_gossip(
                    &TestShareBlockBuilder::new()
                        .prev_share_blockhash(parent.clone())
                        .nonce(5)
                        .build(),
                    peer
                )
                .unwrap()
        );
        assert!(
            store
                .admit_gossip(
                    &TestShareBlockBuilder::new()
                        .prev_share_blockhash(parent.clone())
                        .nonce(6)
                        .build(),
                    peer
                )
                .unwrap()
        );
        assert!(
            store
                .admit_gossip(
                    &TestShareBlockBuilder::new()
                        .prev_share_blockhash(parent.clone())
                        .nonce(7)
                        .build(),
                    peer
                )
                .unwrap()
        );
        assert!(
            store
                .admit_gossip(
                    &TestShareBlockBuilder::new()
                        .prev_share_blockhash(parent.clone())
                        .nonce(8)
                        .build(),
                    peer
                )
                .unwrap()
        );
        let extra = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent.clone())
            .nonce(9)
            .bits(CompactTarget::from_consensus(0x1f0377ae))
            .build();
        assert!(!store.admit_gossip(&extra, peer).unwrap());
        let stronger = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent)
            .nonce(10)
            .bits(CompactTarget::from_consensus(0x1d0377ae))
            .build();
        assert!(store.admit_gossip(&stronger, peer).unwrap());
        assert!(!store.share_block_exists(&weakest.block_hash()));
        assert_eq!(
            store
                .get_block_metadata(&weakest.block_hash())
                .unwrap()
                .status,
            Status::HeaderValid
        );
        assert!(store.share_block_exists(&stronger.block_hash()));
        assert!(store.is_candidate(&candidate.block_hash()));
        assert_eq!(
            store
                .side_bodies(&mut Store::get_write_batch())
                .unwrap()
                .len(),
            8
        );
    }
}
