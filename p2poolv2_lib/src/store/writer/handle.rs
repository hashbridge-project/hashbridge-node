// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Store handle providing direct reads and serialized writes.
//!
//! `StoreHandle` combines an `Arc<Store>` for direct read access with a
//! write channel for serialized database writes. This allows fast reads
//! while ensuring all writes are processed sequentially.

use super::{StoreError, WriteCommand, WriteSender};
use crate::shares::share_block::{ShareBlock, ShareHeader};
use crate::store::Store;
use crate::store::found_block::FoundBlock;
use crate::store::prune_blocks::PruneStats;
use bitcoin::{BlockHash, TxMerkleNode, Work};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::oneshot;

/// Handle for interacting with the store.
///
/// Provides direct read access via `Arc<Store>` and serialized write
/// access through a channel to the `StoreWriter` task.
#[derive(Clone)]
pub struct StoreHandle {
    store: Arc<Store>,
    write_tx: WriteSender,
}

impl StoreHandle {
    /// Create a new store handle.
    pub fn new(store: Arc<Store>, write_tx: WriteSender) -> Self {
        Self { store, write_tx }
    }

    /// Get direct access to the underlying store for read operations.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    // ========================================================================
    // DIRECT READS - These delegate directly to Store (may block briefly)
    // ========================================================================

    /// Return true when every listed block, and every uncle it references,
    /// either has its block body stored or sits below `prune_height`, where
    /// bodies are never fetched.
    pub fn all_block_and_uncle_data_available(
        &self,
        blockhashes: &[BlockHash],
        prune_height: u32,
    ) -> Result<bool, StoreError> {
        self.store
            .all_block_and_uncle_data_available(blockhashes, prune_height)
    }

    /// Check whether a share block exists without deserializing it.
    pub fn share_block_exists(&self, blockhash: &BlockHash) -> bool {
        self.store.share_block_exists(blockhash)
    }

    /// Return the first blockhash from the slice that has a header in the store.
    pub fn first_existing_share_header(&self, blockhashes: &[BlockHash]) -> Option<BlockHash> {
        self.store.first_existing_share_header(blockhashes)
    }

    /// Get a share from the store.
    pub fn get_share(&self, blockhash: &BlockHash) -> Option<ShareBlock> {
        self.store.get_share(blockhash)
    }

    /// Get the share at the current chain tip.
    pub fn get_share_at_tip(&self) -> Option<ShareBlock> {
        self.store.get_share_at_tip()
    }

    /// Get share headers for multiple blockhashes.
    pub fn get_share_headers(
        &self,
        blockhashes: &[BlockHash],
    ) -> Result<Vec<(BlockHash, ShareHeader)>, StoreError> {
        self.store.get_share_headers(blockhashes)
    }

    /// Get a share header from the store.
    pub fn get_share_header(
        &self,
        blockhash: &BlockHash,
    ) -> Result<Option<ShareHeader>, StoreError> {
        self.store.get_share_header(blockhash)
    }

    /// Get multiple shares from the store.
    pub fn get_shares(
        &self,
        blockhashes: &[BlockHash],
    ) -> Result<HashMap<BlockHash, ShareBlock>, StoreError> {
        self.store.get_shares(blockhashes)
    }

    /// Get shares at a specific height.
    pub fn get_shares_at_height(
        &self,
        height: u32,
    ) -> Result<HashMap<BlockHash, ShareBlock>, StoreError> {
        self.store.get_shares_at_height(height)
    }

    /// Get blockhashes for a specific height.
    pub fn get_blockhashes_for_height(&self, height: u32) -> Vec<BlockHash> {
        self.store.get_blockhashes_for_height(height)
    }

    /// Check which blockhashes are missing from the store.
    pub fn get_missing_blockhashes(&self, blockhashes: &[BlockHash]) -> Vec<BlockHash> {
        self.store.get_missing_blockhashes(blockhashes)
    }

    /// Get the genesis blockhash from the chain.
    pub fn get_genesis_blockhash(&self) -> Option<BlockHash> {
        self.store.get_genesis_blockhash()
    }

    /// Get the current chain tip from the confirmed chain.
    pub fn get_chain_tip(&self) -> Result<BlockHash, StoreError> {
        self.store.get_chain_tip()
    }

    /// Get the total work of the chain.
    pub fn get_total_work(&self) -> Result<Work, StoreError> {
        self.store.get_total_work()
    }

    /// Get every bitcoin block found by the pool, ordered by bitcoin height.
    pub fn get_found_blocks(&self) -> Result<Vec<FoundBlock>, StoreError> {
        self.store.get_found_blocks()
    }

    /// Get the confirmed blockhash at a specific height.
    pub fn get_confirmed_at_height(&self, height: u32) -> Result<BlockHash, StoreError> {
        self.store.get_confirmed_at_height(height)
    }

    /// Get children blockhashes for a given blockhash.
    pub fn get_children_blockhashes(
        &self,
        blockhash: &BlockHash,
    ) -> Result<Option<Vec<BlockHash>>, StoreError> {
        self.store.get_children_blockhashes(blockhash)
    }

    // ========================================================================
    // SERIALIZED WRITES - These go through the channel to StoreWriter
    //
    // The reason to use serialized writes through a worker is to
    // avoid rocksdb write stalls to block all tokio threads. This
    // pattern comes highly recommended in the tokio/rocksdb
    // users community.
    // ========================================================================

    /// Add a share to the store.
    pub async fn add_share_block(&self, share: ShareBlock) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::AddShareBlock {
                share,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Atomically persist a share block and organise its header into
    /// the candidate chain in a single RocksDB write batch.
    pub async fn admit_gossip(
        &self,
        share: ShareBlock,
        peer: libp2p::PeerId,
    ) -> Result<bool, StoreError> {
        let (reply, receiver) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::Gossip { share, peer, reply })
            .map_err(|_| StoreError::ChannelClosed)?;
        receiver.await.map_err(|_| StoreError::ChannelClosed)?
    }
    pub async fn add_share_block_and_organise_header(
        &self,
        share: ShareBlock,
    ) -> Result<Option<u32>, StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::AddShareBlockAndOrganiseHeader {
                share,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Setup genesis block.
    pub async fn setup_genesis(&self, genesis: ShareBlock) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::SetupGenesis {
                genesis,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Initialise chain state from store.
    pub async fn init_chain_state_from_store(
        &self,
        genesis_hash: BlockHash,
    ) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::InitChainStateFromStore {
                genesis_hash,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Organise a header into the candidate chain.
    /// Returns the new candidate height if changed.
    pub async fn organise_header(&self, header: ShareHeader) -> Result<Option<u32>, StoreError> {
        self.organise_header_with_branch(header, None).await
    }

    /// Include the verified proof branch in the same atomic header write.
    pub(crate) async fn organise_header_with_branch(
        &self,
        header: ShareHeader,
        branch: Option<Vec<TxMerkleNode>>,
    ) -> Result<Option<u32>, StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::OrganiseHeader {
                header,
                branch,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Promote candidates to confirmed.
    /// Returns the confirmed chain height after organising, if changed.
    /// Prefers the candidate chain order. Falls back to any child of
    /// the confirmed tip with full block and uncle data when no
    /// candidate blocks can be promoted.
    pub async fn organise_block(&self) -> Result<Option<u32>, StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::OrganiseBlock { reply: reply_tx })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Mark a block Invalid so it is never promoted to confirmed.
    pub async fn mark_invalid(&self, blockhash: BlockHash) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::MarkInvalid {
                blockhash,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Store the coinbase merkle branches of a batch of synced headers.
    pub async fn add_header_template_merkle_branches(
        &self,
        entries: Vec<(BlockHash, Vec<TxMerkleNode>)>,
    ) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::AddHeaderTemplateMerkleBranches {
                entries,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Mark a block BlockValid after it passes chain-context validation.
    pub async fn mark_block_valid(&self, blockhash: BlockHash) -> Result<(), StoreError> {
        self.record_validation(blockhash, true).await
    }
    pub async fn record_validation(
        &self,
        blockhash: BlockHash,
        full: bool,
    ) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::MarkBlockValid {
                full,
                blockhash,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Delete the block bodies at heights `[from, to)` in one batch.
    pub async fn prune_block_bodies_chunk(
        &self,
        from: u32,
        to: u32,
    ) -> Result<PruneStats, StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::PruneBlockBodiesChunk {
                from,
                to,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    // ========================================================================
    // SYNC CHAIN STATE UPDATES - Direct in-memory operations (no serialization needed)
    // ========================================================================

    /// Set the genesis block hash (sync, in-memory RwLock update).
    pub fn set_genesis_blockhash(&self, hash: BlockHash) {
        self.store.set_genesis_blockhash(hash);
    }
}

// Mock for StoreHandle using mockall
// This allows tests to create specific scenarios without real storage
#[cfg(test)]
mockall::mock! {
    pub StoreHandle {
        // Constructor
        pub fn new(store: Arc<Store>, write_tx: WriteSender) -> Self;

        // Direct reads
        pub fn share_block_exists(&self, blockhash: &BlockHash) -> bool;
        pub fn get_share(&self, blockhash: &BlockHash) -> Option<ShareBlock>;
        pub fn get_share_at_tip(&self) -> Option<ShareBlock>;
        pub fn get_share_headers(&self, blockhashes: &[BlockHash]) -> Result<Vec<(BlockHash, ShareHeader)>, StoreError>;
        pub fn get_share_header(&self, blockhash: &BlockHash) -> Result<Option<ShareHeader>, StoreError>;
        pub fn get_shares(&self, blockhashes: &[BlockHash]) -> Result<HashMap<BlockHash, ShareBlock>, StoreError>;
        pub fn get_shares_at_height(&self, height: u32) -> Result<HashMap<BlockHash, ShareBlock>, StoreError>;
        pub fn get_blockhashes_for_height(&self, height: u32) -> Vec<BlockHash>;
        pub fn get_missing_blockhashes(&self, blockhashes: &[BlockHash]) -> Vec<BlockHash>;
        pub fn get_genesis_blockhash(&self) -> Option<BlockHash>;
        pub fn get_chain_tip(&self) -> Result<BlockHash, StoreError>;
        pub fn get_total_work(&self) -> Result<Work, StoreError>;
        pub fn get_found_blocks(&self) -> Result<Vec<FoundBlock>, StoreError>;
        pub fn get_confirmed_at_height(&self, height: u32) -> Result<BlockHash, StoreError>;
        pub fn get_children_blockhashes(&self, blockhash: &BlockHash) -> Result<Option<Vec<BlockHash>>, StoreError>;

        // Serialized writes (async)
        pub async fn organise_header(&self, header: ShareHeader) -> Result<Option<u32>, StoreError>;
        pub async fn organise_block(&self) -> Result<Option<u32>, StoreError>;
        pub async fn mark_invalid(&self, blockhash: BlockHash) -> Result<(), StoreError>;
        pub async fn mark_block_valid(&self, blockhash: BlockHash) -> Result<(), StoreError>;
        pub async fn record_validation(&self,blockhash:BlockHash,full:bool)->Result<(),StoreError>;
        pub async fn add_header_template_merkle_branches(&self, entries: Vec<(BlockHash, Vec<TxMerkleNode>)>) -> Result<(), StoreError>;
        pub async fn add_share_block(&self, share: ShareBlock) -> Result<(), StoreError>;
        pub async fn admit_gossip(&self,share:ShareBlock,peer:libp2p::PeerId)->Result<bool,StoreError>;
        pub async fn add_share_block_and_organise_header(&self, share: ShareBlock) -> Result<Option<u32>, StoreError>;
        pub async fn setup_genesis(&self, genesis: ShareBlock) -> Result<(), StoreError>;
        pub async fn init_chain_state_from_store(&self, genesis_hash: BlockHash) -> Result<(), StoreError>;
        pub async fn prune_block_bodies_chunk(&self, from: u32, to: u32) -> Result<PruneStats, StoreError>;

        // Sync chain state updates
        pub fn set_genesis_blockhash(&self, hash: BlockHash);
    }

    impl Clone for StoreHandle {
        fn clone(&self) -> Self;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::writer::write_channel;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_store_handle_creation() {
        let temp_dir = tempdir().unwrap();
        let store =
            Arc::new(Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap());
        let (write_tx, _write_rx) = write_channel();

        let handle = StoreHandle::new(store.clone(), write_tx);

        // Verify we can access the store
        assert!(handle.get_genesis_blockhash().is_none());
    }

    #[tokio::test]
    async fn test_store_handle_direct_reads() {
        let temp_dir = tempdir().unwrap();
        let store =
            Arc::new(Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap());
        let (write_tx, _write_rx) = write_channel();

        let handle = StoreHandle::new(store, write_tx);

        // Test various read methods
        assert!(handle.get_genesis_blockhash().is_none());
    }

    #[tokio::test]
    async fn test_store_handle_clone() {
        let temp_dir = tempdir().unwrap();
        let store =
            Arc::new(Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap());
        let (write_tx, _write_rx) = write_channel();

        let handle1 = StoreHandle::new(store, write_tx);
        let handle2 = handle1.clone();

        // Both handles should read the same data
        assert_eq!(
            handle1.get_genesis_blockhash(),
            handle2.get_genesis_blockhash()
        );
    }
}
