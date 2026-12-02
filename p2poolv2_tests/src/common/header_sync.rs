// SPDX-FileCopyrightText: 2026 HashBridge contributors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared DAG fixture builders and header-sync pagination drivers for
//! `p2poolv2_tests`.

use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, TxMerkleNode};
use p2poolv2_lib::accounting::payout::sharechain_pplns::PplnsWindow;
use p2poolv2_lib::node::SwarmSend;
use p2poolv2_lib::node::messages::{Message, ShareHeaderBatch};
use p2poolv2_lib::node::p2p_message_handlers::receivers::share_headers::{
    HeaderSyncRetryTracker, handle_share_headers, handle_share_headers_with_limit,
};
use p2poolv2_lib::node::request_response_handler::block_fetcher::{
    BlockFetcherEvent, create_block_fetcher_channel,
};
use p2poolv2_lib::pool_difficulty::PoolDifficulty;
use p2poolv2_lib::shares::chain::chain_store_handle::ChainStoreHandle;
use p2poolv2_lib::shares::share_block::{ShareBlock, ShareHeader};
use p2poolv2_lib::shares::validation::{DefaultShareValidator, ShareValidator, ValidationError};
use p2poolv2_lib::store::Store;
use p2poolv2_lib::store::writer::{StoreHandle, StoreWriter, write_channel};
use p2poolv2_lib::test_utils::TestShareBlockBuilder;
use p2poolv2_lib::utils::time_provider::TimeProvider;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use tempfile::{TempDir, tempdir};
use tokio::sync::{mpsc, oneshot};

/// Validator wrapper that runs real ASERT difficulty and real `validate_uncles`
/// consensus checks while bypassing real Bitcoin PoW hashing for synthetic DAG
/// test shares.
pub struct SyntheticDagValidator {
    inner: DefaultShareValidator,
    pool_difficulty: PoolDifficulty,
}

impl SyntheticDagValidator {
    pub fn new(pool_difficulty: PoolDifficulty) -> Self {
        Self {
            inner: DefaultShareValidator::new(pool_difficulty),
            pool_difficulty,
        }
    }
}

impl ShareValidator for SyntheticDagValidator {
    fn validate_share_header(&self, _share_header: &ShareHeader) -> Result<(), ValidationError> {
        Ok(())
    }

    fn validate_with_pool_difficulty(
        &self,
        _share_header: &ShareHeader,
        _chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        Ok(())
    }

    fn validate_share_block(
        &self,
        _share: &ShareBlock,
        _chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        Ok(())
    }

    fn validate_below_pplns_depth(
        &self,
        _share: &ShareBlock,
        _chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        Ok(())
    }

    fn validate_uncles(
        &self,
        share_header: &ShareHeader,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        self.inner.validate_uncles(share_header, chain_store_handle)
    }

    fn validate_timestamp(
        &self,
        _share: &ShareBlock,
        _chain_store_handle: &ChainStoreHandle,
        _time_provider: &dyn TimeProvider,
    ) -> Result<(), ValidationError> {
        Ok(())
    }

    fn validate_with_chain_context(
        &self,
        _share: &ShareBlock,
        _chain_store_handle: &ChainStoreHandle,
        _pplns_window: Arc<RwLock<PplnsWindow>>,
    ) -> Result<(), ValidationError> {
        Ok(())
    }

    fn validate_header_minimum_difficulty(
        &self,
        _share_header: &ShareHeader,
    ) -> Result<(), ValidationError> {
        Ok(())
    }

    fn validate_coinbase_proof(
        &self,
        _share_header: &ShareHeader,
        _branch: &[TxMerkleNode],
    ) -> Result<(), ValidationError> {
        Ok(())
    }

    fn validate_body_matches_header(&self, _share: &ShareBlock) -> Result<(), ValidationError> {
        Ok(())
    }

    fn validate_block_size(&self, _share: &ShareBlock) -> Result<(), ValidationError> {
        Ok(())
    }

    fn pool_difficulty(&self) -> &PoolDifficulty {
        &self.pool_difficulty
    }
}

/// Create an isolated sender/receiver pair of RocksDB-backed chain stores
/// initialized with the same `genesis` block.
pub async fn setup_store_pair(
    genesis: &ShareBlock,
) -> (TempDir, TempDir, ChainStoreHandle, ChainStoreHandle) {
    let sender_dir = tempdir().unwrap();
    let receiver_dir = tempdir().unwrap();

    let sender_store =
        Arc::new(Store::new(sender_dir.path().to_str().unwrap().to_string(), false).unwrap());
    let (sender_tx, sender_rx) = write_channel();
    let sender_writer = StoreWriter::new(sender_store.clone(), sender_rx);
    tokio::task::spawn_blocking(move || sender_writer.run());
    let sender_handle = ChainStoreHandle::new(
        StoreHandle::new(sender_store, sender_tx),
        bitcoin::Network::Signet,
    );
    sender_handle
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();

    let receiver_store =
        Arc::new(Store::new(receiver_dir.path().to_str().unwrap().to_string(), false).unwrap());
    let (receiver_tx, receiver_rx) = write_channel();
    let receiver_writer = StoreWriter::new(receiver_store.clone(), receiver_rx);
    tokio::task::spawn_blocking(move || receiver_writer.run());
    let receiver_handle = ChainStoreHandle::new(
        StoreHandle::new(receiver_store, receiver_tx),
        bitcoin::Network::Signet,
    );
    receiver_handle
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();

    (sender_dir, receiver_dir, sender_handle, receiver_handle)
}

/// Build a dense DAG of `heights` confirmed heights with 2 uncle siblings per
/// height (total `3 * heights` shares). Every confirmed share at height `h >= 4`
/// references uncles at heights `h - 1`, `h - 2`, and `h - 3` (exercising
/// `MAX_UNCLES_DEPTH = 3` across every batch boundary).
pub async fn populate_dense_dag(
    sender_handle: &ChainStoreHandle,
    genesis: &ShareBlock,
    pool_difficulty: &PoolDifficulty,
    heights: u32,
) -> (HashMap<BlockHash, ShareBlock>, BlockHash) {
    let mut blocks_by_hash: HashMap<BlockHash, ShareBlock> =
        HashMap::with_capacity((heights as usize) * 3 + 1);
    blocks_by_hash.insert(genesis.block_hash(), genesis.clone());

    let mut uncles_by_height: Vec<Vec<BlockHash>> = Vec::with_capacity((heights + 1) as usize);
    uncles_by_height.push(Vec::new());

    let mut prev_hash = genesis.block_hash();
    let mut prev_time = genesis.header.time;

    for height in 1..=heights {
        let bits = pool_difficulty.calculate_target_clamped(prev_time, height - 1);
        let share_time = prev_time + 10;

        let mut chosen_uncles = Vec::with_capacity(3);
        if height >= 4 {
            chosen_uncles.push(uncles_by_height[(height - 3) as usize][0]);
            chosen_uncles.push(uncles_by_height[(height - 1) as usize][1]);
        } else if height == 2 {
            chosen_uncles.push(uncles_by_height[1][1]);
        }

        let mut sibling_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(prev_hash.to_string())
            .time(share_time)
            .nonce(height * 100 + 1)
            .build();
        sibling_a.header.bits = bits;

        let mut sibling_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(prev_hash.to_string())
            .time(share_time)
            .nonce(height * 100 + 2)
            .build();
        sibling_b.header.bits = bits;

        let mut main_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(prev_hash.to_string())
            .uncles(chosen_uncles)
            .time(share_time)
            .nonce(height * 100 + 3)
            .build();
        main_share.header.bits = bits;

        for block in [&sibling_a, &sibling_b] {
            sender_handle.add_share_block(block.clone()).await.unwrap();
            sender_handle
                .organise_header(block.header.clone())
                .await
                .unwrap();
            blocks_by_hash.insert(block.block_hash(), block.clone());
        }

        sender_handle
            .add_share_block(main_share.clone())
            .await
            .unwrap();
        sender_handle
            .organise_header(main_share.header.clone())
            .await
            .unwrap();
        sender_handle
            .mark_block_valid(main_share.block_hash())
            .await
            .unwrap();
        sender_handle.organise_block().await.unwrap();
        blocks_by_hash.insert(main_share.block_hash(), main_share.clone());

        uncles_by_height.push(vec![sibling_a.block_hash(), sibling_b.block_hash()]);
        prev_hash = main_share.block_hash();
        prev_time = share_time;
    }

    (blocks_by_hash, prev_hash)
}

/// Build a linear confirmed chain of `heights` shares descending from `genesis`
/// with ASERT-valid `bits` and distinct nonces starting at `nonce_base`.
pub async fn populate_linear_chain(
    handle: &ChainStoreHandle,
    genesis: &ShareBlock,
    pool_difficulty: &PoolDifficulty,
    heights: u32,
    nonce_base: u32,
) -> BlockHash {
    let mut prev_hash = genesis.block_hash();
    let mut prev_time = genesis.header.time;

    for height in 1..=heights {
        let bits = pool_difficulty.calculate_target_clamped(prev_time, height - 1);
        let share_time = prev_time + 10;

        let mut share = TestShareBlockBuilder::new()
            .prev_share_blockhash(prev_hash.to_string())
            .time(share_time)
            .nonce(nonce_base + height)
            .build();
        share.header.bits = bits;

        handle.add_share_block(share.clone()).await.unwrap();
        handle.organise_header(share.header.clone()).await.unwrap();
        handle.mark_block_valid(share.block_hash()).await.unwrap();
        handle.organise_block().await.unwrap();

        prev_hash = share.block_hash();
        prev_time = share_time;
    }

    prev_hash
}

/// Summary returned by [`drive_header_sync`].
pub struct HeaderSyncRunResult {
    pub round_trips: usize,
    pub fetch_events: usize,
    pub fetched_blockhashes: HashSet<BlockHash>,
    pub completed: bool,
}

/// Production `MAX_HEADERS_IN_RESPONSE` page threshold used by `handle_share_headers`.
pub const PRODUCTION_MAX_HEADERS_IN_RESPONSE: usize = 900;

/// Drive header-sync request/response pagination between `sender_handle` and
/// `receiver_handle` starting from `initial_locator`, for at most `max_rounds`
/// round-trips.
#[allow(clippy::too_many_arguments)]
pub async fn drive_header_sync(
    peer_id: libp2p::PeerId,
    sender_handle: &ChainStoreHandle,
    receiver_handle: &ChainStoreHandle,
    validator: &SyntheticDagValidator,
    retry_tracker: &mut HeaderSyncRetryTracker,
    initial_locator: Vec<BlockHash>,
    batch_limit: usize,
    max_rounds: usize,
) -> HeaderSyncRunResult {
    let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(64);
    let (block_fetcher_handle, mut block_fetcher_rx) = create_block_fetcher_channel();

    let mut current_locator = initial_locator;
    let mut round_trips = 0usize;
    let mut fetch_events = 0usize;
    let mut fetched_blockhashes: HashSet<BlockHash> = HashSet::with_capacity(256);
    let mut completed = false;

    while round_trips < max_rounds && !completed {
        round_trips += 1;
        let headers = sender_handle
            .get_headers_for_locator(&current_locator, &BlockHash::all_zeros(), batch_limit)
            .unwrap();
        let batch = ShareHeaderBatch::from_headers_with_branches(
            headers
                .into_iter()
                .map(|header| (header, Vec::new()))
                .collect(),
        );

        if batch_limit == PRODUCTION_MAX_HEADERS_IN_RESPONSE {
            handle_share_headers(
                peer_id,
                batch,
                receiver_handle.clone(),
                swarm_tx.clone(),
                block_fetcher_handle.clone(),
                validator,
                retry_tracker,
            )
            .await
            .unwrap();
        } else {
            handle_share_headers_with_limit(
                peer_id,
                batch,
                receiver_handle.clone(),
                swarm_tx.clone(),
                block_fetcher_handle.clone(),
                validator,
                retry_tracker,
                batch_limit,
            )
            .await
            .unwrap();
        }

        while let Ok(event) = block_fetcher_rx.try_recv() {
            if let BlockFetcherEvent::FetchBlocks { blockhashes, .. } = event {
                fetch_events += 1;
                fetched_blockhashes.extend(blockhashes);
            }
        }

        match swarm_rx.try_recv() {
            Ok(SwarmSend::Request(_, Message::GetShareHeaders(next_locator, _))) => {
                current_locator = next_locator;
            }
            Ok(other) => panic!("Unexpected SwarmSend message: {other:?}"),
            Err(_) => {
                completed = true;
            }
        }
    }

    HeaderSyncRunResult {
        round_trips,
        fetch_events,
        fetched_blockhashes,
        completed,
    }
}

/// Deliver every fetched block body into `receiver_handle` and promote the
/// confirmed chain up to `heights`.
pub async fn deliver_and_promote_blocks(
    sender_handle: &ChainStoreHandle,
    receiver_handle: &ChainStoreHandle,
    blocks_by_hash: &HashMap<BlockHash, ShareBlock>,
    fetched_blockhashes: &HashSet<BlockHash>,
    heights: u32,
) {
    let mut ordered_heights = Vec::with_capacity(heights as usize);
    for height in 1..=heights {
        ordered_heights.push(sender_handle.get_confirmed_at_height(height).unwrap());
    }
    for blockhash in fetched_blockhashes {
        let block = blocks_by_hash.get(blockhash).unwrap().clone();
        receiver_handle.add_share_block(block).await.unwrap();
    }
    for blockhash in ordered_heights {
        receiver_handle.mark_block_valid(blockhash).await.unwrap();
        receiver_handle.organise_block().await.unwrap();
    }
}
