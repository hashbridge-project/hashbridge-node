// SPDX-FileCopyrightText: 2026 HashBridge contributors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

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
use tempfile::tempdir;
use tokio::sync::{mpsc, oneshot};

/// Validator wrapper that runs real ASERT difficulty and real `validate_uncles`
/// consensus checks while bypassing real Bitcoin PoW hashing for synthetic DAG
/// test shares.
struct SyntheticDagValidator {
    inner: DefaultShareValidator,
    pool_difficulty: PoolDifficulty,
}

impl SyntheticDagValidator {
    fn new(pool_difficulty: PoolDifficulty) -> Self {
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

async fn setup_store_pair(
    genesis: &ShareBlock,
) -> (
    tempfile::TempDir,
    tempfile::TempDir,
    ChainStoreHandle,
    ChainStoreHandle,
) {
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
async fn populate_dense_dag(
    sender_handle: &ChainStoreHandle,
    genesis: &ShareBlock,
    pool_difficulty: &PoolDifficulty,
    heights: u32,
) -> (HashMap<BlockHash, ShareBlock>, BlockHash) {
    let mut blocks_by_hash: HashMap<BlockHash, ShareBlock> =
        HashMap::with_capacity((heights as usize) * 3 + 1);
    blocks_by_hash.insert(genesis.block_hash(), genesis.clone());

    let mut uncles_by_height: Vec<Vec<BlockHash>> = Vec::with_capacity((heights + 1) as usize);
    uncles_by_height.push(Vec::new()); // height 0

    let mut prev_hash = genesis.block_hash();
    let mut prev_time = genesis.header.time;

    for height in 1..=heights {
        let bits = pool_difficulty.calculate_target_clamped(prev_time, height - 1);
        let share_time = prev_time + 10;

        // Pick unused uncles across depths 1..=3 so batch boundaries always have
        // cross-boundary depth-3 uncle references.
        let mut chosen_uncles = Vec::with_capacity(3);
        if height >= 4 {
            // Uncle from h - 3 (slot 0)
            chosen_uncles.push(uncles_by_height[(height - 3) as usize][0]);
            // Uncle from h - 1 (slot 1)
            chosen_uncles.push(uncles_by_height[(height - 1) as usize][1]);
        } else if height == 2 {
            chosen_uncles.push(uncles_by_height[1][1]);
        }

        // Two off-chain uncle siblings at this height.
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

#[tokio::test]
async fn test_multi_batch_dag_header_sync_with_depth_3_uncles_advances_confirmed_tip() {
    let genesis = ShareBlock::build_genesis_for_network(bitcoin::Network::Signet).unwrap();
    let (_sender_dir, _receiver_dir, sender_handle, receiver_handle) =
        setup_store_pair(&genesis).await;

    let pool_difficulty = PoolDifficulty::build(&sender_handle).unwrap();
    let heights = 60u32;
    let (blocks_by_hash, expected_tip_hash) =
        populate_dense_dag(&sender_handle, &genesis, &pool_difficulty, heights).await;
    assert_eq!(sender_handle.get_tip_height().unwrap(), Some(heights));

    let validator = SyntheticDagValidator::new(pool_difficulty);
    let peer_id = libp2p::PeerId::random();
    let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(64);
    let (block_fetcher_handle, mut block_fetcher_rx) = create_block_fetcher_channel();
    let mut retry_tracker = HeaderSyncRetryTracker::new();

    // Parameterized batch limit (25 headers per batch across 180 DAG shares).
    let batch_limit = 25usize;
    let mut current_locator = receiver_handle.build_locator(0).unwrap();
    let mut round_trips = 0usize;
    let mut fetched_blockhashes: HashSet<BlockHash> = HashSet::with_capacity(256);

    while round_trips < 20 {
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

        handle_share_headers_with_limit(
            peer_id,
            batch,
            receiver_handle.clone(),
            swarm_tx.clone(),
            block_fetcher_handle.clone(),
            &validator,
            &mut retry_tracker,
            batch_limit,
        )
        .await
        .unwrap();

        while let Ok(event) = block_fetcher_rx.try_recv() {
            if let BlockFetcherEvent::FetchBlocks { blockhashes, .. } = event {
                fetched_blockhashes.extend(blockhashes);
            }
        }

        match swarm_rx.try_recv() {
            Ok(SwarmSend::Request(_, Message::GetShareHeaders(next_locator, _))) => {
                current_locator = next_locator;
            }
            Ok(other) => panic!("Unexpected SwarmSend message: {other:?}"),
            Err(_) => break,
        }
    }

    // 180 shares at 25/batch completes cleanly in ~8-10 round trips with zero livelock.
    assert!(
        round_trips <= 11,
        "Expected multi-batch sync to converge cleanly, took {round_trips} round trips"
    );
    assert_eq!(
        receiver_handle.get_candidate_tip_height().unwrap(),
        Some(heights)
    );
    assert_eq!(
        receiver_handle
            .get_candidate_tip_header()
            .unwrap()
            .block_hash(),
        expected_tip_hash
    );

    // Deliver all fetched block bodies to the receiver and promote confirmed tip.
    assert!(!fetched_blockhashes.is_empty());
    let mut ordered_heights = Vec::with_capacity(heights as usize);
    for height in 1..=heights {
        ordered_heights.push(sender_handle.get_confirmed_at_height(height).unwrap());
    }
    for blockhash in &fetched_blockhashes {
        let block = blocks_by_hash.get(blockhash).unwrap().clone();
        receiver_handle.add_share_block(block).await.unwrap();
    }
    for blockhash in ordered_heights {
        receiver_handle.mark_block_valid(blockhash).await.unwrap();
        receiver_handle.organise_block().await.unwrap();
    }

    assert_eq!(receiver_handle.get_tip_height().unwrap(), Some(heights));
    assert_eq!(receiver_handle.get_chain_tip().unwrap(), expected_tip_hash);
}

#[tokio::test]
async fn test_over_max_headers_in_response_dag_sync_completes_without_livelock() {
    let genesis = ShareBlock::build_genesis_for_network(bitcoin::Network::Signet).unwrap();
    let (_sender_dir, _receiver_dir, sender_handle, receiver_handle) =
        setup_store_pair(&genesis).await;

    let pool_difficulty = PoolDifficulty::build(&sender_handle).unwrap();
    // 400 confirmed heights * 3 shares/height = 1,200 DAG headers (> MAX_HEADERS_IN_RESPONSE = 900).
    let heights = 400u32;
    let (_blocks_by_hash, expected_tip_hash) =
        populate_dense_dag(&sender_handle, &genesis, &pool_difficulty, heights).await;
    assert_eq!(sender_handle.get_tip_height().unwrap(), Some(heights));

    let validator = SyntheticDagValidator::new(pool_difficulty);
    let peer_id = libp2p::PeerId::random();
    let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(64);
    let (block_fetcher_handle, _block_fetcher_rx) = create_block_fetcher_channel();
    let mut retry_tracker = HeaderSyncRetryTracker::new();

    // Production MAX_HEADERS_IN_RESPONSE is 900.
    let production_batch_limit = 900usize;
    let mut current_locator = receiver_handle.build_locator(0).unwrap();
    let mut round_trips = 0usize;

    while round_trips < 5 {
        round_trips += 1;
        let headers = sender_handle
            .get_headers_for_locator(
                &current_locator,
                &BlockHash::all_zeros(),
                production_batch_limit,
            )
            .unwrap();
        let batch = ShareHeaderBatch::from_headers_with_branches(
            headers
                .into_iter()
                .map(|header| (header, Vec::new()))
                .collect(),
        );

        handle_share_headers(
            peer_id,
            batch,
            receiver_handle.clone(),
            swarm_tx.clone(),
            block_fetcher_handle.clone(),
            &validator,
            &mut retry_tracker,
        )
        .await
        .unwrap();

        match swarm_rx.try_recv() {
            Ok(SwarmSend::Request(_, Message::GetShareHeaders(next_locator, _))) => {
                current_locator = next_locator;
            }
            Ok(other) => panic!("Unexpected SwarmSend message: {other:?}"),
            Err(_) => break,
        }
    }

    // 1,200 headers with 900/batch must complete in exactly ceil(1200 / 900) = 2 round-trips.
    assert_eq!(
        round_trips, 2,
        "Expected 1,200-header DAG sync to complete in 2 round-trips, took {round_trips}"
    );
    assert_eq!(
        receiver_handle.get_candidate_tip_height().unwrap(),
        Some(heights)
    );
    assert_eq!(
        receiver_handle
            .get_candidate_tip_header()
            .unwrap()
            .block_hash(),
        expected_tip_hash
    );
}
