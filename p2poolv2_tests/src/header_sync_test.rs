// SPDX-FileCopyrightText: 2026 HashBridge contributors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::common::header_sync::{
    PRODUCTION_MAX_HEADERS_IN_RESPONSE, SyntheticDagValidator, deliver_and_promote_blocks,
    drive_header_sync, populate_dense_dag, populate_linear_chain, setup_store_pair,
};
use p2poolv2_lib::node::p2p_message_handlers::receivers::share_headers::HeaderSyncRetryTracker;
use p2poolv2_lib::pool_difficulty::PoolDifficulty;
use p2poolv2_lib::shares::share_block::ShareBlock;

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
    let mut retry_tracker = HeaderSyncRetryTracker::new();

    // Parameterized batch limit (25 headers per batch across 180 DAG shares).
    let initial_locator = receiver_handle.build_locator(0).unwrap();
    let result = drive_header_sync(
        peer_id,
        &sender_handle,
        &receiver_handle,
        &validator,
        &mut retry_tracker,
        initial_locator,
        25,
        20,
    )
    .await;

    assert!(result.completed);
    assert!(
        result.round_trips <= 11,
        "Expected multi-batch sync to converge cleanly, took {} round trips",
        result.round_trips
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
    assert!(!result.fetched_blockhashes.is_empty());
    deliver_and_promote_blocks(
        &sender_handle,
        &receiver_handle,
        &blocks_by_hash,
        &result.fetched_blockhashes,
        heights,
    )
    .await;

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
    let mut retry_tracker = HeaderSyncRetryTracker::new();

    let initial_locator = receiver_handle.build_locator(0).unwrap();
    let result = drive_header_sync(
        peer_id,
        &sender_handle,
        &receiver_handle,
        &validator,
        &mut retry_tracker,
        initial_locator,
        PRODUCTION_MAX_HEADERS_IN_RESPONSE,
        5,
    )
    .await;

    assert!(result.completed);
    // 1,200 headers with 900/batch must complete in exactly ceil(1200 / 900) = 2 round-trips.
    assert_eq!(
        result.round_trips, 2,
        "Expected 1,200-header DAG sync to complete in 2 round-trips, took {}",
        result.round_trips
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

#[tokio::test]
async fn test_interrupted_side_fork_catchup_resumes_via_shared_frontier_and_adopts_heavier_fork() {
    let genesis = ShareBlock::build_genesis_for_network(bitcoin::Network::Signet).unwrap();
    let (_sender_dir, _receiver_dir, sender_handle, receiver_handle) =
        setup_store_pair(&genesis).await;

    let pool_difficulty = PoolDifficulty::build(&sender_handle).unwrap();
    // Local node sits on a 30-share fork; remote peer has a heavier 45-share fork.
    // With batch_limit = 10, the remote fork needs >3 full pages before outworking local.
    let local_tip =
        populate_linear_chain(&receiver_handle, &genesis, &pool_difficulty, 30, 10_000).await;
    let remote_tip =
        populate_linear_chain(&sender_handle, &genesis, &pool_difficulty, 45, 20_000).await;
    assert_ne!(local_tip, remote_tip);

    let validator = SyntheticDagValidator::new(pool_difficulty);
    let peer_id = libp2p::PeerId::random();
    let mut retry_tracker = HeaderSyncRetryTracker::new();
    let shared_frontiers = retry_tracker.frontiers();

    // First pass: interrupt after 2 pages (heights 1..20 stored off-chain; candidate tip unchanged).
    let initial_locator = receiver_handle.build_locator(0).unwrap();
    let pass_one = drive_header_sync(
        peer_id,
        &sender_handle,
        &receiver_handle,
        &validator,
        &mut retry_tracker,
        initial_locator,
        10,
        2,
    )
    .await;
    assert!(!pass_one.completed);
    assert_eq!(
        receiver_handle.get_candidate_tip_height().unwrap(),
        Some(30)
    );
    let saved_frontier = shared_frontiers
        .get(&peer_id)
        .expect("Side-fork frontier must be recorded after interrupted pages");

    // Simulate sync-retry / inventory resume: build fresh locator from local tip
    // and prepend the tracked peer frontier (mirroring NodeActor behavior).
    let mut resume_locator = receiver_handle.build_locator(0).unwrap();
    resume_locator.insert(0, saved_frontier);

    let pass_two = drive_header_sync(
        peer_id,
        &sender_handle,
        &receiver_handle,
        &validator,
        &mut retry_tracker,
        resume_locator,
        10,
        10,
    )
    .await;

    assert!(pass_two.completed);
    assert_eq!(
        receiver_handle.get_candidate_tip_height().unwrap(),
        Some(45)
    );
    assert_eq!(
        receiver_handle
            .get_candidate_tip_header()
            .unwrap()
            .block_hash(),
        remote_tip
    );
    assert!(
        shared_frontiers.get(&peer_id).is_none(),
        "Frontier must clear once candidate tip adopts the heavier fork"
    );
}

#[tokio::test]
async fn test_restarted_side_fork_catchup_from_scratch_locator_does_not_wedge_on_known_pages() {
    let genesis = ShareBlock::build_genesis_for_network(bitcoin::Network::Signet).unwrap();
    let (_sender_dir, _receiver_dir, sender_handle, receiver_handle) =
        setup_store_pair(&genesis).await;

    let pool_difficulty = PoolDifficulty::build(&sender_handle).unwrap();
    let _local_tip =
        populate_linear_chain(&receiver_handle, &genesis, &pool_difficulty, 30, 30_000).await;
    let remote_tip =
        populate_linear_chain(&sender_handle, &genesis, &pool_difficulty, 45, 40_000).await;

    let validator = SyntheticDagValidator::new(pool_difficulty);
    let peer_id = libp2p::PeerId::random();

    // Pass 1 writes pages 1..2 (heights 1..20) into receiver's RocksDB, then stops.
    let mut pre_restart_tracker = HeaderSyncRetryTracker::new();
    let initial_locator = receiver_handle.build_locator(0).unwrap();
    let pass_one = drive_header_sync(
        peer_id,
        &sender_handle,
        &receiver_handle,
        &validator,
        &mut pre_restart_tracker,
        initial_locator,
        10,
        2,
    )
    .await;
    assert!(!pass_one.completed);
    assert_eq!(
        receiver_handle.get_candidate_tip_height().unwrap(),
        Some(30)
    );

    // Simulate full restart: brand new empty retry tracker and raw depth-0 locator
    // from local candidate tip. Pages 1 and 2 arrive all-known, yet frontier height
    // advances (10 -> 20 -> 30 -> 40 -> 45) without wedging at MAX_STALLED_FULL_BATCHES.
    let mut post_restart_tracker = HeaderSyncRetryTracker::new();
    let raw_restart_locator = receiver_handle.build_locator(0).unwrap();
    let pass_two = drive_header_sync(
        peer_id,
        &sender_handle,
        &receiver_handle,
        &validator,
        &mut post_restart_tracker,
        raw_restart_locator,
        10,
        10,
    )
    .await;

    assert!(pass_two.completed);
    assert_eq!(
        receiver_handle.get_candidate_tip_height().unwrap(),
        Some(45)
    );
    assert_eq!(
        receiver_handle
            .get_candidate_tip_header()
            .unwrap()
            .block_hash(),
        remote_tip
    );
}

#[tokio::test]
async fn test_multi_page_header_sync_throttles_intermediate_block_fetch_triggers() {
    let genesis = ShareBlock::build_genesis_for_network(bitcoin::Network::Signet).unwrap();
    let (_sender_dir, _receiver_dir, sender_handle, receiver_handle) =
        setup_store_pair(&genesis).await;

    let pool_difficulty = PoolDifficulty::build(&sender_handle).unwrap();
    // 185 linear heights with batch_limit = 10 spans 18 full advancing pages + 1 final short page.
    let heights = 185u32;
    let expected_tip =
        populate_linear_chain(&sender_handle, &genesis, &pool_difficulty, heights, 50_000).await;

    let validator = SyntheticDagValidator::new(pool_difficulty);
    let peer_id = libp2p::PeerId::random();
    let mut retry_tracker = HeaderSyncRetryTracker::new();

    let initial_locator = receiver_handle.build_locator(0).unwrap();
    let result = drive_header_sync(
        peer_id,
        &sender_handle,
        &receiver_handle,
        &validator,
        &mut retry_tracker,
        initial_locator,
        10,
        30,
    )
    .await;

    assert!(result.completed);
    assert_eq!(
        receiver_handle.get_candidate_tip_height().unwrap(),
        Some(heights)
    );
    assert_eq!(
        receiver_handle
            .get_candidate_tip_header()
            .unwrap()
            .block_hash(),
        expected_tip
    );
    // Page 1 triggers with fork point, pages 2..16 skip, page 17 triggers without fork point,
    // page 18 skips, and the final short page (page 19) always triggers: 3 total instead of 19.
    assert!(
        result.fetch_events <= 4,
        "Expected throttled block-fetch triggers across 19 pages, got {}",
        result.fetch_events
    );
    assert!(result.fetch_events >= 2);
}
