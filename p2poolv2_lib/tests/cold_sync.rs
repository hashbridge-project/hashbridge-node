// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cold-start a real store across the body fetch and validation boundaries.

#![cfg(feature = "sim")]

use bitcoin::Network;
use p2poolv2_lib::accounting::payout::sharechain_pplns::pplns_window::{
    PAYOUT_DEPTH, PRUNE_DEPTH, PplnsWindow,
};
use p2poolv2_lib::store::dag_store::MAX_UNCLES_DEPTH;
use p2poolv2_lib::store::prune_blocks::prune_height_for_tip;
use p2poolv2_lib::test_utils::{cold_sync_test_chain, setup_test_chain_store_handle};
use std::sync::RwLock;

#[tokio::test]
async fn fetched_bodies_cover_the_first_full_tier_payout_on_cold_sync() {
    let (store, _directory) = setup_test_chain_store_handle(true).await;
    let tip = PRUNE_DEPTH as u32 + 17;
    let blocks = cold_sync_test_chain(&store, tip).await;
    let floor = prune_height_for_tip(tip) as usize;
    assert!(!store.share_block_exists(&blocks[floor - 1].block_hash()));
    assert!(store.share_block_exists(&blocks[floor].block_hash()));
    let parent = tip - PAYOUT_DEPTH as u32 - u32::from(MAX_UNCLES_DEPTH);
    assert_eq!(store.get_tip_height().unwrap(), Some(parent));
    let mut window = PplnsWindow::new(Network::Signet);
    assert!(window.update(&store).unwrap());
    let outputs = PplnsWindow::measure_distribution(
        &RwLock::new(window),
        &store,
        blocks[parent as usize].block_hash(),
        100_000,
    );
    assert!(outputs > 0);
    store
        .mark_block_valid(blocks[parent as usize + 1].block_hash())
        .await
        .unwrap();
    assert_eq!(store.organise_block().await.unwrap(), Some(parent + 1));
}
