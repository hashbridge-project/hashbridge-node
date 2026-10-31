// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for receiving share blocks and organising them into the
//! candidate and confirmed chains.
//!
//! These drive the real store through its writer thread (no mocks): each block
//! is received exactly as the node receives one -- stored, organised into the
//! candidate chain, marked BlockValid (standing in for ingest validation having
//! accepted it), and then organised into the confirmed chain. Confirmation is
//! deliberately deferred in some scenarios so that several blocks are promoted
//! by a single `organise_block`.

use p2poolv2_lib::shares::chain::chain_store_handle::ChainStoreHandle;
use p2poolv2_lib::shares::share_block::ShareBlock;
use p2poolv2_lib::store::block_tx_metadata::Status;
use p2poolv2_lib::test_utils::{TestShareBlockBuilder, setup_test_chain_store_handle};

/// Base timestamp for received blocks; each block advances it.
const FIRST_BLOCK_TIME: u32 = 1_700_000_000;

/// Receive a block without organising the confirmed chain: store it, place it
/// on the candidate chain, and mark it BlockValid as ingest validation would.
async fn receive_block(chain_store_handle: &ChainStoreHandle, block: &ShareBlock) {
    chain_store_handle
        .add_share_block(block.clone())
        .await
        .unwrap();
    chain_store_handle
        .organise_header(block.header.clone())
        .await
        .unwrap();
    chain_store_handle
        .mark_block_valid(block.block_hash())
        .await
        .unwrap();
}

/// Receive a block and immediately organise the confirmed chain, as the node
/// does for a block that arrives on its own.
async fn receive_and_organise(chain_store_handle: &ChainStoreHandle, block: &ShareBlock) {
    receive_block(chain_store_handle, block).await;
    chain_store_handle.organise_block().await.unwrap();
}

/// A chain of received blocks is confirmed one height at a time.
#[tokio::test]
async fn test_linear_chain_confirms_every_received_block() {
    let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

    let genesis = TestShareBlockBuilder::new()
        .nonce(0xa0000001)
        .time(FIRST_BLOCK_TIME)
        .build();
    chain_store_handle
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();

    let mut parent = genesis;
    for index in 1..=3u32 {
        let block = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent.block_hash().to_string())
            .nonce(0xa0000001 + index)
            .time(FIRST_BLOCK_TIME + index)
            .build();
        receive_and_organise(&chain_store_handle, &block).await;

        assert_eq!(
            chain_store_handle.get_tip_height().unwrap(),
            Some(index),
            "the confirmed chain follows each received block"
        );
        assert!(chain_store_handle.is_block_confirmed(&block.block_hash()));
        parent = block;
    }
}

/// A heavier fork that grows past the confirmed tip reorgs the confirmed chain
/// onto it.
///
/// The fork has to reach beyond the confirmed tip to be promoted: candidates
/// are only scanned from one above the confirmed height, so a fork block level
/// with the tip is not on its own a promotion candidate.
#[tokio::test]
async fn test_heavier_fork_reorgs_the_confirmed_chain() {
    let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

    let genesis = TestShareBlockBuilder::new()
        .nonce(0xb0000001)
        .time(FIRST_BLOCK_TIME)
        .build();
    chain_store_handle
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();

    let first = TestShareBlockBuilder::new()
        .prev_share_blockhash(genesis.block_hash().to_string())
        .nonce(0xb0000002)
        .time(FIRST_BLOCK_TIME + 1)
        .build();
    receive_and_organise(&chain_store_handle, &first).await;
    assert!(chain_store_handle.is_block_confirmed(&first.block_hash()));

    // A sibling of `first` carrying more work, extended by a second block so
    // the fork rises above the confirmed tip.
    let fork_first = TestShareBlockBuilder::new()
        .prev_share_blockhash(genesis.block_hash().to_string())
        .work(4)
        .nonce(0xb0000003)
        .time(FIRST_BLOCK_TIME + 2)
        .build();
    let fork_second = TestShareBlockBuilder::new()
        .prev_share_blockhash(fork_first.block_hash().to_string())
        .work(4)
        .nonce(0xb0000004)
        .time(FIRST_BLOCK_TIME + 3)
        .build();
    receive_block(&chain_store_handle, &fork_first).await;
    receive_and_organise(&chain_store_handle, &fork_second).await;

    assert_eq!(chain_store_handle.get_tip_height().unwrap(), Some(2));
    assert!(
        chain_store_handle.is_block_confirmed(&fork_first.block_hash())
            && chain_store_handle.is_block_confirmed(&fork_second.block_hash()),
        "the heavier fork takes over the confirmed chain"
    );
    assert!(
        !chain_store_handle.is_block_confirmed(&first.block_hash()),
        "the replaced block leaves the confirmed chain"
    );
}

/// An invalidation that leaves nothing on the candidate chain above the
/// confirmed tip must leave the candidate top at the confirmed tip, not clear
/// it.
///
/// An absent top candidate height means "no candidate chain has ever been
/// written", the state the store is in between genesis and the first block
/// after it. Reaching it again mid-chain puts `should_extend_candidates` back
/// on its bootstrap arm, where any header at any height becomes the candidate
/// tip with no parent, contiguity or work check, and stops `organise_block`
/// from promoting anything until some header re-creates the key.
#[tokio::test]
async fn test_invalidation_emptying_candidate_chain_keeps_top_at_confirmed_tip() {
    let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

    let genesis = TestShareBlockBuilder::new()
        .nonce(0xf0000001)
        .time(FIRST_BLOCK_TIME)
        .build();
    chain_store_handle
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();

    // A confirmed block, then a candidate above it that validation rejects,
    // as the organise worker does when chain-context validation fails. It is
    // the only candidate above the tip.
    let confirmed_block = TestShareBlockBuilder::new()
        .prev_share_blockhash(genesis.block_hash().to_string())
        .nonce(0xf0000002)
        .time(FIRST_BLOCK_TIME + 1)
        .build();
    receive_and_organise(&chain_store_handle, &confirmed_block).await;
    let rejected_block = TestShareBlockBuilder::new()
        .prev_share_blockhash(confirmed_block.block_hash().to_string())
        .nonce(0xf0000003)
        .time(FIRST_BLOCK_TIME + 2)
        .build();
    chain_store_handle
        .add_share_block(rejected_block.clone())
        .await
        .unwrap();
    chain_store_handle
        .organise_header(rejected_block.header.clone())
        .await
        .unwrap();
    chain_store_handle
        .mark_invalid(rejected_block.block_hash())
        .await
        .unwrap();

    assert_eq!(chain_store_handle.get_tip_height().unwrap(), Some(1));
    assert_eq!(
        chain_store_handle
            .get_block_metadata(&rejected_block.block_hash())
            .unwrap()
            .status,
        Status::Invalid,
        "the rejected block is invalidated, emptying the candidate chain"
    );
    assert_eq!(
        chain_store_handle.get_candidate_tip_height().unwrap(),
        Some(1),
        "the candidate top falls back to the confirmed tip, it is not cleared"
    );

    // A sibling of the confirmed block, forking off genesis with no more work,
    // neither extends the candidate tip nor outweighs it.
    let stale_sibling = TestShareBlockBuilder::new()
        .prev_share_blockhash(genesis.block_hash().to_string())
        .nonce(0xf0000004)
        .time(FIRST_BLOCK_TIME + 3)
        .build();
    receive_block(&chain_store_handle, &stale_sibling).await;

    assert!(
        !chain_store_handle.is_candidate(&stale_sibling.block_hash()),
        "a fork that neither extends nor outweighs the tip must not be taken as the candidate"
    );
    assert_eq!(
        chain_store_handle.get_candidate_tip_height().unwrap(),
        Some(1),
        "the candidate tip is unchanged by a block that cannot extend it"
    );
}
