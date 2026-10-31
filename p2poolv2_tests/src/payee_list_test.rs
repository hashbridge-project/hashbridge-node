// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A share carrying a payee list (TDR 05), end to end through the real store:
//! it passes the admission checks, is stored and confirmed with its list, and
//! the PPLNS window reads the list back and splits the share's weight by it.

use bitcoin::{Address, ScriptBuf};
use p2poolv2_lib::accounting::payout::sharechain_pplns::PplnsWindow;
use p2poolv2_lib::pool_difficulty::PoolDifficulty;
use p2poolv2_lib::shares::payee::Payee;
use p2poolv2_lib::shares::validation::{DefaultShareValidator, ShareValidator};
use p2poolv2_lib::test_utils::{
    PUBKEY_2G, TestShareBlockBuilder, confirm_test_block, genesis_for_tests,
    setup_test_chain_store_handle,
};

#[tokio::test]
async fn test_share_with_payee_list_is_admitted_stored_and_paid_by_the_window() {
    let network = bitcoin::Network::Signet;
    let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
    let genesis = genesis_for_tests();
    chain_store_handle
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();
    let payee_script = ScriptBuf::from_hex("00141111111111111111111111111111111111111111").unwrap();
    let block = TestShareBlockBuilder::new()
        .prev_share_blockhash(genesis.block_hash().to_string())
        .miner_pubkey(PUBKEY_2G)
        .time(1_700_000_001)
        .payees(vec![Payee {
            script: payee_script.clone(),
            part: 1 << 31,
        }])
        .build();
    let validator = DefaultShareValidator::new(PoolDifficulty::new(
        genesis.header.bits,
        genesis.header.time,
        0,
    ));

    validator
        .validate_coinbase_proof(&block.header, &block.template_merkle_branches)
        .unwrap();
    validator.validate_body_matches_header(&block).unwrap();
    confirm_test_block(&chain_store_handle, &block).await;

    assert!(chain_store_handle.is_block_confirmed(&block.block_hash()));
    assert_eq!(
        chain_store_handle.get_share(&block.block_hash()),
        Some(block.clone())
    );

    let mut window = PplnsWindow::new(network);
    window.update(&chain_store_handle).unwrap();
    let weights = window
        .get_distribution_from_start_hash(block.block_hash(), &chain_store_handle)
        .unwrap();

    let payee = Address::from_script(&payee_script, network).unwrap();
    let block_miner = &block.header.miner_bitcoin_address;
    let share_weight = weights.weights[&payee] + weights.weights[block_miner];
    assert_eq!(
        weights.weights.len(),
        3,
        "genesis miner, block miner, payee"
    );
    assert_eq!(weights.weights[&payee], share_weight / 2);
    assert!(weights.fallbacks.contains(block_miner));
    assert!(!weights.fallbacks.contains(&payee));
    assert_eq!(
        weights.contributions[&payee][block_miner],
        weights.weights[&payee]
    );
}
