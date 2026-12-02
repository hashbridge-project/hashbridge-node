// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use p2poolv2_lib::accounting::payout::sharechain_pplns::PplnsWindow;
use p2poolv2_lib::accounting::stats::metrics;
use p2poolv2_lib::shares::chain::chain_store_handle::ChainStoreHandle;
use p2poolv2_lib::store::Store;
use p2poolv2_lib::store::writer::{StoreHandle, StoreWriter, write_channel};
use p2poolv2_lib::stratum::emission::Emission;
use p2poolv2_lib::stratum::work::notify::NotifyCmd;
use p2poolv2_lib::{node::actor::NodeHandle, shares::share_block::ShareBlock};
use std::sync::{Arc, RwLock};

use std::time::Duration;
use tempfile::tempdir;

use crate::common;

#[test_log::test(tokio::test)]
async fn test_three_nodes_connectivity() {
    // Create three different configurations as strings

    let config1 = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/7884".to_string())
        .with_store_path("test_chain_1.db".to_string());
    let config2 = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/7885".to_string())
        .with_store_path("test_chain_2.db".to_string())
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/7884".to_string()]);
    let config3 = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/7886".to_string())
        .with_store_path("test_chain_3.db".to_string())
        .with_dial_peers(vec![
            "/ip4/127.0.0.1/tcp/7884".to_string(),
            "/ip4/127.0.0.1/tcp/7885".to_string(),
        ]);

    let temp_dir1 = tempdir().unwrap();
    let temp_dir2 = tempdir().unwrap();
    let temp_dir3 = tempdir().unwrap();

    // Setup store 1 with StoreWriter and ChainStoreHandle
    let store1 =
        Arc::new(Store::new(temp_dir1.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx1, write_rx1) = write_channel();
    let store_writer1 = StoreWriter::new(store1.clone(), write_rx1);
    tokio::task::spawn_blocking(move || store_writer1.run());
    let store_handle1 = StoreHandle::new(store1, write_tx1);
    let chain_store_handle1 = ChainStoreHandle::new(store_handle1, config1.stratum.network);
    chain_store_handle1
        .init_or_setup_genesis(
            ShareBlock::build_genesis_for_network(config1.stratum.network).unwrap(),
        )
        .await
        .unwrap();

    // Setup store 2 with StoreWriter and ChainStoreHandle
    let store2 =
        Arc::new(Store::new(temp_dir2.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx2, write_rx2) = write_channel();
    let store_writer2 = StoreWriter::new(store2.clone(), write_rx2);
    tokio::task::spawn_blocking(move || store_writer2.run());
    let store_handle2 = StoreHandle::new(store2, write_tx2);
    let chain_store_handle2 = ChainStoreHandle::new(store_handle2, config2.stratum.network);
    chain_store_handle2
        .init_or_setup_genesis(
            ShareBlock::build_genesis_for_network(config2.stratum.network).unwrap(),
        )
        .await
        .unwrap();

    // Setup store 3 with StoreWriter and ChainStoreHandle
    let store3 =
        Arc::new(Store::new(temp_dir3.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx3, write_rx3) = write_channel();
    let store_writer3 = StoreWriter::new(store3.clone(), write_rx3);
    tokio::task::spawn_blocking(move || store_writer3.run());
    let store_handle3 = StoreHandle::new(store3, write_tx3);
    let chain_store_handle3 = ChainStoreHandle::new(store_handle3, config3.stratum.network);
    chain_store_handle3
        .init_or_setup_genesis(
            ShareBlock::build_genesis_for_network(config3.stratum.network).unwrap(),
        )
        .await
        .unwrap();

    let (_shares_tx_1, shares_rx_1) = tokio::sync::mpsc::channel::<Emission>(10);
    let (_shares_tx_2, shares_rx_2) = tokio::sync::mpsc::channel::<Emission>(10);
    let (_shares_tx_3, shares_rx_3) = tokio::sync::mpsc::channel::<Emission>(10);

    let metrics1 = metrics::start_metrics();
    let metrics2 = metrics::start_metrics();
    let metrics3 = metrics::start_metrics();

    // Start three nodes
    let (notify_tx1, _notify_rx1) = tokio::sync::mpsc::channel::<NotifyCmd>(10);
    let (node1_handle, _stop_rx1) = NodeHandle::new(
        config1,
        chain_store_handle1,
        shares_rx_1,
        metrics1,
        notify_tx1,
        Arc::new(RwLock::new(PplnsWindow::new(bitcoin::Network::Signet))),
    )
    .await
    .expect("Failed to create node 1");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (notify_tx2, _notify_rx2) = tokio::sync::mpsc::channel::<NotifyCmd>(10);
    let (node2_handle, _stop_rx2) = NodeHandle::new(
        config2,
        chain_store_handle2,
        shares_rx_2,
        metrics2,
        notify_tx2,
        Arc::new(RwLock::new(PplnsWindow::new(bitcoin::Network::Signet))),
    )
    .await
    .expect("Failed to create node 2");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (notify_tx3, _notify_rx3) = tokio::sync::mpsc::channel::<NotifyCmd>(10);
    let (node3_handle, _stop_rx3) = NodeHandle::new(
        config3,
        chain_store_handle3,
        shares_rx_3,
        metrics3,
        notify_tx3,
        Arc::new(RwLock::new(PplnsWindow::new(bitcoin::Network::Signet))),
    )
    .await
    .expect("Failed to create node 3");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Get peer lists from each node
    let peers1 = node1_handle
        .get_peers()
        .await
        .expect("Failed to get peers from node 1");
    let peers2 = node2_handle
        .get_peers()
        .await
        .expect("Failed to get peers from node 2");
    let peers3 = node3_handle
        .get_peers()
        .await
        .expect("Failed to get peers from node 3");

    // Assert that each node has exactly two peers
    assert_eq!(peers1.len(), 2, "Node 1 should have 2 peers");
    assert_eq!(peers2.len(), 2, "Node 2 should have 2 peers");
    assert_eq!(peers3.len(), 2, "Node 3 should have 2 peers");

    // Clean up
    node1_handle
        .shutdown()
        .await
        .expect("Failed to shutdown node 1");
    node2_handle
        .shutdown()
        .await
        .expect("Failed to shutdown node 2");
    node3_handle
        .shutdown()
        .await
        .expect("Failed to shutdown node 3");
}

/// Load share blocks from the share_sync fixture file.
///
/// Returns a vector of ShareBlock ordered by chain height (genesis first).
#[cfg(not(feature = "sim"))]
fn load_share_sync_blocks() -> Vec<ShareBlock> {
    let json_string = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("test_data/share_sync/share_blocks.json"),
    )
    .expect("Failed to read share_blocks fixture");
    serde_json::from_str(&json_string).expect("Failed to parse share_blocks fixture")
}

/// Test that shares seeded on one node sync to two other nodes via p2p.
///
/// Node 1 is seeded with 5 real share headers (from store.db fixture) before
/// nodes 2 and 3 start. Nodes 2 and 3 dial into node 1 and should sync all
/// shares via the header-sync and block-fetch protocol.
///
/// Skipped under the `sim` feature as under sim the difficulties from
/// the fixtures don't work out.
#[cfg(not(feature = "sim"))]
#[test_log::test(tokio::test)]
async fn test_three_nodes_share_sync() {
    let fixture_blocks = load_share_sync_blocks();
    let share_count = (fixture_blocks.len() - 1) as u32;
    // Configure three nodes on unique ports with higher rate limit for fast sync.
    // No node sets a pool signature, while the fixture blocks carry "P2Poolv2":
    // the signature is read from each block's coinbase, so it is not consensus
    // and nodes with different signatures must still sync and confirm.
    let config1 = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6894".to_string())
        .with_store_path("test_sync_chain_1.db".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3010);
    let config2 = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6895".to_string())
        .with_store_path("test_sync_chain_2.db".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3011)
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/6894".to_string()]);
    let config3 = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6896".to_string())
        .with_store_path("test_sync_chain_3.db".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3012)
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/6894".to_string()]);

    let temp_dir1 = tempdir().unwrap();
    let temp_dir2 = tempdir().unwrap();
    let temp_dir3 = tempdir().unwrap();

    // Setup store 1 and seed with shares
    let store1 =
        Arc::new(Store::new(temp_dir1.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx1, write_rx1) = write_channel();
    let store_writer1 = StoreWriter::new(store1.clone(), write_rx1);
    tokio::task::spawn_blocking(move || store_writer1.run());
    let store_handle1 = StoreHandle::new(store1, write_tx1);
    let chain_store_handle1 = ChainStoreHandle::new(store_handle1, config1.stratum.network);

    // Load genesis from fixture and seed into store 1
    let genesis = fixture_blocks[0].clone();
    chain_store_handle1
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();

    // Seed non-genesis shares from fixture into store 1. In-zone promotion
    // requires BlockValid, so mark each validated before organising the
    // confirmed chain (mirroring validate_and_promote_block in the node).
    for share_block in &fixture_blocks[1..] {
        chain_store_handle1
            .add_share_block(share_block.clone())
            .await
            .unwrap();
        chain_store_handle1
            .organise_header(share_block.header.clone())
            .await
            .unwrap();
        chain_store_handle1
            .mark_block_valid(share_block.block_hash())
            .await
            .unwrap();
        chain_store_handle1.organise_block().await.unwrap();
    }

    // Verify node 1 has all shares
    let tip_height1 = chain_store_handle1.get_tip_height().unwrap();
    assert_eq!(
        tip_height1,
        Some(share_count),
        "Node 1 should have {share_count} shares after seeding"
    );

    // Setup store 2 with only genesis
    let store2 =
        Arc::new(Store::new(temp_dir2.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx2, write_rx2) = write_channel();
    let store_writer2 = StoreWriter::new(store2.clone(), write_rx2);
    tokio::task::spawn_blocking(move || store_writer2.run());
    let store_handle2 = StoreHandle::new(store2, write_tx2);
    let chain_store_handle2 = ChainStoreHandle::new(store_handle2, config2.stratum.network);
    chain_store_handle2
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();

    // Setup store 3 with only genesis
    let store3 =
        Arc::new(Store::new(temp_dir3.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx3, write_rx3) = write_channel();
    let store_writer3 = StoreWriter::new(store3.clone(), write_rx3);
    tokio::task::spawn_blocking(move || store_writer3.run());
    let store_handle3 = StoreHandle::new(store3, write_tx3);
    let chain_store_handle3 = ChainStoreHandle::new(store_handle3, config3.stratum.network);
    chain_store_handle3
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();

    // Clone chain store handles for polling after node creation
    let chain_store_handle1_poll = chain_store_handle1.clone();
    let chain_store_handle2_poll = chain_store_handle2.clone();
    let chain_store_handle3_poll = chain_store_handle3.clone();

    let (_shares_tx_1, shares_rx_1) = tokio::sync::mpsc::channel::<Emission>(10);
    let (_shares_tx_2, shares_rx_2) = tokio::sync::mpsc::channel::<Emission>(10);
    let (_shares_tx_3, shares_rx_3) = tokio::sync::mpsc::channel::<Emission>(10);

    let metrics1 = metrics::start_metrics();
    let metrics2 = metrics::start_metrics();
    let metrics3 = metrics::start_metrics();

    // Start node 1 (seeded with shares)
    let (notify_tx1, _notify_rx1) = tokio::sync::mpsc::channel::<NotifyCmd>(10);
    let (node1_handle, _stop_rx1) = NodeHandle::new(
        config1,
        chain_store_handle1,
        shares_rx_1,
        metrics1,
        notify_tx1,
        Arc::new(RwLock::new(PplnsWindow::new(bitcoin::Network::Signet))),
    )
    .await
    .expect("Failed to create node 1");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Start nodes 2 and 3 (they dial into node 1 and should sync)
    let (notify_tx2, _notify_rx2) = tokio::sync::mpsc::channel::<NotifyCmd>(10);
    let (node2_handle, _stop_rx2) = NodeHandle::new(
        config2,
        chain_store_handle2,
        shares_rx_2,
        metrics2,
        notify_tx2,
        Arc::new(RwLock::new(PplnsWindow::new(bitcoin::Network::Signet))),
    )
    .await
    .expect("Failed to create node 2");
    let (notify_tx3, _notify_rx3) = tokio::sync::mpsc::channel::<NotifyCmd>(10);
    let (node3_handle, _stop_rx3) = NodeHandle::new(
        config3,
        chain_store_handle3,
        shares_rx_3,
        metrics3,
        notify_tx3,
        Arc::new(RwLock::new(PplnsWindow::new(bitcoin::Network::Signet))),
    )
    .await
    .expect("Failed to create node 3");

    // Poll until both nodes reach the expected tip height
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut synced = false;
    while tokio::time::Instant::now() < deadline {
        let height2 = chain_store_handle2_poll.get_tip_height().unwrap();
        let height3 = chain_store_handle3_poll.get_tip_height().unwrap();
        if height2 == Some(share_count) && height3 == Some(share_count) {
            synced = true;
            break; // intentional: exit polling loop on success
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    assert!(
        synced,
        "Timed out waiting for sync: node2={:?}, node3={:?}",
        chain_store_handle2_poll.get_tip_height(),
        chain_store_handle3_poll.get_tip_height()
    );

    // Verify all three nodes have identical confirmed chains
    let chain1 = chain_store_handle1_poll
        .get_confirmed_headers_in_range(0, share_count)
        .expect("Failed to get confirmed headers from node 1");
    let chain2 = chain_store_handle2_poll
        .get_confirmed_headers_in_range(0, share_count)
        .expect("Failed to get confirmed headers from node 2");
    let chain3 = chain_store_handle3_poll
        .get_confirmed_headers_in_range(0, share_count)
        .expect("Failed to get confirmed headers from node 3");

    assert_eq!(
        chain1.len(),
        chain2.len(),
        "Node 1 and node 2 have different chain lengths"
    );
    assert_eq!(
        chain1.len(),
        chain3.len(),
        "Node 1 and node 3 have different chain lengths"
    );

    for index in 0..chain1.len() {
        assert_eq!(
            chain1[index].blockhash, chain2[index].blockhash,
            "Chain mismatch at index {index}: node1={}, node2={}",
            chain1[index].blockhash, chain2[index].blockhash
        );
        assert_eq!(
            chain1[index].blockhash, chain3[index].blockhash,
            "Chain mismatch at index {index}: node1={}, node3={}",
            chain1[index].blockhash, chain3[index].blockhash
        );
        assert_eq!(
            chain1[index].height, chain2[index].height,
            "Height mismatch at index {index}: node1={}, node2={}",
            chain1[index].height, chain2[index].height
        );
    }

    // Clean up
    node1_handle
        .shutdown()
        .await
        .expect("Failed to shutdown node 1");
    node2_handle
        .shutdown()
        .await
        .expect("Failed to shutdown node 2");
    node3_handle
        .shutdown()
        .await
        .expect("Failed to shutdown node 3");
}

/// Three-node PEX discovery test (A <-> B <-> C):
///
/// Node B accepts inbound connections. Node C dials B. Node A ONLY dials B
/// (`pex_enabled = true` on all three). A must discover C from B via PEX,
/// establish a direct connection to C, remain connected to C after B shuts
/// down, and persist C's reachable address atomically alongside `node_key_file`.
#[test_log::test(tokio::test)]
async fn test_three_nodes_pex_discovery_survives_hub_disconnect() {
    let temp_dir_a = tempdir().unwrap();
    let temp_dir_b = tempdir().unwrap();
    let temp_dir_c = tempdir().unwrap();
    let key_file_a = temp_dir_a.path().join("node_key");
    let peers_file_a = temp_dir_a.path().join("node_key.peers.json");

    let config_b = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/7902".to_string())
        .with_store_path("test_pex_b.db".to_string())
        .with_max_requests_per_second(100)
        .with_pex_enabled(true);
    let config_c = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/7903".to_string())
        .with_store_path("test_pex_c.db".to_string())
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/7902".to_string()])
        .with_max_requests_per_second(100)
        .with_pex_enabled(true);
    let config_a = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/7901".to_string())
        .with_store_path("test_pex_a.db".to_string())
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/7902".to_string()])
        .with_node_key_file(Some(key_file_a.to_str().unwrap().to_string()))
        .with_max_requests_per_second(100)
        .with_pex_enabled(true);

    let genesis = ShareBlock::build_genesis_for_network(config_b.stratum.network).unwrap();

    let store_b =
        Arc::new(Store::new(temp_dir_b.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx_b, write_rx_b) = write_channel();
    let writer_b = StoreWriter::new(store_b.clone(), write_rx_b);
    tokio::task::spawn_blocking(move || writer_b.run());
    let chain_b = ChainStoreHandle::new(
        StoreHandle::new(store_b, write_tx_b),
        config_b.stratum.network,
    );
    chain_b
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();

    let store_c =
        Arc::new(Store::new(temp_dir_c.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx_c, write_rx_c) = write_channel();
    let writer_c = StoreWriter::new(store_c.clone(), write_rx_c);
    tokio::task::spawn_blocking(move || writer_c.run());
    let chain_c = ChainStoreHandle::new(
        StoreHandle::new(store_c, write_tx_c),
        config_c.stratum.network,
    );
    chain_c
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();

    let store_a =
        Arc::new(Store::new(temp_dir_a.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx_a, write_rx_a) = write_channel();
    let writer_a = StoreWriter::new(store_a.clone(), write_rx_a);
    tokio::task::spawn_blocking(move || writer_a.run());
    let chain_a = ChainStoreHandle::new(
        StoreHandle::new(store_a, write_tx_a),
        config_a.stratum.network,
    );
    chain_a.init_or_setup_genesis(genesis).await.unwrap();

    let (_tx_a, rx_a) = tokio::sync::mpsc::channel::<Emission>(10);
    let (_tx_b, rx_b) = tokio::sync::mpsc::channel::<Emission>(10);
    let (_tx_c, rx_c) = tokio::sync::mpsc::channel::<Emission>(10);
    let (notify_a, _notify_rx_a) = tokio::sync::mpsc::channel::<NotifyCmd>(10);
    let (notify_b, _notify_rx_b) = tokio::sync::mpsc::channel::<NotifyCmd>(10);
    let (notify_c, _notify_rx_c) = tokio::sync::mpsc::channel::<NotifyCmd>(10);

    let (node_b, _stop_b) = NodeHandle::new(
        config_b,
        chain_b,
        rx_b,
        metrics::start_metrics(),
        notify_b,
        Arc::new(RwLock::new(PplnsWindow::new(bitcoin::Network::Signet))),
    )
    .await
    .expect("Failed to start node B");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (node_c, _stop_c) = NodeHandle::new(
        config_c,
        chain_c,
        rx_c,
        metrics::start_metrics(),
        notify_c,
        Arc::new(RwLock::new(PplnsWindow::new(bitcoin::Network::Signet))),
    )
    .await
    .expect("Failed to start node C");

    // Wait for B and C to connect and complete identify before starting A.
    let bc_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < bc_deadline {
        if !node_b.get_peers().await.unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (node_a, _stop_a) = NodeHandle::new(
        config_a,
        chain_a,
        rx_a,
        metrics::start_metrics(),
        notify_a,
        Arc::new(RwLock::new(PplnsWindow::new(bitcoin::Network::Signet))),
    )
    .await
    .expect("Failed to start node A");

    // Wait for A to discover C via PEX from B and connect directly to C.
    let pex_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut discovered_c = false;
    while tokio::time::Instant::now() < pex_deadline {
        let peers_a = node_a.get_peers().await.unwrap();
        let peers_c = node_c.get_peers().await.unwrap();
        if peers_a.len() == 2 && peers_c.len() == 2 {
            discovered_c = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        discovered_c,
        "A should discover and connect directly to C via PEX: peers_a={:?}, peers_c={:?}",
        node_a.get_peers().await.unwrap(),
        node_c.get_peers().await.unwrap()
    );

    // Shut down hub B and verify A and C remain directly connected.
    node_b.shutdown().await.expect("Failed to shutdown node B");

    let disconnect_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < disconnect_deadline {
        let peers_a = node_a.get_peers().await.unwrap();
        let peers_c = node_c.get_peers().await.unwrap();
        if peers_a.len() == 1 && peers_c.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        node_a.get_peers().await.unwrap().len(),
        1,
        "A should stay directly connected to C after B disconnects"
    );
    assert_eq!(
        node_c.get_peers().await.unwrap().len(),
        1,
        "C should stay directly connected to A after B disconnects"
    );

    node_a.shutdown().await.expect("Failed to shutdown node A");
    node_c.shutdown().await.expect("Failed to shutdown node C");

    // Verify A persisted C's reachable address atomically on shutdown.
    assert!(
        peers_file_a.exists(),
        "Expected persisted peers file at {}",
        peers_file_a.display()
    );
    let persisted_raw = std::fs::read_to_string(&peers_file_a).unwrap();
    let persisted: Vec<String> = serde_json::from_str(&persisted_raw).unwrap();
    assert!(
        persisted
            .iter()
            .any(|addr| addr.starts_with("/ip4/127.0.0.1/tcp/7903")),
        "Persisted peers file should contain C's reachable address, got: {persisted:?}"
    );
}

/// A node with no static `dial_peers` resolves `dns_seeds` via `lookup_host`
/// and connects to the discovered peer.
#[test_log::test(tokio::test)]
async fn test_dns_seed_discovery_connects_to_peer() {
    let temp_dir_seed = tempdir().unwrap();
    let temp_dir_client = tempdir().unwrap();

    let config_seed = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/7912".to_string())
        .with_store_path("test_dns_seed.db".to_string())
        .with_max_requests_per_second(100)
        .with_pex_enabled(false);
    let config_client = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/7911".to_string())
        .with_store_path("test_dns_client.db".to_string())
        .with_dial_peers(vec![])
        .with_dns_seeds(vec!["127.0.0.1:7912".to_string()])
        .with_max_requests_per_second(100)
        .with_pex_enabled(false);

    let genesis = ShareBlock::build_genesis_for_network(config_seed.stratum.network).unwrap();

    let store_seed =
        Arc::new(Store::new(temp_dir_seed.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx_seed, write_rx_seed) = write_channel();
    let writer_seed = StoreWriter::new(store_seed.clone(), write_rx_seed);
    tokio::task::spawn_blocking(move || writer_seed.run());
    let chain_seed = ChainStoreHandle::new(
        StoreHandle::new(store_seed, write_tx_seed),
        config_seed.stratum.network,
    );
    chain_seed
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();

    let store_client =
        Arc::new(Store::new(temp_dir_client.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx_client, write_rx_client) = write_channel();
    let writer_client = StoreWriter::new(store_client.clone(), write_rx_client);
    tokio::task::spawn_blocking(move || writer_client.run());
    let chain_client = ChainStoreHandle::new(
        StoreHandle::new(store_client, write_tx_client),
        config_client.stratum.network,
    );
    chain_client.init_or_setup_genesis(genesis).await.unwrap();

    let (_tx_seed, rx_seed) = tokio::sync::mpsc::channel::<Emission>(10);
    let (_tx_client, rx_client) = tokio::sync::mpsc::channel::<Emission>(10);
    let (notify_seed, _notify_rx_seed) = tokio::sync::mpsc::channel::<NotifyCmd>(10);
    let (notify_client, _notify_rx_client) = tokio::sync::mpsc::channel::<NotifyCmd>(10);

    let (node_seed, _stop_seed) = NodeHandle::new(
        config_seed,
        chain_seed,
        rx_seed,
        metrics::start_metrics(),
        notify_seed,
        Arc::new(RwLock::new(PplnsWindow::new(bitcoin::Network::Signet))),
    )
    .await
    .expect("Failed to start seed node");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (node_client, _stop_client) = NodeHandle::new(
        config_client,
        chain_client,
        rx_client,
        metrics::start_metrics(),
        notify_client,
        Arc::new(RwLock::new(PplnsWindow::new(bitcoin::Network::Signet))),
    )
    .await
    .expect("Failed to start client node");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut connected = false;
    while tokio::time::Instant::now() < deadline {
        if node_client.get_peers().await.unwrap().len() == 1
            && node_seed.get_peers().await.unwrap().len() == 1
        {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert!(
        connected,
        "Client node should connect to seed node discovered via dns_seeds"
    );

    node_client
        .shutdown()
        .await
        .expect("Failed to shutdown client node");
    node_seed
        .shutdown()
        .await
        .expect("Failed to shutdown seed node");
}
