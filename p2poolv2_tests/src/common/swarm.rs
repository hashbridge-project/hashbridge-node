// SPDX-FileCopyrightText: 2026 HashBridge contributors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared multi-node swarm setup and bounded peer-count polling helpers for
//! `p2poolv2_tests`.

use p2poolv2_lib::accounting::payout::sharechain_pplns::PplnsWindow;
use p2poolv2_lib::accounting::stats::metrics;
use p2poolv2_lib::config::Config;
use p2poolv2_lib::node::actor::NodeHandle;
use p2poolv2_lib::shares::chain::chain_store_handle::ChainStoreHandle;
use p2poolv2_lib::shares::share_block::ShareBlock;
use p2poolv2_lib::store::Store;
use p2poolv2_lib::store::writer::{StoreHandle, StoreWriter, write_channel};
use p2poolv2_lib::stratum::emission::Emission;
use p2poolv2_lib::stratum::work::notify::NotifyCmd;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tempfile::{TempDir, tempdir};
use tokio::sync::{mpsc, oneshot};

/// Live test node bundled with its temporary store directory and channels so
/// background tasks remain alive until shutdown.
pub struct TestSwarmNode {
    pub handle: NodeHandle,
    _temp_dir: TempDir,
    _emission_tx: mpsc::Sender<Emission>,
    _notify_rx: mpsc::Receiver<NotifyCmd>,
    _stop_rx: oneshot::Receiver<()>,
}

/// Start a test node backed by a fresh temporary RocksDB directory.
pub async fn spawn_test_node(config: Config, genesis: ShareBlock) -> TestSwarmNode {
    let temp_dir = tempdir().unwrap();
    spawn_test_node_in_dir(temp_dir, config, genesis).await
}

/// Start a test node backed by the supplied `temp_dir` (useful when inspecting
/// persisted files alongside `node_key_file` after shutdown).
pub async fn spawn_test_node_in_dir(
    temp_dir: TempDir,
    config: Config,
    genesis: ShareBlock,
) -> TestSwarmNode {
    let store = Arc::new(Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx, write_rx) = write_channel();
    let writer = StoreWriter::new(store.clone(), write_rx);
    tokio::task::spawn_blocking(move || writer.run());
    let chain = ChainStoreHandle::new(StoreHandle::new(store, write_tx), config.stratum.network);
    chain.init_or_setup_genesis(genesis).await.unwrap();

    let (emission_tx, emission_rx) = mpsc::channel::<Emission>(10);
    let (notify_tx, notify_rx) = mpsc::channel::<NotifyCmd>(10);
    let network = config.stratum.network;

    let (handle, stop_rx) = NodeHandle::new(
        config,
        chain,
        emission_rx,
        metrics::start_metrics(),
        notify_tx,
        Arc::new(RwLock::new(PplnsWindow::new(network))),
    )
    .await
    .expect("Failed to start test swarm node");

    TestSwarmNode {
        handle,
        _temp_dir: temp_dir,
        _emission_tx: emission_tx,
        _notify_rx: notify_rx,
        _stop_rx: stop_rx,
    }
}

/// Wait until `node` reports at least `min_peers` connected peers, or `timeout`
/// elapses.
pub async fn wait_for_min_peers(node: &NodeHandle, min_peers: usize, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if node.get_peers().await.unwrap().len() >= min_peers {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    node.get_peers().await.unwrap().len() >= min_peers
}

/// Wait until `left` and `right` report exact connected peer counts
/// `expected_left` and `expected_right`, or `timeout` elapses.
pub async fn wait_for_pair_peer_counts(
    left: &NodeHandle,
    expected_left: usize,
    right: &NodeHandle,
    expected_right: usize,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let left_count = left.get_peers().await.unwrap().len();
        let right_count = right.get_peers().await.unwrap().len();
        if left_count == expected_left && right_count == expected_right {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let left_count = left.get_peers().await.unwrap().len();
    let right_count = right.get_peers().await.unwrap().len();
    left_count == expected_left && right_count == expected_right
}
