// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! P2Poolv2 node library.
//!
//! Provides [`build_node`] which constructs the full node pipeline (store,
//! mining pipeline, hub link, P2P, API) and returns [`NodeHandles`] for
//! injecting extra producers (e.g. a sim emitter) plus a [`NodeRunner`] that
//! drives the event loop.

pub mod background_tasks;
pub mod preflight;
pub mod signal;

use bitcoindrpc::BitcoindRpcClient;
use p2poolv2_api::api::error::ApiError;
use p2poolv2_api::api::server::start_tracked_api_server;
use p2poolv2_lib::accounting::payout::sharechain_pplns;
use p2poolv2_lib::accounting::stats::metrics;
use p2poolv2_lib::config::Config;
use p2poolv2_lib::hub_ipc;
use p2poolv2_lib::hub_ipc::server::{ChainSyncGate, HubIpcContext, MedianTimePast};
use p2poolv2_lib::node::actor::NodeHandle;
use p2poolv2_lib::pool_difficulty::PoolDifficulty;
use p2poolv2_lib::shares::chain::chain_store_handle::ChainStoreHandle;
use p2poolv2_lib::shares::share_block::ShareBlock;
use p2poolv2_lib::shares::validation;
use p2poolv2_lib::store::Store;
use p2poolv2_lib::store::writer::{StoreHandle, StoreWriter, write_channel};
use p2poolv2_lib::stratum::emission::Emission;
use p2poolv2_lib::stratum::work::block_submit::{BlockSender, run_submitter};
use p2poolv2_lib::stratum::work::gbt::start_gbt;
use p2poolv2_lib::stratum::work::notify::start_notify;
use p2poolv2_lib::stratum::work::prepared_notify::PreparedNotifyParams;
use p2poolv2_lib::stratum::work::tracker::start_tracker_actor;
use p2poolv2_lib::stratum::zmq_listener::{ZmqListener, ZmqListenerTrait};
use signal::{ShutdownReason, setup_signal_handler};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

/// Interval in seconds to poll for new block templates since the last zmq event signal
const GBT_POLL_INTERVAL: u64 = 10;

/// Maximum number of pending shares from all hubs, waiting for the share chain
const EMISSIONS_BUFFER_SIZE: usize = 1000;

/// Notify channel capacity for pending template and tip notifications.
const NOTIFY_CHANNEL_CAPACITY: usize = 1000;

/// Handles exposed by [`build_node`] for wiring external producers (e.g. sim emitter).
pub struct NodeHandles {
    /// Sender for injecting share emissions into the node pipeline.
    pub emissions_tx: mpsc::Sender<Emission>,
    /// Watch receiver for template updates (subscribe to get new PreparedNotifyParams).
    pub template_rx: watch::Receiver<Option<Arc<PreparedNotifyParams>>>,
    /// Send a shutdown reason to trigger graceful node shutdown.
    pub shutdown_tx: watch::Sender<ShutdownReason>,
}

/// Opaque runner returned by [`build_node`]. Call [`NodeRunner::run`] to start
/// the event loop and block until shutdown.
pub struct NodeRunner {
    exit_sender: watch::Sender<ShutdownReason>,
    sig_handle: JoinHandle<()>,
    stopping_rx: tokio::sync::oneshot::Receiver<()>,
    node_handle: NodeHandle,
    api_shutdown_tx: tokio::sync::oneshot::Sender<()>,
    api: JoinHandle<Result<(), ApiError>>,
    actor: JoinHandle<()>,
    writer: thread::JoinHandle<()>,
    writer_done: oneshot::Receiver<()>,
    blocks: BlockSender,
    pruning: JoinHandle<()>,
    producers: JoinSet<Result<(), String>>,
    submitter: JoinSet<std::io::Result<()>>,
}

const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

impl NodeRunner {
    /// Supervise producers, then stop admission before draining durable work.
    pub async fn run(mut self) -> ExitCode {
        let mut exit_receiver = self.exit_sender.subscribe();
        let early = *exit_receiver.borrow_and_update();
        let mut api_stopped = false;
        let mut writer_stopped = false;
        let mut reason = if early != ShutdownReason::None {
            early
        } else {
            tokio::select! {
                _ = self.stopping_rx => ShutdownReason::Error,
                _ = exit_receiver.changed() => *exit_receiver.borrow(),
                result = self.producers.join_next() => {
                    error!("Node producer stopped: {result:?}");
                    ShutdownReason::Error
                }
                result = self.submitter.join_next(), if !self.submitter.is_empty() => {
                    error!("Block submitter stopped: {result:?}");
                    ShutdownReason::Error
                }
                _ = &mut self.writer_done => {
                    writer_stopped = true;
                    error!("Store writer stopped unexpectedly");
                    ShutdownReason::Error
                }
                result = &mut self.api => {
                    api_stopped = true;
                    error!("API server stopped: {result:?}");
                    ShutdownReason::Error
                }
            }
        };

        info!("Node shutting down");
        self.exit_sender.send_replace(reason);
        self.producers.shutdown().await;
        self.pruning.abort();
        let _ = self.pruning.await;
        drop(self.blocks);
        match tokio::time::timeout(DRAIN_TIMEOUT, self.submitter.join_next()).await {
            Ok(None | Some(Ok(Ok(())))) => {}
            Ok(result) => {
                error!("Block submitter failed during drain: {result:?}");
                reason = ShutdownReason::Error;
            }
            Err(_) => {
                warn!("Block drain timed out, retained spool will replay on restart");
                self.submitter.shutdown().await;
            }
        }

        if !matches!(
            tokio::time::timeout(DRAIN_TIMEOUT, self.node_handle.shutdown()).await,
            Ok(Ok(()))
        ) {
            error!("Node shutdown failed or timed out");
            reason = ShutdownReason::Error;
            self.actor.abort();
        }
        if self.actor.await.is_err() {
            reason = ShutdownReason::Error;
        }

        // The API holds a StoreHandle. Release it before waiting for the
        // writer to observe the last sender closing and drain its queue.
        let _ = self.api_shutdown_tx.send(());
        if !api_stopped
            && !matches!(
                tokio::time::timeout(DRAIN_TIMEOUT, &mut self.api).await,
                Ok(Ok(Ok(())))
            )
        {
            error!("API shutdown failed or timed out");
            self.api.abort();
            reason = ShutdownReason::Error;
        }
        let drained = writer_stopped
            || tokio::time::timeout(DRAIN_TIMEOUT, self.writer_done)
                .await
                .is_ok();
        if !drained || self.writer.join().is_err() {
            error!("Store writer failed or timed out during drain");
            reason = ShutdownReason::Error;
        }
        if self.sig_handle.await.is_err() {
            reason = ShutdownReason::Error;
        }
        if reason == ShutdownReason::Signal {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}

/// Build the full node pipeline and return handles + a runner.
///
/// The caller can wire extra producers (e.g. a sim emitter) into
/// `NodeHandles::emissions_tx` and `NodeHandles::template_rx` before
/// calling `NodeRunner::run()`.
pub async fn build_node(config: Config) -> Result<(NodeHandles, NodeRunner), ExitCode> {
    let stratum_config = config.validate().map_err(|error| {
        error!("Invalid node configuration: {error}");
        ExitCode::FAILURE
    })?;
    let exit_sender = watch::Sender::new(ShutdownReason::None);
    let sig_handle = setup_signal_handler(exit_sender.clone());

    let genesis =
        ShareBlock::build_genesis_for_network(config.stratum.network).map_err(|error| {
            error!("Invalid network genesis: {error}");
            ExitCode::FAILURE
        })?;
    let genesis_hash = genesis.block_hash();
    let store = Arc::new(
        Store::new(config.store.path.clone(), false).map_err(|error| {
            error!("Cannot open store at {}: {error}", config.store.path);
            ExitCode::FAILURE
        })?,
    );

    let (write_tx, write_rx) = write_channel();
    let store_writer = StoreWriter::new(store.clone(), write_rx);
    let (writer_finished, writer_done) = oneshot::channel();
    let writer = thread::Builder::new()
        .name("store-writer".into())
        .spawn(move || {
            store_writer.run();
            let _ = writer_finished.send(());
        })
        .map_err(|error| {
            error!("Cannot start store writer: {error}");
            ExitCode::FAILURE
        })?;

    let store_handle = StoreHandle::new(store.clone(), write_tx);
    let chain_store_handle = ChainStoreHandle::new(store_handle, config.stratum.network);

    if let Err(e) = chain_store_handle.init_or_setup_genesis(genesis).await {
        error!("Failed to initialise chain at {}: {e}", config.store.path);
        return Err(ExitCode::FAILURE);
    }

    let Ok(tip) = chain_store_handle.get_chain_tip() else {
        error!("No chain tip found. Exiting.");
        return Err(ExitCode::FAILURE);
    };
    let Ok(Some(height)) = chain_store_handle.get_tip_height() else {
        error!("No chain tip found. Exiting.");
        return Err(ExitCode::FAILURE);
    };
    info!("Latest tip {} at height {}", tip, height);

    if let Err(error) = preflight::wait_for_bitcoin_node_synced(
        &config.bitcoinrpc,
        Duration::from_secs(300),
        exit_sender.subscribe(),
    )
    .await
    {
        match error {
            preflight::PreflightError::ShutdownRequested => {
                info!("Shutdown requested while waiting for Bitcoin node to sync, exiting.");
                return Err(ExitCode::SUCCESS);
            }
            _ => {
                error!("Failed to verify Bitcoin node is ready: {error}");
                return Err(ExitCode::FAILURE);
            }
        }
    }

    let mut producers = JoinSet::new();
    let mut submitter = JoinSet::new();
    let bitcoinrpc_config = config.bitcoinrpc.clone();

    let (notify_tx, notify_rx) = mpsc::channel(NOTIFY_CHANNEL_CAPACITY);
    let tracker_handle = start_tracker_actor();

    let notify_tx_for_gbt = notify_tx.clone();
    let zmq_trigger_rx = match ZmqListener.start(&stratum_config.zmqpubhashblock) {
        Ok(rx) => rx,
        Err(e) => {
            warn!("Failed to set up ZMQ publisher, using polling: {e}");
            mpsc::channel(1).1
        }
    };

    producers.spawn(async move {
        start_gbt(
            bitcoinrpc_config,
            notify_tx_for_gbt,
            GBT_POLL_INTERVAL,
            stratum_config.network,
            zmq_trigger_rx,
        )
        .await
        .map_err(|error| error.to_string())
    });

    let (template_tx, template_rx) = watch::channel(None);

    let chain_store_handle_for_notify = chain_store_handle.clone();
    let pool_difficulty_for_notify =
        PoolDifficulty::build(&chain_store_handle).map_err(|error| {
            error!("Failed to build pool difficulty: {error}");
            ExitCode::FAILURE
        })?;

    let cloned_stratum_config = stratum_config.clone();
    let payout = sharechain_pplns::Payout::new(stratum_config.network);
    let shared_pplns_window = payout.shared_pplns_window();
    producers.spawn(async move {
        info!("Starting the work notifier...");
        start_notify(
            notify_rx,
            template_tx,
            chain_store_handle_for_notify,
            &cloned_stratum_config,
            Box::new(payout),
            pool_difficulty_for_notify,
        )
        .await;
        Err("Work notifier stopped".into())
    });

    let (emissions_tx, emissions_rx) = mpsc::channel::<Emission>(EMISSIONS_BUFFER_SIZE);
    let metrics_handle = metrics::start_metrics();

    let (node_handle, stopping_rx, actor) = match NodeHandle::new_tracked(
        config.clone(),
        chain_store_handle.clone(),
        emissions_rx,
        metrics_handle.clone(),
        notify_tx,
        shared_pplns_window,
    )
    .await
    {
        Ok(result) => result,
        Err(e) => {
            error!("Failed to start node: {e}");
            return Err(ExitCode::FAILURE);
        }
    };

    info!("Node started");

    // Replay even if the operator disabled the hub listener after a crash.
    let bitcoindrpc_client = BitcoindRpcClient::new(
        &config.bitcoinrpc.url,
        &config.bitcoinrpc.username,
        &config.bitcoinrpc.password,
    )
    .map_err(|e| {
        error!("Failed to create the bitcoind client for the hub link: {e}");
        ExitCode::FAILURE
    })?;
    let (blocks, receiver) = BlockSender::channel();
    let spool = Path::new(&config.store.path).join("block_spool");
    submitter.spawn(run_submitter(spool, bitcoindrpc_client, receiver));
    if let Some(hub_ipc) = config.hub_ipc.clone() {
        let genesis = genesis_hash;
        if !hub_ipc.wait_for_chain_sync {
            info!("Hub IPC does not wait for share chain sync: hubs get work at once");
        }
        let chain_store_for_hub_ipc = chain_store_handle.clone();
        let chain_sync = ChainSyncGate::new(hub_ipc.wait_for_chain_sync, move || {
            chain_store_for_hub_ipc.is_current()
        });
        let chain_store_for_median = chain_store_handle.clone();
        let median_time_past: MedianTimePast = Arc::new(move |parent| {
            validation::median_time_past(&chain_store_for_median, *parent)
                .inspect_err(|error| debug!("No median time past for the hub's work: {error}"))
                .ok()
        });
        let health = chain_store_handle.clone();
        let ctx = HubIpcContext {
            stalled: Arc::new(move || health.unresolvable_heavier_fork()),
            token: hub_ipc.token,
            network: stratum_config.network,
            genesis,
            version_mask: stratum_config.version_mask,
            tracker: tracker_handle.clone(),
            template_rx: template_rx.clone(),
            emissions_tx: emissions_tx.clone(),
            jobs: Default::default(),
            blocks: blocks.clone(),
            chain_sync,
            median_time_past,
        };
        producers.spawn(async move {
            hub_ipc::server::serve(&hub_ipc.listen, ctx)
                .await
                .map_err(|error| format!("Hub IPC stopped: {error}"))
        });
    }

    let (api_shutdown_tx, _port, api) = match start_tracked_api_server(
        config.api.clone(),
        chain_store_handle.clone(),
        metrics_handle.clone(),
        tracker_handle,
        node_handle.clone(),
        stratum_config.network,
        stratum_config.pool_signature,
    )
    .await
    {
        Ok(result) => result,
        Err(e) => {
            error!("Error starting API server: {e}");
            return Err(ExitCode::FAILURE);
        }
    };
    info!(
        "API server started on host {} port {}",
        config.api.hostname, config.api.port
    );

    let handles = NodeHandles {
        emissions_tx,
        template_rx,
        shutdown_tx: exit_sender.clone(),
    };

    let pruning = background_tasks::start_block_body_pruning(
        chain_store_handle,
        exit_sender.clone(),
        exit_sender.subscribe(),
    );
    let runner = NodeRunner {
        blocks,
        writer_done,
        api,
        actor,
        writer,
        pruning,
        producers,
        submitter,
        exit_sender,
        sig_handle,
        stopping_rx,
        node_handle,
        api_shutdown_tx,
    };

    Ok((handles, runner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p2poolv2_lib::config::HubIpcConfig;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::body_partial_json};

    #[tokio::test]
    async fn shutdown_drains_writer_and_releases_store() {
        let server = MockServer::start().await;
        Mock::given(body_partial_json(
            serde_json::json!({"method": "getblockchaininfo"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "result": { "initialblockdownload": false }, "error": null
        })))
        .mount(&server)
        .await;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("chain").to_str().unwrap().to_owned();
        let mut config = Config::load("../config.sample.toml")
            .unwrap()
            .with_bitcoinrpc_url(server.uri())
            .with_store_path(path.clone())
            .with_listen_address("/ip4/127.0.0.1/tcp/0".into())
            .with_api_hostname("localhost".into())
            .with_api_port(0);
        config.network.node_key_file = None;
        config.hub_ipc = Some(HubIpcConfig {
            listen: "tcp://127.0.0.1:0".into(),
            token: "test".into(),
            wait_for_chain_sync: false,
        });
        let (handles, runner) = build_node(config).await.unwrap();
        handles.shutdown_tx.send_replace(ShutdownReason::Signal);
        assert_eq!(runner.run().await, ExitCode::SUCCESS);
        assert!(Store::new(path, false).is_ok());
    }
}
