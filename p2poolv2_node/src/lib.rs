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
use p2poolv2_api::start_api_server;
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
use p2poolv2_lib::stratum::work::gbt::start_gbt;
use p2poolv2_lib::stratum::work::notify::start_notify;
use p2poolv2_lib::stratum::work::prepared_notify::PreparedNotifyParams;
use p2poolv2_lib::stratum::work::tracker::start_tracker_actor;
use p2poolv2_lib::stratum::zmq_listener::{ZmqListener, ZmqListenerTrait};
use signal::{ShutdownReason, setup_signal_handler};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, trace};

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
}

impl NodeRunner {
    /// Run the node event loop until shutdown. Returns an appropriate exit code.
    pub async fn run(self) -> ExitCode {
        let mut exit_receiver = self.exit_sender.subscribe();

        let exit_sender = self.exit_sender;
        let node_handle = self.node_handle;
        let api_shutdown_tx = self.api_shutdown_tx;

        let stop_all = async move |reason: ShutdownReason| -> ShutdownReason {
            info!("Node shutting down...");

            if let Err(e) = node_handle.shutdown().await {
                error!("Failed to shutdown node: {e}");
            }

            let _ = api_shutdown_tx.send(());
            let _ = exit_sender.send(reason);
            reason
        };

        // Check if shutdown was already requested before we started waiting
        let early_reason = *exit_receiver.borrow();
        if early_reason != ShutdownReason::None {
            stop_all(early_reason).await;
            trace!("Waiting signal handlers");
            self.sig_handle.await.unwrap();
            return if early_reason == ShutdownReason::Signal {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }

        let shutdown_reason = tokio::select! {
            _ = self.stopping_rx => {
                stop_all(ShutdownReason::Error).await
            },
            _ = exit_receiver.changed() => {
                let reason = *exit_receiver.borrow();
                stop_all(reason).await
            },
        };

        trace!("Waiting signal handlers");
        self.sig_handle.await.unwrap();

        if shutdown_reason == ShutdownReason::Signal {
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
    let exit_sender = watch::Sender::new(ShutdownReason::None);
    let sig_handle = setup_signal_handler(exit_sender.clone());

    let genesis = ShareBlock::build_genesis_for_network(config.stratum.network).unwrap();
    let store = Arc::new(Store::new(config.store.path.clone(), false).unwrap());

    let (write_tx, write_rx) = write_channel();
    let store_writer = StoreWriter::new(store.clone(), write_rx);
    let exit_sender_store = exit_sender.clone();
    let exit_receiver_store = exit_sender.subscribe();
    tokio::task::spawn_blocking(move || {
        store_writer.run();
        if *exit_receiver_store.borrow() == ShutdownReason::None {
            tracing::error!("Store writer stopped unexpectedly");
            let _ = exit_sender_store.send(ShutdownReason::Error);
        }
    });

    let store_handle = StoreHandle::new(store.clone(), write_tx);
    let chain_store_handle = ChainStoreHandle::new(store_handle, config.stratum.network);

    if let Err(e) = chain_store_handle
        .init_or_setup_genesis(genesis.clone())
        .await
    {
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

    background_tasks::start_block_body_pruning(
        chain_store_handle.clone(),
        exit_sender.clone(),
        exit_sender.subscribe(),
    );

    let stratum_config = config.stratum.clone().parse().unwrap();
    let bitcoinrpc_config = config.bitcoinrpc.clone();

    let (notify_tx, notify_rx) = mpsc::channel(NOTIFY_CHANNEL_CAPACITY);
    let tracker_handle = start_tracker_actor();

    let notify_tx_for_gbt = notify_tx.clone();
    let zmq_trigger_rx = match ZmqListener.start(&stratum_config.zmqpubhashblock) {
        Ok(rx) => rx,
        Err(e) => {
            error!("Failed to set up ZMQ publisher: {e}");
            return Err(ExitCode::FAILURE);
        }
    };

    let exit_sender_gbt = exit_sender.clone();
    let exit_receiver_gbt = exit_sender.subscribe();
    tokio::spawn(async move {
        if let Err(e) = start_gbt(
            bitcoinrpc_config,
            notify_tx_for_gbt,
            GBT_POLL_INTERVAL,
            stratum_config.network,
            zmq_trigger_rx,
        )
        .await
            && *exit_receiver_gbt.borrow() == ShutdownReason::None
        {
            tracing::error!("Failed to fetch block template. Shutting down. \n {e}");
            let _ = exit_sender_gbt.send(ShutdownReason::Error);
        }
    });

    let (template_tx, template_rx) = watch::channel(None);

    let chain_store_handle_for_notify = chain_store_handle.clone();
    let pool_difficulty_for_notify =
        PoolDifficulty::build(&chain_store_handle).expect("Failed to build pool difficulty");

    let cloned_stratum_config = stratum_config.clone();
    let payout = sharechain_pplns::Payout::new(stratum_config.network);
    let shared_pplns_window = payout.shared_pplns_window();
    let exit_sender_notify = exit_sender.clone();
    let exit_receiver_notify = exit_sender.subscribe();
    tokio::spawn(async move {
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
        if *exit_receiver_notify.borrow() == ShutdownReason::None {
            error!("Notifier stopped unexpectedly");
            let _ = exit_sender_notify.send(ShutdownReason::Error);
        }
    });

    let (emissions_tx, emissions_rx) = mpsc::channel::<Emission>(EMISSIONS_BUFFER_SIZE);
    let metrics_handle = metrics::start_metrics();

    let (node_handle, stopping_rx) = match NodeHandle::new(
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

    if let Some(hub_ipc) = config.hub_ipc.clone() {
        let genesis = ShareBlock::build_genesis_for_network(stratum_config.network)
            .map_err(|e| {
                error!("Failed to build genesis for the hub link: {e}");
                ExitCode::FAILURE
            })?
            .block_hash();
        let bitcoindrpc_client = BitcoindRpcClient::new(
            &config.bitcoinrpc.url,
            &config.bitcoinrpc.username,
            &config.bitcoinrpc.password,
        )
        .map_err(|e| {
            error!("Failed to create the bitcoind client for the hub link: {e}");
            ExitCode::FAILURE
        })?;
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
            bitcoindrpc_client,
            chain_sync,
            median_time_past,
        };
        let exit_sender_hub_ipc = exit_sender.clone();
        tokio::spawn(async move {
            if let Err(e) = hub_ipc::server::serve(&hub_ipc.listen, ctx).await {
                error!("Hub IPC stopped: {e}");
                let _ = exit_sender_hub_ipc.send(ShutdownReason::Error);
            }
        });
    }

    let api_shutdown_tx = match start_api_server(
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
        Ok((shutdown_tx, _port)) => shutdown_tx,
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

    let runner = NodeRunner {
        exit_sender,
        sig_handle,
        stopping_rx,
        node_handle,
        api_shutdown_tx,
    };

    Ok((handles, runner))
}
