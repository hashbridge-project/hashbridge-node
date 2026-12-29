// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::api::auth::auth_middleware;
use crate::api::endpoints;
use crate::api::error::ApiError;
use crate::api::limits::{RequestLimits, guard, store_read};
use axum::{
    Extension, Json, Router,
    extract::{FromRef, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::{delete, get, post},
};
use p2poolv2_lib::config::rules::{MAX_PAYEES, MAX_UNCLES, RULESET_VERSION};
use p2poolv2_lib::node::actor::NodeHandle;
use p2poolv2_lib::node::connection_tracker::PeerInfoResponse;
use p2poolv2_lib::stratum::work::tracker::{JobTracker, parse_coinbase};
use p2poolv2_lib::{
    accounting::stats::metrics::MetricsHandle,
    config::{ApiConfig, TrustedProxies},
    shares::chain::chain_store_handle::ChainStoreHandle,
    store::found_block::FoundBlock,
};
use serde::Deserialize;
use std::io::ErrorKind;
use std::time::Duration;
use std::{net::SocketAddr, sync::Arc};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tower_http::cors::CorsLayer;
use tracing::{info, trace, warn};

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) app_config: AppConfig,
    pub(crate) chain_store_handle: ChainStoreHandle,
    pub(crate) metrics_handle: MetricsHandle,
    pub(crate) tracker_handle: Arc<JobTracker>,
    pub(crate) node_handle: NodeHandle,
    pub(crate) auth_user: Option<String>,
    pub(crate) auth_token: Option<String>,
}

/// Stores application config values that don't change across requests
/// Used with Extension axum framework
#[derive(Clone)]
pub struct AppConfig {
    pub pool_signature_length: usize,
    pub network: bitcoin::Network,
    pub cors_allowed: bool,
}

/// Get AppConfig from AppState ref
impl FromRef<AppState> for AppConfig {
    fn from_ref(state: &AppState) -> Self {
        state.app_config.clone()
    }
}

/// Share one admission budget across public reads and authenticated operations.
fn build_router(app_state: Arc<AppState>, trusted_proxies: TrustedProxies) -> Router {
    let limits = RequestLimits::new(trusted_proxies);
    let metrics_limits = limits.clone();
    let app_config = app_state.app_config.clone();
    async fn log_req(req: Request, next: Next) -> Result<Response, StatusCode> {
        let method = req.method().clone();
        let uri = req.uri().clone();

        // GET: /test
        trace!("{}: {}", method, uri);
        let dur = std::time::Instant::now();

        let res = next.run(req).await;

        // GET: /test 200 1ms
        trace!(
            "{}: {} {} {}ms",
            method,
            uri,
            res.status(),
            dur.elapsed().as_millis()
        );

        Ok(res)
    }

    // Public read-only routes needed by Docker health checks, seed discovery,
    // and miner auditors (no peer-blocking or internal peer list exposed).
    let public_read_routes = Router::new()
        .route("/chain_info", get(endpoints::chain_info::chain_info))
        .route("/shares", get(endpoints::shares::shares))
        .route("/candidates", get(endpoints::candidates::candidates))
        .route("/share", get(endpoints::share::share))
        .route("/dag", get(endpoints::dag::dag))
        .route(
            "/share_headers",
            get(endpoints::share_headers::share_headers),
        )
        .layer(middleware::from_fn(store_read))
        .route("/health", get(health_check));

    // Admin routes are inaccessible without configured Basic credentials.
    let admin_routes = Router::new()
        .route(
            "/metrics",
            get(move |state| metrics(state, metrics_limits.shed_total()))
                .layer(middleware::from_fn(store_read)),
        )
        .route("/peers", get(peers))
        .route("/blocked_ips", get(get_blocked_ips))
        .route("/blocked_ips", post(block_ip))
        .route("/blocked_ips", delete(unblock_ip))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            auth_middleware,
        ));

    let mut router = public_read_routes
        .merge(admin_routes)
        .layer(middleware::from_fn(log_req));

    if app_config.cors_allowed {
        router = router.layer(CorsLayer::permissive())
    }

    router
        .layer(Extension(app_config))
        .layer(middleware::from_fn_with_state(limits, guard))
        .with_state(app_state)
}

/// Start the API with socket peer information for rate limiting and return
/// a shutdown channel and the actual bound port.
#[allow(clippy::too_many_arguments)] // wiring constructor: each parameter is a distinct collaborator, a params struct would only move the list
pub async fn start_api_server(
    config: ApiConfig,
    chain_store_handle: ChainStoreHandle,
    metrics_handle: MetricsHandle,
    tracker_handle: Arc<JobTracker>,
    node_handle: NodeHandle,
    network: bitcoin::Network,
    pool_signature: Option<String>,
) -> Result<(oneshot::Sender<()>, u16), std::io::Error> {
    let (shutdown, port, _task) = start_tracked_api_server(
        config,
        chain_store_handle,
        metrics_handle,
        tracker_handle,
        node_handle,
        network,
        pool_signature,
    )
    .await?;
    Ok((shutdown, port))
}

/// Start the API and return the serving task for supervised shutdown.
pub async fn start_tracked_api_server(
    config: ApiConfig,
    chain_store_handle: ChainStoreHandle,
    metrics_handle: MetricsHandle,
    tracker_handle: Arc<JobTracker>,
    node_handle: NodeHandle,
    network: bitcoin::Network,
    pool_signature: Option<String>,
) -> Result<(oneshot::Sender<()>, u16, JoinHandle<Result<(), ApiError>>), std::io::Error> {
    let app_config = AppConfig {
        pool_signature_length: pool_signature.unwrap_or_default().len(),
        network,
        cors_allowed: config.cors_allowed,
    };

    let app_state = Arc::new(AppState {
        app_config,
        chain_store_handle,
        metrics_handle,
        tracker_handle,
        node_handle,
        auth_user: config.auth_user.clone(),
        auth_token: config.auth_token.clone(),
    });

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let addr = (config.hostname.as_str(), config.port);
    let trusted_proxies = TrustedProxies::new(&config.trusted_proxies, config.trust_loopback_proxy)
        .map_err(|error| std::io::Error::new(ErrorKind::InvalidInput, error))?;
    let app = build_router(app_state, trusted_proxies);

    let listener = tokio::net::TcpListener::bind(addr).await?;

    let actual_port = listener.local_addr()?.port();
    info!(
        "API server listening on {}:{}",
        config.hostname, actual_port
    );

    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
            info!("API server shutdown signal received");
        })
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

        info!("API server stopped");
        Ok::<(), ApiError>(())
    });
    Ok((shutdown_tx, actual_port, task))
}

async fn health_check(State(state): State<Arc<AppState>>) -> (StatusCode, Json<serde_json::Value>) {
    let stalled = state.chain_store_handle.unresolvable_heavier_fork();
    let status = if stalled {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(serde_json::json!({
            "ok": !stalled,
            "reason": stalled.then_some("unresolvable_heavier_fork"),
            "ruleset_version": RULESET_VERSION,
            "max_payees": MAX_PAYEES,
            "max_uncles": MAX_UNCLES,
        })),
    )
}

/// How long `/metrics` waits for the node's P2P health snapshot. The node
/// answers from its event loop, which never blocks, so this only trips if the
/// node has stopped; the scrape then omits the P2P series rather than hang.
const P2P_HEALTH_TIMEOUT: Duration = Duration::from_secs(1);

/// Expose the per-listener saturation counter alongside pool and node metrics.
async fn metrics(State(state): State<Arc<AppState>>, shed_total: u64) -> String {
    //  Get base metrics
    let pool_metrics = state.metrics_handle.get_metrics().await;
    let mut exposition = pool_metrics.get_exposition();
    exposition.push_str(&format!(
        "# TYPE p2pool_api_requests_shed_total counter\np2pool_api_requests_shed_total {shed_total}\n"
    ));
    let payout = state.chain_store_handle.payout_metrics();
    exposition.push_str(&format!(
        "# TYPE p2pool_pplns_folded_scripts gauge\n\
        p2pool_pplns_folded_scripts {}\n\
        # TYPE p2pool_pplns_folded_weight gauge\n\
        p2pool_pplns_folded_weight {}\n\
        # TYPE p2pool_pplns_dropped_scripts gauge\n\
        p2pool_pplns_dropped_scripts {}\n\
        # TYPE p2pool_pplns_dropped_weight gauge\n\
        p2pool_pplns_dropped_weight {}\n",
        payout.folded_scripts, payout.folded_weight, payout.dropped_scripts, payout.dropped_weight
    ));
    let stalled = u8::from(state.chain_store_handle.unresolvable_heavier_fork());
    exposition.push_str(&format!("# TYPE p2pool_unresolvable_heavier_fork_total counter\np2pool_unresolvable_heavier_fork_total {stalled}\n"));

    if let Some(coinbase_distribution) = parse_coinbase::get_distribution(
        &state.tracker_handle,
        state.app_config.pool_signature_length,
        state.app_config.network,
    ) {
        exposition.push_str("# HELP coinbase_rewards_distribution Current coinbase rewards distribution between users\n");
        exposition.push_str(&coinbase_distribution);
    }

    if let Some(network_difficulty) = state.tracker_handle.get_network_difficulty() {
        exposition.push_str("# HELP network_difficulty Current bitcoin network difficulty\n");
        exposition.push_str("# TYPE network_difficulty gauge\n");
        exposition.push_str(&format!("network_difficulty {network_difficulty}\n"));
    }

    // Cumulative confirmed sharechain work at the tip. Read live from the store
    // so it is reorg- and restart-safe (it always reflects the canonical
    // confirmed chain). Pool hashrate on Grafana is rate(sharechain_work_total),
    // since chain work is measured in expected hashes.
    //
    // Only emitted while the chain is current. During sync the confirmed tip
    // advances by the whole backlog in a short wall-clock window, which would
    // make rate() report replay speed as an inflated hashrate. Suppressing the
    // sample during sync leaves a gap instead; Prometheus staleness then keeps
    // rate() from bridging the sync jump when work resumes.
    if state.chain_store_handle.is_current()
        && let Ok(total_work) = state.chain_store_handle.get_total_work()
    {
        exposition.push_str(
                "# HELP sharechain_work_total Cumulative confirmed sharechain work in expected hashes; pool hashrate is rate() of this\n",
            );
        exposition.push_str("# TYPE sharechain_work_total counter\n");
        exposition.push_str(&format!(
            "sharechain_work_total {}\n",
            work_to_f64(total_work)
        ));
    }

    // Found bitcoin blocks are read live from the store, where they are
    // recorded on confirmation. Not gated on is_current: the list is derived
    // from the share chain and timestamped with bitcoin header times, so it is
    // correct during sync and the same on every node.
    match state.chain_store_handle.get_found_blocks() {
        Ok(found_blocks) => exposition.push_str(&found_blocks_exposition(
            &found_blocks,
            state.app_config.network,
        )),
        Err(error) => warn!("Failed to read found blocks for /metrics: {error}"),
    }

    match tokio::time::timeout(P2P_HEALTH_TIMEOUT, state.node_handle.get_p2p_health()).await {
        Ok(Ok(p2p_health)) => exposition.push_str(&p2p_health.exposition()),
        Ok(Err(error)) => warn!("Failed to read P2P health for /metrics: {error}"),
        Err(_) => warn!("Timed out reading P2P health for /metrics"),
    }

    exposition
}

/// Exposition for the bitcoin blocks found by the pool.
///
/// Emits a counter of all found blocks and one gauge line per block, set to
/// its bitcoin header time and labeled with blockhash, height, miner and the
/// bitcoin network so Grafana can list the blocks and link each to the block
/// explorer for that network. The network label uses bitcoin core's names
/// (main, testnet4, signet, regtest). Entries are never deleted from the
/// store, so the counter is monotonic.
fn found_blocks_exposition(found_blocks: &[FoundBlock], network: bitcoin::Network) -> String {
    let mut output = String::with_capacity(256 + found_blocks.len() * 256);
    output.push_str(
        "# HELP bitcoin_blocks_found_total Total number of bitcoin blocks found by the pool\n",
    );
    output.push_str("# TYPE bitcoin_blocks_found_total counter\n");
    output.push_str(&format!(
        "bitcoin_blocks_found_total {}\n",
        found_blocks.len()
    ));
    output.push_str(
        "# HELP bitcoin_block_found_time_seconds Bitcoin header time of a block found by the pool, labeled with blockhash, height, miner and network\n",
    );
    output.push_str("# TYPE bitcoin_block_found_time_seconds gauge\n");
    let network_name = network.to_core_arg();
    for found_block in found_blocks {
        output.push_str(&format!(
            "bitcoin_block_found_time_seconds{{blockhash=\"{}\",height=\"{}\",miner=\"{}\",network=\"{}\"}} {}\n",
            found_block.bitcoin_blockhash,
            found_block.bitcoin_height,
            found_block.miner_bitcoin_address,
            network_name,
            found_block.bitcoin_time
        ));
    }
    output
}

/// Convert 256-bit chain work to an f64 for Prometheus exposition. Lossy in the
/// low bits but monotonic, which is all rate() needs for a hashrate.
fn work_to_f64(work: bitcoin::Work) -> f64 {
    work.to_le_bytes()
        .iter()
        .rev()
        .fold(0.0_f64, |acc, &byte| acc * 256.0 + byte as f64)
}

/// Returns enriched info for all connected peers including IP, direction,
/// and connection duration.
async fn peers(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<PeerInfoResponse>>, ApiError> {
    let peer_infos = state
        .node_handle
        .get_peer_infos()
        .await
        .map_err(|error| ApiError::ServerError(format!("Failed to get peer infos: {error}")))?;
    Ok(Json(peer_infos))
}

/// Request body for block/unblock IP endpoints.
#[derive(Deserialize)]
struct BlockIpRequest {
    ip: String,
}

/// List all blocked IPs.
async fn get_blocked_ips(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<String>>, ApiError> {
    let ips =
        state.node_handle.get_blocked_ips().await.map_err(|error| {
            ApiError::ServerError(format!("Failed to get blocked IPs: {error}"))
        })?;
    let ip_strings: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
    Ok(Json(ip_strings))
}

/// Add an IP to the runtime blocklist.
async fn block_ip(
    State(state): State<Arc<AppState>>,
    Json(body): Json<BlockIpRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ip: std::net::IpAddr = body
        .ip
        .parse()
        .map_err(|error| ApiError::BadRequest(format!("Invalid IP address: {error}")))?;
    state
        .node_handle
        .block_ip(ip)
        .await
        .map_err(|error| ApiError::ServerError(format!("Failed to block IP: {error}")))?;
    Ok(Json(serde_json::json!({"blocked": body.ip})))
}

/// Remove an IP from the runtime blocklist.
async fn unblock_ip(
    State(state): State<Arc<AppState>>,
    Json(body): Json<BlockIpRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ip: std::net::IpAddr = body
        .ip
        .parse()
        .map_err(|error| ApiError::BadRequest(format!("Invalid IP address: {error}")))?;
    state
        .node_handle
        .unblock_ip(ip)
        .await
        .map_err(|error| ApiError::ServerError(format!("Failed to unblock IP: {error}")))?;
    Ok(Json(serde_json::json!({"unblocked": body.ip})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{ConnectInfo, State};
    use base64::Engine;
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::{Amount, Network, TxOut};
    use p2poolv2_lib::accounting::stats::metrics;
    use p2poolv2_lib::shares::share_block::ShareBlock;
    use p2poolv2_lib::stratum::work::block_template::BlockTemplate;
    use p2poolv2_lib::stratum::work::coinbase::parse_address;
    use p2poolv2_lib::stratum::work::tracker::start_tracker_actor;
    use p2poolv2_lib::test_utils::{TestShareBlockBuilder, setup_test_chain_store_handle};
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;
    use std::sync::Arc;
    use tower::ServiceExt;

    const TEST_PEER: ConnectInfo<SocketAddr> =
        ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234));

    #[test]
    fn test_work_to_f64() {
        // Little-endian bytes for 256 (0x0100).
        let mut le = [0u8; 32];
        le[1] = 1;
        assert_eq!(work_to_f64(bitcoin::Work::from_le_bytes(le)), 256.0);

        // 65536 (0x010000) is larger.
        let mut le_larger = [0u8; 32];
        le_larger[2] = 1;
        let larger = bitcoin::Work::from_le_bytes(le_larger);
        assert_eq!(work_to_f64(larger), 65536.0);
        assert!(work_to_f64(larger) > work_to_f64(bitcoin::Work::from_le_bytes(le)));
    }

    /// Helper to build an AppState with the given NodeHandle for endpoint tests.
    async fn build_test_state(node_handle: NodeHandle) -> (Arc<AppState>, tempfile::TempDir) {
        let (chain_store_handle, temp_dir) = setup_test_chain_store_handle(true).await;
        let metrics_handle = metrics::start_metrics();
        let tracker_handle = start_tracker_actor();
        let state = Arc::new(AppState {
            app_config: AppConfig {
                pool_signature_length: 0,
                network: bitcoin::Network::Signet,
                cors_allowed: false,
            },
            chain_store_handle,
            metrics_handle,
            tracker_handle,
            node_handle,
            auth_user: None,
            auth_token: None,
        });
        (state, temp_dir)
    }

    #[tokio::test]
    async fn test_metrics_endpoint_includes_p2p_health() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let exposition = metrics(State(state), 7).await;
        assert!(exposition.contains(
            "# TYPE p2pool_api_requests_shed_total counter\np2pool_api_requests_shed_total 7\n"
        ));

        assert!(exposition.contains("# TYPE p2p_connected_peers gauge\np2p_connected_peers 0\n"));
        assert!(exposition.contains("p2p_connections_closed_unresponsive_total 0\n"));
    }

    #[test]
    fn test_found_blocks_exposition_lists_each_block() {
        let found_blocks = vec![FoundBlock {
            bitcoin_height: 840000,
            bitcoin_blockhash: bitcoin::BlockHash::from_str(
                "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5",
            )
            .unwrap(),
            share_blockhash: bitcoin::BlockHash::from_str(
                "00000000000000000001b4e3a8b6c1d2e3f405162738495a6b7c8d9e0f1a2b3c",
            )
            .unwrap(),
            bitcoin_time: 1713571767,
            miner_bitcoin_address: "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh".to_string(),
        }];

        let exposition = found_blocks_exposition(&found_blocks, Network::Bitcoin);

        assert!(
            exposition.contains(
                "# TYPE bitcoin_blocks_found_total counter\nbitcoin_blocks_found_total 1\n"
            )
        );
        assert!(exposition.contains("# TYPE bitcoin_block_found_time_seconds gauge\n"));
        assert!(exposition.contains(
            "bitcoin_block_found_time_seconds{blockhash=\"0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5\",height=\"840000\",miner=\"bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh\",network=\"main\"} 1713571767\n"
        ));
    }

    #[test]
    fn test_found_blocks_exposition_with_no_blocks() {
        let exposition = found_blocks_exposition(&[], Network::Testnet4);

        assert!(exposition.contains("bitcoin_blocks_found_total 0\n"));
        assert!(!exposition.contains("bitcoin_block_found_time_seconds{"));
    }

    #[tokio::test]
    async fn test_metrics_endpoint_exposes_found_blocks() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // The regtest genesis header meets its own target, so confirming
        // this share records a found bitcoin block.
        let mut share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        share.header.bitcoin_header = genesis_block(Network::Regtest).header;
        state
            .chain_store_handle
            .add_share_block_and_organise_header(share.clone())
            .await
            .unwrap();
        state
            .chain_store_handle
            .mark_block_valid(share.block_hash())
            .await
            .unwrap();
        state.chain_store_handle.organise_block().await.unwrap();

        let exposition = metrics(State(state), 0).await;

        assert!(exposition.contains("bitcoin_blocks_found_total 1\n"));
        assert!(exposition.contains(&format!(
            "bitcoin_block_found_time_seconds{{blockhash=\"{}\",height=\"{}\",miner=\"{}\",network=\"signet\"}} {}\n",
            share.header.bitcoin_header.block_hash(),
            share.header.bitcoin_height,
            share.header.miner_bitcoin_address,
            share.header.bitcoin_header.time
        )));
    }

    #[tokio::test]
    async fn test_peers_endpoint_returns_empty_list() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let response = peers(State(state)).await.unwrap();
        assert!(response.0.is_empty());
    }

    #[tokio::test]
    async fn test_peers_endpoint_returns_peer_list() {
        let (node_handle, expected_peer_ids) = NodeHandle::new_for_test_with_peer_count(3);
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let response = peers(State(state)).await.unwrap();
        let peer_responses = &response.0;

        assert_eq!(peer_responses.len(), 3);

        let returned_ids: Vec<&str> = peer_responses
            .iter()
            .map(|peer| peer.peer_id.as_str())
            .collect();
        for expected_id in &expected_peer_ids {
            assert!(
                returned_ids.contains(&expected_id.as_str()),
                "Expected peer ID {expected_id} not found in response"
            );
        }
    }

    #[tokio::test]
    async fn test_metrics_endpoint_exposes_coinbase_split() {
        let tracker_handle = start_tracker_actor();

        let metrics_handle = metrics::start_metrics();

        //  Use Signet Addresses
        let address = parse_address(
            "tb1q3udk7r26qs32ltf9nmqrjaaa7tr55qmkk30q5d",
            Network::Signet,
        )
        .unwrap();

        let donation_address = parse_address(
            "tb1q0afww6y0kgl4tyjjyv6xlttvfwdfqxvrfzz35f",
            Network::Signet,
        )
        .unwrap();

        let template = BlockTemplate {
            default_witness_commitment: Some(
                "6a24aa21a9ed0100000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
            ),
            height: 100,
            version: 0x20000000,
            previousblockhash: "0000000000000000000000000000000000000000000000000000000000000000"
                .to_string(),
            bits: "1d00ffff".to_string(),
            curtime: 1234567890,
            transactions: vec![],
            coinbasevalue: 50_0000_0000,
            coinbaseaux: HashMap::new(),
            rules: vec![],
            vbavailable: HashMap::new(),
            vbrequired: 0,
            longpollid: "".to_string(),
            target: "".to_string(),
            mintime: 0,
            mutable: vec![],
            noncerange: "".to_string(),
            sigoplimit: 0,
            sizelimit: 0,
            weightlimit: 0,
        };

        let pool_signature = b"P2Poolv2";

        // Build outputs
        let outputs = vec![
            TxOut {
                value: Amount::from_str("49 BTC").unwrap(),
                script_pubkey: address.script_pubkey(),
            },
            TxOut {
                value: Amount::from_str("1 BTC").unwrap(),
                script_pubkey: donation_address.script_pubkey(),
            },
        ];

        // Manually construct coinbase2 hex matching the new scriptSig layout:
        // [nsecs_push][pool_sig_push][sequence][outputs][locktime]
        // No commitment hash push since share_commitment is None.
        let mut coinbase2_bytes = Vec::new();
        coinbase2_bytes.push(0x08); // push 8 bytes for nsecs
        coinbase2_bytes.extend_from_slice(&[0u8; 8]); // dummy nsecs
        coinbase2_bytes.push(pool_signature.len() as u8);
        coinbase2_bytes.extend_from_slice(pool_signature);
        coinbase2_bytes.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // Sequence
        coinbase2_bytes.extend_from_slice(&bitcoin::consensus::serialize(&outputs)); // Outputs
        coinbase2_bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // LockTime

        let coinbase2_hex = hex::encode(coinbase2_bytes);

        //  Insert Job into Tracker
        let job_id = tracker_handle.get_next_job_id();
        tracker_handle.insert_job(
            Arc::new(template),
            "".to_string(),
            coinbase2_hex,
            None,
            Vec::new(),
            p2poolv2_lib::test_utils::TEST_COINBASE_NSECS,
            vec![],
            job_id,
        );

        //  Mock ChainStore
        let _genesis = ShareBlock::build_genesis_for_network(Network::Signet);
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        //  Prepare AppState
        let node_handle = NodeHandle::new_for_test();
        let state = Arc::new(AppState {
            app_config: AppConfig {
                pool_signature_length: 8,
                network: bitcoin::Network::Signet,
                cors_allowed: false,
            },
            chain_store_handle,
            metrics_handle,
            tracker_handle,
            node_handle,
            auth_user: None,
            auth_token: None,
        });

        let response_body = metrics(State(state), 0).await;

        println!("{response_body}");

        //  Verify Output
        assert!(response_body.contains(
            "coinbase_output{index=\"0\",address=\"tb1q3udk7r26qs32ltf9nmqrjaaa7tr55qmkk30q5d\"} 4900000000"
        ));
        assert!(response_body.contains(
            "coinbase_output{index=\"1\",address=\"tb1q0afww6y0kgl4tyjjyv6xlttvfwdfqxvrfzz35f\"} 100000000"
        ));
    }

    /// Build an AppState with auth credentials configured.
    async fn build_auth_test_state() -> (Arc<AppState>, tempfile::TempDir, String) {
        let (chain_store_handle, temp_dir) = setup_test_chain_store_handle(true).await;
        let metrics_handle = metrics::start_metrics();
        let tracker_handle = start_tracker_actor();
        let node_handle = NodeHandle::new_for_test();

        let username = "testuser";
        let password = "testpassword";
        let salt = "testsalt";
        let hmac = p2poolv2_lib::auth::password_to_hmac(salt, password).unwrap();
        let token = format!("{salt}${hmac}");

        let base64_credentials =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));

        let state = Arc::new(AppState {
            app_config: AppConfig {
                pool_signature_length: 0,
                network: bitcoin::Network::Signet,
                cors_allowed: false,
            },
            chain_store_handle,
            metrics_handle,
            tracker_handle,
            node_handle,
            auth_user: Some(username.to_string()),
            auth_token: Some(token),
        });
        (state, temp_dir, base64_credentials)
    }

    #[tokio::test]
    async fn test_rest_with_valid_auth_header_succeeds() {
        let (state, _temp_dir, base64_credentials) = build_auth_test_state().await;
        let app = build_router(state, TrustedProxies::default()).layer(Extension(TEST_PEER));

        let request = http::Request::builder()
            .uri("/peers")
            .header("Authorization", format!("Basic {base64_credentials}"))
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
    }

    #[tokio::test]
    async fn test_rest_without_auth_header_returns_401() {
        let (state, _temp_dir, _base64_credentials) = build_auth_test_state().await;
        let app = build_router(state, TrustedProxies::default()).layer(Extension(TEST_PEER));

        // Public health check remains accessible without credentials.
        let health_req = http::Request::builder()
            .uri("/health")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let health_res = app.clone().oneshot(health_req).await.unwrap();
        assert_eq!(health_res.status(), http::StatusCode::OK);

        // Admin routes require Basic auth.
        let request = http::Request::builder()
            .uri("/blocked_ips")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_rest_with_token_param_returns_401() {
        let (state, _temp_dir, base64_credentials) = build_auth_test_state().await;
        let app = build_router(state, TrustedProxies::default()).layer(Extension(TEST_PEER));

        // Token query param should NOT authenticate admin REST routes
        let request = http::Request::builder()
            .uri(format!("/blocked_ips?token={base64_credentials}"))
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_cors_headers_present_when_enabled() {
        let node_handle = NodeHandle::new_for_test();
        let (chain_store_handle, _temp_dir) =
            p2poolv2_lib::test_utils::setup_test_chain_store_handle(true).await;
        let metrics_handle = metrics::start_metrics();
        let tracker_handle = start_tracker_actor();

        let state = Arc::new(AppState {
            app_config: AppConfig {
                pool_signature_length: 0,
                network: bitcoin::Network::Signet,
                cors_allowed: true,
            },
            chain_store_handle,
            metrics_handle,
            tracker_handle,
            node_handle,
            auth_user: None,
            auth_token: None,
        });

        let app = build_router(state, TrustedProxies::default()).layer(Extension(TEST_PEER));

        let request = http::Request::builder()
            .uri("/health")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);

        let headers = response.headers();
        assert_eq!(
            headers.get("access-control-allow-origin"),
            Some(&"*".parse().unwrap()),
            "access-control-allow-origin header should be present"
        );
    }
}
