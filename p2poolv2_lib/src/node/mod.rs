// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

pub mod behaviour;
pub mod connection_tracker;
pub mod emission_worker;
pub mod node_key;
pub mod organise_worker;
pub mod p2p_health;
pub mod peer_reconnector;
pub mod pex;
pub mod request_response_handler;
pub mod request_sender;
pub mod response_worker;
pub mod validation_worker;
pub use crate::config::Config;
pub mod actor;
pub mod messages;
pub mod p2p_message_handlers;

use crate::node::messages::Message;
use crate::node::p2p_health::P2pHealth;
use crate::node::p2p_message_handlers::receivers::block_receiver::BlockReceiverHandle;
use crate::node::p2p_message_handlers::senders::build_handshake_message;
use crate::node::request_response_handler::RequestResponseHandler;
use crate::node::request_response_handler::block_fetcher::BlockFetcherHandle;
use crate::node::request_sender::RequestSender;
use crate::node::response_worker::ResponseWorkerSender;
use crate::node::validation_worker::ValidationSender;
#[cfg(test)]
#[mockall_double::double]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(not(test))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
use crate::shares::share_block::ShareBlock;
use crate::shares::validation::ShareValidator;
use behaviour::request_response::protocol_string;
use behaviour::{P2PoolBehaviour, P2PoolBehaviourEvent};
use libp2p::PeerId;
use libp2p::SwarmBuilder;
use libp2p::core::transport::Transport;
use libp2p::identify;
use libp2p::ping::Failure;
use libp2p::request_response::ResponseChannel;
use libp2p::swarm::{ConnectionId, SwarmEvent};
use libp2p::tcp::Config as TcpConfig;
use libp2p::{Multiaddr, Swarm};
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

pub struct SwarmResponseChannel<T> {
    channel: ResponseChannel<T>,
}

#[allow(dead_code)]
pub trait SwarmResponseChannelTrait<T> {
    fn new(channel: ResponseChannel<T>) -> Self;
    fn channel(&self) -> &ResponseChannel<T>;
}

impl<T> SwarmResponseChannelTrait<T> for SwarmResponseChannel<T> {
    fn new(channel: ResponseChannel<T>) -> Self {
        Self { channel }
    }
    fn channel(&self) -> &ResponseChannel<T> {
        &self.channel
    }
}

/// Capture send type for swarm p2p messages that can be sent to the swarm
#[allow(dead_code)]
#[derive(Debug)]
pub enum SwarmSend<C> {
    Request(PeerId, Message),
    Response(C, Message),
    /// Broadcast a full ShareBlock to connected peers, filtering by
    /// peer_block_knowledge. The actor records each recipient so that
    /// subsequent broadcasts of the same block are suppressed.
    BroadcastBlock(ShareBlock),
    Disconnect(PeerId),
    /// Answer an inbound `GetPeerAddresses` request using the actor's
    /// connection tracker and peer table.
    ReplyPeerAddresses(PeerId, C),
    /// Feed a `PeerAddresses` response into the actor's peer table after
    /// strict validation and scope filtering.
    LearnedPeerAddresses(PeerId, Vec<String>),
    /// Feed resolved DNS seed addresses into the actor's dynamic peer table.
    DiscoveredSeedAddresses(Vec<Multiaddr>),
    /// Feed asynchronously resolved IPs for an outbound `/dns*` connection back
    /// into the actor so it can enforce `blocked_ips` and verify `identify`
    /// `listen_addrs`.
    ResolvedOutboundDnsPeer(PeerId, ConnectionId, Vec<IpAddr>),
}

use connection_tracker::{
    ConnectionAction, ConnectionTracker, PING_FAILURE_THRESHOLD, ResolvedDnsAction,
};

/// Steady-state interval between periodic PEX queries to the same peer.
const PEX_REFRESH_INTERVAL_SECS: u64 = 180;

/// Faster PEX retry interval used while outbound peer count is below
/// `target_outbound_peers` and a peer has not yet returned empty repeatedly.
const PEX_UNDER_TARGET_INTERVAL_SECS: u64 = 5;

/// How often the actor checks for due PEX refreshes and dirty peer-table saves.
pub(crate) const PEX_TICK_INTERVAL_SECS: u64 = 5;

/// After this many consecutive PEX replies from a peer yielding zero new
/// addresses, back off that peer to the steady-state refresh interval.
const PEX_MAX_FAST_EMPTY_RETRIES: u32 = 3;

/// Maximum peers queried for PEX on a single periodic tick.
const PEX_QUERIES_PER_TICK: usize = 2;

/// Per-peer PEX query tracking state owned by `Node`.
struct PexPeerState {
    last_queried_at: Instant,
    empty_responses: u32,
    /// Monotonic count of fast-tier PEX queries sent to this peer; never reset
    /// on non-empty responses so a noisy peer trickling addresses cannot keep
    /// itself in the 5-second fast-poll tier indefinitely.
    fast_queries_sent: u32,
}

/// Close a connection after this long with no streams in use and no protocol
/// asking to keep it alive.
///
/// A backstop only. Identify exchanges every 5 minutes, which counts as
/// activity, so a healthy but quiet connection is never reaped -- the timeout
/// must stay above that interval. For the same reason it does not catch a
/// connection that negotiated but cannot carry p2pool messages (identify
/// keeps working there); closing on repeated ping failures handles that. This
/// only reaps connections where everything, identify included, has gone quiet.
const IDLE_CONNECTION_TIMEOUT_SECS: u64 = 600;

/// Node is the main struct that represents the node
struct Node {
    swarm: Swarm<P2PoolBehaviour>,
    swarm_tx: mpsc::Sender<SwarmSend<ResponseChannel<Message>>>,
    swarm_rx: mpsc::Receiver<SwarmSend<ResponseChannel<Message>>>,
    chain_store_handle: ChainStoreHandle,
    request_response_handler: RequestResponseHandler<ResponseChannel<Message>>,
    peer_reconnector: peer_reconnector::PeerReconnector,
    connection_tracker: ConnectionTracker,
    pex_enabled: bool,
    allow_private_pex: bool,
    dns_seeds: Vec<String>,
    max_known_peers: usize,
    peer_store_path: Option<PathBuf>,
    local_listen_endpoints: HashSet<(IpAddr, u16)>,
    pex_query_state: HashMap<PeerId, PexPeerState>,
    peer_save_in_flight: Arc<AtomicBool>,
    active_outbound_peers: Arc<AtomicU32>,
}

impl Node {
    #[allow(clippy::too_many_arguments)] // wiring constructor: each parameter is a distinct collaborator, a params struct would only move the list
    pub fn new(
        config: Config,
        chain_store_handle: ChainStoreHandle,
        block_fetcher_handle: BlockFetcherHandle,
        validation_tx: ValidationSender,
        block_receiver_handle: BlockReceiverHandle,
        share_validator: Arc<dyn ShareValidator + Send + Sync>,
        response_worker_tx: ResponseWorkerSender,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let id_keys = match &config.network.node_key_file {
            Some(path) => node_key::load_or_create(std::path::Path::new(path))?,
            None => {
                warn!("network.node_key_file is not set: the peer ID changes on every start");
                libp2p::identity::Keypair::generate_ed25519()
            }
        };

        let genesis_hash = ShareBlock::build_genesis_for_network(config.stratum.network)
            .map_err(|error| -> Box<dyn Error> { error })?
            .block_hash();
        let network_protocol = protocol_string(config.stratum.network, genesis_hash);

        let behavior = match P2PoolBehaviour::new(&id_keys, &config, genesis_hash) {
            Ok(behavior) => behavior,
            Err(err) => {
                error!("Failed to create P2PoolBehaviour: {}", err);
                std::process::exit(1);
            }
        };

        let dial_timeout_secs = config.network.dial_timeout_secs;

        let tcp_config = TcpConfig::default().nodelay(true);
        let noise_config = match libp2p::noise::Config::new(&id_keys) {
            Ok(cfg) => cfg.with_prologue(network_protocol.as_bytes().to_vec()),
            Err(err) => {
                error!("Failed to create Noise config: {}", err);
                return Err(Box::new(err));
            }
        };

        // DNS in front of TCP, so dial_peers can name hosts (/dns4/, /dns/).
        let tcp = libp2p::tcp::Transport::<libp2p::tcp::tokio::Tcp>::new(tcp_config);
        let transport = libp2p::dns::tokio::Transport::system(tcp)?
            .upgrade(libp2p::core::upgrade::Version::V1)
            .authenticate(noise_config)
            .multiplex(libp2p::yamux::Config::default())
            .timeout(Duration::from_secs(dial_timeout_secs))
            .boxed();

        let mut swarm = SwarmBuilder::with_existing_identity(id_keys)
            .with_tokio()
            .with_other_transport(|_| transport)?
            .with_behaviour(|_| behavior)?
            .with_swarm_config(|cfg| {
                cfg.with_idle_connection_timeout(Duration::from_secs(IDLE_CONNECTION_TIMEOUT_SECS))
            })
            .build();

        info!("Local peer id: {}", swarm.local_peer_id());
        info!("P2P protocol string: {network_protocol}");

        let mut local_listen_endpoints: HashSet<(IpAddr, u16)> = HashSet::with_capacity(4);
        if !config.network.listen_address.is_empty() {
            match config.network.listen_address.parse::<Multiaddr>() {
                Ok(addr) => {
                    if let Some((ip, port)) = pex::extract_endpoint_from_multiaddr(&addr)
                        && port != 0
                    {
                        local_listen_endpoints.insert((ip, port));
                    }
                    match swarm.listen_on(addr) {
                        Ok(_) => {
                            info!("Node listening on {}", config.network.listen_address);
                        }
                        Err(e) => {
                            error!(
                                "Failed to listen on {}: {}",
                                config.network.listen_address, e
                            );
                            return Err(format!(
                                "Failed to listen on {}: {}",
                                config.network.listen_address, e
                            )
                            .into());
                        }
                    }
                }
                Err(e) => {
                    error!(
                        "Invalid listen address {}: {}",
                        config.network.listen_address, e
                    );
                    return Err(format!(
                        "Invalid listen address {}: {}",
                        config.network.listen_address, e
                    )
                    .into());
                }
            }
        }

        for peer_addr in &config.network.dial_peers {
            match peer_addr.parse::<Multiaddr>() {
                Ok(remote) => {
                    if let Err(e) = swarm.dial(remote) {
                        debug!("Failed to dial {}: {}", peer_addr, e);
                    } else {
                        info!("Dialed {}", peer_addr);
                    }
                }
                Err(e) => debug!("Invalid multiaddr {}: {}", peer_addr, e),
            }
        }

        let (swarm_tx, swarm_rx) = mpsc::channel(100);

        let request_response_handler = RequestResponseHandler::new(
            config.network.clone(),
            chain_store_handle.clone(),
            swarm_tx.clone(),
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle,
            share_validator,
            response_worker_tx,
        );

        let mut peer_reconnector = peer_reconnector::PeerReconnector::with_limits(
            &config.network.dial_peers,
            config.network.target_outbound_peers,
            config.network.max_known_peers,
        );

        let blocked_ips: HashSet<IpAddr> = config
            .network
            .blocked_ips
            .iter()
            .filter_map(|ip_str| {
                ip_str
                    .parse::<IpAddr>()
                    .map_err(|error| {
                        warn!("Invalid blocked IP '{}' in config: {}", ip_str, error);
                    })
                    .ok()
            })
            .collect();

        if !blocked_ips.is_empty() {
            info!("Loaded {} blocked IPs from config", blocked_ips.len());
        }

        let peer_store_path = config
            .network
            .node_key_file
            .as_ref()
            .map(|path| pex::peer_store_path_for_key_file(Path::new(path)));
        let local_peer_id = *swarm.local_peer_id();
        if let Some(ref peers_path) = peer_store_path {
            let persisted = pex::load_persisted_peers(peers_path, config.network.max_known_peers);
            let mut loaded_count = 0usize;
            for address in persisted {
                let is_self_peer = pex::extract_peer_id_from_multiaddr(&address)
                    .is_some_and(|peer_id| peer_id == local_peer_id);
                let is_self_or_blocked_endpoint = pex::extract_endpoint_from_multiaddr(&address)
                    .is_some_and(|endpoint| {
                        local_listen_endpoints.contains(&endpoint)
                            || blocked_ips.contains(&endpoint.0)
                    });
                if !is_self_peer
                    && !is_self_or_blocked_endpoint
                    && peer_reconnector.add_dynamic_peer(address, true)
                {
                    loaded_count += 1;
                }
            }
            // Clear dirty flag right after reloading unchanged entries from disk.
            peer_reconnector.take_dirty();
            if loaded_count > 0 {
                info!(
                    "Loaded {loaded_count} persisted peer(s) from {}",
                    peers_path.display()
                );
            }
        }

        let allow_private_pex = pex::should_allow_private_pex(
            config.network.pex_allow_private,
            &config.network.listen_address,
            &config.network.dial_peers,
        );

        let mut node = Self {
            swarm,
            swarm_tx,
            swarm_rx,
            chain_store_handle,
            request_response_handler,
            peer_reconnector,
            connection_tracker: ConnectionTracker::new(blocked_ips),
            pex_enabled: config.network.pex_enabled,
            allow_private_pex,
            dns_seeds: config.network.dns_seeds,
            max_known_peers: config.network.max_known_peers,
            peer_store_path,
            local_listen_endpoints,
            pex_query_state: HashMap::with_capacity(16),
            peer_save_in_flight: Arc::new(AtomicBool::new(false)),
            active_outbound_peers: Arc::new(AtomicU32::new(0)),
        };

        // Dial reloaded persisted peers at startup if outbound slots remain.
        if node.peer_reconnector.dynamic_peer_count() > 0 {
            node.attempt_reconnections();
        }
        node.sync_active_outbound_count();

        Ok(node)
    }

    /// Returns a Vec of peer IDs that are currently connected to this node
    #[allow(dead_code)]
    pub fn connected_peers(&self) -> Vec<libp2p::PeerId> {
        self.swarm.connected_peers().cloned().collect()
    }

    #[allow(dead_code)]
    pub fn shutdown(&mut self) -> Result<(), Box<dyn Error>> {
        for peer_id in self.swarm.connected_peers().cloned().collect::<Vec<_>>() {
            self.swarm.disconnect_peer_id(peer_id).unwrap_or_default();
        }
        Ok(())
    }

    /// Prepare the final persisted-peers snapshot for an awaited
    /// `spawn_blocking` write during actor shutdown.
    pub(crate) fn prepare_shutdown_peer_save(&mut self) -> Option<(PathBuf, Vec<Multiaddr>)> {
        let path = self.peer_store_path.clone()?;
        let _ = self.peer_reconnector.take_dirty();
        let reachable = self.peer_reconnector.reachable_dynamic_addresses();
        Some((path, reachable))
    }

    /// Offload atomic peer persistence onto a blocking worker thread so the
    /// `NodeActor` select loop never stalls on disk fsync/rename I/O.
    fn persist_known_peers_async(&mut self) {
        let Some(path) = self.peer_store_path.clone() else {
            return;
        };
        if !self.peer_reconnector.is_dirty() {
            return;
        }
        if self
            .peer_save_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let _ = self.peer_reconnector.take_dirty();
        let reachable = self.peer_reconnector.reachable_dynamic_addresses();
        let in_flight = Arc::clone(&self.peer_save_in_flight);
        tokio::task::spawn_blocking(move || {
            match pex::save_persisted_peers(&path, &reachable) {
                Ok(()) => {
                    debug!(
                        "Persisted {} reachable peer(s) to {}",
                        reachable.len(),
                        path.display()
                    );
                }
                Err(error) => {
                    warn!("Failed to persist peers to {}: {error}", path.display());
                }
            }
            in_flight.store(false, Ordering::Release);
        });
    }

    /// Count active outbound connections (established plus pending outgoing) to
    /// avoid burst-dialing past `target_outbound_peers`.
    fn active_outbound_count(&self) -> u32 {
        let network_info = self.swarm.network_info();
        let counters = network_info.connection_counters();
        let established_outbound = counters
            .num_established_outgoing()
            .max(self.connection_tracker.connected_outbound_count());
        established_outbound.saturating_add(counters.num_pending_outgoing())
    }

    /// Update the shared outbound-peer atomic read by the DNS seed worker.
    fn sync_active_outbound_count(&self) -> u32 {
        let count = self.active_outbound_count();
        self.active_outbound_peers.store(count, Ordering::Relaxed);
        count
    }

    /// Send an outbound `GetPeerAddresses` request and register its
    /// `OutboundRequestId` so only solicited `PeerAddresses` replies are accepted.
    fn send_pex_request(&mut self, peer_id: PeerId) {
        let request_id = self
            .swarm
            .behaviour_mut()
            .request_response
            .send_request(&peer_id, Message::GetPeerAddresses);
        self.request_response_handler
            .record_outbound_pex_request(request_id, peer_id);
    }

    /// Build a bounded `Message::PeerAddresses` response for `requester_peer_id`.
    pub(crate) fn build_peer_addresses_response(&self, requester_peer_id: &PeerId) -> Message {
        if !self.pex_enabled {
            return Message::PeerAddresses(Vec::new());
        }

        let connected_reachable = self.connection_tracker.reachable_peer_addresses();
        let dynamic_reachable = self.peer_reconnector.reachable_dynamic_addresses();
        let mut candidates =
            Vec::with_capacity(connected_reachable.len() + dynamic_reachable.len());
        candidates.extend(connected_reachable);
        candidates.extend(dynamic_reachable);

        let addresses = pex::filter_addresses_for_gossip(
            &candidates,
            requester_peer_id,
            self.connection_tracker.peer_ip(requester_peer_id),
            self.connection_tracker
                .peer_reachable_endpoint(requester_peer_id),
            self.swarm.local_peer_id(),
            &self.local_listen_endpoints,
            self.connection_tracker.blocked_ips_ref(),
            self.allow_private_pex,
        );
        Message::PeerAddresses(addresses)
    }

    /// Validate, filter, and admit peer addresses received via PEX.
    pub(crate) fn handle_learned_peer_addresses(
        &mut self,
        sender_peer: PeerId,
        raw_addresses: Vec<String>,
    ) {
        if !self.pex_enabled {
            return;
        }
        let sender_ip = self.connection_tracker.peer_ip(&sender_peer);
        let local_peer_id = *self.swarm.local_peer_id();
        let accepted = pex::filter_received_peer_addresses(
            &raw_addresses,
            sender_ip,
            &local_peer_id,
            &self.local_listen_endpoints,
            self.connection_tracker.blocked_ips_ref(),
            self.allow_private_pex,
        );
        let added = self.peer_reconnector.add_dynamic_peers(accepted, false);
        if let Some(state) = self.pex_query_state.get_mut(&sender_peer)
            && added == 0
        {
            state.empty_responses = state.empty_responses.saturating_add(1);
        }
        if added > 0 {
            debug!("Learned {added} new peer address(es) via PEX from {sender_peer}");
            if self.sync_active_outbound_count() < self.peer_reconnector.target_outbound_peers() {
                self.attempt_reconnections();
            }
        }
    }

    /// Apply asynchronously resolved IPs for an outbound `/dns*` connection:
    /// disconnect immediately if any resolved IP is blocked, otherwise backfill
    /// the verified IP and re-query PEX if `identify` raced ahead of DNS lookup.
    pub(crate) fn handle_resolved_outbound_dns_peer(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        resolved_ips: Vec<IpAddr>,
    ) {
        match self
            .connection_tracker
            .record_resolved_dns_ips(&peer_id, connection_id, resolved_ips)
        {
            ResolvedDnsAction::Block(blocked_ip) => {
                warn!(
                    "Blocking outbound DNS connection {} to {} (resolved blocked IP {}), disconnecting",
                    connection_id, peer_id, blocked_ip
                );
                let _ = self.swarm.disconnect_peer_id(peer_id);
                self.pex_query_state.remove(&peer_id);
                self.request_response_handler.remove_peer(&peer_id);
                self.sync_active_outbound_count();
            }
            ResolvedDnsAction::Recorded {
                resolved_ip,
                reachable_addr,
                ip_newly_resolved,
            } => {
                if let Some(addr) = reachable_addr {
                    debug!(
                        "Recorded DNS-verified reachable listen address {addr} for peer {peer_id}"
                    );
                }
                if ip_newly_resolved
                    && self.pex_enabled
                    && self.allow_private_pex
                    && matches!(
                        pex::classify_ip(resolved_ip),
                        pex::IpScope::Private | pex::IpScope::Loopback
                    )
                    && let Some(state) = self.pex_query_state.get_mut(&peer_id)
                {
                    state.empty_responses = 0;
                    state.last_queried_at = Instant::now();
                    self.send_pex_request(peer_id);
                }
            }
            ResolvedDnsAction::Ignored => {}
        }
    }

    /// Spawn a bounded async DNS lookup when an outbound dial used `/dns`,
    /// `/dns4`, or `/dns6` so the peer's IP and `identify` `listen_addrs` can
    /// be verified against DNS rather than trusted blindly.
    fn maybe_spawn_outbound_dns_lookup(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        endpoint: &libp2p::core::ConnectedPoint,
    ) {
        if let libp2p::core::ConnectedPoint::Dialer { address, .. } = endpoint
            && let Some(dns_target) = pex::extract_dns_target_from_multiaddr(address)
        {
            self.connection_tracker
                .track_outbound_dns_connection(peer_id, connection_id);
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let swarm_tx = self.swarm_tx.clone();
                runtime.spawn(async move {
                    let resolved_ips = pex::resolve_outbound_dns_peer_ips(&dns_target).await;
                    let _ = swarm_tx
                        .send(SwarmSend::ResolvedOutboundDnsPeer(
                            peer_id,
                            connection_id,
                            resolved_ips,
                        ))
                        .await;
                });
            }
        }
    }

    /// Admit resolved DNS seed addresses into the dynamic peer table and dial
    /// immediately if outbound connections are below target.
    pub(crate) fn handle_discovered_seed_addresses(&mut self, addresses: Vec<Multiaddr>) {
        let blocked_ips = self.connection_tracker.blocked_ips_ref();
        let mut filtered = Vec::with_capacity(addresses.len());
        for address in addresses {
            let is_excluded =
                pex::extract_endpoint_from_multiaddr(&address).is_some_and(|endpoint| {
                    self.local_listen_endpoints.contains(&endpoint)
                        || blocked_ips.contains(&endpoint.0)
                });
            if !is_excluded {
                filtered.push(address);
            }
        }
        let added = self.peer_reconnector.add_dynamic_peers(filtered, false);
        if added > 0 {
            info!("Discovered {added} dynamic peer address(es) from DNS seeds");
            if self.sync_active_outbound_count() < self.peer_reconnector.target_outbound_peers() {
                self.attempt_reconnections();
            }
        }
    }

    /// Periodic PEX maintenance tick: persists dirty reachable peer state
    /// asynchronously and sends due `GetPeerAddresses` requests to connected peers.
    pub(crate) fn on_pex_tick(&mut self) {
        self.persist_known_peers_async();
        let active_outbound = self.sync_active_outbound_count();
        if !self.pex_enabled {
            return;
        }

        let under_target = active_outbound < self.peer_reconnector.target_outbound_peers();
        let now = Instant::now();
        let connected = self.connected_peers();
        let mut queried = 0usize;

        for peer_id in connected {
            if queried < PEX_QUERIES_PER_TICK {
                let is_due = match self.pex_query_state.get(&peer_id) {
                    Some(state) => {
                        let use_fast_tier = under_target
                            && state.empty_responses < PEX_MAX_FAST_EMPTY_RETRIES
                            && state.fast_queries_sent < PEX_MAX_FAST_EMPTY_RETRIES;
                        let cooldown_secs = if use_fast_tier {
                            PEX_UNDER_TARGET_INTERVAL_SECS
                        } else {
                            PEX_REFRESH_INTERVAL_SECS
                        };
                        now.duration_since(state.last_queried_at)
                            >= Duration::from_secs(cooldown_secs)
                    }
                    None => true,
                };
                if is_due {
                    self.send_pex_request(peer_id);
                    self.pex_query_state
                        .entry(peer_id)
                        .and_modify(|state| {
                            state.last_queried_at = now;
                            if under_target {
                                state.fast_queries_sent = state.fast_queries_sent.saturating_add(1);
                            }
                        })
                        .or_insert(PexPeerState {
                            last_queried_at: now,
                            empty_responses: 0,
                            fast_queries_sent: u32::from(under_target),
                        });
                    queried += 1;
                }
            }
        }
    }

    /// Snapshot of P2P health counters for `/metrics`.
    pub(crate) fn p2p_health(&self) -> P2pHealth {
        P2pHealth {
            connected_peers: self.connection_tracker.connected_peer_count(),
            connections_total: self.connection_tracker.connections_total(),
            ping_failures_total: self.connection_tracker.ping_failures_total(),
            connections_closed_unresponsive_total: self
                .connection_tracker
                .connections_closed_unresponsive_total(),
            outbound_failures_total: self.request_response_handler.outbound_failures_total(),
            inbound_failures_total: self.request_response_handler.inbound_failures_total(),
            responses_dropped_total: self.request_response_handler.responses_dropped_total(),
            response_queue_depth: self.request_response_handler.response_queue_depth(),
        }
    }

    /// Attempt to reconnect to any configured static `dial_peers` and ready
    /// dynamic peers (while below `target_outbound_peers`) that are not
    /// currently connected.
    fn attempt_reconnections(&mut self) {
        let connected_dial_addresses = self.connection_tracker.connected_dial_addresses();
        let connected_peer_ids = self.connection_tracker.connected_peer_ids();
        let active_outbound = self.sync_active_outbound_count();
        let addresses = self.peer_reconnector.addresses_to_dial(
            &connected_dial_addresses,
            &connected_peer_ids,
            active_outbound,
        );
        for address in addresses {
            match self.swarm.dial(address.clone()) {
                Ok(_) => {
                    debug!("Reconnecting to {address}");
                }
                Err(error) => {
                    error!("Failed to redial {address}: {error}");
                    self.peer_reconnector.record_dial_failure(&address);
                }
            }
        }
        self.sync_active_outbound_count();
    }

    /// Send a message to a specific peer
    pub fn send_to_peer(
        &mut self,
        peer_id: &libp2p::PeerId,
        message: Message,
    ) -> Result<(), Box<dyn Error>> {
        debug!("Sending message to peer: {peer_id}, message: {message:?}");
        let is_pex_request = matches!(message, Message::GetPeerAddresses);
        let request_id = self
            .swarm
            .behaviour_mut()
            .request_response
            .send_request(peer_id, message);
        if is_pex_request {
            self.request_response_handler
                .record_outbound_pex_request(request_id, *peer_id);
        }
        Ok(())
    }

    /// Handle swarm events, these are events that are generated by the libp2p library
    pub fn handle_swarm_event(
        &mut self,
        event: SwarmEvent<P2PoolBehaviourEvent>,
    ) -> Result<(), Box<dyn Error>> {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                if let Some((ip, port)) = pex::extract_endpoint_from_multiaddr(&address)
                    && port != 0
                {
                    self.local_listen_endpoints.insert((ip, port));
                }
                info!("Listening on {address:?}");
                Ok(())
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                num_established,
                ..
            } => {
                if let libp2p::core::ConnectedPoint::Dialer { ref address, .. } = endpoint {
                    self.peer_reconnector.record_dial_success(address);
                }

                match self
                    .connection_tracker
                    .handle_established(peer_id, &endpoint)
                {
                    ConnectionAction::Block => {
                        let _ = self.swarm.disconnect_peer_id(peer_id);
                        return Ok(());
                    }
                    // A further connection to an already connected peer needs
                    // none of the per-peer setup: re-running add_peer would
                    // replace the peer's request service and drop its queue.
                    ConnectionAction::Accept(ref peer_info) if num_established.get() > 1 => {
                        self.maybe_spawn_outbound_dns_lookup(peer_id, connection_id, &endpoint);
                        info!(
                            "{:?} connection {} to already connected peer {} ({} open)",
                            peer_info.direction, connection_id, peer_id, num_established
                        );
                        return Ok(());
                    }
                    ConnectionAction::Accept(ref peer_info) => {
                        self.maybe_spawn_outbound_dns_lookup(peer_id, connection_id, &endpoint);
                        match build_handshake_message(&self.chain_store_handle) {
                            Ok(handshake_message) => {
                                self.swarm.send_request(&peer_id, handshake_message);
                                debug!(
                                    "{:?} connection {} established, handshake sent to peer: {}",
                                    peer_info.direction, connection_id, peer_id
                                );
                            }
                            Err(error) => {
                                error!(
                                    "Failed to build handshake for peer {} on connection {}: {}",
                                    peer_id, connection_id, error
                                );
                            }
                        }
                    }
                }

                self.request_response_handler.add_peer(peer_id);
                self.sync_active_outbound_count();
                Ok(())
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                num_established,
                ..
            } => {
                self.connection_tracker.clear_ping_failures(connection_id);
                self.connection_tracker
                    .clear_outbound_dns_connection(connection_id);
                self.connection_tracker
                    .handle_closed(&peer_id, num_established);
                self.sync_active_outbound_count();
                if num_established > 0 {
                    info!(
                        "Closed connection {connection_id} to peer {peer_id}, {num_established} still open"
                    );
                    return Ok(());
                }
                info!("Disconnected from peer: {peer_id} on connection {connection_id}");
                self.pex_query_state.remove(&peer_id);
                self.request_response_handler.remove_peer(&peer_id);
                Ok(())
            }
            SwarmEvent::OutgoingConnectionError {
                peer_id,
                error,
                connection_id,
            } => {
                error!(
                    "Failed to connect to peer: {peer_id:?}, error: {error}, connection_id: {connection_id}"
                );
                self.peer_reconnector.record_connection_error(&error);
                Ok(())
            }
            SwarmEvent::Behaviour(event) => match event {
                P2PoolBehaviourEvent::Identify(identify_event) => {
                    self.handle_identify_event(identify_event);
                    Ok(())
                }
                P2PoolBehaviourEvent::Ping(ping_event) => {
                    self.handle_ping_event(ping_event);
                    Ok(())
                }
                P2PoolBehaviourEvent::RequestResponse(request_response_event) => self
                    .request_response_handler
                    .handle_event(request_response_event, &mut self.swarm),
            },
            _ => Ok(()),
        }
    }

    /// Handle identify events, these are events that are generated by the identify protocol
    fn handle_identify_event(&mut self, event: identify::Event) {
        match event {
            identify::Event::Received {
                peer_id,
                info,
                connection_id,
            } => {
                info!(
                    "Identified Peer {} on connection {} with protocol version {}",
                    peer_id, connection_id, info.protocol_version
                );
                if let Some(reachable_addr) = self
                    .connection_tracker
                    .record_peer_listen_addrs(&peer_id, &info.listen_addrs)
                {
                    debug!("Recorded reachable listen address {reachable_addr} for peer {peer_id}");
                }
                if self.pex_enabled && !self.pex_query_state.contains_key(&peer_id) {
                    self.send_pex_request(peer_id);
                    self.pex_query_state.insert(
                        peer_id,
                        PexPeerState {
                            last_queried_at: Instant::now(),
                            empty_responses: 0,
                            fast_queries_sent: 1,
                        },
                    );
                }
            }
            _ => {
                debug!("Other identify event: {:?}", event);
            }
        }
    }

    /// Handle ping events from the libp2p ping protocol.
    /// Ping failures are logged; libp2p handles connection closure automatically.
    fn handle_ping_event(&mut self, event: libp2p::ping::Event) {
        match event.result {
            Ok(rtt) => {
                debug!("Ping to {} succeeded, rtt: {:?}", event.peer, rtt);
                self.connection_tracker
                    .clear_ping_failures(event.connection);
            }
            // The handler reports this once and then stops pinging; it says the
            // peer lacks the protocol, not that the connection is dead, so it is
            // not counted towards closing the connection.
            Err(Failure::Unsupported) => {
                warn!(
                    "Peer {} on connection {} does not support ping",
                    event.peer, event.connection
                );
            }
            Err(error) => {
                let failures = self
                    .connection_tracker
                    .record_ping_failure(event.connection);
                warn!(
                    "Ping to {} on connection {} failed ({failures} consecutive): {error}",
                    event.peer, event.connection
                );
                // A connection can negotiate yet fail to exchange messages
                // Close it so the reconnector dials a fresh one; only this connection,
                // not a healthy sibling to the peer.
                if failures >= PING_FAILURE_THRESHOLD {
                    warn!(
                        "Closing unresponsive connection {} to {} after {failures} ping failures",
                        event.connection, event.peer
                    );
                    self.connection_tracker
                        .clear_ping_failures(event.connection);
                    self.connection_tracker.record_unresponsive_close();
                    self.swarm.close_connection(event.connection);
                }
            }
        }
    }
}

/// This test verifies that dialing an unreachable peer does not hang indefinitely,
/// and that the libp2p Swarm emits a connection error within a reasonable timeout.
///
/// How it works:
/// - We configure the node to dial a local address on an unused TCP port (`127.0.0.1:65535`).
///   This port is almost certainly closed, so the TCP connection will either be refused immediately,
///   or will time out during the transport handshake phase.
/// - The Swarm is polled for events. We expect to receive a `SwarmEvent::OutgoingConnectionError`
///   within a few seconds.
/// - The test asserts that the error string contains either "timeout", "connection refused",
///   or "failed to negotiate transport protocol" (to cover all error variants libp2p might emit
///   for failed or timed-out dials).
/// - If no such event is received within the timeout window (e.g., 5 or 10 seconds), the test fails.
///
/// Why this is important:
/// - It ensures that the node's dial logic and libp2p's handshake timeout are working as intended,
///   and that attempts to connect to unreachable peers do not block or hang the node.
/// - This is critical for network robustness, as hanging dials can lead to resource exhaustion
///   or degraded peer connectivity in real-world deployments.
///
/// Note:
/// - The test does not require the error to be specifically a "timeout"; it accepts any connection
///   failure, since the exact error string may vary by OS and libp2p version.
/// - The test must not set connection limits (like `max_pending_outgoing`) to zero, or the dial
///   will be denied before it is attempted.
#[cfg(test)]
mod tests {
    use super::ChainStoreHandle;
    use super::Message;
    use super::P2PoolBehaviourEvent;
    use super::PexPeerState;
    use crate::config::{
        ApiConfig, Config, LoggingConfig, NetworkConfig, StoreConfig, StratumConfig,
    };
    use crate::node::Node;
    use crate::node::p2p_message_handlers::receivers::block_receiver::create_block_receiver_channel;
    use crate::node::request_response_handler::block_fetcher::create_block_fetcher_channel;
    use crate::node::response_worker::create_response_worker_channel;
    use crate::node::validation_worker::create_validation_channel;
    use bitcoindrpc::BitcoinRpcConfig;
    use futures::StreamExt;
    use libp2p::core::transport::PortUse;
    use libp2p::core::{ConnectedPoint, Endpoint};
    use libp2p::ping::Failure;
    use libp2p::swarm::{ConnectionId, SwarmEvent};
    use libp2p::{Multiaddr, PeerId};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn test_node_dial_timeout_does_not_hang() {
        // Use a local address that will refuse connections immediately
        let unreachable_peer = "/ip4/127.0.0.1/tcp/65535".to_string(); // Fast fail

        let mut network_config = NetworkConfig {
            rules: Default::default(),
            listen_address: "/ip4/127.0.0.1/tcp/0".to_string(),
            dial_peers: vec![],
            max_pending_incoming: 10,
            max_pending_outgoing: 10,
            max_established_incoming: 10,
            max_established_outgoing: 10,
            max_established_per_peer: 10,
            max_workbase_per_second: 10,
            max_userworkbase_per_second: 10,
            max_miningshare_per_second: 10,
            max_inventory_per_second: 10,
            max_transaction_per_second: 10,
            max_requests_per_second: 1,
            dial_timeout_secs: 2,
            blocked_ips: vec![],
            node_key_file: None,
            pex_enabled: true,
            pex_allow_private: None,
            dns_seeds: vec![],
            target_outbound_peers: 8,
            max_known_peers: 256,
        };
        network_config.dial_peers = vec![unreachable_peer];
        network_config.dial_timeout_secs = 2;

        let mut config = Config {
            network: network_config.clone(),
            bitcoinrpc: BitcoinRpcConfig {
                url: "http://localhost:8332".to_string(),
                username: "testuser".to_string(),
                password: "testpass".to_string(),
            },
            store: StoreConfig {
                path: "test_chain.db".to_string(),
            },

            stratum: StratumConfig::new_for_test_default(),
            logging: LoggingConfig {
                console: Some(true),
                level: "info".to_string(),
                file: Some("./p2pool.log".to_string()),
            },
            api: ApiConfig {
                hostname: "127.0.0.1".to_string(),
                port: 3000,
                auth_user: None,
                auth_token: None,
                auth_password: None,
                cors_allowed: false,
                trust_loopback_proxy: false,
                trusted_proxies: Vec::new(),
            },
            hub_ipc: None,
        };
        config.network = network_config;

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_clone()
            .returning(ChainStoreHandle::default);

        let (block_fetcher_tx, _block_fetcher_rx) = create_block_fetcher_channel();
        let (validation_tx, _validation_rx) = create_validation_channel();
        let (block_receiver_handle, _block_receiver_rx) = create_block_receiver_channel();
        let (response_worker_tx, _response_worker_rx) = create_response_worker_channel();
        let mut node = Node::new(
            config.clone(),
            chain_store_handle,
            block_fetcher_tx,
            validation_tx,
            block_receiver_handle,
            Arc::new(crate::shares::validation::MockDefaultShareValidator::default()),
            response_worker_tx,
        )
        .expect("Node initialization failed");

        //  Initiate the dial manually!
        let unreachable_peer_multiaddr: libp2p::Multiaddr =
            config.network.dial_peers[0].parse().unwrap();
        node.swarm
            .dial(unreachable_peer_multiaddr.clone())
            .expect("Dial failed to start");

        let start = Instant::now();
        let timeout = tokio::time::sleep(Duration::from_secs(5));
        tokio::pin!(timeout);

        loop {
            tokio::select! {
                event = node.swarm.next() => {
                    match event {
                        Some(SwarmEvent::OutgoingConnectionError { error, .. }) => {
                            let elapsed = start.elapsed();
                            let err_str = error.to_string();
                            let err_str_lower = err_str.to_lowercase();
                            assert!(
                                err_str_lower.contains("timeout")
                                    || err_str_lower.contains("connection refused")
                                    || err_str_lower
                                        .contains("failed to negotiate transport protocol"),
                                "Expected timeout or connection refused error, got: {err_str}"
                            );
                            assert!(
                                elapsed.as_secs_f32() <= 10.0,
                                "Dialing took too long: {elapsed:?}, expected ~10s"
                            );
                            break;
                        }
                        Some(_) => continue,
                        None => panic!("Swarm event stream ended unexpectedly"),
                    }
                }
                _ = &mut timeout => {
                    panic!("Test timed out after 5 seconds, dial timeout not triggered");
                }
            }
        }
    }

    fn build_test_config(listen_address: &str) -> Config {
        Config {
            network: NetworkConfig {
                rules: Default::default(),
                listen_address: listen_address.to_string(),
                dial_peers: vec![],
                max_pending_incoming: 10,
                max_pending_outgoing: 10,
                max_established_incoming: 10,
                max_established_outgoing: 10,
                max_established_per_peer: 10,
                max_workbase_per_second: 10,
                max_userworkbase_per_second: 10,
                max_miningshare_per_second: 10,
                max_inventory_per_second: 10,
                max_transaction_per_second: 10,
                max_requests_per_second: 1,
                dial_timeout_secs: 2,
                blocked_ips: vec![],
                node_key_file: None,
                pex_enabled: true,
                pex_allow_private: None,
                dns_seeds: vec![],
                target_outbound_peers: 8,
                max_known_peers: 256,
            },
            bitcoinrpc: BitcoinRpcConfig {
                url: "http://localhost:8332".to_string(),
                username: "testuser".to_string(),
                password: "testpass".to_string(),
            },
            store: StoreConfig {
                path: "test_chain.db".to_string(),
            },
            stratum: StratumConfig::new_for_test_default(),
            logging: LoggingConfig {
                console: Some(true),
                level: "info".to_string(),
                file: Some("./p2pool.log".to_string()),
            },
            api: ApiConfig {
                hostname: "127.0.0.1".to_string(),
                port: 3000,
                auth_user: None,
                auth_token: None,
                auth_password: None,
                cors_allowed: false,
                trust_loopback_proxy: false,
                trusted_proxies: Vec::new(),
            },
            hub_ipc: None,
        }
    }

    fn build_test_node(config: Config) -> Node {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_clone()
            .returning(ChainStoreHandle::default);
        let (block_fetcher_tx, _block_fetcher_rx) = create_block_fetcher_channel();
        let (validation_tx, _validation_rx) = create_validation_channel();
        let (block_receiver_handle, _block_receiver_rx) = create_block_receiver_channel();
        let (response_worker_tx, _response_worker_rx) = create_response_worker_channel();
        Node::new(
            config,
            chain_store_handle,
            block_fetcher_tx,
            validation_tx,
            block_receiver_handle,
            Arc::new(crate::shares::validation::MockDefaultShareValidator::default()),
            response_worker_tx,
        )
        .expect("Node initialization failed")
    }

    /// A node that does not listen still dials its configured peers.
    #[tokio::test]
    async fn test_dial_peers_are_dialed_without_listen_address() {
        let mut config = build_test_config("");
        config.network.dial_peers = vec!["/ip4/127.0.0.1/tcp/65535".to_string()];
        let node = build_test_node(config);

        assert_eq!(
            node.swarm
                .network_info()
                .connection_counters()
                .num_pending_outgoing(),
            1
        );
    }

    /// A configured peer's dial that starts and then fails reaches the
    /// reconnector, which holds the peer back instead of redialling it at the
    /// next check.
    #[tokio::test]
    async fn test_outgoing_connection_error_backs_off_dial_peer() {
        let mut config = build_test_config("");
        config.network.dial_peers = vec!["/ip4/127.0.0.1/tcp/65535".to_string()];
        let mut node = build_test_node(config);
        let address: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/65535".parse().unwrap();

        node.handle_swarm_event(SwarmEvent::OutgoingConnectionError {
            connection_id: ConnectionId::new_unchecked(1),
            peer_id: None,
            error: libp2p::swarm::DialError::Transport(vec![(
                address,
                libp2p::TransportError::Other(std::io::Error::from(
                    std::io::ErrorKind::ConnectionRefused,
                )),
            )]),
        })
        .unwrap();

        assert!(node.peer_reconnector.addresses_to_reconnect(&[]).is_empty());
    }

    fn ping_failure(peer: PeerId, connection: ConnectionId) -> libp2p::ping::Event {
        libp2p::ping::Event {
            peer,
            connection,
            result: Err(Failure::Timeout),
        }
    }

    #[tokio::test]
    async fn test_ping_threshold_closes_connection_and_clears_count() {
        let mut node = build_test_node(build_test_config("/ip4/127.0.0.1/tcp/0"));
        let peer = PeerId::random();
        let connection = ConnectionId::new_unchecked(7);

        node.handle_ping_event(ping_failure(peer, connection));
        node.handle_ping_event(ping_failure(peer, connection));
        assert_eq!(node.connection_tracker.ping_failures(connection), 2);

        // The third reported failure reaches the threshold: the connection is
        // closed and its count reset.
        node.handle_ping_event(ping_failure(peer, connection));
        assert_eq!(node.connection_tracker.ping_failures(connection), 0);

        let health = node.p2p_health();
        assert_eq!(health.ping_failures_total, 3);
        assert_eq!(health.connections_closed_unresponsive_total, 1);
    }

    #[tokio::test]
    async fn test_ping_success_resets_failure_count() {
        let mut node = build_test_node(build_test_config("/ip4/127.0.0.1/tcp/0"));
        let peer = PeerId::random();
        let connection = ConnectionId::new_unchecked(7);

        node.handle_ping_event(ping_failure(peer, connection));
        node.handle_ping_event(ping_failure(peer, connection));
        assert_eq!(node.connection_tracker.ping_failures(connection), 2);

        node.handle_ping_event(libp2p::ping::Event {
            peer,
            connection,
            result: Ok(Duration::from_millis(20)),
        });
        assert_eq!(node.connection_tracker.ping_failures(connection), 0);
    }

    #[tokio::test]
    async fn test_ping_unsupported_is_not_counted() {
        let mut node = build_test_node(build_test_config("/ip4/127.0.0.1/tcp/0"));
        let peer = PeerId::random();
        let connection = ConnectionId::new_unchecked(7);

        node.handle_ping_event(libp2p::ping::Event {
            peer,
            connection,
            result: Err(Failure::Unsupported),
        });
        assert_eq!(node.connection_tracker.ping_failures(connection), 0);

        node.handle_ping_event(ping_failure(peer, connection));
        assert_eq!(node.connection_tracker.ping_failures(connection), 1);
    }

    fn connection_closed(
        peer_id: PeerId,
        connection: u64,
        remaining: u32,
    ) -> SwarmEvent<P2PoolBehaviourEvent> {
        SwarmEvent::ConnectionClosed {
            peer_id,
            connection_id: ConnectionId::new_unchecked(connection as usize),
            endpoint: libp2p::core::ConnectedPoint::Dialer {
                address: "/ip4/1.2.3.4/tcp/46884".parse().unwrap(),
                role_override: libp2p::core::Endpoint::Dialer,
                port_use: libp2p::core::transport::PortUse::New,
            },
            num_established: remaining,
            cause: None,
        }
    }

    /// Closing one of two connections to a peer must keep its request service:
    /// removing it would drop the peer's queued requests while it is still
    /// connected. Only the last close tears the peer down.
    #[tokio::test]
    async fn test_peer_torn_down_only_when_last_connection_closes() {
        let mut node = build_test_node(build_test_config("/ip4/127.0.0.1/tcp/0"));
        let peer = PeerId::random();
        node.request_response_handler.add_peer(peer);

        node.handle_swarm_event(connection_closed(peer, 1, 1))
            .unwrap();
        assert!(node.request_response_handler.has_peer(&peer));

        node.handle_swarm_event(connection_closed(peer, 2, 0))
            .unwrap();
        assert!(!node.request_response_handler.has_peer(&peer));
    }

    #[tokio::test]
    async fn test_outbound_dns_peer_private_pex_requires_dns_verification_then_resets_retry() {
        let mut config = build_test_config("/ip4/0.0.0.0/tcp/0");
        config.network.pex_allow_private = Some(true);
        let mut node = build_test_node(config);

        let node_a = PeerId::random();
        let node_c = PeerId::random();
        let node_d = PeerId::random();
        let connection_id = ConnectionId::new_unchecked(21);
        let dns_endpoint = ConnectedPoint::Dialer {
            address: "/dns4/node-a/tcp/6884".parse().unwrap(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::New,
        };
        node.connection_tracker
            .handle_established(node_a, &dns_endpoint);
        node.connection_tracker
            .track_outbound_dns_connection(node_a, connection_id);
        node.pex_query_state.insert(
            node_a,
            PexPeerState {
                last_queried_at: Instant::now(),
                empty_responses: 0,
                fast_queries_sent: 1,
            },
        );

        // While DNS lookup is still in flight, private PEX must not be admitted.
        let node_c_addr = format!("/ip4/172.18.0.3/tcp/6884/p2p/{node_c}");
        node.handle_learned_peer_addresses(
            node_a,
            vec![node_c_addr.clone(), "/ip4/127.0.0.1/tcp/6884".to_string()],
        );
        assert_eq!(node.peer_reconnector.dynamic_peer_count(), 0);
        assert_eq!(node.pex_query_state[&node_a].empty_responses, 1);

        // Once DNS resolves to 172.18.0.2, empty_responses resets and private
        // (non-loopback) PEX receive + gossip are admitted.
        node.handle_resolved_outbound_dns_peer(
            node_a,
            connection_id,
            vec!["172.18.0.2".parse().unwrap()],
        );
        assert_eq!(
            node.connection_tracker.peer_ip(&node_a),
            Some("172.18.0.2".parse().unwrap())
        );
        assert_eq!(node.pex_query_state[&node_a].empty_responses, 0);

        node.handle_learned_peer_addresses(
            node_a,
            vec![node_c_addr, "/ip4/127.0.0.1/tcp/6884".to_string()],
        );
        assert_eq!(node.peer_reconnector.dynamic_peer_count(), 1);

        let node_d_addr: Multiaddr = format!("/ip4/172.18.0.4/tcp/6884/p2p/{node_d}")
            .parse()
            .unwrap();
        node.peer_reconnector.add_dynamic_peer(node_d_addr, true);
        let response = node.build_peer_addresses_response(&node_a);
        assert_eq!(
            response,
            Message::PeerAddresses(vec![format!("/ip4/172.18.0.4/tcp/6884/p2p/{node_d}")])
        );
    }

    #[tokio::test]
    async fn test_outbound_dns_peer_resolving_blocked_ip_removes_peer() {
        let mut config = build_test_config("/ip4/0.0.0.0/tcp/0");
        config.network.blocked_ips = vec!["172.18.0.99".to_string()];
        let mut node = build_test_node(config);

        let bad_peer = PeerId::random();
        let connection_id = ConnectionId::new_unchecked(22);
        let dns_endpoint = ConnectedPoint::Dialer {
            address: "/dns4/bad.example/tcp/6884".parse().unwrap(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::New,
        };
        node.connection_tracker
            .handle_established(bad_peer, &dns_endpoint);
        node.connection_tracker
            .track_outbound_dns_connection(bad_peer, connection_id);
        node.request_response_handler.add_peer(bad_peer);

        node.handle_resolved_outbound_dns_peer(
            bad_peer,
            connection_id,
            vec!["172.18.0.99".parse().unwrap()],
        );

        assert_eq!(node.connection_tracker.connected_peer_count(), 0);
        assert!(!node.request_response_handler.has_peer(&bad_peer));
        assert!(!node.pex_query_state.contains_key(&bad_peer));
    }
}
