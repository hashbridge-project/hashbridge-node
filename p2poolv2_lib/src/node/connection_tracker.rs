// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::node::pex::{
    IpScope, classify_ip, derive_reachable_peer_address,
    derive_reachable_peer_address_from_resolved, extract_endpoint_from_multiaddr,
    select_best_resolved_ip, validate_pex_multiaddr,
};
use libp2p::core::ConnectedPoint;
use libp2p::swarm::ConnectionId;
use libp2p::{Multiaddr, PeerId};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Instant;
use tracing::warn;

/// Maximum identify `listen_addrs` cached per connected peer so a peer cannot
/// consume unbounded memory before or after DNS verification.
const MAX_CACHED_LISTEN_ADDRS_PER_PEER: usize = 64;

/// Ping failures, as reported by libp2p, after which a connection is treated as
/// unresponsive and closed.
///
/// libp2p's ping handler stays silent on the first real failure and reports from
/// the second on, so 3 reported failures are 4 real ones -- roughly two to three
/// minutes of a connection that negotiated but cannot exchange messages.
pub(crate) const PING_FAILURE_THRESHOLD: u32 = 3;

/// Direction of a peer connection.
#[derive(Debug, Clone, Serialize)]
pub enum ConnectionDirection {
    Inbound,
    Outbound,
}

/// Metadata about a connected peer.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub address: Multiaddr,
    pub ip: Option<IpAddr>,
    pub connected_at: Instant,
    pub direction: ConnectionDirection,
}

/// Serializable peer info returned by the API.
#[derive(Debug, Clone, Serialize)]
pub struct PeerInfoResponse {
    pub peer_id: String,
    pub ip: Option<String>,
    pub address: String,
    pub direction: ConnectionDirection,
    pub connected_secs: u64,
}

/// Result of processing a new connection.
pub(crate) enum ConnectionAction {
    /// Connection accepted, proceed with handshake.
    Accept(PeerInfo),
    /// Connection blocked, disconnect the peer.
    Block,
}

/// Result of applying asynchronous DNS resolution results for an outbound
/// `/dns`, `/dns4`, or `/dns6` peer connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResolvedDnsAction {
    /// One or more resolved IPs are in `blocked_ips`: disconnect the peer
    /// immediately.
    Block(IpAddr),
    /// Verified IP recorded for the outbound DNS peer, plus a newly derived
    /// reachable address if identify `listen_addrs` were already cached.
    Recorded {
        resolved_ip: IpAddr,
        reachable_addr: Option<Multiaddr>,
        ip_newly_resolved: bool,
    },
    /// Lookup is stale, peer is not an outbound DNS peer, or DNS yielded no
    /// valid IPs.
    Ignored,
}

/// Extract the IP address from a Multiaddr.
fn extract_ip_from_multiaddr(address: &Multiaddr) -> Option<IpAddr> {
    for protocol in address.iter() {
        match protocol {
            libp2p::multiaddr::Protocol::Ip4(ip) => return Some(IpAddr::V4(ip)),
            libp2p::multiaddr::Protocol::Ip6(ip) => return Some(IpAddr::V6(ip).to_canonical()),
            _ => {}
        }
    }
    None
}

/// Tracks connected peers, their metadata, and the IP blocklist.
pub(crate) struct ConnectionTracker {
    /// Metadata for currently connected peers, from each peer's first
    /// connection. A peer stays here until its last connection closes.
    connected_peers: HashMap<PeerId, PeerInfo>,
    /// The peer last reached at each address we dialed. Configured dial peers
    /// are bare addresses, so a peer's id is only known after a successful dial;
    /// this lets the reconnector see a dial peer as connected however it is
    /// connected, including over an inbound connection it opened to us.
    dial_peer_ids: HashMap<Multiaddr, PeerId>,
    /// Only statically configured peers may keep a dial identity across
    /// disconnects. Otherwise churn in the dynamic table grows this map.
    pinned_dials: HashSet<Multiaddr>,
    /// Reachable listening multiaddr learned for each connected peer (from
    /// outbound dial address or libp2p identify listen_addrs), used for PEX.
    reachable_peer_addresses: HashMap<PeerId, Multiaddr>,
    /// Open outbound `/dns*` connection IDs mapped to their peer, used to
    /// discard stale async DNS completions after a connection closes.
    outbound_dns_connections: HashMap<ConnectionId, PeerId>,
    /// Verified DNS-resolved IP set for each outbound `/dns*` peer; cleared
    /// when the peer's last connection closes.
    resolved_dns_ips: HashMap<PeerId, HashSet<IpAddr>>,
    /// Latest bounded `listen_addrs` received via libp2p identify for each
    /// connected peer so reachable addresses can be derived regardless of
    /// whether identify or async DNS resolution finishes first.
    peer_listen_addrs: HashMap<PeerId, Vec<Multiaddr>>,
    /// IP addresses blocked from connecting
    blocked_ips: HashSet<IpAddr>,
    /// Consecutive reported ping failures per connection; cleared on a
    /// successful ping and when the connection closes.
    ping_failures: HashMap<ConnectionId, u32>,
    /// Connections accepted since start, for P2P health metrics.
    connections_total: u64,
    /// Ping failures reported since start, for P2P health metrics.
    ping_failures_total: u64,
    /// Connections closed for failing ping, for P2P health metrics.
    connections_closed_unresponsive_total: u64,
}

impl ConnectionTracker {
    pub(crate) fn new(blocked_ips: HashSet<IpAddr>) -> Self {
        Self {
            connected_peers: HashMap::with_capacity(16),
            dial_peer_ids: HashMap::with_capacity(16),
            pinned_dials: HashSet::with_capacity(0),
            reachable_peer_addresses: HashMap::with_capacity(16),
            outbound_dns_connections: HashMap::with_capacity(16),
            resolved_dns_ips: HashMap::with_capacity(16),
            peer_listen_addrs: HashMap::with_capacity(16),
            blocked_ips: blocked_ips
                .into_iter()
                .map(|ip| ip.to_canonical())
                .collect(),
            ping_failures: HashMap::with_capacity(16),
            connections_total: 0,
            ping_failures_total: 0,
            connections_closed_unresponsive_total: 0,
        }
    }

    /// Remember configured addresses to recognize their inbound reconnects.
    pub(crate) fn with_pinned_dials(mut self, addresses: HashSet<Multiaddr>) -> Self {
        self.pinned_dials = addresses;
        self
    }

    /// Process a new connection. Returns Block if the IP is blocked,
    /// otherwise returns Accept with the peer info and records the
    /// connection in the tracker.
    pub(crate) fn handle_established(
        &mut self,
        peer_id: PeerId,
        endpoint: &ConnectedPoint,
    ) -> ConnectionAction {
        let (address, direction) = match endpoint {
            ConnectedPoint::Dialer { address, .. } => {
                (address.clone(), ConnectionDirection::Outbound)
            }
            ConnectedPoint::Listener { send_back_addr, .. } => {
                (send_back_addr.clone(), ConnectionDirection::Inbound)
            }
        };

        let ip = extract_ip_from_multiaddr(&address);

        if let Some(peer_ip) = ip
            && self.blocked_ips.contains(&peer_ip)
        {
            warn!(
                "Blocking connection from {} (IP {}), disconnecting",
                peer_id, peer_ip
            );
            return ConnectionAction::Block;
        }

        if let ConnectedPoint::Dialer { address, .. } = endpoint {
            self.dial_peer_ids.insert(address.clone(), peer_id);
            if validate_pex_multiaddr(&address.to_string()).is_ok() {
                self.reachable_peer_addresses
                    .entry(peer_id)
                    .or_insert_with(|| address.clone());
            }
        }

        let peer_info = PeerInfo {
            address,
            ip,
            connected_at: Instant::now(),
            direction,
        };
        self.connected_peers
            .entry(peer_id)
            .or_insert_with(|| peer_info.clone());
        self.connections_total += 1;
        ConnectionAction::Accept(peer_info)
    }

    /// Record a closed connection. `remaining_connections` is libp2p's count of
    /// connections still open to the peer; the peer is forgotten only when it
    /// reaches zero, so closing one of several connections does not make a
    /// still-connected peer look disconnected (which made the reconnector dial
    /// it again on every close).
    pub(crate) fn handle_closed(&mut self, peer_id: &PeerId, remaining_connections: u32) {
        if remaining_connections == 0 {
            self.dial_peer_ids.retain(|address, tracked| {
                tracked != peer_id || self.pinned_dials.contains(address)
            });
            self.connected_peers.remove(peer_id);
            self.reachable_peer_addresses.remove(peer_id);
            self.resolved_dns_ips.remove(peer_id);
            self.peer_listen_addrs.remove(peer_id);
            self.outbound_dns_connections
                .retain(|_, tracked_peer| tracked_peer != peer_id);
        }
    }

    /// Track an open outbound `/dns*` connection so async DNS lookup results
    /// can be validated against the live connection.
    pub(crate) fn track_outbound_dns_connection(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
    ) {
        self.outbound_dns_connections.insert(connection_id, peer_id);
    }

    /// Stop tracking a closed outbound `/dns*` connection ID.
    pub(crate) fn clear_outbound_dns_connection(&mut self, connection_id: ConnectionId) {
        self.outbound_dns_connections.remove(&connection_id);
    }

    /// Apply asynchronous DNS resolution results for an outbound `/dns*`
    /// connection.
    ///
    /// If any resolved IP is in `blocked_ips`, clears tracker state for
    /// `peer_id` and returns `ResolvedDnsAction::Block` so the node disconnects
    /// immediately. Otherwise, records the verified IP set, backfills
    /// `PeerInfo.ip` for outbound DNS peers using the highest-ranked resolved
    /// IP (`Public` > `Private` > `Loopback`), and derives
    /// `reachable_peer_addresses` from any already-cached identify
    /// `listen_addrs`.
    pub(crate) fn record_resolved_dns_ips(
        &mut self,
        peer_id: &PeerId,
        connection_id: ConnectionId,
        mut resolved_ips: Vec<IpAddr>,
    ) -> ResolvedDnsAction {
        if self.outbound_dns_connections.get(&connection_id) != Some(peer_id) {
            return ResolvedDnsAction::Ignored;
        }
        if !self.connected_peers.contains_key(peer_id) {
            self.outbound_dns_connections.remove(&connection_id);
            return ResolvedDnsAction::Ignored;
        }

        for ip in &mut resolved_ips {
            *ip = ip.to_canonical();
        }
        if let Some(blocked_ip) = resolved_ips
            .iter()
            .copied()
            .find(|ip| self.blocked_ips.contains(ip))
        {
            self.dial_peer_ids.retain(|_, tracked| tracked != peer_id);
            self.connected_peers.remove(peer_id);
            self.reachable_peer_addresses.remove(peer_id);
            self.resolved_dns_ips.remove(peer_id);
            self.peer_listen_addrs.remove(peer_id);
            self.outbound_dns_connections
                .retain(|_, tracked_peer| tracked_peer != peer_id);
            return ResolvedDnsAction::Block(blocked_ip);
        }

        let Some(info) = self.connected_peers.get(peer_id) else {
            return ResolvedDnsAction::Ignored;
        };
        let is_outbound_dns_peer = matches!(info.direction, ConnectionDirection::Outbound)
            && (info.ip.is_none() || self.resolved_dns_ips.contains_key(peer_id));
        if !is_outbound_dns_peer {
            return ResolvedDnsAction::Ignored;
        }

        let mut valid_ips: HashSet<IpAddr> = HashSet::with_capacity(resolved_ips.len());
        for ip in resolved_ips {
            if classify_ip(ip) != IpScope::Invalid {
                valid_ips.insert(ip);
            }
        }
        if valid_ips.is_empty() {
            return ResolvedDnsAction::Ignored;
        }

        let resolved_set = self
            .resolved_dns_ips
            .entry(*peer_id)
            .or_insert_with(|| HashSet::with_capacity(valid_ips.len()));
        resolved_set.extend(valid_ips);

        let Some(best_ip) = select_best_resolved_ip(resolved_set) else {
            return ResolvedDnsAction::Ignored;
        };

        let mut ip_newly_resolved = false;
        if let Some(info_mut) = self.connected_peers.get_mut(peer_id) {
            ip_newly_resolved = info_mut.ip.is_none();
            info_mut.ip = Some(best_ip);
        }

        let reachable_addr = self.peer_listen_addrs.get(peer_id).and_then(|cached| {
            derive_reachable_peer_address_from_resolved(*peer_id, resolved_set, cached)
        });
        if let Some(ref derived) = reachable_addr {
            self.reachable_peer_addresses
                .insert(*peer_id, derived.clone());
        }

        ResolvedDnsAction::Recorded {
            resolved_ip: best_ip,
            reachable_addr,
            ip_newly_resolved,
        }
    }

    /// Record listening addresses reported by libp2p identify for a connected
    /// peer and derive its dialable address for PEX gossip.
    ///
    /// For peers with an observed socket IP (all inbound connections and
    /// IP-dialed outbound connections), only addresses matching that IP or a
    /// same-family wildcard bind are accepted so peers cannot spoof third-party
    /// victim IPs. For outbound `/dns*` peers, addresses are matched strictly
    /// against DNS-verified `resolved_dns_ips` (or re-derived once async DNS
    /// resolution completes).
    pub(crate) fn record_peer_listen_addrs(
        &mut self,
        peer_id: &PeerId,
        listen_addrs: &[Multiaddr],
    ) -> Option<Multiaddr> {
        let info = self.connected_peers.get(peer_id)?;
        let connected_ip = info.ip;
        let is_outbound = matches!(info.direction, ConnectionDirection::Outbound);

        let cached_len = listen_addrs.len().min(MAX_CACHED_LISTEN_ADDRS_PER_PEER);
        self.peer_listen_addrs
            .insert(*peer_id, listen_addrs[..cached_len].to_vec());

        if is_outbound && let Some(resolved_set) = self.resolved_dns_ips.get(peer_id) {
            let derived =
                derive_reachable_peer_address_from_resolved(*peer_id, resolved_set, listen_addrs)?;
            self.reachable_peer_addresses
                .insert(*peer_id, derived.clone());
            return Some(derived);
        }

        let observed_ip = connected_ip?;
        let derived = derive_reachable_peer_address(*peer_id, Some(observed_ip), listen_addrs)?;
        self.reachable_peer_addresses
            .insert(*peer_id, derived.clone());
        Some(derived)
    }

    /// Observed remote IP for a connected peer, if known.
    pub(crate) fn peer_ip(&self, peer_id: &PeerId) -> Option<IpAddr> {
        self.connected_peers.get(peer_id).and_then(|info| info.ip)
    }

    /// Canonical `(ip, port)` listening endpoint learned for a connected peer.
    pub(crate) fn peer_reachable_endpoint(&self, peer_id: &PeerId) -> Option<(IpAddr, u16)> {
        self.reachable_peer_addresses
            .get(peer_id)
            .and_then(extract_endpoint_from_multiaddr)
    }

    /// Reachable dialable addresses of all currently connected peers.
    pub(crate) fn reachable_peer_addresses(&self) -> Vec<Multiaddr> {
        self.reachable_peer_addresses.values().cloned().collect()
    }

    /// Currently connected peer IDs.
    pub(crate) fn connected_peer_ids(&self) -> HashSet<PeerId> {
        self.connected_peers.keys().copied().collect()
    }

    /// Count of currently connected peers whose recorded direction is outbound.
    pub(crate) fn connected_outbound_count(&self) -> u32 {
        self.connected_peers
            .values()
            .filter(|info| matches!(info.direction, ConnectionDirection::Outbound))
            .count() as u32
    }

    /// Reference to the blocked IP set for PEX filtering.
    pub(crate) fn blocked_ips_ref(&self) -> &HashSet<IpAddr> {
        &self.blocked_ips
    }

    /// Dial addresses whose peer is currently connected, in either direction.
    pub(crate) fn connected_dial_addresses(&self) -> Vec<Multiaddr> {
        self.dial_peer_ids
            .iter()
            .filter(|(_, peer_id)| self.connected_peers.contains_key(*peer_id))
            .map(|(address, _)| address.clone())
            .collect()
    }

    /// Record a reported ping failure on a connection and return the number of
    /// consecutive failures so far.
    pub(crate) fn record_ping_failure(&mut self, connection_id: ConnectionId) -> u32 {
        self.ping_failures_total += 1;
        let failures = self.ping_failures.entry(connection_id).or_insert(0);
        *failures += 1;
        *failures
    }

    /// Count a connection closed for failing ping.
    pub(crate) fn record_unresponsive_close(&mut self) {
        self.connections_closed_unresponsive_total += 1;
    }

    /// Number of peers with at least one open connection.
    pub(crate) fn connected_peer_count(&self) -> u64 {
        self.connected_peers.len() as u64
    }

    /// Connections accepted since start.
    pub(crate) fn connections_total(&self) -> u64 {
        self.connections_total
    }

    /// Ping failures reported since start.
    pub(crate) fn ping_failures_total(&self) -> u64 {
        self.ping_failures_total
    }

    /// Connections closed for failing ping since start.
    pub(crate) fn connections_closed_unresponsive_total(&self) -> u64 {
        self.connections_closed_unresponsive_total
    }

    /// Clear a connection's ping failure count, after a successful ping or when
    /// the connection is closed.
    pub(crate) fn clear_ping_failures(&mut self, connection_id: ConnectionId) {
        self.ping_failures.remove(&connection_id);
    }

    /// Consecutive reported ping failures on a connection.
    #[cfg(test)]
    pub(crate) fn ping_failures(&self, connection_id: ConnectionId) -> u32 {
        self.ping_failures.get(&connection_id).copied().unwrap_or(0)
    }

    /// Add an IP to the blocklist.
    pub(crate) fn block_ip(&mut self, ip: IpAddr) {
        self.blocked_ips.insert(ip.to_canonical());
    }

    /// Remove an IP from the blocklist.
    pub(crate) fn unblock_ip(&mut self, ip: IpAddr) {
        self.blocked_ips.remove(&ip.to_canonical());
    }

    /// Return all blocked IPs.
    pub(crate) fn get_blocked_ips(&self) -> Vec<IpAddr> {
        self.blocked_ips.iter().copied().collect()
    }

    /// Build a list of connected peer info responses.
    pub(crate) fn get_peer_infos(&self) -> Vec<PeerInfoResponse> {
        let now = Instant::now();
        self.connected_peers
            .iter()
            .map(|(peer_id, info)| PeerInfoResponse {
                peer_id: peer_id.to_string(),
                ip: info.ip.map(|ip| ip.to_string()),
                address: info.address.to_string(),
                direction: info.direction.clone(),
                connected_secs: now.duration_since(info.connected_at).as_secs(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::pex::{filter_addresses_for_gossip, filter_received_peer_addresses};
    use libp2p::core::transport::PortUse;
    use libp2p::core::{ConnectedPoint, Endpoint};

    fn make_dialer_endpoint(address: &str) -> ConnectedPoint {
        let multiaddr: Multiaddr = address.parse().unwrap();
        ConnectedPoint::Dialer {
            address: multiaddr,
            role_override: Endpoint::Dialer,
            port_use: PortUse::New,
        }
    }

    fn make_listener_endpoint(send_back: &str) -> ConnectedPoint {
        let send_back_addr: Multiaddr = send_back.parse().unwrap();
        let local_addr: Multiaddr = "/ip4/0.0.0.0/tcp/46884".parse().unwrap();
        ConnectedPoint::Listener {
            local_addr,
            send_back_addr,
        }
    }

    #[test]
    fn test_accept_outbound_connection() {
        let mut tracker = ConnectionTracker::new(HashSet::new());
        let peer_id = PeerId::random();
        let endpoint = make_dialer_endpoint("/ip4/1.2.3.4/tcp/46884");

        let action = tracker.handle_established(peer_id, &endpoint);
        assert!(matches!(action, ConnectionAction::Accept(_)));
        assert_eq!(tracker.connected_peers.len(), 1);
        assert_eq!(tracker.connected_dial_addresses().len(), 1);

        let info = &tracker.connected_peers[&peer_id];
        assert_eq!(info.ip, Some("1.2.3.4".parse().unwrap()));
        assert!(matches!(info.direction, ConnectionDirection::Outbound));
    }

    #[test]
    fn test_accept_inbound_connection() {
        let mut tracker = ConnectionTracker::new(HashSet::new());
        let peer_id = PeerId::random();
        let endpoint = make_listener_endpoint("/ip4/5.6.7.8/tcp/12345");

        let action = tracker.handle_established(peer_id, &endpoint);
        assert!(matches!(action, ConnectionAction::Accept(_)));
        assert_eq!(tracker.connected_peers.len(), 1);
        assert_eq!(
            tracker.connected_dial_addresses().len(),
            0,
            "inbound connections should not be added to dial addresses"
        );

        let info = &tracker.connected_peers[&peer_id];
        assert_eq!(info.ip, Some("5.6.7.8".parse().unwrap()));
        assert!(matches!(info.direction, ConnectionDirection::Inbound));
    }

    #[test]
    fn mapped_ipv6_obeys_ipv4_blocklist() {
        let mut tracker = ConnectionTracker::new(HashSet::from(["1.2.3.4".parse().unwrap()]));
        let endpoint = make_dialer_endpoint("/ip6/::ffff:1.2.3.4/tcp/46884");
        assert!(matches!(
            tracker.handle_established(PeerId::random(), &endpoint),
            ConnectionAction::Block
        ));
    }

    #[test]
    fn test_block_connection_from_blocked_ip() {
        let blocked: HashSet<IpAddr> = ["1.2.3.4"]
            .iter()
            .filter_map(|ip| ip.parse().ok())
            .collect();
        let mut tracker = ConnectionTracker::new(blocked);
        let peer_id = PeerId::random();
        let endpoint = make_dialer_endpoint("/ip4/1.2.3.4/tcp/46884");

        let action = tracker.handle_established(peer_id, &endpoint);
        assert!(matches!(action, ConnectionAction::Block));
        assert_eq!(
            tracker.connected_peers.len(),
            0,
            "blocked peer should not be tracked"
        );
    }

    #[test]
    fn test_allow_connection_from_non_blocked_ip() {
        let blocked: HashSet<IpAddr> = ["1.2.3.4"]
            .iter()
            .filter_map(|ip| ip.parse().ok())
            .collect();
        let mut tracker = ConnectionTracker::new(blocked);
        let peer_id = PeerId::random();
        let endpoint = make_dialer_endpoint("/ip4/5.6.7.8/tcp/46884");

        let action = tracker.handle_established(peer_id, &endpoint);
        assert!(matches!(action, ConnectionAction::Accept(_)));
        assert_eq!(tracker.connected_peers.len(), 1);
    }

    #[test]
    fn test_handle_closed_removes_peer_when_last_connection_closes() {
        let mut tracker = ConnectionTracker::new(HashSet::new());
        let peer_id = PeerId::random();
        let endpoint = make_dialer_endpoint("/ip4/1.2.3.4/tcp/46884");

        tracker.handle_established(peer_id, &endpoint);
        assert_eq!(tracker.connected_peers.len(), 1);
        assert_eq!(tracker.connected_dial_addresses().len(), 1);

        tracker.handle_closed(&peer_id, 0);
        assert_eq!(tracker.connected_peers.len(), 0);
        assert_eq!(tracker.connected_dial_addresses().len(), 0);
        assert!(tracker.dial_peer_ids.is_empty());
    }

    /// Closing one of two connections to a peer released its dial
    /// address, so the reconnector dialed the still connected peer
    /// again on every close.
    #[test]
    fn test_closing_one_of_two_connections_keeps_peer_connected() {
        let mut tracker = ConnectionTracker::new(HashSet::new());
        let peer_id = PeerId::random();
        let endpoint = make_dialer_endpoint("/ip4/1.2.3.4/tcp/46884");
        tracker.handle_established(peer_id, &endpoint);
        tracker.handle_established(peer_id, &endpoint);

        tracker.handle_closed(&peer_id, 1);

        assert_eq!(tracker.connected_peers.len(), 1);
        assert_eq!(
            tracker.connected_dial_addresses(),
            vec!["/ip4/1.2.3.4/tcp/46884".parse::<Multiaddr>().unwrap()],
            "a dial peer with a connection still open must not be redialed"
        );
    }

    /// A dial peer that is connected to us inbound is connected: the reconnector
    /// must not open a second, outbound connection to it.
    #[test]
    fn test_dial_peer_connected_inbound_counts_as_connected() {
        let mut tracker = ConnectionTracker::new(HashSet::new())
            .with_pinned_dials(HashSet::from(["/ip4/1.2.3.4/tcp/46884".parse().unwrap()]));
        let peer_id = PeerId::random();
        let dial_endpoint = make_dialer_endpoint("/ip4/1.2.3.4/tcp/46884");

        // Learn the dial address's peer from an earlier outbound connection.
        tracker.handle_established(peer_id, &dial_endpoint);
        tracker.handle_closed(&peer_id, 0);
        assert!(tracker.connected_dial_addresses().is_empty());

        // The peer now connects to us instead.
        tracker.handle_established(peer_id, &make_listener_endpoint("/ip4/1.2.3.4/tcp/51234"));

        assert_eq!(
            tracker.connected_dial_addresses(),
            vec!["/ip4/1.2.3.4/tcp/46884".parse::<Multiaddr>().unwrap()]
        );
    }

    #[test]
    fn test_handle_closed_inbound_preserves_dial_addresses() {
        let mut tracker = ConnectionTracker::new(HashSet::new());

        let outbound_peer = PeerId::random();
        let outbound_endpoint = make_dialer_endpoint("/ip4/1.2.3.4/tcp/46884");
        tracker.handle_established(outbound_peer, &outbound_endpoint);

        let inbound_peer = PeerId::random();
        let inbound_endpoint = make_listener_endpoint("/ip4/5.6.7.8/tcp/12345");
        tracker.handle_established(inbound_peer, &inbound_endpoint);

        assert_eq!(tracker.connected_peers.len(), 2);
        assert_eq!(tracker.connected_dial_addresses().len(), 1);

        tracker.handle_closed(&inbound_peer, 0);
        assert_eq!(tracker.connected_peers.len(), 1);
        assert_eq!(
            tracker.connected_dial_addresses().len(),
            1,
            "closing inbound should not remove outbound dial address"
        );
    }

    #[test]
    fn test_get_peer_infos_returns_connected_peers() {
        let mut tracker = ConnectionTracker::new(HashSet::new());

        let peer_a = PeerId::random();
        let peer_b = PeerId::random();
        tracker.handle_established(peer_a, &make_dialer_endpoint("/ip4/1.2.3.4/tcp/46884"));
        tracker.handle_established(peer_b, &make_listener_endpoint("/ip4/5.6.7.8/tcp/12345"));

        let infos = tracker.get_peer_infos();
        assert_eq!(infos.len(), 2);

        let ips: Vec<Option<String>> = infos.iter().map(|info| info.ip.clone()).collect();
        assert!(ips.contains(&Some("1.2.3.4".to_string())));
        assert!(ips.contains(&Some("5.6.7.8".to_string())));
    }

    #[test]
    fn test_extract_ip_from_multiaddr_ipv4() {
        let addr: Multiaddr = "/ip4/192.168.1.1/tcp/8080".parse().unwrap();
        assert_eq!(
            extract_ip_from_multiaddr(&addr),
            Some("192.168.1.1".parse().unwrap())
        );
    }

    #[test]
    fn test_extract_ip_from_multiaddr_ipv6() {
        let addr: Multiaddr = "/ip6/::1/tcp/8080".parse().unwrap();
        assert_eq!(
            extract_ip_from_multiaddr(&addr),
            Some("::1".parse().unwrap())
        );
    }

    #[test]
    fn test_blocked_outbound_does_not_leave_stale_dial_address() {
        let blocked: HashSet<IpAddr> = ["1.2.3.4"]
            .iter()
            .filter_map(|ip| ip.parse().ok())
            .collect();
        let mut tracker = ConnectionTracker::new(blocked);
        let peer_id = PeerId::random();
        let endpoint = make_dialer_endpoint("/ip4/1.2.3.4/tcp/46884");

        let action = tracker.handle_established(peer_id, &endpoint);
        assert!(matches!(action, ConnectionAction::Block));
        assert_eq!(
            tracker.connected_dial_addresses().len(),
            0,
            "blocked outbound should not leave a stale dial address"
        );
    }

    #[test]
    fn test_duplicate_outbound_not_added_twice() {
        let mut tracker = ConnectionTracker::new(HashSet::new());
        let peer_a = PeerId::random();
        let peer_b = PeerId::random();
        let endpoint = make_dialer_endpoint("/ip4/1.2.3.4/tcp/46884");

        tracker.handle_established(peer_a, &endpoint);
        tracker.handle_established(peer_b, &endpoint);

        assert_eq!(
            tracker.connected_dial_addresses().len(),
            1,
            "same address should not be added twice"
        );
    }

    #[test]
    fn test_ping_failures_count_consecutively_per_connection() {
        let mut tracker = ConnectionTracker::new(HashSet::new());
        let connection = ConnectionId::new_unchecked(1);

        assert_eq!(tracker.record_ping_failure(connection), 1);
        assert_eq!(tracker.record_ping_failure(connection), 2);
        assert_eq!(
            tracker.record_ping_failure(connection),
            PING_FAILURE_THRESHOLD
        );
    }

    #[test]
    fn test_ping_failures_are_tracked_independently_per_connection() {
        let mut tracker = ConnectionTracker::new(HashSet::new());
        let failing = ConnectionId::new_unchecked(1);
        let sibling = ConnectionId::new_unchecked(2);

        tracker.record_ping_failure(failing);
        tracker.record_ping_failure(failing);

        assert_eq!(tracker.record_ping_failure(sibling), 1);
    }

    #[test]
    fn test_clearing_ping_failures_restarts_the_count() {
        let mut tracker = ConnectionTracker::new(HashSet::new());
        let connection = ConnectionId::new_unchecked(1);
        tracker.record_ping_failure(connection);
        tracker.record_ping_failure(connection);

        tracker.clear_ping_failures(connection);

        assert_eq!(tracker.record_ping_failure(connection), 1);
    }

    #[test]
    fn test_connections_total_counts_accepted_connections_only() {
        let blocked: HashSet<IpAddr> = ["5.6.7.8"]
            .iter()
            .filter_map(|ip| ip.parse().ok())
            .collect();
        let mut tracker = ConnectionTracker::new(blocked);
        let peer_id = PeerId::random();

        tracker.handle_established(peer_id, &make_dialer_endpoint("/ip4/1.2.3.4/tcp/46884"));
        tracker.handle_established(peer_id, &make_dialer_endpoint("/ip4/1.2.3.4/tcp/46884"));
        tracker.handle_established(
            PeerId::random(),
            &make_dialer_endpoint("/ip4/5.6.7.8/tcp/46884"),
        );

        assert_eq!(tracker.connections_total(), 2);
        assert_eq!(tracker.connected_peer_count(), 1);
    }

    #[test]
    fn test_outbound_dns_peer_blocks_victim_ip_reflection_and_substitutes_wildcard() {
        let mut tracker = ConnectionTracker::new(HashSet::new());
        let local_peer = PeerId::random();
        let requester_peer = PeerId::random();
        let evil_peer = PeerId::random();
        let connection_id = ConnectionId::new_unchecked(10);

        tracker.handle_established(
            evil_peer,
            &make_dialer_endpoint("/dns4/evil.example/tcp/6884"),
        );
        tracker.track_outbound_dns_connection(evil_peer, connection_id);

        let resolved = tracker.record_resolved_dns_ips(
            &evil_peer,
            connection_id,
            vec!["203.0.114.5".parse().unwrap()],
        );
        assert_eq!(
            resolved,
            ResolvedDnsAction::Recorded {
                resolved_ip: "203.0.114.5".parse().unwrap(),
                reachable_addr: None,
                ip_newly_resolved: true,
            }
        );

        let victim_addrs: Vec<Multiaddr> = vec![
            "/ip4/198.51.100.9/tcp/6884".parse().unwrap(),
            "/ip4/1.1.1.1/tcp/6884".parse().unwrap(),
        ];
        assert!(
            tracker
                .record_peer_listen_addrs(&evil_peer, &victim_addrs)
                .is_none()
        );
        assert!(tracker.reachable_peer_addresses().is_empty());

        let wildcard_addrs: Vec<Multiaddr> = vec![
            "/ip4/1.1.1.1/tcp/6884".parse().unwrap(),
            "/ip4/0.0.0.0/tcp/6884".parse().unwrap(),
        ];
        let derived = tracker
            .record_peer_listen_addrs(&evil_peer, &wildcard_addrs)
            .expect("wildcard bind should substitute verified DNS IP");
        assert_eq!(
            derived.to_string(),
            format!("/ip4/203.0.114.5/tcp/6884/p2p/{evil_peer}")
        );

        let gossiped = filter_addresses_for_gossip(
            &tracker.reachable_peer_addresses(),
            &requester_peer,
            Some("8.8.4.10".parse().unwrap()),
            None,
            &local_peer,
            &HashSet::new(),
            tracker.blocked_ips_ref(),
            true,
        );
        assert_eq!(
            gossiped,
            vec![format!("/ip4/203.0.114.5/tcp/6884/p2p/{evil_peer}")]
        );
    }

    #[test]
    fn test_outbound_dns_peer_advertising_loopback_never_escalates_to_loopback_scope() {
        let mut tracker = ConnectionTracker::new(HashSet::new());
        let local_peer = PeerId::random();
        let node_a = PeerId::random();
        let node_b = PeerId::random();
        let node_c = PeerId::random();
        let connection_a = ConnectionId::new_unchecked(11);
        let connection_b = ConnectionId::new_unchecked(12);

        // Case 1: peer advertises loopback alongside 0.0.0.0 wildcard.
        tracker.handle_established(node_a, &make_dialer_endpoint("/dns4/node-a/tcp/6884"));
        tracker.track_outbound_dns_connection(node_a, connection_a);
        let resolved_a = tracker.record_resolved_dns_ips(
            &node_a,
            connection_a,
            vec!["172.18.0.2".parse().unwrap()],
        );
        assert_eq!(
            resolved_a,
            ResolvedDnsAction::Recorded {
                resolved_ip: "172.18.0.2".parse().unwrap(),
                reachable_addr: None,
                ip_newly_resolved: true,
            }
        );
        let derived_a = tracker
            .record_peer_listen_addrs(
                &node_a,
                &[
                    "/ip4/127.0.0.1/tcp/6884".parse().unwrap(),
                    "/ip4/0.0.0.0/tcp/6884".parse().unwrap(),
                ],
            )
            .expect("wildcard should substitute 172.18.0.2");
        assert_eq!(
            derived_a.to_string(),
            format!("/ip4/172.18.0.2/tcp/6884/p2p/{node_a}")
        );
        assert_eq!(
            tracker.peer_ip(&node_a),
            Some("172.18.0.2".parse().unwrap())
        );

        let node_c_addr = format!("/ip4/172.18.0.3/tcp/6884/p2p/{node_c}");
        let accepted_a = filter_received_peer_addresses(
            &[node_c_addr.clone(), "/ip4/127.0.0.1/tcp/6884".to_string()],
            tracker.peer_ip(&node_a),
            &local_peer,
            &HashSet::new(),
            tracker.blocked_ips_ref(),
            true,
        );
        assert_eq!(accepted_a, vec![node_c_addr.parse::<Multiaddr>().unwrap()]);

        // Case 2: peer advertises ONLY 127.0.0.1 (no wildcard, no 172.18.0.2).
        tracker.handle_established(node_b, &make_dialer_endpoint("/dns4/node-b/tcp/6884"));
        tracker.track_outbound_dns_connection(node_b, connection_b);
        tracker.record_resolved_dns_ips(&node_b, connection_b, vec!["172.18.0.2".parse().unwrap()]);
        assert!(
            tracker
                .record_peer_listen_addrs(&node_b, &["/ip4/127.0.0.1/tcp/6884".parse().unwrap()])
                .is_none()
        );
        assert_eq!(
            tracker.peer_ip(&node_b),
            Some("172.18.0.2".parse().unwrap())
        );

        let accepted_b = filter_received_peer_addresses(
            &[node_c_addr.clone(), "/ip4/127.0.0.1/tcp/6884".to_string()],
            tracker.peer_ip(&node_b),
            &local_peer,
            &HashSet::new(),
            tracker.blocked_ips_ref(),
            true,
        );
        assert_eq!(accepted_b, vec![node_c_addr.parse::<Multiaddr>().unwrap()]);
    }

    #[test]
    fn test_outbound_dns_peer_resolving_to_blocked_ip_triggers_block() {
        let blocked_ip: IpAddr = "172.18.0.99".parse().unwrap();
        let mut tracker = ConnectionTracker::new(HashSet::from([blocked_ip]));
        let bad_peer = PeerId::random();
        let connection_id = ConnectionId::new_unchecked(13);

        tracker.handle_established(
            bad_peer,
            &make_dialer_endpoint("/dns4/bad.example/tcp/6884"),
        );
        tracker.track_outbound_dns_connection(bad_peer, connection_id);

        let action = tracker.record_resolved_dns_ips(
            &bad_peer,
            connection_id,
            vec!["172.18.0.2".parse().unwrap(), blocked_ip],
        );
        assert_eq!(action, ResolvedDnsAction::Block(blocked_ip));
        assert_eq!(tracker.peer_ip(&bad_peer), None);
        assert_eq!(tracker.connected_peer_count(), 0);
        assert!(tracker.reachable_peer_addresses().is_empty());
    }

    #[test]
    fn test_outbound_dns_resolution_and_identify_are_order_independent() {
        let listen_addrs: Vec<Multiaddr> = vec![
            "/ip4/127.0.0.1/tcp/6884".parse().unwrap(),
            "/ip4/172.18.0.2/tcp/6884".parse().unwrap(),
        ];
        let resolved_ips: Vec<IpAddr> = vec!["172.18.0.2".parse().unwrap()];
        let node_a = PeerId::random();
        let connection_id = ConnectionId::new_unchecked(14);
        let expected_addr: Multiaddr = format!("/ip4/172.18.0.2/tcp/6884/p2p/{node_a}")
            .parse()
            .unwrap();

        // Order A: identify arrives before async DNS resolution completes.
        let mut tracker_identify_first = ConnectionTracker::new(HashSet::new());
        tracker_identify_first
            .handle_established(node_a, &make_dialer_endpoint("/dns4/node-a/tcp/6884"));
        tracker_identify_first.track_outbound_dns_connection(node_a, connection_id);
        assert!(
            tracker_identify_first
                .record_peer_listen_addrs(&node_a, &listen_addrs)
                .is_none()
        );
        assert_eq!(tracker_identify_first.peer_ip(&node_a), None);

        let action_a = tracker_identify_first.record_resolved_dns_ips(
            &node_a,
            connection_id,
            resolved_ips.clone(),
        );
        assert_eq!(
            action_a,
            ResolvedDnsAction::Recorded {
                resolved_ip: "172.18.0.2".parse().unwrap(),
                reachable_addr: Some(expected_addr.clone()),
                ip_newly_resolved: true,
            }
        );

        // Order B: async DNS resolution completes before identify arrives.
        let mut tracker_dns_first = ConnectionTracker::new(HashSet::new());
        tracker_dns_first
            .handle_established(node_a, &make_dialer_endpoint("/dns4/node-a/tcp/6884"));
        tracker_dns_first.track_outbound_dns_connection(node_a, connection_id);
        let action_b =
            tracker_dns_first.record_resolved_dns_ips(&node_a, connection_id, resolved_ips);
        assert_eq!(
            action_b,
            ResolvedDnsAction::Recorded {
                resolved_ip: "172.18.0.2".parse().unwrap(),
                reachable_addr: None,
                ip_newly_resolved: true,
            }
        );
        let derived_b = tracker_dns_first
            .record_peer_listen_addrs(&node_a, &listen_addrs)
            .expect("identify should derive reachable address from verified DNS IP");
        assert_eq!(derived_b, expected_addr);

        assert_eq!(
            tracker_identify_first.peer_ip(&node_a),
            tracker_dns_first.peer_ip(&node_a)
        );
        assert_eq!(
            tracker_identify_first.reachable_peer_addresses(),
            tracker_dns_first.reachable_peer_addresses()
        );
    }

    #[test]
    fn test_inbound_peer_never_uses_unverified_listen_addrs() {
        let mut tracker = ConnectionTracker::new(HashSet::new());
        let inbound_ip_peer = PeerId::random();
        let inbound_dns_peer = PeerId::random();

        tracker.handle_established(
            inbound_ip_peer,
            &make_listener_endpoint("/ip4/192.168.1.50/tcp/51234"),
        );
        let spoofed_addrs: Vec<Multiaddr> = vec!["/ip4/203.0.114.9/tcp/6884".parse().unwrap()];
        assert!(
            tracker
                .record_peer_listen_addrs(&inbound_ip_peer, &spoofed_addrs)
                .is_none()
        );
        assert_eq!(
            tracker.peer_ip(&inbound_ip_peer),
            Some("192.168.1.50".parse().unwrap())
        );

        tracker.handle_established(
            inbound_dns_peer,
            &make_listener_endpoint("/dns4/spoofed.example/tcp/51234"),
        );
        let advertised_private: Vec<Multiaddr> = vec!["/ip4/172.18.0.2/tcp/6884".parse().unwrap()];
        assert!(
            tracker
                .record_peer_listen_addrs(&inbound_dns_peer, &advertised_private)
                .is_none()
        );
        assert_eq!(tracker.peer_ip(&inbound_dns_peer), None);
        assert!(tracker.reachable_peer_addresses().is_empty());
    }
}
