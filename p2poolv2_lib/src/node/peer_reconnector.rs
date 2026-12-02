// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Manages reconnection attempts to static `dial_peers` and dynamic peers
//! learned from PEX, DNS seeds, and persisted peer storage.
//!
//! Static `dial_peers` stay pinned permanently and are always dialed with
//! exponential backoff (capped at `RECONNECT_MAX_DELAY_SECS`). Dynamic peers
//! are bounded by `max_known_peers`, dialed only while active outbound
//! connections are below `target_outbound_peers`, and evicted after
//! `MAX_DYNAMIC_DIAL_FAILURES` consecutive failures.

use crate::node::pex::{
    IpScope, classify_ip, extract_endpoint_from_multiaddr, extract_peer_id_from_multiaddr,
};
use libp2p::swarm::DialError;
use libp2p::{Multiaddr, PeerId};
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::Instant;
use tracing::{debug, warn};

/// Initial delay before first reconnect attempt
const RECONNECT_INITIAL_DELAY_SECS: u64 = 5;

/// Maximum delay between reconnect attempts (backoff cap)
const RECONNECT_MAX_DELAY_SECS: u64 = 300;

/// How often the reconnect check runs
const RECONNECT_CHECK_INTERVAL_SECS: u64 = 5;

/// Default target outbound peer count when constructed via `PeerReconnector::new`.
const DEFAULT_TARGET_OUTBOUND_PEERS: u32 = 8;

/// Default maximum dynamic peer table size when constructed via `PeerReconnector::new`.
const DEFAULT_MAX_KNOWN_PEERS: usize = 256;

/// Consecutive dial failures after which a dynamic peer is evicted from the
/// peer table to make room for fresh peers.
pub const MAX_DYNAMIC_DIAL_FAILURES: u32 = 6;

/// Maximum dynamic peers allowed from a single public subnet (IPv4 /16 or
/// IPv6 /32) to prevent a single hosting prefix from eclipsing the peer table.
/// Loopback and private addresses are exempt so local multi-node tests and LAN
/// deployments are unaffected.
pub const MAX_DYNAMIC_PEERS_PER_SUBNET: usize = 4;

/// Public subnet bucket used to cap dynamic peers from the same IPv4 /16 or
/// IPv6 /32 prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PublicSubnetBucket {
    Ipv4Slash16(u8, u8),
    Ipv6Slash32(u16, u16),
}

/// Extract the public subnet bucket for `address`, or `None` for loopback,
/// private, or non-IP multiaddrs (which are not subject to the public cap).
fn public_subnet_bucket(address: &Multiaddr) -> Option<PublicSubnetBucket> {
    let (ip, _) = extract_endpoint_from_multiaddr(address)?;
    if classify_ip(ip) != IpScope::Public {
        return None;
    }
    match ip {
        IpAddr::V4(ipv4) => {
            let octets = ipv4.octets();
            Some(PublicSubnetBucket::Ipv4Slash16(octets[0], octets[1]))
        }
        IpAddr::V6(ipv6) => {
            if let Some(mapped_v4) = ipv6.to_ipv4_mapped() {
                let octets = mapped_v4.octets();
                Some(PublicSubnetBucket::Ipv4Slash16(octets[0], octets[1]))
            } else {
                let segments = ipv6.segments();
                Some(PublicSubnetBucket::Ipv6Slash32(segments[0], segments[1]))
            }
        }
    }
}

/// Backoff state for a single dial address.
struct PeerBackoff {
    address: Multiaddr,
    current_delay: Duration,
    next_attempt_at: Instant,
}

impl PeerBackoff {
    fn new(address: Multiaddr) -> Self {
        Self {
            address,
            current_delay: Duration::from_secs(RECONNECT_INITIAL_DELAY_SECS),
            next_attempt_at: Instant::now(),
        }
    }

    fn is_ready(&self) -> bool {
        Instant::now() >= self.next_attempt_at
    }

    /// Schedule the next attempt at now + current_delay. Called when a dial
    /// is initiated so we don't retry again until the backoff expires.
    fn schedule_next_attempt(&mut self) {
        self.next_attempt_at = Instant::now() + self.current_delay;
    }

    /// Double the backoff delay and schedule the next attempt.
    fn record_failure(&mut self) {
        let max_delay = Duration::from_secs(RECONNECT_MAX_DELAY_SECS);
        self.current_delay = (self.current_delay * 2).min(max_delay);
        self.next_attempt_at = Instant::now() + self.current_delay;
        warn!(
            address = %self.address,
            next_retry_secs = self.current_delay.as_secs(),
            "Reconnect failed, backing off"
        );
    }

    /// Back to the initial delay, and no attempt held back: the one scheduled
    /// when the dial started could be minutes away after a run of failures, and
    /// a peer that drops again should be redialled at the next check.
    fn reset_backoff(&mut self) {
        self.current_delay = Duration::from_secs(RECONNECT_INITIAL_DELAY_SECS);
        self.next_attempt_at = Instant::now();
        debug!(address = %self.address, "Reconnect backoff reset on successful connection");
    }
}

/// Entry in the bounded dynamic peer table learned via PEX, DNS seeds, or
/// persisted storage.
struct DynamicPeerEntry {
    backoff: PeerBackoff,
    consecutive_failures: u32,
    /// True once this address has succeeded in an outbound connection or been
    /// loaded from a persisted reachable-peers file.
    reachable: bool,
}

impl DynamicPeerEntry {
    fn new(address: Multiaddr, reachable: bool) -> Self {
        Self {
            backoff: PeerBackoff::new(address),
            consecutive_failures: 0,
            reachable,
        }
    }
}

/// Whether two multiaddrs refer to the same peer endpoint (exact match or
/// identical `(ip, tcp_port)`).
fn same_peer_address(left: &Multiaddr, right: &Multiaddr) -> bool {
    if left == right {
        return true;
    }
    match (
        extract_endpoint_from_multiaddr(left),
        extract_endpoint_from_multiaddr(right),
    ) {
        (Some(left_endpoint), Some(right_endpoint)) => left_endpoint == right_endpoint,
        _ => false,
    }
}

/// Whether `address` is already represented in the connected addresses,
/// connected endpoints, or connected peer IDs.
fn is_address_connected(
    address: &Multiaddr,
    connected_addresses: &[Multiaddr],
    connected_endpoints: &HashSet<(IpAddr, u16)>,
    connected_peer_ids: &HashSet<PeerId>,
) -> bool {
    if connected_addresses.contains(address) {
        return true;
    }
    if let Some(endpoint) = extract_endpoint_from_multiaddr(address)
        && connected_endpoints.contains(&endpoint)
    {
        return true;
    }
    if let Some(peer_id) = extract_peer_id_from_multiaddr(address)
        && connected_peer_ids.contains(&peer_id)
    {
        return true;
    }
    false
}

/// Tracks static `dial_peers` and dynamic peers and manages reconnection with
/// exponential backoff.
pub struct PeerReconnector {
    static_peers: Vec<PeerBackoff>,
    dynamic_peers: Vec<DynamicPeerEntry>,
    target_outbound_peers: u32,
    max_known_peers: usize,
    dirty: bool,
}

impl PeerReconnector {
    /// Create a reconnector from the configured `dial_peers` address strings
    /// using default dynamic peer limits. Invalid multiaddrs are logged and
    /// skipped.
    pub fn new(dial_peers: &[String]) -> Self {
        Self::with_limits(
            dial_peers,
            DEFAULT_TARGET_OUTBOUND_PEERS,
            DEFAULT_MAX_KNOWN_PEERS,
        )
    }

    /// Create a reconnector with explicit `target_outbound_peers` and
    /// `max_known_peers` bounds for dynamic peers.
    pub fn with_limits(
        dial_peers: &[String],
        target_outbound_peers: u32,
        max_known_peers: usize,
    ) -> Self {
        let static_peers = dial_peers
            .iter()
            .filter_map(|addr_str| match addr_str.parse::<Multiaddr>() {
                Ok(addr) => Some(PeerBackoff::new(addr)),
                Err(error) => {
                    warn!(
                        address = addr_str.as_str(),
                        %error,
                        "Skipping invalid dial_peer address for reconnector"
                    );
                    None
                }
            })
            .collect();
        Self {
            static_peers,
            dynamic_peers: Vec::with_capacity(max_known_peers.min(32)),
            target_outbound_peers,
            max_known_peers,
            dirty: false,
        }
    }

    /// Returns the check interval for the reconnect timer.
    pub fn check_interval() -> Duration {
        Duration::from_secs(RECONNECT_CHECK_INTERVAL_SECS)
    }

    /// Returns true if there are any static or dynamic peers to manage.
    pub fn has_peers(&self) -> bool {
        !self.static_peers.is_empty() || !self.dynamic_peers.is_empty()
    }

    /// Number of dynamic peers currently in the bounded table.
    pub fn dynamic_peer_count(&self) -> usize {
        self.dynamic_peers.len()
    }

    /// Configured target number of outbound peer connections.
    pub fn target_outbound_peers(&self) -> u32 {
        self.target_outbound_peers
    }

    /// Insert a dynamic peer address into the bounded table if it is not
    /// already present as a static or dynamic peer.
    ///
    /// When the table is at `max_known_peers`, unproven entries with the most
    /// failures are evicted first; proven reachable peers are never evicted
    /// solely to admit newly gossiped unproven addresses.
    pub fn add_dynamic_peer(&mut self, address: Multiaddr, mark_reachable: bool) -> bool {
        if self.max_known_peers == 0 {
            return false;
        }
        if self
            .static_peers
            .iter()
            .any(|peer| same_peer_address(&peer.address, &address))
        {
            return false;
        }
        if let Some(existing) = self
            .dynamic_peers
            .iter_mut()
            .find(|entry| same_peer_address(&entry.backoff.address, &address))
        {
            if mark_reachable && !existing.reachable {
                existing.reachable = true;
                self.dirty = true;
            }
            return false;
        }

        if let Some(bucket) = public_subnet_bucket(&address) {
            let same_subnet_count = self
                .dynamic_peers
                .iter()
                .filter(|entry| public_subnet_bucket(&entry.backoff.address) == Some(bucket))
                .count();
            if same_subnet_count >= MAX_DYNAMIC_PEERS_PER_SUBNET {
                if !mark_reachable {
                    return false;
                }
                let replaceable = self
                    .dynamic_peers
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| {
                        !entry.reachable
                            && public_subnet_bucket(&entry.backoff.address) == Some(bucket)
                    })
                    .max_by_key(|(_, entry)| entry.consecutive_failures)
                    .map(|(index, _)| index);
                match replaceable {
                    Some(index) => {
                        self.dynamic_peers.swap_remove(index);
                    }
                    None => return false,
                }
            }
        }

        if self.dynamic_peers.len() >= self.max_known_peers {
            let eviction_index = self.select_eviction_index(mark_reachable);
            match eviction_index {
                Some(index) => {
                    let removed = self.dynamic_peers.swap_remove(index);
                    if removed.reachable {
                        self.dirty = true;
                    }
                }
                None => return false,
            }
        }

        if mark_reachable {
            self.dirty = true;
        }
        self.dynamic_peers
            .push(DynamicPeerEntry::new(address, mark_reachable));
        true
    }

    /// Insert multiple dynamic peer addresses, returning how many new entries
    /// were added.
    pub fn add_dynamic_peers(
        &mut self,
        addresses: impl IntoIterator<Item = Multiaddr>,
        mark_reachable: bool,
    ) -> usize {
        let mut added = 0;
        for address in addresses {
            if self.add_dynamic_peer(address, mark_reachable) {
                added += 1;
            }
        }
        added
    }

    /// Pick an index in `dynamic_peers` to evict when at capacity.
    fn select_eviction_index(&self, incoming_reachable: bool) -> Option<usize> {
        let worst_unproven = self
            .dynamic_peers
            .iter()
            .enumerate()
            .filter(|(_, entry)| !entry.reachable)
            .max_by_key(|(_, entry)| entry.consecutive_failures)
            .map(|(index, _)| index);
        if worst_unproven.is_some() {
            return worst_unproven;
        }
        if incoming_reachable {
            return self
                .dynamic_peers
                .iter()
                .enumerate()
                .max_by_key(|(_, entry)| entry.consecutive_failures)
                .map(|(index, _)| index);
        }
        self.dynamic_peers
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.consecutive_failures > 0)
            .max_by_key(|(_, entry)| entry.consecutive_failures)
            .map(|(index, _)| index)
    }

    /// Return reachable dynamic peer addresses suitable for persistence or PEX
    /// gossip fallback.
    pub fn reachable_dynamic_addresses(&self) -> Vec<Multiaddr> {
        let mut result = Vec::with_capacity(self.dynamic_peers.len());
        for entry in &self.dynamic_peers {
            if entry.reachable {
                result.push(entry.backoff.address.clone());
            }
        }
        result
    }

    /// Return whether reachable dynamic peer state changed since the last save,
    /// Returns true when reachable dynamic peers have changed since the last save.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// clearing the dirty flag.
    pub fn take_dirty(&mut self) -> bool {
        let was_dirty = self.dirty;
        self.dirty = false;
        was_dirty
    }

    /// Returns static and dynamic addresses ready for a dial attempt.
    ///
    /// Static `dial_peers` are always dialed when ready and unconnected.
    /// Dynamic peers are dialed only while `active_outbound_count` is below
    /// `target_outbound_peers`.
    pub fn addresses_to_dial(
        &mut self,
        connected_addresses: &[Multiaddr],
        connected_peer_ids: &HashSet<PeerId>,
        active_outbound_count: u32,
    ) -> Vec<Multiaddr> {
        let connected_endpoints: HashSet<(IpAddr, u16)> = connected_addresses
            .iter()
            .filter_map(extract_endpoint_from_multiaddr)
            .collect();

        let mut result =
            Vec::with_capacity(self.static_peers.len() + self.target_outbound_peers as usize);
        for peer_backoff in &mut self.static_peers {
            if peer_backoff.is_ready()
                && !is_address_connected(
                    &peer_backoff.address,
                    connected_addresses,
                    &connected_endpoints,
                    connected_peer_ids,
                )
            {
                result.push(peer_backoff.address.clone());
                peer_backoff.schedule_next_attempt();
            }
        }

        let mut remaining_dynamic_slots =
            self.target_outbound_peers
                .saturating_sub(active_outbound_count) as usize;
        for entry in &mut self.dynamic_peers {
            if remaining_dynamic_slots > 0
                && entry.backoff.is_ready()
                && !is_address_connected(
                    &entry.backoff.address,
                    connected_addresses,
                    &connected_endpoints,
                    connected_peer_ids,
                )
            {
                result.push(entry.backoff.address.clone());
                entry.backoff.schedule_next_attempt();
                remaining_dynamic_slots -= 1;
            }
        }

        result
    }

    /// Returns addresses that are ready for a reconnect attempt and are not
    /// currently connected. Each returned address has its next attempt scheduled
    /// so it will not be returned again until the backoff expires.
    pub fn addresses_to_reconnect(&mut self, connected_addresses: &[Multiaddr]) -> Vec<Multiaddr> {
        self.addresses_to_dial(connected_addresses, &HashSet::new(), 0)
    }

    /// Record a failed dial attempt for the given address.
    ///
    /// Static peers back off exponentially and are never evicted. Dynamic peers
    /// back off and are evicted once they hit `MAX_DYNAMIC_DIAL_FAILURES`
    /// consecutive failures.
    pub fn record_dial_failure(&mut self, address: &Multiaddr) {
        if let Some(peer_backoff) = self
            .static_peers
            .iter_mut()
            .find(|peer_backoff| same_peer_address(&peer_backoff.address, address))
        {
            peer_backoff.record_failure();
            return;
        }

        if let Some(index) = self
            .dynamic_peers
            .iter()
            .position(|entry| same_peer_address(&entry.backoff.address, address))
        {
            let entry = &mut self.dynamic_peers[index];
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            entry.backoff.record_failure();
            if entry.consecutive_failures >= MAX_DYNAMIC_DIAL_FAILURES {
                let evicted = self.dynamic_peers.swap_remove(index);
                warn!(
                    address = %evicted.backoff.address,
                    failures = evicted.consecutive_failures,
                    "Evicting dynamic peer after repeated dial failures"
                );
                if evicted.reachable {
                    self.dirty = true;
                }
            }
        }
    }

    /// Immediately evict a dynamic peer address (for example when a dial hits
    /// our own local peer ID). Static peers are never evicted.
    fn evict_dynamic_peer(&mut self, address: &Multiaddr) {
        if let Some(index) = self
            .dynamic_peers
            .iter()
            .position(|entry| same_peer_address(&entry.backoff.address, address))
        {
            let evicted = self.dynamic_peers.swap_remove(index);
            if evicted.reachable {
                self.dirty = true;
            }
        }
    }

    /// Record a dial that started but did not connect, as reported by an
    /// outgoing connection error. Each configured or dynamic address the error
    /// names backs off as after a failed dial; other addresses are ignored, as
    /// are errors that name none (a dial denied by a connection limit or
    /// aborted).
    pub fn record_connection_error(&mut self, error: &DialError) {
        match error {
            DialError::Transport(attempts) => {
                for (address, _) in attempts {
                    self.record_dial_failure(address);
                }
            }
            DialError::WrongPeerId { address, .. } => {
                self.record_dial_failure(address);
            }
            DialError::LocalPeerId { address } => {
                self.evict_dynamic_peer(address);
                self.record_dial_failure(address);
            }
            _ => {}
        }
    }

    /// Reset backoff for the given address after a successful connection.
    pub fn record_dial_success(&mut self, address: &Multiaddr) {
        if let Some(peer_backoff) = self
            .static_peers
            .iter_mut()
            .find(|peer_backoff| same_peer_address(&peer_backoff.address, address))
        {
            peer_backoff.reset_backoff();
            return;
        }
        if let Some(entry) = self
            .dynamic_peers
            .iter_mut()
            .find(|entry| same_peer_address(&entry.backoff.address, address))
        {
            entry.backoff.reset_backoff();
            entry.consecutive_failures = 0;
            if !entry.reachable {
                entry.reachable = true;
                self.dirty = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::advance;

    #[tokio::test(start_paused = true)]
    async fn new_reconnector_has_peers_ready_immediately() {
        let mut reconnector = PeerReconnector::new(&["/ip4/127.0.0.1/tcp/6884".to_string()]);

        assert!(reconnector.has_peers());
        let addresses = reconnector.addresses_to_reconnect(&[]);
        assert_eq!(addresses.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn skips_connected_addresses() {
        let mut reconnector = PeerReconnector::new(&["/ip4/127.0.0.1/tcp/6884".to_string()]);

        let connected: Multiaddr = "/ip4/127.0.0.1/tcp/6884".parse().unwrap();
        let addresses = reconnector.addresses_to_reconnect(&[connected]);
        assert!(addresses.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn exponential_backoff_on_failure() {
        let mut reconnector = PeerReconnector::new(&["/ip4/127.0.0.1/tcp/6884".to_string()]);

        let address: Multiaddr = "/ip4/127.0.0.1/tcp/6884".parse().unwrap();

        // First failure: backoff doubles from 5s to 10s
        reconnector.record_dial_failure(&address);
        let addresses = reconnector.addresses_to_reconnect(&[]);
        assert!(addresses.is_empty(), "Should not be ready during backoff");

        // Advance past the 10s backoff
        advance(Duration::from_secs(11)).await;
        let addresses = reconnector.addresses_to_reconnect(&[]);
        assert_eq!(addresses.len(), 1, "Should be ready after backoff expires");

        // Second failure: backoff doubles to 20s
        reconnector.record_dial_failure(&address);
        advance(Duration::from_secs(15)).await;
        let addresses = reconnector.addresses_to_reconnect(&[]);
        assert!(addresses.is_empty(), "Should still be in 20s backoff");

        advance(Duration::from_secs(6)).await;
        let addresses = reconnector.addresses_to_reconnect(&[]);
        assert_eq!(addresses.len(), 1, "Should be ready after 20s backoff");
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_caps_at_max() {
        let mut reconnector = PeerReconnector::new(&["/ip4/127.0.0.1/tcp/6884".to_string()]);

        let address: Multiaddr = "/ip4/127.0.0.1/tcp/6884".parse().unwrap();

        // Fail many times: 5->10->20->40->80->160->300(cap)->300
        for _ in 0..10 {
            reconnector.record_dial_failure(&address);
        }

        // Advance just under the cap
        advance(Duration::from_secs(299)).await;
        let addresses = reconnector.addresses_to_reconnect(&[]);
        assert!(addresses.is_empty());

        // Advance past the cap
        advance(Duration::from_secs(2)).await;
        let addresses = reconnector.addresses_to_reconnect(&[]);
        assert_eq!(addresses.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn success_resets_backoff() {
        let mut reconnector = PeerReconnector::new(&["/ip4/127.0.0.1/tcp/6884".to_string()]);

        let address: Multiaddr = "/ip4/127.0.0.1/tcp/6884".parse().unwrap();

        // Fail several times to build up backoff
        for _ in 0..5 {
            reconnector.record_dial_failure(&address);
        }

        // Reset on success
        reconnector.record_dial_success(&address);

        // Fail once more -- should be back to initial 5->10s backoff
        reconnector.record_dial_failure(&address);
        advance(Duration::from_secs(11)).await;
        let addresses = reconnector.addresses_to_reconnect(&[]);
        assert_eq!(
            addresses.len(),
            1,
            "Backoff should have reset to initial delay"
        );
    }

    fn transport_error(address: &Multiaddr) -> DialError {
        DialError::Transport(vec![(
            address.clone(),
            libp2p::TransportError::Other(std::io::Error::from(
                std::io::ErrorKind::ConnectionRefused,
            )),
        )])
    }

    /// A configured peer whose dials start but never connect backs off
    /// instead of being redialled every check interval.
    #[tokio::test(start_paused = true)]
    async fn connection_error_backs_off() {
        let mut reconnector = PeerReconnector::new(&["/ip4/127.0.0.1/tcp/6884".to_string()]);
        let address: Multiaddr = "/ip4/127.0.0.1/tcp/6884".parse().unwrap();

        // The dial starts, then fails: 10s before the next attempt, not 5s.
        assert_eq!(
            reconnector.addresses_to_reconnect(&[]),
            vec![address.clone()]
        );
        reconnector.record_connection_error(&transport_error(&address));
        advance(Duration::from_secs(6)).await;
        assert!(reconnector.addresses_to_reconnect(&[]).is_empty());
        advance(Duration::from_secs(5)).await;
        assert_eq!(
            reconnector.addresses_to_reconnect(&[]),
            vec![address.clone()]
        );

        // It fails again: 20s.
        reconnector.record_connection_error(&transport_error(&address));
        advance(Duration::from_secs(15)).await;
        assert!(reconnector.addresses_to_reconnect(&[]).is_empty());
        advance(Duration::from_secs(6)).await;
        assert_eq!(reconnector.addresses_to_reconnect(&[]), vec![address]);
    }

    #[tokio::test(start_paused = true)]
    async fn success_resets_backoff_after_connection_errors() {
        let mut reconnector = PeerReconnector::new(&["/ip4/127.0.0.1/tcp/6884".to_string()]);
        let address: Multiaddr = "/ip4/127.0.0.1/tcp/6884".parse().unwrap();

        // Unreachable long enough to reach the 300s cap.
        for _ in 0..6 {
            reconnector.record_connection_error(&transport_error(&address));
        }

        // The peer is back: the next dial, 300s on, connects.
        advance(Duration::from_secs(301)).await;
        assert_eq!(
            reconnector.addresses_to_reconnect(&[]),
            vec![address.clone()]
        );
        reconnector.record_dial_success(&address);

        // When it drops it is redialled at once, and an error starts over at
        // 5->10s.
        assert_eq!(
            reconnector.addresses_to_reconnect(&[]),
            vec![address.clone()]
        );
        reconnector.record_connection_error(&transport_error(&address));
        advance(Duration::from_secs(9)).await;
        assert!(reconnector.addresses_to_reconnect(&[]).is_empty());
        advance(Duration::from_secs(2)).await;
        assert_eq!(reconnector.addresses_to_reconnect(&[]), vec![address]);
    }

    #[tokio::test(start_paused = true)]
    async fn connection_error_for_another_address_changes_nothing() {
        let mut reconnector = PeerReconnector::new(&["/ip4/127.0.0.1/tcp/6884".to_string()]);
        let other: Multiaddr = "/ip4/127.0.0.1/tcp/6885".parse().unwrap();

        reconnector.record_connection_error(&transport_error(&other));
        reconnector.record_connection_error(&DialError::WrongPeerId {
            obtained: libp2p::PeerId::random(),
            address: other,
        });

        // Still ready at once, and its first failure still backs off 10s.
        let address: Multiaddr = "/ip4/127.0.0.1/tcp/6884".parse().unwrap();
        assert_eq!(
            reconnector.addresses_to_reconnect(&[]),
            vec![address.clone()]
        );
        reconnector.record_connection_error(&transport_error(&address));
        advance(Duration::from_secs(11)).await;
        assert_eq!(reconnector.addresses_to_reconnect(&[]), vec![address]);
    }

    #[tokio::test(start_paused = true)]
    async fn invalid_addresses_are_skipped() {
        let mut reconnector = PeerReconnector::new(&[
            "not-a-valid-multiaddr".to_string(),
            "/ip4/127.0.0.1/tcp/6884".to_string(),
        ]);

        assert!(reconnector.has_peers());
        let addresses = reconnector.addresses_to_reconnect(&[]);
        assert_eq!(addresses.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn empty_dial_peers_has_no_peers() {
        let reconnector = PeerReconnector::new(&[]);
        assert!(!reconnector.has_peers());
    }

    #[tokio::test(start_paused = true)]
    async fn dynamic_peers_respect_target_outbound_limit() {
        let mut reconnector =
            PeerReconnector::with_limits(&["/ip4/127.0.0.1/tcp/6884".to_string()], 2, 16);
        let dyn1: Multiaddr = "/ip4/127.0.0.1/tcp/6885".parse().unwrap();
        let dyn2: Multiaddr = "/ip4/127.0.0.1/tcp/6886".parse().unwrap();
        let dyn3: Multiaddr = "/ip4/127.0.0.1/tcp/6887".parse().unwrap();
        assert!(reconnector.add_dynamic_peer(dyn1.clone(), false));
        assert!(reconnector.add_dynamic_peer(dyn2.clone(), false));
        assert!(reconnector.add_dynamic_peer(dyn3, false));

        // With 1 outbound already active and target=2, static peer is dialed
        // plus at most 1 dynamic peer.
        let dialed = reconnector.addresses_to_dial(&[], &HashSet::new(), 1);
        assert_eq!(dialed.len(), 2);
        assert_eq!(
            dialed[0],
            "/ip4/127.0.0.1/tcp/6884".parse::<Multiaddr>().unwrap()
        );
        assert_eq!(dialed[1], dyn1);

        // At or above target (2), dynamic peers are not dialed.
        let static_connected: Multiaddr = "/ip4/127.0.0.1/tcp/6884".parse().unwrap();
        let dialed_at_target =
            reconnector.addresses_to_dial(&[static_connected, dyn1], &HashSet::new(), 2);
        assert!(dialed_at_target.is_empty());

        // Dropping below target (1) dials the next ready dynamic peer.
        let dialed_next = reconnector.addresses_to_dial(
            &["/ip4/127.0.0.1/tcp/6884".parse().unwrap()],
            &HashSet::new(),
            1,
        );
        assert_eq!(dialed_next, vec![dyn2]);
    }

    #[tokio::test(start_paused = true)]
    async fn dynamic_peer_evicted_after_max_consecutive_failures() {
        let static_addr: Multiaddr = "/ip4/127.0.0.1/tcp/6884".parse().unwrap();
        let dynamic_addr: Multiaddr = "/ip4/127.0.0.1/tcp/6885".parse().unwrap();
        let mut reconnector = PeerReconnector::with_limits(&[static_addr.to_string()], 8, 16);
        assert!(reconnector.add_dynamic_peer(dynamic_addr.clone(), false));
        assert_eq!(reconnector.dynamic_peer_count(), 1);

        // Static peer survives MAX_DYNAMIC_DIAL_FAILURES failures.
        reconnector.record_dial_failure(&static_addr);
        reconnector.record_dial_failure(&static_addr);
        reconnector.record_dial_failure(&static_addr);
        reconnector.record_dial_failure(&static_addr);
        reconnector.record_dial_failure(&static_addr);
        reconnector.record_dial_failure(&static_addr);
        assert!(reconnector.has_peers());

        // Dynamic peer is evicted on its 6th consecutive failure.
        reconnector.record_dial_failure(&dynamic_addr);
        reconnector.record_dial_failure(&dynamic_addr);
        reconnector.record_dial_failure(&dynamic_addr);
        reconnector.record_dial_failure(&dynamic_addr);
        reconnector.record_dial_failure(&dynamic_addr);
        assert_eq!(reconnector.dynamic_peer_count(), 1);

        reconnector.record_dial_failure(&dynamic_addr);
        assert_eq!(reconnector.dynamic_peer_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn dynamic_peer_table_bounded_and_protects_reachable_peers() {
        let mut reconnector = PeerReconnector::with_limits(&[], 8, 2);
        let reachable_a: Multiaddr = "/ip4/1.1.1.1/tcp/6884".parse().unwrap();
        let reachable_b: Multiaddr = "/ip4/1.1.1.2/tcp/6884".parse().unwrap();
        let unproven_c: Multiaddr = "/ip4/8.8.4.3/tcp/6884".parse().unwrap();

        assert!(reconnector.add_dynamic_peer(reachable_a.clone(), true));
        assert!(reconnector.add_dynamic_peer(reachable_b.clone(), true));
        assert_eq!(reconnector.dynamic_peer_count(), 2);

        // Table is full of healthy reachable peers: unproven peer must not evict them.
        assert!(!reconnector.add_dynamic_peer(unproven_c, false));
        assert_eq!(reconnector.dynamic_peer_count(), 2);
        let reachable = reconnector.reachable_dynamic_addresses();
        assert!(reachable.contains(&reachable_a));
        assert!(reachable.contains(&reachable_b));
    }

    #[tokio::test(start_paused = true)]
    async fn dynamic_peer_table_enforces_public_subnet_cap_without_capping_loopback() {
        let mut reconnector = PeerReconnector::with_limits(&[], 8, 32);

        // First 4 public peers in the same /16 are admitted; the 5th is rejected.
        assert!(reconnector.add_dynamic_peer("/ip4/1.1.1.1/tcp/6884".parse().unwrap(), false));
        assert!(reconnector.add_dynamic_peer("/ip4/1.1.2.1/tcp/6884".parse().unwrap(), false));
        assert!(reconnector.add_dynamic_peer("/ip4/1.1.3.1/tcp/6884".parse().unwrap(), false));
        assert!(reconnector.add_dynamic_peer("/ip4/1.1.4.1/tcp/6884".parse().unwrap(), false));
        assert!(!reconnector.add_dynamic_peer("/ip4/1.1.5.1/tcp/6884".parse().unwrap(), false));

        // A peer in a different public /16 is still admitted.
        assert!(reconnector.add_dynamic_peer("/ip4/8.8.1.1/tcp/6884".parse().unwrap(), false));

        // Loopback addresses are exempt so local multi-node tests can exceed 4 peers.
        assert!(reconnector.add_dynamic_peer("/ip4/127.0.0.1/tcp/7001".parse().unwrap(), false));
        assert!(reconnector.add_dynamic_peer("/ip4/127.0.0.1/tcp/7002".parse().unwrap(), false));
        assert!(reconnector.add_dynamic_peer("/ip4/127.0.0.1/tcp/7003".parse().unwrap(), false));
        assert!(reconnector.add_dynamic_peer("/ip4/127.0.0.1/tcp/7004".parse().unwrap(), false));
        assert!(reconnector.add_dynamic_peer("/ip4/127.0.0.1/tcp/7005".parse().unwrap(), false));
        assert_eq!(reconnector.dynamic_peer_count(), 10);
    }

    #[tokio::test(start_paused = true)]
    async fn dynamic_peer_success_marks_reachable_and_dirty() {
        let mut reconnector = PeerReconnector::with_limits(&[], 8, 8);
        let dynamic_addr: Multiaddr = "/ip4/1.1.1.10/tcp/6884".parse().unwrap();
        assert!(reconnector.add_dynamic_peer(dynamic_addr.clone(), false));
        assert!(reconnector.reachable_dynamic_addresses().is_empty());
        assert!(!reconnector.take_dirty());

        reconnector.record_dial_success(&dynamic_addr);
        assert!(reconnector.take_dirty());
        assert_eq!(
            reconnector.reachable_dynamic_addresses(),
            vec![dynamic_addr]
        );
    }
}
