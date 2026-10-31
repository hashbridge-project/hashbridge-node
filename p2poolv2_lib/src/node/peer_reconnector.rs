// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Manages reconnection attempts to configured dial_peers with exponential backoff.
///
/// When a peer disconnects or a dial fails, the reconnector schedules a retry
/// with increasing delays (capped at RECONNECT_MAX_DELAY_SECS). A dial fails
/// either at once or, once started, with an outgoing connection error. On
/// successful connection, the backoff resets for that peer.
use std::time::Duration;

use libp2p::Multiaddr;
use libp2p::swarm::DialError;
use tokio::time::Instant;
use tracing::{debug, warn};

/// Initial delay before first reconnect attempt
const RECONNECT_INITIAL_DELAY_SECS: u64 = 5;

/// Maximum delay between reconnect attempts (backoff cap)
const RECONNECT_MAX_DELAY_SECS: u64 = 300;

/// How often the reconnect check runs
const RECONNECT_CHECK_INTERVAL_SECS: u64 = 5;

/// Backoff state for a single dial_peer address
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

/// Tracks dial_peers and manages reconnection with exponential backoff.
pub struct PeerReconnector {
    peers: Vec<PeerBackoff>,
}

impl PeerReconnector {
    /// Create a reconnector from the configured dial_peer address strings.
    /// Invalid multiaddrs are logged and skipped.
    pub fn new(dial_peers: &[String]) -> Self {
        let peers = dial_peers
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
        Self { peers }
    }

    /// Returns the check interval for the reconnect timer.
    pub fn check_interval() -> Duration {
        Duration::from_secs(RECONNECT_CHECK_INTERVAL_SECS)
    }

    /// Returns true if there are dial_peers configured for reconnection.
    pub fn has_peers(&self) -> bool {
        !self.peers.is_empty()
    }

    /// Returns addresses that are ready for a reconnect attempt and are not
    /// currently connected. Each returned address has its next attempt scheduled
    /// so it will not be returned again until the backoff expires.
    pub fn addresses_to_reconnect(&mut self, connected_addresses: &[Multiaddr]) -> Vec<Multiaddr> {
        let mut result = Vec::new();
        for peer_backoff in &mut self.peers {
            if peer_backoff.is_ready() && !connected_addresses.contains(&peer_backoff.address) {
                result.push(peer_backoff.address.clone());
                peer_backoff.schedule_next_attempt();
            }
        }
        result
    }

    /// Record a failed dial attempt for the given address.
    pub fn record_dial_failure(&mut self, address: &Multiaddr) {
        if let Some(peer_backoff) = self
            .peers
            .iter_mut()
            .find(|peer_backoff| peer_backoff.address == *address)
        {
            peer_backoff.record_failure();
        }
    }

    /// Record a dial that started but did not connect, as reported by an
    /// outgoing connection error. Each configured address the error names
    /// backs off as after a failed dial; other addresses are ignored, as are
    /// errors that name none (a dial denied by a connection limit or aborted).
    pub fn record_connection_error(&mut self, error: &DialError) {
        match error {
            DialError::Transport(attempts) => {
                for (address, _) in attempts {
                    self.record_dial_failure(address);
                }
            }
            DialError::WrongPeerId { address, .. } | DialError::LocalPeerId { address } => {
                self.record_dial_failure(address);
            }
            _ => {}
        }
    }

    /// Reset backoff for the given address after a successful connection.
    pub fn record_dial_success(&mut self, address: &Multiaddr) {
        if let Some(peer_backoff) = self
            .peers
            .iter_mut()
            .find(|peer_backoff| peer_backoff.address == *address)
        {
            peer_backoff.reset_backoff();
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
}
