// SPDX-FileCopyrightText: 2026 HashBridge contributors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lightweight Peer Exchange (PEX), DNS seed resolution, and atomic peer
//! address persistence.

use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use tracing::{debug, warn};

/// Maximum number of peer multiaddr strings carried in a single `PeerAddresses`
/// message. Enforced at wire decode time and again on gossip/receive.
pub const MAX_PEER_ADDRESSES_PER_MESSAGE: usize = 32;

/// Maximum length in ASCII bytes of a single peer multiaddr string in a
/// `PeerAddresses` message.
pub const MAX_PEER_ADDRESS_LENGTH: usize = 256;

/// Maximum addresses accepted from a single DNS seed hostname lookup.
const MAX_DNS_SEED_RESULTS_PER_HOST: usize = 64;

/// Network reachability scope of an IP address for PEX gossip/receive filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpScope {
    /// Unspecified (`0.0.0.0`, `::`), multicast, or IPv4 broadcast.
    Invalid,
    /// Loopback (`127.0.0.0/8`, `::1`).
    Loopback,
    /// Private / non-globally-routable (RFC1918, CGNAT, link-local, IPv6 ULA).
    Private,
    /// Globally routable public address.
    Public,
}

/// Validated peer address extracted from a PEX multiaddr string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPeerAddress {
    pub multiaddr: Multiaddr,
    pub ip: IpAddr,
    pub port: u16,
    pub peer_id: Option<PeerId>,
}

impl ValidatedPeerAddress {
    /// Canonical `(ip, port)` endpoint key for deduplication and self checks.
    pub fn endpoint(&self) -> (IpAddr, u16) {
        (self.ip, self.port)
    }

    /// Base `/ip4/<ip>/tcp/<port>` or `/ip6/<ip>/tcp/<port>` multiaddr without
    /// any trailing `/p2p/<peer_id>`.
    pub fn base_multiaddr(&self) -> Multiaddr {
        socket_addr_to_multiaddr(SocketAddr::new(self.ip, self.port))
    }
}

/// Classify an IPv4 address into its PEX reachability scope.
fn classify_ipv4(ip: Ipv4Addr) -> IpScope {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return IpScope::Invalid;
    }
    if ip.is_loopback() {
        return IpScope::Loopback;
    }
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    if ip.is_private() || ip.is_link_local() || is_cgnat {
        return IpScope::Private;
    }
    IpScope::Public
}

/// Classify an IPv6 address into its PEX reachability scope, unwrapping
/// IPv4-mapped IPv6 addresses so `::ffff:127.0.0.1` cannot bypass loopback
/// or private-scope filtering.
fn classify_ipv6(ip: Ipv6Addr) -> IpScope {
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return classify_ipv4(mapped_v4);
    }
    if ip.is_unspecified() || ip.is_multicast() {
        return IpScope::Invalid;
    }
    if ip.is_loopback() {
        return IpScope::Loopback;
    }
    let first_segment = ip.segments()[0];
    let is_ula = (first_segment & 0xfe00) == 0xfc00;
    let is_link_local = (first_segment & 0xffc0) == 0xfe80;
    if is_ula || is_link_local {
        return IpScope::Private;
    }
    IpScope::Public
}

/// Classify any IP address into its PEX reachability scope.
pub fn classify_ip(ip: IpAddr) -> IpScope {
    match ip {
        IpAddr::V4(ipv4) => classify_ipv4(ipv4),
        IpAddr::V6(ipv6) => classify_ipv6(ipv6),
    }
}

/// Whether a candidate address with `candidate_scope` may be exchanged with a
/// peer connected on `peer_scope`.
///
/// Public peers only receive/supply public addresses; private peers may
/// exchange private and public addresses; loopback peers may exchange loopback,
/// private, and public addresses (allowing local multi-node tests on 127.0.0.1).
pub fn scope_allowed_for_peer(candidate_scope: IpScope, peer_scope: IpScope) -> bool {
    match candidate_scope {
        IpScope::Invalid => false,
        IpScope::Public => true,
        IpScope::Private => matches!(peer_scope, IpScope::Private | IpScope::Loopback),
        IpScope::Loopback => matches!(peer_scope, IpScope::Loopback),
    }
}

/// Convert a `SocketAddr` into a `/ip4/.../tcp/...` or `/ip6/.../tcp/...` multiaddr.
pub fn socket_addr_to_multiaddr(socket_addr: SocketAddr) -> Multiaddr {
    let mut multiaddr = Multiaddr::empty();
    match socket_addr.ip() {
        IpAddr::V4(ipv4) => multiaddr.push(Protocol::Ip4(ipv4)),
        IpAddr::V6(ipv6) => multiaddr.push(Protocol::Ip6(ipv6)),
    }
    multiaddr.push(Protocol::Tcp(socket_addr.port()));
    multiaddr
}

/// Extract `(ip, port)` from a multiaddr containing `/ip4` or `/ip6` and `/tcp`.
pub fn extract_endpoint_from_multiaddr(address: &Multiaddr) -> Option<(IpAddr, u16)> {
    let mut ip: Option<IpAddr> = None;
    let mut port: Option<u16> = None;
    for protocol in address.iter() {
        match protocol {
            Protocol::Ip4(ipv4) => ip = Some(IpAddr::V4(ipv4)),
            Protocol::Ip6(ipv6) => ip = Some(IpAddr::V6(ipv6)),
            Protocol::Tcp(tcp_port) => port = Some(tcp_port),
            _ => {}
        }
    }
    match (ip, port) {
        (Some(ip), Some(port)) => Some((ip, port)),
        _ => None,
    }
}

/// Extract the `/p2p/<peer_id>` component from a multiaddr, if present.
pub fn extract_peer_id_from_multiaddr(address: &Multiaddr) -> Option<PeerId> {
    for protocol in address.iter() {
        if let Protocol::P2p(peer_id) = protocol {
            return Some(peer_id);
        }
    }
    None
}

/// Validate a PEX multiaddr string against strict syntax, ASCII, length,
/// port, and IP-scope rules.
///
/// Accepts only `/ip4/<ip>/tcp/<port>` or `/ip6/<ip>/tcp/<port>` with an
/// optional trailing `/p2p/<peer_id>`, non-zero TCP port, and non-invalid IP.
pub fn validate_pex_multiaddr(address: &str) -> Result<ValidatedPeerAddress, &'static str> {
    if address.is_empty() {
        return Err("Peer address is empty");
    }
    if address.len() > MAX_PEER_ADDRESS_LENGTH {
        return Err("Peer address exceeds maximum length");
    }
    if !address.is_ascii() {
        return Err("Peer address must be ASCII");
    }

    let multiaddr: Multiaddr = address.parse().map_err(|_| "Invalid multiaddr syntax")?;
    let mut protocols = multiaddr.iter();

    let ip = match protocols.next() {
        Some(Protocol::Ip4(ipv4)) => IpAddr::V4(ipv4),
        Some(Protocol::Ip6(ipv6)) => IpAddr::V6(ipv6),
        _ => return Err("Peer address must start with /ip4 or /ip6"),
    };

    let port = match protocols.next() {
        Some(Protocol::Tcp(port)) if port != 0 => port,
        Some(Protocol::Tcp(_)) => return Err("Peer address port must be non-zero"),
        _ => return Err("Peer address must specify /tcp/<port>"),
    };

    let peer_id = match protocols.next() {
        None => None,
        Some(Protocol::P2p(peer_id)) => Some(peer_id),
        Some(_) => return Err("Peer address contains unsupported protocol"),
    };

    if protocols.next().is_some() {
        return Err("Peer address contains trailing protocols");
    }

    if classify_ip(ip) == IpScope::Invalid {
        return Err("Peer address IP is unspecified, multicast, or broadcast");
    }

    Ok(ValidatedPeerAddress {
        multiaddr,
        ip,
        port,
        peer_id,
    })
}

/// Derive a dialable listening address for a connected peer from its
/// observed remote IP and the listening addresses reported by libp2p identify.
///
/// Handles wildcard bind addresses (`/ip4/0.0.0.0/tcp/<port>` or
/// `/ip6/::/tcp/<port>`) by substituting the peer's observed connection IP when
/// the address family matches.
pub fn derive_reachable_peer_address(
    peer_id: PeerId,
    connected_ip: Option<IpAddr>,
    listen_addrs: &[Multiaddr],
) -> Option<Multiaddr> {
    let mut fallback_wildcard: Option<Multiaddr> = None;
    let mut fallback_scoped: Option<Multiaddr> = None;
    let peer_scope = connected_ip.map(classify_ip);

    for candidate in listen_addrs {
        let mut protocols = candidate.iter();
        let first_ip = match protocols.next() {
            Some(Protocol::Ip4(ipv4)) => Some(IpAddr::V4(ipv4)),
            Some(Protocol::Ip6(ipv6)) => Some(IpAddr::V6(ipv6)),
            _ => None,
        };
        let tcp_port = match protocols.next() {
            Some(Protocol::Tcp(port)) if port != 0 => Some(port),
            _ => None,
        };

        if let (Some(ip), Some(port)) = (first_ip, tcp_port) {
            if let Some(observed_ip) = connected_ip {
                if ip == observed_ip && classify_ip(ip) != IpScope::Invalid {
                    return Some(with_peer_id(
                        socket_addr_to_multiaddr(SocketAddr::new(ip, port)),
                        peer_id,
                    ));
                }
                let same_family_wildcard = (ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    && observed_ip.is_ipv4())
                    || (ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && observed_ip.is_ipv6());
                if same_family_wildcard
                    && classify_ip(observed_ip) != IpScope::Invalid
                    && fallback_wildcard.is_none()
                {
                    fallback_wildcard = Some(with_peer_id(
                        socket_addr_to_multiaddr(SocketAddr::new(observed_ip, port)),
                        peer_id,
                    ));
                }
            }

            let candidate_scope = classify_ip(ip);
            if candidate_scope != IpScope::Invalid
                && fallback_scoped.is_none()
                && peer_scope.is_none_or(|scope| scope_allowed_for_peer(candidate_scope, scope))
            {
                fallback_scoped = Some(with_peer_id(
                    socket_addr_to_multiaddr(SocketAddr::new(ip, port)),
                    peer_id,
                ));
            }
        }
    }

    fallback_wildcard.or(fallback_scoped)
}

/// Append `/p2p/<peer_id>` to a base `/ip.../tcp/...` multiaddr.
fn with_peer_id(mut multiaddr: Multiaddr, peer_id: PeerId) -> Multiaddr {
    multiaddr.push(Protocol::P2p(peer_id));
    multiaddr
}

/// Build the bounded list of peer addresses to gossip in response to
/// `GetPeerAddresses` from `requester_peer_id`.
pub fn filter_addresses_for_gossip(
    candidates: &[Multiaddr],
    requester_peer_id: &PeerId,
    requester_ip: Option<IpAddr>,
    requester_listen_endpoint: Option<(IpAddr, u16)>,
    local_peer_id: &PeerId,
    local_listen_endpoints: &HashSet<(IpAddr, u16)>,
    blocked_ips: &HashSet<IpAddr>,
) -> Vec<String> {
    let requester_scope = requester_ip.map(classify_ip).unwrap_or(IpScope::Public);
    let mut seen_endpoints: HashSet<(IpAddr, u16)> =
        HashSet::with_capacity(MAX_PEER_ADDRESSES_PER_MESSAGE);
    let mut selected = Vec::with_capacity(MAX_PEER_ADDRESSES_PER_MESSAGE);

    for candidate in candidates {
        if selected.len() < MAX_PEER_ADDRESSES_PER_MESSAGE {
            let candidate_str = candidate.to_string();
            if let Ok(validated) = validate_pex_multiaddr(&candidate_str) {
                let is_self_or_requester = validated.peer_id.as_ref() == Some(local_peer_id)
                    || validated.peer_id.as_ref() == Some(requester_peer_id);
                let endpoint = validated.endpoint();
                let is_excluded_endpoint = local_listen_endpoints.contains(&endpoint)
                    || requester_listen_endpoint == Some(endpoint)
                    || blocked_ips.contains(&validated.ip);
                let is_allowed_scope =
                    scope_allowed_for_peer(classify_ip(validated.ip), requester_scope);
                if !is_self_or_requester
                    && !is_excluded_endpoint
                    && is_allowed_scope
                    && seen_endpoints.insert(endpoint)
                {
                    selected.push(candidate_str);
                }
            }
        }
    }

    selected
}

/// Validate and filter a `PeerAddresses` payload received from a peer.
pub fn filter_received_peer_addresses(
    raw_addresses: &[String],
    sender_ip: Option<IpAddr>,
    local_peer_id: &PeerId,
    local_listen_endpoints: &HashSet<(IpAddr, u16)>,
    blocked_ips: &HashSet<IpAddr>,
) -> Vec<Multiaddr> {
    let sender_scope = sender_ip.map(classify_ip).unwrap_or(IpScope::Public);
    let bounded = &raw_addresses[..raw_addresses.len().min(MAX_PEER_ADDRESSES_PER_MESSAGE)];
    let mut seen_endpoints: HashSet<(IpAddr, u16)> = HashSet::with_capacity(bounded.len());
    let mut accepted = Vec::with_capacity(bounded.len());

    for address_str in bounded {
        match validate_pex_multiaddr(address_str) {
            Ok(validated) => {
                let endpoint = validated.endpoint();
                let is_self_or_blocked = validated.peer_id.as_ref() == Some(local_peer_id)
                    || local_listen_endpoints.contains(&endpoint)
                    || blocked_ips.contains(&validated.ip);
                if !is_self_or_blocked {
                    if scope_allowed_for_peer(classify_ip(validated.ip), sender_scope) {
                        if seen_endpoints.insert(endpoint) {
                            accepted.push(validated.multiaddr);
                        }
                    } else {
                        debug!(
                            "Ignoring PEX address {} with disallowed scope for sender scope {:?}",
                            address_str, sender_scope
                        );
                    }
                }
            }
            Err(_) => {
                debug!("Ignoring invalid PEX address: {address_str}");
            }
        }
    }

    accepted
}

/// Resolve configured `dns_seeds` (`host:port` strings) asynchronously using
/// `tokio::net::lookup_host` and return validated `/ip4|ip6/.../tcp/...`
/// multiaddrs, bounded by `max_total`.
pub async fn resolve_dns_seeds(dns_seeds: &[String], max_total: usize) -> Vec<Multiaddr> {
    if dns_seeds.is_empty() || max_total == 0 {
        return Vec::new();
    }

    let mut seen_endpoints: HashSet<(IpAddr, u16)> = HashSet::with_capacity(max_total.min(64));
    let mut resolved = Vec::with_capacity(max_total.min(64));

    for seed in dns_seeds {
        if resolved.len() < max_total {
            match tokio::net::lookup_host(seed.as_str()).await {
                Ok(addresses) => {
                    let mut per_host_count = 0usize;
                    for socket_addr in addresses {
                        if per_host_count < MAX_DNS_SEED_RESULTS_PER_HOST
                            && resolved.len() < max_total
                            && socket_addr.port() != 0
                            && classify_ip(socket_addr.ip()) != IpScope::Invalid
                        {
                            let endpoint = (socket_addr.ip(), socket_addr.port());
                            if seen_endpoints.insert(endpoint) {
                                resolved.push(socket_addr_to_multiaddr(socket_addr));
                                per_host_count += 1;
                            }
                        }
                    }
                }
                Err(error) => {
                    warn!("Failed to resolve DNS seed '{seed}': {error}");
                }
            }
        }
    }

    resolved
}

/// Compute the persisted peers file path alongside `node_key_file`,
/// e.g. `/p2poolv2/data/node_key` -> `/p2poolv2/data/node_key.peers.json`.
pub fn peer_store_path_for_key_file(node_key_file: &Path) -> PathBuf {
    let mut os_path = OsString::from(node_key_file.as_os_str());
    os_path.push(".peers.json");
    PathBuf::from(os_path)
}

/// Load and validate persisted peer multiaddrs from `path`.
///
/// Missing or corrupt files log a warning and return an empty list so startup
/// is never blocked by a stale peer cache.
pub fn load_persisted_peers(path: &Path, max_peers: usize) -> Vec<Multiaddr> {
    if !path.exists() || max_peers == 0 {
        return Vec::new();
    }
    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error) => {
            warn!(
                "Failed to read persisted peers file {}: {error}",
                path.display()
            );
            return Vec::new();
        }
    };
    let raw_entries: Vec<String> = match serde_json::from_str(&contents) {
        Ok(entries) => entries,
        Err(error) => {
            warn!(
                "Failed to parse persisted peers file {}: {error}",
                path.display()
            );
            return Vec::new();
        }
    };

    let mut seen_endpoints: HashSet<(IpAddr, u16)> =
        HashSet::with_capacity(raw_entries.len().min(max_peers));
    let mut loaded = Vec::with_capacity(raw_entries.len().min(max_peers));
    for entry in raw_entries {
        if loaded.len() < max_peers
            && let Ok(validated) = validate_pex_multiaddr(&entry)
            && seen_endpoints.insert(validated.endpoint())
        {
            loaded.push(validated.multiaddr);
        }
    }
    loaded
}

/// Persist reachable dynamic peer multiaddrs atomically via a temporary file
/// and rename so crashes never leave a truncated JSON file.
pub fn save_persisted_peers(path: &Path, peers: &[Multiaddr]) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }

    let entries: Vec<String> = peers.iter().map(ToString::to_string).collect();
    let encoded = serde_json::to_vec_pretty(&entries)
        .map_err(|error| std::io::Error::other(error.to_string()))?;

    let mut tmp_os = OsString::from(path.as_os_str());
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);

    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
    }

    fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_validate_pex_multiaddr_accepts_ipv4_tcp() {
        let parsed = validate_pex_multiaddr("/ip4/203.0.113.10/tcp/6884").unwrap();
        assert_eq!(parsed.ip, "203.0.113.10".parse::<IpAddr>().unwrap());
        assert_eq!(parsed.port, 6884);
        assert!(parsed.peer_id.is_none());
    }

    #[test]
    fn test_validate_pex_multiaddr_accepts_ipv6_tcp_with_peer_id() {
        let peer_id = PeerId::random();
        let raw = format!("/ip6/2001:db8::1/tcp/6884/p2p/{peer_id}");
        let parsed = validate_pex_multiaddr(&raw).unwrap();
        assert_eq!(parsed.ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(parsed.port, 6884);
        assert_eq!(parsed.peer_id, Some(peer_id));
    }

    #[test]
    fn test_validate_pex_multiaddr_rejects_port_zero() {
        assert!(validate_pex_multiaddr("/ip4/203.0.113.10/tcp/0").is_err());
    }

    #[test]
    fn test_validate_pex_multiaddr_rejects_unspecified_ip() {
        assert!(validate_pex_multiaddr("/ip4/0.0.0.0/tcp/6884").is_err());
        assert!(validate_pex_multiaddr("/ip6/::/tcp/6884").is_err());
    }

    #[test]
    fn test_validate_pex_multiaddr_rejects_dns_protocol() {
        assert!(validate_pex_multiaddr("/dns4/example.com/tcp/6884").is_err());
    }

    #[test]
    fn test_validate_pex_multiaddr_rejects_oversized_string() {
        let oversized = format!("/ip4/203.0.113.10/tcp/6884/{}", "a".repeat(250));
        assert!(validate_pex_multiaddr(&oversized).is_err());
    }

    #[test]
    fn test_ipv4_mapped_ipv6_loopback_classified_as_loopback() {
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(classify_ip(mapped), IpScope::Loopback);
        assert!(!scope_allowed_for_peer(
            classify_ip(mapped),
            IpScope::Public
        ));
    }

    #[test]
    fn test_gossip_hides_loopback_and_private_from_public_peer() {
        let local_peer = PeerId::random();
        let requester_peer = PeerId::random();
        let candidates: Vec<Multiaddr> = vec![
            "/ip4/127.0.0.1/tcp/6885".parse().unwrap(),
            "/ip4/192.168.1.50/tcp/6884".parse().unwrap(),
            "/ip4/203.0.113.20/tcp/6884".parse().unwrap(),
        ];

        let gossiped = filter_addresses_for_gossip(
            &candidates,
            &requester_peer,
            Some("198.51.100.5".parse().unwrap()),
            None,
            &local_peer,
            &HashSet::new(),
            &HashSet::new(),
        );

        assert_eq!(gossiped, vec!["/ip4/203.0.113.20/tcp/6884".to_string()]);
    }

    #[test]
    fn test_gossip_allows_loopback_for_loopback_peer() {
        let local_peer = PeerId::random();
        let requester_peer = PeerId::random();
        let other_peer = PeerId::random();
        let other_addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/6886/p2p/{other_peer}")
            .parse()
            .unwrap();
        let self_addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/6884/p2p/{local_peer}")
            .parse()
            .unwrap();
        let requester_addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/6885/p2p/{requester_peer}")
            .parse()
            .unwrap();

        let gossiped = filter_addresses_for_gossip(
            &[self_addr, requester_addr, other_addr.clone()],
            &requester_peer,
            Some("127.0.0.1".parse().unwrap()),
            Some(("127.0.0.1".parse().unwrap(), 6885)),
            &local_peer,
            &HashSet::from([("127.0.0.1".parse().unwrap(), 6884)]),
            &HashSet::new(),
        );

        assert_eq!(gossiped, vec![other_addr.to_string()]);
    }

    #[test]
    fn test_receive_rejects_blocked_and_self_and_disallowed_scope() {
        let local_peer = PeerId::random();
        let blocked_ip: IpAddr = "203.0.113.99".parse().unwrap();
        let raw = vec![
            format!("/ip4/203.0.113.1/tcp/6884/p2p/{local_peer}"),
            "/ip4/203.0.113.99/tcp/6884".to_string(),
            "/ip4/127.0.0.1/tcp/6884".to_string(),
            "/ip4/10.0.0.5/tcp/6884".to_string(),
            "/ip4/203.0.113.42/tcp/6884".to_string(),
        ];

        let accepted = filter_received_peer_addresses(
            &raw,
            Some("198.51.100.7".parse().unwrap()),
            &local_peer,
            &HashSet::from([("203.0.113.1".parse().unwrap(), 6884)]),
            &HashSet::from([blocked_ip]),
        );

        assert_eq!(
            accepted,
            vec!["/ip4/203.0.113.42/tcp/6884".parse::<Multiaddr>().unwrap()]
        );
    }

    #[test]
    fn test_derive_reachable_peer_address_substitutes_wildcard_bind() {
        let peer_id = PeerId::random();
        let listen_addrs = vec!["/ip4/0.0.0.0/tcp/6884".parse().unwrap()];
        let derived = derive_reachable_peer_address(
            peer_id,
            Some("192.168.10.22".parse().unwrap()),
            &listen_addrs,
        )
        .unwrap();
        assert_eq!(
            derived.to_string(),
            format!("/ip4/192.168.10.22/tcp/6884/p2p/{peer_id}")
        );
    }

    #[test]
    fn test_atomic_peer_persistence_roundtrip() {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("node_key");
        let peers_path = peer_store_path_for_key_file(&key_path);
        assert_eq!(peers_path, dir.path().join("node_key.peers.json"));

        let peers: Vec<Multiaddr> = vec![
            "/ip4/203.0.113.10/tcp/6884".parse().unwrap(),
            "/ip6/2001:db8::2/tcp/6884".parse().unwrap(),
        ];
        save_persisted_peers(&peers_path, &peers).unwrap();

        let reloaded = load_persisted_peers(&peers_path, 256);
        assert_eq!(reloaded, peers);
    }

    #[tokio::test]
    async fn test_resolve_dns_seeds_localhost() {
        let resolved = resolve_dns_seeds(&["127.0.0.1:6884".to_string()], 16).await;
        assert_eq!(
            resolved,
            vec!["/ip4/127.0.0.1/tcp/6884".parse::<Multiaddr>().unwrap()]
        );
    }
}
