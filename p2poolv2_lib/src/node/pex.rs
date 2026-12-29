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
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tracing::{debug, warn};

/// Monotonic sequence number for temporary peer-store filenames so a shutdown
/// save cannot collide with an in-flight background save.
static PEER_STORE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Maximum number of peer multiaddr strings carried in a single `PeerAddresses`
/// message. Enforced at wire decode time and again on gossip/receive.
pub const MAX_PEER_ADDRESSES_PER_MESSAGE: usize = 32;

/// Maximum length in ASCII bytes of a single peer multiaddr string in a
/// `PeerAddresses` message.
pub const MAX_PEER_ADDRESS_LENGTH: usize = 256;

/// Maximum addresses accepted from a single DNS seed hostname lookup.
const MAX_DNS_SEED_RESULTS_PER_HOST: usize = 64;

/// Maximum time allowed for a single DNS seed hostname lookup before timing out.
const DNS_SEED_LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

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
///
/// Rejects non-routable special-purpose ranges (0.0.0.0/8, 192.0.0.0/24,
/// 192.0.2.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24,
/// 240.0.0.0/4, multicast, broadcast) as `IpScope::Invalid`.
fn classify_ipv4(ip: Ipv4Addr) -> IpScope {
    let octets = ip.octets();
    let is_this_network = octets[0] == 0;
    let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
    let is_doc_net_1 = octets[0] == 192 && octets[1] == 0 && octets[2] == 2;
    let is_benchmarking = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
    let is_doc_net_2 = octets[0] == 198 && octets[1] == 51 && octets[2] == 100;
    let is_doc_net_3 = octets[0] == 203 && octets[1] == 0 && octets[2] == 113;
    let is_reserved_future = octets[0] >= 240;

    if ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || is_this_network
        || is_ietf_protocol
        || is_doc_net_1
        || is_benchmarking
        || is_doc_net_2
        || is_doc_net_3
        || is_reserved_future
    {
        return IpScope::Invalid;
    }
    if ip.is_loopback() {
        return IpScope::Loopback;
    }
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    if ip.is_private() || ip.is_link_local() || is_cgnat {
        return IpScope::Private;
    }
    IpScope::Public
}

/// Classify an IPv6 address into its PEX reachability scope, unwrapping
/// IPv4-mapped IPv6 addresses so `::ffff:127.0.0.1` cannot bypass loopback
/// or private-scope filtering, and rejecting deprecated, documentation,
/// discard, and NAT64 prefixes as `IpScope::Invalid`.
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
    let segments = ip.segments();
    // Deprecated IPv4-compatible IPv6 (::a.b.c.d) -- :: and ::1 handled above.
    let is_ipv4_compatible = segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0;
    // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48) can embed
    // RFC1918 or loopback IPv4 addresses, so reject them outright.
    let is_nat64_well_known = segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0;
    let is_nat64_local = segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001;
    let is_discard =
        segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0;
    let is_documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
    let is_6to4 = segments[0] == 0x2002;
    let is_site_local = (segments[0] & 0xffc0) == 0xfec0;
    if is_ipv4_compatible
        || is_nat64_well_known
        || is_nat64_local
        || is_discard
        || is_documentation
        || is_6to4
        || is_site_local
    {
        return IpScope::Invalid;
    }
    let first_segment = segments[0];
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

/// Determine whether this node should allow exchanging `Private` and `Loopback`
/// addresses over PEX.
///
/// An explicit `Some(flag)` in config always wins. When `None`, private/loopback
/// PEX is enabled only if `listen_address` is loopback or at least one static
/// `dial_peers` entry targets a private or loopback IP. Public internet nodes
/// (including nodes listening on `0.0.0.0` behind Docker hairpin NAT) default
/// to `false`.
pub fn should_allow_private_pex(
    explicit_setting: Option<bool>,
    listen_address: &str,
    dial_peers: &[String],
) -> bool {
    if let Some(allow) = explicit_setting {
        return allow;
    }
    let listen_is_loopback = listen_address
        .parse::<Multiaddr>()
        .ok()
        .and_then(|addr| extract_endpoint_from_multiaddr(&addr))
        .is_some_and(|(ip, _)| classify_ip(ip) == IpScope::Loopback);
    if listen_is_loopback {
        return true;
    }
    dial_peers.iter().any(|peer_str| {
        peer_str
            .parse::<Multiaddr>()
            .ok()
            .and_then(|addr| extract_endpoint_from_multiaddr(&addr))
            .is_some_and(|(ip, _)| matches!(classify_ip(ip), IpScope::Private | IpScope::Loopback))
    })
}

/// Whether a candidate address with `candidate_scope` may be exchanged with a
/// peer connected on `peer_scope`.
///
/// Public peers only receive/supply public addresses; private and loopback
/// addresses are exchanged only when `allow_private_pex` is true AND the peer's
/// own connection scope permits it.
pub fn scope_allowed_for_peer(
    candidate_scope: IpScope,
    peer_scope: IpScope,
    allow_private_pex: bool,
) -> bool {
    match candidate_scope {
        IpScope::Invalid => false,
        IpScope::Public => true,
        IpScope::Private => {
            allow_private_pex && matches!(peer_scope, IpScope::Private | IpScope::Loopback)
        }
        IpScope::Loopback => allow_private_pex && matches!(peer_scope, IpScope::Loopback),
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
            Protocol::Ip6(ipv6) => ip = Some(IpAddr::V6(ipv6).to_canonical()),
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
        Some(Protocol::Ip6(ipv6)) => IpAddr::V6(ipv6).to_canonical(),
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
/// To prevent reflection/amplification attacks where an inbound peer advertises
/// a third-party victim IP in `identify` `listen_addrs`, only addresses whose
/// IP matches the observed connection IP -- or same-family wildcard bind
/// addresses (`0.0.0.0` / `::`) substituted with the observed connection IP --
/// are accepted.
pub fn derive_reachable_peer_address(
    peer_id: PeerId,
    connected_ip: Option<IpAddr>,
    listen_addrs: &[Multiaddr],
) -> Option<Multiaddr> {
    let observed_ip = connected_ip?.to_canonical();
    if classify_ip(observed_ip) == IpScope::Invalid {
        return None;
    }

    let mut fallback_wildcard: Option<Multiaddr> = None;

    for candidate in listen_addrs {
        let mut protocols = candidate.iter();
        let first_ip = match protocols.next() {
            Some(Protocol::Ip4(ipv4)) => Some(IpAddr::V4(ipv4)),
            Some(Protocol::Ip6(ipv6)) => Some(IpAddr::V6(ipv6).to_canonical()),
            _ => None,
        };
        let tcp_port = match protocols.next() {
            Some(Protocol::Tcp(port)) if port != 0 => Some(port),
            _ => None,
        };

        if let (Some(ip), Some(port)) = (first_ip, tcp_port) {
            if ip == observed_ip {
                return Some(with_peer_id(
                    socket_addr_to_multiaddr(SocketAddr::new(ip, port)),
                    peer_id,
                ));
            }
            let same_family_wildcard = (ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                && observed_ip.is_ipv4())
                || (ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && observed_ip.is_ipv6());
            if same_family_wildcard && fallback_wildcard.is_none() {
                fallback_wildcard = Some(with_peer_id(
                    socket_addr_to_multiaddr(SocketAddr::new(observed_ip, port)),
                    peer_id,
                ));
            }
        }
    }

    fallback_wildcard
}

/// IP address family constraint implied by a `/dns`, `/dns4`, or `/dns6`
/// multiaddr protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsFamilyFilter {
    Any,
    Ipv4Only,
    Ipv6Only,
}

impl DnsFamilyFilter {
    /// Whether `ip` satisfies this address-family filter.
    pub fn matches(self, ip: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Ipv4Only => ip.is_ipv4(),
            Self::Ipv6Only => ip.is_ipv6(),
        }
    }
}

/// DNS hostname, TCP port, and IP-family filter extracted from an outbound
/// `/dns`, `/dns4`, or `/dns6` multiaddr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsPeerTarget {
    pub host: String,
    pub port: u16,
    pub family_filter: DnsFamilyFilter,
}

/// Extract a `(host, port, family_filter)` target from an outbound `/dns`,
/// `/dns4`, or `/dns6` multiaddr.
///
/// Returns `None` if the multiaddr already carries an `/ip4` or `/ip6`
/// protocol, lacks a `/dns*` host, or lacks a non-zero `/tcp/<port>`.
pub fn extract_dns_target_from_multiaddr(address: &Multiaddr) -> Option<DnsPeerTarget> {
    let mut dns: Option<(String, DnsFamilyFilter)> = None;
    let mut port: Option<u16> = None;

    for protocol in address.iter() {
        match protocol {
            Protocol::Ip4(_) | Protocol::Ip6(_) => return None,
            Protocol::Dns(host) => dns = Some((host.into_owned(), DnsFamilyFilter::Any)),
            Protocol::Dns4(host) => dns = Some((host.into_owned(), DnsFamilyFilter::Ipv4Only)),
            Protocol::Dns6(host) => dns = Some((host.into_owned(), DnsFamilyFilter::Ipv6Only)),
            Protocol::Tcp(tcp_port) if tcp_port != 0 => port = Some(tcp_port),
            _ => {}
        }
    }

    match (dns, port) {
        (Some((host, family_filter)), Some(port)) if !host.is_empty() => Some(DnsPeerTarget {
            host,
            port,
            family_filter,
        }),
        _ => None,
    }
}

/// Resolve an outbound `/dns`, `/dns4`, or `/dns6` peer target using bounded
/// `tokio::net::lookup_host` (`DNS_SEED_LOOKUP_TIMEOUT`), filtering by
/// `target.family_filter` and rejecting `IpScope::Invalid` addresses.
pub async fn resolve_outbound_dns_peer_ips(target: &DnsPeerTarget) -> Vec<IpAddr> {
    let lookup_target = (target.host.as_str(), target.port);
    match tokio::time::timeout(
        DNS_SEED_LOOKUP_TIMEOUT,
        tokio::net::lookup_host(lookup_target),
    )
    .await
    {
        Ok(Ok(addresses)) => {
            let mut seen: HashSet<IpAddr> = HashSet::with_capacity(8);
            let mut resolved = Vec::with_capacity(8);
            for socket_addr in addresses {
                let ip = socket_addr.ip();
                if resolved.len() < MAX_DNS_SEED_RESULTS_PER_HOST
                    && target.family_filter.matches(ip)
                    && classify_ip(ip) != IpScope::Invalid
                    && seen.insert(ip)
                {
                    resolved.push(ip);
                }
            }
            resolved
        }
        Ok(Err(error)) => {
            warn!(
                "Failed to resolve outbound DNS peer '{}:{}': {error}",
                target.host, target.port
            );
            Vec::new()
        }
        Err(_) => {
            warn!(
                "Timed out resolving outbound DNS peer '{}:{}' after {}s",
                target.host,
                target.port,
                DNS_SEED_LOOKUP_TIMEOUT.as_secs()
            );
            Vec::new()
        }
    }
}

/// Rank of a verified IP scope: `Public` (3) > `Private` (2) > `Loopback` (1).
/// `IpScope::Invalid` returns `None`.
fn verified_ip_scope_rank(scope: IpScope) -> Option<u8> {
    match scope {
        IpScope::Public => Some(3),
        IpScope::Private => Some(2),
        IpScope::Loopback => Some(1),
        IpScope::Invalid => None,
    }
}

/// Select the highest-ranked valid IP from `resolved_ips`, optionally filtered
/// to IPv4 (`Some(true)`) or IPv6 (`Some(false)`). Ties break deterministically
/// on the smaller `IpAddr`.
fn select_best_resolved_ip_for_family(
    resolved_ips: &HashSet<IpAddr>,
    want_ipv4: Option<bool>,
) -> Option<IpAddr> {
    let mut best: Option<(u8, IpAddr)> = None;

    for &ip in resolved_ips {
        let family_matches = match want_ipv4 {
            Some(true) => ip.is_ipv4(),
            Some(false) => ip.is_ipv6(),
            None => true,
        };
        if family_matches && let Some(rank) = verified_ip_scope_rank(classify_ip(ip)) {
            let is_better = match best {
                Some((best_rank, best_ip)) => {
                    rank > best_rank || (rank == best_rank && ip < best_ip)
                }
                None => true,
            };
            if is_better {
                best = Some((rank, ip));
            }
        }
    }

    best.map(|(_, ip)| ip)
}

/// Select the highest-ranked valid IP from a DNS-resolved IP set, preferring
/// `Public` > `Private` > `Loopback`.
pub fn select_best_resolved_ip(resolved_ips: &HashSet<IpAddr>) -> Option<IpAddr> {
    select_best_resolved_ip_for_family(resolved_ips, None)
}

/// Derive a dialable listening address for an outbound `/dns*` peer from its
/// verified DNS-resolved IP set and the `listen_addrs` reported by libp2p
/// identify.
///
/// Only addresses whose IP is present in `resolved_ips` -- or same-family
/// wildcard binds (`0.0.0.0` / `::`) substituted with the best-ranked IP of
/// that family in `resolved_ips` -- are accepted. Third-party victim IPs and
/// unverified loopback addresses outside `resolved_ips` are ignored.
pub fn derive_reachable_peer_address_from_resolved(
    peer_id: PeerId,
    resolved_ips: &HashSet<IpAddr>,
    listen_addrs: &[Multiaddr],
) -> Option<Multiaddr> {
    if resolved_ips.is_empty() {
        return None;
    }

    let best_ipv4 = select_best_resolved_ip_for_family(resolved_ips, Some(true));
    let best_ipv6 = select_best_resolved_ip_for_family(resolved_ips, Some(false));
    let mut best: Option<(u8, bool, IpAddr, u16)> = None;

    for candidate in listen_addrs {
        let mut protocols = candidate.iter();
        let first_ip = match protocols.next() {
            Some(Protocol::Ip4(ipv4)) => Some(IpAddr::V4(ipv4)),
            Some(Protocol::Ip6(ipv6)) => Some(IpAddr::V6(ipv6).to_canonical()),
            _ => None,
        };
        let tcp_port = match protocols.next() {
            Some(Protocol::Tcp(port)) if port != 0 => Some(port),
            _ => None,
        };
        let trailing_valid = match protocols.next() {
            None => true,
            Some(Protocol::P2p(candidate_peer_id)) => {
                candidate_peer_id == peer_id && protocols.next().is_none()
            }
            Some(_) => false,
        };

        if let (Some(ip), Some(port), true) = (first_ip, tcp_port, trailing_valid) {
            let matched: Option<(bool, IpAddr)> = if resolved_ips.contains(&ip) {
                Some((true, ip))
            } else if ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                best_ipv4.map(|resolved| (false, resolved))
            } else if ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
                best_ipv6.map(|resolved| (false, resolved))
            } else {
                None
            };

            if let Some((is_exact, resolved_ip)) = matched
                && let Some(rank) = verified_ip_scope_rank(classify_ip(resolved_ip))
            {
                let is_better = match best {
                    Some((best_rank, best_exact, _, _)) => {
                        (rank, is_exact) > (best_rank, best_exact)
                    }
                    None => true,
                };
                if is_better {
                    best = Some((rank, is_exact, resolved_ip, port));
                }
            }
        }
    }

    best.map(|(_, _, ip, port)| {
        with_peer_id(socket_addr_to_multiaddr(SocketAddr::new(ip, port)), peer_id)
    })
}

/// Append `/p2p/<peer_id>` to a base `/ip.../tcp/...` multiaddr.
fn with_peer_id(mut multiaddr: Multiaddr, peer_id: PeerId) -> Multiaddr {
    multiaddr.push(Protocol::P2p(peer_id));
    multiaddr
}

/// Build the bounded list of peer addresses to gossip in response to
/// `GetPeerAddresses` from `requester_peer_id`.
#[allow(clippy::too_many_arguments)]
pub fn filter_addresses_for_gossip(
    candidates: &[Multiaddr],
    requester_peer_id: &PeerId,
    requester_ip: Option<IpAddr>,
    requester_listen_endpoint: Option<(IpAddr, u16)>,
    local_peer_id: &PeerId,
    local_listen_endpoints: &HashSet<(IpAddr, u16)>,
    blocked_ips: &HashSet<IpAddr>,
    allow_private_pex: bool,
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
                let is_allowed_scope = scope_allowed_for_peer(
                    classify_ip(validated.ip),
                    requester_scope,
                    allow_private_pex,
                );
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
    allow_private_pex: bool,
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
                    if scope_allowed_for_peer(
                        classify_ip(validated.ip),
                        sender_scope,
                        allow_private_pex,
                    ) {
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
/// `tokio::net::lookup_host` (bounded by `DNS_SEED_LOOKUP_TIMEOUT` per host)
/// and return validated `/ip4|ip6/.../tcp/...` multiaddrs, bounded by `max_total`.
pub async fn resolve_dns_seeds(dns_seeds: &[String], max_total: usize) -> Vec<Multiaddr> {
    if dns_seeds.is_empty() || max_total == 0 {
        return Vec::new();
    }

    let mut seen_endpoints: HashSet<(IpAddr, u16)> = HashSet::with_capacity(max_total.min(64));
    let mut resolved = Vec::with_capacity(max_total.min(64));

    for seed in dns_seeds {
        if resolved.len() < max_total {
            match tokio::time::timeout(
                DNS_SEED_LOOKUP_TIMEOUT,
                tokio::net::lookup_host(seed.as_str()),
            )
            .await
            {
                Ok(Ok(addresses)) => {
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
                Ok(Err(error)) => {
                    warn!("Failed to resolve DNS seed '{seed}': {error}");
                }
                Err(_) => {
                    warn!(
                        "Timed out resolving DNS seed '{seed}' after {}s",
                        DNS_SEED_LOOKUP_TIMEOUT.as_secs()
                    );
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

    let sequence = PEER_STORE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = OsString::from(path.as_os_str());
    tmp_os.push(format!(".tmp.{sequence}"));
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
        let parsed = validate_pex_multiaddr("/ip4/1.1.1.10/tcp/6884").unwrap();
        assert_eq!(parsed.ip, "1.1.1.10".parse::<IpAddr>().unwrap());
        assert_eq!(parsed.port, 6884);
        assert!(parsed.peer_id.is_none());
    }

    #[test]
    fn test_validate_pex_multiaddr_accepts_ipv6_tcp_with_peer_id() {
        let peer_id = PeerId::random();
        let raw = format!("/ip6/2606:4700:4700::1111/tcp/6884/p2p/{peer_id}");
        let parsed = validate_pex_multiaddr(&raw).unwrap();
        assert_eq!(parsed.ip, "2606:4700:4700::1111".parse::<IpAddr>().unwrap());
        assert_eq!(parsed.port, 6884);
        assert_eq!(parsed.peer_id, Some(peer_id));
    }

    #[test]
    fn test_validate_pex_multiaddr_rejects_port_zero() {
        assert!(validate_pex_multiaddr("/ip4/1.1.1.10/tcp/0").is_err());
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
        let oversized = format!("/ip4/1.1.1.10/tcp/6884/{}", "a".repeat(250));
        assert!(validate_pex_multiaddr(&oversized).is_err());
    }

    #[test]
    fn test_classify_ip_rejects_special_documentation_and_nat64_ranges() {
        assert_eq!(classify_ip("0.1.2.3".parse().unwrap()), IpScope::Invalid);
        assert_eq!(classify_ip("192.0.0.1".parse().unwrap()), IpScope::Invalid);
        assert_eq!(classify_ip("192.0.2.1".parse().unwrap()), IpScope::Invalid);
        assert_eq!(classify_ip("198.18.0.1".parse().unwrap()), IpScope::Invalid);
        assert_eq!(
            classify_ip("198.51.100.5".parse().unwrap()),
            IpScope::Invalid
        );
        assert_eq!(
            classify_ip("203.0.113.10".parse().unwrap()),
            IpScope::Invalid
        );
        assert_eq!(classify_ip("240.0.0.1".parse().unwrap()), IpScope::Invalid);
        assert_eq!(
            classify_ip("::127.0.0.1".parse().unwrap()),
            IpScope::Invalid
        );
        assert_eq!(
            classify_ip("64:ff9b::127.0.0.1".parse().unwrap()),
            IpScope::Invalid
        );
        assert_eq!(
            classify_ip("64:ff9b:1::1".parse().unwrap()),
            IpScope::Invalid
        );
        assert_eq!(
            classify_ip("2001:db8::1".parse().unwrap()),
            IpScope::Invalid
        );
        assert_eq!(classify_ip("2002::1".parse().unwrap()), IpScope::Invalid);
        assert_eq!(classify_ip("fec0::1".parse().unwrap()), IpScope::Invalid);
        assert_eq!(classify_ip("1.1.1.10".parse().unwrap()), IpScope::Public);
        assert_eq!(
            classify_ip("2606:4700:4700::1111".parse().unwrap()),
            IpScope::Public
        );
    }

    #[test]
    fn test_ipv4_mapped_ipv6_loopback_classified_as_loopback() {
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(classify_ip(mapped), IpScope::Loopback);
        assert!(!scope_allowed_for_peer(
            classify_ip(mapped),
            IpScope::Public,
            true,
        ));
    }

    #[test]
    fn test_gossip_hides_loopback_and_private_from_public_peer() {
        let local_peer = PeerId::random();
        let requester_peer = PeerId::random();
        let candidates: Vec<Multiaddr> = vec![
            "/ip4/127.0.0.1/tcp/6885".parse().unwrap(),
            "/ip4/192.168.1.50/tcp/6884".parse().unwrap(),
            "/ip4/1.1.1.20/tcp/6884".parse().unwrap(),
        ];

        let gossiped = filter_addresses_for_gossip(
            &candidates,
            &requester_peer,
            Some("8.8.4.10".parse().unwrap()),
            None,
            &local_peer,
            &HashSet::new(),
            &HashSet::new(),
            true,
        );

        assert_eq!(gossiped, vec!["/ip4/1.1.1.20/tcp/6884".to_string()]);
    }

    #[test]
    fn test_gossip_allows_loopback_for_loopback_peer_when_private_pex_enabled() {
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
            true,
        );

        assert_eq!(gossiped, vec![other_addr.to_string()]);
    }

    #[test]
    fn test_public_node_behind_docker_nat_blocks_private_pex_gossip_and_receive() {
        let allow_private = should_allow_private_pex(
            None,
            "/ip4/0.0.0.0/tcp/46885",
            &["/ip4/1.1.1.10/tcp/46885".to_string()],
        );
        assert!(!allow_private);

        let local_peer = PeerId::random();
        let requester_peer = PeerId::random();
        let nat_ip: IpAddr = "172.17.0.1".parse().unwrap();
        let candidates: Vec<Multiaddr> = vec![
            "/ip4/172.17.0.5/tcp/46885".parse().unwrap(),
            "/ip4/1.1.1.20/tcp/46885".parse().unwrap(),
        ];

        let gossiped = filter_addresses_for_gossip(
            &candidates,
            &requester_peer,
            Some(nat_ip),
            None,
            &local_peer,
            &HashSet::new(),
            &HashSet::new(),
            allow_private,
        );
        assert_eq!(gossiped, vec!["/ip4/1.1.1.20/tcp/46885".to_string()]);

        let received = filter_received_peer_addresses(
            &[
                "/ip4/172.17.0.5/tcp/46885".to_string(),
                "/ip4/127.0.0.1/tcp/46885".to_string(),
                "/ip4/8.8.4.10/tcp/46885".to_string(),
            ],
            Some(nat_ip),
            &local_peer,
            &HashSet::new(),
            &HashSet::new(),
            allow_private,
        );
        assert_eq!(
            received,
            vec!["/ip4/8.8.4.10/tcp/46885".parse::<Multiaddr>().unwrap()]
        );
    }

    #[test]
    fn test_should_allow_private_pex_for_loopback_and_private_static_peers() {
        assert!(should_allow_private_pex(
            None,
            "/ip4/127.0.0.1/tcp/46885",
            &[],
        ));
        assert!(should_allow_private_pex(
            None,
            "/ip4/0.0.0.0/tcp/46885",
            &["/ip4/192.168.1.22/tcp/46885".to_string()],
        ));
        assert!(!should_allow_private_pex(
            Some(false),
            "/ip4/127.0.0.1/tcp/46885",
            &[],
        ));
        assert!(should_allow_private_pex(
            Some(true),
            "/ip4/0.0.0.0/tcp/46885",
            &[],
        ));
    }

    #[test]
    fn test_receive_rejects_blocked_and_self_and_disallowed_scope() {
        let local_peer = PeerId::random();
        let blocked_ip: IpAddr = "1.1.1.99".parse().unwrap();
        let raw = vec![
            format!("/ip4/1.1.1.1/tcp/6884/p2p/{local_peer}"),
            "/ip4/1.1.1.99/tcp/6884".to_string(),
            "/ip4/127.0.0.1/tcp/6884".to_string(),
            "/ip4/10.0.0.5/tcp/6884".to_string(),
            "/ip4/1.1.1.42/tcp/6884".to_string(),
        ];

        let accepted = filter_received_peer_addresses(
            &raw,
            Some("8.8.4.10".parse().unwrap()),
            &local_peer,
            &HashSet::from([("1.1.1.1".parse().unwrap(), 6884)]),
            &HashSet::from([blocked_ip]),
            true,
        );

        assert_eq!(
            accepted,
            vec!["/ip4/1.1.1.42/tcp/6884".parse::<Multiaddr>().unwrap()]
        );
    }

    #[test]
    fn mapped_listener_matches_observed_ipv4() {
        let peer_id = PeerId::random();
        let listeners = ["/ip6/::ffff:1.2.3.4/tcp/6884".parse().unwrap()];
        let derived =
            derive_reachable_peer_address(peer_id, Some("1.2.3.4".parse().unwrap()), &listeners)
                .unwrap();
        assert_eq!(
            derived.to_string(),
            format!("/ip4/1.2.3.4/tcp/6884/p2p/{peer_id}")
        );
    }

    #[test]
    fn mapped_listener_matches_resolved_ipv4() {
        let peer_id = PeerId::random();
        let listeners = ["/ip6/::ffff:1.2.3.4/tcp/6884".parse().unwrap()];
        let resolved = HashSet::from(["1.2.3.4".parse().unwrap()]);
        let derived =
            derive_reachable_peer_address_from_resolved(peer_id, &resolved, &listeners).unwrap();
        assert_eq!(
            derived.to_string(),
            format!("/ip4/1.2.3.4/tcp/6884/p2p/{peer_id}")
        );
    }

    #[test]
    fn test_derive_reachable_peer_address_substitutes_wildcard_bind() {
        let peer_id = PeerId::random();
        let listen_addrs = vec!["/ip4/0.0.0.0/tcp/6884".parse().unwrap()];
        let derived = derive_reachable_peer_address(
            peer_id,
            Some("192.168.1.22".parse().unwrap()),
            &listen_addrs,
        )
        .unwrap();
        assert_eq!(
            derived.to_string(),
            format!("/ip4/192.168.1.22/tcp/6884/p2p/{peer_id}")
        );
    }

    #[test]
    fn test_derive_reachable_peer_address_rejects_third_party_victim_ip() {
        let peer_id = PeerId::random();
        let listen_addrs = vec!["/ip4/8.8.8.8/tcp/6884".parse().unwrap()];
        let derived = derive_reachable_peer_address(
            peer_id,
            Some("1.1.1.10".parse().unwrap()),
            &listen_addrs,
        );
        assert!(derived.is_none());
    }

    #[test]
    fn test_atomic_peer_persistence_roundtrip() {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("node_key");
        let peers_path = peer_store_path_for_key_file(&key_path);
        assert_eq!(peers_path, dir.path().join("node_key.peers.json"));

        let peers: Vec<Multiaddr> = vec![
            "/ip4/1.1.1.10/tcp/6884".parse().unwrap(),
            "/ip6/2606:4700:4700::1111/tcp/6884".parse().unwrap(),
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

    #[test]
    fn test_extract_dns_target_from_multiaddr_handles_dns_dns4_dns6_and_skips_ip() {
        let dns4: Multiaddr = "/dns4/node-a/tcp/6884".parse().unwrap();
        assert_eq!(
            extract_dns_target_from_multiaddr(&dns4),
            Some(DnsPeerTarget {
                host: "node-a".to_string(),
                port: 6884,
                family_filter: DnsFamilyFilter::Ipv4Only,
            })
        );

        let dns6: Multiaddr = "/dns6/node-a/tcp/6884".parse().unwrap();
        assert_eq!(
            extract_dns_target_from_multiaddr(&dns6),
            Some(DnsPeerTarget {
                host: "node-a".to_string(),
                port: 6884,
                family_filter: DnsFamilyFilter::Ipv6Only,
            })
        );

        let dns_any: Multiaddr = "/dns/seed.example/tcp/46884".parse().unwrap();
        assert_eq!(
            extract_dns_target_from_multiaddr(&dns_any),
            Some(DnsPeerTarget {
                host: "seed.example".to_string(),
                port: 46884,
                family_filter: DnsFamilyFilter::Any,
            })
        );

        let ip_addr: Multiaddr = "/ip4/172.18.0.2/tcp/6884".parse().unwrap();
        assert_eq!(extract_dns_target_from_multiaddr(&ip_addr), None);

        let zero_port: Multiaddr = "/dns4/node-a/tcp/0".parse().unwrap();
        assert_eq!(extract_dns_target_from_multiaddr(&zero_port), None);
    }

    #[test]
    fn test_select_best_resolved_ip_prefers_public_over_private_over_loopback() {
        let all_three: HashSet<IpAddr> = HashSet::from([
            "127.0.0.1".parse().unwrap(),
            "172.18.0.2".parse().unwrap(),
            "203.0.114.5".parse().unwrap(),
        ]);
        assert_eq!(
            select_best_resolved_ip(&all_three),
            Some("203.0.114.5".parse().unwrap())
        );

        let private_and_loopback: HashSet<IpAddr> =
            HashSet::from(["127.0.0.1".parse().unwrap(), "172.18.0.2".parse().unwrap()]);
        assert_eq!(
            select_best_resolved_ip(&private_and_loopback),
            Some("172.18.0.2".parse().unwrap())
        );

        let loopback_only: HashSet<IpAddr> = HashSet::from(["127.0.0.1".parse().unwrap()]);
        assert_eq!(
            select_best_resolved_ip(&loopback_only),
            Some("127.0.0.1".parse().unwrap())
        );

        let invalid_only: HashSet<IpAddr> =
            HashSet::from(["0.0.0.0".parse().unwrap(), "198.51.100.9".parse().unwrap()]);
        assert_eq!(select_best_resolved_ip(&invalid_only), None);
    }

    #[test]
    fn test_derive_reachable_peer_address_from_resolved_ignores_victim_ip_and_substitutes_wildcard()
    {
        let peer_id = PeerId::random();
        let resolved_ips: HashSet<IpAddr> = HashSet::from(["203.0.114.5".parse().unwrap()]);

        let victim_only: Vec<Multiaddr> = vec![
            "/ip4/198.51.100.9/tcp/6884".parse().unwrap(),
            "/ip4/1.1.1.1/tcp/6884".parse().unwrap(),
        ];
        assert!(
            derive_reachable_peer_address_from_resolved(peer_id, &resolved_ips, &victim_only)
                .is_none()
        );

        let victim_and_wildcard: Vec<Multiaddr> = vec![
            "/ip4/1.1.1.1/tcp/6884".parse().unwrap(),
            "/ip4/0.0.0.0/tcp/6884".parse().unwrap(),
        ];
        let derived = derive_reachable_peer_address_from_resolved(
            peer_id,
            &resolved_ips,
            &victim_and_wildcard,
        )
        .unwrap();
        assert_eq!(
            derived.to_string(),
            format!("/ip4/203.0.114.5/tcp/6884/p2p/{peer_id}")
        );
    }

    #[test]
    fn test_derive_reachable_peer_address_from_resolved_rejects_unverified_loopback() {
        let peer_id = PeerId::random();
        let resolved_ips: HashSet<IpAddr> = HashSet::from(["172.18.0.2".parse().unwrap()]);

        let loopback_only: Vec<Multiaddr> = vec!["/ip4/127.0.0.1/tcp/6884".parse().unwrap()];
        assert!(
            derive_reachable_peer_address_from_resolved(peer_id, &resolved_ips, &loopback_only)
                .is_none()
        );

        let loopback_and_wildcard: Vec<Multiaddr> = vec![
            "/ip4/127.0.0.1/tcp/6884".parse().unwrap(),
            "/ip4/0.0.0.0/tcp/6884".parse().unwrap(),
        ];
        let derived = derive_reachable_peer_address_from_resolved(
            peer_id,
            &resolved_ips,
            &loopback_and_wildcard,
        )
        .unwrap();
        assert_eq!(
            derived.to_string(),
            format!("/ip4/172.18.0.2/tcp/6884/p2p/{peer_id}")
        );
    }

    #[test]
    fn test_derive_reachable_peer_address_from_resolved_accepts_verified_loopback_and_ipv6() {
        let peer_id = PeerId::random();
        let loopback_resolved: HashSet<IpAddr> = HashSet::from(["127.0.0.1".parse().unwrap()]);
        let loopback_listen: Vec<Multiaddr> = vec!["/ip4/127.0.0.1/tcp/6884".parse().unwrap()];
        let derived_loopback = derive_reachable_peer_address_from_resolved(
            peer_id,
            &loopback_resolved,
            &loopback_listen,
        )
        .unwrap();
        assert_eq!(
            derived_loopback.to_string(),
            format!("/ip4/127.0.0.1/tcp/6884/p2p/{peer_id}")
        );

        let ipv6_resolved: HashSet<IpAddr> =
            HashSet::from(["2606:4700:4700::1111".parse().unwrap()]);
        let ipv6_wildcard: Vec<Multiaddr> = vec![
            "/ip4/0.0.0.0/tcp/6884".parse().unwrap(),
            "/ip6/::/tcp/6884".parse().unwrap(),
        ];
        let derived_ipv6 =
            derive_reachable_peer_address_from_resolved(peer_id, &ipv6_resolved, &ipv6_wildcard)
                .unwrap();
        assert_eq!(
            derived_ipv6.to_string(),
            format!("/ip6/2606:4700:4700::1111/tcp/6884/p2p/{peer_id}")
        );
    }

    #[tokio::test]
    async fn test_resolve_outbound_dns_peer_ips_filters_by_family() {
        let ipv4_target = DnsPeerTarget {
            host: "127.0.0.1".to_string(),
            port: 6884,
            family_filter: DnsFamilyFilter::Ipv4Only,
        };
        assert_eq!(
            resolve_outbound_dns_peer_ips(&ipv4_target).await,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );

        let ipv6_mismatch_target = DnsPeerTarget {
            host: "127.0.0.1".to_string(),
            port: 6884,
            family_filter: DnsFamilyFilter::Ipv6Only,
        };
        assert!(
            resolve_outbound_dns_peer_ips(&ipv6_mismatch_target)
                .await
                .is_empty()
        );
    }
}
