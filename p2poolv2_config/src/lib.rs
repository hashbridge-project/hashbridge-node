// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use bitcoin::address::NetworkChecked;
use bitcoin::{Address, Network};
use bitcoindrpc::BitcoinRpcConfig;
use ipnet::IpNet;
use serde::Deserialize;
use std::collections::HashMap;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Default version mask for BIP 323 version rolling.
pub const DEFAULT_VERSION_MASK: i32 = 0x1fffe000;

/// Error type for configuration parsing and validation.
#[derive(Debug, Clone)]
pub struct ConfigError {
    pub message: String,
}

impl std::error::Error for ConfigError {}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

/// Parse and validate a bitcoin address string for a given network.
pub fn parse_address(address: &str, network: Network) -> Result<Address, ConfigError> {
    let parsed_address = Address::from_str(address).map_err(|error| ConfigError {
        message: format!("Invalid address: {error}"),
    })?;

    parsed_address
        .require_network(network)
        .map_err(|_| ConfigError {
            message: format!("Address does not match network: {network}"),
        })
}

/// Max length for pool signature P2Poolv2 + 8 more bytes for users to add
/// Room for a 4-byte tag and a 32-byte commitment: the hub link puts
/// `"HBR1" || root` in its place.
const MAX_POOL_SIGNATURE_LENGTH: usize = 40;

/// Marker type for raw (unparsed) StratumConfig state
#[derive(Debug, Clone, Default)]
pub struct Raw;

/// Marker type for parsed (validated) StratumConfig state
#[derive(Debug, Clone)]
pub struct Parsed;

/// The `[stratum]` section: the mining pipeline that builds the work hubs
/// mine on. The node no longer runs a stratum server; the section keeps its
/// name for the remaining mining pipeline settings. Unknown or removed server
/// keys (`hostname`, `port`, the difficulties, `max_connections`, `mode`, ...)
/// are rejected.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "State: Default"))]
pub struct StratumConfig<State = Raw> {
    /// The ZMQ publisher address for block hashes
    pub zmqpubhashblock: String,
    /// The donation address for developers (string in Raw state)
    pub donation_address: Option<String>,
    /// The donation basis points
    pub donation: Option<u16>,
    /// The fee address (string in Raw state)
    pub fee_address: Option<String>,
    /// The fee basis points
    pub fee: Option<u16>,
    /// The network can be "main", "bitcoin", "mainnet", "testnet4", "signet", or "regtest"
    #[serde(deserialize_with = "deserialize_network")]
    pub network: bitcoin::Network,
    /// The version mask to use for version-rolling
    #[serde(deserialize_with = "deserialize_version_mask")]
    pub version_mask: i32,
    /// Optional pool signature to include in coinbase. A hub link needs it to
    /// be 36 bytes, the length of the `"HBR1" || root` it commits instead.
    pub pool_signature: Option<String>,

    // Parsed addresses - only available when State = Parsed
    #[serde(skip)]
    pub donation_address_parsed: Option<Address<NetworkChecked>>,
    #[serde(skip)]
    pub fee_address_parsed: Option<Address<NetworkChecked>>,

    #[serde(skip)]
    #[serde(default)]
    _state: PhantomData<State>,
}

impl StratumConfig<Raw> {
    /// Parse and validate addresses, converting from Raw to Parsed state
    pub fn parse(self) -> Result<StratumConfig<Parsed>, ConfigError> {
        if self
            .pool_signature
            .as_ref()
            .is_some_and(|signature| signature.len() > MAX_POOL_SIGNATURE_LENGTH)
        {
            return Err(ConfigError {
                message: format!("Pool signature length is limited to {MAX_POOL_SIGNATURE_LENGTH}"),
            });
        }

        if self.donation_address.is_some()
            || self.donation.is_some()
            || self.fee_address.is_some()
            || self.fee.is_some()
        {
            return Err(ConfigError {
                message: "HashBridge nodes forbid share-header donation and fee cuts; leave donation_address, donation, fee_address, and fee unset".to_string(),
            });
        }

        Ok(StratumConfig {
            zmqpubhashblock: self.zmqpubhashblock,
            donation_address: None,
            donation: None,
            fee_address: None,
            fee: None,
            network: self.network,
            version_mask: self.version_mask,
            pool_signature: self.pool_signature,
            donation_address_parsed: None,
            fee_address_parsed: None,
            _state: PhantomData,
        })
    }
}

impl StratumConfig<Parsed> {
    /// Get the parsed and validated donation address, if any
    pub fn donation_address(&self) -> Option<&Address<NetworkChecked>> {
        self.donation_address_parsed.as_ref()
    }

    /// Get the parsed and validated fee address, if any
    pub fn fee_address(&self) -> Option<&Address<NetworkChecked>> {
        self.fee_address_parsed.as_ref()
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl StratumConfig<Raw> {
    /// Helper for tests to create a basic StratumConfig
    /// Uses regtest network by default with a valid regtest address
    pub fn new_for_test_default() -> Self {
        StratumConfig {
            zmqpubhashblock: "tcp://127.0.0.1:28332".to_string(),
            donation_address: None,
            donation: None,
            fee_address: None,
            fee: None,
            network: bitcoin::Network::Signet,
            version_mask: DEFAULT_VERSION_MASK,
            pool_signature: None,
            donation_address_parsed: None,
            fee_address_parsed: None,
            _state: PhantomData,
        }
    }
}

/// Helper function to deserialize the network from the config file.
/// Possible values are: main, bitcoin, mainnet, test, testnet4, signet, regtest
fn deserialize_network<'de, D>(deserializer: D) -> Result<bitcoin::Network, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let network_string: String = serde::Deserialize::deserialize(deserializer)?;
    match network_string.as_str() {
        "bitcoin" | "mainnet" => Ok(bitcoin::Network::Bitcoin),
        _ => bitcoin::Network::from_core_arg(&network_string).map_err(serde::de::Error::custom),
    }
}

fn deserialize_version_mask<'de, D>(deserializer: D) -> Result<i32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let hex_string: String = serde::Deserialize::deserialize(deserializer)?;
    i32::from_str_radix(&hex_string, 16).map_err(serde::de::Error::custom)
}

fn default_pex_enabled() -> bool {
    true
}

fn default_target_outbound_peers() -> u32 {
    8
}

fn default_max_known_peers() -> usize {
    256
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    #[serde(default)]
    pub rules: rules::Rules,
    pub listen_address: String,
    /// Static peers to dial at startup and reconnect to with backoff. These
    /// stay pinned permanently regardless of `target_outbound_peers`.
    #[serde(default)]
    pub dial_peers: Vec<String>,
    pub max_pending_incoming: u32,
    pub max_pending_outgoing: u32,
    pub max_established_incoming: u32,
    pub max_established_outgoing: u32,
    pub max_established_per_peer: u32,
    pub max_workbase_per_second: u32,
    pub max_userworkbase_per_second: u32,
    pub max_miningshare_per_second: u32,
    pub max_inventory_per_second: u32,
    pub max_transaction_per_second: u32,
    pub max_requests_per_second: u64,
    pub dial_timeout_secs: u64,
    /// IP addresses to block from connecting. Connections from these IPs
    /// are immediately disconnected.
    #[serde(default)]
    pub blocked_ips: Vec<String>,
    /// File holding this node's libp2p identity key, created on first start.
    /// With it set the peer ID survives restarts, so peers can pin it. Without
    /// it the node makes a new key, and so a new peer ID, every start.
    #[serde(default)]
    pub node_key_file: Option<String>,
    /// Enable lightweight peer exchange (PEX) to discover additional peers from
    /// connected peers. Defaults to true.
    #[serde(default = "default_pex_enabled")]
    pub pex_enabled: bool,
    /// Allow exchanging private (RFC1918/ULA/link-local) and loopback addresses
    /// over PEX. When omitted (`None`), private/loopback PEX is enabled only
    /// when `listen_address` is loopback or at least one static `dial_peers`
    /// entry uses a private/loopback IP; public nodes default to `false` so
    /// Docker or NAT gateways cannot leak or inject LAN addresses.
    #[serde(default)]
    pub pex_allow_private: Option<bool>,
    /// DNS seed endpoints as `host:port` strings resolved via `lookup_host`
    /// when outbound peer count is below `target_outbound_peers`.
    #[serde(default)]
    pub dns_seeds: Vec<String>,
    /// Desired number of outbound peer connections maintained using dynamic
    /// peers learned from PEX and `dns_seeds`. Defaults to 8.
    #[serde(default = "default_target_outbound_peers")]
    pub target_outbound_peers: u32,
    /// Maximum number of dynamic peer addresses retained in memory and on disk.
    /// Defaults to 256.
    #[serde(default = "default_max_known_peers")]
    pub max_known_peers: usize,
}

pub mod rules;

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            rules: rules::Rules::default(),
            listen_address: "".to_string(),
            dial_peers: vec![],
            max_pending_incoming: 10,
            max_pending_outgoing: 10,
            max_established_incoming: 50,
            max_established_outgoing: 50,
            // Two, not one: when two nodes dial each other at the same moment
            // each can keep its own outbound connection and refuse the other's
            // inbound one, so with a limit of one both connections close and
            // they retry. A second slot lets both survive. More only duplicates
            // traffic, as libp2p multiplexes every protocol over one connection.
            max_established_per_peer: 2,
            max_workbase_per_second: 10,
            max_userworkbase_per_second: 10,
            max_miningshare_per_second: 100,
            max_inventory_per_second: 100,
            max_transaction_per_second: 100,
            max_requests_per_second: 100,
            dial_timeout_secs: 30,
            blocked_ips: vec![],
            node_key_file: None,
            pex_enabled: default_pex_enabled(),
            pex_allow_private: None,
            dns_seeds: vec![],
            target_outbound_peers: default_target_outbound_peers(),
            max_known_peers: default_max_known_peers(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct StoreConfig {
    pub path: String,
}

#[derive(Debug, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// Log to file if specified
    pub file: Option<String>,
    /// Log level (defaults to "info")
    #[serde(default = "default_log_level")]
    pub level: String,
    /// Log to stdout if `true`
    #[serde(default = "default_log_console")]
    pub console: Option<bool>,
}

fn default_log_console() -> Option<bool> {
    Some(true)
}

fn default_log_level() -> String {
    "info".to_string()
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// The hostname for the API server
    pub hostname: String,
    /// The port for the API server
    pub port: u16,
    /// Optional authentication username
    pub auth_user: Option<String>,
    /// Optional authentication token (salt$hmac format, used by the server)
    pub auth_token: Option<String>,
    /// Optional raw password for CLI client authentication (not used by server)
    pub auth_password: Option<String>,
    /// Enable permissive CORS for the API server
    #[serde(default)]
    pub cors_allowed: bool,
    /// Accept client IP headers from a proxy connected over loopback.
    #[serde(default)]
    pub trust_loopback_proxy: bool,
    /// Proxies whose client IP headers are accepted: IP addresses or CIDR
    /// networks. `trust_loopback_proxy` adds the loopback networks to these.
    #[serde(default, deserialize_with = "deserialize_trusted_proxies")]
    pub trusted_proxies: Vec<String>,
}

/// Validate and store proxies in the same address family as API clients.
fn deserialize_trusted_proxies<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut entries: Vec<String> = serde::Deserialize::deserialize(deserializer)?;
    for entry in &mut entries {
        let network = parse_trusted_proxy(entry).map_err(serde::de::Error::custom)?;
        if entry.contains(':') && network.addr().is_ipv4() {
            *entry = if entry.contains('/') {
                network.to_string()
            } else {
                network.addr().to_string()
            };
        }
    }
    Ok(entries)
}

/// Networks allowed to name the client they forward a request for. The
/// default trusts nobody.
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies {
    networks: Vec<IpNet>,
}

impl TrustedProxies {
    /// Parse IP addresses and CIDR networks, adding `127.0.0.0/8` and
    /// `::1/128` when `trust_loopback` is set.
    pub fn new(entries: &[String], trust_loopback: bool) -> Result<Self, ConfigError> {
        let mut networks = Vec::with_capacity(entries.len() + 2);
        if trust_loopback {
            networks.push(IpNet::new_assert(IpAddr::V4(Ipv4Addr::LOCALHOST), 8));
            networks.push(IpNet::from(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        }
        for entry in entries {
            networks.push(parse_trusted_proxy(entry)?);
        }
        Ok(Self { networks })
    }

    /// Whether `address` belongs to a trusted proxy. IPv4-mapped IPv6
    /// addresses must be converted to IPv4 first.
    pub fn contains(&self, address: IpAddr) -> bool {
        self.networks
            .iter()
            .any(|network| network.contains(&address))
    }
}

/// Convert IPv4-mapped proxies to IPv4, removing the 96 mapping bits
/// from CIDR prefixes. A network covering every address is refused:
/// clients could then choose the address they are charged as.
fn parse_trusted_proxy(entry: &str) -> Result<IpNet, ConfigError> {
    let network = entry
        .parse::<IpAddr>()
        .map(IpNet::from)
        .or_else(|_| entry.parse::<IpNet>())
        .map_err(|_| ConfigError {
            message: format!("Invalid trusted proxy '{entry}': expected an IP address or CIDR"),
        })?;
    let address = network.addr().to_canonical();
    let network = if address != network.addr() {
        IpNet::new_assert(address, network.prefix_len().saturating_sub(96))
    } else {
        network
    };
    if network.prefix_len() == 0 {
        return Err(ConfigError {
            message: format!("Invalid trusted proxy '{entry}': it trusts every address"),
        });
    }
    Ok(network)
}

/// Custom Debug to redact password
impl std::fmt::Debug for ApiConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ApiConfig")
            .field("hostname", &self.hostname)
            .field("port", &self.port)
            .field("auth_user", &self.auth_user)
            .field("auth_token", &"[redacted]")
            .field("auth_password", &"[redacted]")
            .field("cors_allowed", &self.cors_allowed)
            .field("trust_loopback_proxy", &self.trust_loopback_proxy)
            .field("trusted_proxies", &self.trusted_proxies)
            .finish()
    }
}

/// Configuration for the no-PoW load-test simulation.
///
/// Used by `p2poolv2_sim::config::SimNodeConfig` for the `[sim]` section when
/// running simulation binaries built with the `sim` cargo feature; non-sim
/// `Config` rejects unknown sections including `[sim]`.
/// See docs/simulation/load-test-plan.md.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct SimConfig {
    /// Master switch for this node's sim emitter / statistical block-find.
    #[serde(default)]
    pub enabled: bool,
    /// This node's payout identity (bitcoin address); should be distinct per node.
    pub miner_address: String,
    /// Modeled hashrate H_i in hashes/sec; sets the emission rate.
    pub hashrate: f64,
    /// Expected number of shares per bitcoin block (global; same on all nodes).
    pub block_to_share_ratio: u64,
    /// Per-node RNG seed for reproducible emission/block-find. Should differ per
    /// node so timelines decorrelate; omit for a nondeterministic seed. A cheap
    /// RNG is fine -- this is a simulation, not entropy that guards funds.
    #[serde(default)]
    pub seed: Option<u64>,
    /// Artificial delay (milliseconds) applied to this node's outbound share
    /// announcements, modeling network latency. Over loopback, propagation is
    /// otherwise near-instant and the chain stays linear; a non-zero delay
    /// widens the window for concurrent emission, so uncles appear and uncle
    /// rate tracks this value. Default 0 (no delay).
    #[serde(default)]
    pub propagation_delay_ms: Option<u64>,
    /// Unix time (seconds) to use as the ASERT difficulty anchor instead of the
    /// genesis timestamp. The fixed regtest genesis is dated in the past, so the
    /// share chain is permanently "behind schedule" and ASERT stays floored at
    /// the easy clamp (the chain races, never reaching a steady rate). Setting
    /// this to ~launch time lets ASERT regulate around the 10s target. MUST be
    /// identical across all nodes (the harness writes one shared value) or their
    /// ASERT targets diverge and shares are rejected.
    #[serde(default)]
    pub asert_anchor_time: Option<u64>,
    /// Total network hashrate (hashes/sec) = sum over all nodes. Used to anchor
    /// the genesis difficulty at the steady-state value (`hashrate * 10s / 2^32`)
    /// so the chain starts regulated instead of climbing from the easy clamp for
    /// ~15-20 min. MUST be identical across nodes (it sets the genesis target,
    /// hence the genesis hash). Omit to keep the fixed genesis target.
    #[serde(default)]
    pub network_hashrate: Option<u64>,
    /// Sim-only override of the ASERT ideal block time (seconds). Smaller =
    /// more blocks per minute (time-compressed runs for faster data). MUST be
    /// identical across nodes (ASERT consensus). Omit for the default 10s.
    #[serde(default)]
    pub ideal_block_time_secs: Option<u32>,
}

/// Config for p2poolv2 nodes
///
/// The network config switches to defaults if not provided. Unknown sections
/// and unknown keys in any section are rejected.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct Config {
    #[serde(default)]
    pub network: NetworkConfig,
    pub store: StoreConfig,
    pub stratum: StratumConfig,
    pub bitcoinrpc: BitcoinRpcConfig,
    pub logging: LoggingConfig,
    pub api: ApiConfig,
    /// The HashBridge hub link (`p2poolv2_lib::hub_ipc`). Absent, no hub can
    /// connect.
    #[serde(default)]
    pub hub_ipc: Option<HubIpcConfig>,
}

/// Where hubs connect and the token they must present.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct HubIpcConfig {
    /// `tcp://host:port`, or `unix:///path` on unix. Hub and node run side by
    /// side: never expose this beyond the host or a private network.
    pub listen: String,
    /// Shared secret every hub sends in its `Hello`.
    pub token: String,
    /// Send hubs no work until the share chain is current (its confirmed tip
    /// at most five minutes old), so a node joining a federation does not
    /// hand out work on a stale tip, every share of which would be orphaned.
    /// Hubs still connect meanwhile. The first node of a new federation has
    /// only its old genesis and never becomes current on its own: set it
    /// false there.
    #[serde(default = "default_wait_for_chain_sync")]
    pub wait_for_chain_sync: bool,
}

fn default_wait_for_chain_sync() -> bool {
    true
}

/// Build the `P2POOL_*` environment source, keeping only keys that use the
/// `__` section separator (such as `P2POOL_API__PORT`). Single-underscore
/// variables such as `P2POOL_CONFIG` (for `--config`) or legacy
/// `P2POOL_API_PORT` are ignored rather than treated as unknown top-level
/// fields.
pub fn p2pool_env_source() -> config::Environment {
    let env_vars: HashMap<String, String> = std::env::vars()
        .filter(|(key, _)| key.starts_with("P2POOL_") && key["P2POOL_".len()..].contains("__"))
        .collect();
    config::Environment::with_prefix("P2POOL")
        .prefix_separator("_")
        .separator("__")
        .source(Some(env_vars))
}

#[allow(dead_code)]
impl Config {
    pub fn load(path: &str) -> Result<Self, config::ConfigError> {
        let loaded: Self = config::Config::builder()
            .add_source(config::File::with_name(path))
            // Nesting uses `__` so that a single `_` stays part of a field name.
            // With a single-underscore separator, P2POOL_NETWORK_DIAL_TIMEOUT_SECS
            // addresses network.dial.timeout.secs, which does not exist, and the
            // override is silently discarded. See the env_override tests.
            .add_source(p2pool_env_source())
            .build()?
            .try_deserialize()?;
        loaded.validate()?;
        Ok(loaded)
    }

    /// Validate startup invariants after loading or programmatic overrides.
    pub fn validate(&self) -> Result<StratumConfig<Parsed>, config::ConfigError> {
        self.network.rules.check_build()?;
        if self.hub_ipc.is_some()
            && self.stratum.pool_signature.as_ref().map(String::len) != Some(36)
        {
            return Err(config::ConfigError::Message(
                "stratum.pool_signature must be exactly 36 bytes when hub_ipc is enabled".into(),
            ));
        }
        for entry in &self.network.blocked_ips {
            entry.parse::<IpAddr>().map_err(|error| {
                config::ConfigError::Message(format!(
                    "invalid network.blocked_ips entry {entry}: {error}"
                ))
            })?;
        }
        self.stratum
            .clone()
            .parse()
            .map_err(|error| config::ConfigError::Message(error.to_string()))
    }

    pub fn with_listen_address(mut self, listen_address: String) -> Self {
        self.network.listen_address = listen_address;
        self
    }

    pub fn with_dial_peers(mut self, dial_peers: Vec<String>) -> Self {
        self.network.dial_peers = dial_peers;
        self
    }

    pub fn with_max_pending_incoming(mut self, max_pending_incoming: u32) -> Self {
        self.network.max_pending_incoming = max_pending_incoming;
        self
    }

    pub fn with_max_pending_outgoing(mut self, max_pending_outgoing: u32) -> Self {
        self.network.max_pending_outgoing = max_pending_outgoing;
        self
    }

    pub fn with_max_established_incoming(mut self, max_established_incoming: u32) -> Self {
        self.network.max_established_incoming = max_established_incoming;
        self
    }

    pub fn with_max_established_outgoing(mut self, max_established_outgoing: u32) -> Self {
        self.network.max_established_outgoing = max_established_outgoing;
        self
    }

    pub fn with_max_established_per_peer(mut self, max_established_per_peer: u32) -> Self {
        self.network.max_established_per_peer = max_established_per_peer;
        self
    }

    pub fn with_store_path(mut self, store_path: String) -> Self {
        self.store.path = store_path;
        self
    }

    pub fn with_stratum_zmqpubhashblock(mut self, zmqpubhashblock: String) -> Self {
        self.stratum.zmqpubhashblock = zmqpubhashblock;
        self
    }

    pub fn with_pool_signature(mut self, pool_signature: Option<String>) -> Self {
        self.stratum.pool_signature = pool_signature;
        self
    }

    pub fn with_bitcoinrpc_url(mut self, bitcoin_url: String) -> Self {
        self.bitcoinrpc.url = bitcoin_url;
        self
    }

    pub fn with_bitcoinrpc_username(mut self, bitcoin_username: String) -> Self {
        self.bitcoinrpc.username = bitcoin_username;
        self
    }

    pub fn with_bitcoinrpc_password(mut self, bitcoin_password: String) -> Self {
        self.bitcoinrpc.password = bitcoin_password;
        self
    }

    pub fn with_bitcoin_network(mut self, network: bitcoin::Network) -> Self {
        self.stratum.network = network;
        self
    }

    pub fn with_api_hostname(mut self, hostname: String) -> Self {
        self.api.hostname = hostname;
        self
    }

    pub fn with_api_port(mut self, port: u16) -> Self {
        self.api.port = port;
        self
    }

    pub fn with_api_auth_user(mut self, auth_user: Option<String>) -> Self {
        self.api.auth_user = auth_user;
        self
    }

    pub fn with_api_auth_token(mut self, auth_token: Option<String>) -> Self {
        self.api.auth_token = auth_token;
        self
    }

    pub fn with_max_requests_per_second(mut self, max_requests_per_second: u64) -> Self {
        self.network.max_requests_per_second = max_requests_per_second;
        self
    }

    pub fn with_node_key_file(mut self, node_key_file: Option<String>) -> Self {
        self.network.node_key_file = node_key_file;
        self
    }

    pub fn with_pex_enabled(mut self, pex_enabled: bool) -> Self {
        self.network.pex_enabled = pex_enabled;
        self
    }

    pub fn with_pex_allow_private(mut self, pex_allow_private: Option<bool>) -> Self {
        self.network.pex_allow_private = pex_allow_private;
        self
    }

    pub fn with_dns_seeds(mut self, dns_seeds: Vec<String>) -> Self {
        self.network.dns_seeds = dns_seeds;
        self
    }

    pub fn with_target_outbound_peers(mut self, target_outbound_peers: u32) -> Self {
        self.network.target_outbound_peers = target_outbound_peers;
        self
    }

    pub fn with_max_known_peers(mut self, max_known_peers: usize) -> Self {
        self.network.max_known_peers = max_known_peers;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use temp_env::with_var;
    use tokio_test::assert_err;

    #[test]
    fn rejects_invalid_blocked_ip() {
        let mut config = Config::load("../config.sample.toml").unwrap();
        config.network.blocked_ips = vec!["bad-ip".into()];
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("network.blocked_ips")
        );
    }

    #[test]
    fn hub_requires_exact_pool_signature_bytes() {
        let mut config = load_with_hub_ipc(
            "signature",
            "listen = \"tcp://127.0.0.1:7070\"\ntoken = \"secret\"\n",
        );
        config.stratum.pool_signature = None;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("stratum.pool_signature")
        );
        config.stratum.pool_signature = Some("x".repeat(35));
        assert!(config.validate().is_err());
        config.stratum.pool_signature = Some("x".repeat(36));
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_config_builder() {
        let config = Config::load("../config.sample.toml").unwrap();
        let config = config
            .with_listen_address("127.0.0.1:8080".to_string())
            .with_dial_peers(vec![
                "peer1.example.com".to_string(),
                "peer2.example.com".to_string(),
            ])
            .with_max_pending_incoming(10)
            .with_max_pending_outgoing(10)
            .with_max_established_incoming(50)
            .with_max_established_outgoing(50)
            .with_max_established_per_peer(1)
            .with_store_path("/tmp/store".to_string())
            .with_stratum_zmqpubhashblock("tcp://127.0.0.1:28332".to_string())
            .with_bitcoinrpc_url("http://localhost:8332".to_string())
            .with_bitcoinrpc_username("testuser".to_string())
            .with_bitcoinrpc_password("testpass".to_string())
            .with_bitcoin_network(bitcoin::Network::Signet)
            .with_api_hostname("127.0.0.1".to_string())
            .with_api_port(3000)
            .with_api_auth_user(Some("admin".to_string()))
            .with_api_auth_token(Some("secret_token".to_string()));

        assert_eq!(config.network.listen_address, "127.0.0.1:8080");
        assert_eq!(
            config.network.dial_peers,
            vec!["peer1.example.com", "peer2.example.com"]
        );
        assert_eq!(config.store.path, "/tmp/store");

        assert_eq!(
            config.stratum.zmqpubhashblock,
            "tcp://127.0.0.1:28332".to_string()
        );

        assert_eq!(config.bitcoinrpc.url, "http://localhost:8332");
        assert_eq!(config.bitcoinrpc.username, "testuser");
        assert_eq!(config.bitcoinrpc.password, "testpass");

        assert_eq!(config.network.max_pending_incoming, 10);
        assert_eq!(config.network.max_pending_outgoing, 10);
        assert_eq!(config.network.max_established_incoming, 50);
        assert_eq!(config.network.max_established_outgoing, 50);
        assert_eq!(config.network.max_established_per_peer, 1);

        // Test API config
        assert_eq!(config.api.hostname, "127.0.0.1");
        assert_eq!(config.api.port, 3000);
        assert_eq!(config.api.auth_user, Some("admin".to_string()));
        assert_eq!(config.api.auth_token, Some("secret_token".to_string()));
    }

    #[test]
    fn unknown_key_in_stratum_is_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "p2poolv2-config-stratum-port-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let bad_config = std::fs::read_to_string("../config.sample.toml")
            .unwrap()
            .replace("[stratum]\n", "[stratum]\nport = 3333\n");
        std::fs::write(&path, bad_config).unwrap();

        let result = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        assert_err!(result);
    }

    #[test]
    fn removed_stratum_mode_is_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "p2poolv2-config-stratum-mode-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let bad_config = std::fs::read_to_string("../config.sample.toml")
            .unwrap()
            .replace("[stratum]\n", "[stratum]\nmode = \"hydrapool\"\n");
        std::fs::write(&path, bad_config).unwrap();

        let result = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        assert_err!(result);
    }

    #[test]
    fn removed_stratum_hostname_is_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "p2poolv2-config-stratum-host-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let bad_config = std::fs::read_to_string("../config.sample.toml")
            .unwrap()
            .replace("[stratum]\n", "[stratum]\nhostname = \"0.0.0.0\"\n");
        std::fs::write(&path, bad_config).unwrap();

        let result = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        assert_err!(result);
    }

    #[test]
    fn unknown_key_in_network_is_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "p2poolv2-config-network-dns-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let bad_config = std::fs::read_to_string("../config.sample.toml")
            .unwrap()
            .replace("[network]\n", "[network]\ndns_seed = false\n");
        std::fs::write(&path, bad_config).unwrap();

        let result = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        assert_err!(result);
    }

    #[test]
    fn unknown_key_in_store_is_rejected() {
        let directory =
            std::env::temp_dir().join(format!("p2poolv2-config-store-ttl-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let bad_config = std::fs::read_to_string("../config.sample.toml")
            .unwrap()
            .replace("[store]\n", "[store]\npplns_ttl_days = 7\n");
        std::fs::write(&path, bad_config).unwrap();

        let result = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        assert_err!(result);
    }

    #[test]
    fn unknown_key_in_logging_is_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "p2poolv2-config-logging-stats-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let bad_config = std::fs::read_to_string("../config.sample.toml")
            .unwrap()
            .replace("[logging]\n", "[logging]\nstats_dir = \"./logs/stats\"\n");
        std::fs::write(&path, bad_config).unwrap();

        let result = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        assert_err!(result);
    }

    #[test]
    fn unknown_key_in_api_is_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "p2poolv2-config-api-unknown-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let bad_config = std::fs::read_to_string("../config.sample.toml")
            .unwrap()
            .replace("[api]\n", "[api]\nunknown_flag = true\n");
        std::fs::write(&path, bad_config).unwrap();

        let result = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        assert_err!(result);
    }

    #[test]
    fn unknown_key_in_hub_ipc_is_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "p2poolv2-config-hub-unknown-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let mut bad_config = std::fs::read_to_string("../config.sample.toml").unwrap();
        bad_config.push_str(
            "\n[hub_ipc]\nlisten = \"tcp://127.0.0.1:7070\"\ntoken = \"secret\"\nextra = 1\n",
        );
        std::fs::write(&path, bad_config).unwrap();

        let result = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        assert_err!(result);
    }

    #[test]
    fn unknown_top_level_section_is_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "p2poolv2-config-top-unknown-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let mut bad_config = std::fs::read_to_string("../config.sample.toml").unwrap();
        bad_config.push_str("\n[hydrapool]\nenabled = true\n");
        std::fs::write(&path, bad_config).unwrap();

        let result = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        assert_err!(result);
    }

    #[test]
    fn sample_configs_load_cleanly() {
        assert!(Config::load("../config.sample.toml").is_ok());
        assert!(Config::load("../config-docker.sample.toml").is_ok());
    }

    #[test]
    fn p2pool_config_env_var_does_not_fail_strict_deserialization() {
        with_var("P2POOL_CONFIG", Some("/etc/p2poolv2/config.toml"), || {
            assert!(Config::load("../config.sample.toml").is_ok());
        });
    }

    #[test]
    fn unknown_key_via_env_override_is_rejected() {
        with_var("P2POOL_STRATUM__PORT", Some("3333"), || {
            assert_err!(Config::load("../config.sample.toml"));
        });
    }

    #[test]
    fn unknown_key_in_bitcoinrpc_is_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "p2poolv2-config-bitcoinrpc-unknown-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let bad_config = std::fs::read_to_string("../config.sample.toml")
            .unwrap()
            .replace("[bitcoinrpc]\n", "[bitcoinrpc]\nextra_rpc_key = true\n");
        std::fs::write(&path, bad_config).unwrap();

        let result = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        assert_err!(result);
    }

    #[test]
    fn p2pool_logging_console_env_is_accepted() {
        with_var("P2POOL_LOGGING__CONSOLE", Some("1"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.logging.console, Some(true));
        });
    }

    /// Load `config.sample.toml` with `hub_ipc` as its `[hub_ipc]` section,
    /// through a file under a directory named after `test`.
    fn load_with_hub_ipc(test: &str, hub_ipc: &str) -> Config {
        let directory =
            std::env::temp_dir().join(format!("p2poolv2-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let mut config = std::fs::read_to_string("../config.sample.toml").unwrap();
        config.push_str("\n[hub_ipc]\n");
        config.push_str(hub_ipc);
        std::fs::write(&path, config).unwrap();
        let config = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        config.unwrap()
    }

    /// The hub link waits for share chain sync unless told not to.
    #[test]
    fn hub_ipc_waits_for_chain_sync_by_default() {
        let config = load_with_hub_ipc(
            "hub-ipc-default",
            "listen = \"tcp://127.0.0.1:7070\"\ntoken = \"secret\"\n",
        );
        let hub_ipc = config.hub_ipc.unwrap();
        assert_eq!(hub_ipc.listen, "tcp://127.0.0.1:7070");
        assert_eq!(hub_ipc.token, "secret");
        assert!(hub_ipc.wait_for_chain_sync);
    }

    /// A federation's first node turns the wait off.
    #[test]
    fn hub_ipc_wait_for_chain_sync_can_be_turned_off() {
        let config = load_with_hub_ipc(
            "hub-ipc-no-wait",
            "listen = \"tcp://127.0.0.1:7070\"\ntoken = \"secret\"\nwait_for_chain_sync = false\n",
        );
        assert!(!config.hub_ipc.unwrap().wait_for_chain_sync);
    }

    /// Characterisation tests for environment-variable overrides.
    ///
    /// `Config::load` layers `config::Environment` with prefix `P2POOL` and
    /// separator `_` over the TOML file. The separator is also what appears
    /// inside many field names, so which keys are reachable is not obvious.
    /// These tests pin the behaviour, because getting it wrong starts the node
    /// with the wrong settings rather than failing.
    #[test]
    fn env_override_applies_to_a_nested_string_field() {
        with_var("P2POOL_LOGGING__LEVEL", Some("trace"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.logging.level, "trace");
        });
    }

    /// Integers arrive from the environment as strings and have to be coerced.
    #[test]
    fn env_override_applies_to_a_nested_integer_field() {
        with_var("P2POOL_API__PORT", Some("59999"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.api.port, 59999);
        });
    }

    #[test]
    fn api_proxy_trust_requires_opt_in() {
        let config = Config::load("../config.sample.toml").unwrap();
        assert!(!config.api.trust_loopback_proxy);
        with_var("P2POOL_API__TRUST_LOOPBACK_PROXY", Some("true"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert!(config.api.trust_loopback_proxy);
        });
    }

    #[test]
    fn trusted_proxies_default_to_none() {
        let config = Config::load("../config.sample.toml").unwrap();
        assert!(config.api.trusted_proxies.is_empty());
    }

    #[test]
    fn trusted_proxies_load_from_the_api_section() {
        let directory = std::env::temp_dir().join(format!(
            "p2poolv2-config-trusted-proxies-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let contents = std::fs::read_to_string("../config.sample.toml")
            .unwrap()
            .replace(
                "[api]\n",
                "[api]\ntrusted_proxies = [\"::ffff:172.18.0.5\", \"::ffff:10.0.0.0/104\"]\n",
            );
        std::fs::write(&path, contents).unwrap();

        let result = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        assert_eq!(
            result.unwrap().api.trusted_proxies,
            vec!["172.18.0.5", "10.0.0.0/8"]
        );
    }

    #[test]
    fn malformed_trusted_proxy_is_rejected_at_load() {
        let directory = std::env::temp_dir().join(format!(
            "p2poolv2-config-trusted-proxies-bad-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.toml");
        let contents = std::fs::read_to_string("../config.sample.toml")
            .unwrap()
            .replace("[api]\n", "[api]\ntrusted_proxies = [\"172.18.0.300\"]\n");
        std::fs::write(&path, contents).unwrap();

        let result = Config::load(path.to_str().unwrap());
        std::fs::remove_dir_all(&directory).unwrap();
        let message = result.unwrap_err().to_string();
        assert!(message.contains("172.18.0.300"), "{message}");
    }

    #[test]
    fn trusted_proxy_address_matches_only_itself() {
        let proxies = TrustedProxies::new(&["172.18.0.5".to_string()], false).unwrap();
        assert!(proxies.contains(IpAddr::from([172, 18, 0, 5])));
        assert!(!proxies.contains(IpAddr::from([172, 18, 0, 6])));
        assert!(!proxies.contains(IpAddr::from([127, 0, 0, 1])));
    }

    #[test]
    fn mapped_trusted_proxies_match_canonical_clients() {
        let proxies = TrustedProxies::new(
            &["::ffff:172.18.0.5".into(), "::ffff:10.0.0.0/104".into()],
            false,
        )
        .unwrap();
        assert!(proxies.contains(IpAddr::from([172, 18, 0, 5])));
        assert!(!proxies.contains(IpAddr::from([172, 18, 0, 6])));
        assert!(proxies.contains(IpAddr::from([10, 255, 255, 255])));
        assert!(!proxies.contains(IpAddr::from([11, 0, 0, 0])));
    }

    #[test]
    fn trusted_proxy_ipv4_network_matches_its_whole_range() {
        let proxies = TrustedProxies::new(&["172.16.0.0/12".to_string()], false).unwrap();
        assert!(proxies.contains(IpAddr::from([172, 16, 0, 0])));
        assert!(proxies.contains(IpAddr::from([172, 31, 255, 255])));
        assert!(!proxies.contains(IpAddr::from([172, 32, 0, 0])));
    }

    #[test]
    fn trusted_proxy_network_may_have_host_bits_set() {
        let proxies = TrustedProxies::new(&["127.0.0.1/8".to_string()], false).unwrap();
        assert!(proxies.contains(IpAddr::from([127, 0, 0, 0])));
        assert!(proxies.contains(IpAddr::from([127, 255, 0, 1])));
        assert!(!proxies.contains(IpAddr::from([128, 0, 0, 1])));
    }

    #[test]
    fn trusted_proxy_ipv6_network_does_not_match_ipv4() {
        let proxies = TrustedProxies::new(&["fd00::/8".to_string()], false).unwrap();
        assert!(proxies.contains("fd00::5".parse().unwrap()));
        assert!(!proxies.contains("fe80::5".parse().unwrap()));
        assert!(!proxies.contains(IpAddr::from([172, 18, 0, 5])));
    }

    #[test]
    fn loopback_flag_trusts_both_loopback_networks() {
        let proxies = TrustedProxies::new(&[], true).unwrap();
        assert!(proxies.contains(IpAddr::from([127, 0, 0, 1])));
        assert!(proxies.contains(IpAddr::from([127, 9, 9, 9])));
        assert!(proxies.contains("::1".parse().unwrap()));
        assert!(!proxies.contains(IpAddr::from([172, 18, 0, 5])));
    }

    #[test]
    fn trusted_proxy_hostname_is_rejected() {
        assert_err!(TrustedProxies::new(&["caddy".to_string()], false));
    }

    #[test]
    fn empty_trusted_proxy_is_rejected() {
        assert_err!(TrustedProxies::new(&[String::new()], false));
    }

    #[test]
    fn trusted_proxy_prefix_longer_than_the_address_is_rejected() {
        assert_err!(TrustedProxies::new(&["10.0.0.0/33".to_string()], false));
    }

    /// Trusting every address leaves no untrusted hop to charge.
    #[test]
    fn trusted_proxy_network_covering_every_address_is_rejected() {
        assert_err!(TrustedProxies::new(&["0.0.0.0/0".to_string()], false));
        assert_err!(TrustedProxies::new(&["::/0".to_string()], false));
        assert_err!(TrustedProxies::new(&["::ffff:0.0.0.0/96".into()], false));
        assert_err!(TrustedProxies::new(&["::ffff:0.0.0.0/95".into()], false));
    }

    /// Booleans are coerced from strings the same way integers are.
    #[test]
    fn env_override_applies_to_a_nested_bool_field() {
        with_var("P2POOL_LOGGING__CONSOLE", Some("false"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.logging.console, Some(false));
        });
    }

    /// An Option<String> field is populated, not left None.
    #[test]
    fn env_override_applies_to_a_nested_option_field() {
        with_var("P2POOL_LOGGING__FILE", Some("/tmp/env.log"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.logging.file, Some("/tmp/env.log".to_string()));
        });
    }

    /// A field whose own name contains an underscore is reachable, because the
    /// nesting separator is `__` and single underscores stay part of the key.
    ///
    /// With a single-underscore separator this override was silently discarded:
    /// `P2POOL_NETWORK_DIAL_TIMEOUT_SECS` addressed `network.dial.timeout.secs`,
    /// which does not exist, so the file value survived and nothing reported it.
    #[test]
    fn env_override_reaches_a_field_whose_name_contains_an_underscore() {
        with_var("P2POOL_NETWORK__DIAL_TIMEOUT_SECS", Some("99"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.network.dial_timeout_secs, 99);
        });
    }

    /// The listen address is the other field docker-compose sets that a
    /// single-underscore separator could not reach.
    #[test]
    fn env_override_reaches_the_network_listen_address() {
        with_var(
            "P2POOL_NETWORK__LISTEN_ADDRESS",
            Some("/ip4/10.0.0.1/tcp/6884"),
            || {
                let config = Config::load("../config.sample.toml").unwrap();
                assert_eq!(config.network.listen_address, "/ip4/10.0.0.1/tcp/6884");
            },
        );
    }

    /// dial_peers is optional, so it can be commented out of the config and
    /// the node only accepts inbound connections.
    #[test]
    fn dial_peers_defaults_to_empty_when_absent() {
        let config = Config::load("../config.sample.toml").unwrap();
        assert!(config.network.dial_peers.is_empty());
    }

    /// A single-underscore key no longer resolves, so an operator carrying the
    /// old spelling forward gets the file value rather than a silent surprise
    /// in a different field.
    #[test]
    fn env_override_ignores_the_old_single_underscore_spelling() {
        with_var("P2POOL_API_PORT", Some("59999"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_ne!(config.api.port, 59999);
        });
    }

    /// The exact keys docker/docker-compose.p2poolv2.yml sets, asserted
    /// together so the container and the config schema cannot drift apart.
    ///
    /// Compose deliberately does not set `stratum.network` or
    /// `bitcoinrpc.url`. Those are the operator's, from the mounted
    /// config.toml: an override here would silently contradict that file and
    /// fail late, either on the wrong chain or against the wrong bitcoind.
    /// `env_override_reaches_the_network_listen_address` covers the one key
    /// that used to be unreachable and now applies.
    #[test]
    fn env_overrides_used_by_docker_compose_all_apply() {
        temp_env::with_vars(
            [
                ("P2POOL_STORE__PATH", Some("/p2poolv2/data/signet")),
                ("P2POOL_API__PORT", Some("46884")),
                (
                    "P2POOL_NETWORK__LISTEN_ADDRESS",
                    Some("/ip4/0.0.0.0/tcp/6884"),
                ),
            ],
            || {
                let config = Config::load("../config.sample.toml").unwrap();
                assert_eq!(config.store.path, "/p2poolv2/data/signet");
                assert_eq!(config.api.port, 46884);
                assert_eq!(config.network.listen_address, "/ip4/0.0.0.0/tcp/6884");
            },
        );
    }

    /// The bitcoind endpoint must stay a passthrough in compose, never a
    /// forced value.
    #[test]
    fn docker_compose_passes_the_bitcoind_endpoint_through_without_a_default() {
        let entries: Vec<&str> = include_str!("../../docker/docker-compose.p2poolv2.yml")
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("- P2POOL_"))
            .collect();
        let endpoint = entries
            .iter()
            .find(|line| line.contains("BITCOINRPC__URL"))
            .expect("compose should pass the bitcoind endpoint through");
        assert_eq!(
            *endpoint, "- P2POOL_BITCOINRPC__URL",
            "must be a bare passthrough, with no value or default"
        );
    }

    /// NETWORK drives both the chain and the store directory, and is required
    /// rather than defaulted.
    #[test]
    fn docker_compose_requires_network_and_uses_it_for_chain_and_store() {
        let entries: Vec<&str> = include_str!("../../docker/docker-compose.p2poolv2.yml")
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("- P2POOL_"))
            .collect();
        let chain = entries
            .iter()
            .find(|line| line.contains("STRATUM__NETWORK"))
            .expect("compose should set the chain from NETWORK");
        assert!(
            chain.contains("${NETWORK:?"),
            "NETWORK must be required, not defaulted: {chain}"
        );
        let store = entries
            .iter()
            .find(|line| line.contains("STORE__PATH"))
            .expect("compose should set the store path");
        assert!(
            store.contains("${NETWORK}"),
            "store path must follow the same NETWORK as the chain: {store}"
        );
    }

    #[test]
    fn test_config_from_env_vars() {
        with_var(
            "P2POOL_BITCOINRPC__URL",
            Some("http://bitcoin-from-env:8332"),
            || {
                // Load config from file first
                let config = Config::load("../config.sample.toml").unwrap();

                // Check that the environment variable overrides the config file value
                assert_eq!(config.bitcoinrpc.url, "http://bitcoin-from-env:8332");
            },
        );
    }

    #[test]
    fn test_default_network_config() {
        let config = NetworkConfig::default();
        assert!(config.listen_address.is_empty());
    }

    #[test]
    fn test_pool_signature_option() {
        // Test with None
        let config = StratumConfig::<Raw>::new_for_test_default();
        assert_eq!(config.pool_signature, None);

        // Test parsing preserves pool_signature
        let parsed = config.parse().unwrap();
        assert_eq!(parsed.pool_signature, None);

        // Test with Some value
        let mut config_with_sig = StratumConfig::<Raw>::new_for_test_default();
        config_with_sig.pool_signature = Some("MyPool/1.0".to_string());
        assert_eq!(
            config_with_sig.pool_signature,
            Some("MyPool/1.0".to_string())
        );

        // Test parsing preserves Some value
        let parsed_with_sig = config_with_sig.parse().unwrap();
        assert_eq!(
            parsed_with_sig.pool_signature,
            Some("MyPool/1.0".to_string())
        );

        // A 36-byte signature fits: room for a 4-byte tag and a 32-byte commitment.
        let mut config_with_sig = StratumConfig::<Raw>::new_for_test_default();
        config_with_sig.pool_signature = Some("HBR1".to_string() + &"x".repeat(32));
        assert!(config_with_sig.parse().is_ok());

        // Test sig length limit
        let mut config_with_sig = StratumConfig::<Raw>::new_for_test_default();
        config_with_sig.pool_signature = Some("x".repeat(41));
        assert_err!(config_with_sig.parse());
    }

    #[test]
    fn test_parse_fails_with_donation_address_only() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.donation_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.donation = None;
        let result = config.parse();
        assert_err!(&result);
        assert!(
            result
                .unwrap_err()
                .message
                .contains("forbid share-header donation and fee cuts")
        );
    }

    #[test]
    fn test_parse_fails_with_donation_amount_only() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.donation_address = None;
        config.donation = Some(50);
        let result = config.parse();
        assert_err!(&result);
        assert!(
            result
                .unwrap_err()
                .message
                .contains("forbid share-header donation and fee cuts")
        );
    }

    #[test]
    fn test_parse_fails_with_both_donation_fields() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.donation_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.donation = Some(50);
        let result = config.parse();
        assert_err!(&result);
        assert!(
            result
                .unwrap_err()
                .message
                .contains("forbid share-header donation and fee cuts")
        );
    }

    #[test]
    fn test_parse_fails_with_fee_address_only() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.fee_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.fee = None;
        let result = config.parse();
        assert_err!(&result);
        assert!(
            result
                .unwrap_err()
                .message
                .contains("forbid share-header donation and fee cuts")
        );
    }

    #[test]
    fn test_parse_fails_with_fee_amount_only() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.fee_address = None;
        config.fee = Some(200);
        let result = config.parse();
        assert_err!(&result);
        assert!(
            result
                .unwrap_err()
                .message
                .contains("forbid share-header donation and fee cuts")
        );
    }

    #[test]
    fn test_parse_fails_with_both_fee_fields() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.fee_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.fee = Some(200);
        let result = config.parse();
        assert_err!(&result);
        assert!(
            result
                .unwrap_err()
                .message
                .contains("forbid share-header donation and fee cuts")
        );
    }

    #[test]
    fn test_parse_succeeds_with_neither_donation_nor_fee() {
        let config = StratumConfig::<Raw>::new_for_test_default();
        assert!(config.donation_address.is_none());
        assert!(config.donation.is_none());
        assert!(config.fee_address.is_none());
        assert!(config.fee.is_none());
        let parsed = config.parse().unwrap();
        assert!(parsed.donation_address_parsed.is_none());
        assert!(parsed.fee_address_parsed.is_none());
    }

    #[test]
    fn test_network_pex_and_dns_seed_defaults_when_omitted() {
        let directory =
            std::env::temp_dir().join(format!("p2poolv2-pex-defaults-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("minimal.toml");
        let raw = std::fs::read_to_string("../config.sample.toml")
            .unwrap()
            .lines()
            .filter(|line| {
                !line.starts_with("pex_enabled")
                    && !line.starts_with("dns_seeds")
                    && !line.starts_with("target_outbound_peers")
                    && !line.starts_with("max_known_peers")
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&path, raw).unwrap();

        let config = Config::load(path.to_str().unwrap()).unwrap();
        std::fs::remove_dir_all(&directory).unwrap();

        assert!(config.network.pex_enabled);
        assert_eq!(config.network.pex_allow_private, None);
        assert!(config.network.dns_seeds.is_empty());
        assert_eq!(config.network.target_outbound_peers, 8);
        assert_eq!(config.network.max_known_peers, 256);
    }

    #[test]
    fn test_network_pex_and_dns_seed_custom_values() {
        let directory =
            std::env::temp_dir().join(format!("p2poolv2-pex-custom-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("custom.toml");
        let raw = std::fs::read_to_string("../config.sample.toml")
            .unwrap()
            .replace(
                "pex_enabled = true",
                "pex_enabled = false\npex_allow_private = false",
            )
            .replace(
                "dns_seeds = []",
                "dns_seeds = [\"seed1.example.org:6884\", \"seed2.example.org:6884\"]",
            )
            .replace("target_outbound_peers = 8", "target_outbound_peers = 12")
            .replace("max_known_peers = 256", "max_known_peers = 128");
        std::fs::write(&path, raw).unwrap();

        let config = Config::load(path.to_str().unwrap()).unwrap();
        std::fs::remove_dir_all(&directory).unwrap();

        assert!(!config.network.pex_enabled);
        assert_eq!(config.network.pex_allow_private, Some(false));
        assert_eq!(
            config.network.dns_seeds,
            vec![
                "seed1.example.org:6884".to_string(),
                "seed2.example.org:6884".to_string()
            ]
        );
        assert_eq!(config.network.target_outbound_peers, 12);
        assert_eq!(config.network.max_known_peers, 128);
    }

    #[test]
    fn deserialize_network_accepts_main() {
        let raw_config = include_str!("../../config.sample.toml")
            .replace("network = \"signet\"", "network = \"main\"");
        let loaded: Config = config::Config::builder()
            .add_source(config::File::from_str(
                &raw_config,
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(loaded.stratum.network, bitcoin::Network::Bitcoin);
    }

    #[test]
    fn deserialize_network_accepts_bitcoin_alias() {
        let raw_config = include_str!("../../config.sample.toml")
            .replace("network = \"signet\"", "network = \"bitcoin\"");
        let loaded: Config = config::Config::builder()
            .add_source(config::File::from_str(
                &raw_config,
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(loaded.stratum.network, bitcoin::Network::Bitcoin);
    }

    #[test]
    fn deserialize_network_accepts_mainnet_alias() {
        let raw_config = include_str!("../../config.sample.toml")
            .replace("network = \"signet\"", "network = \"mainnet\"");
        let loaded: Config = config::Config::builder()
            .add_source(config::File::from_str(
                &raw_config,
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(loaded.stratum.network, bitcoin::Network::Bitcoin);
    }

    #[test]
    fn deserialize_network_accepts_testnet4() {
        let raw_config = include_str!("../../config.sample.toml")
            .replace("network = \"signet\"", "network = \"testnet4\"");
        let loaded: Config = config::Config::builder()
            .add_source(config::File::from_str(
                &raw_config,
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(loaded.stratum.network, bitcoin::Network::Testnet4);
    }

    #[test]
    fn deserialize_network_accepts_signet() {
        let raw_config = include_str!("../../config.sample.toml");
        let loaded: Config = config::Config::builder()
            .add_source(config::File::from_str(raw_config, config::FileFormat::Toml))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(loaded.stratum.network, bitcoin::Network::Signet);
    }

    #[test]
    fn deserialize_network_accepts_regtest() {
        let raw_config = include_str!("../../config.sample.toml")
            .replace("network = \"signet\"", "network = \"regtest\"");
        let loaded: Config = config::Config::builder()
            .add_source(config::File::from_str(
                &raw_config,
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(loaded.stratum.network, bitcoin::Network::Regtest);
    }

    #[test]
    fn deserialize_network_rejects_unknown_network() {
        let raw_config = include_str!("../../config.sample.toml")
            .replace("network = \"signet\"", "network = \"unknownnet\"");
        let result: Result<Config, _> = config::Config::builder()
            .add_source(config::File::from_str(
                &raw_config,
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize();
        assert_err!(result);
    }
}
