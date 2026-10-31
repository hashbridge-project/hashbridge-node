// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

pub mod request_response;
use crate::config::Config;
use bitcoin::BlockHash;
use libp2p::connection_limits;
use libp2p::ping;
use libp2p::request_response::ProtocolSupport;
use libp2p::{identify, identity::Keypair, swarm::NetworkBehaviour};
use request_response::{ConsensusCodec, P2PoolRequestResponseProtocol, protocol_string};
use request_response::{RequestResponseBehaviour, RequestResponseEvent};
use std::convert::Infallible;
use std::error::Error;
use std::time::Duration;

/// Interval between ping probes sent to each connected peer
const PING_INTERVAL_SECS: u64 = 30;

// Combine the behaviors we want to use
#[derive(NetworkBehaviour)]
#[behaviour(to_swarm = "P2PoolBehaviourEvent")]
pub struct P2PoolBehaviour {
    pub identify: identify::Behaviour,
    pub ping: ping::Behaviour,
    pub request_response: RequestResponseBehaviour,
    pub limits: connection_limits::Behaviour,
}

// Define the events that can be emitted by our behavior
#[derive(Debug)]
#[allow(dead_code)]
// Variant sizes are set by the libp2p event types we wrap; boxing them would
// force an allocation on every swarm event.
#[allow(clippy::large_enum_variant)]
pub enum P2PoolBehaviourEvent {
    Identify(identify::Event),
    Ping(ping::Event),
    RequestResponse(RequestResponseEvent),
}

#[allow(dead_code)]
impl P2PoolBehaviour {
    /// Build the swarm behaviour for the share chain identified by
    /// `genesis_hash`. The hash is carried in every protocol name so peers on
    /// another share chain cannot negotiate with this node.
    pub fn new(
        local_key: &Keypair,
        config: &Config,
        genesis_hash: BlockHash,
    ) -> Result<Self, Box<dyn Error>> {
        let identify_config = identify::Config::new(
            protocol_string(config.stratum.network, genesis_hash),
            local_key.public(),
        )
        .with_agent_version(format!("p2poolv2/{}", env!("CARGO_PKG_VERSION")))
        .with_push_listen_addr_updates(true);
        let identify_behaviour = identify::Behaviour::new(identify_config);

        let limits_config = connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(config.network.max_pending_incoming))
            .with_max_pending_outgoing(Some(config.network.max_pending_outgoing))
            .with_max_established_incoming(Some(config.network.max_established_incoming))
            .with_max_established_outgoing(Some(config.network.max_established_outgoing))
            .with_max_established_per_peer(Some(config.network.max_established_per_peer));
        let limits = connection_limits::Behaviour::new(limits_config);

        let ping_config =
            ping::Config::new().with_interval(Duration::from_secs(PING_INTERVAL_SECS));
        let ping_behaviour = ping::Behaviour::new(ping_config);

        let behaviour = P2PoolBehaviour {
            identify: identify_behaviour,
            ping: ping_behaviour,
            request_response: RequestResponseBehaviour::with_codec(
                ConsensusCodec,
                std::iter::once((
                    P2PoolRequestResponseProtocol::new(config.stratum.network, genesis_hash),
                    ProtocolSupport::Full,
                )),
                libp2p::request_response::Config::default(),
            ),
            limits,
        };

        Ok(behaviour)
    }
}

impl From<identify::Event> for P2PoolBehaviourEvent {
    fn from(event: identify::Event) -> Self {
        P2PoolBehaviourEvent::Identify(event)
    }
}

impl From<ping::Event> for P2PoolBehaviourEvent {
    fn from(event: ping::Event) -> Self {
        P2PoolBehaviourEvent::Ping(event)
    }
}

impl From<RequestResponseEvent> for P2PoolBehaviourEvent {
    fn from(event: RequestResponseEvent) -> Self {
        P2PoolBehaviourEvent::RequestResponse(event)
    }
}

// Provide From for the uninhabited type the connection_limits behaviour emits.
impl From<Infallible> for P2PoolBehaviourEvent {
    fn from(event: Infallible) -> Self {
        // Infallible can never be constructed, so this is unreachable.
        match event {}
    }
}
