// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::node::connection_tracker::PeerInfoResponse;
use crate::node::messages::Message;
use crate::node::p2p_health::P2pHealth;
use std::error::Error;
use std::net::IpAddr;
use tokio::sync::oneshot;

/// Commands for communication between node handle and actor
/// We allow large enum variants because we want to avoid heap allocations for these frequently used messages
/// We know that the size difference is large, and we are willing to accept it
#[derive(Debug)]
#[allow(dead_code)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    /// Command telling node's event loop to send message to a specific peer
    SendToPeer(
        libp2p::PeerId,
        Message,
        oneshot::Sender<Result<(), Box<dyn Error + Send + Sync>>>,
    ),
    /// Command to get a list of connected peers
    GetPeers(oneshot::Sender<Vec<libp2p::PeerId>>),
    /// Command to shutdown node
    Shutdown(oneshot::Sender<()>),
    /// Get enriched info for all connected peers
    GetPeerInfos(oneshot::Sender<Vec<PeerInfoResponse>>),
    /// Add an IP to the runtime blocklist
    BlockIp(IpAddr, oneshot::Sender<()>),
    /// Remove an IP from the runtime blocklist
    UnblockIp(IpAddr, oneshot::Sender<()>),
    /// List all blocked IPs
    GetBlockedIps(oneshot::Sender<Vec<IpAddr>>),
    /// Snapshot of P2P health counters, read at `/metrics` scrape time
    GetP2pHealth(oneshot::Sender<P2pHealth>),
}
