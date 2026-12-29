// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

mod presync;

use self::presync::{DeepSync, ForkLead, Recent, Replay};
use crate::node::messages::ShareHeaderBatch;
use crate::node::p2p_message_handlers::MAX_HEADERS_IN_RESPONSE;
use crate::node::p2p_message_handlers::senders::send_getheaders;
use crate::node::request_response_handler::block_fetcher::{BlockFetcherEvent, BlockFetcherHandle};
use crate::node::{SwarmSend, messages::Message};
#[cfg(test)]
#[mockall_double::double]
use crate::pool_difficulty::PoolDifficulty;
#[cfg(not(test))]
use crate::pool_difficulty::PoolDifficulty;
#[cfg(test)]
#[mockall_double::double]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(not(test))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
use crate::shares::share_block::{
    MAX_POOL_TARGET, MIN_CUMULATIVE_CHAIN_WORK_MULTIPLIER, ShareHeader,
};
use crate::shares::validation::{
    MAX_UNCLES, MTP_WINDOW, ShareValidator, is_future_header, median_time_past_with,
    validate_header_median,
};
use crate::store::block_tx_metadata::{BlockMetadata, ChainMembership, Status};
use crate::store::dag_store::MAX_BLOCKS_PER_HEIGHT;
use crate::store::dag_store::MAX_UNCLES_DEPTH;
use crate::store::writer::StoreError;
use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, CompactTarget, Target, Work};
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{debug, error, warn};

/// Depth to go back when retrying getheaders after missing parents/uncles.
const DEEP_LOCATOR_DEPTH: u32 = 100;

/// Maximum consecutive immediate retries from the same peer at the same
/// candidate tip height before suppressing tight retries.
const MAX_CONSECUTIVE_HEADER_RETRIES: u32 = 5;

/// Cooldown after which a peer whose retries were suppressed may try again
/// (for example on the actor's periodic sync retry tick).
const HEADER_RETRY_COOLDOWN: Duration = Duration::from_secs(30);

/// Maximum consecutive full batches from the same peer that neither advance
/// the candidate tip nor advance the batch frontier before stopping
/// immediate pagination.
const MAX_STALLED_FULL_BATCHES: u32 = 2;

/// Number of advancing full header batches between intermediate block-fetch
/// triggers during multi-page catch-up. Page 1 and the final short batch
/// always trigger block fetch; intermediate pages trigger every N pages to
/// avoid quadratic store rescans across deep syncs (e.g. 120,960 shares).
const FULL_BATCH_BLOCK_FETCH_INTERVAL: u32 = 16;

/// Bound on the per-peer retry tracker map so rotating peers cannot grow it
/// without limit.
const MAX_TRACKED_RETRY_PEERS: usize = 256;

/// Shared map of per-peer off-chain header-sync frontier hashes.
///
/// Populated by `HeaderSyncRetryTracker` inside `ResponseWorker` while paging
/// through a competing side fork that has not yet outworked the local candidate
/// tip, and read by `NodeActor` when sending follow-up or sync-retry
/// `GetShareHeaders` requests so interrupted catch-up resumes from the frontier
/// instead of restarting from the fork point.
///
/// Locking discipline: leaf `RwLock` only; never held across `.await` points
/// and never acquired while holding another lock.
#[derive(Clone, Debug, Default)]
pub struct PeerSyncFrontiers {
    frontiers: Arc<RwLock<HashMap<libp2p::PeerId, BlockHash>>>,
}

impl PeerSyncFrontiers {
    /// Create an empty shared frontier map.
    pub fn new() -> Self {
        Self {
            frontiers: Arc::new(RwLock::new(HashMap::with_capacity(16))),
        }
    }

    /// Look up the currently tracked off-chain frontier hash for `peer_id`.
    pub fn get(&self, peer_id: &libp2p::PeerId) -> Option<BlockHash> {
        let guard = self.frontiers.read().ok()?;
        guard.get(peer_id).copied()
    }

    /// Record or update the off-chain frontier hash for `peer_id`, keeping the
    /// map bounded to `MAX_TRACKED_RETRY_PEERS`.
    pub fn set(&self, peer_id: libp2p::PeerId, frontier_hash: BlockHash) {
        if let Ok(mut guard) = self.frontiers.write() {
            if !guard.contains_key(&peer_id)
                && guard.len() >= MAX_TRACKED_RETRY_PEERS
                && let Some(evicted) = guard.keys().next().copied()
            {
                guard.remove(&evicted);
            }
            guard.insert(peer_id, frontier_hash);
        }
    }

    /// Remove any tracked frontier hash for `peer_id`.
    pub fn remove(&self, peer_id: &libp2p::PeerId) {
        if let Ok(mut guard) = self.frontiers.write() {
            guard.remove(peer_id);
        }
    }
}

/// If `frontiers` holds a valid off-chain frontier header for `peer_id` that is
/// still known in the store and not yet on the candidate or confirmed chain,
/// prepend it to `locator` so side-fork pagination resumes from that frontier.
/// Stale, promoted, or invalid frontier entries are removed automatically.
pub(crate) fn prepend_peer_frontier_if_valid(
    frontiers: &PeerSyncFrontiers,
    peer_id: &libp2p::PeerId,
    chain_store_handle: &ChainStoreHandle,
    locator: &mut Vec<BlockHash>,
) {
    let Some(frontier_hash) = frontiers.get(peer_id) else {
        return;
    };
    if locator.contains(&frontier_hash) {
        return;
    }
    match chain_store_handle.get_block_metadata(&frontier_hash) {
        Ok(metadata)
            if metadata.chain == ChainMembership::None
                && metadata.status != Status::Pending
                && metadata.status != Status::Invalid =>
        {
            locator.insert(0, frontier_hash);
        }
        _ => {
            frontiers.remove(peer_id);
        }
    }
}

/// Decision for whether to trigger block fetching on an advancing full header batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockFetchThrottle {
    /// First advancing full batch: resolve fork point and trigger block fetch.
    FetchWithForkPoint,
    /// Periodic intermediate batch: trigger block fetch from confirmed tip + 1
    /// without repeating the fork-point parent walk.
    FetchWithoutForkPoint,
    /// Intermediate full batch between fetch intervals: defer until next interval
    /// or the final short batch.
    Skip,
}

/// Per-peer header sync retry, frontier, and stall state, tracked inside ResponseWorker.
#[derive(Debug, Clone)]
struct PeerHeaderSyncState {
    candidate_tip_height: u32,
    consecutive_retries: u32,
    last_retry_depth: u32,
    last_retry_at: Instant,
    stalled_full_batches: u32,
    last_frontier_hash: Option<BlockHash>,
    last_frontier_height: Option<u32>,
    full_batches_since_block_fetch: u32,
}

/// Decision returned by `HeaderSyncRetryTracker` on a retryable header error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryDecision {
    Retry { depth: u32, attempt: u32 },
    Suppress { attempt: u32 },
}

/// Tracks per-peer retryable header-sync errors, side-fork pagination frontiers,
/// and no-progress full batches to escalate locator depth and break tight
/// livelock loops without wedging multi-page side-fork catch-up.
#[derive(Debug, Default)]
pub struct HeaderSyncRetryTracker {
    deep: HashMap<libp2p::PeerId, DeepSync>,
    leads: HashMap<libp2p::PeerId, ForkLead>,
    peers: HashMap<libp2p::PeerId, PeerHeaderSyncState>,
    frontiers: PeerSyncFrontiers,
}

impl HeaderSyncRetryTracker {
    /// Create an empty retry tracker with its own frontier map.
    pub fn new() -> Self {
        Self::with_frontiers(PeerSyncFrontiers::new())
    }

    /// Create a retry tracker backed by a shared `PeerSyncFrontiers` handle.
    pub fn with_frontiers(frontiers: PeerSyncFrontiers) -> Self {
        Self {
            deep: HashMap::with_capacity(8),
            leads: HashMap::with_capacity(4),
            peers: HashMap::with_capacity(16),
            frontiers,
        }
    }

    /// Return a clone of the shared per-peer frontier map.
    pub fn frontiers(&self) -> PeerSyncFrontiers {
        self.frontiers.clone()
    }

    /// Clear ordinary pagination state after progress. A separate deferred
    /// fork survives an unrelated successful reply from this peer.
    pub fn record_progress(&mut self, peer_id: &libp2p::PeerId) {
        self.peers.remove(peer_id);
        self.frontiers.remove(peer_id);
    }

    /// Clear only the shared side-fork frontier for `peer_id` (for example when
    /// a side-fork batch ends with fewer than `max_headers_in_response` headers).
    pub(crate) fn clear_frontier(&mut self, peer_id: &libp2p::PeerId) {
        self.frontiers.remove(peer_id);
        if let Some(state) = self.peers.get_mut(peer_id) {
            state.last_frontier_hash = None;
            state.last_frontier_height = None;
        }
    }

    /// Expire idle presync sessions so churn cannot permanently fill all slots.
    pub(crate) fn expire_presync(&mut self, now: Instant) {
        self.deep
            .retain(|_, sync| now.duration_since(sync.updated) < Duration::from_secs(600));
    }

    /// Sample verified work even if the peer stops sending pages during replay.
    pub(crate) fn check_leads(&mut self, store: &ChainStoreHandle, now: Instant) {
        self.leads.retain(|_, lead| {
            if !lead.still_leads(store) {
                return false;
            }
            if now.duration_since(lead.since) >= Duration::from_secs(30) {
                store.flag_heavier_fork();
                return false;
            }
            true
        });
    }

    /// Remove state for a disconnected peer.
    pub fn remove_peer(&mut self, peer_id: &libp2p::PeerId) {
        self.deep.remove(peer_id);
        self.leads.remove(peer_id);
        self.peers.remove(peer_id);
        self.frontiers.remove(peer_id);
    }

    /// Evict the stalest entry when at capacity to keep memory bounded.
    fn evict_if_full(&mut self, peer_id: &libp2p::PeerId) {
        if !self.peers.contains_key(peer_id)
            && self.peers.len() >= MAX_TRACKED_RETRY_PEERS
            && let Some((oldest_peer, _)) = self
                .peers
                .iter()
                .min_by_key(|(_, state)| state.last_retry_at)
                .map(|(peer, state)| (*peer, state.last_retry_at))
        {
            self.peers.remove(&oldest_peer);
            self.frontiers.remove(&oldest_peer);
        }
    }

    /// Record an advancing full batch on the candidate chain and return whether
    /// to trigger an immediate block fetch on this page.
    pub(crate) fn record_advancing_full_batch(
        &mut self,
        peer_id: libp2p::PeerId,
        now: Instant,
    ) -> BlockFetchThrottle {
        self.evict_if_full(&peer_id);
        self.frontiers.remove(&peer_id);

        if let Some(state) = self.peers.get_mut(&peer_id) {
            state.consecutive_retries = 0;
            state.last_retry_depth = 0;
            state.stalled_full_batches = 0;
            state.last_frontier_hash = None;
            state.last_frontier_height = None;
            state.last_retry_at = now;

            let previous = state.full_batches_since_block_fetch;
            if previous == 0 {
                state.full_batches_since_block_fetch = 1;
                return BlockFetchThrottle::FetchWithForkPoint;
            }
            if previous >= FULL_BATCH_BLOCK_FETCH_INTERVAL {
                state.full_batches_since_block_fetch = 1;
                return BlockFetchThrottle::FetchWithoutForkPoint;
            }
            state.full_batches_since_block_fetch = previous.saturating_add(1);
            return BlockFetchThrottle::Skip;
        }

        self.peers.insert(
            peer_id,
            PeerHeaderSyncState {
                candidate_tip_height: 0,
                consecutive_retries: 0,
                last_retry_depth: 0,
                last_retry_at: now,
                stalled_full_batches: 0,
                last_frontier_hash: None,
                last_frontier_height: None,
                full_batches_since_block_fetch: 1,
            },
        );
        BlockFetchThrottle::FetchWithForkPoint
    }

    /// Record a retryable header-sync error for `peer_id` at `tip_height` and
    /// decide whether to escalate and retry or suppress tight immediate retries.
    pub(crate) fn record_retryable_error(
        &mut self,
        peer_id: libp2p::PeerId,
        tip_height: u32,
        base_depth: u32,
        now: Instant,
    ) -> RetryDecision {
        self.evict_if_full(&peer_id);

        if let Some(state) = self.peers.get_mut(&peer_id)
            && state.candidate_tip_height == tip_height
        {
            if state.consecutive_retries >= MAX_CONSECUTIVE_HEADER_RETRIES
                && now.duration_since(state.last_retry_at) >= HEADER_RETRY_COOLDOWN
            {
                let depth = base_depth.min(tip_height);
                state.consecutive_retries = 1;
                state.last_retry_depth = depth;
                state.last_retry_at = now;
                return RetryDecision::Retry { depth, attempt: 1 };
            }

            state.consecutive_retries = state.consecutive_retries.saturating_add(1);
            let already_reached_genesis =
                state.last_retry_depth >= tip_height && state.consecutive_retries >= 2;
            if state.consecutive_retries > MAX_CONSECUTIVE_HEADER_RETRIES || already_reached_genesis
            {
                self.frontiers.remove(&peer_id);
                return RetryDecision::Suppress {
                    attempt: state.consecutive_retries,
                };
            }

            if state.consecutive_retries >= 2 {
                self.frontiers.remove(&peer_id);
            }
            let escalated = state
                .last_retry_depth
                .saturating_mul(2)
                .max(state.last_retry_depth.saturating_add(DEEP_LOCATOR_DEPTH));
            let next_depth = base_depth.max(escalated).min(tip_height);
            state.last_retry_depth = next_depth;
            state.last_retry_at = now;
            return RetryDecision::Retry {
                depth: next_depth,
                attempt: state.consecutive_retries,
            };
        }

        let depth = base_depth.min(tip_height);
        self.peers.insert(
            peer_id,
            PeerHeaderSyncState {
                candidate_tip_height: tip_height,
                consecutive_retries: 1,
                last_retry_depth: depth,
                last_retry_at: now,
                stalled_full_batches: 0,
                last_frontier_hash: None,
                last_frontier_height: None,
                full_batches_since_block_fetch: 0,
            },
        );
        RetryDecision::Retry { depth, attempt: 1 }
    }

    /// Record a full batch that did not advance the candidate tip.
    ///
    /// Frontier movement (a strictly higher `frontier_height` than the previous
    /// batch from this peer, or a brand-new unseen frontier header) counts as
    /// forward progress: stall and retry counters reset and the new frontier is
    /// persisted so interrupted side-fork catch-up can resume without wedging.
    ///
    /// Returns `true` when repeated full batches fail to advance the frontier
    /// and immediate pagination should stop.
    pub(crate) fn record_side_fork_batch(
        &mut self,
        peer_id: libp2p::PeerId,
        tip_height: u32,
        frontier_hash: BlockHash,
        frontier_height: Option<u32>,
        last_header_already_known: bool,
        now: Instant,
    ) -> bool {
        self.evict_if_full(&peer_id);

        if let Some(state) = self.peers.get_mut(&peer_id)
            && state.candidate_tip_height == tip_height
        {
            let height_advanced = match (state.last_frontier_height, frontier_height) {
                (Some(previous), Some(current)) => current > previous,
                (None, Some(_)) => true,
                _ => false,
            };
            let frontier_advanced = height_advanced || !last_header_already_known;
            state.last_retry_at = now;

            if frontier_advanced {
                state.stalled_full_batches = 0;
                state.consecutive_retries = 0;
                state.last_frontier_hash = Some(frontier_hash);
                state.last_frontier_height = frontier_height;
                self.frontiers.set(peer_id, frontier_hash);
                return false;
            }

            state.stalled_full_batches = state.stalled_full_batches.saturating_add(1);
            if state.stalled_full_batches >= MAX_STALLED_FULL_BATCHES {
                self.frontiers.remove(&peer_id);
                return true;
            }
            self.frontiers.set(peer_id, frontier_hash);
            return false;
        }

        let initial_stalls = u32::from(last_header_already_known);
        self.peers.insert(
            peer_id,
            PeerHeaderSyncState {
                candidate_tip_height: tip_height,
                consecutive_retries: 0,
                last_retry_depth: 0,
                last_retry_at: now,
                stalled_full_batches: initial_stalls,
                last_frontier_hash: Some(frontier_hash),
                last_frontier_height: frontier_height,
                full_batches_since_block_fetch: 0,
            },
        );
        self.frontiers.set(peer_id, frontier_hash);
        false
    }
}

/// Errors from share header batch validation. Retryable variants
/// indicate missing data that a deeper getheaders may resolve.
/// Non-retryable variants indicate invalid data from the peer.
/// Retryable variants carry the lowest anchor height so the retry
/// locator can start from that point minus a margin.
#[derive(Debug)]
enum HeaderSyncError {
    MissingExternalParents {
        missing: Vec<BlockHash>,
        lowest_anchor_height: u32,
    },
    MissingUncle {
        uncle_hash: BlockHash,
        lowest_anchor_height: u32,
    },
    MissingParentInBatch {
        header: BlockHash,
        parent: BlockHash,
        lowest_anchor_height: u32,
    },
    AsertMismatch {
        block_hash: BlockHash,
        declared: u32,
        expected: u32,
    },
    InsufficientWork,
    DenseHeight {
        height: u32,
        count: usize,
    },
    Other(Box<dyn Error + Send + Sync>),
}

impl HeaderSyncError {
    fn is_retryable(&self) -> bool {
        matches!(
            self,
            HeaderSyncError::MissingExternalParents { .. }
                | HeaderSyncError::MissingUncle { .. }
                | HeaderSyncError::MissingParentInBatch { .. }
        )
    }

    /// Returns the retry depth if this error is retryable.
    /// The depth is calculated so the locator starts 100 blocks
    /// before the lowest anchor height from the failed batch.
    fn retry_depth(&self, tip_height: u32) -> Option<u32> {
        let lowest_anchor_height = match self {
            HeaderSyncError::MissingExternalParents {
                lowest_anchor_height,
                ..
            } => *lowest_anchor_height,
            HeaderSyncError::MissingUncle {
                lowest_anchor_height,
                ..
            } => *lowest_anchor_height,
            HeaderSyncError::MissingParentInBatch {
                lowest_anchor_height,
                ..
            } => *lowest_anchor_height,
            _ => return None,
        };
        let target_height = lowest_anchor_height.saturating_sub(DEEP_LOCATOR_DEPTH);
        Some(tip_height.saturating_sub(target_height))
    }
}

impl fmt::Display for HeaderSyncError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeaderSyncError::MissingExternalParents { missing, .. } => {
                write!(
                    formatter,
                    "External parent(s) not found in store: {missing:?}"
                )
            }
            HeaderSyncError::MissingUncle { uncle_hash, .. } => {
                write!(
                    formatter,
                    "Declared uncle {uncle_hash} not delivered in batch and not in store"
                )
            }
            HeaderSyncError::MissingParentInBatch { header, parent, .. } => {
                write!(
                    formatter,
                    "Header {header} has parent {parent} which is not in batch or store"
                )
            }
            HeaderSyncError::AsertMismatch {
                block_hash,
                declared,
                expected,
            } => {
                write!(
                    formatter,
                    "ASERT mismatch for {block_hash}: declared bits {declared:#010x}, expected {expected:#010x}"
                )
            }
            HeaderSyncError::InsufficientWork => {
                write!(formatter, "Cumulative chain work below minimum")
            }
            HeaderSyncError::DenseHeight { height, count } => {
                write!(
                    formatter,
                    "Height {height} has {count} blocks, exceeds MAX_BLOCKS_PER_HEIGHT"
                )
            }
            HeaderSyncError::Other(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for HeaderSyncError {}

impl From<Box<dyn Error + Send + Sync>> for HeaderSyncError {
    fn from(error: Box<dyn Error + Send + Sync>) -> Self {
        HeaderSyncError::Other(error)
    }
}

impl From<StoreError> for HeaderSyncError {
    fn from(error: StoreError) -> Self {
        HeaderSyncError::Other(error.into())
    }
}

impl From<crate::shares::validation::ValidationError> for HeaderSyncError {
    fn from(error: crate::shares::validation::ValidationError) -> Self {
        HeaderSyncError::Other(error.into())
    }
}

/// Handle ShareHeaders received from a peer.
///
/// The peer_id identifies the peer that sent the headers, allowing
/// follow-up requests to be directed back to the same peer.
///
/// Phase 1 -- Validate:
///   - Defer the suffix starting at the first future header until a later sync
///   - Each header meets minimum pool difficulty (uncle count + target floor)
///   - Headers form a single chain with uncles correctly interleaved
///   - Each header's bits matches the ASERT-computed target from its parent
///   - Cumulative chain work exceeds minimum threshold
///
/// Phase 2 -- Organise:
///   - Before organising each header, validate its uncles (count, duplicates,
///     positions, reuse by an ancestor). Organising credits uncle work to chain
///     work, so this cannot wait for the body. Earlier headers in the batch are
///     already organised, so the check sees them.
///   - Store validated headers via organise_header (persists metadata for later
///     validate_with_pool_difficulty in validate_share_block)
///
/// Then either request more headers or trigger block fetch.
pub async fn handle_share_headers<C: Send + Sync>(
    peer_id: libp2p::PeerId,
    header_batch: ShareHeaderBatch,
    chain_store_handle: ChainStoreHandle,
    swarm_tx: mpsc::Sender<SwarmSend<C>>,
    block_fetcher_handle: BlockFetcherHandle,
    share_validator: &(dyn ShareValidator + Send + Sync),
    retry_tracker: &mut HeaderSyncRetryTracker,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    handle_share_headers_inner(
        peer_id,
        header_batch,
        chain_store_handle,
        swarm_tx,
        block_fetcher_handle,
        share_validator,
        retry_tracker,
        MAX_HEADERS_IN_RESPONSE,
    )
    .await
}

/// Process a received `ShareHeaderBatch` using an explicit `max_headers_in_response`
/// pagination threshold. Exposed only under `test` / `test-utils` so integration
/// tests can exercise multi-batch DAG sync across small pagination boundaries.
#[cfg(any(test, feature = "test-utils"))]
#[allow(clippy::too_many_arguments)]
pub async fn handle_share_headers_with_limit<C: Send + Sync>(
    peer_id: libp2p::PeerId,
    header_batch: ShareHeaderBatch,
    chain_store_handle: ChainStoreHandle,
    swarm_tx: mpsc::Sender<SwarmSend<C>>,
    block_fetcher_handle: BlockFetcherHandle,
    share_validator: &(dyn ShareValidator + Send + Sync),
    retry_tracker: &mut HeaderSyncRetryTracker,
    max_headers_in_response: usize,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    handle_share_headers_inner(
        peer_id,
        header_batch,
        chain_store_handle,
        swarm_tx,
        block_fetcher_handle,
        share_validator,
        retry_tracker,
        max_headers_in_response,
    )
    .await
}

/// Keep only headers eligible under the validator's current clock. A
/// deferred suffix cannot supply anchors, advance a replay checkpoint or
/// trigger immediate pagination. Reuse the original batch in the common case.
fn eligible_header_prefix(batch: ShareHeaderBatch, now: u64) -> ShareHeaderBatch {
    let Some(position) = batch
        .headers()
        .iter()
        .position(|header| is_future_header(header, now))
    else {
        return batch;
    };
    debug!("Deferring future header at position {position}");
    ShareHeaderBatch::from_headers_with_branches(
        batch.headers()[..position]
            .iter()
            .enumerate()
            .map(|(index, header)| (header.clone(), batch.branch(index).to_vec()))
            .collect(),
    )
}

#[allow(clippy::too_many_arguments)]
async fn handle_share_headers_inner<C: Send + Sync>(
    peer_id: libp2p::PeerId,
    header_batch: ShareHeaderBatch,
    chain_store_handle: ChainStoreHandle,
    swarm_tx: mpsc::Sender<SwarmSend<C>>,
    block_fetcher_handle: BlockFetcherHandle,
    share_validator: &(dyn ShareValidator + Send + Sync),
    retry_tracker: &mut HeaderSyncRetryTracker,
    max_headers_in_response: usize,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let header_batch = eligible_header_prefix(header_batch, share_validator.current_time_seconds());
    let page_size = header_batch.len();
    // The locator protocol repeats up to three heights. Only a connected
    // response may advance or replace the retained state for this peer.
    let previous = retry_tracker.deep.get(&peer_id);
    let replay = previous.and_then(|sync| sync.replay_page(&header_batch));
    let continuing = previous.filter(|sync| sync.continues(&header_batch));
    let header_batch = match (&replay, continuing) {
        (Some(page), _) => page.filter(&header_batch)?,
        (None, Some(sync)) => sync.fresh(&header_batch),
        _ => header_batch,
    };
    let share_headers = header_batch.headers();
    debug!("Received {} ShareHeaders", share_headers.len());
    if !share_headers.is_empty() {
        let first = &share_headers[0];
        let last = share_headers.last().unwrap();
        debug!(
            "ShareHeaders batch: first={} (parent={}), last={} (parent={})",
            first.block_hash(),
            first.prev_share_blockhash,
            last.block_hash(),
            last.prev_share_blockhash,
        );
    }

    // No new headers, start fetching any block data for received headers
    if share_headers.is_empty() {
        return trigger_block_fetch(peer_id, &chain_store_handle, &block_fetcher_handle, None)
            .await;
    }

    // Phase 1: Validate the header chain in memory
    let validation = if let Some(sync) = continuing {
        sync.validate_next(&header_batch, &chain_store_handle, share_validator)
    } else {
        validate_header_chain(&header_batch, &chain_store_handle, share_validator)
    };
    if let Err(sync_error) = validation {
        if sync_error.is_retryable() {
            // The depth is subtracted from build_locator's start height, which
            // is the candidate tip, so it must be measured against the same
            // base. Measuring it against the confirmed tip would anchor the
            // retry higher than intended -- a shallower locator, defeating a
            // retry whose purpose is to reach further back.
            let tip_height = chain_store_handle
                .get_candidate_tip_height()
                .ok()
                .flatten()
                .unwrap_or(0);
            let base_depth = sync_error.retry_depth(tip_height).unwrap_or(0);
            match retry_tracker.record_retryable_error(
                peer_id,
                tip_height,
                base_depth,
                Instant::now(),
            ) {
                RetryDecision::Retry { depth, attempt } => {
                    if attempt == 1 {
                        debug!(
                            "Retryable header sync error from peer {peer_id} at candidate height {tip_height}, sending getheaders with depth {depth}: {sync_error}"
                        );
                        if retry_tracker.frontiers.get(&peer_id).is_some() {
                            let mut locator = chain_store_handle.build_locator(depth)?;
                            prepend_peer_frontier_if_valid(
                                &retry_tracker.frontiers,
                                &peer_id,
                                &chain_store_handle,
                                &mut locator,
                            );
                            let request = Message::GetShareHeaders(locator, BlockHash::all_zeros());
                            if let Err(send_error) =
                                swarm_tx.send(SwarmSend::Request(peer_id, request)).await
                            {
                                error!("Failed to send getheaders request: {}", send_error);
                                return Err(format!(
                                    "Failed to send getheaders request: {send_error}"
                                )
                                .into());
                            }
                        } else {
                            send_getheaders(peer_id, chain_store_handle, swarm_tx, depth).await?;
                        }
                    } else {
                        warn!(
                            "Repeated retryable header sync error (attempt {attempt}) from peer {peer_id} at candidate height {tip_height}, escalating getheaders depth to {depth}: {sync_error}"
                        );
                        send_getheaders(peer_id, chain_store_handle, swarm_tx, depth).await?;
                    }
                }
                RetryDecision::Suppress { attempt } => {
                    warn!(
                        "Stopping immediate header sync retries for peer {peer_id} at candidate height {tip_height} after {attempt} consecutive retryable errors: {sync_error}"
                    );
                    trigger_block_fetch(peer_id, &chain_store_handle, &block_fetcher_handle, None)
                        .await?;
                }
            }
            return Ok(());
        }
        if matches!(sync_error, HeaderSyncError::DenseHeight { .. }) {
            error!("Disconnecting peer {peer_id}: {sync_error}");
            let _ = swarm_tx.send(SwarmSend::Disconnect(peer_id)).await;
        }
        return Err(sync_error.into());
    }

    if replay.is_none() {
        let mut deep = continuing.is_some();
        if !deep {
            for header in share_headers {
                if chain_store_handle
                    .deep_fork(&header.block_hash(), &header.prev_share_blockhash)?
                {
                    deep = true;
                    break;
                }
            }
        }
        if deep {
            if previous.is_none() && retry_tracker.deep.len() >= MAX_TRACKED_RETRY_PEERS {
                return Err("too many presync peers".into());
            }
            let mut sync = DeepSync::advance(
                continuing,
                share_headers,
                &chain_store_handle,
                max_headers_in_response,
            )?;
            if continuing.is_none()
                && let Some(existing) = previous
            {
                // A refresh can restart at the fork, long before our tail.
                if existing.fork != sync.fork || existing.replaying() || sync.work <= existing.work
                {
                    if existing.fork == sync.fork && page_size >= max_headers_in_response {
                        existing.request(peer_id, &swarm_tx).await?;
                    }
                    return Ok(());
                }
            }
            let tip = chain_store_handle.get_candidate_tip_header()?.block_hash();
            if sync.work > chain_store_handle.get_block_metadata(&tip)?.chain_work {
                sync.begin_replay();
                if let Some(lead) = sync.lead(&chain_store_handle)?
                    && (retry_tracker.leads.contains_key(&peer_id)
                        || retry_tracker.leads.len() < MAX_TRACKED_RETRY_PEERS)
                {
                    retry_tracker
                        .leads
                        .entry(peer_id)
                        .and_modify(|old| {
                            if old.fork == lead.fork && old.first == lead.first {
                                old.work = lead.work;
                                old.winner = lead.winner;
                            } else {
                                *old = lead.clone();
                            }
                        })
                        .or_insert(lead);
                }
            }
            let request = sync.replaying() || page_size >= max_headers_in_response;
            retry_tracker.deep.insert(peer_id, sync);
            if request {
                retry_tracker.deep[&peer_id]
                    .request(peer_id, &swarm_tx)
                    .await?;
            }
            return Ok(());
        }
    }

    // Phase 2: commit each validated header, proof and candidate change
    // together. A rejected header cannot leave an orphaned proof.
    let last_header_hash = share_headers.last().unwrap().block_hash();
    let last_header_already_known = metadata_exists(&chain_store_handle, &last_header_hash)?;

    let mut candidate_tip_advanced = false;
    for (position, header) in share_headers.iter().enumerate() {
        if let Err(error) = share_validator.validate_uncles(header, &chain_store_handle) {
            error!(
                "Rejecting header {} from peer {peer_id}: {error}",
                header.block_hash()
            );
            return Err(error.into());
        }
        if chain_store_handle
            .organise_synced_header(header.clone(), header_batch.branch(position).to_vec())
            .await?
            .is_some()
        {
            candidate_tip_advanced = true;
        }
    }

    if let Some(Replay { end, .. }) = replay {
        let sync = retry_tracker
            .deep
            .get_mut(&peer_id)
            .expect("replay has a presync");
        if sync.accept(end) {
            sync.request(peer_id, &swarm_tx).await?;
            return Ok(());
        }
        retry_tracker.deep.remove(&peer_id);
    }
    let first_blockhash = share_headers[0].block_hash();

    trigger_or_request(
        peer_id,
        share_headers,
        page_size,
        &first_blockhash,
        candidate_tip_advanced,
        last_header_already_known,
        &chain_store_handle,
        &swarm_tx,
        &block_fetcher_handle,
        retry_tracker,
        max_headers_in_response,
    )
    .await
}

/// Validate the first page against store anchors.
fn validate_header_chain(
    header_batch: &ShareHeaderBatch,
    chain_store_handle: &ChainStoreHandle,
    share_validator: &(dyn ShareValidator + Send + Sync),
) -> Result<(), HeaderSyncError> {
    let share_headers = header_batch.headers();
    let pool_difficulty = share_validator.pool_difficulty();

    let anchors = find_chain_anchors(share_headers, chain_store_handle)?;
    let anchor_hashes: HashSet<BlockHash> = anchors.iter().map(|(hash, _)| *hash).collect();
    debug!("Found {} anchor(s) for header batch", anchors.len());

    let lowest_anchor_height = anchors
        .iter()
        .filter_map(|(_, metadata)| metadata.expected_height)
        .min()
        .unwrap_or(0);

    let best_anchor_work = anchors
        .iter()
        .map(|(_, metadata)| metadata.chain_work)
        .max()
        .unwrap_or(Work::from_hex("0x00").unwrap());

    let cumulative_chain_work = validate_dag_connectivity_and_difficulty(
        header_batch,
        share_validator,
        pool_difficulty,
        &anchor_hashes,
        chain_store_handle,
        lowest_anchor_height,
        None,
    )?;
    validate_cumulative_work(best_anchor_work, cumulative_chain_work)?;

    debug!(
        "Validated {} headers, cumulative chain work: {cumulative_chain_work}",
        share_headers.len(),
    );
    Ok(())
}

/// Only an absent row means an unknown header.
fn metadata_exists(store: &ChainStoreHandle, hash: &BlockHash) -> Result<bool, StoreError> {
    match store.get_block_metadata(hash) {
        Ok(_) => Ok(true),
        Err(StoreError::NotFound(_)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Get the blockhash's timestamp and height, checking the batch-local
/// cache first and falling back to the store. Store results are cached
/// for subsequent lookups within the same batch.
fn get_share_time_and_height(
    blockhash: &BlockHash,
    cache: &mut HashMap<BlockHash, (u32, u32)>,
    ancestry: &mut HashMap<BlockHash, (u32, BlockHash)>,
    chain_store_handle: &ChainStoreHandle,
) -> Result<(u32, u32), Box<dyn Error + Send + Sync>> {
    if let Some(&cached) = cache.get(blockhash) {
        return Ok(cached);
    }
    let metadata = chain_store_handle.get_block_metadata(blockhash)?;
    let header = chain_store_handle.get_share_header(blockhash)?;
    let height = metadata
        .expected_height
        .ok_or_else(|| StoreError::Database(format!("No height found for {blockhash}")))?;
    ancestry.insert(*blockhash, (header.time, header.prev_share_blockhash));
    let result = (header.time, height);
    cache.insert(*blockhash, result);
    Ok(result)
}

/// Validate that the batch forms a connected DAG with valid difficulty.
///
/// Every header's parent and every uncle it declares must be either
/// already processed in this batch or present in the store. Headers are
/// organised in batch order, and organising a header reads its uncles'
/// headers to add their work, so an uncle delivered after its nephew is
/// missing. Every header must pass minimum difficulty, its coinbase proof
/// against the batch's branch for it, and ASERT target validation.
///
/// The receiver already deferred future headers. Check the parent median
/// across both the store and earlier headers in this batch.
/// Returns the cumulative work across all headers.
fn validate_dag_connectivity_and_difficulty(
    header_batch: &ShareHeaderBatch,
    share_validator: &(dyn ShareValidator + Send + Sync),
    pool_difficulty: &PoolDifficulty,
    anchor_hashes: &HashSet<BlockHash>,
    chain_store_handle: &ChainStoreHandle,
    lowest_anchor_height: u32,
    recent: Option<&Recent>,
) -> Result<Work, HeaderSyncError> {
    let share_headers = header_batch.headers();
    let mut known_hashes: HashSet<BlockHash> =
        HashSet::with_capacity(share_headers.len() + anchor_hashes.len());
    known_hashes.extend(anchor_hashes);

    let mut cumulative_work = Work::from_hex("0x00").unwrap();
    let mut time_height_cache: HashMap<BlockHash, (u32, u32)> =
        HashMap::with_capacity(share_headers.len() + 1);
    let mut ancestry = HashMap::with_capacity(share_headers.len() + MTP_WINDOW);
    let mut blocks_per_height: HashMap<u32, usize> = HashMap::with_capacity(64);

    if let Some(recent) = recent {
        for (hash, entry) in recent {
            known_hashes.insert(*hash);
            ancestry.insert(
                *hash,
                (entry.header.time, entry.header.prev_share_blockhash),
            );
            time_height_cache.insert(*hash, (entry.header.time, entry.height));
            check_dense_height(&mut blocks_per_height, entry.height)?;
        }
    }

    for (position, header) in share_headers.iter().enumerate() {
        share_validator.validate_header_minimum_difficulty(header)?;
        share_validator.validate_coinbase_proof(header, header_batch.branch(position))?;

        let parent_hash = header.prev_share_blockhash;
        if !known_hashes.contains(&parent_hash)
            && !metadata_exists(chain_store_handle, &parent_hash)?
        {
            return Err(HeaderSyncError::MissingParentInBatch {
                header: header.block_hash(),
                parent: parent_hash,
                lowest_anchor_height,
            });
        }

        let (parent_time, parent_height) = get_share_time_and_height(
            &parent_hash,
            &mut time_height_cache,
            &mut ancestry,
            chain_store_handle,
        )?;

        let expected_bits = pool_difficulty.calculate_target_clamped(parent_time, parent_height);
        if header.bits != expected_bits {
            return Err(HeaderSyncError::AsertMismatch {
                block_hash: header.block_hash(),
                declared: header.bits.to_consensus(),
                expected: expected_bits.to_consensus(),
            });
        }

        let header_height = parent_height
            .checked_add(1)
            .ok_or_else(|| StoreError::Database("Parent height overflow".into()))?;
        check_dense_height(&mut blocks_per_height, header_height)?;
        check_uncles_known(
            header,
            &known_hashes,
            chain_store_handle,
            lowest_anchor_height,
        )?;

        let median = median_time_past_with(parent_hash, |hash| {
            if let Some(link) = ancestry.get(hash) {
                return Ok(*link);
            }
            let ancestor = chain_store_handle.get_share_header(hash)?;
            let link = (ancestor.time, ancestor.prev_share_blockhash);
            ancestry.insert(*hash, link);
            Ok(link)
        })?;
        validate_header_median(header, median)?;
        let header_hash = header.block_hash();
        ancestry.insert(header_hash, (header.time, parent_hash));
        time_height_cache.insert(header_hash, (header.time, header_height));
        known_hashes.insert(header_hash);
        cumulative_work = cumulative_work + header.get_work();
    }

    Ok(cumulative_work)
}

/// Reject batches where a single height has too many blocks.
///
/// In normal operation a height has at most a few blocks (confirmed +
/// uncles). A dense height indicates a misbehaving or attacking peer.
fn check_dense_height(
    blocks_per_height: &mut HashMap<u32, usize>,
    height: u32,
) -> Result<(), HeaderSyncError> {
    let count = blocks_per_height.entry(height).or_insert(0);
    *count += 1;
    if *count > MAX_BLOCKS_PER_HEIGHT {
        return Err(HeaderSyncError::DenseHeight {
            height,
            count: *count,
        });
    }
    Ok(())
}

/// Verify every uncle declared by `header` is a header already processed
/// in this batch or is in the store. Catches phantom uncle references that
/// no peer ever sent, and uncles delivered after their nephew.
fn check_uncles_known(
    header: &ShareHeader,
    known_hashes: &HashSet<BlockHash>,
    chain_store_handle: &ChainStoreHandle,
    lowest_anchor_height: u32,
) -> Result<(), HeaderSyncError> {
    for uncle_hash in &header.uncles {
        if !known_hashes.contains(uncle_hash) && !metadata_exists(chain_store_handle, uncle_hash)? {
            return Err(HeaderSyncError::MissingUncle {
                uncle_hash: *uncle_hash,
                lowest_anchor_height,
            });
        }
    }
    Ok(())
}

/// Find all chain anchors: external parents from the batch that exist
/// in our store.
///
/// Collects all `prev_share_blockhash` values that are NOT themselves
/// hashes of headers in this batch (i.e., external parents from the
/// store). With height-based batches, multiple blocks may have
/// external parents at the previous batch boundary on different
/// branches.
fn find_chain_anchors(
    share_headers: &[ShareHeader],
    chain_store_handle: &ChainStoreHandle,
) -> Result<Vec<(BlockHash, BlockMetadata)>, HeaderSyncError> {
    let batch_hashes: HashSet<BlockHash> = share_headers
        .iter()
        .map(|header| header.block_hash())
        .collect();

    let external_parents: Vec<BlockHash> = share_headers
        .iter()
        .map(|header| header.prev_share_blockhash)
        .filter(|parent| !batch_hashes.contains(parent))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    let metadata_results = chain_store_handle
        .get_block_metadata_batch(&external_parents)
        .map_err(|error| HeaderSyncError::Other(Box::new(error)))?;

    if metadata_results.len() != external_parents.len() {
        let found: HashSet<BlockHash> = metadata_results.iter().map(|(hash, _)| *hash).collect();
        let missing: Vec<BlockHash> = external_parents
            .into_iter()
            .filter(|hash| !found.contains(hash))
            .collect();
        let lowest_anchor_height = metadata_results
            .iter()
            .filter_map(|(_, metadata)| metadata.expected_height)
            .min()
            .unwrap_or(0);
        return Err(HeaderSyncError::MissingExternalParents {
            missing,
            lowest_anchor_height,
        });
    }

    Ok(metadata_results)
}

/// Verify cumulative chain work exceeds the minimum threshold.
fn validate_cumulative_work(
    anchor_chain_work: Work,
    batch_chain_work: Work,
) -> Result<(), HeaderSyncError> {
    let single_share_work =
        Target::from_compact(CompactTarget::from_consensus(MAX_POOL_TARGET)).to_work();
    let zero_work = Work::from_hex("0x00").unwrap();
    let min_cumulative_work = (0..MIN_CUMULATIVE_CHAIN_WORK_MULTIPLIER)
        .fold(zero_work, |accumulated, _| accumulated + single_share_work);
    let candidate_work = anchor_chain_work + batch_chain_work;

    if candidate_work < min_cumulative_work {
        return Err(HeaderSyncError::InsufficientWork);
    }
    Ok(())
}

/// Either trigger block fetch or request next batch of headers.
///
/// When a full batch advances the candidate chain, block fetch is also kicked
/// off for already-organised candidate headers while pagination continues.
/// If repeated full batches neither advance the candidate tip nor bring an
/// unknown frontier header, pagination stops to prevent a tight livelock.
#[allow(clippy::too_many_arguments)]
async fn trigger_or_request<C: Send + Sync>(
    peer_id: libp2p::PeerId,
    share_headers: &[ShareHeader],
    page_size: usize,
    first_blockhash: &BlockHash,
    candidate_tip_advanced: bool,
    last_header_already_known: bool,
    chain_store_handle: &ChainStoreHandle,
    swarm_tx: &mpsc::Sender<SwarmSend<C>>,
    block_fetcher_handle: &BlockFetcherHandle,
    retry_tracker: &mut HeaderSyncRetryTracker,
    max_headers_in_response: usize,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let resolve_fork_height = || {
        chain_store_handle
            .find_fork_point_height(first_blockhash)
            .unwrap_or_else(|error| {
                warn!(
                    "Failed to find fork point for {}: {}",
                    first_blockhash, error
                );
                None
            })
    };

    if page_size < max_headers_in_response {
        if candidate_tip_advanced {
            retry_tracker.record_progress(&peer_id);
        } else {
            retry_tracker.clear_frontier(&peer_id);
        }
        let fork_height = resolve_fork_height();
        return trigger_block_fetch(
            peer_id,
            chain_store_handle,
            block_fetcher_handle,
            fork_height,
        )
        .await;
    }

    let side_fork_frontier = if candidate_tip_advanced {
        match retry_tracker.record_advancing_full_batch(peer_id, Instant::now()) {
            BlockFetchThrottle::FetchWithForkPoint => {
                let fork_height = resolve_fork_height();
                trigger_block_fetch(
                    peer_id,
                    chain_store_handle,
                    block_fetcher_handle,
                    fork_height,
                )
                .await?;
            }
            BlockFetchThrottle::FetchWithoutForkPoint => {
                trigger_block_fetch(peer_id, chain_store_handle, block_fetcher_handle, None)
                    .await?;
            }
            BlockFetchThrottle::Skip => {}
        }
        None
    } else {
        let (frontier_hash, frontier_height) =
            best_batch_frontier(share_headers, chain_store_handle);
        let tip_height = chain_store_handle
            .get_candidate_tip_height()
            .ok()
            .flatten()
            .unwrap_or(0);
        if retry_tracker.record_side_fork_batch(
            peer_id,
            tip_height,
            frontier_hash,
            frontier_height,
            last_header_already_known,
            Instant::now(),
        ) {
            warn!(
                "Stopping header sync pagination for peer {peer_id} at candidate height {tip_height}: repeated full batches did not advance frontier"
            );
            let fork_height = resolve_fork_height();
            return trigger_block_fetch(
                peer_id,
                chain_store_handle,
                block_fetcher_handle,
                fork_height,
            )
            .await;
        }
        Some(frontier_hash)
    };

    request_next_headers(
        peer_id,
        page_size,
        side_fork_frontier,
        chain_store_handle,
        swarm_tx,
    )
    .await
}

/// Header sync is complete -- query for candidate blocks missing full
/// block data and send them to the block fetcher for download.
///
/// When `scan_start_height` is provided, the scan extends down to
/// that height so fork blocks at or below the confirmed tip are
/// included in the fetch request.
async fn trigger_block_fetch(
    peer_id: libp2p::PeerId,
    chain_store_handle: &ChainStoreHandle,
    block_fetcher_handle: &BlockFetcherHandle,
    fork_height: Option<u32>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    debug!("Header sync complete, triggering block fetch for missing data");
    let missing_blockhashes = chain_store_handle.get_candidate_blocks_missing_data(fork_height)?;
    if !missing_blockhashes.is_empty() {
        debug!(
            "Requesting {} blocks from block fetcher",
            missing_blockhashes.len()
        );
        let use_peer = chain_store_handle.is_current();
        if let Err(send_error) = block_fetcher_handle
            .send(BlockFetcherEvent::FetchBlocks {
                blockhashes: missing_blockhashes,
                peer_id,
                use_peer,
            })
            .await
        {
            error!(
                "Failed to send FetchBlocks to block fetcher: {}",
                send_error
            );
        }
    } else {
        debug!("No candidate blocks missing data");
    }
    Ok(())
}

/// More headers are available -- send a follow-up GetShareHeaders
/// request to the same peer using a full exponential locator anchored
/// on the updated candidate chain.
///
/// When a batch extended a competing side fork that has not yet outworked
/// the local candidate tip (`!candidate_tip_advanced`), the highest-work
/// frontier header from the batch is prepended to the locator so the peer
/// continues paging forward along that fork while keeping the full
/// exponential ladder back to genesis as a fallback.
async fn request_next_headers<C: Send + Sync>(
    peer_id: libp2p::PeerId,
    batch_size: usize,
    side_fork_frontier: Option<BlockHash>,
    chain_store_handle: &ChainStoreHandle,
    swarm_tx: &mpsc::Sender<SwarmSend<C>>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let stop_block_hash = BlockHash::all_zeros();
    let mut locator = chain_store_handle.build_locator(0)?;
    if let Some(frontier_hash) = side_fork_frontier
        && !locator.contains(&frontier_hash)
    {
        locator.insert(0, frontier_hash);
    }
    debug!(
        "Requesting more share headers, locator_len={}, head={:?}, batch_size={}",
        locator.len(),
        locator.first(),
        batch_size,
    );
    let getheaders_request = Message::GetShareHeaders(locator, stop_block_hash);
    if let Err(send_error) = swarm_tx
        .send(SwarmSend::Request(peer_id, getheaders_request))
        .await
    {
        error!("Failed to send getheaders request: {}", send_error);
        return Err(format!("Failed to send getheaders request: {send_error}").into());
    }
    Ok(())
}

/// Pick the highest-height, highest-work header in `share_headers` along with
/// its expected height to serve as a side-fork pagination frontier when the
/// candidate tip has not moved.
fn best_batch_frontier(
    share_headers: &[ShareHeader],
    chain_store_handle: &ChainStoreHandle,
) -> (BlockHash, Option<u32>) {
    let mut best_hash = share_headers.last().unwrap().block_hash();
    let mut best_key: Option<(u32, Work)> = None;
    for header in share_headers.iter().rev() {
        let hash = header.block_hash();
        if let Ok(metadata) = chain_store_handle.get_block_metadata(&hash)
            && let Some(height) = metadata.expected_height
        {
            let candidate_key = (height, metadata.chain_work);
            match best_key {
                Some((best_height, best_work)) => {
                    if height < best_height {
                        return (best_hash, Some(best_height));
                    }
                    if candidate_key > (best_height, best_work) {
                        best_key = Some(candidate_key);
                        best_hash = hash;
                    }
                }
                None => {
                    best_key = Some(candidate_key);
                    best_hash = hash;
                }
            }
        }
    }
    (best_hash, best_key.map(|(height, _)| height))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::SwarmSend;
    use crate::node::messages::Message;
    use crate::node::request_response_handler::block_fetcher;
    #[mockall_double::double]
    use crate::shares::chain::chain_store_handle::ChainStoreHandle;
    use crate::shares::validation::{MockDefaultShareValidator, ValidationError};
    use crate::store::block_tx_metadata::{BlockMetadata, ChainMembership, Status};
    use crate::test_utils::{
        TestShareBlockBuilder, linked_test_headers, share_header_batch_with_empty_branches,
    };
    use tokio::sync::{mpsc, oneshot};

    #[tokio::test]
    async fn presync_crosses_a_day_of_equal_work_and_replays_only_the_verified_path() {
        let genesis = TestShareBlockBuilder::new().time(100).build().header;
        let parent = genesis.block_hash();
        let headers = linked_test_headers(&genesis, 9_001);
        let winner = headers[9000].block_hash();
        let mut store = ChainStoreHandle::default();
        let initial = genesis.get_work();
        store
            .expect_get_block_metadata_batch()
            .returning(|_| Ok(Vec::new()));
        store
            .expect_get_block_metadata()
            .withf(move |hash| *hash == parent)
            .returning(move |_| {
                Ok(BlockMetadata {
                    chain: ChainMembership::Confirmed,
                    status: Status::BlockValid,
                    expected_height: Some(0),
                    chain_work: initial,
                })
            });
        store
            .expect_get_share_header()
            .withf(move |hash| *hash == parent)
            .returning(move |_| Ok(genesis.clone()));
        let sync = DeepSync::advance(None, &headers[..900], &store, 900).unwrap();
        let sync = DeepSync::advance(Some(&sync), &headers[897..1800], &store, 900).unwrap();
        let sync = DeepSync::advance(Some(&sync), &headers[1797..2700], &store, 900).unwrap();
        let sync = DeepSync::advance(Some(&sync), &headers[2697..3600], &store, 900).unwrap();
        let sync = DeepSync::advance(Some(&sync), &headers[3597..4500], &store, 900).unwrap();
        let sync = DeepSync::advance(Some(&sync), &headers[4497..5400], &store, 900).unwrap();
        let sync = DeepSync::advance(Some(&sync), &headers[5397..6300], &store, 900).unwrap();
        let sync = DeepSync::advance(Some(&sync), &headers[6297..7200], &store, 900).unwrap();
        let sync = DeepSync::advance(Some(&sync), &headers[7197..8100], &store, 900).unwrap();
        let sync = DeepSync::advance(Some(&sync), &headers[8097..9000], &store, 900).unwrap();
        let tied_work = sync.work;
        let refresh = share_header_batch_with_empty_branches(vec![
            headers[8999].clone(),
            headers[9000].clone(),
            headers[9000].clone(),
        ]);
        assert!(sync.continues(&refresh));
        let fresh = sync.fresh(&refresh);
        assert_eq!(fresh.len(), 1);
        let mut sync = DeepSync::advance(Some(&sync), fresh.headers(), &store, 900).unwrap();
        assert_eq!(sync.work, tied_work + initial);
        assert_eq!(sync.frontier, winner);
        assert_eq!(sync.fork, parent);
        sync.begin_replay();
        let (sender, mut receiver) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(1);
        let peer = libp2p::PeerId::random();
        sync.request(peer, &sender).await.unwrap();
        assert!(matches!(receiver.recv().await,
            Some(SwarmSend::Request(source, Message::GetShareHeaders(locator, stop)))
                if source == peer && locator == vec![parent] && stop == winner));
        let page = share_header_batch_with_empty_branches(headers[..900].to_vec());
        let replay = sync.replay_page(&page).unwrap();
        let linked = replay.filter(&page).unwrap();
        assert_eq!(linked.headers().last().unwrap().block_hash(), replay.end);
        assert!(sync.accept(replay.end));
        assert!(sync.replay_page(&page).is_none());
    }

    #[test]
    fn verified_deep_work_lead_must_survive_thirty_seconds() {
        let genesis = TestShareBlockBuilder::new().time(100).build().header;
        let parent = genesis.block_hash();
        let headers = linked_test_headers(&genesis, 2);
        let candidate = TestShareBlockBuilder::new()
            .time(101)
            .nonce(37)
            .build()
            .header;
        let candidate_hash = candidate.block_hash();
        let winner = headers[1].block_hash();
        let initial = genesis.get_work();
        let mut store = ChainStoreHandle::default();
        store
            .expect_get_block_metadata_batch()
            .returning(|_| Ok(Vec::new()));
        store.expect_get_block_metadata().returning(move |hash| {
            if *hash == winner {
                return Err(StoreError::NotFound("pending replay".into()));
            }
            Ok(BlockMetadata {
                chain: ChainMembership::Confirmed,
                status: Status::BlockValid,
                expected_height: Some(0),
                chain_work: initial,
            })
        });
        store
            .expect_get_share_header()
            .returning(move |_| Ok(genesis.clone()));
        store
            .expect_get_candidate_tip_header()
            .returning(move || Ok(candidate.clone()));
        store
            .expect_get_chain_tip()
            .return_const(Ok(candidate_hash));
        store
            .expect_get_confirmed_at_height()
            .return_const(Ok(candidate_hash));
        store.expect_get_tip_height().return_const(Ok(Some(9000)));
        store
            .expect_find_fork_point_height()
            .withf(move |hash| *hash == parent)
            .return_const(Ok(Some(0)));
        store.expect_has_status().return_const(false);
        store.expect_flag_heavier_fork().once().return_const(());
        let mut tracker = HeaderSyncRetryTracker::new();
        let peer = libp2p::PeerId::random();
        let sync = DeepSync::advance(None, &headers, &store, 900).unwrap();
        tracker.deep.insert(peer, sync);
        tracker.record_progress(&peer);
        assert!(tracker.deep.contains_key(&peer));
        let lead = tracker.deep[&peer].lead(&store).unwrap().unwrap();
        let start = lead.since;
        tracker.leads.insert(peer, lead);
        tracker.check_leads(&store, start + Duration::from_secs(29));
        assert!(tracker.leads.contains_key(&peer));
        tracker.check_leads(&store, start + Duration::from_secs(30));
        assert!(tracker.leads.is_empty());
    }

    #[test]
    fn deep_frontier_counts_parent_path_only_and_rejects_mtp_tie() {
        let genesis = TestShareBlockBuilder::new().time(100).build().header;
        let parent = genesis.block_hash();
        let mut store = ChainStoreHandle::default();
        let initial = genesis.get_work();
        store
            .expect_get_block_metadata_batch()
            .returning(|_| Ok(Vec::new()));
        store
            .expect_get_block_metadata()
            .withf(move |hash| *hash == parent)
            .returning(move |_| {
                Ok(BlockMetadata {
                    chain: ChainMembership::Confirmed,
                    status: Status::BlockValid,
                    expected_height: Some(0),
                    chain_work: initial,
                })
            });
        store
            .expect_get_share_header()
            .withf(move |hash| *hash == parent)
            .returning(move |_| Ok(genesis.clone()));
        let first = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent.to_string())
            .nonce(2)
            .time(101)
            .build()
            .header;
        let sibling = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent.to_string())
            .nonce(3)
            .time(102)
            .build()
            .header;
        let child = TestShareBlockBuilder::new()
            .prev_share_blockhash(first.block_hash().to_string())
            .nonce(4)
            .time(103)
            .build()
            .header;
        let expected = (
            child.block_hash(),
            initial + first.get_work() + child.get_work(),
        );
        assert_eq!(
            {
                let sync = DeepSync::advance(None, &[first, sibling, child], &store, 2).unwrap();
                (sync.frontier, sync.work)
            },
            expected
        );
        let invalid = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent.to_string())
            .nonce(5)
            .time(100)
            .build()
            .header;
        assert!(
            DeepSync::advance(None, &[invalid], &store, 2)
                .unwrap_err()
                .to_string()
                .contains("MTP")
        );
    }

    /// Build a single test header with bits set to MAX_POOL_TARGET so it
    /// passes both minimum difficulty and ASERT validation (since ASERT
    /// computes MAX_POOL_TARGET from the genesis anchor).
    fn build_valid_test_header() -> ShareHeader {
        let mut header = TestShareBlockBuilder::new()
            .prev_share_blockhash(BlockHash::from_byte_array([1; 32]).to_string())
            .build()
            .header;
        header.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        header
    }

    /// Set up chain_store_handle mocks for validate_header_chain:
    /// genesis header, parent header lookup, and parent metadata.
    fn setup_chain_validation_mocks(chain_store_handle: &mut ChainStoreHandle) {
        let template_header = TestShareBlockBuilder::new()
            .time(1_699_999_999)
            .build()
            .header;
        let genesis_header = template_header.clone();
        chain_store_handle
            .expect_get_genesis_header()
            .returning(move || Ok(genesis_header.clone()));
        let parent_header = template_header.clone();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |_| Ok(parent_header.clone()));
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(0),
                    chain_work: Work::from_hex("0x00").unwrap(),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        (
                            *hash,
                            BlockMetadata {
                                expected_height: Some(0),
                                chain_work: Work::from_hex("0x00").unwrap(),
                                status: Status::BlockValid,
                                chain: ChainMembership::Confirmed,
                            },
                        )
                    })
                    .collect())
            });
    }

    fn setup_minimum_difficulty_mock(mock_validator: &mut MockDefaultShareValidator) {
        mock_validator
            .expect_current_time_seconds()
            .return_const(1_800_000_000_u64);
        mock_validator
            .expect_validate_header_minimum_difficulty()
            .returning(|_| Ok(()));
        mock_validator
            .expect_validate_coinbase_proof()
            .returning(|_, _| Ok(()));
        let mut pool_difficulty = PoolDifficulty::default();
        pool_difficulty
            .expect_calculate_target_clamped()
            .returning(|_, _| CompactTarget::from_consensus(MAX_POOL_TARGET));
        mock_validator
            .expect_pool_difficulty()
            .return_const(pool_difficulty);
    }

    #[tokio::test]
    async fn test_fewer_than_max_headers_does_not_send_getheaders() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_deep_fork()
            .returning(|_, _| Ok(false));
        chain_store_handle
            .expect_organise_synced_header()
            .returning(|_, _| Ok(None));
        chain_store_handle
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(|_| Ok(Vec::new()));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));

        let share_headers = vec![build_valid_test_header()];

        let mut retry_tracker = HeaderSyncRetryTracker::new();
        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(share_headers),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
        )
        .await;
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());

        assert!(swarm_rx.try_recv().is_err());
    }

    /// A header whose coinbase proof fails rejects the batch before anything
    /// is stored or organised: a bitcoin header replayed under other share
    /// fields never reaches the candidate chain.
    #[tokio::test]
    async fn test_handle_share_headers_rejects_header_with_invalid_coinbase_proof() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_deep_fork()
            .returning(|_, _| Ok(false));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        mock_validator
            .expect_current_time_seconds()
            .return_const(1_800_000_000_u64);
        mock_validator
            .expect_validate_header_minimum_difficulty()
            .returning(|_| Ok(()));
        mock_validator
            .expect_validate_coinbase_proof()
            .returning(|_, _| {
                Err(ValidationError::consensus(
                    "Invalid coinbase proof: proof gives merkle root a, bitcoin header has b",
                ))
            });
        let pool_difficulty = PoolDifficulty::default();
        mock_validator
            .expect_pool_difficulty()
            .return_const(pool_difficulty);

        let mut retry_tracker = HeaderSyncRetryTracker::new();
        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(vec![build_valid_test_header()]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
        )
        .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("coinbase proof"));
    }

    /// Each header and its proof are sent in one writer command.
    #[tokio::test]
    async fn test_handle_share_headers_stores_branches_of_validated_headers() {
        let peer_id = libp2p::PeerId::random();
        let header = build_valid_test_header();
        let branch = vec![bitcoin::TxMerkleNode::from_byte_array([0x42; 32])];
        let expected_hash = header.block_hash();
        let expected_branch = branch.clone();

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_deep_fork()
            .returning(|_, _| Ok(false));
        chain_store_handle
            .expect_organise_synced_header()
            .withf(move |header, branch| {
                header.block_hash() == expected_hash && *branch == expected_branch
            })
            .once()
            .returning(|_, _| Ok(None));
        chain_store_handle
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(|_| Ok(Vec::new()));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));

        let mut retry_tracker = HeaderSyncRetryTracker::new();
        let result = handle_share_headers(
            peer_id,
            ShareHeaderBatch::from_headers_with_branches(vec![(header, branch)]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
        )
        .await;

        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    /// Organising a header credits its uncles' work to chain work, so a header
    /// whose uncles break a consensus rule must be rejected before it is
    /// organised, not only once its body is validated.
    #[tokio::test]
    async fn test_handle_share_headers_rejects_invalid_uncles_before_organising() {
        let peer_id = libp2p::PeerId::random();
        let header = build_valid_test_header();
        let branch = vec![bitcoin::TxMerkleNode::from_byte_array([0x42; 32])];

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_deep_fork()
            .returning(|_, _| Ok(false));
        chain_store_handle.expect_organise_synced_header().times(0);
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .times(1)
            .returning(|_, _| {
                Err(ValidationError::consensus(
                    "Uncle is already listed by an ancestor of the nephew",
                ))
            });

        let mut retry_tracker = HeaderSyncRetryTracker::new();
        let result = handle_share_headers(
            peer_id,
            ShareHeaderBatch::from_headers_with_branches(vec![(header, branch)]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
        )
        .await;

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("already listed by an ancestor")
        );
    }

    #[tokio::test]
    async fn test_empty_headers_does_not_send_getheaders() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_deep_fork()
            .returning(|_, _| Ok(false));
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(|_| Ok(Vec::new()));
        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        mock_validator
            .expect_current_time_seconds()
            .return_const(1_800_000_000_u64);
        let share_headers: Vec<ShareHeader> = Vec::new();

        let mut retry_tracker = HeaderSyncRetryTracker::new();
        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(share_headers),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
        )
        .await;

        assert!(result.is_ok());
        assert!(swarm_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_share_headers_sends_getheaders_to_same_peer() {
        let peer_id = libp2p::PeerId::random();

        let first = build_valid_test_header();
        let mut parent_hash = first.prev_share_blockhash;
        let mut share_headers = Vec::with_capacity(MAX_HEADERS_IN_RESPONSE);
        for nonce in 0..MAX_HEADERS_IN_RESPONSE as u32 {
            let mut header = TestShareBlockBuilder::new()
                .prev_share_blockhash(parent_hash.to_string())
                .nonce(nonce)
                .time(1_700_000_000 + nonce)
                .build()
                .header;
            header.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
            parent_hash = header.block_hash();
            share_headers.push(header);
        }
        let expected_last_hash = share_headers.last().unwrap().block_hash();
        let expected_locator = vec![expected_last_hash, first.prev_share_blockhash];
        let locator_for_mock = expected_locator.clone();

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_deep_fork()
            .returning(|_, _| Ok(false));
        chain_store_handle
            .expect_organise_synced_header()
            .returning(|_, _| Ok(Some(MAX_HEADERS_IN_RESPONSE as u32)));
        chain_store_handle
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(|_| Ok(Vec::new()));
        chain_store_handle
            .expect_build_locator()
            .withf(|depth| *depth == 0)
            .times(1)
            .return_once(move |_| Ok(locator_for_mock));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));

        let mut retry_tracker = HeaderSyncRetryTracker::new();
        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(share_headers),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
        )
        .await;

        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());

        let swarm_message = swarm_rx
            .try_recv()
            .expect("expected a follow-up getheaders request");
        match swarm_message {
            SwarmSend::Request(sent_peer_id, Message::GetShareHeaders(locator, stop_hash)) => {
                assert_eq!(sent_peer_id, peer_id);
                assert_eq!(locator, expected_locator);
                assert_eq!(stop_hash, BlockHash::all_zeros());
            }
            other => panic!("expected SwarmSend::Request with GetShareHeaders, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_fewer_than_max_headers_sends_fetch_blocks_event() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_deep_fork()
            .returning(|_, _| Ok(false));
        chain_store_handle
            .expect_organise_synced_header()
            .returning(|_, _| Ok(None));
        chain_store_handle
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));

        let missing_hash = bitcoin::BlockHash::all_zeros();
        let expected_hashes = vec![missing_hash];
        let returned_hashes = expected_hashes.clone();
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(move |_| Ok(returned_hashes.clone()));
        chain_store_handle.expect_is_current().returning(|| true);
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, mut block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));

        let share_headers = vec![build_valid_test_header()];

        let mut retry_tracker = HeaderSyncRetryTracker::new();
        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(share_headers),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
        )
        .await;

        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());

        let event = block_fetcher_rx
            .try_recv()
            .expect("expected a FetchBlocks event");
        match event {
            BlockFetcherEvent::FetchBlocks {
                blockhashes,
                peer_id: event_peer_id,
                use_peer,
            } => {
                assert_eq!(blockhashes, expected_hashes);
                assert_eq!(event_peer_id, peer_id);
                assert!(use_peer, "use_peer should be true when chain is current");
            }
            other => panic!("expected FetchBlocks event, got: {other}"),
        }
    }

    #[tokio::test]
    async fn test_asert_mismatch_rejected() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_deep_fork()
            .returning(|_, _| Ok(false));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        // Header with wrong bits (genesis bits instead of MAX_POOL_TARGET)
        let header = TestShareBlockBuilder::new().build().header;
        // header.bits is 0x1b4188f5 (genesis), but ASERT expects MAX_POOL_TARGET
        let share_headers = vec![header];

        let mut retry_tracker = HeaderSyncRetryTracker::new();
        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(share_headers),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
        )
        .await;

        assert!(result.is_err());
        assert!(
            result.unwrap_err().to_string().contains("ASERT mismatch"),
            "Expected ASERT mismatch error"
        );
    }

    #[test]
    fn header_sync_rejects_median_tie_with_batch_parent() {
        let first = build_valid_test_header();
        let mut second = first.clone();
        second.prev_share_blockhash = first.block_hash();
        let mut store = ChainStoreHandle::default();
        store
            .expect_get_share_header()
            .once()
            .returning(|_| Ok(TestShareBlockBuilder::new().time(100).build().header));
        store.expect_get_block_metadata().once().returning(|_| {
            Ok(BlockMetadata {
                expected_height: Some(0),
                chain_work: Work::from_be_bytes([0; 32]),
                status: Status::BlockValid,
                chain: ChainMembership::Confirmed,
            })
        });
        let mut validator = MockDefaultShareValidator::default();
        validator
            .expect_validate_header_minimum_difficulty()
            .returning(|_| Ok(()));
        validator
            .expect_validate_coinbase_proof()
            .returning(|_, _| Ok(()));
        let mut difficulty = PoolDifficulty::default();
        difficulty
            .expect_calculate_target_clamped()
            .returning(|_, _| CompactTarget::from_consensus(MAX_POOL_TARGET));
        let batch = share_header_batch_with_empty_branches(vec![first, second]);
        let anchors = HashSet::from([batch.headers()[0].prev_share_blockhash]);
        let error = validate_dag_connectivity_and_difficulty(
            &batch,
            &validator,
            &difficulty,
            &anchors,
            &store,
            0,
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("median time past"));
    }

    #[tokio::test]
    async fn header_sync_organises_only_the_prefix_before_a_future_header() {
        let mut first = build_valid_test_header();
        first.time = 1_700_000_120;
        let mut future = first.clone();
        future.prev_share_blockhash = first.block_hash();
        future.time += 1;
        let first_hash = first.block_hash();
        let parent = first.prev_share_blockhash;
        let branch = bitcoin::TxMerkleNode::from_byte_array([42; 32]);
        let batch = ShareHeaderBatch::from_headers_with_branches(vec![
            (first, vec![branch]),
            (future, Vec::new()),
        ]);
        let anchor = BlockMetadata {
            expected_height: Some(0),
            chain_work: Work::from_be_bytes([0; 32]),
            status: Status::BlockValid,
            chain: ChainMembership::Confirmed,
        };
        let mut store = ChainStoreHandle::default();
        let anchor_metadata = anchor.clone();
        store
            .expect_get_block_metadata_batch()
            .once()
            .withf(move |hashes| hashes == [parent])
            .return_once(move |_| Ok(vec![(parent, anchor_metadata)]));
        store
            .expect_get_block_metadata()
            .withf(move |hash| *hash == parent)
            .return_once(move |_| Ok(anchor));
        store
            .expect_get_block_metadata()
            .withf(move |hash| *hash == first_hash)
            .returning(|_| Err(StoreError::NotFound("new header".into())));
        store.expect_get_share_header().once().returning(|_| {
            Ok(TestShareBlockBuilder::new()
                .time(1_699_999_999)
                .build()
                .header)
        });
        store.expect_deep_fork().once().returning(|_, _| Ok(false));
        store
            .expect_organise_synced_header()
            .once()
            .withf(move |header, proof| header.block_hash() == first_hash && *proof == [branch])
            .returning(|_, _| Ok(Some(1)));
        store
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));
        store
            .expect_get_candidate_blocks_missing_data()
            .once()
            .returning(|_| Ok(Vec::new()));
        let mut validator = MockDefaultShareValidator::default();
        validator
            .expect_current_time_seconds()
            .once()
            .return_const(1_700_000_000_u64);
        validator
            .expect_validate_header_minimum_difficulty()
            .once()
            .returning(|_| Ok(()));
        validator
            .expect_validate_coinbase_proof()
            .once()
            .returning(|_, _| Ok(()));
        validator
            .expect_validate_uncles()
            .once()
            .returning(|_, _| Ok(()));
        let mut difficulty = PoolDifficulty::default();
        difficulty
            .expect_calculate_target_clamped()
            .returning(|_, _| CompactTarget::from_consensus(MAX_POOL_TARGET));
        validator.expect_pool_difficulty().return_const(difficulty);
        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (fetcher, _receiver) = block_fetcher::create_block_fetcher_channel();
        handle_share_headers_with_limit(
            libp2p::PeerId::random(),
            batch,
            store,
            swarm_tx,
            fetcher,
            &validator,
            &mut HeaderSyncRetryTracker::new(),
            2,
        )
        .await
        .unwrap();
        assert!(swarm_rx.try_recv().is_err());
    }

    #[test]
    fn test_validate_header_chain_accepts_single_header_linked_to_anchor() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let mut child = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        child.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(vec![child.clone()]),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    #[test]
    fn test_validate_header_chain_accepts_linear_chain() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .time(1_700_000_001)
            .nonce(3)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![share_a, share_b];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    #[test]
    fn test_validate_header_chain_accepts_uncle_before_nephew() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        // uncle is a sibling of share_a (same parent = anchor)
        let mut uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(3)
            .build()
            .header;
        uncle.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        // share_b follows share_a on the confirmed chain
        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .time(1_700_000_001)
            .uncles(vec![uncle.block_hash()])
            .nonce(4)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        // Order: share_a, uncle, share_b (as get_descendant_blockhashes produces)
        let headers = vec![share_a, uncle, share_b];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    /// Headers are organised in batch order, and organising a nephew reads its
    /// uncles' headers to add their work, so an uncle delivered after its
    /// nephew is treated as missing.
    #[test]
    fn test_validate_header_chain_rejects_uncle_after_nephew() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let anchor_hash = anchor.block_hash();
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor_hash.to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        // uncle is a sibling of share_a (same parent = anchor)
        let mut uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor_hash.to_string())
            .nonce(3)
            .build()
            .header;
        uncle.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .time(1_700_000_001)
            .uncles(vec![uncle.block_hash()])
            .nonce(4)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        // Only the anchor is in the store.
        let mut chain_store_handle = ChainStoreHandle::default();
        let template_header = TestShareBlockBuilder::new()
            .time(1_699_999_999)
            .build()
            .header;
        let genesis_header = template_header.clone();
        chain_store_handle
            .expect_get_genesis_header()
            .returning(move || Ok(genesis_header.clone()));
        chain_store_handle
            .expect_get_share_header()
            .returning(move |_| Ok(template_header.clone()));
        let anchor_metadata = BlockMetadata {
            expected_height: Some(0),
            chain_work: Work::from_hex("0x00").unwrap(),
            status: Status::BlockValid,
            chain: ChainMembership::Confirmed,
        };
        let single_metadata = anchor_metadata.clone();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(move |hash| {
                if *hash == anchor_hash {
                    Ok(single_metadata.clone())
                } else {
                    Err(StoreError::NotFound(format!("{hash} not found")))
                }
            });
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .filter(|hash| **hash == anchor_hash)
                    .map(|hash| (*hash, anchor_metadata.clone()))
                    .collect())
            });
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        // Order: share_a, share_b, uncle -- the uncle arrives after its nephew.
        let headers = vec![share_a, share_b, uncle];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("not delivered in batch and not in store"),
        );
    }

    #[test]
    fn test_validate_header_chain_rejects_first_header_not_linked_to_anchor() {
        let unrelated = TestShareBlockBuilder::new().nonce(99).build();
        let mut child = TestShareBlockBuilder::new()
            .prev_share_blockhash(unrelated.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        child.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        // No header in the batch has a parent that the store recognises.
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Err(StoreError::NotFound("not found".into())));
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|_| Ok(Vec::new()));
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(vec![child.clone()]),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("External parent(s) not found in store"),
        );
    }

    #[test]
    fn test_validate_header_chain_rejects_forest_with_disconnected_subtree() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let anchor_hash = anchor.block_hash();
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        // share_c has an unrelated parent, forming a disconnected subtree
        let unrelated = TestShareBlockBuilder::new().nonce(99).build();
        let _unrelated_hash = unrelated.block_hash();
        let mut share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(unrelated.block_hash().to_string())
            .nonce(3)
            .build()
            .header;
        share_c.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        // Anchor parent exists in store, unrelated parent does not
        chain_store_handle
            .expect_get_block_metadata()
            .returning(move |hash| {
                if *hash == anchor_hash {
                    Ok(BlockMetadata {
                        expected_height: Some(0),
                        chain_work: Work::from_hex("0x00").unwrap(),
                        status: Status::BlockValid,
                        chain: ChainMembership::Confirmed,
                    })
                } else {
                    Err(StoreError::NotFound(format!("{hash} not found")))
                }
            });
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .filter(|hash| **hash == anchor_hash)
                    .map(|hash| {
                        (
                            *hash,
                            BlockMetadata {
                                expected_height: Some(0),
                                chain_work: Work::from_hex("0x00").unwrap(),
                                status: Status::BlockValid,
                                chain: ChainMembership::Confirmed,
                            },
                        )
                    })
                    .collect())
            });
        let template_header = TestShareBlockBuilder::new()
            .time(1_699_999_999)
            .build()
            .header;
        chain_store_handle
            .expect_get_share_header()
            .returning(move |_| Ok(template_header.clone()));
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![share_a, share_c];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("External parent(s) not found in store"),
            "Expected external parent not found error for disconnected subtree"
        );
    }

    /// A fork from the anchor is valid DAG behavior -- it's a sibling
    /// branch that will be stored and may become an uncle later.
    #[test]
    fn test_validate_header_chain_accepts_fork_from_anchor() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .time(1_700_000_001)
            .nonce(3)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_b.block_hash().to_string())
            .time(1_700_000_001)
            .nonce(4)
            .build()
            .header;
        share_c.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        // share_d forks from anchor -- valid DAG member
        let mut share_d = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(5)
            .build()
            .header;
        share_d.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![share_a, share_b, share_c, share_d];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    #[test]
    fn test_validate_header_chain_accepts_uncle_referencing_anchor() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .time(1_700_000_001)
            .nonce(3)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        // uncle has parent=anchor, which remains in the recent_confirmed
        // window throughout this batch.
        let mut uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(4)
            .build()
            .header;
        uncle.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_b.block_hash().to_string())
            .time(1_700_000_001)
            .uncles(vec![uncle.block_hash()])
            .nonce(5)
            .build()
            .header;
        share_c.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![share_a, share_b, uncle, share_c];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    #[test]
    fn test_validate_header_chain_accepts_uncle_subtree_before_nephew() {
        // Confirmed chain is A -> E -> H. B, C, D are HeaderValid uncles
        // (all parent=A) referenced by E. F, G are HeaderValid uncles (all
        // parent=E) referenced by H. Sync order: B, C, D, E, F, G, H.
        let anchor = TestShareBlockBuilder::new().nonce(1).build();

        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(3)
            .build()
            .header;
        share_c.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_d = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(4)
            .build()
            .header;
        share_d.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut share_e = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .uncles(vec![
                share_b.block_hash(),
                share_c.block_hash(),
                share_d.block_hash(),
            ])
            .nonce(5)
            .build()
            .header;
        share_e.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut share_f = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_e.block_hash().to_string())
            .time(1_700_000_001)
            .nonce(6)
            .build()
            .header;
        share_f.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_g = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_e.block_hash().to_string())
            .time(1_700_000_001)
            .nonce(7)
            .build()
            .header;
        share_g.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut share_h = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_e.block_hash().to_string())
            .time(1_700_000_001)
            .uncles(vec![share_f.block_hash(), share_g.block_hash()])
            .nonce(8)
            .build()
            .header;
        share_h.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![
            share_b, share_c, share_d, share_e, share_f, share_g, share_h,
        ];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    /// Reproduces a sync issue: uncle header declares a confirmed
    /// block as its own uncle. Previously collect_declared_uncles
    /// added the confirmed block to the uncle set, causing it to be
    /// skipped during chain-linkage validation, breaking sync.
    ///
    /// Scenario (from testnet4 debugging):
    ///   Confirmed chain: anchor -> A(h:1) -> B(h:2) -> C(h:3)
    ///   Fork: anchor -> fork_parent(h:1) -> U(h:2)
    ///   U declares A(h:1) as its own uncle (valid: A is at ancestor height).
    ///   C declares U as uncle.
    ///   Batch order: A, fork_parent, B, U, C
    ///
    /// Old behaviour: A is in declared_uncles (via U's .uncles), gets
    /// classified as uncle, B fails because parent A was skipped.
    /// New behaviour: DAG connectivity passes because all parents are
    /// in the batch or store.
    #[test]
    fn test_validate_header_chain_accepts_uncle_declaring_confirmed_block_as_its_uncle() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();

        // A: confirmed at h:1
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        // fork_parent: fork block at h:1 (same parent as A)
        let mut fork_parent = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(3)
            .build()
            .header;
        fork_parent.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        // B: confirmed at h:2
        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .time(1_700_000_001)
            .nonce(4)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        // U: uncle at h:2 (parent=fork_parent), declares A as its own uncle
        let mut uncle_u = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_parent.block_hash().to_string())
            .time(1_700_000_001)
            .uncles(vec![share_a.block_hash()])
            .nonce(5)
            .build()
            .header;
        uncle_u.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        // C: confirmed at h:3, declares U as uncle
        let mut share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_b.block_hash().to_string())
            .time(1_700_000_001)
            .uncles(vec![uncle_u.block_hash()])
            .nonce(6)
            .build()
            .header;
        share_c.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        // Batch order: A, fork_parent, B, U, C
        let headers = vec![share_a, fork_parent, share_b, uncle_u, share_c];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    /// Multiple anchors: two headers in the batch have different
    /// external parents, both present in the store. This models a
    /// height-based batch where blocks at the first height have
    /// parents on different branches from the previous batch.
    ///
    /// anchor_a(h:0) -> share_a(h:1)
    /// anchor_b(h:0) -> share_b(h:1)
    ///
    /// Both anchor_a and anchor_b are external parents in the store.
    #[test]
    fn test_validate_header_chain_accepts_multiple_anchors() {
        let anchor_a = TestShareBlockBuilder::new().nonce(1).build();
        let anchor_b = TestShareBlockBuilder::new().nonce(2).build();
        let anchor_a_hash = anchor_a.block_hash();
        let anchor_b_hash = anchor_b.block_hash();

        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor_a.block_hash().to_string())
            .nonce(10)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor_b.block_hash().to_string())
            .nonce(20)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        let template_header = TestShareBlockBuilder::new()
            .time(1_699_999_999)
            .build()
            .header;
        chain_store_handle
            .expect_get_share_header()
            .returning(move |_| Ok(template_header.clone()));
        chain_store_handle
            .expect_get_block_metadata()
            .returning(move |hash| {
                if *hash == anchor_a_hash || *hash == anchor_b_hash {
                    Ok(BlockMetadata {
                        expected_height: Some(0),
                        chain_work: Work::from_hex("0x00").unwrap(),
                        status: Status::BlockValid,
                        chain: ChainMembership::Confirmed,
                    })
                } else {
                    Err(StoreError::NotFound(format!("{hash} not found")))
                }
            });
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .filter(|hash| **hash == anchor_a_hash || **hash == anchor_b_hash)
                    .map(|hash| {
                        (
                            *hash,
                            BlockMetadata {
                                expected_height: Some(0),
                                chain_work: Work::from_hex("0x00").unwrap(),
                                status: Status::BlockValid,
                                chain: ChainMembership::Confirmed,
                            },
                        )
                    })
                    .collect())
            });
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![share_a, share_b];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    /// Missing external parent returns a retry depth.
    #[test]
    fn test_missing_external_parent_has_retry_depth() {
        let error = HeaderSyncError::MissingExternalParents {
            missing: vec![BlockHash::all_zeros()],
            lowest_anchor_height: 500,
        };
        // tip=600, target=500-100=400, depth=600-400=200
        assert_eq!(error.retry_depth(600), Some(200));
    }

    /// Missing uncle returns a retry depth.
    #[test]
    fn test_missing_uncle_has_retry_depth() {
        let error = HeaderSyncError::MissingUncle {
            uncle_hash: BlockHash::all_zeros(),
            lowest_anchor_height: 300,
        };
        // tip=400, target=300-100=200, depth=400-200=200
        assert_eq!(error.retry_depth(400), Some(200));
    }

    /// Missing parent in batch returns a retry depth.
    #[test]
    fn test_missing_parent_in_batch_has_retry_depth() {
        let error = HeaderSyncError::MissingParentInBatch {
            header: BlockHash::all_zeros(),
            parent: BlockHash::all_zeros(),
            lowest_anchor_height: 50,
        };
        // tip=100, target=50-100=0 (saturating), depth=100-0=100
        assert_eq!(error.retry_depth(100), Some(100));
    }

    /// ASERT mismatch has no retry depth.
    #[test]
    fn test_asert_mismatch_has_no_retry_depth() {
        let error = HeaderSyncError::AsertMismatch {
            block_hash: BlockHash::all_zeros(),
            declared: 0,
            expected: 1,
        };
        assert_eq!(error.retry_depth(600), None);
    }

    /// Insufficient work has no retry depth.
    #[test]
    fn test_insufficient_work_has_no_retry_depth() {
        let error = HeaderSyncError::InsufficientWork;
        assert_eq!(error.retry_depth(600), None);
    }

    /// When handle_share_headers gets a missing external parent error,
    /// it sends a deeper getheaders instead of propagating the error.
    #[tokio::test]
    async fn test_handle_share_headers_retries_on_missing_external_parent() {
        let peer_id = libp2p::PeerId::random();
        let unknown_parent = TestShareBlockBuilder::new().nonce(99).build();

        let mut share = TestShareBlockBuilder::new()
            .prev_share_blockhash(unknown_parent.block_hash().to_string())
            .nonce(10)
            .build()
            .header;
        share.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_deep_fork()
            .returning(|_, _| Ok(false));
        // External parent not found in store
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|_| Ok(Vec::new()));
        // candidate tip height for computing retry depth, matching the base
        // build_locator subtracts the depth from
        chain_store_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(100)));
        // build_locator for the retry getheaders
        chain_store_handle
            .expect_build_locator()
            .return_once(|_| Ok(vec![BlockHash::all_zeros()]));
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut retry_tracker = HeaderSyncRetryTracker::new();
        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(vec![share]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
        )
        .await;

        // Should succeed (retry sent, not an error)
        assert!(result.is_ok());

        // Should have sent a getheaders request
        let message = swarm_rx.try_recv().expect("expected a getheaders retry");
        match message {
            SwarmSend::Request(sent_peer, Message::GetShareHeaders(_, _)) => {
                assert_eq!(sent_peer, peer_id);
            }
            other => panic!("expected GetShareHeaders, got: {other:?}"),
        }
    }

    /// When handle_share_headers gets an ASERT mismatch, it propagates
    /// the error instead of retrying.
    #[tokio::test]
    async fn test_handle_share_headers_propagates_asert_mismatch() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_deep_fork()
            .returning(|_, _| Ok(false));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        // Header with wrong bits -- will trigger ASERT mismatch
        let header = TestShareBlockBuilder::new().build().header;
        let share_headers = vec![header];

        let mut retry_tracker = HeaderSyncRetryTracker::new();
        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(share_headers),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
        )
        .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("ASERT mismatch"));
    }

    /// Batch has an external parent that is completely unknown to the
    /// receiver. This can happen if the sender's DAG changed between
    /// batches. The batch should be rejected.
    #[test]
    fn test_validate_header_chain_rejects_batch_with_unknown_external_parent() {
        let known_anchor = TestShareBlockBuilder::new().nonce(1).build();
        let unknown_anchor = TestShareBlockBuilder::new().nonce(99).build();
        let known_anchor_hash = known_anchor.block_hash();

        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(known_anchor.block_hash().to_string())
            .nonce(10)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(unknown_anchor.block_hash().to_string())
            .nonce(20)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .filter(|hash| **hash == known_anchor_hash)
                    .map(|hash| {
                        (
                            *hash,
                            BlockMetadata {
                                expected_height: Some(0),
                                chain_work: Work::from_hex("0x00").unwrap(),
                                status: Status::BlockValid,
                                chain: ChainMembership::Confirmed,
                            },
                        )
                    })
                    .collect())
            });
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![share_a, share_b];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("External parent(s) not found in store"),
        );
    }

    #[test]
    fn test_retry_tracker_escalates_depth_and_suppresses_tight_loop() {
        let mut tracker = HeaderSyncRetryTracker::new();
        let peer_id = libp2p::PeerId::random();
        let now = Instant::now();

        let decision1 = tracker.record_retryable_error(peer_id, 5000, 100, now);
        assert_eq!(
            decision1,
            RetryDecision::Retry {
                depth: 100,
                attempt: 1
            }
        );

        let decision2 = tracker.record_retryable_error(peer_id, 5000, 100, now);
        assert_eq!(
            decision2,
            RetryDecision::Retry {
                depth: 200,
                attempt: 2
            }
        );

        let decision3 = tracker.record_retryable_error(peer_id, 5000, 100, now);
        assert_eq!(
            decision3,
            RetryDecision::Retry {
                depth: 400,
                attempt: 3
            }
        );

        let decision4 = tracker.record_retryable_error(peer_id, 5000, 100, now);
        assert_eq!(
            decision4,
            RetryDecision::Retry {
                depth: 800,
                attempt: 4
            }
        );

        let decision5 = tracker.record_retryable_error(peer_id, 5000, 100, now);
        assert_eq!(
            decision5,
            RetryDecision::Retry {
                depth: 1600,
                attempt: 5
            }
        );

        // Sixth retry at the same candidate tip height is suppressed.
        let decision6 = tracker.record_retryable_error(peer_id, 5000, 100, now);
        assert_eq!(decision6, RetryDecision::Suppress { attempt: 6 });

        // Advancing candidate tip height resets retry progression cleanly.
        let decision_after_advance = tracker.record_retryable_error(peer_id, 5050, 100, now);
        assert_eq!(
            decision_after_advance,
            RetryDecision::Retry {
                depth: 100,
                attempt: 1
            }
        );
    }

    #[tokio::test]
    async fn test_handle_share_headers_suppresses_repeated_retries_and_fetches_blocks() {
        let peer_id = libp2p::PeerId::random();
        let unknown_parent = TestShareBlockBuilder::new().nonce(99).build();
        let mut share = TestShareBlockBuilder::new()
            .prev_share_blockhash(unknown_parent.block_hash().to_string())
            .nonce(10)
            .build()
            .header;
        share.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let missing_block = BlockHash::all_zeros();
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, mut block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();
        let mut retry_tracker = HeaderSyncRetryTracker::new();

        // First call at candidate height 100: sends retry depth 100 (reaches genesis).
        let mut store1 = ChainStoreHandle::default();
        store1
            .expect_get_block_metadata_batch()
            .returning(|_| Ok(Vec::new()));
        store1
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(100)));
        store1
            .expect_build_locator()
            .withf(|depth| *depth == 100)
            .times(1)
            .return_once(|_| Ok(vec![BlockHash::all_zeros()]));
        handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(vec![share.clone()]),
            store1,
            swarm_tx.clone(),
            block_fetcher_handle.clone(),
            &mock_validator,
            &mut retry_tracker,
        )
        .await
        .unwrap();
        assert!(matches!(
            swarm_rx.try_recv(),
            Ok(SwarmSend::Request(_, Message::GetShareHeaders(_, _)))
        ));

        // Second call at the same height after already reaching genesis:
        // suppresses immediate getheaders and triggers block fetch instead.
        let mut store2 = ChainStoreHandle::default();
        store2
            .expect_get_block_metadata_batch()
            .returning(|_| Ok(Vec::new()));
        store2
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(100)));
        store2
            .expect_get_candidate_blocks_missing_data()
            .returning(move |_| Ok(vec![missing_block]));
        store2.expect_is_current().returning(|| false);
        handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(vec![share]),
            store2,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
        )
        .await
        .unwrap();

        assert!(
            swarm_rx.try_recv().is_err(),
            "Suppressed retry must not send another immediate GetShareHeaders"
        );
        assert!(matches!(
            block_fetcher_rx.try_recv(),
            Ok(BlockFetcherEvent::FetchBlocks { .. })
        ));
    }

    #[tokio::test]
    async fn test_handle_share_headers_full_batch_triggers_block_fetch_and_locator_pagination() {
        let peer_id = libp2p::PeerId::random();
        let first = build_valid_test_header();
        let mut second = TestShareBlockBuilder::new()
            .prev_share_blockhash(first.block_hash().to_string())
            .time(1_700_000_001)
            .nonce(2)
            .build()
            .header;
        second.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let expected_locator = vec![second.block_hash(), first.prev_share_blockhash];
        let locator_clone = expected_locator.clone();
        let missing_hash = first.block_hash();

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_deep_fork()
            .returning(|_, _| Ok(false));
        chain_store_handle
            .expect_organise_synced_header()
            .returning(|_, _| Ok(Some(2)));
        chain_store_handle
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(move |_| Ok(vec![missing_hash]));
        chain_store_handle.expect_is_current().returning(|| false);
        chain_store_handle
            .expect_build_locator()
            .withf(|depth| *depth == 0)
            .times(1)
            .return_once(move |_| Ok(locator_clone));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, mut block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));

        let mut retry_tracker = HeaderSyncRetryTracker::new();
        handle_share_headers_with_limit(
            peer_id,
            share_header_batch_with_empty_branches(vec![first, second]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
            2,
        )
        .await
        .unwrap();

        assert!(matches!(
            block_fetcher_rx.try_recv(),
            Ok(BlockFetcherEvent::FetchBlocks { .. })
        ));
        match swarm_rx.try_recv().unwrap() {
            SwarmSend::Request(sent_peer, Message::GetShareHeaders(locator, stop)) => {
                assert_eq!(sent_peer, peer_id);
                assert_eq!(locator, expected_locator);
                assert_eq!(stop, BlockHash::all_zeros());
            }
            other => panic!("Expected GetShareHeaders, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_handle_share_headers_stops_pagination_on_repeated_stalled_full_batches() {
        let peer_id = libp2p::PeerId::random();
        let header1 = build_valid_test_header();
        let mut header2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(header1.block_hash().to_string())
            .time(1_700_000_001)
            .nonce(2)
            .build()
            .header;
        header2.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let batch_headers = vec![header1, header2];

        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));
        let mut retry_tracker = HeaderSyncRetryTracker::new();

        // First stalled full batch: allowed once.
        let mut store1 = ChainStoreHandle::default();
        store1.expect_deep_fork().returning(|_, _| Ok(false));
        store1
            .expect_organise_synced_header()
            .returning(|_, _| Ok(None));
        store1
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(500)));
        store1
            .expect_build_locator()
            .returning(|_| Ok(vec![BlockHash::all_zeros()]));
        setup_chain_validation_mocks(&mut store1);
        handle_share_headers_with_limit(
            peer_id,
            share_header_batch_with_empty_branches(batch_headers.clone()),
            store1,
            swarm_tx.clone(),
            block_fetcher_handle.clone(),
            &mock_validator,
            &mut retry_tracker,
            2,
        )
        .await
        .unwrap();
        assert!(matches!(
            swarm_rx.try_recv(),
            Ok(SwarmSend::Request(_, Message::GetShareHeaders(_, _)))
        ));

        // Second consecutive stalled full batch at the same height: stops pagination.
        let mut store2 = ChainStoreHandle::default();
        store2.expect_deep_fork().returning(|_, _| Ok(false));
        store2
            .expect_organise_synced_header()
            .returning(|_, _| Ok(None));
        store2
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(500)));
        store2
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));
        store2
            .expect_get_candidate_blocks_missing_data()
            .returning(|_| Ok(Vec::new()));
        setup_chain_validation_mocks(&mut store2);
        handle_share_headers_with_limit(
            peer_id,
            share_header_batch_with_empty_branches(batch_headers),
            store2,
            swarm_tx,
            block_fetcher_handle,
            &mock_validator,
            &mut retry_tracker,
            2,
        )
        .await
        .unwrap();
        assert!(
            swarm_rx.try_recv().is_err(),
            "Repeated stalled full batch must stop pagination"
        );
    }
}
