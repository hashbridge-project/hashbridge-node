// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Incremental PPLNS window cache for share chain payout computation.
//!
//! `PplnsWindow` caches confirmed share headers, their payee lists and their
//! uncle data, allowing incremental updates (loading only newly confirmed
//! headers) instead of re-reading the full window from RocksDB on every
//! notify.

mod aggregate;
use super::payee_lists::{PayeeEntry, PayeeList, SharedPayeeLists};
use super::script_keys::ScriptKeys;
#[cfg(test)]
#[mockall_double::double]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(not(test))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
use crate::shares::chain::chain_store_handle::ConfirmedHeaderResult;
use crate::shares::payee::{Payee, PayeeRoot, payee_weight};
use crate::shares::share_block::ShareHeader;
use crate::store::dag_store::MAX_UNCLES_DEPTH;
pub(crate) use aggregate::cached_outputs;
use aggregate::{Aggregate, DistributionCache};
use bitcoin::BlockHash;
use bitcoin::{Address, Script};
use std::collections::{HashMap, HashSet, VecDeque};
use std::error::Error;
use std::fmt;
use std::sync::Arc;
use tracing::debug;

/// The PPLNS window: a coinbase pays `PPLNS_WINDOW_SHARES` shares, each
/// weighted by its difficulty, starting at the newest share that is mature
/// for it (see `COINBASE_MATURITY`).
///
/// A share count, not a difficulty target or a time span. At the 10 s share
/// target that is 6 * 60 * 24 * 14 = 120,960 shares, about two weeks.
///
/// The cache, its eviction buffer, `PRUNE_DEPTH` and the PPLNS zone are all
/// sized by it, together with `COINBASE_MATURITY` through `PAYOUT_DEPTH`.
///
/// The sim build uses 80 shares instead, with the other sim depths below, so
/// a fast sim chain reaches the prune depth and prunes often.
#[cfg(not(feature = "sim"))]
pub const PPLNS_WINDOW_SHARES: usize = 120960;
#[cfg(feature = "sim")]
pub const PPLNS_WINDOW_SHARES: usize = 80;

/// The payout maturity depth: a share is paid by a found block only once it
/// is this many shares deep. 70% of blocks-per-day at 10s block time
/// (0.70 * 86400 / 10).
///
/// The first `COINBASE_MATURITY` shares of the chain are always mature for
/// payout.
///
/// The sim build uses 20 shares, so a short run reaches the payout maturity
/// skip.
#[cfg(not(feature = "sim"))]
pub const COINBASE_MATURITY: usize = 6048;
#[cfg(feature = "sim")]
pub const COINBASE_MATURITY: usize = 20;

/// Shares from a paying share down to the oldest share it can pay: the
/// coinbase maturity depth plus the PPLNS window.
///
/// Sizes the full-validation zone and, doubled, `PRUNE_DEPTH`.
pub const PAYOUT_DEPTH: usize = COINBASE_MATURITY + PPLNS_WINDOW_SHARES;

/// Divisor for the retained eviction buffer beyond the window: the cache
/// keeps the window plus `window / PPLNS_WINDOW_BUFFER_DIVISOR` extra shares
/// (one day in production, rounded up) so the distribution for an anchor slightly behind the
/// tip -- e.g. a sibling's parent after a competing sibling advanced the tip
/// -- is not truncated by eviction.
///
/// This buffer is what bounds how deep a fork this node can still pay out for,
/// and so which forks it can follow at all. A payout walk starting at an anchor
/// `n` entries below the confirmed tip has `cache_capacity() - n` entries left
/// beneath it, so it can only span the maturity skip and a full
/// `PPLNS_WINDOW_SHARES` while `n` is within the buffer. Past that the walk is truncated by eviction, the
/// distribution would depend on where this node's cache happens to end rather
/// than on the chain, and `get_distribution_from_start_hash` refuses it --
/// which drops the share (`FailureKind::Unresolvable`).
///
/// At divisor 14 (~7.1% of the 120,960-share window) that is ~8,640 entries,
/// about 24 hours at six shares per minute (B6: widened from 100 / ~3.4 h so
/// extended partitions self-heal). Raising it widens the forks this node will
/// follow and costs roughly 104 bytes per entry; lowering it narrows them. It
/// is a local resource choice, not a consensus rule: nodes with different
/// values disagree only about which deep forks they are willing to follow, and
/// a dropped share leaves no verdict behind.
///
/// The sim build retains 20 extra entries over its 80-share window.
/// The production divisor would retain only six under propagation delay.
#[cfg(not(feature = "sim"))]
const PPLNS_WINDOW_BUFFER_DIVISOR: usize = 14;
#[cfg(feature = "sim")]
const PPLNS_WINDOW_BUFFER_DIVISOR: usize = 4;

/// Extra confirmed history retained for payouts on competing branches.
pub const PPLNS_WINDOW_BUFFER: usize = PPLNS_WINDOW_SHARES.div_ceil(PPLNS_WINDOW_BUFFER_DIVISOR);

/// The first full-tier share loads the whole cache from its parent. Keep
/// three extra heights at each end for validation and cached uncle lists.
pub const PRUNE_DEPTH: usize = PAYOUT_DEPTH
    + MAX_UNCLES_DEPTH as usize
    + (PAYOUT_DEPTH + PPLNS_WINDOW_BUFFER)
    + MAX_UNCLES_DEPTH as usize;

/// The gap between the prune height and the prune target, and the size of
/// one prune chunk: 360 shares, about 1 hour at 10s/block (60 * 6 = 360).
///
/// The sim build uses 20 shares, giving a sim prune target 220 shares below
/// the tip.
#[cfg(not(feature = "sim"))]
pub const PRUNE_INTERVAL: usize = 360;
#[cfg(feature = "sim")]
pub const PRUNE_INTERVAL: usize = 20;

/// Scale factor applied to all difficulty contributions.
/// Allows integer representation of 90%/10% uncle/nephew weighting.
pub(crate) const DIFFICULTY_SCALE: u128 = 10;

/// Scaled uncle weight: uncle contributes 9/10 of its difficulty.
pub(crate) const UNCLE_SCALED_WEIGHT: u128 = 9;

/// Scaled nephew bonus: nephew receives 1/10 of each uncle's difficulty.
pub(crate) const NEPHEW_SCALED_BONUS: u128 = 1;

/// Maximum depth to search for the fork point before falling back to
/// full invalidation. Limits the cost of `find_fork_height` to at most
/// this many RocksDB point lookups. A malicious miner forking from deep
/// in the window would otherwise force O(window_size) lookups.
const MAX_REORG_SCAN_DEPTH: usize = 100;

/// Initial capacity for the confirmed entries vector.
/// Based on typical PPLNS window of ~6 hours (6 shares/min * 60 * 6).
const INITIAL_ENTRIES_CAPACITY: usize = 2160;

/// A cached confirmed share entry with only the fields needed for payout.
struct ConfirmedEntry {
    blockhash: BlockHash,
    /// Confirmed chain height of this entry.
    height: u32,
    /// Internal key of the share's fallback script, its miner address, in
    /// ScriptKeys.
    internal_key: usize,
    /// Difficulty of the share
    difficulty: u128,
    /// The share's payee list, read from the `PayeeLists` column family and
    /// shared with every cached entry that carries the same list.
    payees: PayeeList,
    /// Uncle entries, if any, referenced by the share
    uncle_entries: Vec<UncleEntry>,
}

/// Why accumulating the window stopped.
///
/// `WindowFull` is a property of the chain, so every node reaches it at the
/// same point. `OutOfEntries` is not: it means the cache ran out, and where
/// the cache ends depends on this node's own confirmed tip.
#[derive(Debug, PartialEq, Eq)]
enum WindowStopReason {
    /// `max_window_shares` shares were counted after the immature skip.
    WindowFull,
    /// The walk consumed every entry available to it.
    OutOfEntries,
}

/// A cached uncle entry with only the fields needed for payout.
#[derive(Clone)]
struct UncleEntry {
    /// Internal key of the uncle's fallback script, its miner address, in
    /// ScriptKeys.
    internal_key: usize,
    /// Base difficulty of the uncle share before weighting.
    difficulty: u128,
    /// The uncle's payee list, shared like a share's.
    payees: PayeeList,
}

/// What a PPLNS window pays (TDR 05 section 2), each script named by its
/// address on the window's network.
///
/// The weights are what the ADR-004 split divides; the contributions and the
/// fallbacks are what the dust fold and output cap need
/// (`payout_distribution::append_window_distribution`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowWeights {
    /// The weight of every script with a weight.
    pub weights: HashMap<Address, u128>,
    /// For each script paid as a payee, the weight it got through each
    /// fallback script (`contrib[script][fallback]` in TDR 05).
    pub contributions: HashMap<Address, HashMap<Address, u128>>,
    /// The fallback script of every share and uncle in the window. These are
    /// never folded.
    pub fallbacks: HashSet<Address>,
}

#[cfg(test)]
impl WindowWeights {
    /// The weights of a window whose shares carry no payee lists: every
    /// script is a fallback, so nothing folds.
    pub(crate) fn without_lists(weights: HashMap<Address, u128>) -> Self {
        Self {
            fallbacks: weights.keys().cloned().collect(),
            weights,
            contributions: HashMap::new(),
        }
    }
}

/// Window weights by internal key, accumulated over a walk.
struct KeyedWeights {
    /// The weight of each key.
    weights: Vec<u128>,
    /// For each key paid as a payee, (fallback key, weight) pairs. A script
    /// is usually paid through one or two fallbacks, so a short list beats a
    /// map.
    contributions: Vec<Vec<(usize, u128)>>,
    /// Whether each key is the fallback of a share or uncle in the window.
    is_fallback: Vec<bool>,
}

impl KeyedWeights {
    fn new(key_count: usize) -> Self {
        Self {
            weights: vec![0; key_count],
            contributions: vec![Vec::new(); key_count],
            is_fallback: vec![false; key_count],
        }
    }

    /// Split `weight` by a share's payee list: each payee gets
    /// `payee_weight(weight, part)` and the fallback the rest (TDR 05
    /// section 2). Sums saturate.
    fn split(&mut self, weight: u128, fallback_key: usize, payees: &[PayeeEntry]) {
        let mut fallback_weight = weight;
        for payee in payees {
            let weight_paid = payee_weight(weight, payee.part);
            fallback_weight = fallback_weight.saturating_sub(weight_paid);
            self.add(payee.internal_key.into(), weight_paid);
            self.add_contribution(payee.internal_key.into(), fallback_key, weight_paid);
        }
        self.add(fallback_key, fallback_weight);
        self.is_fallback[fallback_key] = true;
    }

    fn add(&mut self, key: usize, weight: u128) {
        self.weights[key] = self.weights[key].saturating_add(weight);
    }

    fn add_contribution(&mut self, payee_key: usize, fallback_key: usize, weight: u128) {
        let contributions = &mut self.contributions[payee_key];
        match contributions
            .iter_mut()
            .find(|(key, _)| *key == fallback_key)
        {
            Some((_, total)) => *total = total.saturating_add(weight),
            None => contributions.push((fallback_key, weight)),
        }
    }
}

/// Candidate headers collected while walking backward from the anchor to a
/// confirmed ancestor (newest-to-oldest), paired with that ancestor's index
/// in `confirmed_entries`.
type CandidateWalk = (Vec<(BlockHash, ShareHeader)>, usize);

/// Why a payout distribution could not be produced.
///
/// The two cases need opposite responses from validation, which is the only
/// reason they are distinguished: `Truncated` is permanent for this node and
/// drops the share, while everything else may still resolve and leaves it for
/// a retry.
#[derive(Debug)]
pub enum WindowError {
    /// The walk ran out of cached entries before reaching either bound, and
    /// the cache no longer reaches the chain start. The anchor sits deeper
    /// than the retained buffer (see `PPLNS_WINDOW_BUFFER_DIVISOR`), and since
    /// the cache's oldest entry only moves forward with the confirmed tip, no
    /// retry can bring it back into range.
    InsufficientEntries {
        anchor: BlockHash,
        oldest_cached_height: u32,
        max_window_shares: usize,
    },
    /// A store read failed, or the anchor's ancestry is not stored. Either may
    /// resolve later.
    ReadFailure(Box<dyn Error + Send + Sync>),
}

impl fmt::Display for WindowError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WindowError::InsufficientEntries {
                anchor,
                oldest_cached_height,
                max_window_shares,
            } => write!(
                formatter,
                "PPLNS window for anchor {anchor} is truncated by eviction: the walk ran out of \
                 cached entries at height {oldest_cached_height}, short of {max_window_shares} \
                 shares"
            ),
            WindowError::ReadFailure(error) => write!(formatter, "{error}"),
        }
    }
}

impl Error for WindowError {}

impl From<Box<dyn Error + Send + Sync>> for WindowError {
    fn from(error: Box<dyn Error + Send + Sync>) -> Self {
        WindowError::ReadFailure(error)
    }
}

/// Incremental PPLNS window cache.
///
/// Caches confirmed share headers and uncle data from the share chain,
/// allowing incremental loading of only newly confirmed headers on each
/// update rather than re-reading the full window from RocksDB.
///
/// Caches `COINBASE_MATURITY + PPLNS_WINDOW_SHARES` confirmed entries, plus
/// the eviction buffer, and their uncles, no matter how far back in time we
/// need to go to get to those many entries. This simplifies eviction and the
/// cache maintenance logic.
pub struct PplnsWindow {
    aggregate: Aggregate,
    last_sweep_size: usize,
    entries_since_sweep: usize,
    distributions: Arc<DistributionCache>,
    /// Confirmed share entries ordered newest-to-oldest, capped at the window
    /// plus its eviction buffer (`cache_capacity`).
    confirmed_entries: VecDeque<ConfirmedEntry>,
    /// The blockhash of the chain tip when this cache was last updated.
    cached_tip_blockhash: Option<BlockHash>,
    /// The height of the highest confirmed share in the cache.
    cached_top_height: Option<u32>,
    /// Script internal key mapping: fallback and payee scripts.
    script_keys: ScriptKeys,
    /// The payee lists of the cached shares and uncles, each held once.
    shared_lists: SharedPayeeLists,
    /// Bitcoin network used for computing integer difficulty from Target.
    pub(crate) network: bitcoin::Network,
    /// Number of shares in the payout window. Defaults to
    /// `PPLNS_WINDOW_SHARES`; overridable in tests so eviction can be
    /// exercised without a full-capacity fixture.
    max_window_shares: usize,
    /// Depth a share must reach before it is paid. Defaults to
    /// `COINBASE_MATURITY`.
    maturity_skip: usize,
}

impl PplnsWindow {
    /// Create an empty PplnsWindow with preallocated capacity.
    pub fn new(network: bitcoin::Network) -> Self {
        Self {
            aggregate: Aggregate::default(),
            last_sweep_size: 0,
            entries_since_sweep: 0,
            distributions: Arc::default(),
            confirmed_entries: VecDeque::with_capacity(INITIAL_ENTRIES_CAPACITY),
            cached_tip_blockhash: None,
            cached_top_height: None,
            script_keys: ScriptKeys::new(network),
            shared_lists: SharedPayeeLists::default(),
            network,
            max_window_shares: PPLNS_WINDOW_SHARES,
            maturity_skip: COINBASE_MATURITY,
        }
    }

    /// Test-only constructor with an injectable maturity depth and window
    /// size, so the eviction path can be driven without building a
    /// `PAYOUT_DEPTH`-sized fixture.
    #[cfg(test)]
    pub(super) fn new_with_window_sizes(
        network: bitcoin::Network,
        maturity_skip: usize,
        max_window_shares: usize,
    ) -> Self {
        let mut window = Self::new(network);
        window.maturity_skip = maturity_skip;
        window.max_window_shares = max_window_shares;
        window
    }
}

impl PplnsWindow {
    /// Check whether the cache has any confirmed entries.
    pub fn is_empty(&self) -> bool {
        self.confirmed_entries.is_empty()
    }

    /// Return the bitcoin network this window was created for.
    pub fn network(&self) -> bitcoin::Network {
        self.network
    }

    /// Read-only payout distribution starting from a given blockhash.
    ///
    /// Walks backward from start_hash through parent pointers until
    /// finding a confirmed entry in the window. Candidate entries
    /// along the walk come first, then confirmed entries from that
    /// entry point onward.
    ///
    /// When start_hash is already in the confirmed entries, no store
    /// reads are needed and the walk produces zero candidate entries.
    ///
    /// The walk first skips the shares that are not yet mature for the paying
    /// share -- the share whose parent is `start_hash` -- and then pays the
    /// next `max_window_shares` shares, each weighted by its difficulty and
    /// split by its payee list; bitcoin difficulty plays no part. A share at
    /// height `h` is mature for a
    /// paying share at height `p` when `p - h >= maturity_skip`, or when
    /// `h < maturity_skip`: the first
    /// `maturity_skip` shares are always mature for payout, so a young chain
    /// pays its shares instead of nothing (see `immature_share_count`).
    ///
    /// Candidate shares count towards the skip and the window like confirmed
    /// ones. Both counts are properties of the chain, so every node derives the
    /// same distribution for the same anchor whatever its own confirmed tip --
    /// which is the point: the producer and a validator that has since
    /// advanced must reconstruct an identical coinbase.
    ///
    /// Errors when `start_hash` cannot be resolved to a confirmed ancestor
    /// (e.g. an anchor whose ancestry is not stored) or when a store read
    /// fails, so callers fail rather than silently treat an unresolved
    /// anchor or a transient read error as an empty distribution. The
    /// explicit empty/genesis case is handled by callers before this call
    /// (they check `is_empty`).
    ///
    /// Also errors when the walk exhausts the cache before skipping the
    /// immature shares and counting a full window, and the cache no longer
    /// reaches the chain start. The result would
    /// then depend on where eviction has trimmed the back, which is a function
    /// of this node's tip rather than of the chain, so a truncated distribution
    /// is refused rather than returned.
    pub fn get_distribution_from_start_hash(
        &mut self,
        start_hash: BlockHash,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<WindowWeights, WindowError> {
        let (candidate_entries, confirmed_start_index) =
            self.resolve_start_hash(start_hash, chain_store_handle)?;
        let paying_height = self.paying_height(&candidate_entries, confirmed_start_index);
        let immature_share_count = self.immature_share_count(paying_height);

        let mut keyed_weights = KeyedWeights::new(self.script_keys.len());
        let stop_reason = self.accumulate_window_difficulty(
            &candidate_entries,
            confirmed_start_index,
            immature_share_count,
            &mut keyed_weights,
        );

        if stop_reason == WindowStopReason::OutOfEntries && !self.reaches_chain_start() {
            return Err(WindowError::InsufficientEntries {
                anchor: start_hash,
                oldest_cached_height: self
                    .confirmed_entries
                    .back()
                    .map_or(0, |entry| entry.height),
                max_window_shares: self.max_window_shares,
            });
        }

        self.collect_distribution(&keyed_weights)
    }

    /// Whether the oldest cached entry is the first block of the chain, so a
    /// walk that consumes every cached entry has covered the whole chain and
    /// is the same on every node.
    ///
    /// Once eviction has trimmed the back, the earliest cached height depends
    /// on this node's own confirmed tip, so a walk that reaches it would give
    /// a different answer on a node at a different tip.
    fn reaches_chain_start(&self) -> bool {
        self.confirmed_entries
            .back()
            .is_none_or(|entry| entry.height == 0)
    }

    /// Resolve the anchor to its candidate entries and confirmed entry point.
    ///
    /// If start_hash is in confirmed_entries, returns empty candidate
    /// entries and the confirmed index. Otherwise walks backward through
    /// parent pointers in the store, building candidate entries until a
    /// confirmed ancestor is found. Errors when no confirmed ancestor is
    /// reachable or a store read fails.
    fn resolve_start_hash(
        &mut self,
        start_hash: BlockHash,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(Vec<ConfirmedEntry>, usize), Box<dyn Error + Send + Sync>> {
        if let Some(confirmed_index) = self.find_start_index(start_hash) {
            return Ok((Vec::new(), confirmed_index));
        }

        let (candidate_headers, confirmed_index) =
            self.collect_candidate_headers(start_hash, chain_store_handle)?;
        let candidate_entries =
            self.build_entries_from_headers(&candidate_headers, chain_store_handle)?;
        Ok((candidate_entries, confirmed_index))
    }

    /// Walk backward from start_hash through parent pointers until
    /// finding a confirmed parent or covering the full payout depth.
    /// A complete side-branch window never needs the confirmed suffix.
    /// Returns the collected headers (newest-to-oldest) and the
    /// index of the confirmed entry point the walk lands on.
    ///
    /// The returned headers begin with `start_hash` itself, so the anchor
    /// share counts towards the immature skip and the window like any other.
    ///
    /// The walk follows parent links regardless of validation `status`: the
    /// payout must be a pure function of the chain shape (headers), not of
    /// per-node, timing-dependent validation state, or the producer and a
    /// validator computing the window at different moments would derive
    /// different distributions.
    ///
    /// Errors when the walk runs off the end of the stored chain without
    /// reaching a confirmed ancestor (`get_share_header` returns
    /// `NotFound`: the anchor is unresolvable) or when any store read
    /// fails; both propagate so an unresolvable anchor or a transient read
    /// failure is never mistaken for an empty distribution.
    fn collect_candidate_headers(
        &self,
        start_hash: BlockHash,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<CandidateWalk, Box<dyn Error + Send + Sync>> {
        const INITIAL_CAPACITY: usize = 8;
        let mut candidate_headers = Vec::with_capacity(INITIAL_CAPACITY);
        let mut current_hash = start_hash;
        // Enough history both to cover the payout and to be past the
        // young-chain maturity exception even for a tiny test window.
        let limit = self
            .maturity_skip
            .saturating_add(self.max_window_shares.max(self.maturity_skip));
        let mut confirmed_positions = None;
        while candidate_headers.len() < limit {
            let header = chain_store_handle.get_share_header(&current_hash)?;
            let parent_hash = header.prev_share_blockhash;
            candidate_headers.push((current_hash, header));
            current_hash = parent_hash;
            // Avoid a full cache scan per step on long forks. Shallow
            // forks need no extra allocation.
            let position = if candidate_headers.len() <= INITIAL_CAPACITY {
                self.find_start_index(current_hash)
            } else {
                let positions = confirmed_positions.get_or_insert_with(|| {
                    self.confirmed_entries
                        .iter()
                        .enumerate()
                        .map(|(index, entry)| (entry.blockhash, index))
                        .collect::<HashMap<_, _>>()
                });
                positions.get(&current_hash).copied()
            };
            if let Some(index) = position {
                return Ok((candidate_headers, index));
            }
        }
        Ok((candidate_headers, self.confirmed_entries.len()))
    }

    /// Convert collected candidate headers into ConfirmedEntry values
    /// by resolving their difficulty, payee lists and uncle data from the
    /// store.
    fn build_entries_from_headers(
        &mut self,
        candidate_headers: &[(BlockHash, ShareHeader)],
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<Vec<ConfirmedEntry>, Box<dyn Error + Send + Sync>> {
        let all_uncle_hashes: Vec<BlockHash> = candidate_headers
            .iter()
            .flat_map(|(_, header)| header.uncles.iter().copied())
            .collect();
        let uncle_lookup_table =
            self.build_uncle_entry_lookup_table(chain_store_handle, &all_uncle_hashes)?;
        let blockhashes: Vec<BlockHash> = candidate_headers
            .iter()
            .map(|(blockhash, _)| *blockhash)
            .collect();
        let payee_lists = chain_store_handle.get_payee_lists(&blockhashes)?;

        let entries = candidate_headers
            .iter()
            .zip(payee_lists)
            .map(|((blockhash, header), payees)| {
                let difficulty = header.get_difficulty(self.network);
                let uncle_entries = resolve_uncle_entries(&header.uncles, &uncle_lookup_table);
                self.build_confirmed_entry_with_root(
                    *blockhash,
                    0,
                    &header.miner_bitcoin_address.script_pubkey(),
                    difficulty,
                    header.coinbase_proof.payee_root,
                    &payees,
                    uncle_entries,
                )
            })
            .collect();

        Ok(entries)
    }

    /// Find the index of the entry matching the given blockhash.
    /// Returns `None` when the hash is not found in the window.
    fn find_start_index(&self, start_hash: BlockHash) -> Option<usize> {
        self.confirmed_entries
            .iter()
            .position(|entry| entry.blockhash == start_hash)
    }

    /// Height of the paying share: the share whose parent is the anchor.
    ///
    /// The confirmed entry point is the parent of the oldest candidate entry,
    /// or the anchor itself when there are no candidates. Heights are
    /// contiguous along parent links, so no store read is needed.
    fn paying_height(
        &self,
        candidate_entries: &[ConfirmedEntry],
        confirmed_start_index: usize,
    ) -> usize {
        // A walk ending at the depth limit skips the entire confirmed
        // cache. Its length alone guarantees the full maturity skip.
        self.confirmed_entries
            .get(confirmed_start_index)
            .map_or(0, |entry| entry.height as usize)
            + candidate_entries.len()
            + 1
    }

    /// Number of shares, counted down from the anchor, that are not yet
    /// mature for a paying share at `paying_height`.
    ///
    /// The shares at depth below `maturity_skip` are immature, which is
    /// `maturity_skip - 1` shares starting at the anchor. Shares below height
    /// `maturity_skip` are always mature, so the count is capped at the shares
    /// from height `maturity_skip` up to the anchor. Below that height nothing
    /// is skipped, and the paid set never shrinks as the chain grows.
    fn immature_share_count(&self, paying_height: usize) -> usize {
        self.maturity_skip
            .saturating_sub(1)
            .min(paying_height.saturating_sub(self.maturity_skip))
    }

    /// Walk the candidate entries and then the confirmed entries from the
    /// confirmed entry point, skip the first `immature_share_count`, and
    /// accumulate weight per script for the next `max_window_shares`.
    ///
    /// Returns the reason the walk stopped. `OutOfEntries` means the cache
    /// itself ran out, which is the one stop reason that is not a property of
    /// the chain: the caller must check whether eviction has trimmed the back
    /// before trusting the result.
    fn accumulate_window_difficulty(
        &self,
        candidate_entries: &[ConfirmedEntry],
        confirmed_start_index: usize,
        immature_share_count: usize,
        keyed_weights: &mut KeyedWeights,
    ) -> WindowStopReason {
        let mut consumed = 0;
        for entry in candidate_entries
            .iter()
            .chain(self.confirmed_entries.iter().skip(confirmed_start_index))
            .skip(immature_share_count)
            .take(self.max_window_shares)
        {
            consumed += 1;
            Self::add_entry_difficulty(entry, keyed_weights);
        }

        // Distinguish "counted a full window" from "the cache ran out": only
        // the latter depends on where eviction trimmed the back.
        if consumed == self.max_window_shares {
            WindowStopReason::WindowFull
        } else {
            WindowStopReason::OutOfEntries
        }
    }

    /// Credit one share to the distribution: the share's scaled difficulty
    /// plus the nephew bonus for each uncle it includes is split by the
    /// share's payee list, and each uncle's weight by the uncle's list.
    fn add_entry_difficulty(entry: &ConfirmedEntry, keyed_weights: &mut KeyedWeights) {
        let mut nephew_bonus: u128 = 0;
        for uncle_entry in &entry.uncle_entries {
            keyed_weights.split(
                uncle_entry.difficulty.saturating_mul(UNCLE_SCALED_WEIGHT),
                uncle_entry.internal_key,
                &uncle_entry.payees,
            );
            nephew_bonus = nephew_bonus
                .saturating_add(uncle_entry.difficulty.saturating_mul(NEPHEW_SCALED_BONUS));
        }

        keyed_weights.split(
            entry
                .difficulty
                .saturating_mul(DIFFICULTY_SCALE)
                .saturating_add(nephew_bonus),
            entry.internal_key,
            &entry.payees,
        );
    }

    /// Drop the payee lists and free the script-key slots no longer
    /// referenced by any cached entry.
    ///
    /// A list is retained while a share or an uncle in any
    /// `confirmed_entries` slot carries it (including the eviction buffer
    /// past the window, since those entries stay cached), and a script while
    /// it is the fallback of such a share or uncle or a payee on a retained
    /// list. Lists are walked in entry order, each once however many entries
    /// carry it (`mark_payee_keys`). Once the last referencing entry leaves
    /// the cache -- via eviction or a reorg -- the list is dropped and the
    /// slot freed, so `SharedPayeeLists` and the `ScriptKeys` interner stay
    /// bounded. Every list still held is carried by an entry, so its slots
    /// are never freed. Runs after eviction in `update`; replaces the
    /// stale-key cleanup that the removed tip-anchored `get_distribution`
    /// performed inline.
    fn prune_unreferenced_keys(&mut self) {
        self.shared_lists.remove_unreferenced();
        let mut referenced = vec![false; self.script_keys.len()];
        let mut walked_lists = HashSet::new();
        for entry in &self.confirmed_entries {
            referenced[entry.internal_key] = true;
            mark_payee_keys(&entry.payees, &mut walked_lists, &mut referenced);
            for uncle_entry in &entry.uncle_entries {
                referenced[uncle_entry.internal_key] = true;
                mark_payee_keys(&uncle_entry.payees, &mut walked_lists, &mut referenced);
            }
        }
        for (index, is_referenced) in referenced.iter().enumerate() {
            if !is_referenced {
                self.script_keys.remove(index);
            }
        }
    }

    /// Name the keyed weights by address on the window's network.
    ///
    /// Every fallback script is a miner address's and every payee script is
    /// standard, so each has an address; a script without one is an error
    /// rather than a silently dropped output.
    fn collect_distribution(
        &self,
        keyed_weights: &KeyedWeights,
    ) -> Result<WindowWeights, WindowError> {
        let key_count = keyed_weights.weights.len();
        let payee_count = keyed_weights
            .contributions
            .iter()
            .filter(|contributions| !contributions.is_empty())
            .count();
        let fallback_count = keyed_weights
            .is_fallback
            .iter()
            .filter(|is_fallback| **is_fallback)
            .count();
        let mut window_weights = WindowWeights {
            weights: HashMap::with_capacity(key_count),
            contributions: HashMap::with_capacity(payee_count),
            fallbacks: HashSet::with_capacity(fallback_count),
        };
        for index in 0..key_count {
            let weight = keyed_weights.weights[index];
            let contributions = &keyed_weights.contributions[index];
            let is_fallback = keyed_weights.is_fallback[index];
            if weight > 0 || !contributions.is_empty() || is_fallback {
                let address = self.address_for_key(index)?;
                if weight > 0 {
                    window_weights.weights.insert(address.clone(), weight);
                }
                if !contributions.is_empty() {
                    let mut by_fallback = HashMap::with_capacity(contributions.len());
                    for (fallback_key, contribution) in contributions {
                        by_fallback.insert(self.address_for_key(*fallback_key)?, *contribution);
                    }
                    window_weights
                        .contributions
                        .insert(address.clone(), by_fallback);
                }
                if is_fallback {
                    window_weights.fallbacks.insert(address);
                }
            }
        }
        Ok(window_weights)
    }

    /// The address of the script interned at `key`, on the window's network.
    fn address_for_key(&self, key: usize) -> Result<Address, WindowError> {
        let script = self
            .script_keys
            .value_for(key)
            .ok_or_else(|| WindowError::ReadFailure(format!("no script for key {key}").into()))?;
        Address::from_script(script, self.network).map_err(|error| {
            WindowError::ReadFailure(
                format!(
                    "window script {} has no address: {error}",
                    script.to_hex_string()
                )
                .into(),
            )
        })
    }

    /// Update the cache from the chain store incrementally.
    ///
    /// Loads only newly confirmed headers since the last cached height,
    /// handles reorgs by removing only the divergent entries and loading
    /// the new fork, and evicts entries beyond `cache_capacity`.
    ///
    /// Returns Ok(true) if the cache was updated, Ok(false) if no changes.
    pub fn update(
        &mut self,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<bool, Box<dyn Error + Send + Sync>> {
        let tip_blockhash = chain_store_handle.get_chain_tip()?;

        if self.cached_tip_blockhash == Some(tip_blockhash) {
            return Ok(false);
        }

        let tip_metadata = chain_store_handle.get_block_metadata(&tip_blockhash)?;
        let Some(tip_height) = tip_metadata.expected_height else {
            return Ok(false);
        };

        if let Some(cached_height) = self.cached_top_height {
            let is_simple_extension =
                self.is_simple_extension(cached_height, tip_height, chain_store_handle)?;

            if is_simple_extension {
                self.load_range(chain_store_handle, cached_height + 1, tip_height)?;
            } else {
                self.handle_reorg(chain_store_handle, tip_height)?;
            }
        } else {
            // no cached top height, first load
            let estimated_min_height = tip_height.saturating_sub(self.cache_capacity() as u32);
            self.load_range(chain_store_handle, estimated_min_height, tip_height)?;
        }

        self.slide();
        self.evict_overflow();
        self.cached_tip_blockhash = Some(tip_blockhash);
        self.cached_top_height = Some(tip_height);

        Ok(true)
    }

    /// Check whether the new tip is a simple extension of the cached chain.
    ///
    /// Returns true when the tip is higher than the cached height and the
    /// confirmed blockhash at the cached height still matches the front
    /// entry in the cache.
    fn is_simple_extension(
        &self,
        cached_height: u32,
        tip_height: u32,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<bool, Box<dyn Error + Send + Sync>> {
        if tip_height <= cached_height {
            return Ok(false);
        }

        let confirmed_at_cached = chain_store_handle.get_confirmed_at_height(cached_height)?;
        match self.confirmed_entries.front() {
            Some(entry) if entry.blockhash == confirmed_at_cached => Ok(true),
            _ => Ok(false),
        }
    }

    /// Handle a reorg by finding the fork point and doing targeted removal
    /// and reload. Falls back to full invalidation for deep reorgs.
    fn handle_reorg(
        &mut self,
        chain_store_handle: &ChainStoreHandle,
        tip_height: u32,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        match self.find_fork_height(chain_store_handle)? {
            Some(fork_height) => {
                debug!("Reorg detected in PPLNS window, rolling back to fork height {fork_height}");
                self.rewind(fork_height);
                self.cached_top_height = Some(fork_height);
                self.load_range(chain_store_handle, fork_height + 1, tip_height)?;
            }
            None => {
                debug!("Deep reorg detected in PPLNS window, full cache invalidation");
                self.invalidate();
                let estimated_min_height = tip_height.saturating_sub(self.cache_capacity() as u32);
                self.load_range(chain_store_handle, estimated_min_height, tip_height)?;
            }
        }
        Ok(())
    }

    /// Clear all cached state, forcing a full reload on next update.
    fn invalidate(&mut self) {
        self.aggregate = Aggregate::default();
        self.last_sweep_size = 0;
        self.entries_since_sweep = 0;
        self.confirmed_entries.clear();
        self.cached_tip_blockhash = None;
        self.cached_top_height = None;
    }

    /// Find the fork height by walking cached entries from newest to oldest.
    ///
    /// Checks at most MAX_REORG_SCAN_DEPTH entries to bound the cost of
    /// deep reorgs. Returns the height of the first cached entry whose
    /// blockhash still matches the confirmed chain (the fork point), or
    /// None if no match is found within the scan limit.
    fn find_fork_height(
        &self,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<Option<u32>, Box<dyn Error + Send + Sync>> {
        let scan_limit = MAX_REORG_SCAN_DEPTH.min(self.confirmed_entries.len());

        for index in 0..scan_limit {
            let entry = &self.confirmed_entries[index];
            let confirmed_hash = chain_store_handle.get_confirmed_at_height(entry.height);

            match confirmed_hash {
                Ok(hash) if hash == entry.blockhash => return Ok(Some(entry.height)),
                _ => {}
            }
        }

        Ok(None)
    }

    /// Remove all cached entries with height strictly above the fork height.
    ///
    /// Pops entries from the front of the deque (newest first) until the
    /// front entry's height equals the fork height.
    fn remove_entries_above_height(&mut self, fork_height: u32) {
        while let Some(front) = self.confirmed_entries.front() {
            if front.height <= fork_height {
                return;
            }
            self.confirmed_entries.pop_front();
        }
    }

    /// Load confirmed headers for a height range and add them to the cache.
    ///
    /// Fetches headers and their payee lists from the chain store, resolves
    /// uncle data and builds confirmed entries. New entries are prepended
    /// (newest at front). A share or uncle whose list is not stored is an
    /// error, never an empty list: a confirmed share's body, and its uncles',
    /// are stored before it is confirmed, and pruning stops below the window
    /// (`test_prune_target_is_below_every_list_the_window_reads`).
    fn load_range(
        &mut self,
        chain_store_handle: &ChainStoreHandle,
        from_height: u32,
        to_height: u32,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        // Bound transient allocations even during initial hostile-window sync.
        for start in (from_height..=to_height).step_by(1024) {
            if let Err(error) = self.load_chunk(
                chain_store_handle,
                start,
                to_height.min(start.saturating_add(1023)),
            ) {
                self.invalidate();
                return Err(error);
            }
        }
        Ok(())
    }

    fn load_chunk(
        &mut self,
        chain_store_handle: &ChainStoreHandle,
        from_height: u32,
        to_height: u32,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let confirmed_headers =
            chain_store_handle.get_confirmed_headers_in_range(from_height, to_height)?;

        if confirmed_headers.is_empty() {
            return Ok(());
        }

        let all_uncle_hashes = collect_unique_uncle_hashes(&confirmed_headers);
        let uncle_lookup_table =
            self.build_uncle_entry_lookup_table(chain_store_handle, &all_uncle_hashes)?;
        let blockhashes: Vec<BlockHash> = confirmed_headers
            .iter()
            .map(|result| result.blockhash)
            .collect();
        let payee_lists = chain_store_handle.get_payee_lists(&blockhashes)?;

        // Headers arrive newest-to-oldest. Reverse to oldest-first so
        // the newest entry ends up at position 0 in the deque after push_front.
        for (
            ConfirmedHeaderResult {
                height,
                blockhash,
                header,
            },
            payees,
        ) in confirmed_headers.into_iter().zip(payee_lists).rev()
        {
            let difficulty = header.get_difficulty(self.network);
            let uncle_entries = resolve_uncle_entries(&header.uncles, &uncle_lookup_table);
            let entry = self.build_confirmed_entry_with_root(
                blockhash,
                height,
                &header.miner_bitcoin_address.script_pubkey(),
                difficulty,
                header.coinbase_proof.payee_root,
                &payees,
                uncle_entries,
            );
            self.confirmed_entries.push_front(entry);
        }

        Ok(())
    }

    /// Total confirmed entries the cache loads and retains: the maturity depth
    /// and the window, plus a window/14 buffer of the window (see
    /// `PPLNS_WINDOW_BUFFER_DIVISOR`) so an anchor slightly behind the tip
    /// still has its full window available.
    ///
    /// The buffer is therefore the supported anchor depth: an anchor at most
    /// `max_window_shares / PPLNS_WINDOW_BUFFER_DIVISOR` entries behind the tip
    /// still has `maturity_skip + max_window_shares` entries cached below it,
    /// which is what `get_distribution_from_start_hash` needs to apply its
    /// count bound. A deeper anchor is reported as an error rather than
    /// silently truncated.
    fn cache_capacity(&self) -> usize {
        self.maturity_skip
            + self.max_window_shares
            + self.max_window_shares.div_ceil(PPLNS_WINDOW_BUFFER_DIVISOR)
    }

    /// Trim the oldest confirmed entries down to `cache_capacity`.
    ///
    /// This bounds memory only. It must not be what bounds a window query:
    /// the back of the deque moves as this node's tip advances, so a walk that
    /// stopped there would give different answers on different nodes. Query
    /// bounds live in `get_distribution_from_start_hash`, which counts from the
    /// anchor and refuses a result that ran into an evicted back.
    fn evict_overflow(&mut self) {
        while self.confirmed_entries.len() > self.cache_capacity() {
            self.confirmed_entries.pop_back();
        }
        // Amortize full scans. Basing this on occupied slots also accounts
        // for keys interned by side branches and reuse after eviction.
        let live = self.script_keys.occupied();
        self.entries_since_sweep += 1;
        if self.confirmed_entries.len() <= 1024
            || self.entries_since_sweep >= 1024
            || (self.confirmed_entries.len() >= self.cache_capacity()
                && live >= self.last_sweep_size + 65536)
        {
            self.entries_since_sweep = 0;
            self.prune_unreferenced_keys();
            self.last_sweep_size = self.script_keys.occupied();
        }
    }

    /// Build a ConfirmedEntry, resolving the fallback script to its internal
    /// key and the payee list, read for the `payee_root` the share's header
    /// commits, to the shared copy in `SharedPayeeLists`.
    #[allow(clippy::too_many_arguments)] // one parameter per entry field, plus the list's root
    fn build_confirmed_entry_with_root(
        &mut self,
        blockhash: BlockHash,
        height: u32,
        fallback: &Script,
        difficulty: u128,
        payee_root: PayeeRoot,
        payees: &[Payee],
        uncle_entries: Vec<UncleEntry>,
    ) -> ConfirmedEntry {
        let internal_key = self.script_keys.key_for(fallback);
        let payees = self
            .shared_lists
            .list_for(payee_root, payees, &mut self.script_keys);

        ConfirmedEntry {
            blockhash,
            height,
            difficulty,
            payees,
            uncle_entries,
            internal_key,
        }
    }

    /// Build an UncleEntry, resolving the fallback script to its internal
    /// key and the payee list, read for the `payee_root` the uncle's header
    /// commits, to the shared copy in `SharedPayeeLists`.
    fn build_uncle_entry_with_root(
        &mut self,
        fallback: &Script,
        difficulty: u128,
        payee_root: PayeeRoot,
        payees: &[Payee],
    ) -> UncleEntry {
        let internal_key = self.script_keys.key_for(fallback);
        let payees = self
            .shared_lists
            .list_for(payee_root, payees, &mut self.script_keys);
        UncleEntry {
            internal_key,
            difficulty,
            payees,
        }
    }

    /// Build uncle entries and return a hashmap of uncle block hash
    /// -> uncle entry.
    /// The uncle headers are queried in a batch header query, and the
    /// payee lists of those found in a batch list query.
    fn build_uncle_entry_lookup_table(
        &mut self,
        chain_store_handle: &ChainStoreHandle,
        uncle_hashes: &[BlockHash],
    ) -> Result<HashMap<BlockHash, UncleEntry>, Box<dyn Error + Send + Sync>> {
        if uncle_hashes.is_empty() {
            return Ok(HashMap::new());
        }

        let uncle_headers = chain_store_handle.get_share_headers(uncle_hashes)?;
        if uncle_headers.len() != uncle_hashes.len() {
            return Err("Missing uncle header in payout window".into());
        }
        let found_hashes: Vec<BlockHash> = uncle_headers
            .iter()
            .map(|(blockhash, _)| *blockhash)
            .collect();
        let payee_lists = chain_store_handle.get_payee_lists(&found_hashes)?;

        let mut uncle_lookup = HashMap::with_capacity(uncle_headers.len());
        for ((blockhash, header), payees) in uncle_headers.into_iter().zip(payee_lists) {
            let difficulty = header.get_difficulty(self.network);
            let uncle_entry = self.build_uncle_entry_with_root(
                &header.miner_bitcoin_address.script_pubkey(),
                difficulty,
                header.coinbase_proof.payee_root,
                &payees,
            );
            uncle_lookup.insert(blockhash, uncle_entry);
        }
        Ok(uncle_lookup)
    }
}

/// Collect unique uncle blockhashes from confirmed headers for batch fetching.
fn collect_unique_uncle_hashes(confirmed_headers: &[ConfirmedHeaderResult]) -> Vec<BlockHash> {
    let mut seen_uncles: HashSet<BlockHash> = HashSet::new();
    let mut all_uncle_hashes = Vec::with_capacity(confirmed_headers.len());

    for result in confirmed_headers {
        let header = &result.header;
        for uncle_hash in &header.uncles {
            if seen_uncles.insert(*uncle_hash) {
                all_uncle_hashes.push(*uncle_hash);
            }
        }
    }

    all_uncle_hashes
}

/// Mark the scripts on a cached list as referenced, unless `walked_lists`
/// shows the list, which entries share, was walked already. An empty list
/// names no scripts.
fn mark_payee_keys(
    list: &[PayeeEntry],
    walked_lists: &mut HashSet<*const PayeeEntry>,
    referenced: &mut [bool],
) {
    if !list.is_empty() && walked_lists.insert(list.as_ptr()) {
        for payee in list {
            referenced[usize::from(payee.internal_key)] = true;
        }
    }
}

/// Resolve uncle hashes into UncleEntry values using a pre-built lookup table.
fn resolve_uncle_entries(
    uncle_hashes: &[BlockHash],
    uncle_lookup: &HashMap<BlockHash, UncleEntry>,
) -> Vec<UncleEntry> {
    let mut entries = Vec::with_capacity(uncle_hashes.len());
    for uncle_hash in uncle_hashes {
        if let Some(uncle_entry) = uncle_lookup.get(uncle_hash) {
            entries.push(uncle_entry.clone());
        } else {
            tracing::warn!("Uncle header not found for {uncle_hash}, skipping");
        }
    }
    entries
}

#[cfg(any(test, feature = "test-utils"))]
impl PplnsWindow {
    /// Insert a full hostile share and its uncles using the production
    /// interner. The lab drives maturity, expiry and the same cache as IPC.
    pub fn push_hostile(
        &mut self,
        hash: BlockHash,
        height: u32,
        fallback: &Script,
        lists: &[(PayeeRoot, Vec<Payee>)],
    ) {
        let uncles = lists[1..]
            .iter()
            .map(|(root, list)| self.build_uncle_entry_with_root(fallback, 1024, *root, list))
            .collect();
        let entry = self.build_confirmed_entry_with_root(
            hash,
            height,
            fallback,
            1024,
            lists[0].0,
            &lists[0].1,
            uncles,
        );
        self.confirmed_entries.push_front(entry);
        self.slide();
        self.evict_overflow();
    }

    /// Exercise the production shallow reorg removal before replacing entries.
    pub fn rollback_for_benchmark(&mut self, height: u32) {
        self.rewind(height);
        self.slide();
    }

    /// Time the same cache and snapshot path used for validation.
    pub fn measure_distribution(
        window: &std::sync::RwLock<Self>,
        store: &ChainStoreHandle,
        anchor: BlockHash,
        sats: u64,
    ) -> usize {
        cached_outputs(window, store, anchor, sats, false)
            .expect("gate payout")
            .len()
    }

    /// Populate the window cache directly for benchmarking.
    ///
    /// Accepts confirmed shares and uncles as tuples of primitives,
    /// bypassing the chain store. Confirmed shares should be ordered
    /// newest-to-oldest. Uncle data is provided as (miner_address_string, difficulty).
    /// `payee_list_for(index)` gives the share at `index` its payee list and
    /// the root its header would commit; uncles carry no lists.
    #[allow(clippy::type_complexity)] // benchmark-only shim: tuples mirror the store rows verbatim
    pub fn populate_for_benchmark(
        &mut self,
        confirmed_shares: Vec<(BlockHash, String, u128, Vec<(String, u128)>)>,
        mut payee_list_for: impl FnMut(usize) -> (PayeeRoot, Vec<Payee>),
    ) {
        self.invalidate();
        self.confirmed_entries.reserve(confirmed_shares.len());

        let empty_list_root = crate::shares::payee::payee_root(&[]);
        let total_count = confirmed_shares.len() as u32;
        for (index, (blockhash, miner_address_string, difficulty, uncle_data)) in
            confirmed_shares.into_iter().enumerate()
        {
            let mut uncle_entries = Vec::with_capacity(uncle_data.len());
            for (uncle_miner_string, uncle_difficulty) in uncle_data {
                let uncle_miner = uncle_miner_string
                    .parse::<bitcoin::Address<_>>()
                    .unwrap()
                    .assume_checked();
                uncle_entries.push(self.build_uncle_entry_with_root(
                    &uncle_miner.script_pubkey(),
                    uncle_difficulty,
                    empty_list_root,
                    &[],
                ));
            }

            let miner_address = miner_address_string
                .parse::<bitcoin::Address<_>>()
                .unwrap()
                .assume_checked();
            let height = total_count - 1 - index as u32;
            let (payee_root, payees) = payee_list_for(index);
            let entry = self.build_confirmed_entry_with_root(
                blockhash,
                height,
                &miner_address.script_pubkey(),
                difficulty,
                payee_root,
                &payees,
                uncle_entries,
            );
            self.confirmed_entries.push_back(entry);
        }

        if let Some(entry) = self.confirmed_entries.front() {
            self.cached_tip_blockhash = Some(entry.blockhash);
        }
        self.cached_top_height = Some(total_count.saturating_sub(1));
        eprintln!("  populated {} in window", self.confirmed_entries.len());
    }

    /// Expose the stale-key sweep for benchmarking. In production this runs
    /// only as an internal step of `update` after eviction.
    pub fn prune_unreferenced_keys_for_benchmark(&mut self) {
        self.prune_unreferenced_keys();
    }
}

/// Entries built from a list alone, with no header to give its root: the
/// list is read for its own root.
#[cfg(test)]
impl PplnsWindow {
    /// Add one confirmed share to a test cache, oldest first.
    pub(crate) fn push_test_share(
        &mut self,
        hash: BlockHash,
        height: u32,
        fallback: &Address,
        difficulty: u128,
        payees: &[Payee],
    ) {
        let entry = self.build_confirmed_entry(
            hash,
            height,
            &fallback.script_pubkey(),
            difficulty,
            payees,
            Vec::new(),
        );
        self.confirmed_entries.push_front(entry);
        self.slide();
    }

    fn build_confirmed_entry(
        &mut self,
        blockhash: BlockHash,
        height: u32,
        fallback: &Script,
        difficulty: u128,
        payees: &[Payee],
        uncle_entries: Vec<UncleEntry>,
    ) -> ConfirmedEntry {
        self.build_confirmed_entry_with_root(
            blockhash,
            height,
            fallback,
            difficulty,
            crate::shares::payee::payee_root(payees),
            payees,
            uncle_entries,
        )
    }

    fn build_uncle_entry(
        &mut self,
        fallback: &Script,
        difficulty: u128,
        payees: &[Payee],
    ) -> UncleEntry {
        self.build_uncle_entry_with_root(
            fallback,
            difficulty,
            crate::shares::payee::payee_root(payees),
            payees,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounting::payout::payout_distribution::{
        append_proportional_distribution, append_window_distribution, include_address_and_cut,
    };
    use crate::shares::chain::chain_store_handle::MockChainStoreHandle;
    use crate::shares::payee::{PARTS_PER_SHARE, PayeeLimits};
    use crate::shares::share_block::ShareHeader;
    use crate::store::block_tx_metadata::{BlockMetadata, ChainMembership, Status};
    #[cfg(feature = "sim")]
    use crate::store::prune_blocks::prune_height_for_tip;
    use crate::test_utils::{
        PUBKEY_2G, PUBKEY_3G, PUBKEY_4G, PUBKEY_5G, PUBKEY_G, build_test_header,
        build_test_header_with_uncles,
    };
    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, ScriptBuf, Work};
    use serde::Deserialize;

    /// Network used for test difficulty calculations.
    const TEST_NETWORK: bitcoin::Network = bitcoin::Network::Signet;

    #[test]
    fn candidate_walk_stops_at_full_payout_depth() {
        let window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 1, 1);
        let first = build_test_header(&BlockHash::all_zeros().to_string(), PUBKEY_G, 2);
        let last = build_test_header(&first.block_hash().to_string(), PUBKEY_2G, 2);
        let anchor = last.block_hash();
        let mut store = MockChainStoreHandle::new();
        store
            .expect_get_share_header()
            .times(2)
            .returning(move |hash| {
                if *hash == anchor {
                    Ok(last.clone())
                } else {
                    assert_eq!(*hash, first.block_hash());
                    Ok(first.clone())
                }
            });
        let (headers, index) = window.collect_candidate_headers(anchor, &store).unwrap();
        assert_eq!(headers.len(), 2);
        assert_eq!(index, window.confirmed_entries.len());
    }

    /// Create a ConfirmedEntry from a ShareHeader with no uncles and no
    /// payee list.
    fn entry_from_header(
        window: &mut PplnsWindow,
        header: &ShareHeader,
        height: u32,
    ) -> ConfirmedEntry {
        window.build_confirmed_entry(
            header.block_hash(),
            height,
            &header.miner_bitcoin_address.script_pubkey(),
            header.get_difficulty(TEST_NETWORK),
            &[],
            Vec::new(),
        )
    }

    /// Create a ConfirmedEntry from a ShareHeader with resolved uncle entries.
    fn entry_from_header_with_uncles(
        window: &mut PplnsWindow,
        header: &ShareHeader,
        height: u32,
        uncle_entries: Vec<UncleEntry>,
    ) -> ConfirmedEntry {
        window.build_confirmed_entry(
            header.block_hash(),
            height,
            &header.miner_bitcoin_address.script_pubkey(),
            header.get_difficulty(TEST_NETWORK),
            &[],
            uncle_entries,
        )
    }

    /// Create an UncleEntry from a ShareHeader for test setup.
    fn uncle_entry_from_header(window: &mut PplnsWindow, header: &ShareHeader) -> UncleEntry {
        window.build_uncle_entry(
            &header.miner_bitcoin_address.script_pubkey(),
            header.get_difficulty(TEST_NETWORK),
            &[],
        )
    }

    /// Create a BlockMetadata with the given height and Confirmed status.
    fn metadata_at_height(height: u32) -> BlockMetadata {
        BlockMetadata {
            expected_height: Some(height),
            chain_work: Work::from_le_bytes([0u8; 32]),
            status: Status::BlockValid,
            chain: ChainMembership::Confirmed,
        }
    }

    /// Create a BlockMetadata with no height (empty chain).
    fn metadata_no_height() -> BlockMetadata {
        BlockMetadata {
            expected_height: None,
            chain_work: Work::from_le_bytes([0u8; 32]),
            status: Status::BlockValid,
            chain: ChainMembership::Confirmed,
        }
    }

    /// Build a chain of headers for testing.
    /// Returns (headers_vec, tip_hash) where headers_vec is newest-to-oldest
    /// with heights assigned starting from 0.
    fn build_test_chain(
        count: usize,
        miner_pubkeys: &[&str],
    ) -> (Vec<ConfirmedHeaderResult>, BlockHash) {
        let genesis_hash = BlockHash::all_zeros();
        let mut headers = Vec::with_capacity(count);
        let mut prev_hash = genesis_hash.to_string();

        for index in 0..count {
            let pubkey = miner_pubkeys[index % miner_pubkeys.len()];
            let header = build_test_header(&prev_hash, pubkey, 2);
            let blockhash = header.block_hash();
            prev_hash = blockhash.to_string();
            headers.push(ConfirmedHeaderResult {
                height: index as u32,
                blockhash,
                header,
            });
        }

        let tip_hash = headers.last().unwrap().blockhash;
        // Reverse to newest-to-oldest
        headers.reverse();
        (headers, tip_hash)
    }

    #[cfg(feature = "sim")]
    #[test]
    fn cold_sync_beyond_prune_depth_loads_first_full_payout_then_catches_up() {
        let tip = PRUNE_DEPTH as u32 + 17;
        let floor = prune_height_for_tip(tip);
        let parent = tip - PAYOUT_DEPTH as u32 - u32::from(MAX_UNCLES_DEPTH);
        let (headers, tip_hash) = build_test_chain(tip as usize + 1, &[PUBKEY_G, PUBKEY_2G]);
        let parent_hash = headers[(tip - parent) as usize].blockhash;
        let mut store = MockChainStoreHandle::default();
        store
            .expect_get_chain_tip()
            .once()
            .return_const(Ok(parent_hash));
        store
            .expect_get_chain_tip()
            .once()
            .return_const(Ok(tip_hash));
        store.expect_get_block_metadata().returning(move |hash| {
            Ok(metadata_at_height(if *hash == parent_hash {
                parent
            } else {
                tip
            }))
        });
        store
            .expect_get_confirmed_at_height()
            .once()
            .return_const(Ok(parent_hash));
        store
            .expect_get_confirmed_headers_in_range()
            .times(2)
            .returning(move |start, end| {
                assert!(start >= floor + u32::from(MAX_UNCLES_DEPTH));
                Ok(headers[(tip - end) as usize..=(tip - start) as usize].to_vec())
            });
        store
            .expect_get_payee_lists()
            .times(2)
            .returning(|hashes| Ok(vec![Vec::new(); hashes.len()]));
        let mut window = PplnsWindow::new(TEST_NETWORK);
        assert!(window.update(&store).unwrap());
        assert!(
            window
                .snapshot(parent_hash, &store)
                .unwrap()
                .fold(100_000, PayeeLimits::for_network(TEST_NETWORK))
                .is_ok()
        );
        assert!(window.update(&store).unwrap());
        assert_eq!(window.cached_tip_blockhash, Some(tip_hash));
        assert!(window.snapshot(tip_hash, &store).is_ok());
    }

    #[test]
    fn test_initial_full_load() {
        let (headers, tip_hash) = build_test_chain(5, &[PUBKEY_G, PUBKEY_2G]);

        let mut mock = MockChainStoreHandle::default();
        let headers_clone = headers.clone();
        mock.expect_get_chain_tip().returning(move || Ok(tip_hash));
        mock.expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(4)));
        mock.expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers_clone.clone()));
        mock.expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock.expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let mut window = PplnsWindow::new(TEST_NETWORK);
        let updated = window.update(&mock).unwrap();

        assert!(updated);
        assert!(!window.is_empty());
        assert_eq!(window.confirmed_entries.len(), 5);
        assert_eq!(window.cached_tip_blockhash, Some(tip_hash));
        assert_eq!(window.cached_top_height, Some(4));
    }

    #[test]
    fn test_incremental_load_new_shares() {
        let (all_headers, _) = build_test_chain(7, &[PUBKEY_G, PUBKEY_2G]);
        // Initial chain: headers at heights 0-4 (indices 2..7 in all_headers reversed)
        let initial_headers: Vec<ConfirmedHeaderResult> = all_headers[2..].to_vec();
        let initial_tip_hash = initial_headers[0].blockhash;

        // Set up initial load
        let mut mock = MockChainStoreHandle::default();
        let initial_headers_clone = initial_headers.clone();
        mock.expect_get_chain_tip()
            .returning(move || Ok(initial_tip_hash));
        mock.expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(4)));
        mock.expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(initial_headers_clone.clone()));
        mock.expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock.expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let mut window = PplnsWindow::new(TEST_NETWORK);
        window.update(&mock).unwrap();
        assert_eq!(window.confirmed_entries.len(), 5);

        // Now extend to height 6
        let new_tip_hash = all_headers[0].blockhash;
        let new_headers: Vec<ConfirmedHeaderResult> = all_headers[0..2].to_vec();
        let older_confirmed_tip_header = initial_headers[0].blockhash;

        let mut mock2 = MockChainStoreHandle::default();
        mock2
            .expect_get_chain_tip()
            .returning(move || Ok(new_tip_hash));
        mock2
            .expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(6)));
        mock2
            .expect_get_confirmed_at_height()
            .returning(move |_| Ok(older_confirmed_tip_header));
        mock2
            .expect_get_confirmed_headers_in_range()
            .withf(|from, to| *from == 5 && *to == 6)
            .returning(move |_, _| Ok(new_headers.clone()));
        mock2
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock2
            .expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let updated = window.update(&mock2).unwrap();
        assert!(updated);
        assert_eq!(window.confirmed_entries.len(), 7);
        assert_eq!(window.cached_top_height, Some(6));
    }

    #[test]
    fn test_incremental_load_preserves_newest_first_ordering() {
        // Build a chain of 9 headers (heights 0..8), load in three batches
        // and verify the deque stays in newest-to-oldest order throughout.
        let (all_headers, _) = build_test_chain(9, &[PUBKEY_G, PUBKEY_2G, PUBKEY_3G]);

        // Batch 1: heights 0-2 (indices 6..9 in newest-to-oldest all_headers)
        let batch1: Vec<ConfirmedHeaderResult> = all_headers[6..].to_vec();
        let tip1 = batch1[0].blockhash;

        let mut mock1 = MockChainStoreHandle::default();
        let batch1_clone = batch1.clone();
        mock1.expect_get_chain_tip().returning(move || Ok(tip1));
        mock1
            .expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(2)));
        mock1
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(batch1_clone.clone()));
        mock1
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock1
            .expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let mut window = PplnsWindow::new(TEST_NETWORK);
        window.update(&mock1).unwrap();
        assert_eq!(window.confirmed_entries.len(), 3);
        // Deque should be [height2, height1, height0]
        assert_eq!(
            window.confirmed_entries[0].blockhash,
            all_headers[6].blockhash
        );
        assert_eq!(
            window.confirmed_entries[1].blockhash,
            all_headers[7].blockhash
        );
        assert_eq!(
            window.confirmed_entries[2].blockhash,
            all_headers[8].blockhash
        );

        // Batch 2: heights 3-5 (indices 3..6)
        let batch2: Vec<ConfirmedHeaderResult> = all_headers[3..6].to_vec();
        let tip2 = batch2[0].blockhash;
        let confirmed_at_2 = batch1[0].blockhash;

        let mut mock2 = MockChainStoreHandle::default();
        let batch2_clone = batch2.clone();
        mock2.expect_get_chain_tip().returning(move || Ok(tip2));
        mock2
            .expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(5)));
        mock2
            .expect_get_confirmed_at_height()
            .returning(move |_| Ok(confirmed_at_2));
        mock2
            .expect_get_confirmed_headers_in_range()
            .withf(|from, to| *from == 3 && *to == 5)
            .returning(move |_, _| Ok(batch2_clone.clone()));
        mock2
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock2
            .expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        window.update(&mock2).unwrap();
        assert_eq!(window.confirmed_entries.len(), 6);
        // Deque should be [height5, height4, height3, height2, height1, height0]
        assert_eq!(
            window.confirmed_entries[0].blockhash,
            all_headers[3].blockhash
        );
        assert_eq!(
            window.confirmed_entries[1].blockhash,
            all_headers[4].blockhash
        );
        assert_eq!(
            window.confirmed_entries[2].blockhash,
            all_headers[5].blockhash
        );
        assert_eq!(
            window.confirmed_entries[3].blockhash,
            all_headers[6].blockhash
        );
        assert_eq!(
            window.confirmed_entries[4].blockhash,
            all_headers[7].blockhash
        );
        assert_eq!(
            window.confirmed_entries[5].blockhash,
            all_headers[8].blockhash
        );

        // Batch 3: heights 6-8 (indices 0..3)
        let batch3: Vec<ConfirmedHeaderResult> = all_headers[0..3].to_vec();
        let tip3 = batch3[0].blockhash;
        let confirmed_at_5 = batch2[0].blockhash;

        let mut mock3 = MockChainStoreHandle::default();
        let batch3_clone = batch3.clone();
        mock3.expect_get_chain_tip().returning(move || Ok(tip3));
        mock3
            .expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(8)));
        mock3
            .expect_get_confirmed_at_height()
            .returning(move |_| Ok(confirmed_at_5));
        mock3
            .expect_get_confirmed_headers_in_range()
            .withf(|from, to| *from == 6 && *to == 8)
            .returning(move |_, _| Ok(batch3_clone.clone()));
        mock3
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock3
            .expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        window.update(&mock3).unwrap();
        assert_eq!(window.confirmed_entries.len(), 9);
        // Full deque: [height8, height7, ..., height0] -- strict newest-to-oldest
        for (index, entry) in window.confirmed_entries.iter().enumerate() {
            assert_eq!(
                entry.blockhash, all_headers[index].blockhash,
                "entry at position {index} has wrong blockhash"
            );
        }
    }

    #[test]
    fn test_no_update_when_tip_unchanged() {
        let (headers, tip_hash) = build_test_chain(3, &[PUBKEY_G]);

        let mut mock = MockChainStoreHandle::default();
        let headers_clone = headers.clone();
        mock.expect_get_chain_tip().returning(move || Ok(tip_hash));
        mock.expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(2)));
        mock.expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers_clone.clone()));
        mock.expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock.expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let mut window = PplnsWindow::new(TEST_NETWORK);
        window.update(&mock).unwrap();

        // Second update with same tip
        let mut mock2 = MockChainStoreHandle::default();
        mock2.expect_get_chain_tip().returning(move || Ok(tip_hash));

        let updated = window.update(&mock2).unwrap();
        assert!(!updated);
    }

    #[test]
    fn test_reorg_invalidates_and_reloads() {
        let (headers_a, tip_a) = build_test_chain(5, &[PUBKEY_G]);

        // Initial load of chain A
        let mut mock = MockChainStoreHandle::default();
        let headers_a_clone = headers_a.clone();
        mock.expect_get_chain_tip().returning(move || Ok(tip_a));
        mock.expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(4)));
        mock.expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers_a_clone.clone()));
        mock.expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock.expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let mut window = PplnsWindow::new(TEST_NETWORK);
        window.update(&mock).unwrap();
        assert_eq!(window.confirmed_entries.len(), 5);

        // Reorg: different chain B at same heights
        let (headers_b, tip_b) = build_test_chain(5, &[PUBKEY_2G]);
        let different_hash_at_4 = headers_b[0].blockhash;

        let mut mock2 = MockChainStoreHandle::default();
        let headers_b_clone = headers_b.clone();
        mock2.expect_get_chain_tip().returning(move || Ok(tip_b));
        mock2
            .expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(4)));
        mock2
            .expect_get_confirmed_at_height()
            .returning(move |_| Ok(different_hash_at_4));
        mock2
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers_b_clone.clone()));
        mock2
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock2
            .expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let updated = window.update(&mock2).unwrap();
        assert!(updated);
        assert_eq!(window.confirmed_entries.len(), 5);
        assert_eq!(window.cached_tip_blockhash, Some(tip_b));
    }

    #[test]
    fn test_count_based_eviction() {
        let genesis_hash = BlockHash::all_zeros();
        let header_a = build_test_header(&genesis_hash.to_string(), PUBKEY_G, 2);
        let header_b = build_test_header(&header_a.block_hash().to_string(), PUBKEY_2G, 2);
        let header_c = build_test_header(&header_b.block_hash().to_string(), PUBKEY_3G, 2);

        let mut window = PplnsWindow::new(TEST_NETWORK);
        // Newest at front: c, b, a
        let entry_c = entry_from_header(&mut window, &header_c, 2);
        let entry_b = entry_from_header(&mut window, &header_b, 1);
        let entry_a = entry_from_header(&mut window, &header_a, 0);
        window.confirmed_entries.push_back(entry_c);
        window.confirmed_entries.push_back(entry_b);
        window.confirmed_entries.push_back(entry_a);

        // With 3 entries and PPLNS_WINDOW_SHARES >> 3, no eviction occurs
        window.evict_overflow();
        assert_eq!(window.confirmed_entries.len(), 3);
    }

    #[test]
    fn test_count_based_eviction_truncates_oldest() {
        let genesis_hash = BlockHash::all_zeros();
        let header_a = build_test_header(&genesis_hash.to_string(), PUBKEY_G, 2);
        let hash_a = header_a.block_hash();
        let header_b = build_test_header(&header_a.block_hash().to_string(), PUBKEY_2G, 2);
        let hash_b = header_b.block_hash();

        // Injected small window cap so eviction runs without a 120,960-entry
        // fixture. Eviction retains cache_capacity() = cap + window/14 buffer.
        const CAP: usize = 200;
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 0, CAP);
        let capacity = window.cache_capacity();

        // Newest-to-oldest at the front: header_b, header_a, then padding.
        let entry_b = entry_from_header(&mut window, &header_b, 1);
        window.confirmed_entries.push_back(entry_b);
        let entry_a = entry_from_header(&mut window, &header_a, 0);
        window.confirmed_entries.push_back(entry_a);

        // Pad so the total exceeds the retained capacity (window cap + buffer).
        let padding_script = header_a.miner_bitcoin_address.script_pubkey();
        for index in 0..capacity {
            let entry = window.build_confirmed_entry(
                BlockHash::all_zeros(),
                index as u32 + 2,
                &padding_script,
                1u128,
                &[],
                Vec::new(),
            );
            window.confirmed_entries.push_back(entry);
        }

        assert_eq!(window.confirmed_entries.len(), capacity + 2);

        window.evict_overflow();

        // Truncated to the retained capacity, dropping the 2 oldest from the back.
        assert_eq!(window.confirmed_entries.len(), capacity);
        // The newest entries (header_b, header_a) at front should still be present.
        assert_eq!(window.confirmed_entries[0].blockhash, hash_b);
        assert_eq!(window.confirmed_entries[1].blockhash, hash_a);
    }

    #[test]
    fn test_distribution_from_tip_includes_all_entries() {
        let genesis_hash = BlockHash::all_zeros();
        let header1 = build_test_header(&genesis_hash.to_string(), PUBKEY_G, 2);
        let header2 = build_test_header(&header1.block_hash().to_string(), PUBKEY_2G, 2);
        let difficulty1 = header1.get_difficulty(TEST_NETWORK);
        let difficulty2 = header2.get_difficulty(TEST_NETWORK);

        let mut window = PplnsWindow::new(TEST_NETWORK);
        let entry2 = entry_from_header(&mut window, &header2, 1);
        let entry1 = entry_from_header(&mut window, &header1, 0);
        window.confirmed_entries.push_back(entry2);
        window.confirmed_entries.push_back(entry1);

        // Anchoring on the tip (header2 at the front) walks the whole window.
        let result = window
            .get_distribution_from_start_hash(
                header2.block_hash(),
                &MockChainStoreHandle::default(),
            )
            .expect("tip should be in window")
            .weights;

        assert_eq!(result.len(), 2);
        assert_eq!(
            result[&header1.miner_bitcoin_address],
            difficulty1 * DIFFICULTY_SCALE
        );
        assert_eq!(
            result[&header2.miner_bitcoin_address],
            difficulty2 * DIFFICULTY_SCALE
        );
    }

    #[test]
    fn test_get_distribution_with_start_hash() {
        let genesis_hash = BlockHash::all_zeros();
        let header1 = build_test_header(&genesis_hash.to_string(), PUBKEY_G, 2);
        let header2 = build_test_header(&header1.block_hash().to_string(), PUBKEY_2G, 2);
        let header3 = build_test_header(&header2.block_hash().to_string(), PUBKEY_3G, 2);
        let difficulty1 = header1.get_difficulty(TEST_NETWORK);
        let difficulty2 = header2.get_difficulty(TEST_NETWORK);

        // Entries are newest-to-oldest: header3 (index 0), header2 (index 1), header1 (index 2)
        let mut window = PplnsWindow::new(TEST_NETWORK);
        let entry3 = entry_from_header(&mut window, &header3, 2);
        let entry2 = entry_from_header(&mut window, &header2, 1);
        let entry1 = entry_from_header(&mut window, &header1, 0);
        window.confirmed_entries.push_back(entry3);
        window.confirmed_entries.push_back(entry2);
        window.confirmed_entries.push_back(entry1);

        // Starting from header2 should skip header3, include header2 and header1
        let result = window
            .get_distribution_from_start_hash(
                header2.block_hash(),
                &MockChainStoreHandle::default(),
            )
            .expect("header2 should be in window")
            .weights;
        assert_eq!(result.len(), 2);
        assert_eq!(
            result[&header2.miner_bitcoin_address],
            difficulty2 * DIFFICULTY_SCALE
        );
        assert_eq!(
            result[&header1.miner_bitcoin_address],
            difficulty1 * DIFFICULTY_SCALE
        );
        assert!(!result.contains_key(&header3.miner_bitcoin_address));

        // Starting from the oldest entry should only include that entry
        let result = window
            .get_distribution_from_start_hash(
                header1.block_hash(),
                &MockChainStoreHandle::default(),
            )
            .expect("header1 should be in window")
            .weights;
        assert_eq!(result.len(), 1);
        assert_eq!(
            result[&header1.miner_bitcoin_address],
            difficulty1 * DIFFICULTY_SCALE
        );
    }

    #[test]
    fn test_get_distribution_with_unknown_start_hash_returns_error() {
        let genesis_hash = BlockHash::all_zeros();
        let header1 = build_test_header(&genesis_hash.to_string(), PUBKEY_G, 2);
        let header2 = build_test_header(&header1.block_hash().to_string(), PUBKEY_2G, 2);

        let mut window = PplnsWindow::new(TEST_NETWORK);
        let entry2 = entry_from_header(&mut window, &header2, 1);
        let entry1 = entry_from_header(&mut window, &header1, 0);
        window.confirmed_entries.push_back(entry2);
        window.confirmed_entries.push_back(entry1);

        // A hash not in the window and not in the store cannot be resolved
        // to a confirmed ancestor, so the walk errors rather than silently
        // producing an empty distribution.
        let unknown_hash = build_test_header(&genesis_hash.to_string(), PUBKEY_3G, 3).block_hash();
        let mut mock_store = MockChainStoreHandle::default();
        mock_store.expect_get_share_header().returning(|_| {
            Err(crate::store::writer::StoreError::NotFound(
                "not found".into(),
            ))
        });
        let result = window.get_distribution_from_start_hash(unknown_hash, &mock_store);
        assert!(result.is_err());
    }

    #[test]
    fn test_uncle_weighting() {
        let genesis_hash = BlockHash::all_zeros();

        // Uncle header
        let uncle_header = build_test_header(&genesis_hash.to_string(), PUBKEY_3G, 2);
        let uncle_hash = uncle_header.block_hash();
        let uncle_difficulty = uncle_header.get_difficulty(TEST_NETWORK);

        // Nephew that references the uncle
        let nephew_header =
            build_test_header_with_uncles(&genesis_hash.to_string(), PUBKEY_G, 2, vec![uncle_hash]);
        let nephew_difficulty = nephew_header.get_difficulty(TEST_NETWORK);

        let mut window = PplnsWindow::new(TEST_NETWORK);
        let uncle_entry = uncle_entry_from_header(&mut window, &uncle_header);
        let nephew_entry =
            entry_from_header_with_uncles(&mut window, &nephew_header, 0, vec![uncle_entry]);
        window.confirmed_entries.push_back(nephew_entry);

        let result = window
            .get_distribution_from_start_hash(
                nephew_header.block_hash(),
                &MockChainStoreHandle::default(),
            )
            .expect("nephew should be in window")
            .weights;

        // Uncle gets UNCLE_SCALED_WEIGHT (9) times its difficulty
        let expected_uncle_weight = uncle_difficulty * UNCLE_SCALED_WEIGHT;
        assert_eq!(
            result[&uncle_header.miner_bitcoin_address],
            expected_uncle_weight
        );

        // Nephew gets base difficulty * DIFFICULTY_SCALE + uncle_difficulty * NEPHEW_SCALED_BONUS
        let expected_nephew_weight =
            nephew_difficulty * DIFFICULTY_SCALE + uncle_difficulty * NEPHEW_SCALED_BONUS;
        assert_eq!(
            result[&nephew_header.miner_bitcoin_address],
            expected_nephew_weight
        );
    }

    #[test]
    fn test_empty_chain() {
        let genesis_hash = BlockHash::all_zeros();

        let mut mock = MockChainStoreHandle::default();
        mock.expect_get_chain_tip()
            .returning(move || Ok(genesis_hash));
        mock.expect_get_block_metadata()
            .returning(move |_| Ok(metadata_no_height()));

        let mut window = PplnsWindow::new(TEST_NETWORK);
        let updated = window.update(&mock).unwrap();

        assert!(!updated);
        assert!(window.is_empty());
    }

    #[test]
    fn test_reorg_to_shorter_chain() {
        let (headers, tip_hash) = build_test_chain(5, &[PUBKEY_G]);

        // Initial load at height 4
        let mut mock = MockChainStoreHandle::default();
        let headers_clone = headers.clone();
        mock.expect_get_chain_tip().returning(move || Ok(tip_hash));
        mock.expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(4)));
        mock.expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers_clone.clone()));
        mock.expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock.expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let mut window = PplnsWindow::new(TEST_NETWORK);
        window.update(&mock).unwrap();
        assert_eq!(window.cached_top_height, Some(4));

        // Reorg to shorter chain at height 2
        let (short_headers, short_tip) = build_test_chain(3, &[PUBKEY_2G]);

        let mut mock2 = MockChainStoreHandle::default();
        let short_headers_clone = short_headers.clone();
        let short_headers_for_lookup = short_headers.clone();
        mock2
            .expect_get_chain_tip()
            .returning(move || Ok(short_tip));
        mock2
            .expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(2)));
        // find_fork_height queries confirmed_at_height for cached entries;
        // the short chain has different blockhashes, so return those (no match).
        // Heights above the short chain's tip return an error.
        mock2
            .expect_get_confirmed_at_height()
            .returning(move |height| {
                let max_height = short_headers_for_lookup.len() as u32 - 1;
                if height > max_height {
                    return Err(crate::store::writer::StoreError::NotFound(
                        "height not found".into(),
                    ));
                }
                let index = (max_height - height) as usize;
                Ok(short_headers_for_lookup[index].blockhash)
            });
        mock2
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(short_headers_clone.clone()));
        mock2
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock2
            .expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let updated = window.update(&mock2).unwrap();
        assert!(updated);
        assert_eq!(window.confirmed_entries.len(), 3);
        assert_eq!(window.cached_top_height, Some(2));
        assert_eq!(
            window.cached_tip_blockhash,
            Some(short_headers[0].blockhash)
        );
    }

    #[test]
    fn test_uncle_data_is_evicted_when_entry_is_evicted() {
        let genesis_hash = BlockHash::all_zeros();

        let uncle_header = build_test_header(&genesis_hash.to_string(), PUBKEY_3G, 2);
        let uncle_hash = uncle_header.block_hash();

        let nephew1 =
            build_test_header_with_uncles(&genesis_hash.to_string(), PUBKEY_G, 2, vec![uncle_hash]);

        let nephew2 = build_test_header_with_uncles(
            &nephew1.block_hash().to_string(),
            PUBKEY_2G,
            2,
            vec![uncle_hash],
        );

        let mut window = PplnsWindow::new(TEST_NETWORK);
        let uncle_entry_1 = uncle_entry_from_header(&mut window, &uncle_header);
        let entry_nephew1 =
            entry_from_header_with_uncles(&mut window, &nephew1, 1, vec![uncle_entry_1]);
        window.confirmed_entries.push_back(entry_nephew1);

        let uncle_entry_2 = uncle_entry_from_header(&mut window, &uncle_header);
        let entry_nephew2 =
            entry_from_header_with_uncles(&mut window, &nephew2, 0, vec![uncle_entry_2]);
        window.confirmed_entries.push_back(entry_nephew2);

        assert_eq!(window.confirmed_entries.len(), 2);
        assert_eq!(window.confirmed_entries[0].uncle_entries.len(), 1);
        assert_eq!(window.confirmed_entries[1].uncle_entries.len(), 1);

        // Truncate to keep only nephew1; nephew2's uncle data is dropped with it
        window.confirmed_entries.truncate(1);
        assert_eq!(window.confirmed_entries.len(), 1);
        assert_eq!(window.confirmed_entries[0].uncle_entries.len(), 1);

        // Clear everything
        window.confirmed_entries.clear();
        assert!(window.confirmed_entries.is_empty());
    }

    #[test]
    fn test_shallow_reorg_preserves_older_entries() {
        // Build a chain of 5 shares (heights 0-4), load into window.
        // Then reorg last 2 (heights 3-4) with different shares.
        // Heights 0-2 should be preserved, heights 3-4 replaced.
        let (headers_a, tip_a) = build_test_chain(5, &[PUBKEY_G]);

        // Initial load
        let mut mock = MockChainStoreHandle::default();
        let headers_a_clone = headers_a.clone();
        mock.expect_get_chain_tip().returning(move || Ok(tip_a));
        mock.expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(4)));
        mock.expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers_a_clone.clone()));
        mock.expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock.expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let mut window = PplnsWindow::new(TEST_NETWORK);
        window.update(&mock).unwrap();
        assert_eq!(window.confirmed_entries.len(), 5);

        // Save the blockhashes for heights 0-2 (they should survive the reorg)
        // In the deque, front=newest: [height4, height3, height2, height1, height0]
        let preserved_hash_2 = window.confirmed_entries[2].blockhash;
        let preserved_hash_1 = window.confirmed_entries[3].blockhash;
        let preserved_hash_0 = window.confirmed_entries[4].blockhash;

        // Build a new fork: 2 new shares at heights 3-4 with different miner
        let fork_parent_hash = headers_a[2].blockhash;
        let fork_header_3 = build_test_header(&fork_parent_hash.to_string(), PUBKEY_2G, 2);
        let fork_hash_3 = fork_header_3.block_hash();
        let fork_header_4 = build_test_header(&fork_hash_3.to_string(), PUBKEY_2G, 2);
        let fork_hash_4 = fork_header_4.block_hash();

        // New headers for the fork (newest-to-oldest)
        let new_fork_headers = vec![
            ConfirmedHeaderResult {
                height: 4,
                blockhash: fork_hash_4,
                header: fork_header_4,
            },
            ConfirmedHeaderResult {
                height: 3,
                blockhash: fork_hash_3,
                header: fork_header_3,
            },
        ];

        let mut mock2 = MockChainStoreHandle::default();
        let new_fork_clone = new_fork_headers.clone();
        mock2
            .expect_get_chain_tip()
            .returning(move || Ok(fork_hash_4));
        mock2
            .expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(4)));

        // is_simple_extension checks height 4 -- return the new (different) hash
        // find_fork_height walks entries: height 4 (no match), height 3 (no match),
        // height 2 (match!). Return the preserved hash at height 2.
        let preserved_2_copy = preserved_hash_2;
        mock2
            .expect_get_confirmed_at_height()
            .returning(move |height| match height {
                4 => Ok(fork_hash_4),
                3 => Ok(fork_hash_3),
                2 => Ok(preserved_2_copy),
                _ => Err(crate::store::writer::StoreError::NotFound(
                    "not needed".into(),
                )),
            });

        // load_range(3, 4) fetches the fork headers
        mock2
            .expect_get_confirmed_headers_in_range()
            .withf(|from, to| *from == 3 && *to == 4)
            .returning(move |_, _| Ok(new_fork_clone.clone()));
        mock2
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock2
            .expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let updated = window.update(&mock2).unwrap();
        assert!(updated);
        assert_eq!(window.confirmed_entries.len(), 5);

        // Verify heights 0-2 are preserved (at back of deque)
        assert_eq!(window.confirmed_entries[2].blockhash, preserved_hash_2);
        assert_eq!(window.confirmed_entries[3].blockhash, preserved_hash_1);
        assert_eq!(window.confirmed_entries[4].blockhash, preserved_hash_0);

        // Verify heights 3-4 are the new fork entries (at front of deque)
        assert_eq!(window.confirmed_entries[0].blockhash, fork_hash_4);
        assert_eq!(window.confirmed_entries[1].blockhash, fork_hash_3);
    }

    #[test]
    fn test_reorg_updates_distribution_correctly() {
        // After a shallow reorg, address_difficulty_map should reflect
        // only the surviving + new entries.
        let (headers_a, tip_a) = build_test_chain(3, &[PUBKEY_G]);

        // Initial load: 3 shares all by PUBKEY_G
        let mut mock = MockChainStoreHandle::default();
        let headers_a_clone = headers_a.clone();
        mock.expect_get_chain_tip().returning(move || Ok(tip_a));
        mock.expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(2)));
        mock.expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers_a_clone.clone()));
        mock.expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock.expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let mut window = PplnsWindow::new(TEST_NETWORK);
        window.update(&mock).unwrap();

        let difficulty = headers_a[0].header.get_difficulty(TEST_NETWORK);
        let miner_g = &headers_a[0].header.miner_bitcoin_address;

        // All 3 shares are by PUBKEY_G
        let dist = window
            .get_distribution_from_start_hash(tip_a, &MockChainStoreHandle::default())
            .expect("tip should be in window")
            .weights;
        assert_eq!(dist.len(), 1);
        assert_eq!(dist[miner_g], 3 * difficulty * DIFFICULTY_SCALE);

        // Reorg: replace height 2 with a share by PUBKEY_2G
        let preserved_hash_at_1 = headers_a[1].blockhash; // height 1

        let fork_header = build_test_header(&preserved_hash_at_1.to_string(), PUBKEY_2G, 2);
        let fork_hash = fork_header.block_hash();
        let fork_headers = vec![ConfirmedHeaderResult {
            height: 2,
            blockhash: fork_hash,
            header: fork_header.clone(),
        }];

        let mut mock2 = MockChainStoreHandle::default();
        let fork_headers_clone = fork_headers.clone();
        mock2
            .expect_get_chain_tip()
            .returning(move || Ok(fork_hash));
        mock2
            .expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(2)));

        let preserved_1 = preserved_hash_at_1;
        mock2
            .expect_get_confirmed_at_height()
            .returning(move |height| match height {
                2 => Ok(fork_hash),
                1 => Ok(preserved_1),
                _ => Err(crate::store::writer::StoreError::NotFound(
                    "not needed".into(),
                )),
            });

        mock2
            .expect_get_confirmed_headers_in_range()
            .withf(|from, to| *from == 2 && *to == 2)
            .returning(move |_, _| Ok(fork_headers_clone.clone()));
        mock2
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock2
            .expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        window.update(&mock2).unwrap();

        let miner_2g = &fork_header.miner_bitcoin_address;

        // Now: 2 shares by PUBKEY_G (heights 0-1) + 1 share by PUBKEY_2G (height 2)
        let dist = window
            .get_distribution_from_start_hash(fork_hash, &MockChainStoreHandle::default())
            .expect("fork tip should be in window")
            .weights;
        assert_eq!(dist.len(), 2);
        assert_eq!(
            dist[miner_g],
            2 * difficulty * DIFFICULTY_SCALE,
            "PUBKEY_G should have 2x difficulty scaled, got {}",
            dist[miner_g]
        );
        assert_eq!(
            dist[miner_2g],
            difficulty * DIFFICULTY_SCALE,
            "PUBKEY_2G should have 1x difficulty scaled, got {}",
            dist[miner_2g]
        );
    }

    #[test]
    fn test_confirmed_entry_has_correct_height() {
        let (headers, tip_hash) = build_test_chain(5, &[PUBKEY_G, PUBKEY_2G]);

        let mut mock = MockChainStoreHandle::default();
        let headers_clone = headers.clone();
        mock.expect_get_chain_tip().returning(move || Ok(tip_hash));
        mock.expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(4)));
        mock.expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers_clone.clone()));
        mock.expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock.expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let mut window = PplnsWindow::new(TEST_NETWORK);
        window.update(&mock).unwrap();

        // Deque is newest-to-oldest: [height4, height3, height2, height1, height0]
        assert_eq!(window.confirmed_entries[0].height, 4);
        assert_eq!(window.confirmed_entries[1].height, 3);
        assert_eq!(window.confirmed_entries[2].height, 2);
        assert_eq!(window.confirmed_entries[3].height, 1);
        assert_eq!(window.confirmed_entries[4].height, 0);
    }

    #[test]
    fn test_stale_address_key_removed_after_entry_evicted() {
        let genesis_hash = BlockHash::all_zeros();

        // Miner A at height 0, Miner B at height 1
        let header_a = build_test_header(&genesis_hash.to_string(), PUBKEY_G, 2);
        let header_b = build_test_header(&header_a.block_hash().to_string(), PUBKEY_2G, 2);

        let mut window = PplnsWindow::new(TEST_NETWORK);
        // entry_b built first -> gets key 0, entry_a built second -> gets key 1
        let entry_b = entry_from_header(&mut window, &header_b, 1);
        let entry_a = entry_from_header(&mut window, &header_a, 0);
        let miner_b_key = entry_b.internal_key;
        let miner_a_key = entry_a.internal_key;
        window.confirmed_entries.push_back(entry_b);
        window.confirmed_entries.push_back(entry_a);

        assert_eq!(window.script_keys.len(), 2);
        assert!(window.script_keys.value_for(miner_a_key).is_some());
        assert!(window.script_keys.value_for(miner_b_key).is_some());

        // Evict miner A's entry (oldest, at back)
        window.confirmed_entries.pop_back();

        // Pruning should free miner A's now-unreferenced key.
        window.prune_unreferenced_keys();

        assert!(
            window.script_keys.value_for(miner_a_key).is_none(),
            "stale key for evicted miner should be removed"
        );
        assert!(
            window.script_keys.value_for(miner_b_key).is_some(),
            "active miner key should be preserved"
        );
    }

    #[test]
    fn test_prune_preserves_keys_of_all_cached_entries() {
        let genesis_hash = BlockHash::all_zeros();

        // Three miners: A (oldest), B (middle), C (newest)
        let header_a = build_test_header(&genesis_hash.to_string(), PUBKEY_G, 2);
        let header_b = build_test_header(&header_a.block_hash().to_string(), PUBKEY_2G, 2);
        let header_c = build_test_header(&header_b.block_hash().to_string(), PUBKEY_3G, 2);

        let mut window = PplnsWindow::new(TEST_NETWORK);
        let entry_c = entry_from_header(&mut window, &header_c, 2);
        let entry_b = entry_from_header(&mut window, &header_b, 1);
        let entry_a = entry_from_header(&mut window, &header_a, 0);
        window.confirmed_entries.push_back(entry_c);
        window.confirmed_entries.push_back(entry_b);
        window.confirmed_entries.push_back(entry_a);

        assert_eq!(window.script_keys.len(), 3);

        // Nothing has left the cache, so pruning keeps every key -- retention
        // depends only on whether an entry references the key, not on whether
        // the entry falls inside the window.
        window.prune_unreferenced_keys();

        assert!(
            window.script_keys.value_for(0).is_some(),
            "cached miner key should be preserved"
        );
        assert!(
            window.script_keys.value_for(1).is_some(),
            "cached miner key should be preserved"
        );
        assert!(
            window.script_keys.value_for(2).is_some(),
            "cached miner key should be preserved"
        );
    }

    #[test]
    fn test_stale_key_slot_reused_by_new_address() {
        let genesis_hash = BlockHash::all_zeros();

        // Miner A at height 0, Miner B at height 1
        let header_a = build_test_header(&genesis_hash.to_string(), PUBKEY_G, 2);
        let header_b = build_test_header(&header_a.block_hash().to_string(), PUBKEY_2G, 2);

        let mut window = PplnsWindow::new(TEST_NETWORK);
        // entry_b built first -> gets key 0, entry_a built second -> gets key 1
        let entry_b = entry_from_header(&mut window, &header_b, 1);
        let entry_a = entry_from_header(&mut window, &header_a, 0);
        let miner_a_key = entry_a.internal_key;
        window.confirmed_entries.push_back(entry_b);
        window.confirmed_entries.push_back(entry_a);

        assert_eq!(window.script_keys.len(), 2);

        // Evict miner A, then trigger cleanup
        window.confirmed_entries.pop_back();
        window.prune_unreferenced_keys();

        assert!(
            window.script_keys.value_for(miner_a_key).is_none(),
            "stale key should be removed after cleanup"
        );

        // Add a new entry with miner C; it should reuse miner A's freed slot
        let header_c = build_test_header(&header_b.block_hash().to_string(), PUBKEY_3G, 2);
        let entry_c = entry_from_header(&mut window, &header_c, 2);
        let miner_c_key = entry_c.internal_key;
        window.confirmed_entries.push_front(entry_c);

        // Miner C should have taken the freed slot
        assert_eq!(
            miner_c_key, miner_a_key,
            "new miner should reuse the freed key slot"
        );
        assert_eq!(
            window.script_keys.value_for(miner_c_key),
            Some(header_c.miner_bitcoin_address.script_pubkey().as_script()),
            "freed slot should now hold the new miner script"
        );
        // Total slots should still be 2, not grown to 3
        assert_eq!(
            window.script_keys.len(),
            2,
            "address keys should not grow when freed slots are available"
        );
    }

    #[test]
    fn test_prune_preserves_uncle_key_of_cached_entry() {
        let genesis_hash = BlockHash::all_zeros();

        // Uncle miner (PUBKEY_3G) appears only as an uncle, never as a share miner.
        let uncle_header = build_test_header(&genesis_hash.to_string(), PUBKEY_3G, 2);
        let uncle_hash = uncle_header.block_hash();

        // Nephew at height 0 references the uncle.
        let nephew_header =
            build_test_header_with_uncles(&genesis_hash.to_string(), PUBKEY_G, 2, vec![uncle_hash]);

        // A second entry at height 1 by a different miner.
        let header_top = build_test_header(&nephew_header.block_hash().to_string(), PUBKEY_2G, 2);

        let mut window = PplnsWindow::new(TEST_NETWORK);
        // Uncle built first -> PUBKEY_3G gets key 0
        let uncle_entry = uncle_entry_from_header(&mut window, &uncle_header);
        let uncle_miner_key = uncle_entry.internal_key;
        let entry_top = entry_from_header(&mut window, &header_top, 1);
        let entry_nephew =
            entry_from_header_with_uncles(&mut window, &nephew_header, 0, vec![uncle_entry]);

        window.confirmed_entries.push_back(entry_top);
        window.confirmed_entries.push_back(entry_nephew);

        // The nephew is still cached, so pruning must keep its uncle's key even
        // though that miner never appears as a share miner.
        window.prune_unreferenced_keys();

        assert!(
            window.script_keys.value_for(uncle_miner_key).is_some(),
            "uncle miner key referenced by a cached nephew should be preserved"
        );
    }

    #[test]
    fn test_update_prunes_key_of_evicted_only_miner() {
        // Height 0 is mined by a unique miner (PUBKEY_5G); heights 1-4 by
        // PUBKEY_G. With a small window cap, the initial load pulls all five
        // then evicts the oldest, dropping height 0. update() must then prune
        // PUBKEY_5G's now-unreferenced key while keeping PUBKEY_G's.
        let (headers, tip_hash) =
            build_test_chain(5, &[PUBKEY_5G, PUBKEY_G, PUBKEY_G, PUBKEY_G, PUBKEY_G]);
        // headers are newest-to-oldest; height 0 (PUBKEY_5G) is at the back.
        let evicted_only_miner = headers[4].header.miner_bitcoin_address.clone();
        let active_miner = headers[0].header.miner_bitcoin_address.clone();

        let mut mock = MockChainStoreHandle::default();
        let headers_clone = headers.clone();
        mock.expect_get_chain_tip().returning(move || Ok(tip_hash));
        mock.expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(4)));
        mock.expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers_clone.clone()));
        mock.expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock.expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        // cache_capacity for cap 2 is 2 + ceil(2/100) = 3, so heights 0 and 1
        // are evicted, leaving heights 2-4 (all PUBKEY_G).
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 0, 2);
        window.update(&mock).unwrap();

        assert_eq!(window.confirmed_entries.len(), 3);

        let distribution = window
            .get_distribution_from_start_hash(tip_hash, &MockChainStoreHandle::default())
            .expect("tip should be in window")
            .weights;
        assert!(
            !distribution.contains_key(&evicted_only_miner),
            "miner present only in evicted entries should not be paid"
        );
        assert!(
            distribution.contains_key(&active_miner),
            "retained miner should be paid"
        );

        // The interner slot for the evicted-only miner must be freed; the
        // active miner's slot must survive.
        let evicted_only_script = evicted_only_miner.script_pubkey();
        let active_script = active_miner.script_pubkey();
        let mut freed_evicted_miner = true;
        let mut kept_active_miner = false;
        for index in 0..window.script_keys.len() {
            match window.script_keys.value_for(index) {
                Some(script) if script == evicted_only_script.as_script() => {
                    freed_evicted_miner = false
                }
                Some(script) if script == active_script.as_script() => kept_active_miner = true,
                _ => {}
            }
        }
        assert!(
            freed_evicted_miner,
            "evicted-only miner key should be pruned from the interner"
        );
        assert!(
            kept_active_miner,
            "active miner key should be retained in the interner"
        );
    }

    #[test]
    fn test_deep_reorg_falls_back_to_full_invalidation() {
        // Build a chain longer than MAX_REORG_SCAN_DEPTH, reorg it fully.
        // find_fork_height should give up after MAX_REORG_SCAN_DEPTH lookups.
        let chain_len = MAX_REORG_SCAN_DEPTH + 10;
        let (headers_a, tip_a) = build_test_chain(chain_len, &[PUBKEY_G]);
        let top_height = (chain_len - 1) as u32;

        // Initial load
        let mut mock = MockChainStoreHandle::default();
        let headers_a_clone = headers_a.clone();
        mock.expect_get_chain_tip().returning(move || Ok(tip_a));
        mock.expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(top_height)));
        mock.expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers_a_clone.clone()));
        mock.expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock.expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let mut window = PplnsWindow::new(TEST_NETWORK);
        window.update(&mock).unwrap();
        assert_eq!(window.confirmed_entries.len(), chain_len);

        // Reorg with completely different chain at same heights
        let (headers_b, tip_b) = build_test_chain(chain_len, &[PUBKEY_2G]);
        let headers_b_clone = headers_b.clone();
        let headers_b_for_lookup = headers_b.clone();

        let mut mock2 = MockChainStoreHandle::default();
        mock2.expect_get_chain_tip().returning(move || Ok(tip_b));
        mock2
            .expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(top_height)));
        // All heights return different hashes (different chain)
        mock2
            .expect_get_confirmed_at_height()
            .returning(move |height| {
                let index = (top_height - height) as usize;
                if index < headers_b_for_lookup.len() {
                    Ok(headers_b_for_lookup[index].blockhash)
                } else {
                    Err(crate::store::writer::StoreError::NotFound(
                        "not found".into(),
                    ))
                }
            });
        mock2
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers_b_clone.clone()));
        mock2
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        mock2
            .expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));

        let updated = window.update(&mock2).unwrap();
        assert!(updated);
        // Full invalidation + reload means all entries are from chain B
        assert_eq!(window.confirmed_entries.len(), chain_len);
        assert_eq!(window.cached_tip_blockhash, Some(tip_b));
        // Verify entries are from chain B (check first entry)
        assert_eq!(
            window.confirmed_entries[0].blockhash,
            headers_b[0].blockhash
        );
    }

    /// When the confirmed chain has share_a at height 3 but the
    /// candidate chain has a competing share_b at height 3 (same
    /// parent), a child of share_b should be able to look up its
    /// parent in the PPLNS window.
    ///
    /// share_b's children can validate as their parent is now in
    /// PPLNS window - thanks to candidate chain being followed to
    /// confirmed entries in pplns window.
    #[test]
    fn test_competing_block_not_in_pplns_window_confirmed_entries_but_is_building_on_candidate_chain()
     {
        let genesis_hash = BlockHash::all_zeros();

        // Build confirmed chain: genesis -> share1(h:0) -> share2(h:1) -> share_a(h:2)
        let share1 = build_test_header(&genesis_hash.to_string(), PUBKEY_G, 2);
        let share2 = build_test_header(&share1.block_hash().to_string(), PUBKEY_2G, 3);
        let share_a = build_test_header(&share2.block_hash().to_string(), PUBKEY_G, 4);

        // share_b is a competing block at same height as share_a
        // (same parent share2, different miner)
        let share_b = build_test_header(&share2.block_hash().to_string(), PUBKEY_3G, 5);

        // share_c is a child of share_b -- this is the block that
        // needs to validate during sync
        let share_c = build_test_header(&share_b.block_hash().to_string(), PUBKEY_2G, 6);

        // Populate PPLNS window with confirmed entries only (share_a branch)
        let mut window = PplnsWindow::new(TEST_NETWORK);
        let entry_a = entry_from_header(&mut window, &share_a, 2);
        let entry_2 = entry_from_header(&mut window, &share2, 1);
        let entry_1 = entry_from_header(&mut window, &share1, 0);
        window.confirmed_entries.push_back(entry_a);
        window.confirmed_entries.push_back(entry_2);
        window.confirmed_entries.push_back(entry_1);

        // share_a (confirmed) is findable in the window
        let result = window.get_distribution_from_start_hash(
            share_a.block_hash(),
            &MockChainStoreHandle::default(),
        );
        assert!(
            result.is_ok(),
            "share_a should be in the PPLNS window (it is confirmed)"
        );

        // share_b is a competing block at the same height as share_a.
        // Both share the same parent (share2), so share_b's PPLNS
        // distribution should be computable from the confirmed
        // entries below it (share2, share1). A child of share_b
        // must be able to validate by looking up share_b in the
        // PPLNS window through the candiadtes chain.
        //
        // Set up a mock chain store so resolve_start_hash can walk
        // from share_c's prev (share_b) back to share2 (confirmed).
        let mut mock_store = MockChainStoreHandle::default();
        let share_b_clone = share_b.clone();
        let share_b_hash = share_b.block_hash();
        mock_store
            .expect_get_share_header()
            .withf(move |hash| *hash == share_b_hash)
            .returning(move |_| Ok(share_b_clone.clone()));
        // share_b is only HeaderValid and off any chain -- the walk follows
        // parent links regardless of validation status, so it is still
        // included (the old status/chain filter would have rejected it).
        mock_store.expect_get_block_metadata().returning(|_| {
            Ok(BlockMetadata {
                expected_height: Some(1),
                chain_work: Work::from_le_bytes([0u8; 32]),
                status: Status::HeaderValid,
                chain: ChainMembership::None,
            })
        });
        // No uncle headers needed for this test
        mock_store
            .expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));
        mock_store
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));

        assert_eq!(
            share_c.prev_share_blockhash,
            share_b.block_hash(),
            "share_c's parent is share_b"
        );
        let result =
            window.get_distribution_from_start_hash(share_c.prev_share_blockhash, &mock_store);
        assert!(
            result.is_ok(),
            "share_c must be able to find its parent share_b in the PPLNS window during sync"
        );
    }

    //* Regression for the testnet4 coinbase-mismatch wedge (hive.log
    //* 2026-08-06). Two siblings at height 197110 shared a parent
    //* (f1455ab0 @197109) and an identical coinbase. The first sibling
    //* confirmed, advancing the tip to 197110; post_promote updated the
    //* window and evict_overflow dropped the oldest share. Validating the
    //* second sibling then computed get_distribution_from_start_hash at the
    //* same parent against a window short by the evicted share, so its
    //* identical coinbase failed "Coinbase and template merkle root don't
    //* match merkle root", and the chain wedged.
    //*
    //* Invariant: the distribution at a fixed anchor must not change when a
    //* sibling promotion advances the tip and triggers eviction. Driven with
    //* an injected window cap of 3 and a bounded total_difficulty (3 shares)
    //* so eviction bites without a 120,960-entry fixture. The window/14 retained
    //* buffer (`cache_capacity`) keeps the anchor's oldest window share alive
    //* across the promotion; without it (evicting at the bare window cap) the
    //* second sibling's identical coinbase would fail validation, as
    //* it did in the testnet4 network with three nodes.
    #[test]
    fn test_distribution_at_anchor_invariant_to_sibling_promotion() {
        const MAX_SHARES: usize = 3;
        let genesis = BlockHash::all_zeros();

        // Confirmed chain a(0) -> b(1) -> c(2) -> parent(3), distinct miners.
        let a = build_test_header(&genesis.to_string(), PUBKEY_G, 2);
        let b = build_test_header(&a.block_hash().to_string(), PUBKEY_2G, 2);
        let c = build_test_header(&b.block_hash().to_string(), PUBKEY_3G, 2);
        let parent = build_test_header(&c.block_hash().to_string(), PUBKEY_4G, 2);
        // Sibling extends the parent; confirming it advances the tip past the
        // anchor and evicts the oldest window share.
        let sibling = build_test_header(&parent.block_hash().to_string(), PUBKEY_5G, 2);
        let parent_hash = parent.block_hash();

        // Window of exactly MAX_SHARES (3) shares: parent, c, b. The window/14
        // buffer keeps b alive when the sibling promotion evicts the oldest
        // cache entry.
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 0, MAX_SHARES);

        // Update 1: tip = parent (height 3). Loads [parent, c, b, a]; the
        // buffer (cap 3 + 1) retains all four.
        let to_parent = vec![
            ConfirmedHeaderResult {
                height: 3,
                blockhash: parent.block_hash(),
                header: parent.clone(),
            },
            ConfirmedHeaderResult {
                height: 2,
                blockhash: c.block_hash(),
                header: c.clone(),
            },
            ConfirmedHeaderResult {
                height: 1,
                blockhash: b.block_hash(),
                header: b.clone(),
            },
            ConfirmedHeaderResult {
                height: 0,
                blockhash: a.block_hash(),
                header: a.clone(),
            },
        ];
        let parent_tip = parent.block_hash();
        let mut mock1 = MockChainStoreHandle::default();
        mock1
            .expect_get_chain_tip()
            .returning(move || Ok(parent_tip));
        mock1
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(3)));
        mock1
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(to_parent.clone()));
        mock1
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        window.update(&mock1).unwrap();

        let before = window
            .get_distribution_from_start_hash(parent_hash, &MockChainStoreHandle::default())
            .expect("parent is in the window at the tip")
            .weights;

        // Update 2: tip = sibling (height 4). Simple extension -> loads
        // sibling, evicts the oldest (a) -> cache [sibling, parent, c, b].
        // The buffer keeps b, so parent's 3-share window is intact.
        let to_sibling = vec![ConfirmedHeaderResult {
            height: 4,
            blockhash: sibling.block_hash(),
            header: sibling.clone(),
        }];
        let sibling_tip = sibling.block_hash();
        let parent_at_cached = parent.block_hash();
        let mut mock2 = MockChainStoreHandle::default();
        mock2
            .expect_get_chain_tip()
            .returning(move || Ok(sibling_tip));
        mock2
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(4)));
        mock2
            .expect_get_confirmed_at_height()
            .returning(move |_| Ok(parent_at_cached));
        mock2
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(to_sibling.clone()));
        mock2
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        window.update(&mock2).unwrap();

        let after = window
            .get_distribution_from_start_hash(parent_hash, &MockChainStoreHandle::default())
            .expect("parent is still in the window after the sibling promotion")
            .weights;

        assert_eq!(
            before, after,
            "distribution at the parent anchor changed after a sibling promotion evicted a \
             window share -- an identical coinbase would fail validation"
        );
    }

    //* The walk must stop at a chain position, not at the back of the cache,
    //* whose position depends on this node's own tip: two nodes one block
    //* apart would otherwise derive different payouts for the same anchor.
    //* The share count stops it at the same chain position on both.
    #[test]
    fn test_distribution_at_anchor_invariant_to_tip() {
        const MAX_SHARES: usize = 3;
        let genesis = BlockHash::all_zeros();

        let a = build_test_header(&genesis.to_string(), PUBKEY_G, 2);
        let b = build_test_header(&a.block_hash().to_string(), PUBKEY_2G, 2);
        let c = build_test_header(&b.block_hash().to_string(), PUBKEY_3G, 2);
        let parent = build_test_header(&c.block_hash().to_string(), PUBKEY_4G, 2);
        let sibling = build_test_header(&parent.block_hash().to_string(), PUBKEY_5G, 2);
        let parent_hash = parent.block_hash();

        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 0, MAX_SHARES);

        // Tip = parent (height 3). Cache holds [parent, c, b, a].
        let to_parent = vec![
            ConfirmedHeaderResult {
                height: 3,
                blockhash: parent.block_hash(),
                header: parent.clone(),
            },
            ConfirmedHeaderResult {
                height: 2,
                blockhash: c.block_hash(),
                header: c.clone(),
            },
            ConfirmedHeaderResult {
                height: 1,
                blockhash: b.block_hash(),
                header: b.clone(),
            },
            ConfirmedHeaderResult {
                height: 0,
                blockhash: a.block_hash(),
                header: a.clone(),
            },
        ];
        let parent_tip = parent.block_hash();
        let mut mock1 = MockChainStoreHandle::default();
        mock1
            .expect_get_chain_tip()
            .returning(move || Ok(parent_tip));
        mock1
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(3)));
        mock1
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(to_parent.clone()));
        mock1
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        window.update(&mock1).unwrap();

        let before = window
            .get_distribution_from_start_hash(parent_hash, &MockChainStoreHandle::default())
            .expect("the anchor has a full window of cached entries below it")
            .weights;

        // Tip = sibling (height 4). Cache becomes [sibling, parent, c, b]:
        // the anchor is now one entry behind the tip and `a` has been evicted.
        let to_sibling = vec![ConfirmedHeaderResult {
            height: 4,
            blockhash: sibling.block_hash(),
            header: sibling.clone(),
        }];
        let sibling_tip = sibling.block_hash();
        let parent_at_cached = parent.block_hash();
        let mut mock2 = MockChainStoreHandle::default();
        mock2
            .expect_get_chain_tip()
            .returning(move || Ok(sibling_tip));
        mock2
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(4)));
        mock2
            .expect_get_confirmed_at_height()
            .returning(move |_| Ok(parent_at_cached));
        mock2
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(to_sibling.clone()));
        mock2
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        window.update(&mock2).unwrap();

        let after = window
            .get_distribution_from_start_hash(parent_hash, &MockChainStoreHandle::default())
            .expect("the anchor still has a full window of cached entries below it")
            .weights;

        assert_eq!(
            before, after,
            "distribution at a fixed anchor changed as the local tip advanced"
        );
        // Exactly MAX_SHARES entries contributed: parent, c and b, one miner
        // each. `a` is excluded by the count bound, not by where eviction fell.
        assert_eq!(before.len(), MAX_SHARES);
    }

    /// The window is a share count, not a difficulty target: it pays exactly
    /// the last `max_window_shares` shares however small the bitcoin
    /// difficulty of the block being paid for.
    #[test]
    fn test_distribution_pays_exactly_the_last_window_shares() {
        const MAX_SHARES: usize = 3;
        let genesis = BlockHash::all_zeros();
        let a = build_test_header(&genesis.to_string(), PUBKEY_G, 2);
        let b = build_test_header(&a.block_hash().to_string(), PUBKEY_2G, 2);
        let c = build_test_header(&b.block_hash().to_string(), PUBKEY_3G, 2);
        let parent = build_test_header(&c.block_hash().to_string(), PUBKEY_4G, 2);
        let parent_hash = parent.block_hash();
        let cached = vec![
            ConfirmedHeaderResult {
                height: 3,
                blockhash: parent.block_hash(),
                header: parent.clone(),
            },
            ConfirmedHeaderResult {
                height: 2,
                blockhash: c.block_hash(),
                header: c.clone(),
            },
            ConfirmedHeaderResult {
                height: 1,
                blockhash: b.block_hash(),
                header: b.clone(),
            },
            ConfirmedHeaderResult {
                height: 0,
                blockhash: a.block_hash(),
                header: a.clone(),
            },
        ];
        let mut store = MockChainStoreHandle::default();
        store
            .expect_get_chain_tip()
            .returning(move || Ok(parent_hash));
        store
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(3)));
        store
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(cached.clone()));
        store
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 0, MAX_SHARES);
        window.update(&store).unwrap();

        let distribution = window
            .get_distribution_from_start_hash(parent_hash, &MockChainStoreHandle::default())
            .unwrap()
            .weights;

        // parent, c and b: the last three shares, one miner each; `a` is
        // outside the window.
        assert_eq!(distribution.len(), MAX_SHARES);
        assert!(!distribution.contains_key(&a.miner_bitcoin_address));
    }

    /// A chain shorter than the window pays every share back to genesis.
    #[test]
    fn test_distribution_pays_every_share_of_a_chain_shorter_than_the_window() {
        const MAX_SHARES: usize = 10;
        let genesis = BlockHash::all_zeros();
        let a = build_test_header(&genesis.to_string(), PUBKEY_G, 2);
        let b = build_test_header(&a.block_hash().to_string(), PUBKEY_2G, 2);
        let c = build_test_header(&b.block_hash().to_string(), PUBKEY_3G, 2);
        let parent = build_test_header(&c.block_hash().to_string(), PUBKEY_4G, 2);
        let parent_hash = parent.block_hash();
        let cached = vec![
            ConfirmedHeaderResult {
                height: 3,
                blockhash: parent.block_hash(),
                header: parent.clone(),
            },
            ConfirmedHeaderResult {
                height: 2,
                blockhash: c.block_hash(),
                header: c.clone(),
            },
            ConfirmedHeaderResult {
                height: 1,
                blockhash: b.block_hash(),
                header: b.clone(),
            },
            ConfirmedHeaderResult {
                height: 0,
                blockhash: a.block_hash(),
                header: a.clone(),
            },
        ];
        let mut store = MockChainStoreHandle::default();
        store
            .expect_get_chain_tip()
            .returning(move || Ok(parent_hash));
        store
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(3)));
        store
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(cached.clone()));
        store
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 0, MAX_SHARES);
        window.update(&store).unwrap();

        let distribution = window
            .get_distribution_from_start_hash(parent_hash, &MockChainStoreHandle::default())
            .unwrap()
            .weights;

        assert_eq!(distribution.len(), 4);
        assert!(distribution.contains_key(&a.miner_bitcoin_address));
    }

    //* An anchor deeper than the retained buffer has fewer than
    //* `max_window_shares` entries cached below it, so the walk runs out. The
    //* result would depend on where eviction trimmed the back, so it is
    //* refused rather than returned truncated.
    #[test]
    fn test_distribution_errors_when_eviction_truncates_the_window() {
        const MAX_SHARES: usize = 3;
        let genesis = BlockHash::all_zeros();

        let a = build_test_header(&genesis.to_string(), PUBKEY_G, 2);
        let b = build_test_header(&a.block_hash().to_string(), PUBKEY_2G, 2);
        let c = build_test_header(&b.block_hash().to_string(), PUBKEY_3G, 2);
        let parent = build_test_header(&c.block_hash().to_string(), PUBKEY_4G, 2);
        let sibling = build_test_header(&parent.block_hash().to_string(), PUBKEY_5G, 2);

        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 0, MAX_SHARES);

        let all_headers = vec![
            ConfirmedHeaderResult {
                height: 4,
                blockhash: sibling.block_hash(),
                header: sibling.clone(),
            },
            ConfirmedHeaderResult {
                height: 3,
                blockhash: parent.block_hash(),
                header: parent.clone(),
            },
            ConfirmedHeaderResult {
                height: 2,
                blockhash: c.block_hash(),
                header: c.clone(),
            },
            ConfirmedHeaderResult {
                height: 1,
                blockhash: b.block_hash(),
                header: b.clone(),
            },
            ConfirmedHeaderResult {
                height: 0,
                blockhash: a.block_hash(),
                header: a.clone(),
            },
        ];
        let sibling_tip = sibling.block_hash();
        let mut mock = MockChainStoreHandle::default();
        mock.expect_get_chain_tip()
            .returning(move || Ok(sibling_tip));
        mock.expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(4)));
        mock.expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(all_headers.clone()));
        mock.expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        window.update(&mock).unwrap();

        // Cache is capped at MAX_SHARES + 1, so it holds [sibling, parent, c, b]
        // and `a` is evicted: the back no longer reaches the chain start.
        let error = window
            .get_distribution_from_start_hash(c.block_hash(), &MockChainStoreHandle::default())
            .expect_err("only two entries are cached below the anchor, short of the window");
        assert!(
            error.to_string().contains("truncated by eviction"),
            "unexpected error: {error}"
        );
    }

    //* Steady state: with a maturity of 3, a share is paid once the paying
    //* share is at least 3 above it. The chain is heights 0..=5 and the
    //* anchor is height 5, so the paying share is at height 6. Heights 5
    //* and 4 (depth 1 and 2) are immature and skipped. Height 3 (depth 3,
    //* the spend maturity depth) is the first paid, and the window of 2
    //* ends at height 2.
    #[test]
    fn test_distribution_skips_immature_shares_from_anchor() {
        let miners = [PUBKEY_G, PUBKEY_2G, PUBKEY_3G, PUBKEY_4G, PUBKEY_5G];
        // Newest first: index 0 is height 5 (PUBKEY_G), index 1 is height 4
        // (PUBKEY_5G), index 2 is height 3 (PUBKEY_4G), index 3 is height 2
        // (PUBKEY_3G).
        let (headers, tip_hash) = build_test_chain(6, &miners);
        let height_four_miner = headers[1].header.miner_bitcoin_address.clone();
        let height_three_miner = headers[2].header.miner_bitcoin_address.clone();
        let height_two_miner = headers[3].header.miner_bitcoin_address.clone();
        let mut store = MockChainStoreHandle::default();
        store.expect_get_chain_tip().returning(move || Ok(tip_hash));
        store
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(5)));
        store
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers.clone()));
        store
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 3, 2);
        window.update(&store).unwrap();

        let distribution = window
            .get_distribution_from_start_hash(tip_hash, &MockChainStoreHandle::default())
            .unwrap()
            .weights;

        assert_eq!(distribution.len(), 2);
        assert!(distribution.contains_key(&height_three_miner));
        assert!(distribution.contains_key(&height_two_miner));
        assert!(!distribution.contains_key(&height_four_miner));
    }

    //* The skip counts candidate and confirmed shares alike. The confirmed
    //* chain is heights 0..=4 and the anchor is a candidate at height 5, so
    //* the paying share is at height 6. The skip of 2 covers the candidate
    //* (height 5) and the confirmed tip (height 4), and the window pays
    //* heights 3 and 2.
    #[test]
    fn test_distribution_skip_spans_candidate_and_confirmed_entries() {
        let miners = [PUBKEY_G, PUBKEY_2G, PUBKEY_3G, PUBKEY_4G, PUBKEY_5G];
        // Newest first: index 0 is height 4 (PUBKEY_5G), index 1 is height 3
        // (PUBKEY_4G), index 2 is height 2 (PUBKEY_3G).
        let (headers, tip_hash) = build_test_chain(5, &miners);
        let height_four_miner = headers[0].header.miner_bitcoin_address.clone();
        let height_three_miner = headers[1].header.miner_bitcoin_address.clone();
        let height_two_miner = headers[2].header.miner_bitcoin_address.clone();
        let candidate = build_test_header(&tip_hash.to_string(), PUBKEY_G, 2);
        let candidate_hash = candidate.block_hash();
        let mut store = MockChainStoreHandle::default();
        store.expect_get_chain_tip().returning(move || Ok(tip_hash));
        store
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(4)));
        store
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers.clone()));
        store
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 3, 2);
        window.update(&store).unwrap();
        let mut candidate_store = MockChainStoreHandle::default();
        candidate_store
            .expect_get_share_header()
            .withf(move |hash| *hash == candidate_hash)
            .returning(move |_| Ok(candidate.clone()));
        candidate_store
            .expect_get_share_headers()
            .returning(|_| Ok(Vec::new()));
        candidate_store
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));

        let distribution = window
            .get_distribution_from_start_hash(candidate_hash, &candidate_store)
            .unwrap()
            .weights;

        assert_eq!(distribution.len(), 2);
        assert!(distribution.contains_key(&height_three_miner));
        assert!(distribution.contains_key(&height_two_miner));
        assert!(!distribution.contains_key(&height_four_miner));
    }

    //* The cache holds maturity + window + buffer = 3 + 2 + 1 = 6 entries, so
    //* loading heights 0..=7 evicts heights 0 and 1. Anchored at height 4 the
    //* walk skips heights 4 and 3, pays height 2, and then runs out of cached
    //* entries one share short of the window. The back is not the chain
    //* start, so the truncated result is refused.
    #[test]
    fn test_distribution_refuses_when_skip_and_window_exceed_cache() {
        let miners = [PUBKEY_G, PUBKEY_2G, PUBKEY_3G, PUBKEY_4G, PUBKEY_5G];
        // Newest first: index 3 is height 4.
        let (headers, tip_hash) = build_test_chain(8, &miners);
        let height_four_hash = headers[3].blockhash;
        let mut store = MockChainStoreHandle::default();
        store.expect_get_chain_tip().returning(move || Ok(tip_hash));
        store
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(7)));
        store
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers.clone()));
        store
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 3, 2);
        window.update(&store).unwrap();

        let error = window
            .get_distribution_from_start_hash(height_four_hash, &MockChainStoreHandle::default())
            .expect_err("the skip leaves one cached entry below the anchor, short of the window");

        assert!(
            error.to_string().contains("truncated by eviction"),
            "unexpected error: {error}"
        );
    }

    //* Before the paying height reaches the maturity depth every share is
    //* below it, so all are mature and nothing is skipped. Heights 0 and 1,
    //* anchored at height 1: the paying share is at height 2, below 3.
    #[test]
    fn test_distribution_does_not_skip_before_maturity_height() {
        let miners = [PUBKEY_G, PUBKEY_2G];
        let (headers, tip_hash) = build_test_chain(2, &miners);
        let mut store = MockChainStoreHandle::default();
        store.expect_get_chain_tip().returning(move || Ok(tip_hash));
        store
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(1)));
        store
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers.clone()));
        store
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 3, 10);
        window.update(&store).unwrap();

        let distribution = window
            .get_distribution_from_start_hash(tip_hash, &MockChainStoreHandle::default())
            .unwrap()
            .weights;

        assert_eq!(distribution.len(), 2);
    }

    //* Shares below the maturity depth stay mature after it is passed. Heights
    //* 0..=3, anchored at height 3: the paying share is at height 4. Height 3
    //* is at or above the maturity depth and only 1 deep, so it is skipped.
    //* Heights 2, 1 and 0 are below the maturity depth and all paid.
    #[test]
    fn test_distribution_keeps_early_shares_mature_after_bootstrap() {
        let miners = [PUBKEY_G, PUBKEY_2G, PUBKEY_3G, PUBKEY_4G];
        // Newest first: index 0 is height 3 (PUBKEY_4G).
        let (headers, tip_hash) = build_test_chain(4, &miners);
        let height_three_miner = headers[0].header.miner_bitcoin_address.clone();
        let mut store = MockChainStoreHandle::default();
        store.expect_get_chain_tip().returning(move || Ok(tip_hash));
        store
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(3)));
        store
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers.clone()));
        store
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 3, 10);
        window.update(&store).unwrap();

        let distribution = window
            .get_distribution_from_start_hash(tip_hash, &MockChainStoreHandle::default())
            .unwrap()
            .weights;

        assert_eq!(distribution.len(), 3);
        assert!(!distribution.contains_key(&height_three_miner));
    }

    //* At paying height 2 * maturity - 1 the skip reaches its full
    //* maturity - 1. Heights 0..=4, anchored at height 4: the paying share is
    //* at height 5. Heights 4 and 3 are skipped, and heights 2, 1 and 0 are
    //* paid.
    #[test]
    fn test_distribution_skips_full_maturity_after_early_shares_age_out() {
        let miners = [PUBKEY_G, PUBKEY_2G, PUBKEY_3G, PUBKEY_4G, PUBKEY_5G];
        // Newest first: index 0 is height 4 (PUBKEY_5G), index 1 is height 3
        // (PUBKEY_4G).
        let (headers, tip_hash) = build_test_chain(5, &miners);
        let height_four_miner = headers[0].header.miner_bitcoin_address.clone();
        let height_three_miner = headers[1].header.miner_bitcoin_address.clone();
        let mut store = MockChainStoreHandle::default();
        store.expect_get_chain_tip().returning(move || Ok(tip_hash));
        store
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(4)));
        store
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers.clone()));
        store
            .expect_get_payee_lists()
            .returning(|blockhashes| Ok(vec![Vec::new(); blockhashes.len()]));
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 3, 10);
        window.update(&store).unwrap();

        let distribution = window
            .get_distribution_from_start_hash(tip_hash, &MockChainStoreHandle::default())
            .unwrap()
            .weights;

        assert_eq!(distribution.len(), 3);
        assert!(!distribution.contains_key(&height_four_miner));
        assert!(!distribution.contains_key(&height_three_miner));
    }

    /// A P2WPKH script whose program is twenty `byte`s.
    fn payee_script(byte: u8) -> ScriptBuf {
        let mut bytes = vec![0x00, 0x14];
        bytes.extend([byte; 20]);
        ScriptBuf::from_bytes(bytes)
    }

    fn address_of(script: &ScriptBuf) -> Address {
        Address::from_script(script, TEST_NETWORK).unwrap()
    }

    //* Body pruning deletes lists with bodies, below the prune target, which
    //* trails the confirmed tip by `PRUNE_DEPTH + PRUNE_INTERVAL`. The window
    //* reads lists only when it loads entries: the cache, at most
    //* `cache_capacity` below the confirmed tip, the uncles of those entries,
    //* at most `MAX_UNCLES_DEPTH` deeper, and candidates above the tip. So
    //* every list the window can reach is above the prune target.
    #[test]
    fn test_prune_target_is_below_every_list_the_window_reads() {
        let window = PplnsWindow::new(TEST_NETWORK);
        let deepest_list_read = window.cache_capacity() + MAX_UNCLES_DEPTH as usize;
        assert!(deepest_list_read < PRUNE_DEPTH + PRUNE_INTERVAL);
    }

    //* A share at height 1 with an uncle, over a share at height 0. The
    //* nephew's weight 10 * d + d_uncle is split by the nephew's list, the
    //* uncle's 9 * d_uncle by the uncle's, and the share at height 0, with
    //* no list, pays its miner all of its weight.
    #[test]
    fn test_window_splits_share_and_uncle_weights_by_their_lists() {
        let genesis = BlockHash::all_zeros().to_string();
        let uncle = build_test_header(&genesis, PUBKEY_3G, 2);
        let uncle_hash = uncle.block_hash();
        let base = build_test_header(&genesis, PUBKEY_G, 2);
        let nephew = build_test_header_with_uncles(
            &base.block_hash().to_string(),
            PUBKEY_2G,
            3,
            vec![uncle_hash],
        );
        let nephew_hash = nephew.block_hash();
        let nephew_payee = payee_script(0x11);
        let uncle_payee = payee_script(0x22);
        let lists = HashMap::from([
            (
                nephew_hash,
                vec![Payee {
                    script: nephew_payee.clone(),
                    part: 1 << 31,
                }],
            ),
            (
                uncle_hash,
                vec![Payee {
                    script: uncle_payee.clone(),
                    part: 1 << 30,
                }],
            ),
            (base.block_hash(), Vec::new()),
        ]);
        let headers = vec![
            ConfirmedHeaderResult {
                height: 1,
                blockhash: nephew_hash,
                header: nephew.clone(),
            },
            ConfirmedHeaderResult {
                height: 0,
                blockhash: base.block_hash(),
                header: base.clone(),
            },
        ];
        let uncle_clone = uncle.clone();
        let mut store = MockChainStoreHandle::default();
        store
            .expect_get_chain_tip()
            .returning(move || Ok(nephew_hash));
        store
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(1)));
        store
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers.clone()));
        store
            .expect_get_share_headers()
            .returning(move |_| Ok(vec![(uncle_hash, uncle_clone.clone())]));
        store
            .expect_get_payee_lists()
            .returning(move |blockhashes| {
                Ok(blockhashes
                    .iter()
                    .map(|blockhash| lists[blockhash].clone())
                    .collect())
            });
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 0, 10);
        window.update(&store).unwrap();

        let result = window
            .get_distribution_from_start_hash(nephew_hash, &MockChainStoreHandle::default())
            .unwrap();

        let uncle_difficulty = uncle.get_difficulty(TEST_NETWORK);
        let uncle_weight = uncle_difficulty * UNCLE_SCALED_WEIGHT;
        let nephew_weight = nephew.get_difficulty(TEST_NETWORK) * DIFFICULTY_SCALE
            + uncle_difficulty * NEPHEW_SCALED_BONUS;
        let base_weight = base.get_difficulty(TEST_NETWORK) * DIFFICULTY_SCALE;
        let nephew_payee_weight = nephew_weight / 2;
        let uncle_payee_weight = uncle_weight / 4;
        assert_eq!(result.weights.len(), 5);
        assert_eq!(
            result.weights[&address_of(&nephew_payee)],
            nephew_payee_weight
        );
        assert_eq!(
            result.weights[&nephew.miner_bitcoin_address],
            nephew_weight - nephew_payee_weight
        );
        assert_eq!(
            result.weights[&address_of(&uncle_payee)],
            uncle_payee_weight
        );
        assert_eq!(
            result.weights[&uncle.miner_bitcoin_address],
            uncle_weight - uncle_payee_weight
        );
        assert_eq!(result.weights[&base.miner_bitcoin_address], base_weight);
        assert_eq!(
            result.contributions[&address_of(&nephew_payee)],
            HashMap::from([(nephew.miner_bitcoin_address.clone(), nephew_payee_weight)])
        );
        assert_eq!(
            result.contributions[&address_of(&uncle_payee)],
            HashMap::from([(uncle.miner_bitcoin_address.clone(), uncle_payee_weight)])
        );
        assert_eq!(
            result.fallbacks,
            HashSet::from([
                nephew.miner_bitcoin_address.clone(),
                uncle.miner_bitcoin_address.clone(),
                base.miner_bitcoin_address.clone(),
            ])
        );
    }

    /// A list taking the whole share leaves its fallback no weight, but the
    /// fallback is still one, so it never folds.
    #[test]
    fn test_list_taking_the_whole_share_keeps_its_fallback_a_fallback() {
        let header = build_test_header(&BlockHash::all_zeros().to_string(), PUBKEY_G, 2);
        let payee = payee_script(0x11);
        let mut window = PplnsWindow::new_with_window_sizes(TEST_NETWORK, 0, 10);
        let entry = window.build_confirmed_entry(
            header.block_hash(),
            0,
            &header.miner_bitcoin_address.script_pubkey(),
            header.get_difficulty(TEST_NETWORK),
            &[Payee {
                script: payee.clone(),
                part: u32::MAX,
            }],
            Vec::new(),
        );
        window.confirmed_entries.push_back(entry);

        let result = window
            .get_distribution_from_start_hash(header.block_hash(), &MockChainStoreHandle::default())
            .unwrap();

        let weight = header.get_difficulty(TEST_NETWORK) * DIFFICULTY_SCALE;
        let payee_part = weight * u128::from(u32::MAX) / u128::from(PARTS_PER_SHARE);
        assert_eq!(result.weights[&address_of(&payee)], payee_part);
        assert_eq!(
            result.weights.get(&header.miner_bitcoin_address).copied(),
            Some(weight - payee_part).filter(|weight| *weight > 0)
        );
        assert!(result.fallbacks.contains(&header.miner_bitcoin_address));
    }

    /// A list the store does not hold is an error, never an empty list.
    #[test]
    fn test_update_errors_when_a_payee_list_is_missing() {
        let (headers, tip_hash) = build_test_chain(2, &[PUBKEY_G]);
        let mut store = MockChainStoreHandle::default();
        store.expect_get_chain_tip().returning(move || Ok(tip_hash));
        store
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(1)));
        store
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers.clone()));
        store.expect_get_payee_lists().returning(|_| {
            Err(crate::store::writer::StoreError::NotFound(
                "no payee list".into(),
            ))
        });
        let mut window = PplnsWindow::new(TEST_NETWORK);

        let error = window.update(&store).unwrap_err();

        assert!(error.to_string().contains("no payee list"), "{error}");
    }

    /// The interner keeps a payee script while a cached entry lists it.
    #[test]
    fn test_prune_preserves_payee_keys_of_cached_entries() {
        let header = build_test_header(&BlockHash::all_zeros().to_string(), PUBKEY_G, 2);
        let payee = payee_script(0x11);
        let mut window = PplnsWindow::new(TEST_NETWORK);
        let entry = window.build_confirmed_entry(
            header.block_hash(),
            0,
            &header.miner_bitcoin_address.script_pubkey(),
            header.get_difficulty(TEST_NETWORK),
            &[Payee {
                script: payee.clone(),
                part: 1,
            }],
            Vec::new(),
        );
        let payee_key = entry.payees[0].internal_key;
        window.confirmed_entries.push_back(entry);

        window.prune_unreferenced_keys();

        assert_eq!(
            window.script_keys.value_for(payee_key.into()),
            Some(payee.as_script())
        );
    }

    /// Entries that carry the same list share one copy of it, and once no
    /// cached entry carries it, prune drops the list and frees its scripts.
    #[test]
    fn test_entries_share_a_list_until_none_carries_it() {
        let header = build_test_header(&BlockHash::all_zeros().to_string(), PUBKEY_G, 2);
        let fallback = header.miner_bitcoin_address.script_pubkey();
        let payee = payee_script(0x11);
        let payees = vec![Payee {
            script: payee.clone(),
            part: 1 << 31,
        }];
        let mut window = PplnsWindow::new(TEST_NETWORK);
        let newer = window.build_confirmed_entry(
            BlockHash::from_byte_array([2; 32]),
            1,
            &fallback,
            1,
            &payees,
            Vec::new(),
        );
        let older = window.build_confirmed_entry(
            BlockHash::from_byte_array([1; 32]),
            0,
            &fallback,
            1,
            &payees,
            Vec::new(),
        );
        assert!(std::sync::Arc::ptr_eq(&newer.payees, &older.payees));
        let payee_key = newer.payees[0].internal_key;
        window.confirmed_entries.push_back(newer);
        window.confirmed_entries.push_back(older);

        window.confirmed_entries.pop_back();
        window.prune_unreferenced_keys();
        assert_eq!(
            window.script_keys.value_for(payee_key.into()),
            Some(payee.as_script())
        );

        window.confirmed_entries.clear();
        window.prune_unreferenced_keys();
        assert_eq!(window.script_keys.value_for(payee_key.into()), None);
    }

    //* A reorg replaces the share at height 2, whose list paid one script,
    //* with a share whose list pays another. The window pays the new list
    //* and nothing of the old one.
    #[test]
    fn test_reorg_replaces_the_payee_lists_of_reorged_shares() {
        let (headers_a, tip_a) = build_test_chain(3, &[PUBKEY_G]);
        let old_payee = payee_script(0x11);
        let new_payee = payee_script(0x22);
        let old_payee_clone = old_payee.clone();
        let mut store = MockChainStoreHandle::default();
        let headers_a_clone = headers_a.clone();
        store.expect_get_chain_tip().returning(move || Ok(tip_a));
        store
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(2)));
        store
            .expect_get_confirmed_headers_in_range()
            .returning(move |_, _| Ok(headers_a_clone.clone()));
        store
            .expect_get_payee_lists()
            .returning(move |blockhashes| {
                Ok(blockhashes
                    .iter()
                    .map(|blockhash| {
                        if *blockhash == tip_a {
                            vec![Payee {
                                script: old_payee_clone.clone(),
                                part: 1 << 31,
                            }]
                        } else {
                            Vec::new()
                        }
                    })
                    .collect())
            });
        let mut window = PplnsWindow::new(TEST_NETWORK);
        window.update(&store).unwrap();
        let before = window
            .get_distribution_from_start_hash(tip_a, &MockChainStoreHandle::default())
            .unwrap();
        assert!(before.weights.contains_key(&address_of(&old_payee)));

        let preserved_hash_at_1 = headers_a[1].blockhash;
        let fork_header = build_test_header(&preserved_hash_at_1.to_string(), PUBKEY_2G, 2);
        let fork_hash = fork_header.block_hash();
        let fork_headers = vec![ConfirmedHeaderResult {
            height: 2,
            blockhash: fork_hash,
            header: fork_header.clone(),
        }];
        let new_payee_clone = new_payee.clone();
        let mut store2 = MockChainStoreHandle::default();
        store2
            .expect_get_chain_tip()
            .returning(move || Ok(fork_hash));
        store2
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(2)));
        store2
            .expect_get_confirmed_at_height()
            .returning(move |height| match height {
                2 => Ok(fork_hash),
                1 => Ok(preserved_hash_at_1),
                _ => Err(crate::store::writer::StoreError::NotFound(
                    "not needed".into(),
                )),
            });
        store2
            .expect_get_confirmed_headers_in_range()
            .withf(|from, to| *from == 2 && *to == 2)
            .returning(move |_, _| Ok(fork_headers.clone()));
        store2
            .expect_get_payee_lists()
            .withf(move |blockhashes| *blockhashes == [fork_hash])
            .returning(move |_| {
                Ok(vec![vec![Payee {
                    script: new_payee_clone.clone(),
                    part: 1 << 31,
                }]])
            });
        window.update(&store2).unwrap();

        let after = window
            .get_distribution_from_start_hash(fork_hash, &MockChainStoreHandle::default())
            .unwrap();

        assert!(!after.weights.contains_key(&address_of(&old_payee)));
        let fork_weight = fork_header.get_difficulty(TEST_NETWORK) * DIFFICULTY_SCALE;
        assert_eq!(after.weights[&address_of(&new_payee)], fork_weight / 2);
        assert_eq!(
            after.weights[&fork_header.miner_bitcoin_address],
            fork_weight - fork_weight / 2
        );
    }

    #[derive(Deserialize)]
    struct VectorUncle {
        script: ScriptBuf,
        difficulty: String,
        #[serde(default)]
        payees: Vec<Payee>,
    }

    #[derive(Deserialize)]
    struct VectorShare {
        script: ScriptBuf,
        difficulty: String,
        #[serde(default)]
        payees: Vec<Payee>,
        #[serde(default)]
        uncles: Vec<VectorUncle>,
    }

    #[derive(Deserialize)]
    struct VectorLimits {
        max_payees: usize,
        max_outputs: usize,
        dust_sats: u64,
    }

    #[derive(Deserialize)]
    struct VectorInput {
        chain: String,
        limits: VectorLimits,
        total_sats: u64,
        window: Vec<VectorShare>,
    }

    #[derive(Deserialize)]
    struct VectorOutput {
        script: ScriptBuf,
        value: u64,
    }

    #[derive(Deserialize)]
    struct VectorOutputs {
        outputs: Vec<VectorOutput>,
    }

    #[derive(Deserialize)]
    struct WindowVector {
        input: VectorInput,
        output: VectorOutputs,
    }

    #[derive(Deserialize)]
    struct Vectors {
        windows: Vec<WindowVector>,
    }

    /// The network a vector's `chain` names.
    fn vector_network(chain: &str) -> bitcoin::Network {
        match chain {
            "mainnet" => bitcoin::Network::Bitcoin,
            "signet" => bitcoin::Network::Signet,
            "testnet4" => bitcoin::Network::Testnet4,
            "regtest" => bitcoin::Network::Regtest,
            other => panic!("unknown chain {other}"),
        }
    }

    /// A cache holding a vector's window, newest first and ending at height
    /// 0, with no maturity skip. Its newest entry, the anchor, is `[1; 32]`.
    fn vector_window(network: bitcoin::Network, shares: &[VectorShare]) -> PplnsWindow {
        let share_count = shares.len();
        let mut window = PplnsWindow::new_with_window_sizes(network, 0, share_count);
        for (position, share) in shares.iter().enumerate() {
            let uncle_entries = share
                .uncles
                .iter()
                .map(|uncle| {
                    window.build_uncle_entry(
                        &uncle.script,
                        uncle.difficulty.parse().unwrap(),
                        &uncle.payees,
                    )
                })
                .collect();
            let entry = window.build_confirmed_entry(
                {
                    let mut bytes = [1; 32];
                    if position > 0 {
                        bytes[..8].copy_from_slice(&(position as u64).to_le_bytes());
                    }
                    BlockHash::from_byte_array(bytes)
                },
                (share_count - 1 - position) as u32,
                &share.script,
                share.difficulty.parse().unwrap(),
                &share.payees,
                uncle_entries,
            );
            window.confirmed_entries.push_back(entry);
        }
        window
    }

    //* Every window in the TDR 05 vectors
    //* (`p2poolv2_tests/test_data/payee_lists`), in a `vector_window`: the
    //* outputs are the window's distribution after the fold, with the
    //* vector's limits and no cuts. No store is read: the anchor is the
    //* newest cached entry.
    #[test]
    fn test_payee_list_window_vectors() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../p2poolv2_tests/test_data/payee_lists/vectors.json");
        let vectors: Vectors =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(vectors.windows.len(), 84);

        for (index, vector) in vectors.windows.iter().enumerate() {
            let input = &vector.input;
            let mut window = vector_window(vector_network(&input.chain), &input.window);
            let limits = PayeeLimits {
                max_payees: input.limits.max_payees,
                max_outputs: input.limits.max_outputs,
                dust_sats: input.limits.dust_sats,
            };

            let window_weights = window
                .get_distribution_from_start_hash(
                    BlockHash::from_byte_array([1; 32]),
                    &MockChainStoreHandle::default(),
                )
                .unwrap_or_else(|error| panic!("window {index}: {error}"));
            let mut outputs = Vec::new();
            append_window_distribution(
                &window_weights,
                Amount::from_sat(input.total_sats),
                &limits,
                &mut outputs,
            )
            .unwrap_or_else(|error| panic!("window {index}: {error}"));

            let paid: Vec<(ScriptBuf, u64)> = outputs
                .iter()
                .map(|output| (output.address.script_pubkey(), output.amount.to_sat()))
                .collect();
            let expected: Vec<(ScriptBuf, u64)> = vector
                .output
                .outputs
                .iter()
                .map(|output| (output.script.clone(), output.value))
                .collect();
            assert_eq!(paid, expected, "window {index}");
            window.slide();
            let snapshot = window
                .snapshot(
                    BlockHash::from_byte_array([1; 32]),
                    &MockChainStoreHandle::default(),
                )
                .unwrap();
            assert_eq!(
                snapshot.fold(input.total_sats, limits).unwrap().0,
                outputs,
                "interned window {index}"
            );
        }
    }

    #[derive(Deserialize)]
    struct VectorCut {
        bps: u16,
        script: ScriptBuf,
    }

    #[derive(Deserialize)]
    struct PayoutInput {
        chain: String,
        donation: Option<VectorCut>,
        fee: Option<VectorCut>,
        total_sats: u64,
        window: Vec<VectorShare>,
    }

    /// The outputs, or for a refused case an error in the hub's words.
    #[derive(Deserialize)]
    struct PayoutOutput {
        #[serde(default)]
        outputs: Vec<VectorOutput>,
        error: Option<String>,
    }

    #[derive(Deserialize)]
    struct PayoutVector {
        input: PayoutInput,
        output: PayoutOutput,
    }

    #[derive(Deserialize)]
    struct PayoutVectors {
        cases: Vec<PayoutVector>,
    }

    //* Every case in the ADR-004 payout vectors
    //* (`p2poolv2_tests/test_data/payout`): the donation cut, the fee cut of
    //* what is left, then the rest split over a `vector_window` by address
    //* string, P2PKH and P2SH among bech32 by their base58 strings. A refused
    //* case is a window holding a script with no address on its network, or
    //* an empty window, whose split has no weight.
    #[test]
    fn test_payout_address_vectors() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../p2poolv2_tests/test_data/payout/vectors.json");
        let vectors: PayoutVectors =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(vectors.cases.len(), 43);

        for (index, vector) in vectors.cases.iter().enumerate() {
            let input = &vector.input;
            let network = vector_network(&input.chain);
            let cut = |cut: &Option<VectorCut>| {
                let address = cut
                    .as_ref()
                    .map(|cut| Address::from_script(&cut.script, network).unwrap());
                (address, cut.as_ref().map(|cut| cut.bps))
            };
            let mut outputs = Vec::new();
            let (donation_address, donation_bps) = cut(&input.donation);
            let remaining = include_address_and_cut(
                &mut outputs,
                Amount::from_sat(input.total_sats),
                &donation_address,
                donation_bps,
            );
            let (fee_address, fee_bps) = cut(&input.fee);
            let remaining = include_address_and_cut(&mut outputs, remaining, &fee_address, fee_bps);

            let weights = if input.window.is_empty() {
                Ok(HashMap::new())
            } else {
                vector_window(network, &input.window)
                    .get_distribution_from_start_hash(
                        BlockHash::from_byte_array([1; 32]),
                        &MockChainStoreHandle::default(),
                    )
                    .map(|window_weights| window_weights.weights)
                    .map_err(|error| error.to_string())
            };
            let split = weights.and_then(|weights| {
                append_proportional_distribution(&weights, remaining, &mut outputs)
                    .map_err(|error| error.to_string())
            });

            if let Some(error) = &vector.output.error {
                assert!(split.is_err(), "case {index}: the hub says {error}");
                continue;
            }
            split.unwrap_or_else(|error| panic!("case {index}: {error}"));
            let paid: Vec<(ScriptBuf, u64)> = outputs
                .iter()
                .map(|output| (output.address.script_pubkey(), output.amount.to_sat()))
                .collect();
            let expected: Vec<(ScriptBuf, u64)> = vector
                .output
                .outputs
                .iter()
                .map(|output| (output.script.clone(), output.value))
                .collect();
            assert_eq!(paid, expected, "case {index}");
        }
    }
}
