// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

mod bitcoin_block_validation;

use super::share_block::{MAX_POOL_TARGET, ShareHeader};
#[cfg(test)]
use crate::accounting::OutputPair;
#[cfg(test)]
use crate::accounting::payout::payout_distribution::{
    append_window_distribution, include_address_and_cut,
};
use crate::accounting::payout::sharechain_pplns::PplnsWindow;
#[cfg(test)]
use crate::accounting::payout::sharechain_pplns::pplns_window::WindowWeights;
use crate::accounting::payout::sharechain_pplns::pplns_window::cached_outputs;
use crate::accounting::payout::sharechain_pplns::pplns_window::{PAYOUT_DEPTH, WindowError};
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
use crate::shares::coinbase_proof::CoinbaseProof;
#[cfg(test)]
use crate::shares::payee::PayeeLimits;
use crate::shares::payee::{check_payees, payee_root};
use crate::shares::share_block::{ShareBlock, is_terminal_blockhash};
use crate::shares::share_commitment::ShareCommitment;
use crate::sim_overrides;
use crate::store::block_tx_metadata::{BlockMetadata, Status};
use crate::store::dag_store::MAX_UNCLES_DEPTH;
use crate::store::writer::StoreError;
use crate::stratum::work::coinbase::{
    build_bitcoin_coinbase_transaction, parse_bitcoin_coinbase_fields,
};
use crate::stratum::work::gbt::compute_merkle_root_from_branches;
use crate::utils::time_provider::{SystemTimeProvider, TimeProvider};
use bitcoin::{
    Amount, BlockHash, CompactTarget, Target, Transaction, TxMerkleNode, transaction::Version,
};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, RwLock};

/// Why a validation check failed, so callers can react appropriately.
///
/// The distinction turns on *when* the check runs and what data it needs:
///
/// - `Consensus`: a rule was broken with all required data present. The block
///   is genuinely invalid and is marked `Invalid`.
/// - `StoreAccess`: a read against the store itself failed -- a RocksDB error
///   or an undecodable row -- or a chain-context check could not read data
///   whose absence can only mean corruption. Those checks run only once a
///   block's parent is validated (the organise worker gates on this), so the
///   organise worker treats this as fatal rather than wrongly marking a valid
///   block Invalid. It must never be used for a verdict a peer's block can
///   provoke, or any peer could shut the node down.
/// - `Recoverable`: a check could not be decided because data it needs is
///   unavailable but can still arrive -- an uncle, the parent, or an ancestor
///   header not yet synced. This is neither a rule violation nor corruption:
///   the block is left for a later retry (the block receiver buffers
///   pre-context dependencies), so it is never marked `Invalid` and never
///   fatal.
/// - `Unresolvable`: a check could not be decided and never will be on this
///   node, because what it needs is gone rather than late -- a PPLNS anchor
///   below the span of confirmed entries the window retains. Retrying cannot
///   help: the window's oldest entry only moves forward with the confirmed
///   tip, so the condition strictly worsens. The block is dropped without a
///   verdict. Never `Invalid`: another node retaining more, or sitting at an
///   earlier tip, may well judge the same block valid, and a permanent verdict
///   would bar its branch forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// A consensus rule was broken with all required data present.
    Consensus,
    /// A chain-context check could not read data that must exist.
    StoreAccess,
    /// A pre-context check is missing a dependency that can still arrive.
    Recoverable,
    /// A check needs data this node no longer retains, so no retry can decide
    /// it. The block is dropped without a verdict.
    Unresolvable,
}

/// Validation error: a descriptive message plus its failure kind.
#[derive(Debug)]
pub struct ValidationError {
    message: String,
    kind: FailureKind,
}

impl ValidationError {
    /// Create a consensus-violation error. The block is genuinely invalid.
    pub fn consensus(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: FailureKind::Consensus,
        }
    }

    /// Create a store/data-access error: the read failed, or data whose
    /// absence can only mean corruption could not be read. Never use this for
    /// a verdict a peer-supplied block can provoke: the organise worker treats
    /// it as fatal.
    pub fn store_access(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: FailureKind::StoreAccess,
        }
    }

    /// Create a recoverable error: data the check needs (an uncle, the parent,
    /// an ancestor header, or a resolvable PPLNS anchor) is not available, so
    /// the block cannot be judged now. It is left for a later retry, never
    /// marked Invalid and never fatal.
    pub fn recoverable(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: FailureKind::Recoverable,
        }
    }

    /// Create an unresolvable error: the check needs data this node no longer
    /// retains, so no retry can decide it. The block is dropped without a
    /// verdict, never marked Invalid and never fatal.
    pub fn unresolvable(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: FailureKind::Unresolvable,
        }
    }

    /// The failure kind, used by the organise worker to decide between marking
    /// the block Invalid and treating the failure as fatal.
    pub fn kind(&self) -> FailureKind {
        self.kind
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

impl std::error::Error for ValidationError {}

/// Maximum uncles in a share block header
pub use crate::config::rules::MAX_UNCLES;
/// Maximum number of seconds a share timestamp may be ahead of the local clock.
pub const MAX_FUTURE_TIME_SECS: u64 = 120;
/// Number of ancestor share headers used to compute median time past.
pub const MTP_WINDOW: usize = 11;
/// Maximum size of a share block's body, limited to 200kB: the bitcoin
/// coinbase it carries. The header and the coinbase merkle branch are bounded
/// by their decoders.
pub const BLOCK_TXS_SIZE_LIMIT: u32 = 200 * 1024;

/// Total value the bitcoin coinbase pays out, in satoshis.
///
/// This is the value payout validation divides among the PPLNS window. The
/// coinbase is fixed by the proof of work.
///
/// A total above `Amount::MAX_MONEY`, or one that overflows, is
/// a malformed coinbase.
fn bitcoin_coinbase_value(coinbase: &Transaction) -> Result<u64, ValidationError> {
    coinbase
        .output
        .iter()
        .try_fold(Amount::ZERO, |total, output| {
            total.checked_add(output.value)
        })
        .filter(|total| *total <= Amount::MAX_MONEY)
        .map(Amount::to_sat)
        .ok_or_else(|| {
            ValidationError::consensus("Bitcoin coinbase output total exceeds the money supply")
        })
}

/// Reject addresses and nonzero cuts. Zero is the wire encoding of None.
///
/// HashBridge federations forbid per-share finder cuts: hubs handle project
/// donations and hub fees in their own ledger distributions instead of taking
/// cuts off the top of federated coinbases.
fn validate_no_header_cuts(share_header: &ShareHeader) -> Result<(), ValidationError> {
    if share_header.donation.is_some_and(|cut| cut != 0)
        || share_header.donation_address.is_some()
        || share_header.fee.is_some_and(|cut| cut != 0)
        || share_header.fee_address.is_some()
    {
        return Err(ValidationError::consensus(
            "Share header donation and fee cuts are forbidden on HashBridge sharechains",
        ));
    }
    Ok(())
}

/// Check whether a block is in the PPLNS zone (needing full
/// validation) or the prune zone (PoW-only validation).
///
/// The PPLNS zone includes uncle padding below the maturity depth and PPLNS
/// window, so every share a coinbase near the tip can pay is fully validated.
///
/// PPLNS zone: block_height > tip_height - PAYOUT_DEPTH - MAX_UNCLES_DEPTH
/// Prune zone: everything else below that height
pub fn is_within_payout_depth(block_height: u32, tip_height: u32) -> bool {
    block_height > tip_height.saturating_sub(PAYOUT_DEPTH as u32 + MAX_UNCLES_DEPTH as u32)
}

/// Look up a block's height and the candidate tip height from the store,
/// then determine whether the block is in the PPLNS zone.
///
/// Returns `Ok(true)` for PPLNS zone (full validation), `Ok(false)` for
/// prune zone (PoW-only). Defaults to PPLNS zone when metadata is not
/// yet available (race with async store writes for locally mined or
/// recently received blocks). Returns `Err` only for real store
/// failures (Database, ChannelClosed, Serialization).
pub fn check_pplns_zone(
    blockhash: &BlockHash,
    chain_store_handle: &ChainStoreHandle,
) -> Result<bool, String> {
    let block_height = match chain_store_handle.get_block_metadata(blockhash) {
        Ok(metadata) => match metadata.expected_height {
            Some(height) => height,
            None => return Ok(true),
        },
        Err(StoreError::NotFound(_)) => return Ok(true),
        Err(error) => {
            return Err(format!(
                "Failed to get block metadata for {blockhash}: {error}"
            ));
        }
    };
    let candidate_tip = chain_store_handle
        .get_candidate_tip_height()
        .map_err(|error| format!("Failed to get candidate tip height: {error}"))?
        .unwrap_or(0);
    Ok(is_within_payout_depth(block_height, candidate_tip))
}

/// Trait for share validation operations.
///
/// Provides methods to validate share headers, share blocks, uncles,
/// pool difficulty, and timestamps. Use `DefaultShareValidator` for
/// the production implementation.
pub trait ShareValidator {
    /// Validate the share header with stateless checks and minimum difficulty.
    ///
    /// Rejects any forbidden header donation or fee cuts, verifies uncle count,
    /// and verifies that the declared target meets the pool minimum difficulty
    /// floor. Does not require parent lookup. Full pool difficulty validation
    /// happens in validate_share_block.
    fn validate_share_header(&self, share_header: &ShareHeader) -> Result<(), ValidationError>;

    /// Validate that the bitcoin header in the share header meets the pool difficulty.
    ///
    /// Also validates that the advertised bits in the share header match
    /// the pool difficulty as computed by our node.
    ///
    /// Looks up the parent share in the chain store to obtain the parent timestamp
    /// and height, then uses the stored pool difficulty to calculate the expected
    /// target for this share. Returns an error if the bitcoin block hash does not
    /// meet the calculated target.
    fn validate_with_pool_difficulty(
        &self,
        share_header: &ShareHeader,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError>;

    /// Validate the share block, returning ValidationError in case of failure.
    ///
    /// Returns Ok immediately if the block's metadata status is already
    /// BlockValid, allowing re-scheduled blocks (e.g. children of a
    /// newly validated parent) to skip redundant validation while still
    /// proceeding through organise_block.
    fn validate_share_block(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError>;

    /// Validate a share block that is below the PPLNS depth (in the
    /// prune zone). Only checks the coinbase proof, that the body matches
    /// the header, PoW, time, uncles and block size. Skips the bitcoin payout and
    /// the uncle bodies, since these blocks will not participate in PPLNS
    /// accounting.
    fn validate_below_pplns_depth(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError>;

    /// Validate uncles as a pure function of chain shape: count within
    /// MAX_UNCLES, no duplicates, and the structural position rules. Whether an
    /// uncle's block body is stored is checked separately, and only for blocks
    /// inside the PPLNS zone.
    ///
    /// Needs only headers and metadata, never bodies, so it runs before a
    /// peer's header is organised (header sync and block receipt) as well as
    /// during block validation. Organising credits uncle work to chain work,
    /// so an unchecked header could otherwise inflate a branch's work.
    fn validate_uncles(
        &self,
        share_header: &ShareHeader,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError>;

    /// Validate the share timestamp.
    ///
    /// Enforces two rules:
    /// 1. Share `header.time` must be strictly greater than the median time
    ///    of the previous 11 share-chain ancestors (median time past).
    /// 2. Share `header.time` must not be more than `MAX_FUTURE_TIME_SECS`
    ///    seconds ahead of the local clock.
    fn validate_timestamp(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
        time_provider: &dyn TimeProvider,
    ) -> Result<(), ValidationError>;

    /// Run validations that depend on the chain context.
    ///
    /// Called by the organise worker just before promoting a block, when the
    /// parent is guaranteed `BlockValid` (or confirmed). The parent may lead or
    /// fork off the confirmed tip, so these checks read the share's own ancestry
    /// (e.g. MTP walks `prev_share_blockhash`) rather than assuming a confirmed
    /// ancestor window.
    fn validate_with_chain_context(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
        pplns_window: Arc<RwLock<PplnsWindow>>,
    ) -> Result<(), ValidationError>;

    /// Validate a share header meets stateless consensus rules and minimum
    /// pool difficulty without requiring a parent.
    ///
    /// Rejects any forbidden donation or fee cut fields, checks uncle count,
    /// verifies that the header meets its own declared bits target, and
    /// verifies that the declared target is no easier than MAX_POOL_TARGET.
    /// This is the anti-spam gate for header sync and broadcast validation --
    /// cheap and requires no store lookups.
    fn validate_header_minimum_difficulty(
        &self,
        share_header: &ShareHeader,
    ) -> Result<(), ValidationError>;

    /// Validate that the header's share commitment ends the coinbase of its
    /// bitcoin block, using the header's `CoinbaseProof` and `branch`, the
    /// coinbase merkle branch.
    ///
    /// This is what binds a header to its proof of work: without it one
    /// bitcoin header replays under unlimited share fields. It needs no store,
    /// body or PPLNS read, so it runs at the DoS gates beside
    /// `validate_header_minimum_difficulty` -- header sync and block receipt
    /// -- as well as in block validation.
    fn validate_coinbase_proof(
        &self,
        share_header: &ShareHeader,
        branch: &[TxMerkleNode],
    ) -> Result<(), ValidationError>;

    /// Validate that the block's body is the one its header binds.
    ///
    /// The payee list must keep the list rules (`check_payees`) and have the
    /// root the header's proof carries. The bitcoin coinbase must have the
    /// txid the header's proof gives and no witness, which the txid does not
    /// cover.
    ///
    /// Part of the ddos prevention gate alongside
    /// `validate_header_minimum_difficulty` and `validate_block_size`: a block's
    /// identity is its header hash, so without this a peer can attach an
    /// arbitrary bitcoin coinbase -- up to `BLOCK_TXS_SIZE_LIMIT` of it -- to a
    /// block whose hash says nothing about it, and have the result buffered and
    /// stored.
    /// It reads only the block itself, so it runs before the block is buffered
    /// or stored. A failure there means a bad copy of the block, not a bad
    /// block: the copy is dropped and the hash stays fetchable. The one
    /// exception is a list with the header's root that breaks a list rule:
    /// the root fixes the list, so every copy fails it.
    fn validate_body_matches_header(&self, share: &ShareBlock) -> Result<(), ValidationError>;

    /// Validate that the size of the share's bitcoin coinbase is within
    /// `BLOCK_TXS_SIZE_LIMIT`.
    ///
    /// The bitcoin coinbase counts because it is carried and buffered with
    /// the block, and a miner can make it as large as a message allows.
    ///
    /// Part of the ddos prevention gate alongside `validate_header_minimum_difficulty`:
    /// it reads only the block itself, so it can run before the block is
    /// buffered or stored. Without it the only size bound on an
    /// incoming block is the transport's `MAX_P2P_MESSAGE_SIZE`, letting one
    /// minimum-difficulty share pin far more memory than it costs to produce.
    fn validate_block_size(&self, share: &ShareBlock) -> Result<(), ValidationError>;

    /// Return a reference to the pool difficulty anchored at the chain genesis.
    ///
    /// Used by header-sync validation to run ASERT checks without rebuilding a
    /// fresh PoolDifficulty on every batch.
    fn pool_difficulty(&self) -> &PoolDifficulty;

    /// Read the clock used for block validation once per header sync page.
    /// Validators with an injected clock override the system clock here.
    fn current_time_seconds(&self) -> u64 {
        SystemTimeProvider.seconds_since_epoch()
    }
}

/// Production implementation of ShareValidator.
///
/// Stores a `PoolDifficulty` instance initialised at construction time,
/// avoiding repeated builds on each validation call.
pub struct DefaultShareValidator {
    pool_difficulty: PoolDifficulty,
    /// Time provider used to enforce the future-time bound on share timestamps.
    time_provider: Arc<dyn TimeProvider + Send + Sync>,
}

impl DefaultShareValidator {
    /// Create a new DefaultShareValidator with the given pool difficulty. Uses
    /// `SystemTimeProvider` for timestamp validation.
    ///
    /// No node-local value decides payout validity: the pool signature is
    /// read from each block's own coinbase, and the PPLNS window is the fixed
    /// `PPLNS_WINDOW_SHARES` shares below the immature ones (see
    /// `COINBASE_MATURITY`).
    pub fn new(pool_difficulty: PoolDifficulty) -> Self {
        Self::with_time_provider(pool_difficulty, Arc::new(SystemTimeProvider))
    }

    /// Create a new DefaultShareValidator with an explicit time provider.
    pub fn with_time_provider(
        pool_difficulty: PoolDifficulty,
        time_provider: Arc<dyn TimeProvider + Send + Sync>,
    ) -> Self {
        Self {
            pool_difficulty,
            time_provider,
        }
    }

    /// Require the block body of every uncle to be stored.
    ///
    /// Only the in-zone tier needs this. A block below the PPLNS zone is
    /// validated on PoW alone -- its own payout is never checked -- so
    /// demanding its uncles' bodies would hold it to a stricter standard than
    /// the block itself.
    ///
    /// Tiering it is also what keeps this in step with the BlockReceiver's
    /// admission gate, which exempts uncles below `prune_height` because their
    /// bodies are never fetched. The two boundaries are a full window apart and
    /// the gap covers the exemption with room to spare: an uncle sits at most
    /// `MAX_UNCLES_DEPTH` below its nephew, so a nephew whose uncle is below
    /// `prune_height` (`tip - PRUNE_DEPTH`) is itself far below
    /// the zone boundary (`tip - PAYOUT_DEPTH`) and never reaches
    /// this check. Ungated, such a block is admitted, stored, and then fails
    /// validation forever on a body nothing will ever fetch.
    fn validate_uncle_bodies_present(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        for uncle in &share.header.uncles {
            if !chain_store_handle.share_block_exists(uncle) {
                return Err(ValidationError::recoverable(format!(
                    "Uncle {uncle} not found in store"
                )));
            };
        }
        Ok(())
    }

    /// Validate each uncle's position relative to the nephew: strictly below
    /// the nephew's height, no deeper than `MAX_UNCLES_DEPTH`, not on the
    /// nephew's own ancestry, and not already listed as an uncle by one of
    /// the nephew's ancestors.
    ///
    /// The depth bound keeps every valid uncle inside the PPLNS window. The
    /// ancestry check is what makes it safe to accept an uncle that happens to
    /// be on the confirmed chain: a block is only ever double-counted in a
    /// payout window (paid as a chain entry and again as an uncle) when a share
    /// references its own ancestor. Rejecting ancestor uncles removes that
    /// double-count structurally -- as a pure function of chain shape
    ///
    /// The reuse check makes an uncle count at most once per chain, so its
    /// work and payout are never counted twice. It looks only at uncles listed
    /// by ancestors, not at uncles of uncles: two racing nephews may both list
    /// the same uncle, and the losing one may still be an uncle itself. An
    /// honest miner can never violate it, because it depends only on the
    /// parent chain the miner builds on.
    ///
    /// The nephew's height is derived from its parent (`prev_share_blockhash`),
    /// matching how the other chain-context checks resolve height. Parent and
    /// uncle metadata are read in a single batch to avoid per-uncle lookups.
    fn validate_uncle_positions(
        &self,
        share_header: &ShareHeader,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        if share_header.uncles.is_empty() {
            return Ok(());
        }

        let parent_hash = share_header.prev_share_blockhash;
        let mut hashes = Vec::with_capacity(1 + share_header.uncles.len());
        hashes.push(parent_hash);
        hashes.extend_from_slice(&share_header.uncles);
        let metadata_by_hash: HashMap<BlockHash, BlockMetadata> = chain_store_handle
            .get_block_metadata_batch(&hashes)
            .map_err(|error| {
                ValidationError::store_access(format!(
                    "Failed to read metadata for uncle position check: {error}"
                ))
            })?
            .into_iter()
            .collect();

        let parent_height = metadata_by_hash
            .get(&parent_hash)
            .ok_or_else(|| {
                ValidationError::recoverable(format!(
                    "Parent share {parent_hash} metadata not found for uncle position check"
                ))
            })?
            .expected_height
            .ok_or_else(|| {
                ValidationError::recoverable(format!(
                    "Parent share {parent_hash} has no expected height for uncle position check"
                ))
            })?;
        let nephew_height = parent_height + 1;

        let (ancestors, uncles_listed_by_ancestors) =
            self.collect_recent_ancestors(parent_hash, chain_store_handle)?;

        for uncle in &share_header.uncles {
            let uncle_meta = metadata_by_hash.get(uncle).ok_or_else(|| {
                ValidationError::recoverable(format!(
                    "Uncle {uncle} metadata not found for position check"
                ))
            })?;
            let uncle_height = uncle_meta.expected_height.ok_or_else(|| {
                ValidationError::recoverable(format!(
                    "Uncle {uncle} has no expected height for position check"
                ))
            })?;

            if uncle_height >= nephew_height {
                return Err(ValidationError::consensus(format!(
                    "Uncle {uncle} at height {uncle_height} is not below nephew height {nephew_height}"
                )));
            }
            if nephew_height - uncle_height > MAX_UNCLES_DEPTH as u32 {
                return Err(ValidationError::consensus(format!(
                    "Uncle {uncle} at height {uncle_height} is more than {MAX_UNCLES_DEPTH} below nephew height {nephew_height}"
                )));
            }
            if ancestors.contains(uncle) {
                return Err(ValidationError::consensus(format!(
                    "Uncle {uncle} is an ancestor of the nephew"
                )));
            }
            if uncles_listed_by_ancestors.contains(uncle) {
                return Err(ValidationError::consensus(format!(
                    "Uncle {uncle} is already listed by an ancestor of the nephew"
                )));
            }
            let header =
                chain_store_handle
                    .get_share_header(uncle)
                    .map_err(|error| match error {
                        StoreError::NotFound(_) => ValidationError::recoverable(format!(
                            "Missing uncle header {uncle}: {error}"
                        )),
                        _ => ValidationError::store_access(format!(
                            "Failed to read uncle header {uncle}: {error}"
                        )),
                    })?;
            if !ancestors.contains(&header.prev_share_blockhash) {
                return Err(ValidationError::consensus(format!(
                    "Uncle {uncle} parent is not on nephew ancestry"
                )));
            }
        }
        Ok(())
    }

    /// Collect the nephew's ancestor hashes within `MAX_UNCLES_DEPTH` by
    /// following parent pointers from `parent_hash` (the nephew's direct
    /// parent), along with the uncles those ancestors list.
    ///
    /// Returns `(ancestors, uncles_listed_by_ancestors)`. The walk covers
    /// exactly the heights a valid uncle can occupy, so an uncle on the
    /// nephew's own ancestry is always in `ancestors`. Any ancestor that could
    /// have listed a valid uncle sits between the uncle and the nephew, inside
    /// the same walk, so an uncle already listed on this chain is always in
    /// `uncles_listed_by_ancestors`.
    fn collect_recent_ancestors(
        &self,
        parent_hash: BlockHash,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(HashSet<BlockHash>, HashSet<BlockHash>), ValidationError> {
        let mut ancestors = HashSet::with_capacity(MAX_UNCLES_DEPTH as usize);
        let mut uncles_listed_by_ancestors =
            HashSet::with_capacity(MAX_UNCLES_DEPTH as usize * MAX_UNCLES);
        let mut current = parent_hash;
        let mut steps = 0;
        while steps < MAX_UNCLES_DEPTH as usize && !is_terminal_blockhash(&current) {
            ancestors.insert(current);
            let header =
                chain_store_handle
                    .get_share_header(&current)
                    .map_err(|error| match error {
                        StoreError::NotFound(_) => ValidationError::recoverable(format!(
                            "Ancestor {current} header not found for uncle ancestry check"
                        )),
                        _ => ValidationError::store_access(format!(
                            "Failed to read ancestor {current}: {error}"
                        )),
                    })?;
            uncles_listed_by_ancestors.extend(header.uncles.iter().copied());
            current = header.prev_share_blockhash;
            steps += 1;
        }
        // The parent of a depth-three uncle is the fourth ancestor.
        if !is_terminal_blockhash(&current) {
            ancestors.insert(current);
        }
        Ok((ancestors, uncles_listed_by_ancestors))
    }

    /// Validate the bitcoin coinbase by reconstructing it from the share header
    /// fields and verifying the merkle root matches the bitcoin header.
    fn validate_bitcoin_coinbase(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
        pplns_window: Arc<RwLock<PplnsWindow>>,
    ) -> Result<(), ValidationError> {
        self.validate_bitcoin_payout(share, chain_store_handle, pplns_window)?;
        Ok(())
    }

    /// Validate the bitcoin coinbase against the PPLNS window distribution.
    ///
    /// Computes the expected distribution from the PPLNS window -- the
    /// `PPLNS_WINDOW_SHARES` shares below the share's parent that are mature
    /// for this share (see `COINBASE_MATURITY`) -- reconstructs
    /// the expected coinbase transaction, and verifies that the merkle
    /// root computed from the reconstructed coinbase and the template
    /// merkle branches matches the bitcoin header's merkle root.
    ///
    /// When prev_share_blockhash is not on the confirmed chain (e.g.
    /// during a candidate chain reorg), walks backward through the
    /// store to find the confirmed ancestor and includes the
    /// intermediate candidate entries in the distribution.
    fn validate_bitcoin_payout(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
        pplns_window: Arc<RwLock<PplnsWindow>>,
    ) -> Result<(), ValidationError> {
        let expected_outputs = {
            validate_no_header_cuts(&share.header)?;
            let sats = bitcoin_coinbase_value(&share.bitcoin_coinbase)?;
            cached_outputs(
                &pplns_window,
                chain_store_handle,
                share.header.prev_share_blockhash,
                sats,
                false,
            )
            .map_err(|error| match error {
                // The anchor is below the confirmed entries this node's window
                // retains, and the window's oldest entry only moves forward
                // with the confirmed tip, so no retry can bring it back into
                // range. Drop the share without a verdict.
                WindowError::InsufficientEntries { .. } => ValidationError::unresolvable(format!(
                    "Cannot resolve PPLNS window from prev_share_blockhash: {error}"
                )),
                // A store read failed or the ancestry is not stored yet; either
                // may resolve later.
                WindowError::ReadFailure(_) => ValidationError::recoverable(format!(
                    "Failed to resolve PPLNS window from prev_share_blockhash: {error}"
                )),
            })?
        };
        let expected_commitment_hash = ShareCommitment::from_share_block(share).hash();

        // The aux flags, extranonce, nanosecond timestamp, pool signature and
        // witness commitment are read back from the coinbase itself. The
        // admission gate has already matched its txid to the proof of work,
        // so these are the values the miner hashed; rebuilding with them and
        // comparing the whole coinbase leaves only the payouts, the height
        // and the commitment to disagree. The pool signature in particular is
        // a tag, not consensus: nodes configured with different signatures
        // must still agree on validity.
        let fields = parse_bitcoin_coinbase_fields(&share.bitcoin_coinbase).map_err(|error| {
            ValidationError::consensus(format!("Malformed bitcoin coinbase: {error}"))
        })?;
        let reconstructed_coinbase = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &expected_outputs,
            share.header.bitcoin_height as i64,
            fields.aux_flags,
            fields.witness_commitment.as_ref(),
            &fields.pool_signature,
            Some(expected_commitment_hash),
            fields.nsecs,
            Some(&fields.extranonce),
        )
        .map_err(|error| ValidationError::consensus(format!("Error building coinbase {error}")))?;

        if reconstructed_coinbase != share.bitcoin_coinbase {
            return Err(ValidationError::consensus(
                "Bitcoin coinbase is not the coinbase the PPLNS window and share fields imply",
            ));
        }

        let reconstructed_coinbase_txid = reconstructed_coinbase.compute_txid();
        let recomputed_root = compute_merkle_root_from_branches(
            reconstructed_coinbase_txid,
            &share.template_merkle_branches,
        );

        if recomputed_root != share.header.bitcoin_header.merkle_root {
            Err(ValidationError::consensus(
                "Coinbase and template merkle root don't match merkle root",
            ))
        } else {
            Ok(())
        }
    }

    /// Build the expected payout outputs from the PPLNS distribution, with the
    /// dust fold and output cap of `limits`.
    ///
    /// Rejects any share header with forbidden donation or fee cut fields, and
    /// returns an error when the PPLNS window is empty (bootstrap phase).
    #[cfg(test)]
    fn build_expected_outputs(
        share_header: &ShareHeader,
        window_weights: &WindowWeights,
        coinbase_value: u64,
        limits: &PayeeLimits,
    ) -> Result<Vec<OutputPair>, ValidationError> {
        validate_no_header_cuts(share_header)?;

        if window_weights.weights.is_empty() {
            return Err(ValidationError::consensus(
                "Can't build output from empty distribution. There should be at least one payout address",
            ));
        }

        let mut distribution = Vec::with_capacity(window_weights.weights.len() + 2);

        let remaining_after_donation = include_address_and_cut(
            &mut distribution,
            Amount::from_sat(coinbase_value),
            &share_header.donation_address,
            share_header.donation,
        );
        let remaining_after_fees = include_address_and_cut(
            &mut distribution,
            remaining_after_donation,
            &share_header.fee_address,
            share_header.fee,
        );

        append_window_distribution(
            window_weights,
            remaining_after_fees,
            limits,
            &mut distribution,
        )
        .map_err(|error| {
            ValidationError::consensus(format!("Failed to compute payout distribution: {error}"))
        })?;

        Ok(distribution)
    }
}

impl ShareValidator for DefaultShareValidator {
    fn validate_share_header(&self, share_header: &ShareHeader) -> Result<(), ValidationError> {
        self.validate_header_minimum_difficulty(share_header)
    }

    fn validate_coinbase_proof(
        &self,
        share_header: &ShareHeader,
        branch: &[TxMerkleNode],
    ) -> Result<(), ValidationError> {
        CoinbaseProof::verify(share_header, branch)
            .map_err(|error| ValidationError::consensus(format!("Invalid coinbase proof: {error}")))
    }

    fn validate_body_matches_header(&self, share: &ShareBlock) -> Result<(), ValidationError> {
        // The payee list is the one the header commits, and keeps the list
        // rules (TDR 05). Another list is a bad copy; a committed list that
        // breaks a rule is a bad block.
        let committed_root = share.header.coinbase_proof.payee_root;
        let body_root = payee_root(&share.payees);
        if body_root != committed_root {
            return Err(ValidationError::consensus(format!(
                "Payee list root {body_root} is not the {committed_root} its header commits"
            )));
        }
        check_payees(&share.payees)
            .map_err(|error| ValidationError::consensus(format!("Invalid payee list: {error}")))?;

        // The bitcoin coinbase is not in the block hash. Its txid has to be the
        // one the header's proof gives, which the proof of work commits to
        let proof_txid = share
            .header
            .coinbase_proof
            .coinbase_txid_for(&share.header)
            .map_err(|error| {
                ValidationError::consensus(format!("Invalid coinbase proof: {error}"))
            })?;
        let coinbase_txid = share.bitcoin_coinbase.compute_txid();
        if coinbase_txid != proof_txid {
            return Err(ValidationError::consensus(format!(
                "Bitcoin coinbase txid {coinbase_txid} is not the {proof_txid} its header's proof gives"
            )));
        }
        // A txid leaves out the witness, so the txid alone does not fix it.
        // Validate the coinbase has no witness, else an attacker can send
        // conflicting block txs with a coinbase that will make the block Invalid.
        if share
            .bitcoin_coinbase
            .input
            .iter()
            .any(|input| !input.witness.is_empty())
        {
            return Err(ValidationError::consensus(
                "Bitcoin coinbase carries a witness; it is carried as hashed, without one",
            ));
        }
        Ok(())
    }

    fn validate_block_size(&self, share: &ShareBlock) -> Result<(), ValidationError> {
        let total_size = share.bitcoin_coinbase.total_size();
        if total_size > BLOCK_TXS_SIZE_LIMIT as usize {
            return Err(ValidationError::consensus(format!(
                "Bitcoin coinbase size {total_size} exceeds limit of {BLOCK_TXS_SIZE_LIMIT}"
            )));
        }
        Ok(())
    }

    fn pool_difficulty(&self) -> &PoolDifficulty {
        &self.pool_difficulty
    }

    fn current_time_seconds(&self) -> u64 {
        self.time_provider.seconds_since_epoch()
    }

    fn validate_with_pool_difficulty(
        &self,
        share_header: &ShareHeader,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        let parent_hash = share_header.prev_share_blockhash;
        let parent_error = |error| match error {
            StoreError::NotFound(_) => ValidationError::recoverable(format!(
                "Parent share {parent_hash} not found in store"
            )),
            _ => ValidationError::store_access(format!(
                "Failed to read parent {parent_hash}: {error}"
            )),
        };
        let parent_header = chain_store_handle
            .get_share_header(&parent_hash)
            .map_err(parent_error)?;
        let parent_metadata = chain_store_handle
            .get_block_metadata(&parent_hash)
            .map_err(parent_error)?;

        let parent_height = parent_metadata.expected_height.ok_or_else(|| {
            ValidationError::recoverable(format!("Parent share {parent_hash} not found in store"))
        })?;

        let parent_time = parent_header.time;

        let calculated_target = self
            .pool_difficulty
            .calculate_target_clamped(parent_time, parent_height);
        let target = Target::from_compact(calculated_target);
        let bitcoin_block_hash = share_header.bitcoin_header.block_hash();

        // Ensure the advertised header bits match the calculated pool target.
        if share_header.bits != calculated_target {
            return Err(ValidationError::consensus(format!(
                "Share header bits {:#010x} does not match calculated pool target {:#010x}",
                share_header.bits.to_consensus(),
                calculated_target.to_consensus()
            )));
        }

        if !sim_overrides::pow_meets(target, bitcoin_block_hash) {
            return Err(ValidationError::consensus(format!(
                "Bitcoin block hash {bitcoin_block_hash} does not meet share target {target}"
            )));
        }

        Ok(())
    }

    fn validate_header_minimum_difficulty(
        &self,
        share_header: &ShareHeader,
    ) -> Result<(), ValidationError> {
        validate_no_header_cuts(share_header)?;

        if share_header.uncles.len() > MAX_UNCLES {
            return Err(ValidationError::consensus(format!(
                "Too many uncles: {} exceeds maximum of {}",
                share_header.uncles.len(),
                MAX_UNCLES
            )));
        }

        let declared_target = Target::from_compact(share_header.bits);
        let max_pool_target = Target::from_compact(CompactTarget::from_consensus(MAX_POOL_TARGET));
        if declared_target > max_pool_target {
            return Err(ValidationError::consensus(format!(
                "Share target {declared_target} is easier than maximum pool target {max_pool_target}"
            )));
        }

        let bitcoin_block_hash = share_header.bitcoin_header.block_hash();
        if !sim_overrides::pow_meets(declared_target, bitcoin_block_hash) {
            return Err(ValidationError::consensus(format!(
                "Bitcoin block hash {bitcoin_block_hash} does not meet declared target {declared_target}"
            )));
        }

        Ok(())
    }

    /// Validations run in parallel that don't require the chain context.
    fn validate_share_block(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        // A block re-delivered by a peer after it was already validated
        // reaches here again (process_share_block only short-circuits on
        // BlockValid and Invalid). Return Ok so organise_block gets another
        // chance to promote it without re-running validation.
        // Note: validate_and_emit also checks this before calling us,
        // but that check avoids duplicate organise/inv events, while
        // this one avoids redundant validation work if a caller bypasses
        // validate_and_emit.
        if chain_store_handle.has_status(&share.block_hash(), Status::BlockValid) {
            return Ok(());
        }
        validate_no_header_cuts(&share.header)?;
        self.validate_coinbase_proof(&share.header, &share.template_merkle_branches)?;
        self.validate_body_matches_header(share)?;
        self.validate_with_pool_difficulty(&share.header, chain_store_handle)?;
        self.validate_uncles(&share.header, chain_store_handle)?;
        self.validate_uncle_bodies_present(share, chain_store_handle)?;
        self.validate_block_size(share)?;
        Ok(())
    }

    fn validate_below_pplns_depth(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        if chain_store_handle.has_status(&share.block_hash(), Status::BlockValid) {
            return Ok(());
        }
        validate_no_header_cuts(&share.header)?;
        self.validate_coinbase_proof(&share.header, &share.template_merkle_branches)?;
        self.validate_body_matches_header(share)?;
        self.validate_with_pool_difficulty(&share.header, chain_store_handle)?;
        self.validate_uncles(&share.header, chain_store_handle)?;
        self.validate_timestamp(share, chain_store_handle, self.time_provider.as_ref())?;
        self.validate_block_size(share)?;
        Ok(())
    }

    fn validate_uncles(
        &self,
        share_header: &ShareHeader,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        if share_header.uncles.len() > MAX_UNCLES {
            return Err(ValidationError::consensus(format!(
                "Too many uncles: {} exceeds maximum of {}",
                share_header.uncles.len(),
                MAX_UNCLES
            )));
        }
        let unique_uncles: HashSet<&BlockHash> = share_header.uncles.iter().collect();
        if share_header.uncles.len() != unique_uncles.len() {
            return Err(ValidationError::consensus("Share has duplicate uncles"));
        }
        self.validate_uncle_positions(share_header, chain_store_handle)?;
        Ok(())
    }

    /// A share's time must be later than its parent's median time past
    /// (`median_time_past`) and no more than MAX_FUTURE_TIME_SECS ahead of
    /// local time.
    fn validate_timestamp(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
        time_provider: &dyn TimeProvider,
    ) -> Result<(), ValidationError> {
        validate_header_time(&share.header, time_provider.seconds_since_epoch(), || {
            median_time_past(chain_store_handle, share.header.prev_share_blockhash)
        })
    }

    /// Validation run before promotion, in sequence, as these need the chain
    /// context.
    fn validate_with_chain_context(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
        pplns_window: Arc<RwLock<PplnsWindow>>,
    ) -> Result<(), ValidationError> {
        self.validate_timestamp(share, chain_store_handle, self.time_provider.as_ref())?;
        self.validate_bitcoin_coinbase(share, chain_store_handle, pplns_window)
    }
}

/// A future timestamp can become valid as the local clock advances.
pub(crate) fn is_future_header(header: &ShareHeader, current_time: u64) -> bool {
    u64::from(header.time) > current_time.saturating_add(MAX_FUTURE_TIME_SECS)
}

/// Apply both timestamp rules, deferring future blocks before reading ancestors.
fn validate_header_time(
    header: &ShareHeader,
    current_time: u64,
    parent_median: impl FnOnce() -> Result<u32, ValidationError>,
) -> Result<(), ValidationError> {
    let share_timestamp = u64::from(header.time);
    if is_future_header(header, current_time) {
        return Err(ValidationError::recoverable(format!(
            "Share timestamp {share_timestamp} is more than {MAX_FUTURE_TIME_SECS} seconds ahead of local time {current_time}"
        )));
    }
    validate_header_median(header, parent_median()?)
}

/// Require a strict increase over the parent median in sync and block validation.
pub(crate) fn validate_header_median(
    header: &ShareHeader,
    median: u32,
) -> Result<(), ValidationError> {
    if header.time <= median {
        return Err(ValidationError::consensus(format!(
            "Share timestamp {} is not greater than median time past {median}",
            header.time
        )));
    }
    Ok(())
}

/// The median time past of `parent`: the median timestamp of up to
/// MTP_WINDOW headers, `parent`'s and its ancestors'. A share built on
/// `parent` must have a later time. Walks the prev-pointer chain (not the
/// confirmed index) so the median is stable even when the parent leads or
/// forks off the confirmed tip; stops at genesis (all-zeros prev) or after
/// MTP_WINDOW headers.
pub fn median_time_past(
    chain_store_handle: &ChainStoreHandle,
    parent: BlockHash,
) -> Result<u32, ValidationError> {
    median_time_past_with(parent, |hash| {
        let header = chain_store_handle.get_share_header(hash)?;
        Ok((header.time, header.prev_share_blockhash))
    })
}

/// Follow parent links, allowing header sync to supply uncommitted ancestors.
pub(crate) fn median_time_past_with(
    parent: BlockHash,
    mut lookup: impl FnMut(&BlockHash) -> Result<(u32, BlockHash), StoreError>,
) -> Result<u32, ValidationError> {
    let mut ancestor_times = Vec::with_capacity(MTP_WINDOW);
    let mut current = parent;
    while ancestor_times.len() < MTP_WINDOW && !is_terminal_blockhash(&current) {
        let (time, previous) = lookup(&current).map_err(|err| match err {
            StoreError::NotFound(_) => ValidationError::recoverable(format!(
                "Ancestor header {current} for MTP check is not in the store: {err}"
            )),
            _ => ValidationError::store_access(format!(
                "Failed to fetch ancestor header {current} for MTP check: {err}"
            )),
        })?;
        ancestor_times.push(time);
        current = previous;
    }
    // The walk is empty only when the loop never ran, which needs a terminal
    // (all-zeros) parent pointer: a share claiming to have no parent. The
    // organise worker drops those before validation, because parent_state()
    // finds no metadata for the terminal hash and reports the parent
    // Unknown. So this is a fatal error.
    if ancestor_times.is_empty() {
        return Err(ValidationError::store_access(format!(
            "No ancestor headers found for MTP check from parent {parent}"
        )));
    }
    ancestor_times.sort_unstable();
    Ok(ancestor_times[ancestor_times.len() / 2])
}

// Mock for DefaultShareValidator using mockall.
// Use with #[mockall_double::double] to swap real type for mock in tests.
#[cfg(test)]
mockall::mock! {
    pub DefaultShareValidator {
    }

    impl ShareValidator for DefaultShareValidator {
        fn validate_share_header(
            &self,
            share_header: &ShareHeader,
        ) -> Result<(), ValidationError>;

        fn validate_with_pool_difficulty(
            &self,
            share_header: &ShareHeader,
            chain_store_handle: &ChainStoreHandle,
        ) -> Result<(), ValidationError>;

        fn validate_share_block(
            &self,
            share: &ShareBlock,
            chain_store_handle: &ChainStoreHandle,
        ) -> Result<(), ValidationError>;

        fn validate_below_pplns_depth(
            &self,
            share: &ShareBlock,
            chain_store_handle: &ChainStoreHandle,
        ) -> Result<(), ValidationError>;

        fn validate_uncles(
            &self,
            share_header: &ShareHeader,
            chain_store_handle: &ChainStoreHandle,
        ) -> Result<(), ValidationError>;

        fn validate_timestamp(
            &self,
            share: &ShareBlock,
            chain_store_handle: &ChainStoreHandle,
            time_provider: &dyn TimeProvider,
        ) -> Result<(), ValidationError>;

        fn validate_with_chain_context(
            &self,
            share: &ShareBlock,
            chain_store_handle: &ChainStoreHandle,
            pplns_window: Arc<RwLock<PplnsWindow>>,
        ) -> Result<(), ValidationError>;

        fn validate_header_minimum_difficulty(
            &self,
            share_header: &ShareHeader,
        ) -> Result<(), ValidationError>;

        fn validate_coinbase_proof(
            &self,
            share_header: &ShareHeader,
            branch: &[TxMerkleNode],
        ) -> Result<(), ValidationError>;

        fn validate_body_matches_header(&self, share: &ShareBlock) -> Result<(), ValidationError>;

        fn validate_block_size(&self, share: &ShareBlock) -> Result<(), ValidationError>;

        fn pool_difficulty(&self) -> &PoolDifficulty;
        fn current_time_seconds(&self) -> u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounting::payout::sharechain_pplns::pplns_window::PRUNE_DEPTH;
    use crate::store::prune_blocks::prune_height_for_tip;

    use crate::shares::payee::Payee;
    use crate::shares::share_commitment::ShareCommitment;
    use crate::shares::witness_commitment::WitnessCommitment;
    use crate::store::block_tx_metadata::{BlockMetadata, ChainMembership};
    use crate::store::writer::StoreError;
    use crate::stratum::work::block_template::BlockTemplate;
    use crate::stratum::work::coinbase::{EXTRANONCE1_SIZE, EXTRANONCE2_SIZE};
    use crate::stratum::work::gbt::build_merkle_branches_for_template;
    use crate::test_utils::{
        TEST_COINBASE_NSECS, TestShareBlockBuilder, build_block_from_work_components,
        genesis_for_tests, load_share_headers_test_data, make_test_address,
        parse_address_from_string, setup_pool_difficulty_mocks,
    };
    use crate::utils::time_provider::TestTimeProvider;
    use bitcoin::pow::Work;
    use bitcoin::script::PushBytesBuf;
    use bitcoin::transaction::Version;
    use bitcoin::{BlockHash, Network, ScriptBuf, hashes::Hash};
    use mockall::predicate::*;
    use std::collections::HashMap;
    use std::sync::{Arc, RwLock};
    use std::time::SystemTime;

    #[test]
    fn zero_cut_values_are_absent_but_addresses_still_forbidden() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.donation = Some(0);
        header.fee = Some(0);
        assert!(validate_no_header_cuts(&header).is_ok());
        header.fee_address = Some(header.miner_bitcoin_address.clone());
        assert!(validate_no_header_cuts(&header).is_err());
    }

    #[test]
    fn cold_sync_pads_three_heights_and_never_requires_a_pruned_uncle() {
        let tip = 300_000;
        let first = tip - PAYOUT_DEPTH as u32 + 1;
        assert!(!is_within_payout_depth(first - 4, tip));
        assert!(is_within_payout_depth(first - 3, tip));
        assert!(is_within_payout_depth(first - 2, tip));
        assert!(is_within_payout_depth(first - 1, tip));
        assert!(is_within_payout_depth(first, tip));
        assert!(is_within_payout_depth(first + 1, tip));
        assert!(is_within_payout_depth(first + 2, tip));
        assert!(is_within_payout_depth(first + 3, tip));
        let prune_depth = PRUNE_DEPTH as u32;
        assert_eq!(prune_height_for_tip(prune_depth), 0);
        assert_eq!(prune_height_for_tip(prune_depth + 1), 1);
        assert!(first - 6 >= prune_height_for_tip(tip));
    }

    fn validator() -> DefaultShareValidator {
        DefaultShareValidator::new(PoolDifficulty::default())
    }

    fn validator_with(pool_difficulty: PoolDifficulty) -> DefaultShareValidator {
        DefaultShareValidator::new(pool_difficulty)
    }

    fn metadata_at_height(height: u32) -> BlockMetadata {
        BlockMetadata {
            expected_height: Some(height),
            chain_work: Work::from_le_bytes([0u8; 32]),
            status: Status::BlockValid,
            chain: ChainMembership::Confirmed,
        }
    }

    #[tokio::test]
    async fn test_validate_timestamp_should_fail_when_not_greater_than_mtp() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(share.header.time).unwrap());

        // 11 ancestor headers with times centred on share.header.time so the
        // median equals it. Linked by prev pointers so validate_timestamp's walk
        // traverses them; the oldest has an all-zeros prev (genesis).
        let share_time = share.header.time;
        let mut headers: HashMap<BlockHash, ShareHeader> = HashMap::new();
        let mut prev = BlockHash::all_zeros();
        for offset in 0..MTP_WINDOW as i32 {
            let mut ancestor = TestShareBlockBuilder::new()
                .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
                .prev_share_blockhash(prev.to_string())
                .nonce(0xe9690000 + offset as u32)
                .build();
            ancestor.header.time = (share_time as i32 + offset - MTP_WINDOW as i32 / 2) as u32;
            prev = ancestor.block_hash();
            headers.insert(prev, ancestor.header);
        }
        share.header.prev_share_blockhash = prev;

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                headers
                    .get(hash)
                    .cloned()
                    .ok_or_else(|| StoreError::NotFound(hash.to_string()))
            });

        let median = share_time;
        let error = validator()
            .validate_timestamp(&share, &chain_store_handle, &time_provider)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "Share timestamp {} is not greater than median time past {median}",
                share.header.time as u64
            )
        );
    }

    #[tokio::test]
    async fn test_validate_timestamp_should_fail_for_future_timestamp() {
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        let local_time = share.header.time as u64 - (MAX_FUTURE_TIME_SECS + 1);
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(local_time as u32).unwrap());

        let chain_store_handle = ChainStoreHandle::default();
        let error = validator()
            .validate_timestamp(&share, &chain_store_handle, &time_provider)
            .unwrap_err();
        assert!(
            error.to_string().contains("seconds ahead of local time"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn test_validate_timestamp_should_succeed_for_valid_timestamp() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(share.header.time).unwrap());

        // 11 ancestors all strictly older than share.header.time so the median
        // is below it. Linked by prev pointers for validate_timestamp's walk.
        let share_time = share.header.time;
        let mut headers: HashMap<BlockHash, ShareHeader> = HashMap::new();
        let mut prev = BlockHash::all_zeros();
        for offset in (1..=MTP_WINDOW as u32).rev() {
            let mut ancestor = TestShareBlockBuilder::new()
                .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
                .prev_share_blockhash(prev.to_string())
                .nonce(0xe9690000 + offset)
                .build();
            ancestor.header.time = share_time - offset;
            prev = ancestor.block_hash();
            headers.insert(prev, ancestor.header);
        }
        share.header.prev_share_blockhash = prev;

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                headers
                    .get(hash)
                    .cloned()
                    .ok_or_else(|| StoreError::NotFound(hash.to_string()))
            });

        assert!(
            validator()
                .validate_timestamp(&share, &chain_store_handle, &time_provider)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_validate_timestamp_fails_when_ancestor_header_missing() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(share.header.time).unwrap());

        // Parent header is not in the store, so the MTP walk cannot proceed.
        share.header.prev_share_blockhash = BlockHash::from_byte_array([7u8; 32]);
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_share_header()
            .returning(|hash| Err(StoreError::NotFound(hash.to_string())));

        let error = validator()
            .validate_timestamp(&share, &chain_store_handle, &time_provider)
            .unwrap_err();
        assert!(
            error.to_string().contains("is not in the store"),
            "unexpected error: {error}"
        );
        // A header this node has not synced is not corruption: classifying it
        // StoreAccess would make the organise worker treat it as fatal.
        assert_eq!(error.kind(), FailureKind::Recoverable);
    }

    #[tokio::test]
    async fn test_validate_timestamp_store_read_failure_is_store_access() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(share.header.time).unwrap());

        share.header.prev_share_blockhash = BlockHash::from_byte_array([7u8; 32]);
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_share_header()
            .returning(|_hash| Err(StoreError::Database("rocksdb read failed".to_string())));

        let error = validator()
            .validate_timestamp(&share, &chain_store_handle, &time_provider)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::StoreAccess);
    }

    #[tokio::test]
    async fn test_validate_timestamp_succeeds_with_fewer_than_window_ancestors() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(share.header.time).unwrap());

        // Only 3 ancestors before genesis: the walk stops at the all-zeros prev
        // and the median is taken over the 3 available times.
        let share_time = share.header.time;
        let mut headers: HashMap<BlockHash, ShareHeader> = HashMap::new();
        let mut prev = BlockHash::all_zeros();
        for offset in (1..=3u32).rev() {
            let mut ancestor = TestShareBlockBuilder::new()
                .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
                .prev_share_blockhash(prev.to_string())
                .nonce(0xe9690000 + offset)
                .build();
            ancestor.header.time = share_time - offset;
            prev = ancestor.block_hash();
            headers.insert(prev, ancestor.header);
        }
        share.header.prev_share_blockhash = prev;

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                headers
                    .get(hash)
                    .cloned()
                    .ok_or_else(|| StoreError::NotFound(hash.to_string()))
            });

        assert!(
            validator()
                .validate_timestamp(&share, &chain_store_handle, &time_provider)
                .is_ok()
        );
    }

    use crate::test_utils::{PUBKEY_2G, PUBKEY_3G, PUBKEY_4G, PUBKEY_5G, PUBKEY_G};

    #[tokio::test]
    async fn test_validate_uncles_valid() {
        let fork = TestShareBlockBuilder::new().nonce(555).build();
        let parent = TestShareBlockBuilder::new()
            .nonce(558)
            .prev_share_blockhash(fork.block_hash().to_string())
            .build();
        let parent_hash = parent.block_hash();

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle.expect_get_share_header().returning({
            let fork = fork.clone();
            let parent = parent.clone();
            move |hash| {
                if *hash == fork.block_hash() {
                    Ok(fork.header.clone())
                } else {
                    Ok(parent.header.clone())
                }
            }
        });

        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork.block_hash().to_string())
            .miner_pubkey(PUBKEY_G)
            .build();
        let uncle2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork.block_hash().to_string())
            .miner_pubkey(PUBKEY_2G)
            .build();
        let uncle3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork.block_hash().to_string())
            .miner_pubkey(PUBKEY_3G)
            .build();

        // All uncles exist
        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|hashes| {
                Ok(hashes
                    .iter()
                    .map(|h| (*h, metadata_at_height(20)))
                    .collect())
            });

        let valid_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![
                uncle1.block_hash(),
                uncle2.block_hash(),
                uncle3.block_hash(),
            ])
            .miner_pubkey(PUBKEY_G)
            .build();

        assert!(
            validator()
                .validate_uncles(&valid_share.header, &chain_store_handle)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_validate_uncles_too_many() {
        let chain_store_handle = ChainStoreHandle::default();

        let uncle1 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let uncle2 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_2G).build();
        let uncle3 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_3G).build();
        let uncle4 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_4G).build();

        let invalid_share = TestShareBlockBuilder::new()
            .uncles(vec![
                uncle1.block_hash(),
                uncle2.block_hash(),
                uncle3.block_hash(),
                uncle4.block_hash(),
            ])
            .miner_pubkey(PUBKEY_G)
            .build();

        let result = validator().validate_uncles(&invalid_share.header, &chain_store_handle);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Too many uncles"));
    }

    #[tokio::test]
    async fn test_validate_uncles_duplicate() {
        let chain_store_handle = ChainStoreHandle::default();

        let uncle1 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();

        let invalid_share = TestShareBlockBuilder::new()
            .uncles(vec![uncle1.block_hash(), uncle1.block_hash()])
            .miner_pubkey(PUBKEY_G)
            .build();

        let result = validator().validate_uncles(&invalid_share.header, &chain_store_handle);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("duplicate uncles"));
    }

    /// An uncle whose block body is missing is not judged by the chain-shape
    /// rules, which must stay a pure function of the chain rather than of what
    /// this node happens to hold.
    #[tokio::test]
    async fn test_validate_uncle_bodies_present_requires_the_body() {
        let mut chain_store_handle = ChainStoreHandle::default();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| false);

        let non_existent_hash = "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb7"
            .parse::<BlockHash>()
            .unwrap();

        let invalid_share = TestShareBlockBuilder::new()
            .uncles(vec![non_existent_hash])
            .miner_pubkey(PUBKEY_G)
            .build();

        let error = validator()
            .validate_uncle_bodies_present(&invalid_share, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Recoverable);
        assert!(error.to_string().contains("not found in store"));
    }

    /// Uncle acceptance does not consult whether an uncle's body is stored.
    ///
    /// That is node-local state, not chain shape, and it is what the below-zone
    /// tier must not be held to: the BlockReceiver admits a block whose uncle
    /// sits below `prune_height` because such bodies are never fetched, so
    /// requiring one here left the block stored and permanently unvalidatable,
    /// waiting on data nothing will ever request.
    #[tokio::test]
    async fn test_validate_uncles_does_not_require_uncle_bodies() {
        let fork = TestShareBlockBuilder::new().nonce(555).build();
        let parent = TestShareBlockBuilder::new()
            .nonce(558)
            .prev_share_blockhash(fork.block_hash().to_string())
            .build();
        let parent_hash = parent.block_hash();

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle.expect_get_share_header().returning({
            let fork = fork.clone();
            let parent = parent.clone();
            move |hash| {
                if *hash == fork.block_hash() {
                    Ok(fork.header.clone())
                } else {
                    Ok(parent.header.clone())
                }
            }
        });
        chain_store_handle.expect_share_block_exists().never();

        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork.block_hash().to_string())
            .miner_pubkey(PUBKEY_G)
            .build();
        let uncle_hash = uncle.block_hash();
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| (*hash, metadata_at_height(20)))
                    .collect())
            });

        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_2G)
            .build();

        validator()
            .validate_uncles(&share.header, &chain_store_handle)
            .expect("chain-shape acceptance must not depend on stored bodies");
    }

    #[tokio::test]
    async fn test_validate_uncles_rejects_ancestor() {
        let mut chain_store_handle = ChainStoreHandle::default();

        // The uncle is the nephew's grandparent -- on its own ancestry, which
        // would be double-counted in the payout window.
        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let uncle_hash = uncle.block_hash();
        let parent = TestShareBlockBuilder::new()
            .prev_share_blockhash(uncle_hash.to_string())
            .miner_pubkey(PUBKEY_2G)
            .build();
        let parent_hash = parent.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // Parent at height 20 -> nephew at 21; uncle (grandparent) at 19, depth 2.
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let height = if *hash == uncle_hash { 19 } else { 20 };
                        (*hash, metadata_at_height(height))
                    })
                    .collect())
            });
        // Ancestry walk: parent -> uncle (grandparent) -> genesis sentinel.
        let parent_header = parent.header.clone();
        let uncle_header = uncle.header.clone();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                if *hash == parent_hash {
                    Ok(parent_header.clone())
                } else {
                    Ok(uncle_header.clone())
                }
            });

        let invalid_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_3G)
            .build();

        let error = validator()
            .validate_uncles(&invalid_share.header, &chain_store_handle)
            .unwrap_err();
        // A rule violation with all data present is a Consensus failure.
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(error.to_string().contains("is an ancestor of the nephew"));
    }

    /// A uncle-position check that cannot read the parent's metadata is a
    /// Recoverable failure (a stage-1 dependency that can still arrive), not a
    /// consensus violation and not fatal -- the block is retried when the data
    /// lands, never marked Invalid.
    #[tokio::test]
    async fn test_validate_uncle_positions_missing_parent_is_recoverable() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // The batch returns nothing, so the parent's metadata is missing.
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|_| Ok(Vec::new()));

        let share = TestShareBlockBuilder::new()
            .uncles(vec![uncle.block_hash()])
            .miner_pubkey(PUBKEY_2G)
            .build();

        let error = validator()
            .validate_uncles(&share.header, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Recoverable);
        assert!(error.to_string().contains("metadata not found"));
    }

    #[test]
    fn uncle_at_allowed_height_with_foreign_parent_fails_consensus() {
        let fork = TestShareBlockBuilder::new().nonce(555).build();
        let parent = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork.block_hash().to_string())
            .nonce(558)
            .build();
        let foreign = TestShareBlockBuilder::new().nonce(559).build();
        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(foreign.block_hash().to_string())
            .nonce(560)
            .build();
        let parent_hash = parent.block_hash();
        let uncle_hash = uncle.block_hash();
        let nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .build();
        let mut store = ChainStoreHandle::default();
        store.expect_get_block_metadata_batch().returning(move |_| {
            Ok(vec![
                (parent_hash, metadata_at_height(20)),
                (uncle_hash, metadata_at_height(20)),
            ])
        });
        store.expect_get_share_header().returning(move |hash| {
            if *hash == parent_hash {
                Ok(parent.header.clone())
            } else if *hash == uncle_hash {
                Ok(uncle.header.clone())
            } else {
                assert_eq!(*hash, fork.block_hash());
                Ok(fork.header.clone())
            }
        });
        let error = validator()
            .validate_uncles(&nephew.header, &store)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error
                .to_string()
                .contains("parent is not on nephew ancestry")
        );
    }

    #[tokio::test]
    async fn test_validate_uncles_allows_non_ancestor() {
        let fork = TestShareBlockBuilder::new().nonce(555).build();
        let parent = TestShareBlockBuilder::new()
            .nonce(558)
            .prev_share_blockhash(fork.block_hash().to_string())
            .build();
        let parent_hash = parent.block_hash();

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle.expect_get_share_header().returning({
            let fork = fork.clone();
            let parent = parent.clone();
            move |hash| {
                if *hash == fork.block_hash() {
                    Ok(fork.header.clone())
                } else {
                    Ok(parent.header.clone())
                }
            }
        });

        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork.block_hash().to_string())
            .miner_pubkey(PUBKEY_G)
            .build();
        let uncle_hash = uncle.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|hashes| {
                Ok(hashes
                    .iter()
                    .map(|h| (*h, metadata_at_height(20)))
                    .collect())
            });

        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_2G)
            .build();

        assert!(
            validator()
                .validate_uncles(&share.header, &chain_store_handle)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_validate_uncles_rejects_too_deep() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let uncle_hash = uncle.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // Parent (all-zeros) at height 20 -> nephew at 21; uncle at 17 is 4
        // heights below, deeper than MAX_UNCLES_DEPTH (3).
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let height = if *hash == uncle_hash { 17 } else { 20 };
                        (*hash, metadata_at_height(height))
                    })
                    .collect())
            });

        let invalid_share = TestShareBlockBuilder::new()
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_G)
            .build();

        let result = validator().validate_uncles(&invalid_share.header, &chain_store_handle);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("more than 3 below nephew height")
        );
    }

    #[tokio::test]
    async fn test_validate_uncles_rejects_not_below_nephew() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let uncle_hash = uncle.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // Parent (all-zeros) at height 20 -> nephew at 21; uncle also at 21 is
        // not strictly below the nephew (a sibling height, not an ancestor).
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let height = if *hash == uncle_hash { 21 } else { 20 };
                        (*hash, metadata_at_height(height))
                    })
                    .collect())
            });

        let invalid_share = TestShareBlockBuilder::new()
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_G)
            .build();

        let result = validator().validate_uncles(&invalid_share.header, &chain_store_handle);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("not below nephew height")
        );
    }

    #[tokio::test]
    async fn test_validate_uncles_allows_max_depth_boundary() {
        let fork = TestShareBlockBuilder::new().nonce(555).build();
        let lower = TestShareBlockBuilder::new()
            .nonce(556)
            .prev_share_blockhash(fork.block_hash().to_string())
            .build();
        let middle = TestShareBlockBuilder::new()
            .nonce(557)
            .prev_share_blockhash(lower.block_hash().to_string())
            .build();
        let parent = TestShareBlockBuilder::new()
            .nonce(558)
            .prev_share_blockhash(middle.block_hash().to_string())
            .build();
        let parent_hash = parent.block_hash();

        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork.block_hash().to_string())
            .miner_pubkey(PUBKEY_G)
            .build();
        let uncle_hash = uncle.block_hash();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle.expect_get_share_header().returning({
            let fork = fork.clone();
            let parent = parent.clone();
            move |hash| {
                if *hash == fork.block_hash() {
                    Ok(fork.header.clone())
                } else if *hash == lower.block_hash() {
                    Ok(lower.header.clone())
                } else if *hash == middle.block_hash() {
                    Ok(middle.header.clone())
                } else if *hash == uncle_hash {
                    Ok(uncle.header.clone())
                } else {
                    Ok(parent.header.clone())
                }
            }
        });

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // exactly MAX_UNCLES_DEPTH (3) heights below, the deepest allowed.
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let height = if *hash == uncle_hash { 18 } else { 20 };
                        (*hash, metadata_at_height(height))
                    })
                    .collect())
            });

        let valid_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_G)
            .build();

        assert!(
            validator()
                .validate_uncles(&valid_share.header, &chain_store_handle)
                .is_ok()
        );
    }

    /// An uncle already listed by the nephew's parent is rejected as
    /// it would have its work and payout counted twice on one chain.
    #[tokio::test]
    async fn test_validate_uncles_rejects_uncle_listed_by_parent() {
        let mut chain_store_handle = ChainStoreHandle::default();

        // grandparent (h:19) <- parent (h:20, lists uncle) <- nephew (h:21).
        // The uncle (h:19) is the grandparent's sibling.
        let grandparent = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let grandparent_hash = grandparent.block_hash();
        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_2G).build();
        let uncle_hash = uncle.block_hash();
        let parent = TestShareBlockBuilder::new()
            .prev_share_blockhash(grandparent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_3G)
            .build();
        let parent_hash = parent.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let height = if *hash == uncle_hash { 19 } else { 20 };
                        (*hash, metadata_at_height(height))
                    })
                    .collect())
            });
        // Ancestry walk: parent -> grandparent -> genesis sentinel.
        let parent_header = parent.header.clone();
        let grandparent_header = grandparent.header.clone();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                if *hash == parent_hash {
                    Ok(parent_header.clone())
                } else {
                    Ok(grandparent_header.clone())
                }
            });

        let invalid_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_4G)
            .build();

        let error = validator()
            .validate_uncles(&invalid_share.header, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error
                .to_string()
                .contains("already listed by an ancestor of the nephew")
        );
    }

    /// The reuse check covers every ancestor that could have listed the uncle,
    /// not only the parent.
    #[tokio::test]
    async fn test_validate_uncles_rejects_uncle_listed_by_grandparent() {
        let mut chain_store_handle = ChainStoreHandle::default();

        // great-grandparent (h:18) <- grandparent (h:19, lists uncle)
        // <- parent (h:20) <- nephew (h:21). The uncle (h:18) is the
        // great-grandparent's sibling, MAX_UNCLES_DEPTH below the nephew.
        let great_grandparent = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let great_grandparent_hash = great_grandparent.block_hash();
        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_2G).build();
        let uncle_hash = uncle.block_hash();
        let grandparent = TestShareBlockBuilder::new()
            .prev_share_blockhash(great_grandparent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_3G)
            .build();
        let grandparent_hash = grandparent.block_hash();
        let parent = TestShareBlockBuilder::new()
            .prev_share_blockhash(grandparent_hash.to_string())
            .miner_pubkey(PUBKEY_4G)
            .build();
        let parent_hash = parent.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let height = if *hash == uncle_hash { 18 } else { 20 };
                        (*hash, metadata_at_height(height))
                    })
                    .collect())
            });
        // Ancestry walk: parent -> grandparent -> great-grandparent.
        let parent_header = parent.header.clone();
        let grandparent_header = grandparent.header.clone();
        let great_grandparent_header = great_grandparent.header.clone();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                if *hash == parent_hash {
                    Ok(parent_header.clone())
                } else if *hash == grandparent_hash {
                    Ok(grandparent_header.clone())
                } else {
                    Ok(great_grandparent_header.clone())
                }
            });

        let invalid_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_5G)
            .build();

        let error = validator()
            .validate_uncles(&invalid_share.header, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error
                .to_string()
                .contains("already listed by an ancestor of the nephew")
        );
    }

    /// Two nephews racing at the same height may both list the same uncle:
    /// neither is an ancestor of the other, so neither share is rejected.
    #[tokio::test]
    async fn test_validate_uncles_allows_sibling_nephews_listing_same_uncle() {
        let mut chain_store_handle = ChainStoreHandle::default();

        // parent (h:20) has two children, both at h:21, both listing the
        // uncle (h:20, the parent's sibling).
        let grandparent = TestShareBlockBuilder::new().nonce(555).build();
        let parent = TestShareBlockBuilder::new()
            .prev_share_blockhash(grandparent.block_hash().to_string())
            .miner_pubkey(PUBKEY_G)
            .build();
        let parent_hash = parent.block_hash();
        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(grandparent.block_hash().to_string())
            .miner_pubkey(PUBKEY_2G)
            .build();
        let uncle_hash = uncle.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| (*hash, metadata_at_height(20)))
                    .collect())
            });
        // Ancestry walk: parent -> grandparent -> genesis sentinel.
        let parent_header = parent.header.clone();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                if *hash == grandparent.block_hash() {
                    Ok(grandparent.header.clone())
                } else if *hash == uncle_hash {
                    Ok(uncle.header.clone())
                } else {
                    Ok(parent_header.clone())
                }
            });

        let first_nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_3G)
            .build();
        let second_nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_4G)
            .build();

        assert!(
            validator()
                .validate_uncles(&first_nephew.header, &chain_store_handle)
                .is_ok()
        );
        assert!(
            validator()
                .validate_uncles(&second_nephew.header, &chain_store_handle)
                .is_ok()
        );
    }

    /// The losing nephew of a race can itself be an uncle on the winning chain,
    /// even though both nephews listed the same uncle. Only uncles listed by
    /// ancestors count, not uncles listed by uncles.
    #[tokio::test]
    async fn test_validate_uncles_allows_losing_nephew_as_uncle() {
        let mut chain_store_handle = ChainStoreHandle::default();

        // parent (h:20) <- winning_nephew (h:21, lists shared_uncle)
        //               <- losing_nephew (h:21, lists shared_uncle)
        // share (h:22) builds on winning_nephew and lists losing_nephew.
        let parent = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let parent_hash = parent.block_hash();
        let shared_uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_2G).build();
        let shared_uncle_hash = shared_uncle.block_hash();
        let winning_nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![shared_uncle_hash])
            .miner_pubkey(PUBKEY_3G)
            .build();
        let winning_nephew_hash = winning_nephew.block_hash();
        let losing_nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![shared_uncle_hash])
            .miner_pubkey(PUBKEY_4G)
            .build();
        let losing_nephew_hash = losing_nephew.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // Both nephews at h:21, so the share is at h:22.
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| (*hash, metadata_at_height(21)))
                    .collect())
            });
        // Ancestry walk: winning_nephew -> parent -> genesis sentinel.
        let winning_nephew_header = winning_nephew.header.clone();
        let parent_header = parent.header.clone();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                if *hash == losing_nephew_hash {
                    Ok(losing_nephew.header.clone())
                } else if *hash == winning_nephew_hash {
                    Ok(winning_nephew_header.clone())
                } else {
                    Ok(parent_header.clone())
                }
            });

        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(winning_nephew_hash.to_string())
            .uncles(vec![losing_nephew_hash])
            .miner_pubkey(PUBKEY_5G)
            .build();

        assert!(
            validator()
                .validate_uncles(&share.header, &chain_store_handle)
                .is_ok()
        );
    }

    #[test_log::test(tokio::test)]
    async fn test_validate_share() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let share_block = build_block_from_work_components(
            "../p2poolv2_tests/test_data/validation/stratum/b/",
            TEST_COINBASE_NSECS,
        );

        // Mark as BlockValid so validate_with_pool_difficulty is skipped.
        // The test fixture's bitcoin header doesn't have valid PoW against
        // pool difficulty. Pool difficulty is tested in dedicated tests.
        chain_store_handle
            .expect_has_status()
            .returning(|_, _| true);
        chain_store_handle
            .expect_add_share_block()
            .with(mockall::predicate::eq(share_block.clone()))
            .returning(|_| Ok(()));
        chain_store_handle
            .expect_get_share()
            .with(eq(bitcoin::BlockHash::all_zeros()))
            .returning(|_| Some(genesis_for_tests()));

        let validator = DefaultShareValidator::new(PoolDifficulty::default());
        let result = validator.validate_share_block(&share_block, &chain_store_handle);

        assert!(result.is_ok(), "Expected Ok, got: {:?}", result.err());
    }

    #[test]
    fn test_validate_share_block_returns_ok_for_block_valid_status() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        chain_store_handle
            .expect_has_status()
            .returning(|_, _| true);

        let result = validator().validate_share_block(&share_block, &chain_store_handle);
        assert!(
            result.is_ok(),
            "Expected Ok for BlockValid status, got: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_validate_below_pplns_depth_returns_ok_for_block_valid_status() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let share_block = TestShareBlockBuilder::new().build();

        chain_store_handle
            .expect_has_status()
            .returning(|_, _| true);

        let result = validator().validate_below_pplns_depth(&share_block, &chain_store_handle);
        assert!(
            result.is_ok(),
            "Expected Ok for BlockValid status, got: {:?}",
            result.err()
        );
    }

    #[test_log::test(tokio::test)]
    async fn test_validate_below_pplns_depth_passes_with_fixture_block() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let share_block = build_block_from_work_components(
            "../p2poolv2_tests/test_data/validation/stratum/b/",
            TEST_COINBASE_NSECS,
        );

        // Mark as BlockValid so validate_with_pool_difficulty is skipped.
        // The test fixture's bitcoin header doesn't have valid PoW against
        // pool difficulty. Pool difficulty is tested in dedicated tests.
        chain_store_handle
            .expect_has_status()
            .returning(|_, _| true);

        let result = validator().validate_below_pplns_depth(&share_block, &chain_store_handle);
        assert!(result.is_ok(), "Expected Ok, got: {:?}", result.err());
    }

    /// Below the PPLNS depth the body check still runs: a block whose
    /// header proof verifies but whose body carries a list other than the
    /// one it commits is rejected.
    #[test]
    fn test_validate_below_pplns_depth_rejects_payee_root_mismatch() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let mut share_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(
                "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb5".to_string(),
            )
            .build();
        share_block.payees = vec![Payee {
            script: ScriptBuf::from_hex("00141111111111111111111111111111111111111111").unwrap(),
            part: 1,
        }];

        chain_store_handle
            .expect_has_status()
            .returning(|_, _| false);

        let error = validator()
            .validate_below_pplns_depth(&share_block, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("Payee list root"),
            "unexpected error: {error}"
        );
    }

    /// The coinbase proof binds every share field to the bitcoin header's proof
    /// of work, so a bitcoin header replayed under another parent is rejected
    /// at the gate.
    ///
    /// `validate_header_minimum_difficulty` reads only the uncle count, the
    /// declared bits and `bitcoin_header.block_hash()`, so it cannot tell the
    /// two apart. `validate_coinbase_proof` rebuilds the commitment from the
    /// share fields and checks it ends the coinbase the bitcoin header commits
    /// to -- needing neither the body nor the PPLNS window.
    #[test]
    fn test_coinbase_proof_rejects_replayed_bitcoin_header_under_other_share_fields() {
        let original = TestShareBlockBuilder::new()
            .prev_share_blockhash(
                "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb5".to_string(),
            )
            .build();

        let mut replayed = original.header.clone();
        replayed.prev_share_blockhash = BlockHash::from_byte_array([0x7a; 32]);

        assert_ne!(
            original.header.block_hash(),
            replayed.block_hash(),
            "the replay is a distinct block to every dedupe in the pipeline"
        );
        assert_eq!(
            original.header.bitcoin_header.block_hash(),
            replayed.bitcoin_header.block_hash(),
            "carrying the same proof of work"
        );

        let validator = validator();
        assert!(
            validator
                .validate_coinbase_proof(&original.header, &original.template_merkle_branches)
                .is_ok()
        );
        let error = validator
            .validate_coinbase_proof(&replayed, &original.template_merkle_branches)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(error.to_string().contains("Invalid coinbase proof"));
    }

    /// A body carrying another list than the one its header commits is a
    /// bad copy: its root differs from the header's.
    #[test]
    fn test_validate_body_matches_header_rejects_payee_root_mismatch() {
        let mut share_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(
                "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb5".to_string(),
            )
            .payees(vec![Payee {
                script: ScriptBuf::from_hex("00141111111111111111111111111111111111111111")
                    .unwrap(),
                part: 1 << 31,
            }])
            .build();
        share_block.payees[0].part = 1 << 30;

        let error = validator()
            .validate_body_matches_header(&share_block)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("Payee list root"),
            "unexpected error: {error}"
        );
    }

    /// A share mined committing a list that breaks a list rule has a proof
    /// that verifies, and is rejected by the body check.
    #[test]
    fn test_validate_body_matches_header_rejects_committed_list_breaking_a_rule() {
        let share_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(
                "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb5".to_string(),
            )
            .payees(vec![
                Payee {
                    script: ScriptBuf::from_hex("00142222222222222222222222222222222222222222")
                        .unwrap(),
                    part: 1,
                },
                Payee {
                    script: ScriptBuf::from_hex("00141111111111111111111111111111111111111111")
                        .unwrap(),
                    part: 1,
                },
            ])
            .build();
        let validator = validator();
        assert!(
            validator
                .validate_coinbase_proof(&share_block.header, &share_block.template_merkle_branches)
                .is_ok()
        );

        let error = validator
            .validate_body_matches_header(&share_block)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("Invalid payee list"),
            "unexpected error: {error}"
        );
    }

    //* End to end for one share: it commits a non-empty list, so its proof
    //* and body check pass, and its coinbase pays a window in which an
    //* earlier share's list paid a payee: the window's fallback gets the
    //* rest of that share, and the payee, below the test networks' dust,
    //* folds back into it.
    #[test]
    fn test_share_with_payee_list_passes_validation() {
        let fallback = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let payee = crate::test_utils::parse_address_from_string(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        );
        let dust_payee = crate::test_utils::parse_address_from_string(
            "bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c",
        );
        let mut own_payees = vec![
            Payee {
                script: payee.script_pubkey(),
                part: 1 << 31,
            },
            Payee {
                script: dust_payee.script_pubkey(),
                part: 1,
            },
        ];
        own_payees.sort_by(|first, second| first.script.cmp(&second.script));
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .payees(own_payees)
            .build();
        share_block.header.bitcoin_height = 840_000;
        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();
        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[
                OutputPair {
                    address: fallback.clone(),
                    amount: Amount::from_sat(62_500_002),
                },
                OutputPair {
                    address: payee.clone(),
                    amount: Amount::from_sat(250_000_008),
                },
            ],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"P2Poolv2",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();
        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;
        share_block.header.coinbase_proof = CoinbaseProof::from_coinbase(
            &share_block.bitcoin_coinbase,
            payee_root(&share_block.payees),
        )
        .unwrap();

        // Window weight 1,250,000: the payee has 1,000,000 of it, the dust
        // payee 1 (250 sats of 312,500,010, below 546), and the fallback the
        // rest, so the fallback is paid for 250,000.
        let mut window = PplnsWindow::new(Network::Bitcoin);
        let mut listed = vec![
            Payee {
                script: payee.script_pubkey(),
                part: 3_435_973_837,
            },
            Payee {
                script: dust_payee.script_pubkey(),
                part: 3_436,
            },
        ];
        listed.sort_by(|left, right| left.script.cmp(&right.script));
        window.push_test_share(
            share_block.header.prev_share_blockhash,
            0,
            &fallback,
            125_000,
            &listed,
        );

        let validator = validator();
        validator
            .validate_coinbase_proof(&share_block.header, &share_block.template_merkle_branches)
            .unwrap();
        validator
            .validate_body_matches_header(&share_block)
            .unwrap();
        let result = validator.validate_bitcoin_payout(
            &share_block,
            &ChainStoreHandle::default(),
            Arc::new(RwLock::new(window)),
        );
        assert!(
            result.is_ok(),
            "Expected valid payout, got: {}",
            result.unwrap_err()
        );
    }

    #[test]
    fn test_validate_share_header_valid() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let mut pool_difficulty = PoolDifficulty::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["valid_header"].clone()).unwrap();

        setup_pool_difficulty_mocks(
            &mut chain_store_handle,
            &mut pool_difficulty,
            BlockHash::all_zeros(),
            0x207FFFFF,
        );

        let result = validator_with(pool_difficulty)
            .validate_with_pool_difficulty(&header, &chain_store_handle);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_share_header_fails_for_bits_mismatch() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let mut pool_difficulty = PoolDifficulty::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["tight_target_header"].clone()).unwrap();

        setup_pool_difficulty_mocks(
            &mut chain_store_handle,
            &mut pool_difficulty,
            BlockHash::all_zeros(),
            0x02020000,
        );

        let error = validator_with(pool_difficulty)
            .validate_with_pool_difficulty(&header, &chain_store_handle)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not match calculated pool target")
        );
    }

    // Asserts PoW rejection, which the `sim` feature deliberately disables.
    #[cfg(not(feature = "sim"))]
    #[test]
    fn test_validate_share_header_fails_for_insufficient_work() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let mut pool_difficulty = PoolDifficulty::default();
        let test_data = load_share_headers_test_data();
        let mut header: ShareHeader =
            serde_json::from_value(test_data["tight_target_header"].clone()).unwrap();

        // Use a tight target that matches the header bits so the bits check
        // passes, but the block hash will not meet this tight target.
        let tight_target_bits = 0x01010000u32;
        header.bits = bitcoin::CompactTarget::from_consensus(tight_target_bits);

        setup_pool_difficulty_mocks(
            &mut chain_store_handle,
            &mut pool_difficulty,
            BlockHash::all_zeros(),
            tight_target_bits,
        );

        let error = validator_with(pool_difficulty)
            .validate_with_pool_difficulty(&header, &chain_store_handle)
            .unwrap_err();
        assert!(error.to_string().contains("does not meet share target"));
    }

    #[test]
    fn test_validate_share_header_fails_for_too_many_uncles() {
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["too_many_uncles_header"].clone()).unwrap();

        let error = validator().validate_share_header(&header).unwrap_err();
        assert!(error.to_string().contains("Too many uncles"));
    }

    #[test]
    fn test_validate_share_header_succeeds_with_max_uncles() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let mut pool_difficulty = PoolDifficulty::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["max_uncles_header"].clone()).unwrap();

        setup_pool_difficulty_mocks(
            &mut chain_store_handle,
            &mut pool_difficulty,
            BlockHash::all_zeros(),
            0x207FFFFF,
        );

        let result = validator_with(pool_difficulty)
            .validate_with_pool_difficulty(&header, &chain_store_handle);
        assert!(result.is_ok(), "Expected Ok but got: {:?}", result.err());
    }

    #[test]
    fn test_validate_block_size_succeeds_for_small_block() {
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        let result = validator().validate_block_size(&share);
        assert!(result.is_ok());
    }

    /// The bitcoin coinbase travels and is buffered with the block, so it is
    /// bounded. A miner can make it as large as a message allows; unbounded,
    /// it could pin close to `MAX_P2P_MESSAGE_SIZE` in every buffered slot.
    #[test]
    fn test_validate_block_size_fails_when_bitcoin_coinbase_exceeds_limit() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share.bitcoin_coinbase.output[0].script_pubkey =
            ScriptBuf::from_bytes(vec![0u8; BLOCK_TXS_SIZE_LIMIT as usize]);

        let error = validator().validate_block_size(&share).unwrap_err();
        assert!(
            error.to_string().contains("exceeds limit of"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_block_size_succeeds_at_exactly_limit() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let limit = BLOCK_TXS_SIZE_LIMIT as usize;
        let script_length = share.bitcoin_coinbase.output[0].script_pubkey.len();
        let remaining = limit - share.bitcoin_coinbase.total_size();

        // Grow the script by what remains, then take back what its longer
        // length prefix added.
        share.bitcoin_coinbase.output[0].script_pubkey =
            ScriptBuf::from_bytes(vec![0u8; script_length + remaining]);
        let overshoot = share.bitcoin_coinbase.total_size() - limit;
        share.bitcoin_coinbase.output[0].script_pubkey =
            ScriptBuf::from_bytes(vec![0u8; script_length + remaining - overshoot]);
        assert_eq!(share.bitcoin_coinbase.total_size(), limit);

        let result = validator().validate_block_size(&share);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_body_matches_header_succeeds_for_valid_share() {
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        let result = validator().validate_body_matches_header(&share);
        assert!(result.is_ok());
    }

    /// The bitcoin coinbase is not in the block hash, so a copy of the block
    /// could carry another one -- here a different scriptSig. Its txid is
    /// then not the one the header's proof gives, and the copy is rejected.
    #[test]
    fn test_validate_body_matches_header_fails_when_bitcoin_coinbase_differs() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let script_sig = share.bitcoin_coinbase.input[0].script_sig.to_bytes();
        let mut altered = script_sig.clone();
        let last = altered.len() - 1;
        altered[last] ^= 0x01;
        share.bitcoin_coinbase.input[0].script_sig = ScriptBuf::from_bytes(altered);

        let error = validator()
            .validate_body_matches_header(&share)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("Bitcoin coinbase txid"),
            "unexpected error: {error}"
        );
    }

    /// A txid leaves out the witness, so the txid check alone would accept a
    /// copy of the block whose bitcoin coinbase gained a witness. Payout
    /// validation compares the whole coinbase and would then mark the real
    /// block's hash Invalid; the copy has to be rejected before it is stored.
    #[test]
    fn test_validate_body_matches_header_fails_when_bitcoin_coinbase_has_witness() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let txid_before = share.bitcoin_coinbase.compute_txid();

        share.bitcoin_coinbase.input[0].witness.push([0u8; 32]);

        assert_eq!(share.bitcoin_coinbase.compute_txid(), txid_before);
        let error = validator()
            .validate_body_matches_header(&share)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("witness"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_build_expected_outputs_empty_distribution_returns_error() {
        let header = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build()
            .header;
        let result = DefaultShareValidator::build_expected_outputs(
            &header,
            &WindowWeights::default(),
            5_000_000_000,
            &PayeeLimits::for_network(bitcoin::Network::Signet),
        );
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("empty distribution"),
        );
    }

    #[test]
    fn test_build_expected_outputs_proportional_no_donation_or_fee() {
        let header = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build()
            .header;

        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let address_b = crate::test_utils::parse_address_from_string(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        );

        let mut difficulty_map = HashMap::with_capacity(2);
        difficulty_map.insert(address_a.clone(), 600u128);
        difficulty_map.insert(address_b.clone(), 400u128);

        let total_amount = 1_000_000_000;
        let outputs = DefaultShareValidator::build_expected_outputs(
            &header,
            &WindowWeights::without_lists(difficulty_map),
            total_amount,
            &PayeeLimits::for_network(bitcoin::Network::Signet),
        )
        .unwrap();

        assert_eq!(outputs.len(), 2);
        let total_distributed: Amount = outputs.iter().map(|output| output.amount).sum();
        assert_eq!(total_distributed, Amount::from_sat(total_amount));

        assert!(outputs.contains(&OutputPair {
            address: address_a,
            amount: Amount::from_sat(600_000_000)
        }));
        assert!(outputs.contains(&OutputPair {
            address: address_b,
            amount: Amount::from_sat(400_000_000)
        }));
    }

    #[test]
    fn test_build_expected_outputs_rejects_donation_and_fee() {
        let miner_address = parse_address_from_string("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        let donation_address =
            parse_address_from_string("bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c");
        let fee_address = parse_address_from_string("bc1qm34lsc65zpw79lxes69zkqmk6ee3ewf0j77s3h");

        let mut header = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build()
            .header;

        header.donation_address = Some(donation_address);
        header.donation = Some(500);
        header.fee_address = Some(fee_address);
        header.fee = Some(200);

        let mut difficulty_map = HashMap::with_capacity(1);
        difficulty_map.insert(miner_address, 1000u128);

        let error = DefaultShareValidator::build_expected_outputs(
            &header,
            &WindowWeights::without_lists(difficulty_map),
            10_000_000_000,
            &PayeeLimits::for_network(Network::Signet),
        )
        .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("forbidden"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_build_expected_outputs_rejects_max_u16_donation_without_panic() {
        let miner_address = parse_address_from_string("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        let donation_address =
            parse_address_from_string("bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c");

        let mut header = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build()
            .header;
        header.donation_address = Some(donation_address);
        header.donation = Some(u16::MAX);

        let mut difficulty_map = HashMap::with_capacity(1);
        difficulty_map.insert(miner_address, 1000u128);

        let error = DefaultShareValidator::build_expected_outputs(
            &header,
            &WindowWeights::without_lists(difficulty_map),
            312_500_000,
            &PayeeLimits::for_network(Network::Signet),
        )
        .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("forbidden"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_with_matching_distribution() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let address_b = crate::test_utils::parse_address_from_string(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        );

        // Build share block first to get header fields for commitment
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;

        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        // Build coinbase matching how the validator reconstructs it
        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[
                OutputPair {
                    address: address_a.clone(),
                    amount: Amount::from_sat(187_500_000),
                },
                OutputPair {
                    address: address_b.clone(),
                    amount: Amount::from_sat(125_000_000),
                },
            ],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"P2Poolv2",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();

        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        let mut window = PplnsWindow::new(Network::Bitcoin);
        window.push_test_share(BlockHash::from_byte_array([42; 32]), 0, &address_b, 40, &[]);
        window.push_test_share(
            share_block.header.prev_share_blockhash,
            1,
            &address_a,
            60,
            &[],
        );

        let pplns_window = Arc::new(RwLock::new(window));

        let validator = DefaultShareValidator::new(PoolDifficulty::default());
        let result = validator.validate_bitcoin_payout(
            &share_block,
            &ChainStoreHandle::default(),
            pplns_window,
        );
        assert!(
            result.is_ok(),
            "Expected valid payout, got: {}",
            result.unwrap_err()
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_with_wrong_amounts() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let address_b = crate::test_utils::parse_address_from_string(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        );

        // Build share block first to get header fields for commitment
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;

        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        // Build coinbase with 50/50 split (wrong for 60/40 distribution)
        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[
                OutputPair {
                    address: address_a.clone(),
                    amount: Amount::from_sat(156_250_000),
                },
                OutputPair {
                    address: address_b.clone(),
                    amount: Amount::from_sat(156_250_000),
                },
            ],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"P2Poolv2",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();

        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        let mut window = PplnsWindow::new(Network::Bitcoin);
        window.push_test_share(BlockHash::from_byte_array([42; 32]), 0, &address_b, 40, &[]);
        window.push_test_share(
            share_block.header.prev_share_blockhash,
            1,
            &address_a,
            60,
            &[],
        );

        let pplns_window = Arc::new(RwLock::new(window));

        // The reconstructed coinbase will have different outputs (60/40)
        // from the 50/50 coinbase the block carries
        let validator = DefaultShareValidator::new(PoolDifficulty::default());
        let error = validator
            .validate_bitcoin_payout(&share_block, &ChainStoreHandle::default(), pplns_window)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("PPLNS window and share fields imply"),
            "Expected coinbase mismatch error, got: {error}"
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_empty_window_returns_error() {
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;

        let window = PplnsWindow::new(Network::Bitcoin);

        let pplns_window = Arc::new(RwLock::new(window));

        let error = validator()
            .validate_bitcoin_payout(&share_block, &ChainStoreHandle::default(), pplns_window)
            .unwrap_err();
        assert!(
            error.to_string().contains("no confirmed entries"),
            "Expected empty distribution error, got: {error}"
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_fails_when_prev_share_blockhash_not_in_window() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );

        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version(2),
            &[OutputPair {
                address: address_a,
                amount: Amount::from_sat(312_500_000),
            }],
            840_000,
            PushBytesBuf::from(&[0u8]),
            None,
            &[],
            None,
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();

        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;
        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        let mut window = PplnsWindow::new(Network::Bitcoin);
        window.push_test_share(
            BlockHash::from_byte_array([42; 32]),
            0,
            &make_test_address(1),
            10,
            &[],
        );
        let mut store = ChainStoreHandle::default();
        store
            .expect_get_share_header()
            .once()
            .returning(|_| Err(StoreError::NotFound("unknown anchor".into())));

        let pplns_window = Arc::new(RwLock::new(window));

        let error = validator()
            .validate_bitcoin_payout(&share_block, &store, pplns_window)
            .unwrap_err();
        assert!(
            error.to_string().contains("unknown anchor"),
            "Expected PPLNS window miss error, got: {error}"
        );
        assert_eq!(
            error.kind(),
            FailureKind::Recoverable,
            "an unread anchor may still resolve, so the block is retried"
        );
    }

    /// An anchor the window can no longer cover is dropped, not retried: the
    /// window's oldest entry only moves forward, so no retry can decide it.
    #[test]
    fn test_validate_bitcoin_payout_truncated_window_is_unresolvable() {
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;

        let anchor = share_block.header.prev_share_blockhash;
        let mut window = PplnsWindow::new(Network::Bitcoin);
        window.push_test_share(anchor, 5000, &make_test_address(1), 10, &[]);

        let error = validator()
            .validate_bitcoin_payout(
                &share_block,
                &ChainStoreHandle::default(),
                Arc::new(RwLock::new(window)),
            )
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Unresolvable);
        assert!(
            error.to_string().contains("truncated by eviction"),
            "unexpected error: {error}"
        );
    }

    /// The value payout validation divides is the coinbase's own output
    /// total, zero-valued commitment and padding outputs included.
    #[test]
    fn test_bitcoin_coinbase_value_sums_outputs() {
        let share_block = TestShareBlockBuilder::new().build();
        let expected: u64 = share_block
            .bitcoin_coinbase
            .output
            .iter()
            .map(|output| output.value.to_sat())
            .sum();

        assert_eq!(
            bitcoin_coinbase_value(&share_block.bitcoin_coinbase).unwrap(),
            expected
        );
        assert_eq!(expected, 5_000_000_000);
    }

    #[test]
    fn test_bitcoin_coinbase_value_rejects_total_above_money_supply() {
        let mut coinbase = TestShareBlockBuilder::new().build().bitcoin_coinbase;
        coinbase.output[0].value = Amount::MAX_MONEY + Amount::from_sat(1);

        let error = bitcoin_coinbase_value(&coinbase).unwrap_err();

        assert_eq!(error.kind(), FailureKind::Consensus);
    }

    #[test]
    fn test_bitcoin_coinbase_value_rejects_overflowing_total() {
        let mut coinbase = TestShareBlockBuilder::new().build().bitcoin_coinbase;
        coinbase.output[0].value = Amount::from_sat(u64::MAX);
        coinbase.output[1].value = Amount::from_sat(u64::MAX);

        let error = bitcoin_coinbase_value(&coinbase).unwrap_err();

        assert_eq!(error.kind(), FailureKind::Consensus);
    }

    /// The pool signature only tags a coinbase; it is read from the block, not
    /// from this node's config. A block another pool tagged differently is
    /// valid here too, or nodes with different configs would split.
    #[test]
    fn test_validate_bitcoin_payout_accepts_another_pools_signature() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;
        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[OutputPair {
                address: address_a.clone(),
                amount: Amount::from_sat(312_500_000),
            }],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"OtherPool",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();
        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        let mut window = PplnsWindow::new(Network::Bitcoin);
        window.push_test_share(
            share_block.header.prev_share_blockhash,
            0,
            &address_a,
            100,
            &[],
        );

        let result = validator().validate_bitcoin_payout(
            &share_block,
            &ChainStoreHandle::default(),
            Arc::new(RwLock::new(window)),
        );
        assert!(
            result.is_ok(),
            "Expected valid payout, got: {}",
            result.unwrap_err()
        );
    }

    /// A node with no pool signature configured pushes an empty one, and its
    /// blocks are valid everywhere.
    #[test]
    fn test_validate_bitcoin_payout_accepts_empty_signature() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;
        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[OutputPair {
                address: address_a.clone(),
                amount: Amount::from_sat(312_500_000),
            }],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();
        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        let mut window = PplnsWindow::new(Network::Bitcoin);
        window.push_test_share(
            share_block.header.prev_share_blockhash,
            0,
            &address_a,
            100,
            &[],
        );

        let result = validator().validate_bitcoin_payout(
            &share_block,
            &ChainStoreHandle::default(),
            Arc::new(RwLock::new(window)),
        );
        assert!(
            result.is_ok(),
            "Expected valid payout, got: {}",
            result.unwrap_err()
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_with_one_satoshi_coinbase() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );

        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;

        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        // Build a coinbase paying out 1 sat in total
        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[OutputPair {
                address: address_a.clone(),
                amount: Amount::from_sat(1),
            }],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"P2Poolv2",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();

        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        let mut window = PplnsWindow::new(Network::Bitcoin);
        window.push_test_share(
            share_block.header.prev_share_blockhash,
            0,
            &address_a,
            100,
            &[],
        );

        let pplns_window = Arc::new(RwLock::new(window));

        // The reconstructed coinbase will also have 1 sat to address_a,
        // so merkle roots should match and validation should pass
        let validator = DefaultShareValidator::new(PoolDifficulty::default());
        let result = validator.validate_bitcoin_payout(
            &share_block,
            &ChainStoreHandle::default(),
            pplns_window,
        );
        assert!(
            result.is_ok(),
            "Expected valid payout, got: {}",
            result.unwrap_err()
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_rejects_donation_and_fees() {
        let miner_a = parse_address_from_string("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        let miner_b = parse_address_from_string("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        let miner_c = parse_address_from_string("bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c");
        let donation_address =
            parse_address_from_string("bc1qm34lsc65zpw79lxes69zkqmk6ee3ewf0j77s3h");
        let fee_address = parse_address_from_string("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");

        let total_coinbase_sats: u64 = 312_600_000;
        let donation_bp: u16 = 500;
        let donation_amount = total_coinbase_sats * donation_bp as u64 / 10_000;
        let fee_bp: u16 = 200;
        let after_donation = total_coinbase_sats - donation_amount;
        let fee_amount = after_donation * fee_bp as u64 / 10_000;
        let remaining = after_donation - fee_amount;

        let miner_c_amount = remaining * 200 / 1000;
        let miner_a_amount = remaining * 500 / 1000;
        let miner_b_amount = remaining - miner_c_amount - miner_a_amount;

        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.donation_address = Some(donation_address.clone());
        share_block.header.donation = Some(donation_bp);
        share_block.header.fee_address = Some(fee_address.clone());
        share_block.header.fee = Some(fee_bp);
        share_block.header.bitcoin_height = 840_000;

        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[
                OutputPair {
                    address: donation_address,
                    amount: Amount::from_sat(donation_amount),
                },
                OutputPair {
                    address: fee_address,
                    amount: Amount::from_sat(fee_amount),
                },
                OutputPair {
                    address: miner_c.clone(),
                    amount: Amount::from_sat(miner_c_amount),
                },
                OutputPair {
                    address: miner_a.clone(),
                    amount: Amount::from_sat(miner_a_amount),
                },
                OutputPair {
                    address: miner_b.clone(),
                    amount: Amount::from_sat(miner_b_amount),
                },
            ],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"P2Poolv2",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();

        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        let window = PplnsWindow::new(Network::Bitcoin);

        let pplns_window = Arc::new(RwLock::new(window));

        let validator = DefaultShareValidator::new(PoolDifficulty::default());
        let error = validator
            .validate_bitcoin_payout(&share_block, &ChainStoreHandle::default(), pplns_window)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("forbidden"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_with_template_transactions() {
        let template: BlockTemplate = serde_json::from_str(include_str!(
            "../../../../p2poolv2_tests/test_data/validation/stratum/gbt_with_transactions.json"
        ))
        .expect("Failed to parse template JSON");

        let address_a = make_test_address(1);

        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = template.height as u64;
        let aux_flags = template
            .coinbaseaux
            .get("flags")
            .and_then(|flags| hex::decode(flags).ok())
            .map(|bytes| PushBytesBuf::try_from(bytes).unwrap())
            .unwrap_or_else(|| PushBytesBuf::from(&[0u8]));
        let witness_commitment = template
            .default_witness_commitment
            .as_deref()
            .and_then(|hex_str| WitnessCommitment::from_hex(hex_str).ok());

        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[OutputPair {
                address: address_a.clone(),
                amount: Amount::from_sat(template.coinbasevalue),
            }],
            template.height as i64,
            aux_flags,
            witness_commitment.as_ref(),
            b"P2Poolv2",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();

        // Build full bitcoin transaction list: coinbase + template transactions
        let template_transactions: Vec<bitcoin::Transaction> = template
            .transactions
            .iter()
            .map(bitcoin::Transaction::from)
            .collect();
        let mut all_bitcoin_txids = vec![coinbase_tx.compute_txid()];
        all_bitcoin_txids.extend(template_transactions.iter().map(|tx| tx.compute_txid()));

        // Compute the full merkle root from all txids
        let full_merkle_root: TxMerkleNode =
            bitcoin::merkle_tree::calculate_root(all_bitcoin_txids.into_iter())
                .unwrap()
                .into();
        share_block.header.bitcoin_header.merkle_root = full_merkle_root;
        share_block.bitcoin_coinbase = coinbase_tx;

        // Set merkle branches from template transactions
        share_block.template_merkle_branches = build_merkle_branches_for_template(&template)
            .into_iter()
            .map(TxMerkleNode::from_raw_hash)
            .collect();

        // Mock PplnsWindow returning 100% to address_a
        let mut window = PplnsWindow::new(Network::Bitcoin);
        window.push_test_share(
            share_block.header.prev_share_blockhash,
            0,
            &address_a,
            100,
            &[],
        );

        let pplns_window = Arc::new(RwLock::new(window));

        let validator = DefaultShareValidator::new(PoolDifficulty::default());
        let result = validator.validate_bitcoin_payout(
            &share_block,
            &ChainStoreHandle::default(),
            pplns_window,
        );
        assert!(
            result.is_ok(),
            "Expected valid payout with 4 template transactions, got: {}",
            result.unwrap_err()
        );

        // Verify we actually tested with non-empty merkle branches
        assert_eq!(
            share_block.template_merkle_branches.len(),
            3,
            "Expected 3 merkle branches for 4 template transactions"
        );
    }

    #[test]
    fn test_validate_header_minimum_difficulty_rejects_easy_target() {
        let share = TestShareBlockBuilder::new().build();
        // Default test shares use 0x1b4188f5 (genesis max target) which is
        // easier than MAX_POOL_TARGET (0x1b384bd7)
        let result = validator().validate_header_minimum_difficulty(&share.header);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("easier than maximum pool target"),
        );
    }

    // Asserts PoW rejection, which the `sim` feature deliberately disables.
    #[cfg(not(feature = "sim"))]
    #[test]
    fn test_validate_header_minimum_difficulty_rejects_invalid_pow() {
        let mut header = TestShareBlockBuilder::new().build().header;
        // Set bits to MAX_POOL_TARGET -- the bitcoin block hash from the
        // default test builder does not meet this target.
        header.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let result = validator().validate_header_minimum_difficulty(&header);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("does not meet declared target"),
        );
    }

    #[test]
    fn test_validate_header_minimum_difficulty_rejects_too_many_uncles() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        header.uncles = vec![BlockHash::all_zeros(); MAX_UNCLES + 1];
        let result = validator().validate_header_minimum_difficulty(&header);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Too many uncles"),);
    }

    #[test]
    fn test_validate_share_header_rejects_donation() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.donation = Some(500);

        let error = validator().validate_share_header(&header).unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("forbidden"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_share_header_rejects_donation_address_without_amount() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.donation = None;
        header.donation_address = Some(parse_address_from_string(
            "bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c",
        ));

        let error = validator().validate_share_header(&header).unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("forbidden"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_share_header_rejects_fee() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.fee = Some(200);

        let error = validator().validate_share_header(&header).unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("forbidden"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_share_header_rejects_fee_address_without_amount() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.fee = None;
        header.fee_address = Some(parse_address_from_string(
            "bc1qm34lsc65zpw79lxes69zkqmk6ee3ewf0j77s3h",
        ));

        let error = validator().validate_share_header(&header).unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("forbidden"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_share_header_rejects_max_u16_donation_without_panic() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.donation = Some(u16::MAX);
        header.donation_address = Some(parse_address_from_string(
            "bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c",
        ));

        let error = validator().validate_share_header(&header).unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("forbidden"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_share_block_rejects_header_cuts() {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_has_status()
            .returning(|_, _| false);

        let mut share_block = TestShareBlockBuilder::new().build();
        share_block.header.donation = Some(500);

        let error = validator()
            .validate_share_block(&share_block, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("forbidden"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_below_pplns_depth_rejects_header_cuts() {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_has_status()
            .returning(|_, _| false);

        let mut share_block = TestShareBlockBuilder::new().build();
        share_block.header.fee = Some(200);

        let error = validator()
            .validate_below_pplns_depth(&share_block, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("forbidden"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_is_in_pplns_zone_at_tip() {
        // Block at tip height is in PPLNS zone
        assert!(is_within_payout_depth(300_000, 300_000));
    }

    #[test]
    fn test_is_in_pplns_zone_within_pplns_depth() {
        // Block just inside PPLNS zone
        let tip = 300_000u32;
        let pplns_boundary = tip - PAYOUT_DEPTH as u32 - MAX_UNCLES_DEPTH as u32;
        assert!(is_within_payout_depth(pplns_boundary + 1, tip));
    }

    #[test]
    fn test_is_in_pplns_zone_at_boundary_is_prune_zone() {
        // Block exactly at boundary is NOT in PPLNS zone (prune zone)
        let tip = 300_000u32;
        let pplns_boundary = tip - PAYOUT_DEPTH as u32 - MAX_UNCLES_DEPTH as u32;
        assert!(!is_within_payout_depth(pplns_boundary, tip));
    }

    #[test]
    fn test_is_in_pplns_zone_below_boundary_is_prune_zone() {
        let tip = 300_000u32;
        let pplns_boundary = tip - PAYOUT_DEPTH as u32 - MAX_UNCLES_DEPTH as u32;
        assert!(!is_within_payout_depth(pplns_boundary - 1, tip));
    }

    #[test]
    fn test_is_in_pplns_zone_short_chain() {
        // Chain shorter than PPLNS depth: all blocks are in PPLNS zone
        assert!(is_within_payout_depth(1, 100));
        assert!(is_within_payout_depth(50, 100));
    }

    #[test]
    fn test_is_in_pplns_zone_height_zero() {
        // Height 0 with any tip is NOT in PPLNS zone (0 > anything is false)
        assert!(!is_within_payout_depth(0, 0));
        assert!(!is_within_payout_depth(0, 300_000));
    }

    #[test]
    fn test_check_pplns_zone_defaults_to_pplns_when_metadata_not_found() {
        // Locally mined or recently received blocks may not have
        // metadata stored yet. check_pplns_zone should default to
        // PPLNS zone (full validation) rather than returning an error.
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Err(StoreError::NotFound("not found".into())));

        let blockhash = TestShareBlockBuilder::new().build().block_hash();
        let result = check_pplns_zone(&blockhash, &chain_store_handle);

        assert!(result.is_ok());
        assert!(
            result.unwrap(),
            "Expected PPLNS zone (true) for missing metadata"
        );
    }

    #[test]
    fn test_check_pplns_zone_defaults_to_pplns_when_height_is_none() {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: None,
                    chain_work: Work::from_hex("0x00").unwrap(),
                    status: Status::HeaderValid,
                    chain: ChainMembership::Candidate,
                })
            });

        let blockhash = TestShareBlockBuilder::new().build().block_hash();
        let result = check_pplns_zone(&blockhash, &chain_store_handle);

        assert!(result.is_ok());
        assert!(
            result.unwrap(),
            "Expected PPLNS zone (true) for missing height"
        );
    }

    #[test]
    fn test_check_pplns_zone_propagates_real_store_errors() {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Err(StoreError::Database("disk failure".into())));

        let blockhash = TestShareBlockBuilder::new().build().block_hash();
        let result = check_pplns_zone(&blockhash, &chain_store_handle);

        assert!(result.is_err());
        assert!(
            result.unwrap_err().contains("disk failure"),
            "Expected database error to propagate"
        );
    }

    #[tokio::test]
    async fn test_validate_uncles_independent_of_local_uncle_status() {
        let fork = TestShareBlockBuilder::new().nonce(555).build();
        let parent = TestShareBlockBuilder::new()
            .nonce(558)
            .prev_share_blockhash(fork.block_hash().to_string())
            .build();
        let parent_hash = parent.block_hash();

        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork.block_hash().to_string())
            .miner_pubkey(crate::test_utils::PUBKEY_G)
            .build();
        let uncle_hash = uncle.block_hash();
        let nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(crate::test_utils::PUBKEY_2G)
            .build();

        let mut store_header_valid = ChainStoreHandle::default();
        store_header_valid.expect_get_share_header().returning({
            let fork = fork.clone();
            let parent = parent.clone();
            move |hash| {
                if *hash == fork.block_hash() {
                    Ok(fork.header.clone())
                } else {
                    Ok(parent.header.clone())
                }
            }
        });
        store_header_valid
            .expect_share_block_exists()
            .returning(|_| true);
        store_header_valid
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let mut metadata = metadata_at_height(20);
                        if *hash == uncle_hash {
                            metadata.status = Status::HeaderValid;
                        }
                        (*hash, metadata)
                    })
                    .collect())
            });
        let before = validator().validate_uncles(&nephew.header, &store_header_valid);

        let mut store_invalid = ChainStoreHandle::default();
        store_invalid.expect_get_share_header().returning({
            let fork = fork.clone();
            let parent = parent.clone();
            move |hash| {
                if *hash == fork.block_hash() {
                    Ok(fork.header.clone())
                } else {
                    Ok(parent.header.clone())
                }
            }
        });
        store_invalid
            .expect_share_block_exists()
            .returning(|_| true);
        store_invalid
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let mut metadata = metadata_at_height(20);
                        if *hash == uncle_hash {
                            metadata.status = Status::Invalid;
                        }
                        (*hash, metadata)
                    })
                    .collect())
            });
        let after = validator().validate_uncles(&nephew.header, &store_invalid);

        assert!(before.is_ok());
        assert!(
            after.is_ok(),
            "nephew validity must not depend on local uncle status"
        );
    }

    #[tokio::test]
    async fn test_validate_timestamp_future_is_recoverable() {
        let share = TestShareBlockBuilder::new()
            .miner_pubkey(crate::test_utils::PUBKEY_2G)
            .build();
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        let local_time = share.header.time as u64 - 86_400;
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(local_time as u32).unwrap());
        let chain_store_handle = ChainStoreHandle::default();
        let error = validator()
            .validate_timestamp(&share, &chain_store_handle, &time_provider)
            .unwrap_err();
        assert!(matches!(error.kind, FailureKind::Recoverable));
    }
}
