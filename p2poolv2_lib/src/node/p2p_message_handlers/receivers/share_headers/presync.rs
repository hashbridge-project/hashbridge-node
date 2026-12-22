// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate competing headers without writing low-work branches. Only the
//! recent DAG, cumulative work and sparse hashes survive a page boundary.
//! A second pass must connect each stored prefix to a verified checkpoint.

use super::{
    BlockHash, ChainMembership, ChainStoreHandle, Hash, HashMap, HashSet, HeaderSyncError, Instant,
    MAX_BLOCKS_PER_HEIGHT, MAX_UNCLES, MAX_UNCLES_DEPTH, MTP_WINDOW, Message, ShareHeader,
    ShareHeaderBatch, ShareValidator, Status, StoreError, SwarmSend, Work, mpsc,
    validate_dag_connectivity_and_difficulty,
};
use crate::accounting::payout::sharechain_pplns::pplns_window::PPLNS_WINDOW_BUFFER;
use crate::shares::validation::MAX_FUTURE_TIME_SECS;
use libp2p::PeerId;
use std::collections::BTreeMap;
use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

type Failure = Box<dyn Error + Send + Sync>;
pub(super) type Recent = HashMap<BlockHash, Entry>;

#[derive(Clone, Debug)]
pub(super) struct Entry {
    pub header: ShareHeader,
    pub height: u32,
    work: Work,
    confirmed: bool,
}

#[derive(Debug)]
pub(super) struct DeepSync {
    recent: Recent,
    pub frontier: BlockHash,
    pub work: Work,
    pub fork: BlockHash,
    first: BlockHash,
    checkpoints: BTreeMap<u32, BlockHash>,
    cursor: Option<BlockHash>,
    pub updated: Instant,
}

impl DeepSync {
    pub fn continues(&self, page: &ShareHeaderBatch) -> bool {
        !self.replaying()
            && page.headers().iter().any(|header| {
                self.recent.contains_key(&header.prev_share_blockhash)
                    || self.recent.contains_key(&header.block_hash())
            })
    }

    /// Eliminate both locator overlap and duplicates inside the reply.
    pub fn fresh(&self, page: &ShareHeaderBatch) -> ShareHeaderBatch {
        let mut seen = HashSet::with_capacity(page.len());
        ShareHeaderBatch::from_headers_with_branches(
            page.headers()
                .iter()
                .enumerate()
                .filter_map(|(index, header)| {
                    let hash = header.block_hash();
                    (!self.recent.contains_key(&hash) && seen.insert(hash))
                        .then(|| (header.clone(), page.branch(index).to_vec()))
                })
                .collect(),
        )
    }

    /// Seed normal proof, ASERT and density checks with verified parents.
    pub fn validate_next(
        &self,
        page: &ShareHeaderBatch,
        store: &ChainStoreHandle,
        validator: &(dyn ShareValidator + Send + Sync),
    ) -> Result<(), HeaderSyncError> {
        validate_dag_connectivity_and_difficulty(
            page,
            validator,
            validator.pool_difficulty(),
            &HashSet::new(),
            store,
            self.recent[&self.frontier].height,
            Some(&self.recent),
        )?;
        Ok(())
    }

    /// Compute work on parent links only. An uncle contributes its own work
    /// once, never the cumulative work of its branch.
    pub fn advance(
        previous: Option<&Self>,
        headers: &[ShareHeader],
        store: &ChainStoreHandle,
        page_limit: usize,
    ) -> Result<Self, Failure> {
        let mut recent = previous.map_or_else(
            || HashMap::with_capacity(headers.len()),
            |sync| sync.recent.clone(),
        );
        let hashes: Vec<_> = headers.iter().map(ShareHeader::block_hash).collect();
        let known: HashMap<_, _> = store
            .get_block_metadata_batch(&hashes)?
            .into_iter()
            .collect();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut best = previous.map(|sync| (sync.frontier, sync.work));
        for (header, hash) in headers.iter().zip(hashes) {
            if recent.contains_key(&hash) {
                continue;
            }
            if known
                .get(&hash)
                .is_some_and(|metadata| metadata.status == Status::Invalid)
                || u64::from(header.time) > now + MAX_FUTURE_TIME_SECS
            {
                return Err("invalid or premature presync header".into());
            }
            let parent = header.prev_share_blockhash;
            let (height, parent_work) = if let Some(entry) = recent.get(&parent) {
                (entry.height, entry.work)
            } else {
                let metadata = store.get_block_metadata(&parent)?;
                if metadata.status == Status::Invalid {
                    return Err("invalid deep parent".into());
                }
                (
                    metadata.expected_height.ok_or("missing anchor height")?,
                    metadata.chain_work,
                )
            };
            let height = height.checked_add(1).ok_or("presync height overflow")?;
            let work = parent_work + header.get_work() + uncle_work(header, &recent, store)?;
            recent.insert(
                hash,
                Entry {
                    header: header.clone(),
                    height,
                    work,
                    confirmed: known
                        .get(&hash)
                        .is_some_and(|metadata| metadata.chain == ChainMembership::Confirmed),
                },
            );
            if best.is_none_or(|(_, maximum)| work > maximum) {
                best = Some((hash, work));
            }
        }
        let (frontier, work) = best.ok_or("empty deep branch")?;
        let height = recent[&frontier].height;
        // A full wire page contains at least this many complete new heights
        // even when every height is dense and the locator repeats uncles.
        let stride = (page_limit / MAX_BLOCKS_PER_HEIGHT)
            .saturating_sub(MAX_UNCLES_DEPTH as usize)
            .max(1) as u32;
        let mut checkpoints = previous
            .map(|sync| sync.checkpoints.clone())
            .unwrap_or_default();
        let mut current = frontier;
        let mut first = frontier;
        while let Some(entry) = recent.get(&current) {
            if entry.confirmed {
                break;
            }
            if entry.height.is_multiple_of(stride) {
                checkpoints.insert(entry.height, current);
            }
            first = current;
            current = entry.header.prev_share_blockhash;
        }
        if let Some(sync) = previous
            && first != sync.first
            && current != sync.fork
            && !sync.recent.contains_key(&first)
        {
            return Err("presync response changed branches".into());
        }
        let fork = previous.map_or(current, |sync| sync.fork);
        let first = previous
            .filter(|_| current != fork)
            .map_or(first, |sync| sync.first);
        // Extra heights allow a delayed sibling in the overlap to use the
        // same MTP history as a header received on the preceding page.
        let floor = height.saturating_sub(MTP_WINDOW as u32 + u32::from(MAX_UNCLES_DEPTH));
        recent.retain(|_, entry| (floor..=height).contains(&entry.height));
        Ok(Self {
            recent,
            frontier,
            work,
            fork,
            first,
            checkpoints,
            cursor: None,
            updated: Instant::now(),
        })
    }

    pub fn replaying(&self) -> bool {
        self.cursor.is_some()
    }

    pub fn begin_replay(&mut self) {
        self.cursor = Some(self.fork);
        let height = self.recent[&self.frontier].height;
        self.checkpoints.retain(|prior, _| *prior < height);
        self.checkpoints.insert(height, self.frontier);
        self.recent.clear();
    }

    /// Only the actual verified path can authorise writes. A response with
    /// different siblings or page boundaries may still reach a checkpoint.
    pub fn replay_page(&self, page: &ShareHeaderBatch) -> Option<Replay> {
        let start = self.cursor?;
        let hashes: HashSet<_> = page.headers().iter().map(ShareHeader::block_hash).collect();
        let end = self
            .checkpoints
            .values()
            .take(page.len())
            .take_while(|hash| hashes.contains(*hash))
            .last()?;
        Some(Replay { start, end: *end })
    }

    pub fn accept(&mut self, end: BlockHash) -> bool {
        while let Some((_, hash)) = self.checkpoints.pop_first() {
            if hash == end {
                break;
            }
        }
        self.cursor = Some(end);
        self.updated = Instant::now();
        !self.checkpoints.is_empty()
    }

    pub async fn request<C: Send + Sync>(
        &self,
        peer: PeerId,
        swarm: &mpsc::Sender<SwarmSend<C>>,
    ) -> Result<(), Failure> {
        let (locator, stop) = match self.cursor {
            Some(cursor) => (cursor, self.frontier),
            None => (self.frontier, BlockHash::all_zeros()),
        };
        let request = Message::GetShareHeaders(vec![locator], stop);
        swarm
            .send(SwarmSend::Request(peer, request))
            .await
            .map_err(|_| "presync request channel closed".into())
    }

    pub fn lead(&self, store: &ChainStoreHandle) -> Result<Option<ForkLead>, Failure> {
        let Some(height) = store.find_fork_point_height(&self.fork)? else {
            return Ok(None);
        };
        let tip = store.get_tip_height()?.ok_or("missing confirmed height")?;
        Ok(
            (tip.saturating_sub(height) > PPLNS_WINDOW_BUFFER as u32).then_some(ForkLead {
                fork: self.fork,
                first: self.first,
                height,
                winner: self.frontier,
                work: self.work,
                since: Instant::now(),
            }),
        )
    }
}

pub(super) struct Replay {
    start: BlockHash,
    pub end: BlockHash,
}

impl Replay {
    pub fn filter(&self, page: &ShareHeaderBatch) -> Result<ShareHeaderBatch, Failure> {
        let mut needed = HashSet::from([self.end]);
        let mut ancestor = self.end;
        for header in page.headers().iter().rev() {
            let hash = header.block_hash();
            if ancestor == hash && ancestor != self.start {
                ancestor = header.prev_share_blockhash;
            }
            if needed.contains(&hash) && hash != self.start {
                needed.insert(header.prev_share_blockhash);
                needed.extend(header.uncles.iter().copied());
            }
        }
        if ancestor != self.start {
            return Err("disconnected presync replay".into());
        }
        let mut seen = HashSet::with_capacity(page.len());
        Ok(ShareHeaderBatch::from_headers_with_branches(
            page.headers()
                .iter()
                .enumerate()
                .filter_map(|(index, header)| {
                    let hash = header.block_hash();
                    (hash != self.start && needed.contains(&hash) && seen.insert(hash))
                        .then(|| (header.clone(), page.branch(index).to_vec()))
                })
                .collect(),
        ))
    }
}

/// A timer is armed only by a verified, strictly heavier path beyond the
/// confirmed cache buffer. A tie with another branch retires the sample.
#[derive(Debug, Clone)]
pub(super) struct ForkLead {
    pub fork: BlockHash,
    pub first: BlockHash,
    height: u32,
    pub winner: BlockHash,
    pub work: Work,
    pub since: Instant,
}

impl ForkLead {
    pub fn still_leads(&self, store: &ChainStoreHandle) -> bool {
        let Ok(Some(height)) = store.get_tip_height() else {
            return false;
        };
        if height.saturating_sub(self.height) <= PPLNS_WINDOW_BUFFER as u32
            || !store
                .get_confirmed_at_height(self.height + 1)
                .is_ok_and(|hash| hash != self.first)
            || store.has_status(&self.first, Status::Invalid)
        {
            return false;
        }
        let Ok(candidate) = store.get_candidate_tip_header() else {
            return false;
        };
        let hash = candidate.block_hash();
        let Ok(tip) = store.get_block_metadata(&hash) else {
            return false;
        };
        match store.get_block_metadata(&self.winner) {
            // A later page can extend the winning candidate. The stored
            // branch check compares its current work to the confirmed tip.
            Ok(winner)
                if winner.chain == ChainMembership::Candidate || tip.chain_work < self.work =>
            {
                store.stalled_work_leads(&self.winner)
            }
            Ok(_) => false,
            Err(StoreError::NotFound(_)) if tip.chain_work < self.work => store
                .get_chain_tip()
                .and_then(|tip| store.get_block_metadata(&tip))
                .is_ok_and(|confirmed| confirmed.chain_work < self.work),
            Err(_) => false,
        }
    }
}

/// Recheck median time and uncle ancestry while the parent is still
/// private to presync. Never credit work through a known invalid uncle.
fn uncle_work(
    header: &ShareHeader,
    recent: &Recent,
    store: &ChainStoreHandle,
) -> Result<Work, Failure> {
    let mut ancestor = header.prev_share_blockhash;
    let mut times = Vec::with_capacity(MTP_WINDOW);
    let mut ancestry = Vec::with_capacity(MAX_UNCLES_DEPTH as usize + 1);
    let mut used = HashSet::with_capacity(MAX_UNCLES * (MAX_UNCLES_DEPTH as usize + 1));
    while times.len() < MTP_WINDOW && ancestor != BlockHash::all_zeros() {
        let stored;
        let prior = if let Some(entry) = recent.get(&ancestor) {
            &entry.header
        } else {
            stored = store.get_share_header(&ancestor)?;
            &stored
        };
        if times.len() <= MAX_UNCLES_DEPTH as usize {
            ancestry.push(ancestor);
            if times.len() < MAX_UNCLES_DEPTH as usize {
                used.extend(prior.uncles.iter().copied());
            }
        }
        times.push(prior.time);
        ancestor = prior.prev_share_blockhash;
    }
    times.sort_unstable();
    if times.is_empty() || header.time <= times[times.len() / 2] {
        return Err("deep branch MTP violation".into());
    }
    let mut work = Work::from_be_bytes([0; 32]);
    for uncle in &header.uncles {
        let stored;
        let side = if let Some(entry) = recent.get(uncle) {
            &entry.header
        } else {
            if store.get_block_metadata(uncle)?.status == Status::Invalid {
                return Err("invalid stored uncle".into());
            }
            stored = store.get_share_header(uncle)?;
            &stored
        };
        if ancestry.contains(uncle)
            || !used.insert(*uncle)
            || !ancestry[1..].contains(&side.prev_share_blockhash)
        {
            return Err("invalid deep branch uncle".into());
        }
        work = work + side.get_work();
    }
    Ok(work)
}
