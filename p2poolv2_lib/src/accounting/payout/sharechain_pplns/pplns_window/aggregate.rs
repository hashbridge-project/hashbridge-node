// SPDX-License-Identifier: MIT OR Apache-2.0

use super::super::payee_lists::PayeeEntry;
use super::super::script_keys::{PAGE, ScriptId, Scripts};
use super::{
    ChainStoreHandle, ConfirmedEntry, DIFFICULTY_SCALE, NEPHEW_SCALED_BONUS, PplnsWindow,
    UNCLE_SCALED_WEIGHT, WindowError, WindowWeights,
};
use crate::accounting::OutputPair;
use crate::accounting::payout::payout_distribution::{U256, append_window_distribution};
use crate::config::rules::RULESET_VERSION;
use crate::shares::chain::chain_store_handle::PayoutMetrics;
use crate::shares::payee::{PayeeLimits, payee_weight};
use bitcoin::{Address, Amount, BlockHash, Network};
use std::collections::{HashMap, VecDeque};
use std::ops::Range;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;

/// A payee generally receives its entire weight from one fallback. Allocate
/// the second-level map only for scripts paid by multiple fallbacks.
#[derive(Clone)]
struct Page {
    weight: [u128; PAGE],
    source: [ScriptId; PAGE],
    fallback: [bool; PAGE],
}

#[derive(Clone, Default)]
pub(super) struct Aggregate {
    pages: Vec<Arc<Page>>,
    shared: HashMap<ScriptId, HashMap<ScriptId, u128>>,
    // Reference count (even for a zero residual), and weight if all payees fold.
    hubs: HashMap<ScriptId, (u32, u128)>,
    heights: Range<u32>,
    total: u128,
    overflow: bool,
}

impl Aggregate {
    fn add_entry(&mut self, entry: &ConfirmedEntry) {
        self.change(entry, true);
    }

    fn remove_entry(&mut self, entry: &ConfirmedEntry) {
        self.change(entry, false);
    }

    fn change(&mut self, entry: &ConfirmedEntry, add: bool) {
        let mut weight = entry.difficulty.saturating_mul(DIFFICULTY_SCALE);
        for uncle in &entry.uncle_entries {
            self.split(
                uncle.internal_key.into(),
                uncle.difficulty.saturating_mul(UNCLE_SCALED_WEIGHT),
                &uncle.payees,
                add,
            );
            weight = weight.saturating_add(uncle.difficulty.saturating_mul(NEPHEW_SCALED_BONUS));
        }
        self.split(entry.internal_key.into(), weight, &entry.payees, add);
    }

    fn split(&mut self, source: ScriptId, weight: u128, payees: &[PayeeEntry], add: bool) {
        // Saturated totals are not reversible. Recompute from the original
        // entries using the reference saturation rules in that rare case.
        if self.overflow || (add && self.total.checked_add(weight).is_none()) {
            self.overflow = true;
            return;
        }
        let mut residual = weight;
        for payee in payees {
            let part = payee_weight(weight, payee.part);
            residual -= part;
            self.credit(payee.internal_key, source, part, add);
        }
        self.credit(source, source, residual, add);
        let hub = self.hubs.entry(source).or_default();
        if add {
            hub.0 += 1;
            hub.1 += weight;
            self.total += weight;
        } else {
            hub.0 -= 1;
            hub.1 -= weight;
            self.total -= weight;
            if hub.0 == 0 {
                self.hubs.remove(&source);
            }
        }
        let index = usize::from(source);
        Arc::make_mut(&mut self.pages[index / PAGE]).fallback[index % PAGE] =
            self.hubs.contains_key(&source);
    }

    fn credit(&mut self, id: ScriptId, source: ScriptId, amount: u128, add: bool) {
        let index = usize::from(id);
        while self.pages.len() <= index / PAGE {
            self.pages.push(Arc::new(Page {
                weight: [0; PAGE],
                source: [ScriptId(0); PAGE],
                fallback: [false; PAGE],
            }));
        }
        if amount == 0 {
            return;
        }
        let page = Arc::make_mut(&mut self.pages[index / PAGE]);
        let weight = &mut page.weight[index % PAGE];
        let first = &mut page.source[index % PAGE];
        if *weight == 0 {
            *first = source;
        }
        if *first != source || self.shared.contains_key(&id) {
            let sources = self
                .shared
                .entry(id)
                .or_insert_with(|| HashMap::from([(*first, *weight)]));
            let value = sources.entry(source).or_default();
            if add {
                *value += amount;
            } else {
                *value -= amount;
                if *value == 0 {
                    sources.remove(&source);
                }
                if sources.len() == 1 {
                    *first = *sources.keys().next().expect("one source");
                    self.shared.remove(&id);
                }
            }
        }
        if add {
            *weight += amount;
        } else {
            *weight -= amount;
        }
    }

    /// Apply only the two non-overlapping ends of a shift, on the confirmed
    /// chain or on a copy-on-write snapshot for a different anchor.
    pub(super) fn shift(&mut self, entries: &VecDeque<ConfirmedEntry>, next: Range<u32>) {
        if self.overflow {
            *self = Self::default();
        }
        let top = entries[0].height;
        let previous = self.heights.clone();
        for height in previous.start..previous.end.min(next.start) {
            self.remove_entry(&entries[(top - height) as usize]);
        }
        for height in previous.start.max(next.end)..previous.end {
            self.remove_entry(&entries[(top - height) as usize]);
        }
        for height in next.start..next.end.min(previous.start) {
            self.add_entry(&entries[(top - height) as usize]);
        }
        for height in next.start.max(previous.end)..next.end {
            self.add_entry(&entries[(top - height) as usize]);
        }
        self.heights = next;
    }

    fn weight(&self, id: ScriptId) -> u128 {
        let index = usize::from(id);
        self.pages[index / PAGE].weight[index % PAGE]
    }

    /// Undo a hypothetical fold for a retained script, crediting it instead
    /// of each of its sources. Includes payees that are themselves fallbacks.
    fn retain(&self, id: ScriptId, weights: &mut HashMap<ScriptId, u128>) {
        let weight = self.weight(id);
        if weight > 0 {
            if let Some(sources) = self.shared.get(&id) {
                for (source, amount) in sources {
                    *weights.get_mut(source).expect("live source") -= amount;
                }
            } else {
                let index = usize::from(id);
                let source = self.pages[index / PAGE].source[index % PAGE];
                *weights.get_mut(&source).expect("live source") -= weight;
            }
            *weights.entry(id).or_default() += weight;
        }
    }
}

impl PplnsWindow {
    /// Subtract divergent mature entries before replacing the suffix.
    pub(super) fn rewind(&mut self, height: u32) {
        let old = self.aggregate.heights.clone();
        let end = old.end.min(height.saturating_add(1));
        self.aggregate
            .shift(&self.confirmed_entries, old.start.min(end)..end);
        self.remove_entries_above_height(height);
    }

    pub(super) fn slide(&mut self) {
        if let Some(tip) = self.confirmed_entries.front() {
            let skip = self.immature_share_count(tip.height as usize + 1);
            let end = (tip.height + 1).saturating_sub(skip as u32);
            let start = end
                .saturating_sub(self.max_window_shares as u32)
                .max(self.confirmed_entries.back().expect("tip").height);
            self.aggregate.shift(&self.confirmed_entries, start..end);
        }
    }

    pub(super) fn snapshot(
        &mut self,
        anchor: BlockHash,
        store: &ChainStoreHandle,
    ) -> Result<Snapshot, WindowError> {
        let (branch, index) = self.resolve_start_hash(anchor, store)?;
        let skip = self.immature_share_count(self.paying_height(&branch, index));
        let branch_count = branch
            .len()
            .saturating_sub(skip)
            .min(self.max_window_shares);
        let first = index + skip.saturating_sub(branch.len());
        let count = self.max_window_shares - branch_count;
        if first + count > self.confirmed_entries.len() && !self.reaches_chain_start() {
            return Err(WindowError::InsufficientEntries {
                anchor,
                oldest_cached_height: self.confirmed_entries.back().expect("anchor").height,
                max_window_shares: self.max_window_shares,
            });
        }
        let end = (self.confirmed_entries[0].height + 1).saturating_sub(first as u32);
        let mut aggregate = self.aggregate.clone();
        aggregate.shift(
            &self.confirmed_entries,
            end.saturating_sub(count as u32)..end,
        );
        for entry in branch.iter().skip(skip).take(branch_count) {
            aggregate.add_entry(entry);
        }
        let saturated = if aggregate.overflow {
            Some(self.get_distribution_from_start_hash(anchor, store)?)
        } else {
            None
        };
        Ok(Snapshot {
            saturated,
            aggregate,
            scripts: self.script_keys.scripts.clone(),
            network: self.network,
        })
    }
}

pub(super) struct Snapshot {
    saturated: Option<WindowWeights>,
    aggregate: Aggregate,
    scripts: Scripts,
    network: Network,
}

impl Snapshot {
    fn address(&self, id: ScriptId) -> Result<Address, WindowError> {
        Address::from_script(self.scripts.slot(id).script(), self.network)
            .map_err(|error| WindowError::ReadFailure(error.into()))
    }

    fn later(&self, left: ScriptId, right: ScriptId) -> bool {
        self.scripts.slot(left).later(self.scripts.slot(right))
    }

    /// Each pass removes the lowest (amount, script) payees until both
    /// limits hold. Only the last address can gain a rounding remainder.
    /// The first pass therefore needs only non-dust candidates and the last
    /// address. Subsequent passes have at most max_outputs foldable entries.
    pub(super) fn fold(
        &self,
        sats: u64,
        limits: PayeeLimits,
    ) -> Result<(Vec<OutputPair>, PayoutMetrics), WindowError> {
        let mut metrics = PayoutMetrics::default();
        if let Some(weights) = &self.saturated {
            let mut outputs = Vec::with_capacity(limits.max_outputs);
            append_window_distribution(weights, Amount::from_sat(sats), &limits, &mut outputs)?;
            return Ok((outputs, metrics));
        }
        let aggregate = &self.aggregate;
        let total = aggregate.total;
        if total == 0 {
            return Err(WindowError::ReadFailure("empty payout window".into()));
        }
        let floor = |weight: u128, denominator: u128| -> u64 {
            match weight.checked_mul(sats as u128) {
                Some(product) => (product / denominator) as u64,
                None => (U256::from(weight) * U256::from(sats) / U256::from(denominator)).as_u64(),
            }
        };
        // Page ranges are disjoint. Only the global last address gets
        // the remainder, so local floor sums combine without rounding.
        let scan = |range: Range<usize>| {
            let mut last = None;
            let mut floors = 0;
            let mut candidates = Vec::with_capacity(limits.max_outputs + 1);
            let mut active_hubs = 0;
            let mut counts = PayoutMetrics::default();
            for page_index in range {
                let page = &aggregate.pages[page_index];
                for (offset, weight) in page.weight.iter().copied().enumerate() {
                    if weight > 0 {
                        let id = ScriptId::from(page_index * PAGE + offset);
                        let amount = floor(weight, total);
                        floors += amount;
                        if last.is_none_or(|previous| self.later(id, previous)) {
                            last = Some(id);
                        }
                        if page.fallback[offset] {
                            active_hubs += 1;
                        } else {
                            counts.folded_scripts += 1;
                            counts.folded_weight += weight;
                            if amount >= limits.dust_sats {
                                candidates.push((amount, id));
                            }
                        }
                    }
                }
            }
            (last, floors, candidates, active_hubs, counts)
        };
        let mut last = None;
        let mut remainder = sats;
        let mut candidates = Vec::with_capacity(limits.max_outputs + 1);
        let mut active_hubs = 0;
        let pages = aggregate.pages.len();
        let partitions = pages.div_ceil(256).min(4);
        let chunk = pages.div_ceil(partitions);
        thread::scope(|scope| {
            let mut workers = Vec::with_capacity(partitions - 1);
            for start in (chunk..pages).step_by(chunk) {
                workers.push(scope.spawn(move || scan(start..(start + chunk).min(pages))));
            }
            let first = scan(0..chunk);
            for (maximum, floors, local, hubs, counts) in std::iter::once(first).chain(
                workers
                    .into_iter()
                    .map(|worker| worker.join().expect("payout worker")),
            ) {
                if let Some(id) = maximum
                    && last.is_none_or(|previous| self.later(id, previous))
                {
                    last = Some(id);
                }
                remainder -= floors;
                candidates.extend(local);
                active_hubs += hubs;
                metrics.folded_scripts += counts.folded_scripts;
                metrics.folded_weight += counts.folded_weight;
            }
        });
        let last = last.expect("positive aggregate");
        if !aggregate.hubs.contains_key(&last) {
            let amount = floor(aggregate.weight(last), total) + remainder;
            candidates.retain(|(_, id)| *id != last);
            if amount >= limits.dust_sats {
                candidates.push((amount, last));
            }
        }
        let rank = |(amount, id): &(u64, ScriptId)| (*amount, self.scripts.slot(*id).script());
        candidates.sort_unstable_by(|left, right| rank(right).cmp(&rank(left)));
        candidates.truncate(limits.max_outputs.saturating_sub(active_hubs));
        let mut base: HashMap<_, _> = aggregate
            .hubs
            .iter()
            .map(|(id, (_, weight))| (*id, *weight))
            .collect();
        for id in aggregate.hubs.keys() {
            aggregate.retain(*id, &mut base);
        }
        let mut denominator = total;
        let mut weights = loop {
            let mut weights = base.clone();
            for (_, id) in &candidates {
                aggregate.retain(*id, &mut weights);
            }
            weights.retain(|_, weight| *weight != 0);
            let mut remainder = sats;
            let mut last = None;
            for (id, weight) in &weights {
                remainder -= floor(*weight, total);
                if last.is_none() || self.later(*id, last.expect("last address")) {
                    last = Some(*id);
                }
            }
            let amount = |id: ScriptId| {
                floor(weights[&id], total) + if Some(id) == last { remainder } else { 0 }
            };
            if candidates.is_empty() && weights.len() > limits.max_outputs {
                let mut ranked: Vec<_> = weights.keys().map(|id| (amount(*id), *id)).collect();
                ranked.sort_unstable_by(|left, right| rank(right).cmp(&rank(left)));
                metrics.dropped_scripts = ranked.len() - limits.max_outputs;
                for (_, id) in &ranked[limits.max_outputs..] {
                    denominator -= weights.remove(id).expect("ranked weight");
                }
                break weights;
            }
            let before = candidates.len();
            let keep = limits.max_outputs.saturating_sub(weights.len() - before);
            for (value, id) in &mut candidates {
                *value = amount(*id);
            }
            candidates.retain(|(amount, _)| *amount >= limits.dust_sats);
            candidates.sort_unstable_by(|left, right| rank(right).cmp(&rank(left)));
            candidates.truncate(keep);
            if candidates.len() == before {
                break weights;
            }
        };
        metrics.dropped_weight = total - denominator;
        for (_, id) in candidates {
            metrics.folded_scripts -= 1;
            metrics.folded_weight -= aggregate.weight(id);
        }
        let mut outputs = Vec::with_capacity(weights.len());
        let mut remainder = sats;
        for (id, weight) in weights.drain() {
            let amount = floor(weight, denominator);
            remainder -= amount;
            outputs.push(OutputPair {
                address: self.address(id)?,
                amount: Amount::from_sat(amount),
            });
        }
        outputs.sort_by_cached_key(|output| output.address.to_string());
        outputs.last_mut().expect("positive payout").amount += Amount::from_sat(remainder);
        Ok((outputs, metrics))
    }
}

type Key = (usize, Network, BlockHash, u64);

/// One fold in flight per window. Hits never wait for a fold. The miss
/// gate is taken without either the LRU or window lock and never by writers.
#[derive(Default)]
pub(super) struct DistributionCache {
    entries: Mutex<VecDeque<(Key, Arc<[OutputPair]>)>>,
    miss: Mutex<()>,
}

impl DistributionCache {
    fn lookup(&self, key: Key) -> Option<Arc<[OutputPair]>> {
        let mut entries = self.entries.lock().expect("distribution cache poisoned");
        let position = entries.iter().position(|(stored, _)| *stored == key)?;
        let entry = entries.remove(position)?;
        let outputs = Arc::clone(&entry.1);
        entries.push_front(entry);
        Some(outputs)
    }

    fn get(
        &self,
        key: Key,
        record: impl FnOnce(PayoutMetrics),
        build: impl FnOnce() -> Result<Snapshot, WindowError>,
    ) -> Result<Arc<[OutputPair]>, WindowError> {
        if let Some(outputs) = self.lookup(key) {
            return Ok(outputs);
        }
        let _flight = self.miss.lock().expect("payout gate poisoned");
        if let Some(outputs) = self.lookup(key) {
            return Ok(outputs);
        }
        let snapshot = build()?;
        let (outputs, metrics) =
            snapshot.fold(key.3, PayeeLimits::for_network(snapshot.network))?;
        record(metrics);
        let outputs: Arc<[OutputPair]> = outputs.into();
        let mut entries = self.entries.lock().expect("distribution cache poisoned");
        // Charge a conservative 256 bytes per address/amount and entry
        // header, including allocation padding. The queue is capped too.
        let cost = |outputs: &[OutputPair]| 256 * (1 + outputs.len());
        let mut bytes =
            entries.iter().map(|(_, value)| cost(value)).sum::<usize>() + cost(&outputs);
        while bytes > 63 * 1024 * 1024 || entries.len() >= 2048 {
            bytes -= cost(&entries.pop_back().expect("bounded output count").1);
        }
        entries.push_front((key, Arc::clone(&outputs)));
        Ok(outputs)
    }
}

/// Both job construction and validation use this exact distribution. All
/// header, proof and coinbase comparisons remain outside the cache.
pub(crate) fn cached_outputs(
    window: &RwLock<PplnsWindow>,
    store: &ChainStoreHandle,
    anchor: BlockHash,
    sats: u64,
    update: bool,
) -> Result<Arc<[OutputPair]>, WindowError> {
    let (cache, network) = {
        let window = window.read().expect("window poisoned");
        (Arc::clone(&window.distributions), window.network)
    };
    #[cfg(not(test))]
    let record = |metrics| store.record_payout_metrics(metrics);
    #[cfg(test)]
    let record = |_| {};
    cache.get((RULESET_VERSION, network, anchor, sats), record, || {
        let mut window = window.write().expect("window poisoned");
        if update {
            window.update(store)?;
        }
        if window.is_empty() {
            return Err(WindowError::ReadFailure(
                format!("PPLNS window has no confirmed entries, cannot build a payout for anchor {anchor}").into()
            ));
        }
        window.snapshot(anchor, store)
    })
}

#[cfg(test)]
mod tests {
    use super::super::ScriptKeys;
    use super::*;
    use bitcoin::{ScriptBuf, hashes::Hash};
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn concurrent_same_anchor_builds_once_and_amount_is_part_of_key() {
        let cache = DistributionCache::default();
        let builds = AtomicUsize::new(0);
        let barrier = Barrier::new(2);
        let key = (
            RULESET_VERSION,
            Network::Regtest,
            BlockHash::all_zeros(),
            10_000,
        );
        let build = || {
            builds.fetch_add(1, Ordering::SeqCst);
            let mut scripts = ScriptKeys::new(Network::Regtest);
            let mut bytes = vec![0, 20];
            bytes.extend([7; 20]);
            let fallback = scripts.key_for(&ScriptBuf::from_bytes(bytes));
            let mut aggregate = Aggregate::default();
            aggregate.split(fallback.into(), 1024, &[], true);
            Ok(Snapshot {
                saturated: None,
                aggregate,
                scripts: scripts.scripts,
                network: Network::Regtest,
            })
        };
        let lookup = || {
            barrier.wait();
            cache.get(key, |_| {}, build).unwrap()
        };
        let outputs = thread::scope(|scope| {
            let worker = scope.spawn(lookup);
            let outputs = lookup();
            assert!(Arc::ptr_eq(&outputs, &worker.join().unwrap()));
            outputs
        });
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert_eq!(outputs[0].amount.to_sat(), 10_000);
        let changed = cache
            .get((key.0, key.1, key.2, 20_000), |_| {}, build)
            .unwrap();
        assert_eq!(changed[0].amount.to_sat(), 20_000);
        assert_eq!(builds.load(Ordering::SeqCst), 2);
    }
}
