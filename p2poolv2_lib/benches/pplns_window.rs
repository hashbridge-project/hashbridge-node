// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Benchmarks for PplnsWindow update and accumulate_weighted_difficulty.
//!
//! Fills the PPLNS window to its payout depth (maturity skip plus window,
//! 127,008 confirmed entries) with 10% uncle ratio, then benchmarks both
//! operations: with shares that carry no payee lists, and with shares that
//! carry `MAX_PAYEES`-entry lists, all distinct or repeating like a hub's.
//! Each window's heap is reported as it is built.

use bitcoin::BlockHash;
use bitcoin::CompressedPublicKey;
use bitcoin::ScriptBuf;
use bitcoin::hashes::Hash;
use criterion::{Criterion, criterion_group, criterion_main};
use p2poolv2_lib::accounting::payout::sharechain_pplns::pplns_window::{PAYOUT_DEPTH, PplnsWindow};
use p2poolv2_lib::shares::payee::{MAX_PAYEES, Payee, PayeeRoot, payee_root};
use p2poolv2_lib::test_utils::{
    PUBKEY_2G, PUBKEY_3G, PUBKEY_4G, PUBKEY_5G, PUBKEY_G, setup_test_chain_store_handle,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

/// Total confirmed shares to fill the window: the full payout walk from the
/// tip covers the maturity skip and the window.
const TOTAL_CONFIRMED_SHARES: usize = PAYOUT_DEPTH;

/// Every Nth confirmed share references one uncle, yielding ~10% uncles.
const UNCLE_INTERVAL: usize = 10;

/// Base difficulty for benchmark shares.
const BASE_DIFFICULTY: u128 = 1024;

/// Miner pubkey strings used to derive distinct addresses.
const MINER_PUBKEYS: [&str; 5] = [PUBKEY_G, PUBKEY_2G, PUBKEY_3G, PUBKEY_4G, PUBKEY_5G];

/// Consecutive shares that carry the same list in the hub-like case: a hub
/// derives one list per ledger snapshot and its shares on that snapshot's
/// jobs all commit it.
const HUB_SHARES_PER_LIST: usize = 100;

/// Samples for the payee list benchmarks, whose iterations take long.
const PAYEE_LIST_SAMPLE_SIZE: usize = 10;

/// Counts the heap bytes allocated and not yet freed, so each window's heap
/// can be reported.
struct CountingAllocator;

static ALLOCATED_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            ALLOCATED_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            ALLOCATED_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) };
        ALLOCATED_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_pointer = unsafe { System.realloc(pointer, layout, new_size) };
        if !new_pointer.is_null() {
            ALLOCATED_BYTES.fetch_add(new_size, Ordering::Relaxed);
            ALLOCATED_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        new_pointer
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

/// Derive a Signet p2wpkh address string from a hex-encoded compressed pubkey.
fn address_from_pubkey(pubkey_hex: &str) -> String {
    let pubkey: CompressedPublicKey = pubkey_hex.parse().expect("valid test pubkey");
    bitcoin::Address::p2wpkh(&pubkey, bitcoin::Network::Signet).to_string()
}

/// Create a deterministic BlockHash from an index by filling a 32-byte array.
fn blockhash_from_index(index: usize) -> BlockHash {
    let mut bytes = [0u8; 32];
    let index_bytes = index.to_le_bytes();
    let copy_length = index_bytes.len().min(bytes.len());
    bytes[..copy_length].copy_from_slice(&index_bytes[..copy_length]);
    BlockHash::from_byte_array(bytes)
}

/// Build miner address strings from the well-known test pubkeys.
fn build_miner_addresses() -> Vec<String> {
    MINER_PUBKEYS
        .iter()
        .map(|pubkey_hex| address_from_pubkey(pubkey_hex))
        .collect()
}

/// The payee list numbered `list_index`: the same `MAX_PAYEES` P2WPKH
/// scripts, sorted, with parts no other list has.
fn benchmark_payee_list(list_index: usize) -> Vec<Payee> {
    (0..MAX_PAYEES)
        .map(|payee_index| {
            let mut script = vec![0x00, 0x14];
            script.extend([payee_index as u8; 20]);
            Payee {
                script: ScriptBuf::from_bytes(script),
                part: 1_000_000 + list_index as u32 + payee_index as u32,
            }
        })
        .collect()
}

/// Build a PplnsWindow pre-filled with confirmed shares and uncles.
///
/// Creates `share_count` confirmed entries with every `UNCLE_INTERVAL`th
/// entry referencing one uncle, giving roughly 10% uncle ratio. With
/// `shares_per_list`, each run of that many consecutive shares carries one
/// `MAX_PAYEES`-entry list; without, the shares carry no lists.
#[allow(clippy::type_complexity)] // tuples mirror populate_for_benchmark's signature
fn build_benchmark_window(share_count: usize, shares_per_list: Option<usize>) -> PplnsWindow {
    // Taken before the input is built: populate_for_benchmark consumes and
    // frees it, so what is still allocated after populating is the window.
    let heap_before = ALLOCATED_BYTES.load(Ordering::Relaxed);
    let miner_addresses = build_miner_addresses();
    let miner_count = miner_addresses.len();

    let mut confirmed_shares: Vec<(BlockHash, String, u128, Vec<(String, u128)>)> =
        Vec::with_capacity(share_count);

    let mut uncle_counter: usize = 0;

    for share_index in 0..share_count {
        let miner_address = miner_addresses[share_index % miner_count].clone();
        let difficulty = BASE_DIFFICULTY + share_index as u128;
        let blockhash = blockhash_from_index(share_index);

        let uncle_data = if share_index % UNCLE_INTERVAL == 0 {
            let uncle_miner = miner_addresses[(uncle_counter + 2) % miner_count].clone();
            let uncle_difficulty = BASE_DIFFICULTY * 8 / 10;
            uncle_counter += 1;
            vec![(uncle_miner, uncle_difficulty)]
        } else {
            Vec::new()
        };

        confirmed_shares.push((blockhash, miner_address, difficulty, uncle_data));
    }

    eprintln!("  populated {} confirmed entries", confirmed_shares.len());

    let empty_root = payee_root(&[]);
    let mut current_list: Option<(usize, PayeeRoot, Vec<Payee>)> = None;
    let started = Instant::now();
    let mut window = PplnsWindow::new(bitcoin::Network::Signet);
    window.populate_for_benchmark(confirmed_shares, |share_index| {
        let Some(shares_per_list) = shares_per_list else {
            return (empty_root, Vec::new());
        };
        let list_index = share_index / shares_per_list;
        if current_list
            .as_ref()
            .is_none_or(|(index, _, _)| *index != list_index)
        {
            let payees = benchmark_payee_list(list_index);
            current_list = Some((list_index, payee_root(&payees), payees));
        }
        let (_, root, payees) = current_list.as_ref().expect("set above");
        (*root, payees.clone())
    });
    let elapsed = started.elapsed();
    drop(current_list);
    let heap_bytes = ALLOCATED_BYTES
        .load(Ordering::Relaxed)
        .saturating_sub(heap_before);
    eprintln!(
        "  window heap {:.1} MiB, populated in {elapsed:.2?}",
        heap_bytes as f64 / (1024.0 * 1024.0)
    );
    window
}

/// Benchmark the full-window payout walk via the canonical anchored path.
///
/// Anchoring on the tip (the front entry) walks the entire window, matching
/// the work the producer and validator do per share. The anchor is in the
/// window, so the chain store handle is never dereferenced.
fn bench_get_distribution_from_start_hash(criterion: &mut Criterion) {
    let runtime = tokio::runtime::Runtime::new().expect("failed to build tokio runtime");
    let (chain_store_handle, _temp_dir) = runtime.block_on(setup_test_chain_store_handle(false));
    let mut window = build_benchmark_window(TOTAL_CONFIRMED_SHARES, None);
    // populate_for_benchmark pushes newest-to-oldest, so index 0 is the tip.
    let tip = blockhash_from_index(0);

    criterion.bench_function("get_distribution_from_start_hash_full_window", |bencher| {
        bencher.iter(|| {
            black_box(
                window
                    .get_distribution_from_start_hash(tip, &chain_store_handle)
                    .expect("tip should be in window"),
            );
        });
    });
}

/// Benchmark the stale-key sweep that runs after eviction on every update.
fn bench_prune_unreferenced_keys(criterion: &mut Criterion) {
    let mut window = build_benchmark_window(TOTAL_CONFIRMED_SHARES, None);

    criterion.bench_function("prune_unreferenced_keys_full_window", |bencher| {
        bencher.iter(|| {
            window.prune_unreferenced_keys_for_benchmark();
        });
    });
}

/// Benchmark the payout walk and the key sweep over a full window whose
/// shares carry `MAX_PAYEES`-entry lists: every share its own list, and each
/// list shared by `HUB_SHARES_PER_LIST` consecutive shares.
fn bench_payee_lists(criterion: &mut Criterion) {
    let runtime = tokio::runtime::Runtime::new().expect("failed to build tokio runtime");
    let (chain_store_handle, _temp_dir) = runtime.block_on(setup_test_chain_store_handle(false));
    let tip = blockhash_from_index(0);

    for (case, shares_per_list) in [("distinct_lists", 1), ("hub_lists", HUB_SHARES_PER_LIST)] {
        eprintln!("{case}:");
        let mut window = build_benchmark_window(TOTAL_CONFIRMED_SHARES, Some(shares_per_list));
        let mut group = criterion.benchmark_group(case);
        group.sample_size(PAYEE_LIST_SAMPLE_SIZE);
        group.bench_function("get_distribution_from_start_hash_full_window", |bencher| {
            bencher.iter(|| {
                black_box(
                    window
                        .get_distribution_from_start_hash(tip, &chain_store_handle)
                        .expect("tip should be in window"),
                );
            });
        });
        group.bench_function("prune_unreferenced_keys_full_window", |bencher| {
            bencher.iter(|| {
                window.prune_unreferenced_keys_for_benchmark();
            });
        });
        group.finish();
    }
}

criterion_group!(
    benches,
    bench_get_distribution_from_start_hash,
    bench_prune_unreferenced_keys,
    bench_payee_lists
);
criterion_main!(benches);
