// SPDX-License-Identifier: MIT OR Apache-2.0

//! Release-only PPLNS gate. Run once per uncle count in separate cgroups.
use bitcoin::{
    BlockHash, Network, ScriptBuf,
    hashes::{Hash, sha256},
};
use p2poolv2_lib::accounting::payout::sharechain_pplns::pplns_window::{PAYOUT_DEPTH, PplnsWindow};
use p2poolv2_lib::shares::payee::{Payee, PayeeRoot, payee_root};
use p2poolv2_lib::test_utils::setup_test_chain_store_handle;
use std::sync::RwLock;
use std::time::{Duration, Instant};
use std::{env, fs, thread};

fn memory(field: &str) -> u64 {
    fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find(|line| line.starts_with(field))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}

fn list(number: u64) -> (PayeeRoot, Vec<Payee>) {
    let mut payees: Vec<_> = (0..16)
        .map(|index| {
            let mut bytes = vec![0x51, 0x20];
            bytes.extend(sha256::Hash::hash(&(16 * number + index).to_be_bytes()).to_byte_array());
            Payee {
                script: ScriptBuf::from_bytes(bytes),
                part: 1 << 28,
            }
        })
        .collect();
    payees.sort_unstable_by(|left, right| left.script.cmp(&right.script));
    (payee_root(&payees), payees)
}

fn push(window: &mut PplnsWindow, height: usize, uncles: usize, replacement: bool) -> BlockHash {
    let number = if replacement {
        height + 1_000_000
    } else {
        height
    };
    let lists: Vec<_> = (0..=uncles)
        .map(|offset| list((number * 4 + offset) as u64))
        .collect();
    let mut fallback = vec![0x00, 0x14];
    fallback.extend([1; 20]);
    let hash = BlockHash::hash(&number.to_be_bytes());
    window.push_hostile(
        hash,
        height as u32,
        &ScriptBuf::from_bytes(fallback),
        &lists,
    );
    hash
}

#[tokio::main]
async fn main() {
    let uncles: usize = env::args().nth(1).unwrap().parse().unwrap();
    assert!(matches!(uncles, 0 | 3));
    assert_eq!(PAYOUT_DEPTH, 127008);
    let (store, _directory) = setup_test_chain_store_handle(false).await;
    let baseline = memory("VmRSS:");
    let mut initial = PplnsWindow::new(Network::Bitcoin);
    let capacity = PAYOUT_DEPTH + 8640;
    if env::args().nth(2).as_deref() == Some("fan-in") {
        let lists = vec![list(0); uncles + 1];
        let mut hash = BlockHash::all_zeros();
        for height in 0..capacity {
            let mut fallback = vec![0, 20];
            fallback.extend([height as u8; 20]);
            hash = BlockHash::hash(&height.to_be_bytes());
            initial.push_hostile(
                hash,
                height as u32,
                &ScriptBuf::from_bytes(fallback),
                &lists,
            );
        }
        let window = RwLock::new(initial);
        let start = Instant::now();
        let count = PplnsWindow::measure_distribution(&window, &store, hash, 312500000);
        println!(
            "fan_in uncles={uncles} count={count} cold={:?} peak_kib={}",
            start.elapsed(),
            memory("VmHWM:")
        );
        return;
    }
    for height in 0..capacity {
        push(&mut initial, height, uncles, false);
    }
    let window = RwLock::new(initial);
    let mut cold = Vec::with_capacity(100);
    let mut hot = Vec::with_capacity(100);
    let mut queue = Duration::ZERO;
    let mut burst = Duration::ZERO;
    let mut peak = Duration::ZERO;
    for index in 0..100 {
        let start = Instant::now();
        let anchor = push(
            &mut window.write().unwrap(),
            capacity + index,
            uncles,
            false,
        );
        let sats = 312500000 + index as u64;
        let count = PplnsWindow::measure_distribution(&window, &store, anchor, sats);
        let elapsed = start.elapsed();
        cold.push(elapsed);
        let start = Instant::now();
        assert_eq!(
            PplnsWindow::measure_distribution(&window, &store, anchor, sats),
            count
        );
        hot.push(start.elapsed());
        queue = (queue + elapsed).saturating_sub(Duration::from_secs(5));
        burst = (burst + elapsed).saturating_sub(Duration::from_millis(200));
        peak = peak.max(queue);
    }
    cold.sort_unstable();
    hot.sort_unstable();
    let start = Instant::now();
    let previous = BlockHash::hash(&(capacity - 1).to_be_bytes());
    thread::scope(|scope| {
        scope.spawn(|| PplnsWindow::measure_distribution(&window, &store, previous, 312500000));
        PplnsWindow::measure_distribution(&window, &store, previous, 312500000)
    });
    let concurrent = start.elapsed();
    let start = Instant::now();
    let mut anchor = previous;
    {
        let mut locked = window.write().unwrap();
        locked.rollback_for_benchmark(capacity as u32 - 1);
        for index in 0..100 {
            anchor = push(&mut locked, capacity + index, uncles, true);
        }
    }
    PplnsWindow::measure_distribution(&window, &store, anchor, 312510000);
    let reorg = start.elapsed();
    let mut pending = Duration::ZERO;
    let mut overrun = Duration::ZERO;
    let start = Instant::now();
    for index in 0..20 {
        let arrival = Duration::from_millis(index * 200);
        thread::sleep(arrival.saturating_sub(start.elapsed()));
        pending = pending.max(start.elapsed().saturating_sub(arrival));
        let anchor = push(
            &mut window.write().unwrap(),
            capacity + 100 + index as usize,
            uncles,
            false,
        );
        PplnsWindow::measure_distribution(&window, &store, anchor, 312520000 + index);
        overrun = start
            .elapsed()
            .saturating_sub(arrival + Duration::from_millis(200));
    }
    let start = Instant::now();
    let mut steady_misses = 0;
    for index in 0..8 {
        let arrival = Duration::from_secs(index * 5);
        thread::sleep(arrival.saturating_sub(start.elapsed()));
        let anchor = push(
            &mut window.write().unwrap(),
            capacity + 120 + index as usize,
            uncles,
            false,
        );
        PplnsWindow::measure_distribution(&window, &store, anchor, 312530000 + index);
        if start.elapsed() > arrival + Duration::from_secs(5) {
            steady_misses += 1;
        }
    }
    println!(
        "uncles={uncles} cold_p99={:?} hot_p99={:?} trace_2x_peak={peak:?} trace_2x_end={queue:?} trace_5ps_end={burst:?} concurrent_100_back={concurrent:?} reorg_100={reorg:?} burst_wait_peak={pending:?} burst_end={overrun:?} steady_misses={steady_misses} baseline_kib={baseline} rss_kib={} peak_kib={} incremental_peak_kib={}",
        cold[98],
        hot[98],
        memory("VmRSS:"),
        memory("VmHWM:"),
        memory("VmHWM:") - baseline
    );
}
