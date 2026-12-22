# Phase 1 Node verification

The Node defaults to ruleset 2 with 16 payees and three uncles. Set
`HASHBRIDGE_RULESET_VERSION`, `HASHBRIDGE_MAX_PAYEES` and
`HASHBRIDGE_MAX_UNCLES` when building. The optional `[network.rules]`
table asserts these values at startup with the corresponding lowercase
keys. Version 1 selects the historical 256-entry reader. The Hub owns
the network manifests, federation ID and cross-repository build checks.
The Node leaves genesis unchanged.

## Reproduction

Use the Rust 1.99 development image and an isolated target. Build with
`cargo build --release -p p2poolv2_lib --features test-utils --bin window_gate`.
Run `window_gate 3`, `window_gate 0`, `window_gate 3 fan-in` and
`window_gate 0 fan-in` in fresh Linux containers with
`docker run --rm --cpus=4 --memory=8g` and the target volume mounted.
The release profile uses optimization level 3. The argument sets the
number of uncle lists per share for the workload. Both use the same
ruleset 2 payout code. The zero-uncle build is checked separately.

The driver preloads 135,648 heights including the maturity and 24-hour
buffers. Each paid share and uncle contributes 16 distinct P2TR scripts
with equal parts and a common fallback. It measures 100 new hashes with
changing satoshi totals and a second call for each hash. The table uses
nearest-rank p99. Cold timing includes list generation, slide, snapshot,
fold and cache insertion. Hot timing measures lookup and result access.
Both producer and validator use the cached distribution. Independent
proof, header, exact output checks and network processing are outside
these timings.

| Measurement | Three uncles | Zero uncles |
|---|---:|---:|
| Unique paid entries | 7,741,440 | 1,935,360 |
| Cold p99 | 167.280980 ms | 94.865382 ms |
| Hot p99 | 1.6 us | 2.2 us |
| Two concurrent calls 100 heights back | 174.105287 ms | 43.920479 ms |
| Replace 100 heights and fold | 200.467132 ms | 43.448637 ms |
| Steady deadline misses at 0.2/s | 0/8 | 0/8 |
| Peak start delay at 5/s | 172.677 us | 10.171961 ms |
| Backlog after 20 arrivals at 5/s | 0 | 0 |
| Baseline RSS, KiB | 15,456 | 15,232 |
| Incremental peak RSS, KiB | 990,604 | 253,888 |
| Total peak RSS, KiB | 1,006,060 | 269,120 |
| Concentrated fan-in cold | 283.423 us | 182.415 us |

The driver also replays the 100 measured service times at 5 s and
200 ms intervals. The final queue was empty at both rates. A preliminary
serial scan under concurrent CPU load left 3.615 s of burst work. The
final scan partitions immutable pages across at most four threads and
combines floor sums before applying the single rounding remainder.
The fan-in workload shares 16 payees across 256 rotating fallbacks.

RSS comes from Linux VmHWM minus initial VmRSS for the benchmark
process with a test store. This includes the retained window, interner,
aggregate, scratch space and distribution cache. It excludes a populated
production RocksDB, network actors and Hub. The queue measurements apply
to the distribution path. Live operator RSS, end-to-end sidecar attribution
and independent cross-implementation replay require the federation soak
and review.

## Coinbase headroom

A network-isolated Bitcoin Core 31.2.0 regtest node with
`-blockmaxweight=3900000` and the default 8,000 WU reservation produced
a template with 11 transactions totalling 3,891,980 WU. The RPC template
weight limit was 4,000,000. The builder test uses that sum, 500 outputs
with 42-byte witness scripts, the witness commitment, the HBR1 signature,
a padded share commitment and 400 WU for the header allowance. It measured
103,500 WU of overhead, leaving 4,520 WU. A synthetic template containing
3,900,000 WU of transactions alone exceeds the limit by 3,500 WU and is
refused. Preserve Core's reservation. This checks template construction
and arithmetic without submitting a mined block.

## Consensus and admission checks

- Reversed delivery and non-candidate fetch tests cover pending nephews,
  the valid and invalid wake paths, and promotion after a full verdict.
  The fetcher test binds a request to its peer and consumes it once.
- The bait test rejects an invalid uncle before payout. Selection excludes
  header-only, assumed, and invalid bodies. Historical status byte 3
  decodes as assumed. A full verdict uses byte 4.
- Cold-sync boundary assertions span all seven heights around the first
  previously in-zone height. The fetch floor includes the full cache and
  its uncles, 262,662 shares behind the tip. Candidate invalidation tests verify the replacement
  tip and chain work.
- Admission tests cover depth 144 and 145, sibling retention by work,
  preservation of the evicted header, branch work without sibling
  inflation, MTP rejection, and disconnect after three refusals. The
  side-body index charges serialized size plus an allowance. Candidate
  and confirmed nephews exempt their uncles until demotion. It reserves
  16 MiB for buffering and reconciles requested and demoted records
  on gossip admission. Live dependencies are protected.
- A 9,001-header test checks rolling work, duplicate overlap and replay
  from the fork without retaining every header. The sim cold-sync test
  uses the real RocksDB missing-body scan and cached payout.
- The work-lead timer tests cover 29 and 30 seconds and loss of the lead.
  The HTTP test checks status 503, the reason and a single sticky counter.
  The Y5 integration test uses the real response and fetch workers.
- Shared window fixtures compare the incremental fold with the reference
  implementation. The concurrent cache test verifies one build for
  simultaneous callers and a separate result when the amount changes.
