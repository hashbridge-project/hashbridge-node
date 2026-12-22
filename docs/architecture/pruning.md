**The architecture files are LLM generated. The goal is make it easier
for new comers to the code base and other LLMs to quickly understand
the design and remain consistent with the design choices.**

# Pruning Architecture

This document describes how P2Poolv2 handles chain pruning. It covers
efficient syncing, validating blocks in two zones, and deleting old block
bodies.

**Status.**
- Implemented: header sync, body fetch, two-zone validation, the
  confirmation pipeline, block body deletion and the reorg depth limit
  ("Block Body Pruning").
- Open: the reorg depth limit redoes its refusal on every announcement of a
  refused block (see "Reorg Depth Limit").
- Removed: shares no longer carry transactions of their own, so the output
  spendability rules, the transaction column families and the missing-input
  design that depended on them are gone. A share body is its bitcoin
  coinbase and coinbase merkle branch.

## Overview

P2Poolv2 retains a rolling window of chain data. Old block bodies are
pruned while headers are kept indefinitely. The system uses two depth
constants:

- **PAYOUT_DEPTH** (127,008 blocks, ~14.7 days): `COINBASE_MATURITY`
  (6,048) plus `PPLNS_WINDOW_SHARES` (120,960). Blocks within this depth
  get full validation. It covers every share a coinbase near
  the tip can pay: the maturity skip and then the PPLNS window (see
  `payout-distribution.md`).
- **PRUNE_DEPTH** (262,662 blocks, ~30.4 days) covers both the full
  validation zone and every list needed to initialise the payout cache.

On cold sync at candidate height T, full validation begins at T - 127,010.
The confirmed parent is at T - 127,011. Loading the cache reads down to
that height minus 135,648 (payout depth plus the 8,640-share buffer).
Its oldest uncle list can be three heights earlier, at T - 262,662.
The inclusive body fetch floor must reach this height.

### Constants

| Constant | Value | Meaning |
|---|---|---|
| COINBASE_MATURITY | 6,048 | 70% of a day at 10s/block |
| PPLNS_WINDOW_SHARES | 120,960 | 14 days at 10s/block |
| PAYOUT_DEPTH | 127,008 | COINBASE_MATURITY + PPLNS_WINDOW_SHARES |
| PRUNE_DEPTH | 262,662 | 2 x PAYOUT_DEPTH + PPLNS_WINDOW_BUFFER + 2 x MAX_UNCLES_DEPTH |
| PRUNE_INTERVAL | 360 | 1 hour of blocks |
| Block height | u32 | Overflows in ~1,361 years |

Defined in `accounting/payout/sharechain_pplns/pplns_window.rs`.

## Model: Rules for Validity, Boundaries for Storage

**Validity rules are measured from the block, so every node agrees.**
These are:
- the PPLNS anchor on the block's parent, with its maturity skip;
- uncle depth.

The block's own height fixes each of them, and none depends on a node's
tip.

**Storage boundaries are measured from each node's own tip, so they are
local.** These are:
- `prune_height = candidate_tip - PRUNE_DEPTH`;
- the body fetch range;
- the prune target, where deletion stops.

They decide what a node stores, never whether a block is valid. Nodes
with different tips have different prune heights and still reach the
same verdict on every block.

No block this node fully validates reads a body below `prune_height`:
the fetch range includes the full cache load and its uncles, as derived
above. Validity is never inferred from data being absent.

**Two effects of different tips remain, and both are accepted.**

1. **Short data availability gaps.** A lagging node has a lower prune
   height, so it may need bodies its peers have already deleted. The
   gap is short-lived:
   - Headers sync before bodies are fetched, so a node's tip matches its
     peers' before it asks for bodies.
   - Deletion lags the boundary by one `PRUNE_INTERVAL` (see
     "Boundaries"), which serves peers up to 360 blocks behind.
2. **The validation zone a block gets depends on the tip.**
   - A block is fully validated on a node whose tip is near it. It gets
     PoW-only checks on a node whose tip is far ahead, such as a fresh
     sync.
   - The two could only disagree about a block that breaks the full
     rules but is buried `PAYOUT_DEPTH` deep under the most-work chain.
   - Honest miners never build on such a block, because
     `get_mining_base` only extends BlockValid blocks. Burying one
     therefore takes a majority of the hashrate.
   - This is the same trust model as assumevalid. It is already
     accepted in `share-processing-pipeline.md`, and pruning does not
     change it.

## Header Sync

Headers are always synced from genesis. The full header chain is kept
permanently, together with each header's template merkle branch. That
comes to about 1.0 KB per share, or about 3.1 GB per year on mainnet
(see "Appendix: Growth of Data Kept Forever").

This provides:

- Full ASERT difficulty validation for every header
- Complete chain connectivity back to genesis
- No trust in peer-provided metadata
- Strongest possible security model

A pruned header sync approach was evaluated and rejected. It required
boundary windows, ASERT skip logic, synthetic parent metadata,
defense-in-depth against malicious starting_height, and weakened the
trust model by making chain fragments "float" with only cumulative
work as a security guarantee. The marginal benefit (~20 min sync
savings, ~4 GB storage) did not justify the complexity and attack
surface.

### Checkpoint-based sync (future)

For faster initial sync, hard-coded checkpoints in the source (like
genesis) can serve as sync start points. A new node uses the
checkpoint hash as a getheaders locator. The peer responds normally
and the first header's parent matches the checkpoint -- same trust as
genesis. Once checkpoints are in place, headers and template merkle
branches below the latest checkpoint can also be pruned, which bounds
the growth above. Not in the MVP.

## Block Body Fetch

After header sync completes, block bodies are fetched only for blocks
within PRUNE_DEPTH of the candidate tip.

The scan start height in `missing_data_scan_start` is clamped upward
to `candidate_tip - PRUNE_DEPTH` so blocks in the prune zone are
never fetched. Their PoW was already validated during header sync.

Relevant code: `store/organise/candidate.rs` (`missing_data_scan_start`).

## Two-Zone Block Validation

When block bodies arrive, validation depends on the block's zone
relative to the candidate tip:

### Prune zone (height <= tip - PAYOUT_DEPTH - MAX_UNCLES_DEPTH)

`validate_below_pplns_depth` runs:
- Coinbase proof, and the body matching the header
- Pool difficulty (PoW)
- Uncle validity
- Block size

Skips: uncle bodies, MTP, bitcoin coinbase payout verification.

### PPLNS zone (height > tip - PAYOUT_DEPTH - MAX_UNCLES_DEPTH)

Ruleset 2 includes three extra heights in both validation stages. The
production full-validation depth is 127,011. The body prune depth is
262,662. On disk, status byte 3 denotes an assumed verdict, including old
verdicts that did not distinguish the tiers. Only byte 4 proves both tiers
ran. An in-zone nephew waits for that proof for every uncle, including
non-candidates. An invalid uncle invalidates the nephew. A missing body
triggers an explicit fetch and a retry when the dependency completes.
Local selection requires a body and a full verdict.

`validate_share_block` runs all checks. `validate_with_chain_context`
runs MTP and bitcoin coinbase payout validation before promotion to
confirmed.

### Zone determination

`check_pplns_zone(blockhash, chain_store_handle)` looks up the
block's height and candidate tip from the store. Returns `Ok(true)`
for PPLNS zone, `Ok(false)` for prune zone.

When metadata is not yet available (locally mined blocks, async store
write race), defaults to PPLNS zone (full validation). Only real store
errors (Database, ChannelClosed) are propagated.

Relevant code:
- `shares/validation/mod.rs` (`is_in_pplns_zone`, `check_pplns_zone`,
  `validate_below_pplns_depth`)
- `node/validation_worker.rs` (`validate_and_emit`)
- `node/organise_worker.rs` (`validate_and_promote_block`)

## Confirmation Pipeline (prune-zone promotion)

The confirmation pipeline (`organise_block`) promotes candidate blocks
to confirmed status. Blocks below the prune boundary are promoted
without requiring block body data.

### Flow

`organise_block` computes `prune_height = candidate_tip - PRUNE_DEPTH`
(`prune_height_for_tip`) once from a single candidate tip snapshot, then passes it to all
downstream functions to avoid inconsistency from concurrent updates.

### Gates modified for pruning

1. **`contiguous_candidates_with_block_data`**: blocks with
   `height < prune_height` pass without `share_block_exists` check.
   Blocks at or above require full body data.

2. **`all_block_and_uncle_data_available`**: both blocks and their
   uncles are checked against prune_height using
   `get_block_height_from_metadata`. Blocks or uncles below
   prune_height skip the body check. Returns `Result<bool, StoreError>`
   -- propagates errors when metadata or expected_height is missing
   (these indicate store corruption for candidates that went through
   organise_header). Missing headers also error rather than silently
   assuming no uncles.

### Consistency

`organise_block` reads candidate_tip_height once and derives
prune_height from it. This single snapshot is passed to
`find_promotable_candidates`, `should_extend_confirmed`,
`reorg_confirmed`, and `try_fallback_confirmation` to avoid divergence
from concurrent header arrivals advancing the candidate tip.

Relevant code:
- `store/organise/organise_block.rs` (`organise_block`,
  `find_promotable_candidates`, `contiguous_candidates_with_block_data`)
- `store/organise/confirmed.rs` (`all_block_and_uncle_data_available`,
  `should_extend_confirmed`, `reorg_confirmed`)

## Block Body Pruning

### What is kept and what is deleted

| Data | Fate | Why |
|---|---|---|
| `Header`, `BlockMetadata` (incl. `chain_work`), `BlockIndex`, `h:` height lists, confirmed `BlockHeight` entries | kept forever | Header sync starts from genesis; the hashrate metric reads `chain_work` |
| `TemplateMerkleBranches` | kept forever | `getheaders` sends each header with its branch (`receivers/getheaders.rs`) |
| `FoundBlocks` | kept forever | Never pruned (`metrics.md`) |
| `Uncles` | kept | Small, and derived from headers |
| `BitcoinCoinbase` | deleted below the prune target | Body data, and the marker of a stored body |
| candidate `BlockHeight` entries | deleted at every height below the prune target | Far below the confirmed tip they duplicate the confirmed entries |

Out of scope: the wallet API, whose window follows `PAYOUT_DEPTH`.

### Boundaries

Nothing about pruning is persisted. Both boundaries are computed from the
candidate tip (`store/prune_blocks.rs`):

```
prune_height_for_tip(tip) = tip - PRUNE_DEPTH                   // the gates
prune_target_for_tip(tip) = tip - PRUNE_DEPTH - PRUNE_INTERVAL  // deletion
```

- **The gates use `prune_height`.** `organise_block`,
  `missing_data_scan_start`, `BlockReceiver` and `verify_chain` all call
  `prune_height_for_tip` (or `Store::prune_height`, which reads the
  candidate tip and returns 0 when there is none).
- **Deletion stops at `prune_target`,** one `PRUNE_INTERVAL` lower. The gap
  does two jobs:
  - A node keeps 360 or more heights below its own boundary, which peers
    slightly behind it may still fetch.
  - It replaces a "never move down" watermark. A tip drop smaller than
    `PRUNE_INTERVAL` can never make the gates demand a deleted body. A larger
    drop needs a reorg to a chain hundreds of blocks shorter with more work;
    even then the bodies are fetched again from peers that hold them. The gap
    absorbs honest reorgs only, not attacks (see "Reorg Depth Limit").
- **A failed tip read in `BlockReceiver`** falls back to the last prune
  height it computed, cached in memory, not to 0.

### Pruner

The work is split in two:
- `Store::prune_block_bodies_chunk(from, to, batch)` deletes the bodies at
  heights `[from, to)` into one `WriteBatch`. It runs on the writer thread
  through `WriteCommand::PruneBlockBodiesChunk { from, to, reply }`, which
  commits the batch.
- `ChainStoreHandle::prune_block_bodies(from, target)` sends one chunk command
  per `PRUNE_INTERVAL` heights, so normal writes run between chunks. It
  returns `PruneStats` (blocks deleted).

For each chunk:

1. **Enumerate.** Use the `h:` height lists to find every block at each
   height, including forks and uncles. Genesis (height 0) is never pruned.
2. **Find bodies.** Read `BitcoinCoinbase` with one `multi_get`. Blocks
   with no entry are header-only and have nothing to delete.
3. **Delete per-block data:** `BitcoinCoinbase`.
4. **Delete the candidate index entry** (`height:c` in `BlockHeight`) at
   every height in the chunk.
   - Promotion reads candidates above the confirmed tip, so this needs the
     confirmed tip above the chunk. Pruning only runs while the node is
     current, which keeps the confirmed tip far above the prune target.
   - Confirmed blocks carry `ChainMembership::Confirmed`, and reorgs that
     branch from the confirmed chain do not read the candidate index.

An interrupted chunk repeats cleanly: every delete is idempotent.

`share_block_exists` keys off `BitcoinCoinbase`. The gates already accept
a missing body below `prune_height`, so they need no other change.

Reorg-out of a pruned confirmed block needs no new code:
`rewind_confirmed_entries` reads only the height index and metadata.

### Start point

The pruner's start is derived, not stored.
`Store::find_prune_start(target)` binary-searches heights
`[1, min(target, top_confirmed + 1))` for the lowest confirmed block that
still has a body, and returns `target` when none does. The predicate is
monotone: heights are header-only below the original fetch floor or the
pruned range, and have bodies above it, because the gates require bodies
for confirmation at or above `prune_height`.

Correctness does not depend on the search. A start that is too low only
re-checks heights, and a start that is too high only leaks a few fork
bodies; neither deletes anything at or above the target.

After a run that prunes, the background task keeps its target in memory as
the next start, so the search only runs until the first such run after a
restart.

### Triggering

Pruning is fully automatic. There is no CLI command and no API trigger.

- **Task.** `build_node` starts `start_block_body_pruning`
  (`p2poolv2_node/src/background_tasks.rs`). Hydrapool mode, which pruned
  PPLNS shares instead, is gone.
- **Interval.** Every `BACKGROUND_TASK_INTERVAL`, fixed at 6 hours in code
  (the old `background_task_frequency_hours` config option is removed). The
  first tick fires at startup. A run that overruns the interval delays the
  next tick (`MissedTickBehavior::Delay`) rather than bursting.
- **Decision.** Each tick calls `ChainStoreHandle::prune_block_bodies_if_due`.
  The pure function `get_range_to_prune(is_current, candidate_tip_height,
  next_prune_start, find_prune_start)` returns the range `[start, target)`,
  or nothing when:
  - the node is not current (`is_current()`);
  - there is no candidate tip;
  - the start has reached the target.

  The start search only runs when both gates pass.
- **No startup prune.** An ungated prune could run while the confirmed
  chain lags the candidate chain, for example after a restart mid-sync, and
  step 4 would delete candidate entries promotion still needs. After a
  restart the backlog is pruned on the first tick once the node is current.
- **No manual compaction.** The body column families are keyed by hash, not
  height, so a manual compaction would rewrite each of them whole. It is
  exclusive by default, which blocks RocksDB's automatic compaction under
  write load, and it cannot be cancelled at shutdown. Automatic compaction
  reclaims the space and the tombstones.
- **Errors** shut the node down through `ShutdownReason::Error`.

Tombstones scale with the data deleted, not with how often the pruner runs.
At 6 hours a run deletes about 2,160 heights, and the node holds between
`PRUNE_DEPTH + 360` and about `PRUNE_DEPTH + 2,520` heights of bodies.

### Ingress and serving

- **`BlockReceiver`.** If a block's known height is below
  `current_prune_height()`, it drops the block without storing it. The
  header and metadata already exist.
- **Writer guard.** `add_share_block` refuses a body whose height is below
  `prune_target()` with `StoreError::BelowPruneHeight`. The receiver check
  alone can race with a prune chunk; the writer runs both commands in
  order, so its check cannot. `store_and_emit_validation` treats the error
  as success without queuing validation.
- **Block requests.** A pruned body goes through the existing
  `get_share -> None` path, which replies `NotFound` without penalising the
  requester.
- **Headers.** `getheaders` serves every header from genesis with its
  stored merkle branch, pruned heights included.
- **API.** `/share` with `full=true` returns the header with
  `"pruned": true` for a pruned body below `prune_height`, instead of
  `NotFound`.
- **Candidate readers.** These need no change:
  - `build_locator` falls back to the confirmed index.
  - `query_candidates` (the API `candidates` endpoint and CLI `db_query`)
    returns only heights above the deleted range; its doc says so.
  - `organise_block`, `detach_candidate_branch` and
    `reorg_candidate_from_candidate` read only above the confirmed tip.
- **Parent-wait buffer.** Eviction (`mine-on-bitcoin-chain.md` change 2) is
  still pending; when it lands it should use `prune_height`.

### Reorg Depth Limit

Pruning makes the prune target an implicit checkpoint. A heavier branch
forking below it needs the fork point's body, which every node has deleted,
so following it would stall confirmation for as long as the attacker keeps
the work lead.

`organise_header` therefore refuses to reorg the candidate chain onto a
branch whose fork point is below `prune_target_for_tip(candidate tip)`.
`reorg_branch_forks_below_prune_target` (`store/organise/candidate.rs`)
walks `get_branch_to_chain` to the branch point, the same walk
`reorg_candidate` does, and compares its height. On a refusal it logs
`Refusing candidate reorg to <hash>: branch forks below the prune target`
at info and returns `Ok(None)`, as the invalid-branch refusal does. The
walk stops on chain membership, not on the candidate index, so deleting
candidate entries does not affect it.

What different attacks achieve:

| Attack | Result |
|---|---|
| A lower tip by itself (a lighter fork, a withheld chain) | Harmless: lighter branches are never followed, and the 360-height gap absorbs honest tip drops |
| A heavier branch forking above the prune target | The store can follow it, subject to the independent payout cache limit |
| A heavier branch forking below the prune target | Refused. Building one means out-working about 30.4 days of the whole pool. The work lead triggers the fork alarm if it persists for 30 seconds |
| A fake tall tip to move the prune target up | Blocked: headers are PoW-bound, and pruning only runs while `is_current()` |

Fresh nodes syncing from genesis have no competing fork, so they are
unaffected. The payout cache can prevent recovery well before the disk
prune target. Beyond its 8,640-share buffer a node can no longer compute
the first replacement payout. During header presync each peer has a recent
DAG for median time and uncle checks, height and cumulative work, and
sparse hashes for verifying replay. Only a strict work lead authorizes
replay from the fork. The first pass writes no deferred headers. A tie,
loss of the lead or invalidation retires the 30-second timer. Running
out of space or receiving an incomplete page cannot start it.

**Open issue: the refusal is not remembered.** The node redoes it on every
announcement of a block on the refused branch: it sends `getheaders`, gets
the branch's headers back from height 1, and refuses each one again with a
walk to the fork point. The sim `deep-fork-refused` run logged about 10,000
refusals in 90 seconds over 474 headers. At production depth that cost is
quadratic in the fork depth, and a peer holding such a branch can trigger it
with made-up announcements at no extra work. Reaching it needs a majority
attack first. The planned fix keeps refused fork points in memory so a
repeat refusal costs a lookup, and disconnects a peer whose chain is
refused.

### Tests

- Store level (`store/prune_blocks.rs`): one test per case of the
  boundaries, `get_range_to_prune`, `find_prune_start`, the chunk deletes,
  forks, reruns and the writer guard.
- Serving (`p2poolv2_tests/src/pruned_serving_test.rs`): the real
  `getheaders` and `getdata` handlers against a pruned store, and the
  locator.
- Reorg depth limit: `candidate.rs` unit tests for
  `reorg_branch_forks_below_prune_target`.
- Sim (`load-tests/sim`, RUNBOOK Tests H and I). The sim build compiles
  short depths (prune depth 200, interval 20, background interval 30s; see
  `docs/simulation/overview.md`), so every scenario prunes:
  - `pruned-join`: a wiped node syncs from genesis off pruned peers;
  - `deep-fork-refused`: a minority group forked at genesis refuses the
    heavier majority once every node has pruned;
  - `shallow-fork-reorged`: the control, where the same minority reconnects
    above the prune target and follows the majority.

### Deferred

- **Conditional deletes.** The chunk deletes candidate entries for every
  height without checking that they exist, and each delete writes a
  tombstone, again on every rerun. Checking them with one `multi_get` first
  and deleting only present keys would avoid that.
- **Bitcoin header store (#652).** When it lands it keeps at least
  `PAYOUT_DEPTH + PRUNE_DEPTH` plus one retarget period, about 8,400
  headers (see `mine-on-bitcoin-chain.md` "Retention"). Its pruning belongs
  in the same background task.

## Decisions (2026-10-15)

- **Template merkle branch growth (~1.4 GB/year on mainnet) is accepted
  until checkpoints land.** Deduplicating branches does not help: there
  is about one share per branch. Serving deep headers without branches
  is rejected, because it reopens free header fabrication.
- **Uncapped coinbase payout outputs are accepted.** Pruning holds
  `PRUNE_DEPTH` blocks of coinbases, about 8 GB at 1,000 miners. Capping
  outputs is a payout design change, tracked separately.

## Decisions (2026-10-16 to 2026-10-18, implementation)

- **No persisted watermark.** Both boundaries are computed from the
  candidate tip, and the pruner's start is derived from the data. A stored
  watermark would have to be kept consistent with the store, and later
  cleanup would be harder.
- **Candidate index entries are deleted at every height below the prune
  target,** not only below the confirmed tip (pruner step 4).
- **Fully automatic.** No CLI command and no API trigger.
- **A fixed 6 hour interval,** in code. The
  `store.background_task_frequency_hours` option is removed.
- **A reorg depth limit at the prune target,** refusing forks below it.
- **No manual compaction and no startup prune** (see "Triggering").
- **Sim depths are compile-time constants** under `cfg(feature = "sim")`,
  not sim config, so every node built from one binary agrees on them.
- **Deferred:** the conditional-delete tombstone fix, and the fix for the
  repeated refusal (see "Reorg Depth Limit").

## Alternatives Rejected

- **Height-prefixed transaction keys with `delete_range`.** Outpoint
  lookups need txid-keyed rows, so this would need a second index.
- **A RocksDB compaction filter.** It cannot do the cross-key reference
  check.
- **A persisted watermark** (`meta:pruned_below_height`) written in the
  same batch as each chunk's deletes. Replaced by derived boundaries and a
  derived start point (see "Decisions (2026-10-16 to 2026-10-18)").
- **An offline CLI prune** (`p2poolv2_cli prune`). The background task
  covers every case.
- **A column family per epoch, dropped whole.** Shared txids span
  epochs, and every reader would fan out across column families.

## Appendix: Growth of Data Kept Forever

At one share per 10s there are 3,153,600 shares per year. Sizes are raw
and include the 32-byte key. Hashes do not compress. The figures assume
candidate index entries are pruned.

| Item | Per share | Per year |
|---|---|---|
| `Header` (261 B value + P2TR address + ~0.5 uncles, + key) | ~321 B | 1.0 GB |
| `BlockMetadata` | ~71 B | 0.22 GB |
| `BlockIndex` | ~68 B | 0.21 GB |
| `BlockHeight` (height list + confirmed entry) | ~75 B | 0.24 GB |
| `TemplateMerkleBranches`, 12-13 levels on mainnet (0 for an empty template, 16 max) | 417-449 B | 1.3-1.4 GB |
| **Total on mainnet** | **~1.0 KB** | **~3.1 GB (15 GB after 5 years)** |

The bitcoin coinbase is body data and is pruned. It is about `235 + 31
* miners` bytes, or 43 bytes per payout for P2TR:

| Miners paid | Coinbase | Per year if it were kept | Held under pruning |
|---|---|---|---|
| 10 | ~0.5 KB | 1.7 GB | 0.14 GB |
| 100 | ~3.3 KB | 10.4 GB | 0.84 GB |
| 1,000 | ~31 KB | 98 GB | 7.9 GB |
