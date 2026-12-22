**The architecture files are LLM generated. The goal is make it easier
for new comers to the code base and other LLMs to quickly understand
the design and remain consistent with the design choices.**

# Payout Distribution

How a share that finds a bitcoin block splits the reward. The share chain
PPLNS window is the node's only payout; Hydrapool's time-window PPLNS is
gone.

## Rules

`N` = `COINBASE_MATURITY` (6,048), `W` = `PPLNS_WINDOW_SHARES` (120,960),
`p` = paying share height.

1. **Outputs:** donation cut, then fee cut, then the remainder split over
   the window by weighted difficulty, then the dust fold and output cap
   (rule 6).
2. **Anchor:** the window is walked from the paying share's
   `prev_share_blockhash`, never from a node's tip.
3. **Maturity:** a share at height `h` is paid only if `h < N` or
   `p - h >= N`. The walk skips
   `min(N - 1, p.saturating_sub(N))` shares from the anchor, then takes `W`.
4. **Weights:** a paid share weighs its difficulty x 10 plus 1/10 of each
   uncle's difficulty; each uncle weighs 9/10 of its own. Uncles use no
   window slots. Each weight `W` is split by the payee list of the share it
   belongs to (TDR 05): payee `i` gets `floor(W * part_i / 2^32)` and the
   share's fallback script, its `miner_bitcoin_address`, the rest. So the
   nephew's bonus follows the nephew's list and the uncle's 9/10 the
   uncle's. The window sums weights by script, and also keeps, per payee
   script, the weight it got through each fallback.
5. **Split:** scripts named by their address on the network and sorted by
   that string, `amount * weight / total` truncated (the product in 256
   bits, the total saturating at `u128::MAX`), and the last address gets
   the remainder.
6. **Fold and post-fold cap:** over the split's outputs whose script is
   never a fallback in the window, ascending by (amount, script bytes):
   fold a script when its amount is below `dust_sats` or while more than
   `max_outputs` outputs remain (each fold moves that script's weight to
   the fallbacks it came through). Because folding can activate a fallback
   that previously had zero weight, folding repeats until no foldable
   payee remains to fold (implemented incrementally in O(log N) per fold
   because folding conserves total weight, followed by one exact rule 5
   split). If distinct remaining outputs still exceed `max_outputs` once
   every foldable payee has folded, drop the smallest excess outputs by
   (amount, script bytes) and run rule 5 once more on the remaining
   `<= max_outputs` scripts. `max_outputs` is 500 and `dust_sats` 10,000
   on mainnet and 546 on the test networks (`PayeeLimits::for_network`,
   `shares/payee.rs`).

## Invariants

- **Deterministic.** The distribution is a function of the chain below
  the anchor only. No config, no bitcoin difficulty, no local tip, and no
  validation status. The producer and every validator must build identical
  outputs, so any change to the walk or weights is a consensus change.
- **A share pays its payee list, and `miner_bitcoin_address` the rest.**
  The list is in the share body, committed by the header's `payee_root`;
  the window reads it from the `PayeeLists` column family. A list the
  window needs and the store lacks is an error, never an empty list.
- **Output count is strictly bounded by `max_outputs`.** Payees fold into
  their fallbacks first until no foldable payee remains to fold; only if
  distinct remaining fallback scripts alone exceed `max_outputs` are the
  smallest fallbacks dropped down to `max_outputs` (ADR-0007).
- **No fallback payee.** An empty window, zero total weight, an unresolved
  anchor or a store error is an `Err`. There is no node-local fallback
  address to pay instead (the old `bootstrap_address` key is gone).
- **Candidate shares count like confirmed shares** towards both the skip
  and the window.
- **Immature shares are a prefix of the walk.** Heights fall by one per
  parent step, so one skip count is exact. Do not filter per share.
- **The first `N` shares are always mature for payout.**
- **Uncles need no maturity rule.** An uncle is at most `MAX_UNCLES_DEPTH`
  below its nephew, so it is never shallower than it.
- **A truncated walk is refused.** If the cache runs out before `W` shares
  and the cache does not reach height 0, return `InsufficientEntries`.
  Validation maps it to `Unresolvable`.

## Depths

All sized from `PAYOUT_DEPTH = N + W` (127,008). If you change `N` or `W`,
these move with it.

| Quantity | Value | Where |
|---|---|---|
| Window cache | `N + W + W/14` | `PplnsWindow::cache_capacity` |
| Full-validation zone | `PAYOUT_DEPTH` | `is_in_pplns_zone` |
| Body retention | `2 * PAYOUT_DEPTH` | `PRUNE_DEPTH` |

See `pruning.md` for the two-window retention model. Payee lists are pruned
with bodies, below `PRUNE_DEPTH + PRUNE_INTERVAL`; the window reads lists
only for its cache (plus `MAX_UNCLES_DEPTH` for uncles) and candidates above
the tip, all well above that
(`test_prune_target_is_below_every_list_the_window_reads`).

The cache holds each payee list once (`SharedPayeeLists`). A hub derives one
list per ledger snapshot and all its shares on that snapshot's jobs carry it,
so those shares, and any uncle with the same list, share one copy. A list is
looked up by the `payee_root` its header commits and shared only if it
equals the stored list entry by entry, so the weights are exactly those of a
copy per entry. After eviction, `prune_unreferenced_keys` drops the lists no
cached entry carries, then frees the script keys no entry or its list
names. A 256-payee list costs about 4 KiB, so a full cache whose every share
carries its own takes about 510 MiB, and one whose lists each repeat over
100 shares about 20 MiB (`benches/pplns_window.rs`). Sharing saves memory
only: each share's weight is still split payee by payee, so a payout walk
over 256-payee lists takes as long either way (about 0.5 s on a 2.5 GHz
Sandy Bridge Xeon, against about 3 ms with no lists).

## Code map

| What | Where |
|---|---|
| Constants, weights | `accounting/payout/sharechain_pplns/pplns_window.rs` |
| Anchor walk | `PplnsWindow::resolve_start_hash`, `collect_candidate_headers` |
| Paying height | `PplnsWindow::paying_height` |
| Maturity skip | `PplnsWindow::immature_share_count` |
| Window walk and weights | `accumulate_window_difficulty`, `add_entry_difficulty`, `KeyedWeights::split` |
| Cached lists, one copy each | `SharedPayeeLists` (`sharechain_pplns/payee_lists.rs`), `PplnsWindow::prune_unreferenced_keys` |
| Payee lists, limits, `payee_weight` | `shares/payee.rs` |
| Entry point | `PplnsWindow::get_distribution_from_start_hash`, returning `WindowWeights` |
| Producer | `Payout::fill_distribution_from_shares` (`sharechain_pplns/payout.rs`), from `build_output_distribution` (`stratum/work/notify.rs`) |
| Cuts, split and fold | `include_address_and_cut`, `append_proportional_distribution`, `append_window_distribution` (`accounting/payout/payout_distribution.rs`) |
| Validator | `validate_bitcoin_payout` (`shares/validation/mod.rs`) |

## Tests that pin the rules

Use `PplnsWindow::new_with_window_sizes(network, maturity_skip, window)` to
test with small values (for example 3 and 2).

| Rule | Test (`pplns_window.rs` unless noted) |
|---|---|
| Skip, first paid share at depth `N` | `test_distribution_skips_immature_shares_from_anchor` |
| Skip spans candidate and confirmed | `test_distribution_skip_spans_candidate_and_confirmed_entries` |
| No skip while `p < N` | `test_distribution_does_not_skip_before_maturity_height` |
| Early shares stay mature | `test_distribution_keeps_early_shares_mature_after_bootstrap` |
| Full skip at `p = 2N - 1` | `test_distribution_skips_full_maturity_after_early_shares_age_out` |
| Truncated walk refused | `test_distribution_refuses_when_skip_and_window_exceed_cache` |
| Lists split shares and uncles | `test_window_splits_share_and_uncle_weights_by_their_lists` |
| TDR 05 vectors, fold included | `test_payee_list_window_vectors` (`p2poolv2_tests/test_data/payee_lists/vectors.json`) |
| Fold by dust and by the cap | `test_window_distribution_folds_dust_into_the_fallback`, `test_window_distribution_folds_the_smallest_payee_beyond_the_cap` (`payout_distribution.rs`) |
| Fixture coinbases match | `test_fixture_coinbase_reconstruction_matches_bitcoin_merkle_root` (`shares/share_block/mod.rs`, mirrors the walk by hand) |

End to end, the sim `late-miner` scenario checks the maturity rule against real
regtest coinbases (`load-tests/sim/maturity_check.py`, RUNBOOK Test G). The
sim build compiles shorter depths: `COINBASE_MATURITY` 20 and
`PPLNS_WINDOW_SHARES` 80 under `cfg(feature = "sim")`, so a short run reaches
the maturity skip. Production builds use 6,048 and 120,960.

## Example (N = 6,048)

| `p` | skip | newest paid height |
|---|---|---|
| 5,000 | 0 | 4,999 |
| 9,000 | 2,952 | 6,047 |
| 12,096 | 6,047 | 6,048 |
| 20,000 | 6,047 | 13,952 |

Between `p` = 6,048 and 12,095 the newest paid share stays at 6,047 while
newer shares mature.

## Related

- `mine-on-bitcoin-chain.md`: a window share whose bitcoin prev is not
  eligible keeps its slot and is weighted zero.
- `share-processing-pipeline.md`: where payout validation sits in the
  pipeline.
