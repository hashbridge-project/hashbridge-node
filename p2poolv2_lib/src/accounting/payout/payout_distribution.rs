// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::accounting::OutputPair;
use crate::accounting::payout::sharechain_pplns::pplns_window::WindowWeights;
use crate::config::StratumConfig;
#[cfg(test)]
#[mockall_double::double]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(not(test))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
use crate::shares::payee::PayeeLimits;
use bitcoin::{Address, Amount, BlockHash, ScriptBuf};
use std::collections::HashMap;
use std::error::Error;

// The generated arithmetic trips these lints inside the external macro body,
// where they cannot be fixed. An outer #[allow] on the macro invocation is
// ignored, so the allow has to be an inner attribute on a wrapping module.
mod u256 {
    #![allow(clippy::manual_div_ceil, clippy::assign_op_pattern)]

    uint::construct_uint! {
        /// 256-bit unsigned integer for `amount * weight`, which a window's
        /// weights can push past 128 bits (TDR 05 section 3).
        pub struct U256(4);
    }
}
pub(crate) use u256::U256;

/// A trait for implementing a payout distribution.
///
/// payout::sharechain_pplns implements this trait from the share chain
/// data. Tests mock it.
#[cfg_attr(test, mockall::automock)]
pub trait PayoutDistribution {
    /// Fill distribution according to the the Payout mechanism.  The
    /// donation and fees amount have already been filled by the trait
    /// common implementation of get_outpoint_distribution
    fn fill_distribution_from_shares(
        &mut self,
        distribution: &mut Vec<OutputPair>,
        chain_store_handle: &ChainStoreHandle,
        anchor: BlockHash,
        remaining_total_amount: Amount,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;

    /// Generate output distribution based on PPLNS shares weighted by difficulty.
    ///
    /// # Arguments
    /// * `store` - Handle to the chain store for querying PPLNS shares
    /// * `anchor` - Share the payout window is anchored on. The producer
    ///   passes the same tip it commits as `prev_share_blockhash`, so the
    ///   window it pays matches the one the validator reconstructs from
    ///   that prev, closing the read-tip-vs-payout-tip race.
    /// * `total_amount` - Total bitcoin amount to distribute among contributors
    ///
    /// # Returns
    /// Vector of OutputPair containing addresses and their proportional amounts
    fn get_output_distribution(
        &mut self,
        chain_store_handle: &ChainStoreHandle,
        anchor: BlockHash,
        total_amount: bitcoin::Amount,
        config: &StratumConfig<crate::config::Parsed>,
    ) -> Result<Vec<OutputPair>, Box<dyn Error + Send + Sync>> {
        // Extra two places for potential cuts
        let mut distribution = Vec::<OutputPair>::new();
        let remaining_total_amount = include_address_and_cut(
            &mut distribution,
            total_amount,
            &config.donation_address_parsed,
            config.donation,
        );
        let remaining_total_amount = include_address_and_cut(
            &mut distribution,
            remaining_total_amount,
            &config.fee_address_parsed,
            config.fee,
        );

        self.fill_distribution_from_shares(
            &mut distribution,
            chain_store_handle,
            anchor,
            remaining_total_amount,
        )?;
        Ok(distribution)
    }
}

/// Appends new output pair to distribution and returns remaining amount.
///
/// Uses checked arithmetic throughout so basis point values above 10,000
/// (100%) never underflow or panic; in that case no output is pushed and
/// `total_amount` is returned unchanged.
pub(crate) fn include_address_and_cut(
    distribution: &mut Vec<OutputPair>,
    total_amount: bitcoin::Amount,
    address: &Option<Address>,
    cut: Option<u16>, // in basis points
) -> Amount {
    const BASIS_POINT_FACTOR: u64 = 10_000; // 100 * 100
    if let (Some(cut_address), Some(cut_basis_points)) = (
        address.as_ref(),
        cut.filter(|basis_points| *basis_points > 0),
    ) {
        if let Some(amount) = total_amount.checked_mul(cut_basis_points.into()) {
            if let Some(div_amount) = amount.checked_div(BASIS_POINT_FACTOR) {
                if let Some(remaining_amount) = total_amount.checked_sub(div_amount) {
                    distribution.push(OutputPair {
                        address: cut_address.clone(),
                        amount: div_amount,
                    });
                    return remaining_amount;
                } else {
                    tracing::warn!(
                        "checked_sub failed for total_amount: {total_amount:?}, div_amount: {div_amount:?}, cut_basis_points: {cut_basis_points:?}"
                    );
                }
            } else {
                tracing::warn!("checked_div failed for amount: {amount:?}");
            }
        } else {
            tracing::warn!(
                "checked_mul failed for total_amount: {total_amount:?}, cut_basis_points: {cut_basis_points:?}"
            );
        }
    }
    total_amount
}

/// Appends proportional distribution of amount based on difficulty weights to the distribution.
///
/// Entries are sorted by address string to ensure the remainder from
/// integer truncation is always assigned to the same deterministic address.
/// Each amount is `floor(total * weight / total_weight)`, the product taken in
/// 256 bits. The denominator also uses 256 bits: summing at most usize::MAX
/// u128 weights fits exactly, so the floors cannot exceed the available sats.
pub fn append_proportional_distribution(
    address_difficulty_map: &HashMap<Address, u128>,
    total_amount: bitcoin::Amount,
    distribution: &mut Vec<OutputPair>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let total_difficulty = address_difficulty_map
        .values()
        .fold(U256::zero(), |total, difficulty| {
            total + U256::from(*difficulty)
        });
    if total_difficulty.is_zero() {
        return Err(
            "Invalid total difficulty (0) when computing proportional payout"
                .to_string()
                .into(),
        );
    }

    let mut sorted_entries: Vec<(&Address, &u128)> = address_difficulty_map.iter().collect();
    sorted_entries.sort_by_cached_key(|(address, _)| address.to_string());

    let mut distributed_amount = bitcoin::Amount::ZERO;
    let entry_count = sorted_entries.len();
    let total_sats = U256::from(total_amount.to_sat());

    for (index, (address, difficulty)) in sorted_entries.into_iter().enumerate() {
        let amount = if index == entry_count - 1 {
            // Last address gets remainder from truncation
            total_amount - distributed_amount
        } else {
            let amount_sats = total_sats * U256::from(*difficulty) / total_difficulty;
            bitcoin::Amount::from_sat(amount_sats.as_u64())
        };

        distributed_amount += amount;
        distribution.push(OutputPair {
            address: address.clone(),
            amount,
        });
    }
    Ok(())
}

/// Appends the share chain window's outputs (TDR 05 section 3 + ADR-0007):
/// the ADR-004 split of `append_proportional_distribution`, followed by
/// iterative payee folding and a final post-fold output cap.
///
/// Only scripts the window pays as payees, never as a share's fallback, can
/// fold. Taken in ascending (amount, script) order, a payee folds when its
/// amount is below `dust_sats`, or while more than `max_outputs` outputs
/// remain; each fold moves its weight to the fallbacks it came through.
/// Folding repeats until no payee-only output remains to fold (a fold that
/// activates a zero-prefold fallback can keep the count above `max_outputs`).
/// If distinct remaining outputs still exceed `max_outputs` once every
/// foldable payee has folded, the smallest outputs by (amount, script) are
/// dropped down to `max_outputs` and their weight redistributes proportionally.
///
/// Because folding conserves total weight, the iterative fold maintains floor
/// amounts and the last-address remainder incrementally in O(log N) per fold
/// instead of recomputing the full split on each pass, then runs the exact
/// proportional split once on the converged weights.
///
/// The producer and the validator both build their outputs here, so they
/// fold alike. The cuts already in `distribution` are kept.
pub fn append_window_distribution(
    window_weights: &WindowWeights,
    total_amount: Amount,
    limits: &PayeeLimits,
    distribution: &mut Vec<OutputPair>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let cut_count = distribution.len();
    let mut final_weights = window_weights.weights.clone();
    let total_difficulty = final_weights
        .values()
        .fold(0u128, |total, difficulty| total.saturating_add(*difficulty));
    if total_difficulty == 0 {
        return append_proportional_distribution(&final_weights, total_amount, distribution);
    }

    // Fast incremental fold when total_difficulty has not saturated u128::MAX.
    // Falls back to full-split passes only if a synthetic input does not
    // conserve total_difficulty across contributions.
    let mut need_exact_loop = total_difficulty == u128::MAX;
    if !need_exact_loop {
        let total_sats = total_amount.to_sat();
        let total_sats_u256 = U256::from(total_sats);
        let total_diff_u256 = U256::from(total_difficulty);
        let floor_of =
            |w: u128| -> u64 { (total_sats_u256 * U256::from(w) / total_diff_u256).as_u64() };

        let mut addr_strings: HashMap<Address, String> =
            HashMap::with_capacity(final_weights.len());
        let mut active_order: std::collections::BTreeMap<String, Address> =
            std::collections::BTreeMap::new();
        let mut payees: std::collections::BTreeSet<(u64, ScriptBuf, Address)> =
            std::collections::BTreeSet::new();
        let mut sum_floors: u64 = 0;

        for (addr, &w) in &final_weights {
            let f = floor_of(w);
            sum_floors = sum_floors.saturating_add(f);
            let s = addr.to_string();
            addr_strings.insert(addr.clone(), s.clone());
            active_order.insert(s, addr.clone());
            if !window_weights.fallbacks.contains(addr) {
                payees.insert((f, addr.script_pubkey(), addr.clone()));
            }
        }

        loop {
            if payees.is_empty() {
                break;
            }
            let last_addr = active_order.values().next_back().cloned();
            let rem = total_sats.saturating_sub(sum_floors);
            let mut last_payee_entry: Option<(u64, u64, ScriptBuf, Address)> = None;
            if let Some(ref la) = last_addr
                && !window_weights.fallbacks.contains(la)
                && let Some(&w) = final_weights.get(la)
            {
                let base = floor_of(w);
                let spk = la.script_pubkey();
                if payees.remove(&(base, spk.clone(), la.clone())) {
                    last_payee_entry = Some((base.saturating_add(rem), base, spk, la.clone()));
                }
            }

            let mut remaining = active_order.len();
            let mut folded_this_pass: Vec<Address> = Vec::new();
            loop {
                let take_last = match (payees.first(), last_payee_entry.as_ref()) {
                    (Some((p_amt, p_spk, _)), Some((l_amt, _, l_spk, _))) => {
                        (*l_amt, l_spk) < (*p_amt, p_spk)
                    }
                    (None, Some(_)) => true,
                    (Some(_), None) => false,
                    (None, None) => break,
                };
                if take_last {
                    let (l_amt, _, _, _) = last_payee_entry.as_ref().unwrap();
                    if *l_amt < limits.dust_sats || remaining > limits.max_outputs {
                        let (_, _, _, addr) = last_payee_entry.take().unwrap();
                        folded_this_pass.push(addr);
                        remaining -= 1;
                    } else {
                        break;
                    }
                } else {
                    let (p_amt, _, _) = payees.first().unwrap();
                    if *p_amt < limits.dust_sats || remaining > limits.max_outputs {
                        let (_, _, addr) = payees.pop_first().unwrap();
                        folded_this_pass.push(addr);
                        remaining -= 1;
                    } else {
                        break;
                    }
                }
            }
            if let Some((_, base, spk, addr)) = last_payee_entry {
                payees.insert((base, spk, addr));
            }
            if folded_this_pass.is_empty() {
                break;
            }
            for addr in folded_this_pass {
                let w_p = final_weights.remove(&addr).unwrap_or(0);
                sum_floors = sum_floors.saturating_sub(floor_of(w_p));
                if let Some(s) = addr_strings.get(&addr) {
                    active_order.remove(s);
                }
                let mut moved: u128 = 0;
                for (fallback, &weight) in window_weights
                    .contributions
                    .get(&addr)
                    .into_iter()
                    .flatten()
                    .filter(|(_, weight)| **weight > 0)
                {
                    moved = moved.saturating_add(weight);
                    if let Some(existing) = final_weights.get_mut(fallback) {
                        sum_floors = sum_floors.saturating_sub(floor_of(*existing));
                        *existing = existing.saturating_add(weight);
                        sum_floors = sum_floors.saturating_add(floor_of(*existing));
                    } else {
                        final_weights.insert(fallback.clone(), weight);
                        sum_floors = sum_floors.saturating_add(floor_of(weight));
                        let s = addr_strings
                            .entry(fallback.clone())
                            .or_insert_with(|| fallback.to_string())
                            .clone();
                        active_order.insert(s, fallback.clone());
                    }
                }
                if moved != w_p {
                    need_exact_loop = true;
                    break;
                }
            }
            if need_exact_loop {
                break;
            }
        }
    }

    if need_exact_loop {
        final_weights = window_weights.weights.clone();
        append_proportional_distribution(&final_weights, total_amount, distribution)?;
        loop {
            let folded = scripts_to_fold(&distribution[cut_count..], window_weights, limits);
            if folded.is_empty() {
                break;
            }
            distribution.truncate(cut_count);
            apply_folding(&mut final_weights, window_weights, &folded);
            append_proportional_distribution(&final_weights, total_amount, distribution)?;
        }
    } else {
        append_proportional_distribution(&final_weights, total_amount, distribution)?;
    }

    // B1: Cap the final post-fold output set to `limits.max_outputs`.
    // Only reached after every non-fallback payee beyond the cap has folded
    // into its fallback; if distinct fallback scripts alone still exceed
    // `max_outputs`, deterministically drop the smallest outputs by
    // (amount, script) and redistribute proportionally.
    if distribution.len() - cut_count > limits.max_outputs {
        let excess = (distribution.len() - cut_count) - limits.max_outputs;
        let mut ranked: Vec<(Amount, ScriptBuf, Address)> = distribution[cut_count..]
            .iter()
            .map(|output| {
                (
                    output.amount,
                    output.address.script_pubkey(),
                    output.address.clone(),
                )
            })
            .collect();
        ranked.sort_by(|first, second| (first.0, &first.1).cmp(&(second.0, &second.1)));
        for (_, _, address) in ranked.into_iter().take(excess) {
            final_weights.remove(&address);
        }
        distribution.truncate(cut_count);
        append_proportional_distribution(&final_weights, total_amount, distribution)?;
    }
    Ok(())
}

/// The payee-only outputs to fold: ascending by (amount, script), those below
/// dust and then those beyond the output cap.
fn scripts_to_fold(
    outputs: &[OutputPair],
    window_weights: &WindowWeights,
    limits: &PayeeLimits,
) -> Vec<Address> {
    let mut candidates: Vec<(Amount, ScriptBuf, &Address)> = outputs
        .iter()
        .filter(|output| !window_weights.fallbacks.contains(&output.address))
        .map(|output| {
            (
                output.amount,
                output.address.script_pubkey(),
                &output.address,
            )
        })
        .collect();
    candidates.sort_by(|first, second| (first.0, &first.1).cmp(&(second.0, &second.1)));

    let mut remaining = outputs.len();
    let mut folded = Vec::with_capacity(candidates.len());
    for (amount, _, address) in candidates {
        if amount.to_sat() < limits.dust_sats || remaining > limits.max_outputs {
            folded.push(address.clone());
            remaining -= 1;
        }
    }
    folded
}

/// Move each folded payee's weight into the fallbacks it came through.
fn apply_folding(
    weights: &mut HashMap<Address, u128>,
    window_weights: &WindowWeights,
    folded: &[Address],
) {
    for address in folded {
        weights.remove(address);
        for (fallback, weight) in window_weights
            .contributions
            .get(address)
            .into_iter()
            .flatten()
            .filter(|(_, weight)| **weight > 0)
        {
            let fallback_weight = weights.entry(fallback.clone()).or_insert(0);
            *fallback_weight = fallback_weight.saturating_add(*weight);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::parse_address_from_string;
    use std::collections::HashSet;

    /// Limits that fold nothing: no dust, and room for every output.
    const NO_FOLD: PayeeLimits = PayeeLimits {
        max_payees: 256,
        max_outputs: 500,
        dust_sats: 0,
    };

    /// A window where `fallback` mined every share and `payee_a` and
    /// `payee_b` were paid through its lists.
    fn window_with_two_payees(
        fallback: &Address,
        payee_a: &Address,
        payee_b: &Address,
    ) -> WindowWeights {
        let mut contributions = HashMap::with_capacity(2);
        contributions.insert(
            payee_a.clone(),
            HashMap::from([(fallback.clone(), 300u128)]),
        );
        contributions.insert(payee_b.clone(), HashMap::from([(fallback.clone(), 3u128)]));
        WindowWeights {
            weights: HashMap::from([
                (fallback.clone(), 697u128),
                (payee_a.clone(), 300),
                (payee_b.clone(), 3),
            ]),
            contributions,
            fallbacks: HashSet::from([fallback.clone()]),
        }
    }

    /// 1,000 sats over weights 697/300/3: the payee with weight 3 gets 3
    /// sats, below a dust of 10, so its weight goes to the fallback.
    #[test]
    fn test_window_distribution_folds_dust_into_the_fallback() {
        let fallback = parse_address_from_string("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        let payee_a = parse_address_from_string("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        let payee_b = parse_address_from_string("bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c");
        let window_weights = window_with_two_payees(&fallback, &payee_a, &payee_b);
        let limits = PayeeLimits {
            dust_sats: 10,
            ..NO_FOLD
        };

        let mut outputs = Vec::new();
        append_window_distribution(
            &window_weights,
            Amount::from_sat(1_000),
            &limits,
            &mut outputs,
        )
        .unwrap();

        let amounts: HashMap<Address, u64> = outputs
            .iter()
            .map(|output| (output.address.clone(), output.amount.to_sat()))
            .collect();
        assert_eq!(amounts.len(), 2);
        assert_eq!(amounts[&fallback], 700);
        assert_eq!(amounts[&payee_a], 300);
    }

    /// With room for two outputs the smaller payee folds although it is not
    /// dust; the fallback never folds.
    #[test]
    fn test_window_distribution_folds_the_smallest_payee_beyond_the_cap() {
        let fallback = parse_address_from_string("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        let payee_a = parse_address_from_string("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        let payee_b = parse_address_from_string("bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c");
        let window_weights = window_with_two_payees(&fallback, &payee_a, &payee_b);
        let limits = PayeeLimits {
            max_outputs: 2,
            ..NO_FOLD
        };

        let mut outputs = Vec::new();
        append_window_distribution(
            &window_weights,
            Amount::from_sat(1_000),
            &limits,
            &mut outputs,
        )
        .unwrap();

        let paid: HashSet<Address> = outputs
            .iter()
            .map(|output| output.address.clone())
            .collect();
        assert_eq!(paid, HashSet::from([fallback.clone(), payee_a.clone()]));
        let total: Amount = outputs.iter().map(|output| output.amount).sum();
        assert_eq!(total, Amount::from_sat(1_000));
    }

    /// A cut already in the distribution stays first, and outputs after it
    /// are the folded split.
    #[test]
    fn test_window_distribution_keeps_the_cuts() {
        let fallback = parse_address_from_string("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        let payee_a = parse_address_from_string("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        let payee_b = parse_address_from_string("bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c");
        let donation = parse_address_from_string(
            "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
        );
        let window_weights = window_with_two_payees(&fallback, &payee_a, &payee_b);
        let limits = PayeeLimits {
            dust_sats: 10,
            ..NO_FOLD
        };
        let mut outputs = vec![OutputPair {
            address: donation.clone(),
            amount: Amount::from_sat(50),
        }];

        append_window_distribution(
            &window_weights,
            Amount::from_sat(1_000),
            &limits,
            &mut outputs,
        )
        .unwrap();

        assert_eq!(outputs.len(), 3);
        assert_eq!(outputs[0].address, donation);
        assert!(outputs[1..].iter().all(|output| output.address != payee_b));
    }

    #[test]
    fn three_maximal_weights_preserve_the_remainder() {
        let weights = HashMap::from([
            (b1_test_address(1, 1), u128::MAX),
            (b1_test_address(1, 2), u128::MAX),
            (b1_test_address(1, 3), u128::MAX),
        ]);
        let mut outputs = Vec::with_capacity(3);
        append_proportional_distribution(&weights, Amount::from_sat(100), &mut outputs).unwrap();
        assert_eq!(outputs[0].amount.to_sat(), 33);
        assert_eq!(outputs[1].amount.to_sat(), 33);
        assert_eq!(outputs[2].amount.to_sat(), 34);
    }

    /// Products past 128 bits still split exactly.
    #[test]
    fn test_proportional_distribution_with_weights_past_128_bit_products() {
        let address_a = parse_address_from_string("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        let address_b = parse_address_from_string("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        let address_difficulty_map = HashMap::from([
            (address_a.clone(), u128::MAX / 4),
            (address_b, u128::MAX / 4),
        ]);

        let mut result = Vec::new();
        append_proportional_distribution(
            &address_difficulty_map,
            Amount::from_sat(2_100_000_000_000_000),
            &mut result,
        )
        .unwrap();

        assert_eq!(result[0].address, address_a);
        assert_eq!(result[0].amount, Amount::from_sat(1_050_000_000_000_000));
    }

    #[test]
    fn test_create_proportional_distribution() {
        let mut address_difficulty_map = HashMap::new();
        let address_a = parse_address_from_string("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        let address_b = parse_address_from_string("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        address_difficulty_map.insert(address_a.clone(), 600);
        address_difficulty_map.insert(address_b.clone(), 400);

        let total_amount = bitcoin::Amount::from_sat(100_000_000); // 1.0 BTC
        let mut result = Vec::new();
        append_proportional_distribution(&address_difficulty_map, total_amount, &mut result)
            .unwrap();

        assert_eq!(result.len(), 2);

        let total_distributed: bitcoin::Amount = result.iter().map(|op| op.amount).sum();
        assert_eq!(total_distributed, total_amount);

        // Check proportional amounts (60% and 40%)
        let amounts: Vec<_> = result.iter().map(|op| op.amount.to_sat()).collect();
        assert!(amounts.contains(&60_000_000));
        assert!(amounts.contains(&40_000_000));
    }

    #[test]
    fn test_proportional_distribution_remainder_is_deterministic() {
        let address_a = parse_address_from_string("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        let address_b = parse_address_from_string("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        let address_c = parse_address_from_string("bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c");

        // 3 addresses splitting 1 sat that cannot divide evenly
        let mut address_difficulty_map = HashMap::new();
        address_difficulty_map.insert(address_a.clone(), 1);
        address_difficulty_map.insert(address_b.clone(), 1);
        address_difficulty_map.insert(address_c.clone(), 1);

        // 100 sats / 3 = 33 + 33 + 34 (1 sat remainder)
        let total_amount = bitcoin::Amount::from_sat(100);

        // Run multiple times to confirm the same address always gets the remainder
        let mut remainder_addresses: Vec<Address> = Vec::with_capacity(10);
        for _ in 0..10 {
            let mut result = Vec::new();
            append_proportional_distribution(&address_difficulty_map, total_amount, &mut result)
                .unwrap();

            let total_distributed: bitcoin::Amount = result.iter().map(|op| op.amount).sum();
            assert_eq!(total_distributed, total_amount);

            let remainder_entry = result
                .iter()
                .find(|output_pair| output_pair.amount.to_sat() == 34)
                .expect("one address should receive the 1 sat remainder");
            remainder_addresses.push(remainder_entry.address.clone());
        }

        let first_remainder = &remainder_addresses[0];
        assert!(
            remainder_addresses
                .iter()
                .all(|address| address == first_remainder),
            "remainder should always go to the same address across runs"
        );
    }

    #[test]
    fn test_include_address_and_cut_does_not_panic_on_overflowing_basis_points() {
        let cut_address = parse_address_from_string("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        let total_amount = Amount::from_sat(312_500_000);
        let mut distribution = Vec::new();

        let remaining_amount = include_address_and_cut(
            &mut distribution,
            total_amount,
            &Some(cut_address),
            Some(u16::MAX),
        );

        assert!(distribution.is_empty());
        assert_eq!(remaining_amount, total_amount);
    }

    fn b1_test_address(kind: u8, index: u16) -> Address {
        let script = ScriptBuf::from(vec![0x51u8, kind, (index >> 8) as u8, index as u8]);
        Address::p2wsh(&script, bitcoin::Network::Bitcoin)
    }

    #[test]
    fn test_window_distribution_caps_outputs_when_folded_payees_bring_in_fallbacks() {
        let limits = PayeeLimits::for_network(bitcoin::Network::Bitcoin);
        let honest = b1_test_address(0, 0);
        let mut weights = HashMap::from([(honest.clone(), 1_203_600u128)]);
        let mut contributions = HashMap::new();
        let mut fallbacks = HashSet::from([honest]);
        for index in 0..600u16 {
            let fallback = b1_test_address(1, index);
            for kind in [2u8, 3] {
                let payee = b1_test_address(kind, index);
                weights.insert(payee.clone(), 5u128);
                contributions.insert(payee, HashMap::from([(fallback.clone(), 5u128)]));
            }
            fallbacks.insert(fallback);
        }
        let window_weights = WindowWeights {
            weights,
            contributions,
            fallbacks,
        };

        let mut outputs = Vec::new();
        append_window_distribution(
            &window_weights,
            Amount::from_sat(312_500_000),
            &limits,
            &mut outputs,
        )
        .unwrap();
        assert!(
            outputs.len() <= limits.max_outputs,
            "{} outputs exceeds max_outputs {}",
            outputs.len(),
            limits.max_outputs
        );
        let total: u64 = outputs.iter().map(|o| o.amount.to_sat()).sum();
        assert_eq!(total, 312_500_000);
    }

    #[test]
    fn test_window_distribution_caps_direct_fallbacks_deterministically() {
        let limits = PayeeLimits {
            max_payees: 256,
            max_outputs: 2,
            dust_sats: 0,
        };
        let a1 = b1_test_address(1, 1);
        let a2 = b1_test_address(1, 2);
        let a3 = b1_test_address(1, 3);
        let window_weights = WindowWeights {
            weights: HashMap::from([(a1.clone(), 100), (a2.clone(), 200), (a3.clone(), 300)]),
            contributions: HashMap::new(),
            fallbacks: HashSet::from([a1, a2.clone(), a3.clone()]),
        };
        let mut outputs = Vec::new();
        append_window_distribution(
            &window_weights,
            Amount::from_sat(600_000),
            &limits,
            &mut outputs,
        )
        .unwrap();
        assert_eq!(outputs.len(), 2);
        let paid: HashMap<Address, u64> = outputs
            .into_iter()
            .map(|o| (o.address, o.amount.to_sat()))
            .collect();
        assert_eq!(paid.get(&a2), Some(&240_000));
        assert_eq!(paid.get(&a3), Some(&360_000));
    }

    fn v1_regtest_address(kind: u8, index: u16) -> Address {
        let mut bytes = vec![0x00u8, 0x14, kind];
        bytes.extend_from_slice(&index.to_be_bytes());
        bytes.extend_from_slice(&[0u8; 17]);
        Address::from_script(&ScriptBuf::from(bytes), bitcoin::Network::Regtest).unwrap()
    }

    #[test]
    fn test_window_distribution_adversarial_501_output_fold_matches_shared_checksum() {
        let limits = PayeeLimits::for_network(bitcoin::Network::Bitcoin);
        for (hubs, expected_checksum) in [(39u16, 7_686_167_536u64), (40, 7_804_605_452)] {
            let mut weights = HashMap::new();
            let mut contributions = HashMap::new();
            let mut fallbacks = HashSet::new();
            for hub in 0..hubs {
                let address = v1_regtest_address(1, hub);
                weights.insert(address.clone(), 288_000_000u128);
                fallbacks.insert(address);
            }
            let top_up = v1_regtest_address(5, 0);
            weights.insert(top_up.clone(), 10_000_000u128);
            fallbacks.insert(top_up.clone());
            for pair in 0..230u16 {
                let own = v1_regtest_address(2, pair);
                let half = 400_000u128 + 10 * u128::from(pair);
                let smaller = v1_regtest_address(3, pair);
                let larger = v1_regtest_address(4, pair);
                weights.insert(smaller.clone(), half);
                contributions.insert(smaller, HashMap::from([(own.clone(), half)]));
                weights.insert(larger.clone(), half + 20_000);
                contributions.insert(
                    larger,
                    HashMap::from([(own.clone(), half), (top_up.clone(), 20_000u128)]),
                );
                fallbacks.insert(own);
            }
            let ww = WindowWeights {
                weights,
                contributions,
                fallbacks,
            };
            let mut outputs = Vec::new();
            append_window_distribution(&ww, Amount::from_sat(312_500_000), &limits, &mut outputs)
                .unwrap();
            assert!(outputs.len() <= limits.max_outputs);
            let mut by_script: Vec<(Vec<u8>, u64)> = outputs
                .iter()
                .map(|o| (o.address.script_pubkey().to_bytes(), o.amount.to_sat()))
                .collect();
            by_script.sort();
            let checksum = by_script
                .iter()
                .enumerate()
                .fold(0u64, |sum, (rank, (_, value))| {
                    sum.wrapping_add(value.wrapping_mul(rank as u64 + 1))
                });
            assert_eq!(checksum, expected_checksum);
        }
    }
}
