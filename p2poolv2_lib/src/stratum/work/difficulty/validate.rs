// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::stratum::work::error::WorkError;
use crate::stratum::work::gbt::compute_merkle_root_from_branches;
use crate::stratum::work::tracker::JobDetails;
use bitcoin::blockdata::block::Header;
use bitcoin::consensus::Decodable;
use hex::FromHex;
use std::str::FromStr;
use tracing::{debug, info};

/// Share validation result
///
/// Captures the header and coinbase, with a boolean to signal if block meets bitcoin difficulty
pub struct ValidationResult {
    /// The block header built from the share components
    pub header: Header,
    /// The coinbase transaction built from share components
    pub coinbase: bitcoin::Transaction,
    /// Does the block meet bitcoin difficulty
    pub meets_bitcoin_difficulty: bool,
}

/// The fields of a submitted share that, with its job, make the block
/// header and coinbase. Hex encoded, as in a stratum `mining.submit`.
#[derive(Debug, Clone, Copy)]
pub struct Submission<'a> {
    pub extranonce2: &'a str,
    pub ntime: &'a str,
    pub nonce: &'a str,
    /// The version bits rolled under the version mask, if any were.
    pub version_bits: Option<&'a str>,
}

fn invalid(message: &str) -> WorkError {
    WorkError {
        message: message.to_string(),
    }
}

/// Build coinbase from the submitted share and block template components.
pub fn build_coinbase_from_components(
    coinbase1: &str,
    enonce1: &str,
    enonce2: &str,
    coinbase2: &str,
) -> Result<bitcoin::Transaction, WorkError> {
    let complete_tx = format!("{coinbase1}{enonce1}{enonce2}{coinbase2}");

    let tx_bytes = Vec::from_hex(&complete_tx).map_err(|_| invalid("Invalid coinbase hex"))?;
    bitcoin::Transaction::consensus_decode(&mut std::io::Cursor::new(tx_bytes))
        .map_err(|_| invalid("Failed to decode coinbase transaction"))
}

/// Applies the version bits of a submission under `version_mask`. Without
/// version bits the header keeps the template version.
fn apply_version_mask(
    header_version: i32,
    version_mask: i32,
    version_bits: Option<&str>,
) -> Result<i32, WorkError> {
    let Some(version_bits_hex) = version_bits else {
        return Ok(header_version);
    };
    let bits = i32::from_be_bytes(
        hex::decode(version_bits_hex)
            .map_err(|_| invalid("Failed to decode version bits hex"))?
            .as_slice()
            .try_into()
            .map_err(|_| invalid("Invalid version bits length"))?,
    );
    Ok((header_version & !version_mask) | (bits & version_mask))
}

/// Validate the difficulty of a submitted share against the block template
///
/// We build the block header from received submission and the corresponding block template.
/// Then we check if the header's difficulty meets the target specified in the block template.
///
/// Returns ValidationResult if validation was error free, else the error.
pub fn validate_bitcoin_difficulty(
    job: &JobDetails,
    submission: &Submission<'_>,
    enonce1_hex: &str,
    version_mask: i32,
) -> Result<ValidationResult, WorkError> {
    let compact_target = bitcoin::CompactTarget::from_unprefixed_hex(&job.blocktemplate.bits)
        .map_err(|_| invalid("Failed to parse compact target"))?;
    let target = bitcoin::Target::from_compact(compact_target);

    // build coinbase from submission
    let coinbase = build_coinbase_from_components(
        &job.coinbase1,
        enonce1_hex,
        submission.extranonce2,
        &job.coinbase2,
    )
    .map_err(|_| invalid("Failed to build coinbase transaction"))?;

    debug!("Coinbase transaction: {:?}", coinbase);

    // Compute merkle root by walking the pre-computed branches along with the coinbase txid.
    let merkle_root =
        compute_merkle_root_from_branches(coinbase.compute_txid(), &job.template_merkle_branches);

    let n_time = u32::from_str_radix(submission.ntime, 16).map_err(|_| invalid("Bad nTime"))?;

    let version = apply_version_mask(
        job.blocktemplate.version,
        version_mask,
        submission.version_bits,
    )?;

    // build the block header from the block template and submission
    let header = Header {
        version: bitcoin::block::Version::from_consensus(version),
        prev_blockhash: bitcoin::BlockHash::from_str(&job.blocktemplate.previousblockhash).unwrap(),
        merkle_root,
        time: n_time,
        bits: compact_target,
        nonce: u32::from_str_radix(submission.nonce, 16).map_err(|_| invalid("Bad nonce"))?,
    };

    let meets_bitcoin_difficulty = match header.validate_pow(target) {
        Ok(_) => {
            info!("Header meets current bitcoin target");
            true
        }
        Err(e) => {
            debug!("Header does not meet the bitcoin target: {}", e);
            false
        }
    };

    Ok(ValidationResult {
        header,
        coinbase,
        meets_bitcoin_difficulty,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::load_captured_share;
    use p2poolv2_config::DEFAULT_VERSION_MASK;

    /// A share a miner submitted on a signet job, which met the bitcoin
    /// target, rebuilds into a header that still meets it.
    #[test]
    fn captured_share_a_meets_the_bitcoin_target() {
        let captured = load_captured_share("../p2poolv2_tests/test_data/validation/stratum/a/");

        let result = validate_bitcoin_difficulty(
            &captured.job(),
            &captured.submission(),
            &captured.extranonce1,
            DEFAULT_VERSION_MASK,
        )
        .unwrap();

        assert!(result.meets_bitcoin_difficulty);
    }

    #[test]
    fn captured_share_b_meets_the_bitcoin_target() {
        let captured = load_captured_share("../p2poolv2_tests/test_data/validation/stratum/b/");

        let result = validate_bitcoin_difficulty(
            &captured.job(),
            &captured.submission(),
            &captured.extranonce1,
            DEFAULT_VERSION_MASK,
        )
        .unwrap();

        assert!(result.meets_bitcoin_difficulty);
    }

    /// The rolled version bits go into the header under the mask: without
    /// them the same share misses the target.
    #[test]
    fn captured_share_with_version_rolling_meets_the_bitcoin_target() {
        let captured = load_captured_share(
            "../p2poolv2_tests/test_data/validation/stratum/with_version_rolling/",
        );
        let job = captured.job();

        let result = validate_bitcoin_difficulty(
            &job,
            &captured.submission(),
            &captured.extranonce1,
            DEFAULT_VERSION_MASK,
        )
        .unwrap();
        assert!(result.meets_bitcoin_difficulty);

        let unrolled = Submission {
            version_bits: None,
            ..captured.submission()
        };
        let result = validate_bitcoin_difficulty(
            &job,
            &unrolled,
            &captured.extranonce1,
            DEFAULT_VERSION_MASK,
        )
        .unwrap();
        assert!(!result.meets_bitcoin_difficulty);
    }

    #[test]
    fn a_nonce_that_is_not_hex_is_refused() {
        let captured = load_captured_share("../p2poolv2_tests/test_data/validation/stratum/b/");
        let submission = Submission {
            nonce: "ZZZZZZZZ",
            ..captured.submission()
        };

        let error = validate_bitcoin_difficulty(
            &captured.job(),
            &submission,
            &captured.extranonce1,
            DEFAULT_VERSION_MASK,
        )
        .err()
        .unwrap();

        assert_eq!(error.message, "Bad nonce");
    }

    #[test]
    fn version_bits_that_are_not_four_bytes_are_refused() {
        let captured = load_captured_share("../p2poolv2_tests/test_data/validation/stratum/b/");
        let submission = Submission {
            version_bits: Some("2000"),
            ..captured.submission()
        };

        let error = validate_bitcoin_difficulty(
            &captured.job(),
            &submission,
            &captured.extranonce1,
            DEFAULT_VERSION_MASK,
        )
        .err()
        .unwrap();

        assert_eq!(error.message, "Invalid version bits length");
    }
}
