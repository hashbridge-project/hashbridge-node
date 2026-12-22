// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Per-share payee lists (TDR 05).
//!
//! A share's body carries a list of output scripts it pays directly, each with
//! a part of the share in units of 2^-32. The share's fallback script, its
//! header's `miner_bitcoin_address`, owns what the list leaves, so an empty
//! list pays the whole share to the miner address. The header commits the list
//! through `payee_root`, which its coinbase proof carries and the commitment
//! digests. The PPLNS window splits each share's weight by its list
//! (`payee_weight`), and the coinbase folds dust and payees beyond the output
//! cap into the fallbacks they came through
//! (`payout_distribution::append_window_distribution`).

use bitcoin::consensus::encode::{self, Decodable, Encodable, VarInt};
use bitcoin::hashes::{Hash, hash_newtype, sha256d};
use bitcoin::{Network, ScriptBuf};
use serde::{Deserialize, Serialize};
use std::fmt;

/// A whole share in parts: a `part` counts units of 2^-32 of its share.
pub const PARTS_PER_SHARE: u64 = 1 << 32;

/// Longest payee script: a P2WSH or P2TR output script.
pub const MAX_PAYEE_SCRIPT_LENGTH: usize = 34;

pub use crate::config::rules::MAX_PAYEES;

/// Most payee outputs a coinbase keeps before the fold caps them (TDR 05 section 5).
pub const MAX_OUTPUTS: usize = 500;

/// Smallest payee output on mainnet; smaller ones are folded (TDR 05 section 5).
pub const DUST_SATS_MAINNET: u64 = 10_000;

/// Smallest payee output on every test network.
pub const DUST_SATS_TEST_NETWORKS: u64 = 546;

hash_newtype! {
    /// SHA256d of a payee list's encoding (`encode_payees`): what a share
    /// commits for its list. Shown in byte order.
    #[hash_newtype(forward)]
    pub struct PayeeRoot(sha256d::Hash);
}

/// One entry of a share's payee list.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Payee {
    /// The output script paid: P2PKH, P2SH, P2WPKH, P2WSH or P2TR.
    pub script: ScriptBuf,
    /// The payee's part of the share, in units of 2^-32 of it.
    pub part: u32,
}

/// The payee list parameters of a network (TDR 05 section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayeeLimits {
    /// Most entries a share's list may have.
    pub max_payees: usize,
    /// Most outputs, besides the cuts, a coinbase keeps; the smallest payees
    /// beyond it are folded.
    pub max_outputs: usize,
    /// Payee outputs below this are folded.
    pub dust_sats: u64,
}

impl PayeeLimits {
    /// The parameters for `network`.
    pub fn for_network(network: Network) -> Self {
        let dust_sats = match network {
            Network::Bitcoin => DUST_SATS_MAINNET,
            _ => DUST_SATS_TEST_NETWORKS,
        };
        Self {
            max_payees: MAX_PAYEES,
            max_outputs: MAX_OUTPUTS,
            dust_sats,
        }
    }
}

/// A payee list that breaks a list rule (`check_payees`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayeeListError(String);

impl fmt::Display for PayeeListError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl std::error::Error for PayeeListError {}

/// Encode a payee list: CompactSize(n), then for each entry CompactSize(len),
/// the script and the part as u32 little-endian. The body, the store and
/// `payee_root` all use these bytes.
pub fn encode_payees<W: bitcoin::io::Write + ?Sized>(
    payees: &[Payee],
    writer: &mut W,
) -> Result<usize, bitcoin::io::Error> {
    let mut len = VarInt(payees.len() as u64).consensus_encode(writer)?;
    for payee in payees {
        len += payee.script.consensus_encode(writer)?;
        len += payee.part.consensus_encode(writer)?;
    }
    Ok(len)
}

/// Decode a payee list written by `encode_payees`.
///
/// Refuses more than `MAX_PAYEES` entries and scripts longer than
/// `MAX_PAYEE_SCRIPT_LENGTH` before allocating for them. The other list rules
/// are `check_payees`.
pub fn decode_payees<R: bitcoin::io::Read + ?Sized>(
    reader: &mut R,
) -> Result<Vec<Payee>, encode::Error> {
    decode_with_limit(reader, MAX_PAYEES)
}

fn decode_with_limit<R: bitcoin::io::Read + ?Sized>(
    reader: &mut R,
    limit: usize,
) -> Result<Vec<Payee>, encode::Error> {
    let count = VarInt::consensus_decode(reader)?.0;
    if count > limit as u64 {
        return Err(encode::Error::ParseFailed("payee list too long"));
    }
    let mut payees = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let script_length = VarInt::consensus_decode(reader)?.0;
        if script_length > MAX_PAYEE_SCRIPT_LENGTH as u64 {
            return Err(encode::Error::ParseFailed("payee script too long"));
        }
        let mut script = vec![0u8; script_length as usize];
        reader.read_exact(&mut script)?;
        let part = u32::consensus_decode(reader)?;
        payees.push(Payee {
            script: ScriptBuf::from_bytes(script),
            part,
        });
    }
    Ok(payees)
}

/// The root a share commits for `payees`: SHA256d of `encode_payees`. The
/// empty list's root is SHA256d(0x00).
pub fn payee_root(payees: &[Payee]) -> PayeeRoot {
    let mut engine = PayeeRoot::engine();
    encode_payees(payees, &mut engine).expect("engines don't error");
    PayeeRoot::from_engine(engine)
}

/// True for the scripts a list may pay: P2PKH, P2SH, P2WPKH, P2WSH and P2TR,
/// each at most `MAX_PAYEE_SCRIPT_LENGTH` bytes and with an address form on
/// every network.
fn is_payee_script(script: &ScriptBuf) -> bool {
    script.len() <= MAX_PAYEE_SCRIPT_LENGTH
        && (script.is_p2pkh()
            || script.is_p2sh()
            || script.is_p2wpkh()
            || script.is_p2wsh()
            || script.is_p2tr())
}

/// Check a payee list's rules (TDR 05 section 1): at most `MAX_PAYEES` entries,
/// every script a payee script (`is_payee_script`), scripts strictly
/// increasing by their bytes (sorted and unique), every part positive, and
/// the parts summing to at most a whole share.
pub fn check_payees(payees: &[Payee]) -> Result<(), PayeeListError> {
    check_with_limit(payees, MAX_PAYEES)
}

fn check_with_limit(payees: &[Payee], limit: usize) -> Result<(), PayeeListError> {
    if payees.len() > limit {
        return Err(PayeeListError(format!(
            "Payee list has {} entries, more than {limit}",
            payees.len()
        )));
    }
    if let Some(payee) = payees.iter().find(|payee| !is_payee_script(&payee.script)) {
        return Err(PayeeListError(format!(
            "Payee script {} is not P2PKH, P2SH, P2WPKH, P2WSH or P2TR",
            payee.script.to_hex_string()
        )));
    }
    if payees
        .windows(2)
        .any(|pair| pair[0].script.as_bytes() >= pair[1].script.as_bytes())
    {
        return Err(PayeeListError(
            "Payee scripts are not sorted and unique".to_string(),
        ));
    }
    if let Some(payee) = payees.iter().find(|payee| payee.part == 0) {
        return Err(PayeeListError(format!(
            "Payee {} has a zero part",
            payee.script.to_hex_string()
        )));
    }
    let total_parts: u64 = payees.iter().map(|payee| u64::from(payee.part)).sum();
    if total_parts > PARTS_PER_SHARE {
        return Err(PayeeListError(format!(
            "Payee parts sum to {total_parts}, more than a share ({PARTS_PER_SHARE})"
        )));
    }
    Ok(())
}

/// The weight a payee with `part` gets of a share weighing `weight`:
/// `floor(weight * part / 2^32)`.
///
/// Exact without a wider type: with `weight = high * 2^32 + low`, the product
/// over 2^32 is `high * part` plus `low * part / 2^32`, and `high * part` is a
/// whole number. Neither term overflows, since `part < 2^32`, and the sum is
/// at most `weight`.
pub(crate) fn payee_weight(weight: u128, part: u32) -> u128 {
    let part = u128::from(part);
    (weight >> 32) * part + (((weight & 0xFFFF_FFFF) * part) >> 32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::consensus::serialize;

    /// A P2WPKH script whose program is twenty `byte`s.
    fn p2wpkh_script(byte: u8) -> ScriptBuf {
        let mut bytes = vec![0x00, 0x14];
        bytes.extend([byte; 20]);
        ScriptBuf::from_bytes(bytes)
    }

    fn payee(byte: u8, part: u32) -> Payee {
        Payee {
            script: p2wpkh_script(byte),
            part,
        }
    }

    #[test]
    fn test_empty_list_root_is_sha256d_of_a_zero_byte() {
        assert_eq!(payee_root(&[]), PayeeRoot::hash(&[0x00]));
    }

    #[test]
    fn test_payee_root_displays_in_byte_order() {
        let root = payee_root(&[]);
        assert_eq!(root.to_string(), hex::encode(root.as_byte_array()));
    }

    #[test]
    fn test_encoding_is_count_then_script_and_part_le() {
        let payees = vec![payee(0x11, 0x0102_0304)];
        let mut expected = vec![0x01, 0x16, 0x00, 0x14];
        expected.extend([0x11; 20]);
        expected.extend([0x04, 0x03, 0x02, 0x01]);

        let mut encoded = Vec::new();
        encode_payees(&payees, &mut encoded).unwrap();

        assert_eq!(encoded, expected);
    }

    #[test]
    fn test_payees_round_trip() {
        let payees = vec![payee(0x11, 7), payee(0x22, u32::MAX)];
        let mut encoded = Vec::new();
        encode_payees(&payees, &mut encoded).unwrap();

        let decoded = decode_payees(&mut encoded.as_slice()).unwrap();

        assert_eq!(decoded, payees);
    }

    #[test]
    fn test_decode_refuses_more_than_max_payees() {
        let encoded = serialize(&VarInt(MAX_PAYEES as u64 + 1));

        let error = decode_payees(&mut encoded.as_slice()).unwrap_err();

        assert!(error.to_string().contains("payee list too long"), "{error}");
    }

    #[test]
    fn test_decode_refuses_script_longer_than_34_bytes() {
        let mut encoded = vec![0x01];
        encoded.extend(serialize(&ScriptBuf::from_bytes(vec![0x51; 35])));
        encoded.extend(1u32.to_le_bytes());

        let error = decode_payees(&mut encoded.as_slice()).unwrap_err();

        assert!(
            error.to_string().contains("payee script too long"),
            "{error}"
        );
    }

    #[test]
    fn test_check_accepts_empty_list() {
        assert!(check_payees(&[]).is_ok());
    }

    #[test]
    fn test_check_accepts_every_standard_script_type() {
        let p2pkh =
            ScriptBuf::from_hex("76a914111111111111111111111111111111111111111188ac").unwrap();
        let p2sh = ScriptBuf::from_hex("a914222222222222222222222222222222222222222287").unwrap();
        let p2wsh = ScriptBuf::from_hex(
            "00203333333333333333333333333333333333333333333333333333333333333333",
        )
        .unwrap();
        let p2tr = ScriptBuf::from_hex(
            "51204444444444444444444444444444444444444444444444444444444444444444",
        )
        .unwrap();
        let mut payees = vec![
            Payee {
                script: p2pkh,
                part: 1,
            },
            Payee {
                script: p2sh,
                part: 1,
            },
            payee(0x55, 1),
            Payee {
                script: p2wsh,
                part: 1,
            },
            Payee {
                script: p2tr,
                part: 1,
            },
        ];
        payees.sort_by(|first, second| first.script.cmp(&second.script));

        assert!(check_payees(&payees).is_ok());
    }

    #[test]
    fn test_check_accepts_parts_summing_to_a_whole_share() {
        let payees = vec![payee(0x11, 1 << 31), payee(0x22, 1 << 31)];
        assert!(check_payees(&payees).is_ok());
    }

    #[test]
    fn test_check_rejects_more_than_max_payees() {
        let payees: Vec<Payee> = (0..=MAX_PAYEES)
            .map(|index| {
                let mut bytes = vec![0x00, 0x14];
                bytes.extend((index as u64).to_be_bytes());
                bytes.extend([0; 12]);
                Payee {
                    script: ScriptBuf::from_bytes(bytes),
                    part: 1,
                }
            })
            .collect();

        let error = check_payees(&payees).unwrap_err();

        assert!(
            error
                .to_string()
                .contains(&format!("more than {MAX_PAYEES}")),
            "{error}"
        );
    }

    #[test]
    fn test_check_rejects_non_standard_script() {
        let payees = vec![Payee {
            script: ScriptBuf::from_hex("6a0401020304").unwrap(),
            part: 1,
        }];

        let error = check_payees(&payees).unwrap_err();

        assert!(error.to_string().contains("is not P2PKH"), "{error}");
    }

    /// A witness v2 program has an address form but is not a payee script.
    #[test]
    fn test_check_rejects_future_witness_version() {
        let payees = vec![Payee {
            script: ScriptBuf::from_hex(
                "52204444444444444444444444444444444444444444444444444444444444444444",
            )
            .unwrap(),
            part: 1,
        }];

        assert!(check_payees(&payees).is_err());
    }

    #[test]
    fn test_check_rejects_unsorted_scripts() {
        let payees = vec![payee(0x22, 1), payee(0x11, 1)];

        let error = check_payees(&payees).unwrap_err();

        assert!(error.to_string().contains("not sorted"), "{error}");
    }

    #[test]
    fn test_check_rejects_duplicate_scripts() {
        let payees = vec![payee(0x11, 1), payee(0x11, 1)];

        let error = check_payees(&payees).unwrap_err();

        assert!(error.to_string().contains("unique"), "{error}");
    }

    #[test]
    fn test_check_rejects_zero_part() {
        let payees = vec![payee(0x11, 1), payee(0x22, 0)];

        let error = check_payees(&payees).unwrap_err();

        assert!(error.to_string().contains("zero part"), "{error}");
    }

    #[test]
    fn test_check_rejects_parts_above_a_whole_share() {
        let payees = vec![payee(0x11, u32::MAX), payee(0x22, 2)];

        let error = check_payees(&payees).unwrap_err();

        assert!(error.to_string().contains("more than a share"), "{error}");
    }

    #[test]
    fn test_limits_dust_is_ten_thousand_on_mainnet() {
        assert_eq!(PayeeLimits::for_network(Network::Bitcoin).dust_sats, 10_000);
    }

    #[test]
    fn test_limits_dust_is_546_on_test_networks() {
        assert_eq!(PayeeLimits::for_network(Network::Signet).dust_sats, 546);
        assert_eq!(PayeeLimits::for_network(Network::Testnet4).dust_sats, 546);
        assert_eq!(PayeeLimits::for_network(Network::Regtest).dust_sats, 546);
    }

    #[test]
    fn test_payee_weight_is_floor_of_weight_times_part_over_2_pow_32() {
        let weight: u128 = 123_456_789_012_345;
        let part: u32 = 3_000_000_000;
        assert_eq!(
            payee_weight(weight, part),
            weight * u128::from(part) / (1u128 << 32)
        );
    }

    /// The largest weight and part, whose product overflows 128 bits:
    /// (2^128 - 1)(2^32 - 1) / 2^32 rounds down to 2^128 - 2^96 - 1.
    #[test]
    fn test_payee_weight_does_not_overflow() {
        assert_eq!(payee_weight(u128::MAX, u32::MAX), u128::MAX - (1u128 << 96));
    }

    #[derive(Deserialize)]
    struct RootVector {
        list: Vec<Payee>,
        payee_root: String,
    }

    #[derive(Deserialize)]
    struct CheckInput {
        list: Vec<Payee>,
        max_payees: usize,
    }

    /// `{"ok": true}`, or `{"error": ...}` in the hub's words.
    #[derive(Deserialize)]
    struct CheckOutput {
        error: Option<String>,
    }

    #[derive(Deserialize)]
    struct CheckVector {
        input: CheckInput,
        output: CheckOutput,
    }

    #[derive(Deserialize)]
    struct DerivedList {
        output: RootVector,
    }

    #[derive(Deserialize)]
    struct Vectors {
        derive: Vec<DerivedList>,
        checks: Vec<CheckVector>,
    }

    /// The TDR 05 vectors (`p2poolv2_tests/test_data/payee_lists`).
    fn vectors() -> Vectors {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../p2poolv2_tests/test_data/payee_lists/vectors.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// Every root in the TDR 05 vectors, and each list's encoding round-trips.
    #[test]
    fn test_payee_root_vectors() {
        let vectors = vectors();
        assert_eq!(vectors.derive.len(), 80);

        for (index, vector) in vectors.derive.iter().map(|case| &case.output).enumerate() {
            assert_eq!(
                payee_root(&vector.list).to_string(),
                vector.payee_root,
                "root {index}"
            );
            let mut encoded = Vec::new();
            encode_payees(&vector.list, &mut encoded).unwrap();
            let decoded = decode_with_limit(&mut encoded.as_slice(), 256).unwrap();
            assert_eq!(decoded, vector.list, "root {index} round trip");
        }
    }

    /// Every check in the TDR 05 vectors: `check_payees` takes the lists the
    /// hub takes and refuses the ones it refuses.
    #[test]
    fn test_check_payees_vectors() {
        let vectors = vectors();
        assert_eq!(vectors.checks.len(), 23);

        for (index, vector) in vectors.checks.iter().enumerate() {
            assert!(matches!(vector.input.max_payees, 16 | 256), "check {index}");
            let verdict = check_with_limit(&vector.input.list, vector.input.max_payees);
            match &vector.output.error {
                None => assert!(verdict.is_ok(), "check {index}: {verdict:?}"),
                Some(error) => assert!(verdict.is_err(), "check {index}: the hub says {error}"),
            }
        }
    }

    #[test]
    fn test_payee_json_is_script_hex_and_part() {
        let json = serde_json::to_value(payee(0x11, 5)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"script": format!("0014{}", "11".repeat(20)), "part": 5})
        );
    }
}
