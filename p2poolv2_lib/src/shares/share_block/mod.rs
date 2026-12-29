// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

pub mod short_ids;

use crate::config::rules::MAX_UNCLES;
use crate::shares::coinbase_proof::{CoinbaseProof, MAX_COINBASE_MERKLE_BRANCH_LENGTH};
use crate::shares::genesis;
use crate::shares::payee::{Payee, decode_payees, encode_payees};
use crate::shares::share_commitment::ShareCommitment;
use crate::sim_overrides;
use bitcoin::consensus::encode::Error::ParseFailed;
use bitcoin::{
    Address, BlockHash, CompactTarget, CompressedPublicKey, Target, Transaction, TxMerkleNode,
    VarInt,
    block::Header,
    consensus::{Decodable, Encodable},
    hashes::Hash,
};
use serde::{Deserialize, Serialize};
use std::error::Error;

/// The maximum target a share needs to have to be a valid share. A test network
/// with less hashrate than a share at this target takes (about 5e12 hashes) sets
/// `HASHBRIDGE_SHARE_FLOOR_BITS` at build time; every node of it must.
pub const MAX_POOL_TARGET: u32 = match share_floor_override() {
    Some(bits) => bits,
    None => 0x1b384bd7,
};

/// `HASHBRIDGE_SHARE_FLOOR_BITS`, as eight hex digits. Unset or empty, none.
pub const fn share_floor_override() -> Option<u32> {
    let Some(text) = option_env!("HASHBRIDGE_SHARE_FLOOR_BITS") else {
        return None;
    };
    let digits = text.as_bytes();
    if digits.is_empty() {
        return None;
    }
    assert!(
        digits.len() == 8,
        "HASHBRIDGE_SHARE_FLOOR_BITS: eight hex digits"
    );
    let mut bits = 0u32;
    let mut i = 0;
    while i < 8 {
        let digit = match digits[i] {
            b'0'..=b'9' => digits[i] - b'0',
            b'a'..=b'f' => digits[i] - b'a' + 10,
            b'A'..=b'F' => digits[i] - b'A' + 10,
            _ => panic!("HASHBRIDGE_SHARE_FLOOR_BITS: eight hex digits"),
        };
        bits = (bits << 4) | digit as u32;
        i += 1;
    }
    Some(bits)
}

/// The cumulative chain work multipler. We need at least as much work
/// on the cummulative chain as derived from MAX_POOL_TARGET times this constant.
pub const MIN_CUMULATIVE_CHAIN_WORK_MULTIPLIER: u64 = 1;

/// True when a blockhash is the terminal marker of a share's parent chain --
/// the all-zeros value the genesis share stores as its `prev_share_blockhash`
/// to mean "no parent". Walks up the parent chain stop here.
pub fn is_terminal_blockhash(blockhash: &BlockHash) -> bool {
    *blockhash == BlockHash::all_zeros()
}

/// Header for the share chain block.
///
/// Excludes the bitcoin compact block. Includes the bitcoin block hash for
/// the bitcoin compact block instead.
///
/// Every field is bound to the proof of work, because `block_hash` covers
/// every field: a field the proof of work did not fix could be changed to give
/// one proof of work many share hashes. Each field is the bitcoin header
/// itself, digested into the share commitment, fixed by the coinbase tail
/// (`bitcoin_height`, through the locktime), or the `coinbase_proof` whose
/// coinbase txid the bitcoin merkle root fixes. Data the proof of work fixes
/// but a header cannot check, such as the extranonce, lives in the bitcoin
/// coinbase carried by the `ShareBlock`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ShareHeader {
    /// The hash of the prev share block, will be None for genesis block
    pub prev_share_blockhash: BlockHash,
    /// The uncles of the share
    pub uncles: Vec<BlockHash>,
    /// Bitcoin address identifying the miner, receiving the bitcoin payout
    #[serde(with = "crate::shares::address_serde")]
    pub miner_bitcoin_address: Address,
    /// Bitcoin header the share is found for
    pub bitcoin_header: Header,
    /// Share chain difficult as compact target
    pub bits: CompactTarget,
    /// Timestamp for the share, as set by the miner
    pub time: u32,
    /// Donation address for developers
    #[serde(default, with = "crate::shares::option_address_serde")]
    pub donation_address: Option<Address>,
    /// Donation in basis points
    #[serde(default, deserialize_with = "deserialize_cut")]
    pub donation: Option<u16>,
    /// Fee address for the pool operator
    #[serde(default, with = "crate::shares::option_address_serde")]
    pub fee_address: Option<Address>,
    /// Fee in basis points
    #[serde(default, deserialize_with = "deserialize_cut")]
    pub fee: Option<u16>,
    /// The snapshot root of the hub that mined this share (ADR-006 4.1), all
    /// zeros otherwise. Peers check only that the commitment covers it; what
    /// the hub's ledger holds is the hub auditor's business.
    #[serde(default, with = "crate::shares::hex32_serde")]
    pub hub_ledger_root: [u8; 32],
    /// Next bitcoin block height - from blocktemplate
    #[serde(default)]
    pub bitcoin_height: u64,
    /// Midstate proof that this header's commitment ends the coinbase of
    /// `bitcoin_header`, checkable with the coinbase merkle branch alone.
    /// See `CoinbaseProof`.
    #[serde(default)]
    pub coinbase_proof: CoinbaseProof,
}

/// Match consensus decoding, where zero represents an absent cut.
fn deserialize_cut<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u16>, D::Error> {
    Ok(Option::<u16>::deserialize(deserializer)?.filter(|cut| *cut != 0))
}

/// Network class an encoded address is rebuilt for: the part of an
/// `Address` its script does not carry. Segwit addresses carry an HRP and
/// legacy ones a network kind; these three classes cover both.
const ADDRESS_NETWORK_MAIN: u8 = 0;
const ADDRESS_NETWORK_TEST: u8 = 1;
const ADDRESS_NETWORK_REGTEST: u8 = 2;

/// Encode an address as its network class and script pubkey.
///
/// Shorter than the address string (a P2TR script is 34 bytes against 62
/// characters), and exact: decoding rebuilds the same `Address`.
pub(crate) fn encode_address<W: bitcoin::io::Write + ?Sized>(
    address: &Address,
    writer: &mut W,
) -> Result<usize, bitcoin::io::Error> {
    let network_class = if address
        .as_unchecked()
        .is_valid_for_network(bitcoin::Network::Bitcoin)
    {
        ADDRESS_NETWORK_MAIN
    } else if address
        .as_unchecked()
        .is_valid_for_network(bitcoin::Network::Testnet)
    {
        ADDRESS_NETWORK_TEST
    } else {
        ADDRESS_NETWORK_REGTEST
    };
    let mut len = network_class.consensus_encode(writer)?;
    len += address.script_pubkey().consensus_encode(writer)?;
    Ok(len)
}

/// Decode an address written by `encode_address`.
fn decode_address<R: bitcoin::io::Read + ?Sized>(
    reader: &mut R,
) -> Result<Address, bitcoin::consensus::encode::Error> {
    let network = match u8::consensus_decode(reader)? {
        ADDRESS_NETWORK_MAIN => bitcoin::Network::Bitcoin,
        ADDRESS_NETWORK_TEST => bitcoin::Network::Testnet,
        ADDRESS_NETWORK_REGTEST => bitcoin::Network::Regtest,
        _ => return Err(ParseFailed("unknown address network class")),
    };
    let script = bitcoin::ScriptBuf::consensus_decode(reader)?;
    Address::from_script(&script, network).map_err(|_| ParseFailed("invalid address script"))
}

/// Encode an optional address as a bool flag followed by the address when present.
fn encode_optional_address<W: bitcoin::io::Write + ?Sized>(
    address: &Option<Address>,
    writer: &mut W,
) -> Result<usize, bitcoin::io::Error> {
    match address {
        Some(address) => Ok(true.consensus_encode(writer)? + encode_address(address, writer)?),
        None => false.consensus_encode(writer),
    }
}

/// Decode an optional address from a bool flag followed by the address.
fn decode_optional_address<R: bitcoin::io::Read + ?Sized>(
    reader: &mut R,
) -> Result<Option<Address>, bitcoin::consensus::encode::Error> {
    if bool::consensus_decode(reader)? {
        Ok(Some(decode_address(reader)?))
    } else {
        Ok(None)
    }
}

impl ShareHeader {
    /// Get the work defined by the bits field.
    pub(crate) fn get_work(&self) -> bitcoin::Work {
        Target::from_compact(self.bits).to_work()
    }

    /// Get the share chain difficulty as u128 from the bits field.
    ///
    /// Uses the network's max attainable target to compute the integer
    /// difficulty ratio (max_target / target).
    pub(crate) fn get_difficulty(&self, network: bitcoin::Network) -> u128 {
        Target::from_compact(self.bits).difficulty(network)
    }

    /// Build a ShareHeader from a commitment and a bitcoin header
    /// which contains a coinbase matching the commitment.
    ///
    /// We do not validate the commitment is actually present in the
    /// bitcoin header. That happens at the receiving node, through
    /// `coinbase_proof`.
    pub(crate) fn from_commitment_and_header(
        commitment: ShareCommitment,
        bitcoin_header: Header,
        height: u64,
        coinbase_proof: CoinbaseProof,
    ) -> Self {
        Self {
            prev_share_blockhash: commitment.prev_share_blockhash,
            uncles: commitment.uncles,
            miner_bitcoin_address: commitment.miner_bitcoin_address,
            bitcoin_header,
            bits: commitment.bits,
            time: commitment.time,
            donation_address: commitment.donation_address,
            donation: commitment.donation,
            fee_address: commitment.fee_address,
            fee: commitment.fee,
            hub_ledger_root: commitment.hub_ledger_root,
            bitcoin_height: height,
            coinbase_proof,
        }
    }

    /// Block hash for the share header
    pub fn block_hash(&self) -> BlockHash {
        let mut engine = BlockHash::engine();
        self.consensus_encode(&mut engine)
            .expect("engines don't error");
        BlockHash::from_engine(engine)
    }

    /// True when this share's bitcoin header meets the bitcoin network target,
    /// i.e. the share found a bitcoin block.
    ///
    /// On the header rather than the block because the confirmed-block
    /// follow-up in the organise worker works from headers: the body says
    /// nothing about whether the PoW cleared the network target.
    pub fn meets_bitcoin_difficulty(&self) -> bool {
        Target::from_compact(self.bitcoin_header.bits).is_met_by(self.bitcoin_header.block_hash())
    }
}

impl ShareHeader {
    /// Encode the header, optionally leaving out `bitcoin_header.merkle_root`.
    ///
    /// The canonical encoding -- the block hash, the store, a `ShareBlock` --
    /// includes the root. A `ShareHeaderBatch` leaves it out where the
    /// header's coinbase proof and branch give it back: the receiver derives
    /// the root, and a header whose proof derives the wrong root fails its
    /// proof-of-work check.
    pub(crate) fn consensus_encode_with<W: bitcoin::io::Write + ?Sized>(
        &self,
        w: &mut W,
        include_bitcoin_merkle_root: bool,
    ) -> Result<usize, bitcoin::io::Error> {
        let mut len = 0;
        len += self.prev_share_blockhash.consensus_encode(w)?;
        len += self.uncles.consensus_encode(w)?;
        len += encode_address(&self.miner_bitcoin_address, w)?;
        len += self.bitcoin_header.version.consensus_encode(w)?;
        len += self.bitcoin_header.prev_blockhash.consensus_encode(w)?;
        if include_bitcoin_merkle_root {
            len += self.bitcoin_header.merkle_root.consensus_encode(w)?;
        }
        len += self.bitcoin_header.time.consensus_encode(w)?;
        len += self.bitcoin_header.bits.consensus_encode(w)?;
        len += self.bitcoin_header.nonce.consensus_encode(w)?;
        len += self.bits.consensus_encode(w)?;
        len += self.time.consensus_encode(w)?;
        len += encode_optional_address(&self.donation_address, w)?;
        len += self.donation.unwrap_or(0).consensus_encode(w)?;
        len += encode_optional_address(&self.fee_address, w)?;
        len += self.fee.unwrap_or(0).consensus_encode(w)?;
        len += self.hub_ledger_root.consensus_encode(w)?;
        len += self.bitcoin_height.consensus_encode(w)?;
        len += self.coinbase_proof.consensus_encode(w)?;
        Ok(len)
    }

    /// Decode a header written by `consensus_encode_with`. Without the root,
    /// `bitcoin_header.merkle_root` is all zeros until the caller derives it.
    pub(crate) fn consensus_decode_with<R: bitcoin::io::Read + ?Sized>(
        r: &mut R,
        include_bitcoin_merkle_root: bool,
    ) -> Result<Self, bitcoin::consensus::encode::Error> {
        let prev_share_blockhash = BlockHash::consensus_decode(r)?;
        let VarInt(uncle_count) = VarInt::consensus_decode(r)?;
        if uncle_count > MAX_UNCLES as u64 {
            return Err(ParseFailed("too many uncle hashes"));
        }
        let mut uncles = Vec::with_capacity(uncle_count as usize);
        for _ in 0..uncle_count {
            uncles.push(BlockHash::consensus_decode(r)?);
        }
        let miner_bitcoin_address = decode_address(r)?;
        let bitcoin_version = bitcoin::block::Version::consensus_decode(r)?;
        let bitcoin_prev_blockhash = BlockHash::consensus_decode(r)?;
        let bitcoin_merkle_root = if include_bitcoin_merkle_root {
            TxMerkleNode::consensus_decode(r)?
        } else {
            TxMerkleNode::all_zeros()
        };
        let bitcoin_header = Header {
            version: bitcoin_version,
            prev_blockhash: bitcoin_prev_blockhash,
            merkle_root: bitcoin_merkle_root,
            time: u32::consensus_decode(r)?,
            bits: CompactTarget::consensus_decode(r)?,
            nonce: u32::consensus_decode(r)?,
        };
        let bits = CompactTarget::consensus_decode(r)?;
        let time = u32::consensus_decode(r)?;
        let donation_address = decode_optional_address(r)?;
        let donation_raw = u16::consensus_decode(r)?;
        let donation = if donation_raw > 0 {
            Some(donation_raw)
        } else {
            None
        };
        let fee_address = decode_optional_address(r)?;
        let fee_raw = u16::consensus_decode(r)?;
        let fee = if fee_raw > 0 { Some(fee_raw) } else { None };
        let hub_ledger_root = <[u8; 32]>::consensus_decode(r)?;

        let bitcoin_height = u64::consensus_decode(r)?;
        let coinbase_proof = CoinbaseProof::consensus_decode(r)?;

        Ok(ShareHeader {
            prev_share_blockhash,
            uncles,
            miner_bitcoin_address,
            bitcoin_header,
            bits,
            time,
            donation_address,
            donation,
            fee_address,
            fee,
            hub_ledger_root,
            bitcoin_height,
            coinbase_proof,
        })
    }
}

impl Encodable for ShareHeader {
    #[inline]
    fn consensus_encode<W: bitcoin::io::Write + ?Sized>(
        &self,
        w: &mut W,
    ) -> Result<usize, bitcoin::io::Error> {
        self.consensus_encode_with(w, true)
    }
}

impl Decodable for ShareHeader {
    #[inline]
    fn consensus_decode<R: bitcoin::io::Read + ?Sized>(
        r: &mut R,
    ) -> Result<Self, bitcoin::consensus::encode::Error> {
        Self::consensus_decode_with(r, true)
    }
}

/// Captures a block on the share chain.
///
/// This captures the share chain header, the bitcoin coinbase and its merkle
/// branch, and the share's payee list. A share carries no transactions of its
/// own.
///
/// Deserializing ignores keys it does not know, so JSON written while shares
/// still carried a `transactions` list loads, with the list dropped.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ShareBlock {
    /// Header for the block
    #[serde(flatten)]
    pub header: ShareHeader,
    /// Merkle path (branches) from coinbase position to the bitcoin
    /// merkle root. Used by validators to verify the bitcoin header's
    /// merkle_root matches the reconstructed coinbase.
    #[serde(default)]
    pub template_merkle_branches: Vec<TxMerkleNode>,
    /// The bitcoin coinbase the miner hashed: its scriptSig carries the aux
    /// flags, extranonce and nanosecond timestamp, and its outputs the payouts,
    /// the BIP141 witness commitment and the share commitment.
    ///
    /// Not part of the block hash. The proof of work fixes it instead: its
    /// txid must be the one the header's `coinbase_proof` gives, which the
    /// admission gate checks before the block is stored, so a copy with a
    /// different coinbase is a bad copy rather than another block.
    #[serde(default = "empty_bitcoin_coinbase")]
    pub bitcoin_coinbase: Transaction,
    /// The scripts this share pays directly, each with its part of the share
    /// (TDR 05); the header's `miner_bitcoin_address` gets the rest.
    ///
    /// Not part of the block hash either. The header's coinbase proof carries
    /// the list's `payee_root`, which the commitment digests, and the
    /// admission gate checks the list has that root before the block is
    /// stored.
    #[serde(default)]
    pub payees: Vec<Payee>,
}

/// The bitcoin coinbase of a block written before `ShareBlock` carried one:
/// no inputs and no outputs, so it matches no proof and never validates.
pub(crate) fn empty_bitcoin_coinbase() -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: Vec::new(),
        output: Vec::new(),
    }
}

impl ShareBlock {
    /// Get difficulty for share header with given bitcoin network
    pub fn get_difficulty(&self, network: bitcoin::Network) -> u128 {
        self.header.bitcoin_header.difficulty(network)
    }

    /// True when this share's bitcoin header meets the bitcoin network
    /// target, i.e. the share found a bitcoin block. Detected from the share
    /// itself so it holds pool-wide (every node sees the share on the chain),
    /// not just for blocks found by locally connected miners.
    pub fn is_bitcoin_block(&self) -> bool {
        self.header.meets_bitcoin_difficulty()
    }

    /// Compute and return the block hash for this share block
    pub fn block_hash(&self) -> BlockHash {
        self.header.block_hash()
    }

    /// Build a genesis share block for a given network
    /// The bitcoin blockhash is hardcoded, so are the coinbase, nonce2, nonce, ntime, diff
    /// The workinfoid and clientid are 0 for genesis block on all networks
    pub fn build_genesis_for_network(
        network: bitcoin::Network,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        tracing::debug!("USING NETWORK {network}");
        assert!(
            network == bitcoin::Network::Signet
                || network == bitcoin::Network::Bitcoin
                || network == bitcoin::Network::Testnet4
                || network == bitcoin::Network::Regtest,
            "Network Testnet not yet supported"
        );
        let genesis_data = genesis::genesis_data(network).unwrap();
        ShareBlock::build_genesis(&genesis_data, network)
    }

    /// Build a genesis share chain block from the genesis data
    /// available in the source code.
    ///
    /// Uses network to derive the address of the miner that mined the
    /// genesis block. This is a NUMS miner pubkey.
    fn build_genesis(
        genesis_data: &genesis::GenesisData,
        network: bitcoin::Network,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let public_key = genesis_data
            .public_key
            .parse::<CompressedPublicKey>()
            .unwrap();
        let btcaddress = Address::p2wpkh(&public_key, network);
        // panic here, as if the genesis block is bad, we bail at the start of the process
        let bitcoin_block: bitcoin::Block =
            match bitcoin::consensus::deserialize(genesis_data.bitcoin_block) {
                Ok(block) => block,
                Err(e) => {
                    tracing::error!("Failed to deserialize genesis block: {e}");
                    return Err("Invalid genesis block data".into());
                }
            };

        let genesis_time = sim_overrides::genesis_timestamp(genesis_data);
        let genesis_bits = sim_overrides::anchor_target();

        let header = ShareHeader {
            prev_share_blockhash: BlockHash::all_zeros(),
            uncles: vec![],
            miner_bitcoin_address: btcaddress,
            bitcoin_header: bitcoin_block.header,
            time: genesis_time,
            bits: genesis_bits,
            donation_address: None,
            donation: None,
            fee_address: None,
            fee: None,
            hub_ledger_root: [0; 32],
            bitcoin_height: genesis_data.bitcoin_height,
            // The genesis coinbase predates the share chain and carries no
            // commitment. Genesis is built locally and never verified.
            coinbase_proof: CoinbaseProof::default(),
        };
        let bitcoin_coinbase = bitcoin_block
            .txdata
            .first()
            .cloned()
            .ok_or("Genesis bitcoin block has no coinbase")?;
        Ok(Self {
            header,
            template_merkle_branches: vec![],
            bitcoin_coinbase,
            payees: Vec::new(),
        })
    }
}

/// Encode ShareBlock using rust-bitcoin Encodable support: the header, the
/// coinbase merkle branch, the bitcoin coinbase and the payee list.
impl Encodable for ShareBlock {
    fn consensus_encode<W: bitcoin::io::Write + ?Sized>(
        &self,
        w: &mut W,
    ) -> Result<usize, bitcoin::io::Error> {
        let mut len = 0;
        len += self.header.consensus_encode(w)?;
        // Encode template merkle path
        len += VarInt(self.template_merkle_branches.len() as u64).consensus_encode(w)?;
        for node in &self.template_merkle_branches {
            len += node.consensus_encode(w)?;
        }
        len += self.bitcoin_coinbase.consensus_encode(w)?;
        len += encode_payees(&self.payees, w)?;
        Ok(len)
    }
}

/// Decode ShareBlock using rust-bitcoin, in the order Encodable writes it.
impl Decodable for ShareBlock {
    fn consensus_decode<R: bitcoin::io::Read + ?Sized>(
        r: &mut R,
    ) -> Result<Self, bitcoin::consensus::encode::Error> {
        let header = ShareHeader::consensus_decode(r)?;
        // Decode template merkle path
        let path_count = VarInt::consensus_decode(r)?.0 as usize;
        if path_count > MAX_COINBASE_MERKLE_BRANCH_LENGTH {
            return Err(ParseFailed("template merkle path too long"));
        }
        let mut template_merkle_branches = Vec::with_capacity(path_count);
        for _ in 0..path_count {
            template_merkle_branches.push(TxMerkleNode::consensus_decode(r)?);
        }
        let bitcoin_coinbase = Transaction::consensus_decode(r)?;
        let payees = decode_payees(r)?;
        Ok(ShareBlock {
            header,
            template_merkle_branches,
            bitcoin_coinbase,
            payees,
        })
    }
}

/// A newtype for a vector of merkle branch nodes.
/// Provides Encodable/Decodable for storing in RocksDB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleBranches(pub Vec<TxMerkleNode>);

impl Encodable for MerkleBranches {
    #[inline]
    fn consensus_encode<W: bitcoin::io::Write + ?Sized>(
        &self,
        w: &mut W,
    ) -> Result<usize, bitcoin::io::Error> {
        let mut len = 0;
        len += VarInt(self.0.len() as u64).consensus_encode(w)?;
        for node in self.0.iter() {
            len += node.consensus_encode(w)?;
        }
        Ok(len)
    }
}

impl Decodable for MerkleBranches {
    #[inline]
    fn consensus_decode_from_finite_reader<R: bitcoin::io::Read + ?Sized>(
        r: &mut R,
    ) -> Result<Self, bitcoin::consensus::encode::Error> {
        let count = VarInt::consensus_decode_from_finite_reader(r)?.0 as usize;
        if count > MAX_COINBASE_MERKLE_BRANCH_LENGTH {
            return Err(bitcoin::consensus::encode::Error::ParseFailed(
                "template merkle branches too long",
            ));
        }
        let mut branches = Vec::with_capacity(count);
        for _ in 0..count {
            branches.push(TxMerkleNode::consensus_decode_from_finite_reader(r)?);
        }
        Ok(MerkleBranches(branches))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounting::payout::payout_distribution::{
        append_window_distribution, include_address_and_cut,
    };
    use crate::accounting::payout::sharechain_pplns::pplns_window::{
        COINBASE_MATURITY, PPLNS_WINDOW_SHARES, WindowWeights,
    };
    use crate::shares::payee::{PayeeLimits, payee_root, payee_weight};
    use crate::shares::share_commitment::ShareCommitment;
    use crate::stratum::work::coinbase::{
        build_bitcoin_coinbase_transaction, parse_bitcoin_coinbase_fields,
    };
    use crate::stratum::work::gbt::compute_merkle_root_from_branches;
    use crate::test_utils::TestShareBlockBuilder;
    use bitcoin::ScriptBuf;
    use bitcoin::consensus::{deserialize, serialize};
    use bitcoin::transaction::Version;
    use std::str::FromStr;

    #[test]
    fn zero_cuts_decode_identically_from_json_and_consensus() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.fee = Some(0);
        header.donation = Some(0);
        let json: ShareHeader =
            serde_json::from_value(serde_json::to_value(&header).unwrap()).unwrap();
        let wire: ShareHeader = deserialize(&serialize(&header)).unwrap();
        assert_eq!(json, wire);
        assert_eq!(json.fee, None);
        assert_eq!(json.donation, None);
    }

    #[test]
    fn test_is_bitcoin_block() {
        // A default test share is not a mined bitcoin block: its bitcoin
        // header hash does not meet the network target.
        let share = TestShareBlockBuilder::new().build();
        assert!(!share.is_bitcoin_block());

        // The regtest genesis header meets its own (easy) target by
        // construction, so it reads as a found bitcoin block.
        let mut block_share = TestShareBlockBuilder::new().build();
        block_share.header.bitcoin_header =
            bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).header;
        assert!(block_share.is_bitcoin_block());
    }

    #[test]
    fn test_build_genesis_share_header() {
        let share = ShareBlock::build_genesis_for_network(bitcoin::Network::Signet).unwrap();

        assert!(share.header.uncles.is_empty());
        // Verify the genesis address is derived from the known pubkey
        let expected_pubkey = "020ca7b3091c87dbe6804352953f8a078de281058f58bc73859dd6e49e51cb0afb"
            .parse::<CompressedPublicKey>()
            .unwrap();
        let expected_bitcoin_address = Address::p2wpkh(&expected_pubkey, bitcoin::Network::Signet);
        assert_eq!(share.header.miner_bitcoin_address, expected_bitcoin_address);
        assert_eq!(
            share.header.bitcoin_header.block_hash().to_string(),
            "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
        );
    }

    /// The signet genesis hash pins the header encoding: a change to any
    /// header field, or to how the genesis share is built, moves it.
    #[test]
    fn test_signet_genesis_hash_is_unchanged() {
        let share = ShareBlock::build_genesis_for_network(bitcoin::Network::Signet).unwrap();
        assert_eq!(
            share.block_hash().to_string(),
            "e8c85565a9e955390bab5a2ce462c4c0a322d821c3ad0e1ade393e9c85896703"
        );
        let hash = |network| {
            ShareBlock::build_genesis_for_network(network)
                .unwrap()
                .block_hash()
                .to_string()
        };
        assert_eq!(
            hash(bitcoin::Network::Testnet4),
            "1207661674a8e28fd6d638e34e1d0cdc0195315e8b1bef8ec2b6907fcd7bb964"
        );
        assert_eq!(
            hash(bitcoin::Network::Bitcoin),
            "96d8f631cdb469dfcb18cf606e9c4dde0f6f998a6b0dbdcbe0010207c9bd3cf2"
        );
    }

    #[test]
    fn test_share_block_new() {
        // Create test data
        let prev_share_blockhash =
            "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb4";
        let uncles = vec![
            BlockHash::from_str("00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6")
                .unwrap(),
        ];
        let miner_pubkey = "020202020202020202020202020202020202020202020202020202020202020202";

        // Create a bitcoin block header
        let share_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(prev_share_blockhash.into())
            .uncles(uncles.clone())
            .miner_pubkey(miner_pubkey)
            .build();

        assert_eq!(
            share_block.header.prev_share_blockhash,
            BlockHash::from_str(prev_share_blockhash).unwrap()
        );
        assert_eq!(share_block.header.uncles, uncles);
    }

    #[test]
    fn test_from_commitment_and_header() {
        let bitcoin_header = TestShareBlockBuilder::new().build().header.bitcoin_header;
        let pubkey = "020202020202020202020202020202020202020202020202020202020202020202"
            .parse::<CompressedPublicKey>()
            .unwrap();
        let btcaddress = Address::p2wpkh(&pubkey, bitcoin::Network::Signet);

        let commitment = ShareCommitment {
            payee_root: payee_root(&[]),
            prev_share_blockhash: BlockHash::from_str(
                "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb4",
            )
            .unwrap(),
            uncles: vec![],
            miner_bitcoin_address: btcaddress,
            bits: CompactTarget::from_consensus(0x1b4188f5),
            time: 1700000000,
            donation_address: None,
            donation: None,
            fee_address: None,
            fee: None,
            hub_ledger_root: [0; 32],
        };

        let cloned = commitment.clone();
        let header = ShareHeader::from_commitment_and_header(
            commitment,
            bitcoin_header,
            1,
            CoinbaseProof::default(),
        );

        assert_eq!(header.prev_share_blockhash, cloned.prev_share_blockhash);
        assert_eq!(header.uncles, cloned.uncles);
        assert_eq!(header.miner_bitcoin_address, cloned.miner_bitcoin_address);

        assert_eq!(header.bitcoin_header, bitcoin_header);
        assert_eq!(header.bits, cloned.bits);
        assert_eq!(header.time, cloned.time);

        let hashed = cloned.hash();
        assert_ne!(hashed, bitcoin::hashes::sha256::Hash::all_zeros());
    }

    #[test]
    fn test_share_block_encode_decode_round_trips() {
        let mut original = TestShareBlockBuilder::new()
            .prev_share_blockhash(
                "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb4".to_string(),
            )
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        original.template_merkle_branches = vec![TxMerkleNode::from_byte_array([0x42; 32])];

        let decoded: ShareBlock =
            deserialize(&serialize(&original)).expect("Failed to decode ShareBlock");

        assert_eq!(decoded, original);
    }

    /// The encoding is the header, the merkle branch, the bitcoin coinbase
    /// and the payee list, with nothing between them.
    #[test]
    fn test_share_block_encoding_is_header_branch_coinbase_and_payees() {
        let block = TestShareBlockBuilder::new()
            .payees(vec![Payee {
                script: ScriptBuf::from_hex("00141111111111111111111111111111111111111111")
                    .unwrap(),
                part: 7,
            }])
            .build();

        let mut expected = serialize(&block.header);
        expected.extend(serialize(&block.template_merkle_branches));
        expected.extend(serialize(&block.bitcoin_coinbase));
        encode_payees(&block.payees, &mut expected).unwrap();

        assert_eq!(serialize(&block), expected);
    }

    #[test]
    fn test_share_block_with_payees_round_trips() {
        let original = TestShareBlockBuilder::new()
            .payees(vec![
                Payee {
                    script: ScriptBuf::from_hex("00141111111111111111111111111111111111111111")
                        .unwrap(),
                    part: 1 << 30,
                },
                Payee {
                    script: ScriptBuf::from_hex(
                        "51202222222222222222222222222222222222222222222222222222222222222222",
                    )
                    .unwrap(),
                    part: 1 << 31,
                },
            ])
            .build();

        let decoded: ShareBlock = deserialize(&serialize(&original)).unwrap();
        assert_eq!(decoded, original);

        let from_json: ShareBlock =
            serde_json::from_value(serde_json::to_value(&original).unwrap()).unwrap();
        assert_eq!(from_json, original);
    }

    /// The genesis share pays no list, and its proof commits the empty list.
    #[test]
    fn test_genesis_commits_the_empty_payee_list() {
        let share = ShareBlock::build_genesis_for_network(bitcoin::Network::Signet).unwrap();
        assert!(share.payees.is_empty());
        assert_eq!(share.header.coinbase_proof.payee_root, payee_root(&[]));
    }

    /// JSON written while shares carried a `transactions` list still loads,
    /// with the list ignored.
    #[test]
    fn test_share_block_json_ignores_obsolete_transactions_key() {
        let block = TestShareBlockBuilder::new().build();
        let mut json = serde_json::to_value(&block).unwrap();
        json.as_object_mut()
            .unwrap()
            .insert("transactions".to_string(), serde_json::json!([]));

        let decoded: ShareBlock = serde_json::from_value(json).unwrap();

        assert_eq!(decoded, block);
    }

    /// Addresses encode as a network class and script and decode to the same
    /// `Address`, so the header and its hash round-trip.
    #[test]
    fn test_share_header_round_trips_mainnet_segwit_address() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.miner_bitcoin_address =
            Address::from_str("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
                .unwrap()
                .assume_checked();
        let decoded: ShareHeader = deserialize(&serialize(&header)).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(decoded.block_hash(), header.block_hash());
    }

    #[test]
    fn test_share_header_round_trips_testnet_segwit_address() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.miner_bitcoin_address =
            Address::from_str("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")
                .unwrap()
                .assume_checked();
        let decoded: ShareHeader = deserialize(&serialize(&header)).unwrap();
        assert_eq!(decoded, header);
    }

    #[test]
    fn test_share_header_round_trips_regtest_segwit_address() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.miner_bitcoin_address = Address::p2wsh(&ScriptBuf::new(), bitcoin::Network::Regtest);
        let decoded: ShareHeader = deserialize(&serialize(&header)).unwrap();
        assert_eq!(decoded, header);
    }

    #[test]
    fn test_share_header_round_trips_mainnet_legacy_address() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.miner_bitcoin_address = Address::from_str("1HpRF3JgafxaqjhMEjLNbevpRVvAp15t3A")
            .unwrap()
            .assume_checked();
        let decoded: ShareHeader = deserialize(&serialize(&header)).unwrap();
        assert_eq!(decoded, header);
    }

    #[test]
    fn test_share_header_round_trips_donation_and_fee_addresses() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.donation_address = Some(
            Address::from_str("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")
                .unwrap()
                .assume_checked(),
        );
        header.donation = Some(200);
        header.fee_address = Some(Address::p2wsh(&ScriptBuf::new(), bitcoin::Network::Regtest));
        header.fee = Some(100);
        let decoded: ShareHeader = deserialize(&serialize(&header)).unwrap();
        assert_eq!(decoded, header);
    }

    #[test]
    fn test_fixture_coinbase_reconstruction_matches_bitcoin_merkle_root() {
        let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../p2poolv2_tests/test_data/share_sync/share_blocks.json");
        let json_string =
            std::fs::read_to_string(&fixture_path).expect("Failed to read share_blocks fixture");
        let blocks: Vec<ShareBlock> =
            serde_json::from_str(&json_string).expect("Failed to parse share_blocks fixture");

        let network = bitcoin::Network::Signet;
        let difficulty_scale: u128 = 10;

        // Build PPLNS distribution matching the production PplnsWindow logic:
        // skip the shares below the block that are not yet mature for it, then
        // pay the next PPLNS_WINDOW_SHARES shares, each weighted by its share
        // chain difficulty (from header.bits) and split by its payee list
        // (TDR 05). The fixture chain is shorter than COINBASE_MATURITY, so its
        // shares are all always mature and every prior share is paid. The
        // fixture's shares name no uncles.
        for (index, block) in blocks.iter().enumerate().skip(1) {
            let header = &block.header;

            // The block at fixture index `index` is at share chain height `index`.
            let immature_share_count =
                (COINBASE_MATURITY - 1).min(index.saturating_sub(COINBASE_MATURITY));
            let mut window_weights = WindowWeights::default();
            for prior_index in (0..index)
                .rev()
                .skip(immature_share_count)
                .take(PPLNS_WINDOW_SHARES)
            {
                let prior = &blocks[prior_index];
                assert!(
                    prior.header.uncles.is_empty(),
                    "fixture shares name no uncles"
                );
                let weight = prior
                    .header
                    .get_difficulty(network)
                    .saturating_mul(difficulty_scale);
                let fallback = prior.header.miner_bitcoin_address.clone();
                let mut fallback_weight = weight;
                for payee in &prior.payees {
                    let address = bitcoin::Address::from_script(&payee.script, network)
                        .expect("fixture payee scripts have addresses");
                    let paid = payee_weight(weight, payee.part);
                    fallback_weight -= paid;
                    *window_weights.weights.entry(address.clone()).or_insert(0) += paid;
                    *window_weights
                        .contributions
                        .entry(address)
                        .or_default()
                        .entry(fallback.clone())
                        .or_insert(0) += paid;
                }
                *window_weights.weights.entry(fallback.clone()).or_insert(0) += fallback_weight;
                window_weights.fallbacks.insert(fallback);
            }

            // Build outputs the same way the validator does
            let mut outputs = Vec::with_capacity(window_weights.weights.len() + 2);
            let remaining_after_donation = include_address_and_cut(
                &mut outputs,
                block
                    .bitcoin_coinbase
                    .output
                    .iter()
                    .map(|output| output.value)
                    .sum(),
                &header.donation_address,
                header.donation,
            );
            let remaining_after_fees = include_address_and_cut(
                &mut outputs,
                remaining_after_donation,
                &header.fee_address,
                header.fee,
            );
            append_window_distribution(
                &window_weights,
                remaining_after_fees,
                &PayeeLimits::for_network(network),
                &mut outputs,
            )
            .unwrap_or_else(|error| {
                panic!("Block {index}: failed to compute distribution: {error}")
            });

            let commitment_hash = ShareCommitment::from_share_block(block).hash();

            let fields = parse_bitcoin_coinbase_fields(&block.bitcoin_coinbase)
                .unwrap_or_else(|error| panic!("Block {index}: malformed coinbase: {error}"));

            let reconstructed_coinbase = build_bitcoin_coinbase_transaction(
                Version::TWO,
                &outputs,
                header.bitcoin_height as i64,
                fields.aux_flags,
                fields.witness_commitment.as_ref(),
                &fields.pool_signature,
                Some(commitment_hash),
                fields.nsecs,
                Some(&fields.extranonce),
            )
            .unwrap_or_else(|error| panic!("Block {index}: failed to build coinbase: {error}"));

            let reconstructed_txid = reconstructed_coinbase.compute_txid();

            // With empty template_merkle_branches, the root equals the txid
            let recomputed_root = compute_merkle_root_from_branches(
                reconstructed_txid,
                &block.template_merkle_branches,
            );

            assert_eq!(
                recomputed_root, header.bitcoin_header.merkle_root,
                "Block {index}: reconstructed merkle root {} does not match bitcoin header merkle root {}",
                recomputed_root, header.bitcoin_header.merkle_root
            );
        }
    }
}
