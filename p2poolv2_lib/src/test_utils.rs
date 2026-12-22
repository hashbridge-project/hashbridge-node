// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Imports for setup_test_chain_store_handle (available with test-utils feature)
#[cfg(any(test, feature = "test-utils"))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(any(test, feature = "test-utils"))]
use crate::store::Store;
#[cfg(any(test, feature = "test-utils"))]
use crate::store::writer::{StoreHandle, StoreWriter, write_channel};
#[cfg(any(test, feature = "test-utils"))]
use std::sync::Arc;
#[cfg(any(test, feature = "test-utils"))]
use tempfile::{TempDir, tempdir};

// Imports for TestShareBlockBuilder and related helpers (available with test-utils feature)
#[cfg(any(test, feature = "test-utils"))]
use crate::pool_difficulty::PoolDifficulty;
#[cfg(any(test, feature = "test-utils"))]
use crate::shares::coinbase_proof::CoinbaseProof;
#[cfg(any(test, feature = "test-utils"))]
use crate::shares::payee::{Payee, payee_root};
#[cfg(any(test, feature = "test-utils"))]
use crate::shares::share_block::{ShareBlock, ShareHeader, empty_bitcoin_coinbase};
#[cfg(any(test, feature = "test-utils"))]
use bitcoin::hashes::Hash;
#[cfg(any(test, feature = "test-utils"))]
use bitcoin::{Address, Block, BlockHash, CompactTarget, CompressedPublicKey, block::Header};
#[cfg(any(test, feature = "test-utils"))]
use std::str::FromStr;

// Imports only needed for internal tests
#[cfg(any(test, feature = "test-utils"))]
use crate::accounting::OutputPair;
#[cfg(test)]
use crate::pool_difficulty::MockPoolDifficulty;
#[cfg(test)]
use crate::shares::chain::chain_store_handle::MockChainStoreHandle;
use crate::shares::share_commitment::ShareCommitment;
#[cfg(all(feature = "sim", feature = "test-utils"))]
use crate::shares::validation::is_within_payout_depth;
#[cfg(test)]
use crate::shares::witness_commitment::WitnessCommitment;
#[cfg(test)]
use crate::store::block_tx_metadata::{BlockMetadata, ChainMembership, Status};
#[cfg(test)]
use crate::stratum::work::block_template::BlockTemplate;
#[cfg(any(test, feature = "test-utils"))]
use crate::stratum::work::coinbase::build_bitcoin_coinbase_transaction;
#[cfg(test)]
use crate::stratum::work::coinbase::{EXTRANONCE1_SIZE, EXTRANONCE2_SIZE};
#[cfg(test)]
use crate::stratum::work::difficulty::validate::Submission;
#[cfg(test)]
use crate::stratum::work::gbt::build_merkle_branches_for_template;
#[cfg(test)]
use crate::stratum::work::tracker::JobDetails;
#[cfg(any(test, feature = "test-utils"))]
use bitcoin::TxMerkleNode;
#[cfg(any(test, feature = "test-utils"))]
use bitcoin::script::PushBytesBuf;

/// Well-known secp256k1 compressed public keys (multiples of the generator G).
/// Use these when constructing test share blocks that need distinct, valid miner keys.
#[cfg(any(test, feature = "test-utils"))]
pub const PUBKEY_G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
#[cfg(any(test, feature = "test-utils"))]
pub const PUBKEY_2G: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
#[cfg(any(test, feature = "test-utils"))]
pub const PUBKEY_3G: &str = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
#[cfg(any(test, feature = "test-utils"))]
pub const PUBKEY_4G: &str = "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13";
#[cfg(any(test, feature = "test-utils"))]
pub const PUBKEY_5G: &str = "022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4";

#[cfg(any(test, feature = "test-utils"))]
pub fn make_test_address(index: usize) -> Address {
    let pubkey_hex = match index {
        1 => PUBKEY_G,
        2 => PUBKEY_2G,
        3 => PUBKEY_3G,
        4 => PUBKEY_4G,
        _ => panic!("index must be 1-4"),
    };
    let pubkey: bitcoin::CompressedPublicKey = pubkey_hex.parse().unwrap();
    Address::p2wpkh(&pubkey, bitcoin::Network::Regtest)
}

/// A coinbase-shaped transaction for a well known test miner, distinct for
/// each `index`. Tests use it as a stand-in bitcoin coinbase where its
/// contents do not matter.
#[cfg(any(test, feature = "test-utils"))]
pub fn test_coinbase_transaction(index: usize) -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint::null(),
            script_sig: bitcoin::script::Builder::new()
                .push_slice([index as u8; 32])
                .into_script(),
            sequence: bitcoin::Sequence::MAX,
            witness: bitcoin::Witness::new(),
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_int_btc(1),
            script_pubkey: make_test_address(index).script_pubkey(),
        }],
    }
}

/// Setup returns both chain handle and tempdir (tempdir must stay alive)
///
/// Optionally starts the writer background task. Some tests that use
/// single threaded tokio runtime for timeout testing don't want to
/// start the bg task
#[cfg(any(test, feature = "test-utils"))]
pub async fn setup_test_chain_store_handle(start_writer: bool) -> (ChainStoreHandle, TempDir) {
    let temp_dir = tempdir().unwrap();
    let store = Arc::new(Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx, write_rx) = write_channel();

    // Spawn store writer
    let store_writer = StoreWriter::new(store.clone(), write_rx);
    if start_writer {
        tokio::task::spawn_blocking(move || store_writer.run());
    }

    let store_handle = StoreHandle::new(store, write_tx);
    let chain_handle = ChainStoreHandle::new(store_handle, bitcoin::Network::Signet);
    (chain_handle, temp_dir)
}

#[cfg(any(test, feature = "test-utils"))]
pub fn genesis_for_tests() -> ShareBlock {
    TestShareBlockBuilder::new().build()
}

/// Store a block, organise its header, mark it BlockValid and run
/// confirmation, as a node does once a block passes validation.
#[cfg(any(test, feature = "test-utils"))]
pub async fn confirm_test_block(chain_store_handle: &ChainStoreHandle, block: &ShareBlock) {
    chain_store_handle
        .add_share_block(block.clone())
        .await
        .unwrap();
    chain_store_handle
        .organise_header(block.header.clone())
        .await
        .unwrap();
    chain_store_handle
        .mark_block_valid(block.block_hash())
        .await
        .unwrap();
    chain_store_handle.organise_block().await.unwrap();
}

/// Set up `genesis_for_tests` and confirm a linear chain of `length` blocks
/// above it.
///
/// The block at height `h` carries a one-node coinbase merkle branch of byte
/// `h`, so every block's stored branch is distinct and non-empty. Returns the
/// blocks indexed by height, genesis at 0.
#[cfg(any(test, feature = "test-utils"))]
pub async fn build_confirmed_test_chain(
    chain_store_handle: &ChainStoreHandle,
    length: usize,
) -> Vec<ShareBlock> {
    let genesis = genesis_for_tests();
    chain_store_handle
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();
    let mut blocks = Vec::with_capacity(length + 1);
    blocks.push(genesis);
    for height in 1..=length {
        let mut block = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[height - 1].block_hash().to_string())
            .time(1_700_000_000 + height as u32)
            .build();
        block.template_merkle_branches = vec![TxMerkleNode::from_byte_array([height as u8; 32])];
        confirm_test_block(chain_store_handle, &block).await;
        blocks.push(block);
    }
    blocks
}

/// Install a linear candidate chain, with bodies only for the heights
/// selected by the actual missing-data scan. Stop at the first full tier.
#[cfg(all(feature = "sim", feature = "test-utils"))]
pub async fn cold_sync_test_chain(chain: &ChainStoreHandle, tip: u32) -> Vec<ShareBlock> {
    let genesis = genesis_for_tests();
    chain.init_or_setup_genesis(genesis.clone()).await.unwrap();
    let mut blocks = Vec::with_capacity(tip as usize + 1);
    blocks.push(genesis);
    for height in 1..=tip {
        let block = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[height as usize - 1].block_hash().to_string())
            .time(1_700_000_000 + height)
            .build();
        chain.organise_header(block.header.clone()).await.unwrap();
        blocks.push(block);
    }
    let requested = chain.get_candidate_blocks_missing_data(None).unwrap();
    for hash in requested {
        let height = chain
            .get_block_metadata(&hash)
            .unwrap()
            .expected_height
            .unwrap();
        chain
            .add_share_block(blocks[height as usize].clone())
            .await
            .unwrap();
        if !is_within_payout_depth(height, tip) {
            chain.mark_assumed_valid(hash).await.unwrap();
        }
    }
    chain.organise_block().await.unwrap();
    blocks
}

/// Build a linked, timestamp-ordered header fixture without writing bodies.
#[cfg(test)]
pub fn linked_test_headers(parent: &ShareHeader, count: usize) -> Vec<ShareHeader> {
    let mut headers = Vec::with_capacity(count);
    let mut previous = parent.block_hash();
    for offset in 1..=count {
        let mut header = parent.clone();
        header.prev_share_blockhash = previous;
        header.time = parent.time + offset as u32;
        previous = header.block_hash();
        headers.push(header);
    }
    headers
}

/// Build a share header with a specific miner pubkey and work level.
#[cfg(any(test, feature = "test-utils"))]
pub fn build_test_header(
    prev_hash: &str,
    miner_pubkey: &str,
    work: u32,
) -> crate::shares::share_block::ShareHeader {
    TestShareBlockBuilder::new()
        .prev_share_blockhash(prev_hash.to_string())
        .miner_pubkey(miner_pubkey)
        .work(work)
        .build()
        .header
}

/// Build a share header that references uncles.
#[cfg(any(test, feature = "test-utils"))]
pub fn build_test_header_with_uncles(
    prev_hash: &str,
    miner_pubkey: &str,
    work: u32,
    uncles: Vec<BlockHash>,
) -> crate::shares::share_block::ShareHeader {
    TestShareBlockBuilder::new()
        .prev_share_blockhash(prev_hash.to_string())
        .miner_pubkey(miner_pubkey)
        .work(work)
        .uncles(uncles)
        .build()
        .header
}

/// Parse a bitcoin address string into a checked Address for tests.
#[cfg(any(test, feature = "test-utils"))]
pub fn parse_address_from_string(address_str: &str) -> bitcoin::Address {
    address_str
        .parse::<bitcoin::Address<_>>()
        .unwrap()
        .assume_checked()
}

#[cfg(any(test, feature = "test-utils"))]
pub const TEST_ANCHOR_TIME: u32 = 1_700_000_000;

/// On-schedule tip time for height 1: anchor_time + ideal_block_time * (height_delta + 1) = anchor_time + 20
#[cfg(any(test, feature = "test-utils"))]
pub const TEST_TIP_TIME: u32 = TEST_ANCHOR_TIME + 20;

/// Realistic coinbase timestamp for tests: Jan 1 2020 00:00:00 UTC in nanoseconds
#[cfg(any(test, feature = "test-utils"))]
pub const TEST_COINBASE_NSECS: u64 = 1_577_836_800_000_000_000;

/// Build a PoolDifficulty anchored on-schedule so that
/// calculate_target(TEST_TIP_TIME, 1) returns the anchor target (0x1b4188f5).
#[cfg(any(test, feature = "test-utils"))]
pub fn on_schedule_pool_difficulty() -> PoolDifficulty {
    PoolDifficulty::new(
        CompactTarget::from_consensus(0x1b4188f5),
        TEST_ANCHOR_TIME,
        0,
    )
}

/// Set up mock expectations on a MockChainStoreHandle and MockPoolDifficulty
/// for validate_with_pool_difficulty.
///
/// Configures get_share_header and get_block_metadata on the chain
/// store to return a genesis parent at height 0, and calculate_target
/// on the pool difficulty (called with parent_height=0) to return the
/// given target_bits.
#[cfg(test)]
pub fn setup_pool_difficulty_mocks(
    chain_store_handle: &mut MockChainStoreHandle,
    pool_difficulty: &mut MockPoolDifficulty,
    parent_hash: BlockHash,
    target_bits: u32,
) {
    chain_store_handle
        .expect_get_share_header()
        .with(mockall::predicate::eq(parent_hash))
        .returning(move |_| Ok(genesis_for_tests().header));

    chain_store_handle
        .expect_get_block_metadata()
        .with(mockall::predicate::eq(parent_hash))
        .returning(|_| {
            Ok(BlockMetadata {
                expected_height: Some(0),
                chain_work: bitcoin::Work::from_hex("0x00").unwrap(),
                status: Status::BlockValid,
                chain: ChainMembership::Confirmed,
            })
        });

    pool_difficulty
        .expect_calculate_target_clamped()
        .returning(move |_, _| CompactTarget::from_consensus(target_bits));
}

#[cfg(test)]
use crate::shares::share_block::MAX_POOL_TARGET;

/// Set up mock expectations on a MockChainStoreHandle for
/// validate_header_chain in handle_share_headers.
///
/// Configures get_genesis_header, get_share_header, and get_block_metadata
/// to return genesis-like data at height 0 with zero chain work. This allows
/// single-header batches with bits = MAX_POOL_TARGET to pass ASERT validation.
#[cfg(test)]
pub fn setup_header_chain_validation_mocks(chain_store_handle: &mut MockChainStoreHandle) {
    let mut genesis_header = genesis_for_tests().header;
    genesis_header.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

    let genesis_for_genesis = genesis_header.clone();
    chain_store_handle
        .expect_get_genesis_header()
        .returning(move || Ok(genesis_for_genesis.clone()));

    let genesis_for_parent = genesis_header.clone();
    chain_store_handle
        .expect_get_share_header()
        .returning(move |_| Ok(genesis_for_parent.clone()));

    chain_store_handle
        .expect_get_block_metadata()
        .returning(|_| {
            Ok(BlockMetadata {
                expected_height: Some(0),
                chain_work: bitcoin::Work::from_hex("0x00").unwrap(),
                status: Status::BlockValid,
                chain: ChainMembership::Confirmed,
            })
        });

    chain_store_handle
        .expect_get_block_metadata_batch()
        .returning(|hashes| {
            Ok(hashes
                .iter()
                .map(|hash| {
                    (
                        *hash,
                        BlockMetadata {
                            expected_height: Some(0),
                            chain_work: bitcoin::Work::from_hex("0x00").unwrap(),
                            status: Status::BlockValid,
                            chain: ChainMembership::Confirmed,
                        },
                    )
                })
                .collect())
        });
}

#[cfg(test)]
pub fn create_test_commitment() -> ShareCommitment {
    let pubkey = "020202020202020202020202020202020202020202020202020202020202020202"
        .parse::<CompressedPublicKey>()
        .unwrap();
    let btcaddress = Address::p2wpkh(&pubkey, bitcoin::Network::Signet);
    ShareCommitment {
        prev_share_blockhash: BlockHash::from_str(
            "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb4",
        )
        .unwrap(),
        uncles: vec![],
        miner_bitcoin_address: btcaddress,
        payee_root: payee_root(&[]),
        // Use signet-easy target so test bitcoin headers can meet pool difficulty.
        // In production, calculate_target_clamped ensures pool target is never
        // harder than bitcoin difficulty.
        bits: CompactTarget::from_consensus(0x1e0377ae),
        time: 1700000000,
        donation_address: None,
        donation: None,
        fee_address: None,
        fee: None,
        hub_ledger_root: [0; 32],
    }
}

/// A share a miner submitted to a stratum pool, captured with its job: the
/// fixtures under `p2poolv2_tests/test_data/validation/stratum/`.
#[cfg(test)]
pub struct CapturedShare {
    pub template: BlockTemplate,
    pub coinbase1: String,
    pub coinbase2: String,
    /// The extranonce1 the pool gave the miner's session.
    pub extranonce1: String,
    pub extranonce2: String,
    pub ntime: String,
    pub nonce: String,
    pub version_bits: Option<String>,
}

#[cfg(test)]
impl CapturedShare {
    /// The job the share was mined on, with the template's merkle branches.
    pub fn job(&self) -> JobDetails {
        JobDetails {
            blocktemplate: Arc::new(self.template.clone()),
            coinbase1: self.coinbase1.clone(),
            coinbase2: self.coinbase2.clone(),
            generation_timestamp: 0,
            share_commitment: None,
            payees: Vec::new(),
            coinbase_nsecs: 0,
            template_merkle_branches: build_merkle_branches_for_template(&self.template)
                .into_iter()
                .map(TxMerkleNode::from_raw_hash)
                .collect(),
        }
    }

    pub fn submission(&self) -> Submission<'_> {
        Submission {
            extranonce2: &self.extranonce2,
            ntime: &self.ntime,
            nonce: &self.nonce,
            version_bits: self.version_bits.as_deref(),
        }
    }
}

/// Load a captured share from its directory: `template.json`, the job's
/// `notify.json`, the miner's `submit.json` and the `authorize_response.json`
/// that gave the session its extranonce1.
#[cfg(test)]
pub fn load_captured_share(path: &str) -> CapturedShare {
    let read_json = |name: &str| -> serde_json::Value {
        let file = std::fs::File::open(format!("{path}/{name}")).unwrap();
        serde_json::from_reader(file).unwrap()
    };
    let text = |value: &serde_json::Value| value.as_str().unwrap().to_string();
    let template_file = std::fs::File::open(format!("{path}/template.json")).unwrap();
    let template: BlockTemplate = serde_json::from_reader(template_file).unwrap();
    let notify = read_json("notify.json");
    let submit = read_json("submit.json");
    let authorize_response = read_json("authorize_response.json");
    CapturedShare {
        template,
        coinbase1: text(&notify["params"][2]),
        coinbase2: text(&notify["params"][3]),
        extranonce1: text(&authorize_response["result"][1]),
        extranonce2: text(&submit["params"][2]),
        ntime: text(&submit["params"][3]),
        nonce: text(&submit["params"][4]),
        version_bits: submit["params"].get(5).map(text),
    }
}

#[cfg(test)]
pub fn build_block_from_work_components(path: &str, nsecs: u64) -> ShareBlock {
    let captured = load_captured_share(path);
    let template = captured.template;

    let miner_bitcoin_address = make_test_address(1);

    // Build template (non-coinbase) bitcoin transactions
    let template_transactions: Vec<bitcoin::Transaction> = template
        .transactions
        .iter()
        .map(bitcoin::Transaction::from)
        .collect();

    // Build the share commitment and compute its hash
    let share_commitment = ShareCommitment {
        prev_share_blockhash: BlockHash::all_zeros(),
        uncles: vec![],
        miner_bitcoin_address: miner_bitcoin_address.clone(),
        payee_root: payee_root(&[]),
        bits: CompactTarget::from_consensus(0x1b4188f5),
        time: 1700000000u32,
        donation_address: None,
        donation: None,
        fee_address: None,
        fee: None,
        hub_ledger_root: [0; 32],
    };
    let commitment_hash = share_commitment.hash();

    // Build bitcoin coinbase with the commitment hash embedded in scriptSig
    let bitcoin_coinbase = build_bitcoin_coinbase_transaction(
        bitcoin::transaction::Version::TWO,
        &[OutputPair {
            address: miner_bitcoin_address.clone(),
            amount: bitcoin::Amount::from_sat(template.coinbasevalue),
        }],
        template.height as i64,
        PushBytesBuf::from(&[0u8]),
        template
            .default_witness_commitment
            .as_deref()
            .and_then(|hex_str| WitnessCommitment::from_hex(hex_str).ok())
            .as_ref(),
        b"P2Poolv2",
        Some(commitment_hash),
        nsecs,
        Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
    )
    .expect("Failed to build bitcoin coinbase for test");
    let coinbase_proof = CoinbaseProof::from_coinbase(&bitcoin_coinbase, payee_root(&[]))
        .expect("Failed to build coinbase proof for test");

    let mut bitcoin_transactions = Vec::with_capacity(template_transactions.len() + 1);
    bitcoin_transactions.push(bitcoin_coinbase.clone());
    bitcoin_transactions.extend(template_transactions);

    let merkle_root = bitcoin::merkle_tree::calculate_root(
        bitcoin_transactions.iter().map(|tx| tx.compute_txid()),
    )
    .unwrap()
    .into();

    let bitcoin_header = Header {
        version: bitcoin::block::Version::from_consensus(template.version),
        prev_blockhash: BlockHash::from_str(&template.previousblockhash).unwrap(),
        merkle_root,
        time: u32::from_str_radix(&captured.ntime, 16).unwrap(),
        bits: CompactTarget::from_unprefixed_hex(&template.bits).unwrap(),
        nonce: u32::from_str_radix(&captured.nonce, 16).unwrap(),
    };

    let share_header = ShareHeader {
        prev_share_blockhash: BlockHash::all_zeros(),
        uncles: vec![],
        miner_bitcoin_address,
        bitcoin_header,
        time: 1700000000u32,
        bits: CompactTarget::from_consensus(0x1b4188f5),
        donation_address: None,
        donation: None,
        fee_address: None,
        fee: None,
        hub_ledger_root: [0; 32],
        bitcoin_height: template.height as u64,
        coinbase_proof,
    };

    let template_merkle_branches = build_merkle_branches_for_template(&template)
        .into_iter()
        .map(TxMerkleNode::from_raw_hash)
        .collect();

    ShareBlock {
        header: share_header,
        template_merkle_branches,
        bitcoin_coinbase,
        payees: Vec::new(),
    }
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, Default)]
pub struct TestShareBlockBuilder {
    bitcoin_block: Option<Block>,
    prev_share_blockhash: Option<String>,
    uncles: Vec<BlockHash>,
    miner_pubkey: Option<String>,
    work: Option<u32>,
    nonce: Option<u32>,
    bits: Option<CompactTarget>,
    time: Option<u32>,
    payees: Vec<Payee>,
}

#[cfg(any(test, feature = "test-utils"))]
impl TestShareBlockBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bitcoin_header(mut self, bitcoin_block: Block) -> Self {
        self.bitcoin_block = Some(bitcoin_block);
        self
    }

    pub fn prev_share_blockhash(mut self, prev_share_blockhash: String) -> Self {
        self.prev_share_blockhash = Some(prev_share_blockhash);
        self
    }

    pub fn uncles(mut self, uncles: Vec<BlockHash>) -> Self {
        self.uncles = uncles;
        self
    }

    pub fn miner_pubkey(mut self, pubkey_hex: &str) -> Self {
        self.miner_pubkey = Some(pubkey_hex.to_string());
        self
    }

    pub fn nonce(mut self, nonce: u32) -> Self {
        self.nonce = Some(nonce);
        self
    }

    pub fn work(mut self, work: u32) -> Self {
        self.work = Some(work);
        self
    }

    pub fn bits(mut self, bits: CompactTarget) -> Self {
        self.bits = Some(bits);
        self
    }

    pub fn time(mut self, time: u32) -> Self {
        self.time = Some(time);
        self
    }

    /// Carry `payees` in the body and commit their root, in the commitment
    /// and the coinbase proof, so the proof verifies. The list is not
    /// checked, so tests of the list rules can build any list.
    pub fn payees(mut self, payees: Vec<Payee>) -> Self {
        self.payees = payees;
        self
    }

    pub fn with_easy_target(self) -> Self {
        let easy_target = bitcoin::CompactTarget::from_consensus(0x2100ffff);
        self.bits(easy_target)
    }

    pub fn build(self) -> ShareBlock {
        let default_pubkey_hex =
            "020202020202020202020202020202020202020202020202020202020202020202";
        let pubkey_hex = self.miner_pubkey.as_deref().unwrap_or(default_pubkey_hex);
        let pubkey = CompressedPublicKey::from_str(pubkey_hex).unwrap();
        let btcaddress = Address::p2wpkh(&pubkey, bitcoin::Network::Signet);

        test_share_block(
            self.bitcoin_block,
            self.prev_share_blockhash
                .unwrap_or(BlockHash::all_zeros().to_string())
                .as_str(),
            self.uncles,
            &btcaddress,
            self.payees,
            self.work,
            self.nonce,
            self.bits,
            self.time,
        )
    }
}

/// Load share headers test data from the JSON fixture file.
#[cfg(test)]
pub fn load_share_headers_test_data() -> serde_json::Value {
    let json_string =
        std::fs::read_to_string("../p2poolv2_tests/test_data/validation/share_headers.json")
            .expect("Failed to read share_headers.json");
    serde_json::from_str(&json_string).unwrap()
}

/// Wrap headers in a `ShareHeaderBatch` where every header has an empty
/// coinbase merkle branch: the branch of a block template holding only the
/// coinbase, as every `TestShareBlockBuilder` block is.
#[cfg(test)]
pub fn share_header_batch_with_empty_branches(
    headers: Vec<ShareHeader>,
) -> crate::node::messages::ShareHeaderBatch {
    crate::node::messages::ShareHeaderBatch::from_headers_with_branches(
        headers
            .into_iter()
            .map(|header| (header, Vec::new()))
            .collect(),
    )
}

/// Build a ShareBlock from a header with an empty body.
#[cfg(test)]
pub fn empty_share_block_from_header(header: ShareHeader) -> ShareBlock {
    ShareBlock {
        header,
        template_merkle_branches: vec![],
        bitcoin_coinbase: empty_bitcoin_coinbase(),
        payees: Vec::new(),
    }
}

/// Build a ShareBlock with valid PoW from the fixture "valid_header".
#[cfg(test)]
pub fn valid_share_block_from_fixture() -> ShareBlock {
    let test_data = load_share_headers_test_data();
    let header: ShareHeader = serde_json::from_value(test_data["valid_header"].clone()).unwrap();
    ShareBlock {
        header,
        template_merkle_branches: vec![],
        bitcoin_coinbase: empty_bitcoin_coinbase(),
        payees: Vec::new(),
    }
}

#[cfg(test)]
pub fn multiplied_compact_target_as_work(bits: u32, multiplier: u32) -> bitcoin::Work {
    bitcoin::Target::from_compact(CompactTarget::from_consensus(bits * multiplier)).to_work()
}

#[cfg(any(test, feature = "test-utils"))]
#[allow(clippy::too_many_arguments)] // wiring constructor: each parameter is a distinct collaborator, a params struct would only move the list
fn test_share_block(
    bitcoin_block: Option<Block>,
    prev_share_blockhash: &str,
    uncles: Vec<BlockHash>,
    btcaddress: &Address,
    payees: Vec<Payee>,
    work: Option<u32>,
    nonce: Option<u32>,
    bits: Option<CompactTarget>,
    time: Option<u32>,
) -> ShareBlock {
    let share_bits = bits.unwrap_or(CompactTarget::from_consensus(
        0x01e0377ae * work.unwrap_or(1),
    ));
    let share_time = time.unwrap_or(1700000000u32);
    let prev_blockhash = BlockHash::from_str(prev_share_blockhash).unwrap();
    let committed_root = payee_root(&payees);

    let (bitcoin_header, coinbase_proof, bitcoin_coinbase) = match bitcoin_block {
        // A caller-supplied bitcoin block has no share commitment in its
        // coinbase, so there is nothing for a proof to show.
        Some(block) => {
            let bitcoin_coinbase = block
                .txdata
                .first()
                .cloned()
                .unwrap_or_else(empty_bitcoin_coinbase);
            (block.header, CoinbaseProof::default(), bitcoin_coinbase)
        }
        None => {
            // Build a commitment matching the share header fields: they are
            // digested, so a builder that hardcoded any of them would produce
            // blocks that fail validate_bitcoin_coinbase for a reason
            // unrelated to the test.
            let commitment = ShareCommitment {
                prev_share_blockhash: prev_blockhash,
                uncles: uncles.clone(),
                miner_bitcoin_address: btcaddress.clone(),
                payee_root: committed_root,
                bits: share_bits,
                time: share_time,
                donation_address: None,
                donation: None,
                fee_address: None,
                fee: None,
                hub_ledger_root: [0; 32],
            };

            let bitcoin_coinbase = build_bitcoin_coinbase_transaction(
                bitcoin::transaction::Version::TWO,
                &[OutputPair {
                    address: btcaddress.clone(),
                    amount: bitcoin::Amount::from_sat(5_000_000_000),
                }],
                1,
                PushBytesBuf::from(&[0u8]),
                None,
                b"P2Poolv2",
                Some(commitment.hash()),
                TEST_COINBASE_NSECS,
                None,
            )
            .expect("Failed to build bitcoin coinbase for test");
            let coinbase_proof = CoinbaseProof::from_coinbase(&bitcoin_coinbase, committed_root)
                .expect("Failed to build coinbase proof for test");

            let template_merkle_root = bitcoin::merkle_tree::calculate_root(
                [bitcoin_coinbase.clone()]
                    .iter()
                    .map(|tx| tx.compute_txid()),
            )
            .unwrap()
            .into();

            (
                Header {
                    version: bitcoin::block::Version::TWO,
                    prev_blockhash: BlockHash::all_zeros(),
                    merkle_root: template_merkle_root,
                    time: 0x01e0377ae,
                    bits: share_bits,
                    nonce: nonce.unwrap_or(0xe9695791),
                },
                coinbase_proof,
                bitcoin_coinbase,
            )
        }
    };

    let header = ShareHeader {
        prev_share_blockhash: prev_blockhash,
        uncles,
        miner_bitcoin_address: btcaddress.clone(),
        bitcoin_header,
        time: share_time,
        bits: share_bits,
        donation_address: None,
        donation: None,
        fee_address: None,
        fee: None,
        hub_ledger_root: [0; 32],
        bitcoin_height: 1,
        coinbase_proof,
    };

    ShareBlock {
        header,
        template_merkle_branches: vec![],
        bitcoin_coinbase,
        payees,
    }
}

/// Builder for creating test ShareHeader instances
#[cfg(test)]
#[derive(Default)]
pub struct TestShareHeaderBuilder {
    prev_share_blockhash: Option<BlockHash>,
    uncles: Vec<BlockHash>,
    btcaddress: Option<Address>,
}

#[cfg(test)]
impl TestShareHeaderBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prev_share_blockhash(mut self, prev_share_blockhash: BlockHash) -> Self {
        self.prev_share_blockhash = Some(prev_share_blockhash);
        self
    }

    pub fn uncles(mut self, uncles: Vec<BlockHash>) -> Self {
        self.uncles = uncles;
        self
    }

    pub fn add_uncle(mut self, uncle: BlockHash) -> Self {
        self.uncles.push(uncle);
        self
    }

    pub fn btcaddress(mut self, btcaddress: Address) -> Self {
        self.btcaddress = Some(btcaddress);
        self
    }

    pub fn build(self) -> ShareHeader {
        let default_address = make_test_address(1);

        let default_merkle_root = {
            let tx = test_coinbase_transaction(1);
            bitcoin::merkle_tree::calculate_root(std::iter::once(tx.compute_txid()))
                .unwrap()
                .into()
        };

        ShareHeader {
            prev_share_blockhash: self.prev_share_blockhash.unwrap_or(BlockHash::all_zeros()),
            uncles: self.uncles,
            miner_bitcoin_address: self.btcaddress.unwrap_or(default_address),
            bitcoin_header: Header {
                version: bitcoin::block::Version::TWO,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: default_merkle_root,
                time: 1700000000u32,
                bits: CompactTarget::from_consensus(0x1b4188f5),
                nonce: 0,
            },
            time: 1700000000u32,
            bits: CompactTarget::from_consensus(0x1b4188f5),
            donation_address: None,
            donation: None,
            fee_address: None,
            fee: None,
            hub_ledger_root: [0; 32],
            bitcoin_height: 1,
            coinbase_proof: CoinbaseProof::default(),
        }
    }
}

/// Store `count` valid off-chain sibling blocks descending from `parent`
/// starting at `nonce_start`, returning their blockhashes.
#[cfg(test)]
pub fn populate_store_siblings(
    store: &Store,
    parent: BlockHash,
    count: u32,
    nonce_start: u32,
) -> Vec<BlockHash> {
    let mut hashes = Vec::with_capacity(count as usize);
    for offset in 0..count {
        let sibling = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent.to_string())
            .nonce(nonce_start + offset)
            .build();
        store.store_with_valid_metadata(&sibling);
        hashes.push(sibling.block_hash());
    }
    hashes
}
