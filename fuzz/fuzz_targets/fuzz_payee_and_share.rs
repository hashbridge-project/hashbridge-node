#![no_main]

use bitcoin::Transaction;
use bitcoin::consensus::{Decodable, deserialize};
use libfuzzer_sys::fuzz_target;
use p2poolv2_lib::node::messages::{Message, RawMessage, ShareHeaderBatch};
use p2poolv2_lib::shares::coinbase_proof::CoinbaseProof;
use p2poolv2_lib::shares::payee::{check_payees, decode_payees, encode_payees, payee_root};
use p2poolv2_lib::shares::share_block::{ShareBlock, ShareHeader};
use p2poolv2_lib::stratum::work::coinbase::{
    extract_commitment_hash_from_coinbase, extract_outputs_from_coinbase2, split_coinbase,
};
use std::str;

fuzz_target!(|data: &[u8]| {
    let mut payee_cursor = data;
    if let Ok(payees) = decode_payees(&mut payee_cursor) {
        let _ = check_payees(&payees);
        let _ = payee_root(&payees);

        let mut encoded = Vec::with_capacity(data.len());
        encode_payees(&payees, &mut encoded).expect("writing payees to Vec cannot fail");
        let decoded =
            decode_payees(&mut encoded.as_slice()).expect("re-encoded payees must decode");
        assert_eq!(decoded, payees);
    }

    if let Ok(coinbase) = deserialize::<Transaction>(data) {
        let _ = split_coinbase(&coinbase);
        let _ = extract_commitment_hash_from_coinbase(&coinbase);
        let _ = CoinbaseProof::from_coinbase(&coinbase, payee_root(&[]));
    }

    if let Ok(coinbase2_hex) = str::from_utf8(data) {
        let _ = extract_outputs_from_coinbase2(coinbase2_hex, 36);
    }

    let mut raw_cursor = data;
    let _ = RawMessage::consensus_decode(&mut raw_cursor);

    let mut msg_cursor = data;
    let _ = Message::consensus_decode(&mut msg_cursor);

    let mut batch_cursor = data;
    let _ = ShareHeaderBatch::consensus_decode(&mut batch_cursor);

    let mut header_cursor = data;
    let _ = ShareHeader::consensus_decode(&mut header_cursor);

    let mut block_cursor = data;
    if let Ok(block) = ShareBlock::consensus_decode(&mut block_cursor) {
        let _ = check_payees(&block.payees);
        let _ = CoinbaseProof::verify(&block.header, &block.template_merkle_branches);
    }
});
