// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A share that meets the bitcoin target is a block: build it and send it to
//! bitcoind.

use crate::stratum::work::block_template::BlockTemplate;
use bitcoin::block::Header;
use bitcoin::blockdata::block::Block;
use bitcoindrpc::BitcoindRpcClient;
use tracing::{error, info};

/// Submit block to bitcoind with short retries so a transient RPC blip does not
/// drop a found Bitcoin block (B7).
pub async fn submit_block(block: &Block, bitcoindrpc_client: &BitcoindRpcClient) {
    let hash = block.header.block_hash();
    info!("Submitting block to bitcoind: {:?}", hash);
    let delays_ms = [100u64, 250, 500, 1000];
    for attempt in 0..=delays_ms.len() {
        match bitcoindrpc_client.submit_block(block).await {
            Ok(_) => {
                info!(
                    "Block {hash} submitted successfully (attempt {})",
                    attempt + 1
                );
                return;
            }
            Err(e) => {
                error!(
                    "Failed to submit block {hash} (attempt {}): {}",
                    attempt + 1,
                    e
                );
                if let Some(&delay) = delays_ms.get(attempt) {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
            }
        }
    }
    error!("ALERT: all submitblock attempts failed for found block {hash}");
}

/// Build full block from header, coinbase and blocktemplate
/// Only called for the rare case of finding a bitcoin block (real auto-submit
/// in non-sim builds; the sim statistical block-find under `sim`).
pub(crate) fn build_full_block(
    header: Header,
    coinbase: bitcoin::Transaction,
    blocktemplate: &BlockTemplate,
) -> Block {
    let mut all_transactions = Vec::with_capacity(blocktemplate.transactions.len() + 1);
    all_transactions.push(coinbase);
    all_transactions.extend(blocktemplate.decode_transactions());

    Block {
        header,
        txdata: all_transactions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stratum::work::difficulty::validate::validate_bitcoin_difficulty;
    use crate::test_utils::load_captured_share;
    use bitcoindrpc::test_utils::{mock_submit_block_with_any_body, setup_mock_bitcoin_rpc};
    use p2poolv2_config::DEFAULT_VERSION_MASK;

    /// A captured share that met the bitcoin target makes a block whose
    /// merkle root commits its coinbase, and the block goes to bitcoind as a
    /// `submitblock`.
    #[tokio::test]
    async fn a_share_meeting_the_bitcoin_target_is_submitted_as_a_block() {
        let captured = load_captured_share("../p2poolv2_tests/test_data/validation/stratum/b/");
        let job = captured.job();
        let validation = validate_bitcoin_difficulty(
            &job,
            &captured.submission(),
            &captured.extranonce1,
            DEFAULT_VERSION_MASK,
        )
        .unwrap();
        assert!(validation.meets_bitcoin_difficulty);

        let block = build_full_block(validation.header, validation.coinbase, &job.blocktemplate);
        assert!(block.check_merkle_root());
        assert_eq!(block.txdata.len(), job.blocktemplate.transactions.len() + 1);

        let (mock_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        mock_submit_block_with_any_body(&mock_server).await;
        let client = BitcoindRpcClient::new(
            &bitcoinrpc_config.url,
            &bitcoinrpc_config.username,
            &bitcoinrpc_config.password,
        )
        .unwrap();
        submit_block(&block, &client).await;

        let requests = mock_server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["method"], "submitblock");
        assert_eq!(
            body["params"][0],
            bitcoin::consensus::encode::serialize_hex(&block)
        );
    }
}
