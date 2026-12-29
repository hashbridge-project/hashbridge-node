// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A share that meets the bitcoin target is a block: build it and send it to
//! bitcoind.

use crate::stratum::work::block_template::BlockTemplate;
use bitcoin::block::Header;
use bitcoin::blockdata::block::Block;
use bitcoin::consensus::{deserialize, serialize};
use bitcoindrpc::{BitcoindRpcClient, BitcoindRpcError};
use futures::stream::{FuturesUnordered, StreamExt};
use std::collections::HashSet;
use std::fs::File as LockFile;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::fs::{self, File};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep};
use tracing::{error, info};

const PARENT_RETRY_AGE: Duration = Duration::from_secs(6 * 60 * 60);

/// Blocks outlive their IPC link. A full queue must not drop a block.
#[derive(Clone)]
pub struct BlockSender(mpsc::Sender<Block>);

impl BlockSender {
    pub fn channel() -> (Self, mpsc::Receiver<Block>) {
        let (sender, receiver) = mpsc::channel(8);
        (Self(sender), receiver)
    }

    pub fn offer(&self, block: Block) {
        if let Err(error) = self.0.try_send(block) {
            let sender = self.0.clone();
            tokio::spawn(async move {
                if sender.send(error.into_inner()).await.is_err() {
                    error!("ALERT: block submitter stopped with a found block pending");
                }
            });
        }
    }
}

/// Publish a complete raw block atomically. A crash before rename leaves
/// only a temporary file, which the next exclusive startup scan removes.
async fn persist(path: &Path, block: &Block) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    let mut file = File::create(&temporary).await?;
    file.write_all(&serialize(block)).await?;
    file.sync_all().await?;
    drop(file);
    fs::rename(temporary, path).await?;
    #[cfg(unix)]
    File::open(
        path.parent()
            .ok_or_else(|| io::Error::other("missing spool directory"))?,
    )
    .await?
    .sync_all()
    .await?;
    Ok(())
}

/// Run one retry stream per hash. On a disk failure still try the live RPC.
/// Never delete an unanswered block, even if the last attempt fails.
async fn deliver(
    directory: PathBuf,
    block: Block,
    client: BitcoindRpcClient,
    replay_age: Option<Duration>,
) -> bitcoin::BlockHash {
    let hash = block.block_hash();
    let path = directory.join(format!("{hash}.blk"));
    let mut saved = replay_age.is_some();
    let deadline = Instant::now() + PARENT_RETRY_AGE.saturating_sub(replay_age.unwrap_or_default());
    let mut missing_parent = false;
    let mut delay = Duration::from_millis(100);
    let mut last_attempt = false;
    loop {
        let response = if saved {
            client.submit_block(&block).await
        } else {
            // A slow fsync must not delay announcing a newly found block.
            let (spooled, response) =
                tokio::join!(persist(&path, &block), client.submit_block(&block));
            match spooled {
                Ok(()) => saved = true,
                Err(error) => error!("ALERT: cannot spool block {hash}: {error}"),
            }
            response
        };
        match response {
            Ok(answer) => info!("Submitted block {hash}: {answer}"),
            Err(BitcoindRpcError::BlockRejected(reason)) => {
                error!("Rejected block {hash}: {reason}")
            }
            Err(error) => {
                error!("No verdict for block {hash}: {error}");
                // A restarting daemon can be behind the parent even when its
                // tip differs. Keep this mode across subsequent RPC failures.
                missing_parent |= matches!(error, BitcoindRpcError::ParentMissing);
                if missing_parent {
                    if Instant::now() + delay >= deadline {
                        error!("Retry window exhausted for block {hash}, retaining spool");
                        return hash;
                    }
                    sleep(delay).await;
                } else if last_attempt {
                    return hash;
                } else {
                    sleep(delay).await;
                    last_attempt = client
                        .best_block_hash()
                        .await
                        .is_ok_and(|tip| tip != block.header.prev_blockhash);
                }
                delay = (delay * 2).min(Duration::from_secs(10));
                continue;
            }
        }
        if saved && let Err(error) = fs::remove_file(&path).await {
            error!("Failed to retire block {hash}: {error}");
        }
        return hash;
    }
}

/// Hold exclusive ownership through startup, live writes and shutdown.
/// Never wait on another submitter or unlink the lock file on release.
async fn lock_spool(directory: &Path) -> io::Result<LockFile> {
    let lock = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join(".submitter.lock"))
        .await?
        .into_std()
        .await;
    lock.try_lock()?;
    Ok(lock)
}

/// Called only under the spool lock before any new persist can start.
/// Ignore unrelated files and symlinks. Keep corrupt blocks for inspection.
async fn read_startup_entry(entry: &fs::DirEntry) -> io::Result<Option<(Block, Duration)>> {
    let path = entry.path();
    if !entry.file_type().await?.is_file() {
        return Ok(None);
    }
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("tmp") => {
            if path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .is_some_and(|stem| stem.parse::<bitcoin::BlockHash>().is_ok())
            {
                fs::remove_file(path).await?;
            }
            Ok(None)
        }
        Some("blk") => {
            let block: Block = deserialize(&fs::read(&path).await?).map_err(io::Error::other)?;
            if entry.file_name() != format!("{}.blk", block.block_hash()).as_str() {
                return Err(io::Error::other("spool hash mismatch"));
            }
            // Treat a future mtime after a clock correction as a fresh block.
            let age = entry
                .metadata()
                .await?
                .modified()?
                .elapsed()
                .unwrap_or(Duration::ZERO);
            Ok(Some((block, age)))
        }
        _ => Ok(None),
    }
}

/// Finish scanning the exclusive spool before polling any deliveries.
/// Replay the spool and process new blocks concurrently so an unreachable
/// daemon cannot hold up persistence of a second block. Closing the input
/// drains outstanding submissions until the runner's shutdown deadline.
pub async fn run_submitter(
    directory: PathBuf,
    client: BitcoindRpcClient,
    mut receiver: mpsc::Receiver<Block>,
) -> io::Result<()> {
    fs::create_dir_all(&directory).await?;
    let _spool_lock = lock_spool(&directory).await?;
    #[cfg(unix)]
    if let Some(parent) = directory.parent() {
        File::open(parent).await?.sync_all().await?;
    }
    let mut files = fs::read_dir(&directory).await?;
    let mut active = HashSet::with_capacity(8);
    let mut pending = FuturesUnordered::new();
    loop {
        match files.next_entry().await {
            Ok(None) => break,
            Err(error) => error!("Skipping unreadable block spool entry: {error}"),
            Ok(Some(entry)) => match read_startup_entry(&entry).await {
                Ok(Some((block, age))) => {
                    active.insert(block.block_hash());
                    pending.push(deliver(directory.clone(), block, client.clone(), Some(age)));
                }
                Ok(None) => {}
                Err(error) => error!("Skipping spool entry {}: {error}", entry.path().display()),
            },
        }
    }
    let mut accepting = true;
    while accepting || !pending.is_empty() {
        tokio::select! {
            block = receiver.recv(), if accepting => match block {
                Some(block) if active.insert(block.block_hash()) =>
                    pending.push(deliver(directory.clone(), block, client.clone(), None)),
                Some(_) => {}
                None => accepting = false,
            },
            Some(hash) = pending.next(), if !pending.is_empty() => { active.remove(&hash); }
        }
    }
    Ok(())
}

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
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoindrpc::test_utils::{mock_submit_block_with_any_body, setup_mock_bitcoin_rpc};
    use p2poolv2_config::DEFAULT_VERSION_MASK;
    use wiremock::{Mock, Request, ResponseTemplate, matchers::body_partial_json};

    #[tokio::test]
    async fn tip_advance_allows_one_last_attempt_and_preserves_unanswered_block() {
        let directory = tempfile::tempdir().unwrap();
        let block = genesis_block(bitcoin::Network::Regtest);
        let path = directory.path().join(format!("{}.blk", block.block_hash()));
        let (server, config) = setup_mock_bitcoin_rpc().await;
        Mock::given(body_partial_json(
            serde_json::json!({"method": "submitblock"}),
        ))
        .respond_with(ResponseTemplate::new(503))
        .expect(2)
        .mount(&server)
        .await;
        Mock::given(body_partial_json(
            serde_json::json!({"method": "getbestblockhash"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "result": block.block_hash(), "error": null
        })))
        .expect(1)
        .mount(&server)
        .await;
        let client =
            BitcoindRpcClient::new(&config.url, &config.username, &config.password).unwrap();
        let (sender, receiver) = BlockSender::channel();
        sender.offer(block.clone());
        sender.offer(block.clone());
        drop(sender);
        tokio::time::timeout(
            Duration::from_secs(5),
            run_submitter(directory.path().to_owned(), client, receiver),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(fs::read(path).await.unwrap(), serialize(&block));
    }

    #[tokio::test]
    async fn missing_parent_keeps_spool_until_bitcoind_catches_up() {
        let directory = tempfile::tempdir().unwrap();
        let block = genesis_block(bitcoin::Network::Regtest);
        let path = directory.path().join(format!("{}.blk", block.block_hash()));
        persist(&path, &block).await.unwrap();
        let (server, config) = setup_mock_bitcoin_rpc().await;
        Mock::given(body_partial_json(
            serde_json::json!({"method": "submitblock"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "result": "prev-blk-not-found", "error": null
        })))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
        let pending = path.clone();
        Mock::given(body_partial_json(
            serde_json::json!({"method": "submitblock"}),
        ))
        .respond_with(move |_: &Request| {
            assert_eq!(std::fs::read(&pending).unwrap(), serialize(&block));
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": null, "error": null
            }))
        })
        .expect(1)
        .mount(&server)
        .await;
        let client =
            BitcoindRpcClient::new(&config.url, &config.username, &config.password).unwrap();
        let (sender, receiver) = BlockSender::channel();
        drop(sender);
        tokio::time::timeout(
            Duration::from_secs(5),
            run_submitter(directory.path().to_owned(), client, receiver),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn missing_parent_after_retry_window_retains_block_without_retry() {
        let directory = tempfile::tempdir().unwrap();
        let block = genesis_block(bitcoin::Network::Regtest);
        let path = directory.path().join(format!("{}.blk", block.block_hash()));
        persist(&path, &block).await.unwrap();
        let (server, config) = setup_mock_bitcoin_rpc().await;
        Mock::given(body_partial_json(
            serde_json::json!({"method": "submitblock"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "result": "prev-blk-not-found", "error": null
        })))
        .expect(1)
        .mount(&server)
        .await;
        let client =
            BitcoindRpcClient::new(&config.url, &config.username, &config.password).unwrap();
        deliver(
            directory.path().to_owned(),
            block,
            client,
            Some(PARENT_RETRY_AGE),
        )
        .await;
        assert!(path.exists());
    }

    #[tokio::test]
    async fn consensus_rejection_retires_spool_without_retry() {
        let directory = tempfile::tempdir().unwrap();
        let block = genesis_block(bitcoin::Network::Regtest);
        let path = directory.path().join(format!("{}.blk", block.block_hash()));
        let (server, config) = setup_mock_bitcoin_rpc().await;
        Mock::given(body_partial_json(
            serde_json::json!({"method": "submitblock"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "result": "bad-txnmrklroot", "error": null
        })))
        .expect(1)
        .mount(&server)
        .await;
        let client =
            BitcoindRpcClient::new(&config.url, &config.username, &config.password).unwrap();
        let (sender, receiver) = BlockSender::channel();
        sender.offer(block);
        drop(sender);
        tokio::time::timeout(
            Duration::from_secs(5),
            run_submitter(directory.path().to_owned(), client, receiver),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn second_submitter_cannot_remove_an_in_flight_temporary_block() {
        let directory = tempfile::tempdir().unwrap();
        let _owner = lock_spool(directory.path()).await.unwrap();
        let block = genesis_block(bitcoin::Network::Regtest);
        let temporary = directory.path().join(format!("{}.tmp", block.block_hash()));
        fs::write(&temporary, b"writing").await.unwrap();
        let (_server, config) = setup_mock_bitcoin_rpc().await;
        let client =
            BitcoindRpcClient::new(&config.url, &config.username, &config.password).unwrap();
        let (sender, receiver) = BlockSender::channel();
        drop(sender);
        let error = run_submitter(directory.path().to_owned(), client, receiver)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(fs::read(temporary).await.unwrap(), b"writing");
    }

    #[tokio::test]
    async fn restart_replays_and_retires_spooled_block() {
        let directory = tempfile::tempdir().unwrap();
        let block = genesis_block(bitcoin::Network::Regtest);
        let path = directory.path().join(format!("{}.blk", block.block_hash()));
        persist(&path, &block).await.unwrap();
        assert_eq!(fs::read(&path).await.unwrap(), serialize(&block));
        let (server, config) = setup_mock_bitcoin_rpc().await;
        let temporary = path.with_extension("tmp");
        fs::write(&temporary, b"incomplete").await.unwrap();
        let corrupt = directory.path().join("corrupt.blk");
        fs::write(&corrupt, b"incomplete").await.unwrap();
        mock_submit_block_with_any_body(&server).await;
        let client =
            BitcoindRpcClient::new(&config.url, &config.username, &config.password).unwrap();
        let (sender, receiver) = BlockSender::channel();
        drop(sender);
        run_submitter(directory.path().to_owned(), client, receiver)
            .await
            .unwrap();
        assert!(!path.exists());
        assert!(!temporary.exists());
        assert!(corrupt.exists());
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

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
