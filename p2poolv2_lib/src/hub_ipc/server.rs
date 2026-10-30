// SPDX-FileCopyrightText: 2026 HashBridge contributors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The node side of the hub link: one task per connected hub.

use super::{IpcError, Msg, ROOT_TAG, read_frame, write_frame};
use crate::address::Address as P2PoolAddress;
use crate::shares::coinbase_proof::CoinbaseProof;
use crate::stratum::emission::{Emission, EmissionSender};
#[cfg(not(feature = "sim"))]
use crate::stratum::message_handlers::submit::{build_full_block, submit_block};
use crate::stratum::messages::SimpleRequest;
use crate::stratum::session::EXTRANONCE2_SIZE;
use crate::stratum::work::difficulty::validate::validate_bitcoin_difficulty;
use crate::stratum::work::prepared_notify::{PreparedNotifyParams, build_notify_with_signature};
use crate::stratum::work::tracker::{JobId, JobTracker};
use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, BlockHash};
use bitcoindrpc::BitcoindRpcClient;
use std::borrow::Cow;
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tracing::{debug, info, warn};

/// How long a new connection has to send `Hello`.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// What every hub connection shares.
#[derive(Clone)]
pub struct HubIpcContext {
    pub token: String,
    pub network: bitcoin::Network,
    pub genesis: BlockHash,
    pub version_mask: i32,
    /// The share chain owner of every share mined through a hub
    /// (`[stratum] miner_address`).
    pub miner_address: Option<P2PoolAddress>,
    pub tracker: Arc<JobTracker>,
    pub template_rx: watch::Receiver<Option<Arc<PreparedNotifyParams>>>,
    pub emissions_tx: EmissionSender,
    #[cfg_attr(feature = "sim", allow(dead_code))]
    pub bitcoindrpc_client: BitcoindRpcClient,
}

/// Accept hubs on `listen`: `tcp://host:port`, or `unix:///path` on unix.
pub async fn serve(listen: &str, ctx: HubIpcContext) -> std::io::Result<()> {
    if let Some(address) = listen.strip_prefix("tcp://") {
        let listener = tokio::net::TcpListener::bind(address).await?;
        info!("Hub IPC listening on {listen}");
        loop {
            let (stream, peer) = listener.accept().await?;
            let _ = stream.set_nodelay(true);
            let ctx = ctx.clone();
            tokio::spawn(async move {
                run_connection(stream, &peer.to_string(), ctx).await;
            });
        }
    }
    #[cfg(unix)]
    if let Some(path) = listen.strip_prefix("unix://") {
        let _ = std::fs::remove_file(path);
        let listener = tokio::net::UnixListener::bind(path)?;
        info!("Hub IPC listening on {listen}");
        loop {
            let (stream, _) = listener.accept().await?;
            let ctx = ctx.clone();
            tokio::spawn(async move {
                run_connection(stream, "unix socket", ctx).await;
            });
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("hub_ipc.listen must start with tcp:// or unix://, got {listen}"),
    ))
}

async fn run_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    peer: &str,
    ctx: HubIpcContext,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    match connection(&mut reader, &mut writer, ctx).await {
        Ok(()) => info!("Hub at {peer} disconnected"),
        Err(error) => {
            warn!("Hub at {peer}: {error}");
            let _ = write_frame(
                &mut writer,
                0,
                Msg::Error {
                    message: error.to_string(),
                },
            )
            .await;
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum LinkError {
    #[error(transparent)]
    Ipc(#[from] IpcError),
    #[error("{0}")]
    Refused(String),
}

/// The hub's state on this connection.
struct HubSession {
    payout: Address,
    miner_address: P2PoolAddress,
    extranonce1_hex: String,
    /// The snapshot sequence and the pool signature `"HBR1" || root`.
    root: Option<(u32, Vec<u8>)>,
}

async fn connection<R, W>(
    reader: &mut R,
    writer: &mut W,
    ctx: HubIpcContext,
) -> Result<(), LinkError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let hello = tokio::time::timeout(HELLO_TIMEOUT, read_frame(reader))
        .await
        .map_err(|_| LinkError::Refused("no Hello in time".into()))??;
    let Some(hello) = hello else {
        return Ok(());
    };
    let Msg::Hello {
        token,
        payout_address,
        agent,
    } = hello.msg
    else {
        return Err(LinkError::Refused("the first message must be Hello".into()));
    };
    if !constant_time_eq(token.as_bytes(), ctx.token.as_bytes()) {
        return Err(LinkError::Refused("bad token".into()));
    }
    let payout = payout_address
        .parse::<Address<NetworkUnchecked>>()
        .ok()
        .and_then(|address| address.require_network(ctx.network).ok())
        .ok_or_else(|| {
            LinkError::Refused(format!(
                "payout address {payout_address} is not a {} address",
                ctx.network
            ))
        })?;
    let miner_address = ctx.miner_address.ok_or_else(|| {
        LinkError::Refused("this node has no [stratum] miner_address to own hub shares".into())
    })?;

    let extranonce1 = RandomState::new().hash_one(&payout_address) as u32;
    let mut session = HubSession {
        payout,
        miner_address,
        extranonce1_hex: hex::encode(extranonce1.to_le_bytes()),
        root: None,
    };
    info!("Hub {agent} connected, paying {payout_address}");
    write_frame(
        writer,
        hello.id,
        Msg::Welcome {
            extranonce1: session.extranonce1_hex.clone(),
            extranonce2_size: EXTRANONCE2_SIZE as u8,
            version_mask: ctx.version_mask as u32,
            network: ctx.network.to_core_arg().to_string(),
            genesis: ctx.genesis.to_string(),
        },
    )
    .await?;

    let mut template_rx = ctx.template_rx.clone();
    template_rx.mark_unchanged();
    loop {
        tokio::select! {
            frame = read_frame(reader) => {
                let Some(envelope) = frame? else { return Ok(()) };
                match envelope.msg {
                    Msg::SetRoot { snapshot_seq, root } => {
                        let root = hex::decode(&root)
                            .ok()
                            .filter(|bytes| bytes.len() == 32)
                            .ok_or_else(|| LinkError::Refused("root must be 32 bytes of hex".into()))?;
                        let mut signature = ROOT_TAG.to_vec();
                        signature.extend_from_slice(&root);
                        debug!("Hub root for snapshot {snapshot_seq}: {}", hex::encode(&root[..4]));
                        session.root = Some((snapshot_seq, signature));
                        send_work(writer, &ctx, &session, envelope.id).await?;
                    }
                    Msg::Submit { job_id, extranonce2, ntime, nonce, version } => {
                        let result = submit(&ctx, &session, job_id, extranonce2, ntime, nonce, version).await;
                        write_frame(writer, envelope.id, result).await?;
                    }
                    other => {
                        return Err(LinkError::Refused(format!("unexpected message from a hub: {other:?}")));
                    }
                }
            }
            changed = template_rx.changed() => {
                if changed.is_err() {
                    return Err(LinkError::Refused("the node is shutting down".into()));
                }
                send_work(writer, &ctx, &session, 0).await?;
            }
        }
    }
}

/// Build and send a job for the hub, if it has named a root and a template
/// exists. A job without the hub's root is never sent.
async fn send_work<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ctx: &HubIpcContext,
    session: &HubSession,
    id: u64,
) -> Result<(), LinkError> {
    let Some((snapshot_seq, signature)) = &session.root else {
        return Ok(());
    };
    let Some(prepared) = ctx.template_rx.borrow().clone() else {
        return Ok(());
    };
    // The root goes in the share header (ADR-006 4.1) and, until the hub's
    // auditor reads it there, in the coinbase scriptSig too.
    let root: [u8; 32] = signature[ROOT_TAG.len()..]
        .try_into()
        .expect("SetRoot checked the root is 32 bytes");
    let notify = build_notify_with_signature(
        &prepared,
        Some(&session.payout),
        Some(&session.miner_address),
        Some(signature),
        Some(&root),
        &ctx.tracker,
    )
    .map_err(|error| LinkError::Refused(format!("building work: {}", error.message)))?;
    let work = work_from_notify(&notify, prepared.bits().to_consensus(), *snapshot_seq)?;
    // build_notify_with_signature falls back to the configured signature when
    // the lengths differ. Such a job would not commit the hub's root.
    if let Msg::Work { coinb2, .. } = &work
        && !coinb2.contains(&hex::encode(signature))
    {
        return Err(LinkError::Refused(format!(
            "[stratum] pool_signature must be {} bytes to carry a hub root",
            signature.len()
        )));
    }
    write_frame(writer, id, work).await?;
    Ok(())
}

/// Turn a `mining.notify` the stratum pipeline built into `Work`.
fn work_from_notify(notify: &str, share_bits: u32, snapshot_seq: u32) -> Result<Msg, LinkError> {
    let bad = || LinkError::Refused(format!("unexpected notify from the pipeline: {notify}"));
    let value: serde_json::Value = serde_json::from_str(notify).map_err(|_| bad())?;
    let params = value["params"].as_array().ok_or_else(bad)?;
    let text = |index: usize| -> Result<String, LinkError> {
        params
            .get(index)
            .and_then(|field| field.as_str())
            .map(str::to_string)
            .ok_or_else(bad)
    };
    let merkle_branch = params
        .get(4)
        .and_then(|field| field.as_array())
        .ok_or_else(bad)?
        .iter()
        .map(|hash| hash.as_str().map(str::to_string).ok_or_else(bad))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Msg::Work {
        job_id: text(0)?,
        prevhash: text(1)?,
        coinb1: text(2)?,
        coinb2: text(3)?,
        merkle_branch,
        version: text(5)?,
        nbits: text(6)?,
        ntime: text(7)?,
        clean: params
            .get(8)
            .and_then(|field| field.as_bool())
            .unwrap_or(false),
        share_bits,
        snapshot_seq,
    })
}

/// Check a hub's share and, as a stratum submit would, send a found block to
/// bitcoind and a share meeting the pool target to the share chain.
#[allow(clippy::too_many_arguments)] // one parameter per submit field
async fn submit(
    ctx: &HubIpcContext,
    session: &HubSession,
    job_id: String,
    extranonce2: String,
    ntime: String,
    nonce: String,
    version: String,
) -> Msg {
    let refuse = |reason: &str| Msg::SubmitResult {
        job_id: job_id.clone(),
        hash: String::new(),
        share: false,
        block: false,
        reason: Some(reason.to_string()),
    };
    let Ok(id) = u64::from_str_radix(&job_id, 16) else {
        return refuse("job_id is not hex");
    };
    let Some(job) = ctx.tracker.get_job(JobId(id)) else {
        return refuse("job not found");
    };
    let request = SimpleRequest {
        id: None,
        method: Cow::Borrowed("mining.submit"),
        params: Cow::Owned(vec![
            Some(session.payout.to_string()),
            Some(job_id.clone()),
            Some(extranonce2),
            Some(ntime),
            Some(nonce),
            Some(version),
        ]),
    };
    let validation = match validate_bitcoin_difficulty(
        &job,
        &request,
        &session.extranonce1_hex,
        ctx.version_mask,
    ) {
        Ok(validation) => validation,
        Err(error) => return refuse(&error.to_string()),
    };
    let hash = validation.header.block_hash();
    if !ctx.tracker.add_share(JobId(id), hash) {
        return refuse("duplicate share");
    }

    #[cfg(not(feature = "sim"))]
    if validation.meets_bitcoin_difficulty {
        let block = build_full_block(
            validation.header,
            validation.coinbase.clone(),
            &job.blocktemplate,
        );
        submit_block(&block, &ctx.bitcoindrpc_client).await;
    }

    let mut reason = None;
    let mut share = false;
    match &job.share_commitment {
        Some(commitment) if bitcoin::Target::from_compact(commitment.bits).is_met_by(hash) => {
            match CoinbaseProof::from_coinbase(&validation.coinbase, commitment.share_witness_root)
            {
                Ok(coinbase_proof) => {
                    let emission = Emission {
                        header: validation.header,
                        blocktemplate: job.blocktemplate.clone(),
                        share_commitment: commitment.clone(),
                        template_merkle_branches: job.template_merkle_branches.clone(),
                        bitcoin_coinbase: validation.coinbase.clone(),
                        coinbase_proof,
                    };
                    if ctx.emissions_tx.send(emission).await.is_ok() {
                        share = true;
                    } else {
                        reason = Some("the share chain is not accepting shares".to_string());
                    }
                }
                Err(error) => reason = Some(format!("coinbase proof: {error}")),
            }
        }
        Some(_) => reason = Some("below the share chain target".to_string()),
        None => reason = Some("job carries no share commitment".to_string()),
    }
    Msg::SubmitResult {
        job_id,
        hash: hash.to_string(),
        share,
        block: validation.meets_bitcoin_difficulty,
        reason,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_is_read_from_a_notify() {
        let notify = r#"{"id":null,"method":"mining.notify","params":["00000000000000ab","prev","c1","c2",["b1","b2"],"20000000","1d00ffff","6720a1b0",true]}"#;
        let work = work_from_notify(notify, 0x1b384bd7, 9).unwrap();
        assert_eq!(
            work,
            Msg::Work {
                job_id: "00000000000000ab".into(),
                prevhash: "prev".into(),
                coinb1: "c1".into(),
                coinb2: "c2".into(),
                merkle_branch: vec!["b1".into(), "b2".into()],
                version: "20000000".into(),
                nbits: "1d00ffff".into(),
                ntime: "6720a1b0".into(),
                clean: true,
                share_bits: 0x1b384bd7,
                snapshot_seq: 9,
            }
        );
        assert!(work_from_notify("{}", 0, 0).is_err());
    }

    #[test]
    fn tokens_compare_in_full() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret2"));
    }
}
