// SPDX-FileCopyrightText: 2026 HashBridge contributors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The node side of the hub link: one task per connected hub.

use super::{IpcError, IpcPayee, Msg, ROOT_TAG, read_limited, write_frame};
use crate::config::rules::{MAX_PAYEES, RULESET_VERSION};
use crate::shares::coinbase_proof::CoinbaseProof;
use crate::shares::payee::{Payee, PayeeLimits, check_payees};
use crate::stratum::emission::{Emission, EmissionSender, ShareOutcome};
use crate::stratum::work::block_submit::BlockSender;
#[cfg(not(feature = "sim"))]
use crate::stratum::work::block_submit::build_full_block;
use crate::stratum::work::coinbase::EXTRANONCE2_SIZE;
use crate::stratum::work::difficulty::validate::{Submission, validate_bitcoin_difficulty};
use crate::stratum::work::prepared_notify::{PreparedNotifyParams, build_notify_with_signature};
use crate::stratum::work::tracker::{JobId, JobTracker, ShareRecordError};
use crate::utils::time_provider::{SystemTimeProvider, TimeProvider};
use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, BlockHash, Network, ScriptBuf};
use dashmap::DashMap;
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use std::hash::{BuildHasher, RandomState};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::{Permit, error::TrySendError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{debug, info, warn};

/// How long a new connection has to send `Hello`.
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);

/// Bound every outbound IPC write so a wedged hub cannot deadlock the link.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Outbound frames buffered while the dedicated writer task drains the socket.
const WRITE_QUEUE_CAP: usize = 256;

/// How often a link holding work back looks at the share chain again, besides
/// on every template refresh.
const SYNC_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// How long a share sent to the share chain waits for its verdict before its
/// `SubmitResult` reports that the verdict is still pending.
const SHARE_VERDICT_TIMEOUT: Duration = Duration::from_secs(30);

/// The reason a share gets when the share chain gave no verdict in time.
const NO_VERDICT: &str = "pending: no answer from the share chain";
const MAX_HANDSHAKES: usize = 8;
const MAX_CONNECTIONS: usize = 32;
const HUB_FRAME_LIMIT: usize = 256 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_VERDICTS: usize = 256;
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(30);
/// Keep the same upper bound on outstanding sends across reconnect storms.
static DEFERRED_SENDS: Semaphore = Semaphore::const_new(MAX_CONNECTIONS * MAX_VERDICTS);

/// Job identity survives disconnects, but never a tracker restart.
#[derive(Default, Clone)]
pub struct HubJobs(Arc<DashMap<JobId, JobOwner>>);

struct JobOwner {
    payout: Address,
    extranonce1_hex: String,
}

/// What every hub connection shares.
#[derive(Clone)]
pub struct HubIpcContext {
    pub token: String,
    pub network: Network,
    pub genesis: BlockHash,
    pub version_mask: i32,
    pub tracker: Arc<JobTracker>,
    pub template_rx: watch::Receiver<Option<Arc<PreparedNotifyParams>>>,
    pub emissions_tx: EmissionSender,
    pub jobs: HubJobs,
    pub blocks: BlockSender,
    /// Holds work back until the share chain is current.
    pub chain_sync: ChainSyncGate,
    pub stalled: Arc<dyn Fn() -> bool + Send + Sync>,
    /// The median time past of a share chain parent, which the time of a
    /// share built on it must exceed.
    pub median_time_past: MedianTimePast,
}

/// The median time past of the share named, from its own time and its
/// ancestors' (`shares::validation::median_time_past`), or `None` when their
/// headers cannot be read.
pub type MedianTimePast = Arc<dyn Fn(&BlockHash) -> Option<u32> + Send + Sync>;

/// Whether hubs may have work yet (`[hub_ipc] wait_for_chain_sync`). Work on
/// a stale share chain tip would have every share it finds orphaned.
///
/// The gate opens the first time the share chain is current and stays open
/// for the life of the node, as the stratum server's wait did: a federation
/// whose tip ages because no shares were found must not then refuse the
/// work that would extend it.
#[derive(Clone)]
pub struct ChainSyncGate {
    open: Arc<AtomicBool>,
    is_current: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl ChainSyncGate {
    /// With `wait`, a gate that opens once `is_current` says the share chain
    /// is current. Without, a gate open from the start, which never asks.
    pub fn new(wait: bool, is_current: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        ChainSyncGate {
            open: Arc::new(AtomicBool::new(!wait)),
            is_current: Arc::new(is_current),
        }
    }

    /// Whether work may go out, looking at the share chain while the gate is
    /// shut.
    fn is_open(&self) -> bool {
        if self.open.load(Ordering::Acquire) {
            return true;
        }
        let current = (self.is_current)();
        if current {
            self.open.store(true, Ordering::Release);
        }
        current
    }
}

/// Accept hubs on `listen`: `tcp://host:port`, or `unix:///path` on unix.
pub async fn serve(listen: &str, ctx: HubIpcContext) -> std::io::Result<()> {
    let mut cleanup = tokio::time::interval(Duration::from_secs(60));
    let accepting = accept_connections(listen, &ctx);
    tokio::pin!(accepting);
    loop {
        tokio::select! {
            result = &mut accepting => return result,
            _ = cleanup.tick() => ctx.jobs.0.retain(|id, _| ctx.tracker.contains_job(*id)),
        }
    }
}

/// Each budget issues at most one warning per 30 seconds under load.
struct ConnectionBudget {
    slots: Arc<Semaphore>,
    started: Instant,
    next_warning: AtomicU64,
}

impl ConnectionBudget {
    fn new(limit: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(limit)),
            started: Instant::now(),
            next_warning: AtomicU64::new(0),
        }
    }

    fn acquire(&self, stage: &str) -> Option<OwnedSemaphorePermit> {
        let permit = self.slots.clone().try_acquire_owned().ok();
        if permit.is_none() {
            let now = self.started.elapsed().as_secs();
            if self
                .next_warning
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                    (now >= next).then_some(now + 30)
                })
                .is_ok()
            {
                warn!("Dropping hub connection at {stage} limit");
            }
        }
        permit
    }
}

struct ConnectionLimits {
    handshakes: ConnectionBudget,
    sessions: Arc<ConnectionBudget>,
}

impl ConnectionLimits {
    fn new() -> Self {
        Self {
            handshakes: ConnectionBudget::new(MAX_HANDSHAKES),
            sessions: Arc::new(ConnectionBudget::new(MAX_CONNECTIONS)),
        }
    }

    fn handshake(&self) -> Option<LinkSlot> {
        Some(LinkSlot {
            permit: self.handshakes.acquire("handshake")?,
            sessions: self.sessions.clone(),
        })
    }
}

/// Hold one slot through writer shutdown, switching budgets after Hello.
struct LinkSlot {
    permit: OwnedSemaphorePermit,
    sessions: Arc<ConnectionBudget>,
}

/// Own the links while already submitted shares finish independently.
async fn accept_connections(listen: &str, ctx: &HubIpcContext) -> std::io::Result<()> {
    let mut links = JoinSet::new();
    let limits = ConnectionLimits::new();
    if ctx.token.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "hub_ipc.token must not be empty",
        ));
    }
    if let Some(address) = listen.strip_prefix("tcp://") {
        let listener = tokio::net::TcpListener::bind(address).await?;
        info!("Hub IPC listening on {listen}");
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(conn) => conn,
                Err(err) => {
                    warn!("Hub IPC TCP accept error on {listen}: {err}; retrying");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            while links.try_join_next().is_some() {}
            if let Some(slot) = limits.handshake() {
                let ctx = ctx.clone();
                links.spawn(async move {
                    run_connection(stream, &peer.to_string(), ctx, slot).await;
                });
            }
        }
    }
    #[cfg(unix)]
    if let Some(path) = listen.strip_prefix("unix://") {
        let _ = std::fs::remove_file(path);
        let listener = tokio::net::UnixListener::bind(path)?;
        info!("Hub IPC listening on {listen}");
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(err) => {
                    warn!("Hub IPC unix accept error on {listen}: {err}; retrying");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };
            while links.try_join_next().is_some() {}
            if let Some(slot) = limits.handshake() {
                let ctx = ctx.clone();
                links.spawn(async move {
                    run_connection(stream, "unix socket", ctx, slot).await;
                });
            }
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("hub_ipc.listen must start with tcp:// or unix://, got {listen}"),
    ))
}

async fn run_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    peer: &str,
    ctx: HubIpcContext,
    mut slot: LinkSlot,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<(u64, Msg)>(WRITE_QUEUE_CAP);
    let (writer_err_tx, writer_err_rx) = oneshot::channel::<LinkError>();
    let writer_task = tokio::spawn(async move {
        while let Some((id, msg)) = out_rx.recv().await {
            if let Err(error) = write_frame_timed(&mut writer, id, msg).await {
                let _ = writer_err_tx.send(error);
                return;
            }
        }
    });
    match connection(&mut reader, &out_tx, writer_err_rx, ctx, &mut slot).await {
        Ok(()) => info!("Hub at {peer} disconnected"),
        Err(error) => {
            warn!("Hub at {peer}: {error}");
            let _ = out_tx.try_send((
                0,
                Msg::Error {
                    message: error.to_string(),
                },
            ));
        }
    }
    drop(out_tx);
    let abort = writer_task.abort_handle();
    if tokio::time::timeout(WRITE_TIMEOUT, writer_task)
        .await
        .is_err()
    {
        abort.abort();
    }
}

async fn write_frame_timed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    id: u64,
    msg: Msg,
) -> Result<(), LinkError> {
    tokio::time::timeout(WRITE_TIMEOUT, write_frame(writer, id, msg))
        .await
        .map_err(|_| LinkError::Refused("hub write timed out".into()))??;
    Ok(())
}

fn enqueue(
    out_tx: &tokio::sync::mpsc::Sender<(u64, Msg)>,
    id: u64,
    msg: Msg,
) -> Result<(), LinkError> {
    match out_tx.try_send((id, msg)) {
        Ok(()) => Ok(()),
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => Err(LinkError::Refused(format!(
            "hub send queue full ({WRITE_QUEUE_CAP} frames pending)"
        ))),
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            Err(LinkError::Refused("hub writer stopped".into()))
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
    agent: String,
    payout: Address,
    extranonce1_hex: String,
    /// What the hub's last `SetRoot` named, which every job commits.
    root: Option<HubRoot>,
    /// Only sessions holding old work need to disconnect on expiry.
    served_work: bool,
    /// Work is being held back until the share chain is current.
    waiting_for_sync: bool,
    /// Work is being held back until this instant, when the clock passes its
    /// parent's median time past: the share chain would refuse every share
    /// of a job built before then.
    held_until: Option<Instant>,
}

/// A checked `SetRoot`.
struct HubRoot {
    snapshot_seq: u32,
    /// The pool signature `"HBR1" || root`.
    signature: Vec<u8>,
    /// The snapshot's payee list, which keeps the list rules.
    payees: Vec<Payee>,
}

impl HubRoot {
    /// Only a completely validated update may replace the active snapshot.
    fn checked(
        snapshot_seq: u32,
        root: &str,
        payees: &[IpcPayee],
        limits: PayeeLimits,
    ) -> Result<Self, String> {
        let mut signature = Vec::with_capacity(ROOT_TAG.len() + 32);
        signature.extend_from_slice(ROOT_TAG);
        let root = hex::decode(root)
            .ok()
            .filter(|bytes| bytes.len() == 32)
            .ok_or("root must be 32 bytes of hex")?;
        signature.extend_from_slice(&root);
        let payees = payees_from_ipc(payees, limits)
            .map_err(|error| format!("invalid payee list: {error}"))?;
        Ok(Self {
            snapshot_seq,
            signature,
            payees,
        })
    }
}

async fn connection<R>(
    reader: &mut R,
    out_tx: &tokio::sync::mpsc::Sender<(u64, Msg)>,
    mut writer_err_rx: oneshot::Receiver<LinkError>,
    ctx: HubIpcContext,
    slot: &mut LinkSlot,
) -> Result<(), LinkError>
where
    R: AsyncRead + Unpin,
{
    let hello = tokio::time::timeout(HELLO_TIMEOUT, read_limited(reader, HUB_FRAME_LIMIT))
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
        tokio::time::sleep(Duration::from_secs(1)).await;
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

    let Some(permit) = slot.sessions.acquire("authenticated session") else {
        return Ok(());
    };
    slot.permit = permit;
    let extranonce1 = RandomState::new().hash_one(&payout_address) as u32;
    info!("Hub {agent} connected, paying {payout_address}");
    let mut session = HubSession {
        agent,
        payout,
        extranonce1_hex: hex::encode(extranonce1.to_le_bytes()),
        root: None,
        served_work: false,
        waiting_for_sync: false,
        held_until: None,
    };
    enqueue(
        out_tx,
        hello.id,
        Msg::Welcome {
            extranonce1: session.extranonce1_hex.clone(),
            extranonce2_size: EXTRANONCE2_SIZE as u8,
            version_mask: ctx.version_mask as u32,
            // Older hubs expect "bitcoin" instead of Core's "main".
            network: match ctx.network {
                Network::Bitcoin => "bitcoin",
                network => network.to_core_arg(),
            }
            .to_string(),
            genesis: ctx.genesis.to_string(),
            ruleset_version: Some(RULESET_VERSION as u32),
            max_payees: Some(MAX_PAYEES),
        },
    )?;

    // Frames come through a stream so that a read the select below drops,
    // when another branch is ready first, keeps what it has read: a bare
    // read_frame is not cancel safe.
    let mut frames = pin!(futures::stream::unfold(reader, |reader| async move {
        let frame = tokio::time::timeout(READ_TIMEOUT, read_limited(&mut *reader, HUB_FRAME_LIMIT))
            .await
            .map_err(|_| LinkError::Refused("hub read timeout".into()))
            .and_then(|result| result.map_err(LinkError::from));
        Some((frame, reader))
    }));
    // Submits whose shares wait for the share chain's verdict. Each is
    // answered when its verdict arrives, and the link serves the hub meanwhile.
    let mut verdicts = FuturesUnordered::new();
    let mut template_rx = ctx.template_rx.clone();
    template_rx.mark_unchanged();
    let mut sync_check = tokio::time::interval(SYNC_CHECK_INTERVAL);
    sync_check.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            err = &mut writer_err_rx => {
                match err {
                    Ok(error) => return Err(error),
                    Err(_) => return Err(LinkError::Refused("hub writer task ended".into())),
                }
            }
            frame = frames.next(), if verdicts.len() < MAX_VERDICTS => {
                let Some(envelope) = frame.transpose()?.flatten() else { return Ok(()) };
                match envelope.msg {
                    Msg::SetRoot { snapshot_seq, root, payees } => {
                        match HubRoot::checked(snapshot_seq, &root, &payees, PayeeLimits::for_network(ctx.network)) {
                            Ok(root) => {
                                session.root = Some(root);
                                send_work(out_tx, &ctx, &mut session, envelope.id)?;
                            }
                            Err(reason) => enqueue(out_tx, envelope.id, Msg::Error {
                                message: format!("root_refused: {reason}"),
                            })?,
                        }
                    }
                    Msg::Submit { job_id, extranonce2, ntime, nonce, version } => {
                        let (result, verdict) = submit(&ctx, &session, job_id, extranonce2, ntime, nonce, version);
                        match verdict {
                            Some(verdict) => verdicts.push(settle(envelope.id, result, verdict)),
                            None => enqueue(out_tx, envelope.id, result)?,
                        }
                    }
                    _ => {
                        return Err(LinkError::Refused("unexpected message from a hub".into()));
                    }
                }
            }
            Some(answer) = verdicts.next(), if !verdicts.is_empty() => {
                let (id, result) = answer?;
                enqueue(out_tx, id, result)?;
            }
            changed = template_rx.changed() => {
                if changed.is_err() {
                    return Err(LinkError::Refused("the node is shutting down".into()));
                }
                send_work(out_tx, &ctx, &mut session, 0)?;
            }
            _ = sync_check.tick() => {
                if (ctx.stalled)() {
                    enqueue(out_tx, 0, Msg::Error {
                        message: "unresolvable_heavier_fork".into(),
                    })?;
                    return Ok(());
                }
                if session.waiting_for_sync {
                    send_work(out_tx, &ctx, &mut session, 0)?;
                }
            }
            _ = tokio::time::sleep_until(session.held_until.unwrap_or_else(Instant::now)), if session.held_until.is_some() => {
                send_work(out_tx, &ctx, &mut session, 0)?;
            }
        }
    }
}

/// Build and send a job for the hub, if it has named a root, a template
/// exists and the share chain is current. A job without the hub's root is
/// never sent. Each attempt replaces the previous median-time deadline.
fn send_work(
    out_tx: &tokio::sync::mpsc::Sender<(u64, Msg)>,
    ctx: &HubIpcContext,
    session: &mut HubSession,
    id: u64,
) -> Result<(), LinkError> {
    session.held_until = None;
    if (ctx.stalled)() {
        // The sync tick will either disconnect the hub or retry after recovery.
        session.waiting_for_sync = true;
        return Ok(());
    }
    let Some(HubRoot {
        snapshot_seq,
        signature,
        payees,
    }) = &session.root
    else {
        return Ok(());
    };
    let Some(prepared) = ctx.template_rx.borrow().clone() else {
        if session.served_work {
            return Err(LinkError::Refused(
                "template expired: bitcoind unreachable".into(),
            ));
        }
        return Ok(());
    };
    if !ctx.chain_sync.is_open() {
        if !session.waiting_for_sync {
            info!(
                "Hub {}: the share chain is not current, holding work until it is",
                session.agent
            );
            session.waiting_for_sync = true;
        }
        return Ok(());
    }
    if session.waiting_for_sync {
        info!(
            "Hub {}: the share chain is current, sending work",
            session.agent
        );
        session.waiting_for_sync = false;
    }
    session.held_until = wait_for_median_time_past(ctx, &prepared).map(|wait| {
        debug!(
            "Hub {}: holding work {} ms, until the clock passes its parent's median time past",
            session.agent,
            wait.as_millis()
        );
        Instant::now() + wait
    });
    if session.held_until.is_some() {
        return Ok(());
    }
    // The root goes in the share header (ADR-006 4.1) and, until the hub's
    // auditor reads it there, in the coinbase scriptSig too.
    let root: [u8; 32] = signature[ROOT_TAG.len()..]
        .try_into()
        .expect("SetRoot checked the root is 32 bytes");
    let notify = build_notify_with_signature(
        &prepared,
        Some(&session.payout),
        Some(signature),
        Some(&root),
        payees,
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
    if let Msg::Work { job_id, .. } = &work {
        let id = u64::from_str_radix(job_id, 16)
            .map_err(|_| LinkError::Refused("invalid pipeline job id".into()))?;
        ctx.jobs.0.insert(
            JobId(id),
            JobOwner {
                payout: session.payout.clone(),
                extranonce1_hex: session.extranonce1_hex.clone(),
            },
        );
    }
    enqueue(out_tx, id, work)?;
    session.served_work = true;
    Ok(())
}

/// How long until the clock passes the median time past of `prepared`'s
/// parent, when a job built now would be stamped with a second not later
/// than it. Without the median, as when its headers cannot be read, work
/// goes out at once.
///
/// A job's share time is the second it was built in, and the node builds the
/// next job when the template or the confirmed tip changes. Once the parent
/// and enough of its ancestors carry the current second, as when shares come
/// several a second, a job built in that second has every share refused, and
/// no accepted share moves the tip to replace it.
fn wait_for_median_time_past(
    ctx: &HubIpcContext,
    prepared: &PreparedNotifyParams,
) -> Option<Duration> {
    let median = (ctx.median_time_past)(&prepared.prev_share_blockhash())?;
    let now = SystemTimeProvider.now().duration_since(UNIX_EPOCH).ok()?;
    Duration::from_secs(u64::from(median) + 1)
        .checked_sub(now)
        .filter(|wait| !wait.is_zero())
}

/// The payee list a `SetRoot` names, checked as a share's list is (TDR 05
/// section 1). Shares mined here skip the admission checks a peer's share
/// gets, so a list breaking a rule would otherwise reach the share chain in
/// every share of the hub's jobs, each of them invalid.
fn payees_from_ipc(payees: &[IpcPayee], limits: PayeeLimits) -> Result<Vec<Payee>, String> {
    if payees.len() > limits.max_payees {
        return Err(format!(
            "{} entries, more than {}",
            payees.len(),
            limits.max_payees
        ));
    }
    let payees = payees
        .iter()
        .map(|payee| {
            hex::decode(&payee.script)
                .map(|script| Payee {
                    script: ScriptBuf::from_bytes(script),
                    part: payee.part,
                })
                .map_err(|_| format!("script {} is not hex", payee.script))
        })
        .collect::<Result<Vec<_>, _>>()?;
    check_payees(&payees).map_err(|error| error.to_string())?;
    Ok(payees)
}

/// Turn a `mining.notify` the mining pipeline built into `Work`.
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

/// Check a hub's share, send a found block to bitcoind and a share meeting the
/// pool target to the share chain.
///
/// Reserve space before recording a share. Once recorded, its send can no
/// longer be cancelled by a dropped connection.
fn submit(
    ctx: &HubIpcContext,
    session: &HubSession,
    job_id: String,
    extranonce2: String,
    ntime: String,
    nonce: String,
    version: String,
) -> (Msg, Option<PendingShare>) {
    let refuse = |reason: &str| {
        let result = Msg::SubmitResult {
            job_id: job_id
                .chars()
                .take(32)
                .map(|character| {
                    if character.is_ascii_graphic() {
                        character
                    } else {
                        '?'
                    }
                })
                .collect(),
            hash: String::new(),
            share: false,
            block: false,
            reason: Some(reason.to_string()),
        };
        (result, None)
    };
    if job_id.len() > 32 {
        return refuse("job_id too long");
    }
    let Ok(id) = u64::from_str_radix(&job_id, 16) else {
        return refuse("job_id is not hex");
    };
    let Some(extranonce1) = ctx
        .jobs
        .0
        .get(&JobId(id))
        .filter(|entry| entry.payout == session.payout)
        .map(|entry| entry.extranonce1_hex.clone())
    else {
        return refuse("job not found");
    };
    let Some(job) = ctx.tracker.get_job(JobId(id)) else {
        return refuse("job not found");
    };
    let valid_hex =
        |text: &str, size| text.len() == size && text.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !valid_hex(&extranonce2, 2 * EXTRANONCE2_SIZE)
        || !valid_hex(&nonce, 8)
        || !valid_hex(&ntime, 8)
    {
        return refuse("invalid extranonce2, ntime or nonce");
    }
    let Ok(timestamp) = u32::from_str_radix(&ntime, 16) else {
        return refuse("invalid ntime");
    };
    let Ok(now) = SystemTimeProvider.now().duration_since(UNIX_EPOCH) else {
        return refuse("clock error");
    };
    if timestamp < job.blocktemplate.mintime || u64::from(timestamp) > now.as_secs() + 7200 {
        return refuse("ntime out of range");
    }
    let submission = Submission {
        extranonce2: &extranonce2,
        ntime: &ntime,
        nonce: &nonce,
        version_bits: Some(version.as_str()),
    };
    let validation =
        match validate_bitcoin_difficulty(&job, &submission, &extranonce1, ctx.version_mask) {
            Ok(validation) => validation,
            Err(error) => return refuse(&error.to_string()),
        };
    let hash = validation.header.block_hash();

    #[cfg(not(feature = "sim"))]
    if validation.meets_bitcoin_difficulty {
        let block = build_full_block(
            validation.header,
            validation.coinbase.clone(),
            &job.blocktemplate,
        );
        ctx.blocks.offer(block);
    }

    let meets_share = job
        .share_commitment
        .as_ref()
        .is_some_and(|commitment| bitcoin::Target::from_compact(commitment.bits).is_met_by(hash));
    let mut reason = None;
    let mut verdict = None;
    match &job.share_commitment {
        Some(commitment) if meets_share => {
            match CoinbaseProof::from_coinbase(&validation.coinbase, commitment.payee_root) {
                Ok(coinbase_proof) => {
                    let (outcome, outcome_rx) = oneshot::channel();
                    let emission = Emission {
                        header: validation.header,
                        blocktemplate: job.blocktemplate.clone(),
                        share_commitment: commitment.clone(),
                        template_merkle_branches: job.template_merkle_branches.clone(),
                        bitcoin_coinbase: validation.coinbase.clone(),
                        coinbase_proof,
                        payees: job.payees.clone(),
                        outcome: Some(outcome),
                    };
                    match admit(ctx, JobId(id), hash, emission) {
                        Ok(admission) => {
                            verdict = Some(PendingShare {
                                admission,
                                outcome_rx,
                            })
                        }
                        Err(error) => reason = Some(record_error(error)),
                    }
                }
                Err(error) => reason = Some(format!("coinbase proof: {error}")),
            }
        }
        Some(_) => reason = Some("below the share chain target".to_string()),
        None => reason = Some("job carries no share commitment".to_string()),
    }
    // A block below the share target was already offered to the block submitter.
    if !meets_share
        && validation.meets_bitcoin_difficulty
        && let Err(error) = ctx.tracker.record_share(JobId(id), hash)
    {
        reason = Some(record_error(error));
    }
    let result = Msg::SubmitResult {
        job_id,
        hash: hash.to_string(),
        share: false,
        block: validation.meets_bitcoin_difficulty,
        reason,
    };
    (result, verdict)
}

fn record_error(error: ShareRecordError) -> String {
    match error {
        ShareRecordError::Duplicate => "duplicate share",
        ShareRecordError::Expired => "job not found",
    }
    .into()
}

struct PendingShare {
    admission: Admission,
    outcome_rx: oneshot::Receiver<ShareOutcome>,
}

enum Admission {
    Sent,
    Deferred(JoinHandle<Result<ShareOutcome, LinkError>>),
    Unavailable,
}

fn unavailable() -> LinkError {
    LinkError::Refused("share emission queue unavailable".into())
}

/// No await or fallible send can separate duplicate detection and publication.
fn publish(
    permit: Permit<'_, Emission>,
    tracker: &JobTracker,
    id: JobId,
    hash: BlockHash,
    emission: Emission,
) -> Result<(), ShareRecordError> {
    tracker.record_share(id, hash)?;
    permit.send(emission);
    Ok(())
}

/// Spawn only on backpressure. Dropping the join handle on EOF detaches
/// this bounded send. Failed reservations never enter the duplicate set.
fn admit(
    ctx: &HubIpcContext,
    id: JobId,
    hash: BlockHash,
    emission: Emission,
) -> Result<Admission, ShareRecordError> {
    match ctx.emissions_tx.try_reserve() {
        Ok(permit) => {
            publish(permit, &ctx.tracker, id, hash, emission)?;
            Ok(Admission::Sent)
        }
        Err(TrySendError::Closed(_)) => Ok(Admission::Unavailable),
        Err(TrySendError::Full(_)) => {
            let Ok(slot) = DEFERRED_SENDS.try_acquire() else {
                return Ok(Admission::Unavailable);
            };
            let deadline = Instant::now() + ADMISSION_TIMEOUT;
            let sender = ctx.emissions_tx.clone();
            let tracker = ctx.tracker.clone();
            Ok(Admission::Deferred(tokio::spawn(async move {
                let _slot = slot;
                let permit = tokio::time::timeout_at(deadline, sender.reserve())
                    .await
                    .map_err(|_| unavailable())?
                    .map_err(|_| unavailable())?;
                Ok(publish(permit, &tracker, id, hash, emission).map_err(record_error))
            })))
        }
    }
}

/// Never acknowledge a failed reservation. The hub must retain the submit
/// for replay. Only an admitted share can have a pending verdict.
async fn settle(id: u64, mut result: Msg, pending: PendingShare) -> Result<(u64, Msg), LinkError> {
    let admission = match pending.admission {
        Admission::Sent => Ok(()),
        Admission::Deferred(task) => task.await.map_err(|_| unavailable())??,
        Admission::Unavailable => return Err(unavailable()),
    };
    let outcome = match admission {
        Err(reason) => Err(reason),
        Ok(()) => match tokio::time::timeout(SHARE_VERDICT_TIMEOUT, pending.outcome_rx).await {
            Ok(Ok(verdict)) => verdict,
            _ => Err(NO_VERDICT.into()),
        },
    };
    if let Msg::SubmitResult { share, reason, .. } = &mut result {
        *share = outcome.is_ok();
        *reason = outcome.err();
    }
    Ok((id, result))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounting::OutputPair;
    use crate::hub_ipc::{Envelope, read_frame};
    use crate::pool_difficulty::MockPoolDifficulty;
    use crate::shares::chain::chain_store_handle::MockChainStoreHandle;
    use crate::shares::handle_stratum_share::handle_stratum_share;
    use crate::shares::payee::{MAX_PAYEES, payee_root};
    use crate::shares::validation::{DefaultShareValidator, ShareValidator};
    use crate::stratum::emission::EmissionReceiver;
    use crate::stratum::work::block_template::BlockTemplate;
    use crate::stratum::work::prepared_notify::PreparedNotifyParamsBuilder;
    use crate::stratum::work::tracker::JobDetails;
    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, CompactTarget};
    use tokio::io::{AsyncWriteExt, DuplexStream};
    use tokio::sync::mpsc;

    const TOKEN: &str = "secret";
    const PAYOUT_ADDRESS: &str = "tb1qm33t2l8lxf0wwrezecsmze6f8545e0spjze50k";
    const VERSION_MASK: i32 = 0x1fffe000;
    /// The hash of the test template's share chain parent.
    const PARENT: [u8; 32] = [7; 32];

    /// The hub's end of a link to a node serving one template. The test
    /// stands in for the share chain: it takes the node's emissions and
    /// answers them with verdicts.
    struct TestHub {
        context: HubIpcContext,
        stream: DuplexStream,
        emissions_rx: EmissionReceiver,
        tracker: Arc<JobTracker>,
        _template_tx: watch::Sender<Option<Arc<PreparedNotifyParams>>>,
        extranonce1: String,
        next_id: u64,
    }

    impl TestHub {
        /// Connect to a node whose share chain is current and say Hello.
        async fn connect() -> Self {
            Self::connect_with(ChainSyncGate::new(true, || true), Arc::new(|_| None)).await
        }

        /// Connect to a node whose hub link waits on `chain_sync`, reading
        /// its template's parent's median time past from `median_time_past`,
        /// and say Hello.
        async fn connect_with(chain_sync: ChainSyncGate, median_time_past: MedianTimePast) -> Self {
            let mut template: BlockTemplate = serde_json::from_str(include_str!(
                "../../../p2poolv2_tests/test_data/gbt/regtest/ckpool/one-txn/gbt.json"
            ))
            .unwrap();
            // Every other hash meets the share target and none the bitcoin
            // one, so no test share is a block for bitcoind.
            template.bits = "1d00ffff".into();
            let payout = PAYOUT_ADDRESS
                .parse::<Address<NetworkUnchecked>>()
                .unwrap()
                .assume_checked();
            let outputs = vec![OutputPair {
                address: payout,
                amount: Amount::from_sat(template.coinbasevalue),
            }];
            // As long as "HBR1" || root, which takes its place.
            let pool_signature = [b'x'; 36];
            let prepared = PreparedNotifyParamsBuilder::new(
                Arc::new(template),
                outputs,
                &pool_signature,
                false,
            )
            .bits(CompactTarget::from_consensus(0x207fffff))
            .prev_share_blockhash(BlockHash::from_byte_array(PARENT))
            .build()
            .unwrap();
            let (template_tx, template_rx) = watch::channel(Some(Arc::new(prepared)));
            let (emissions_tx, emissions_rx) = mpsc::channel(8);
            let tracker = Arc::new(JobTracker::new());
            let ctx = HubIpcContext {
                stalled: Arc::new(|| false),
                token: TOKEN.into(),
                network: Network::Signet,
                genesis: BlockHash::all_zeros(),
                version_mask: VERSION_MASK,
                tracker: Arc::clone(&tracker),
                template_rx,
                emissions_tx,
                jobs: HubJobs::default(),
                blocks: BlockSender::channel().0,
                chain_sync,
                median_time_past,
            };
            let (stream, node_end) = tokio::io::duplex(1 << 16);
            tokio::spawn(run_connection(
                node_end,
                "test hub",
                ctx.clone(),
                ConnectionLimits::new().handshake().unwrap(),
            ));

            let mut hub = TestHub {
                context: ctx,
                stream,
                emissions_rx,
                tracker,
                _template_tx: template_tx,
                extranonce1: String::new(),
                next_id: 0,
            };
            hub.send(Msg::Hello {
                token: TOKEN.into(),
                payout_address: PAYOUT_ADDRESS.into(),
                agent: "test".into(),
            })
            .await;
            let Msg::Welcome {
                extranonce1,
                ruleset_version: Some(rules),
                max_payees: Some(limit),
                ..
            } = hub.recv().await.msg
            else {
                panic!("no Welcome");
            };
            assert_eq!(rules, RULESET_VERSION as u32);
            assert_eq!(limit, MAX_PAYEES);
            hub.extranonce1 = extranonce1;
            hub
        }

        /// Send `msg`, returning its envelope id.
        async fn send(&mut self, msg: Msg) -> u64 {
            let id = self.next_id;
            self.next_id += 1;
            write_frame(&mut self.stream, id, msg).await.unwrap();
            id
        }

        async fn recv(&mut self) -> Envelope {
            read_frame(&mut self.stream)
                .await
                .unwrap()
                .expect("the node closed the link")
        }

        /// Name a root with `payees` and take the work the node answers with.
        async fn set_root(&mut self, payees: Vec<IpcPayee>) -> Msg {
            let id = self
                .send(Msg::SetRoot {
                    snapshot_seq: 7,
                    root: "11".repeat(32),
                    payees,
                })
                .await;
            let reply = self.recv().await;
            assert_eq!(reply.id, id);
            reply.msg
        }

        fn job(&self, work: &Msg) -> JobDetails {
            let Msg::Work { job_id, .. } = work else {
                panic!("not Work: {work:?}");
            };
            let id = u64::from_str_radix(job_id, 16).unwrap();
            self.tracker.get_job(JobId(id)).unwrap()
        }

        /// A `Submit` for `work` and `extranonce2` whose hash meets the share
        /// target.
        fn mine(&self, work: &Msg, extranonce2: u64) -> Msg {
            let Msg::Work { job_id, ntime, .. } = work else {
                panic!("not Work: {work:?}");
            };
            let job = self.job(work);
            let share_target =
                bitcoin::Target::from_compact(job.share_commitment.as_ref().unwrap().bits);
            let extranonce2 = format!("{extranonce2:0width$x}", width = 2 * EXTRANONCE2_SIZE);
            let version = "00000000".to_string();
            let nonce = (0u32..)
                .map(|nonce| format!("{nonce:08x}"))
                .find(|nonce| {
                    let submission = Submission {
                        extranonce2: &extranonce2,
                        ntime,
                        nonce,
                        version_bits: Some(version.as_str()),
                    };
                    let validation = validate_bitcoin_difficulty(
                        &job,
                        &submission,
                        &self.extranonce1,
                        VERSION_MASK,
                    )
                    .unwrap();
                    share_target.is_met_by(validation.header.block_hash())
                })
                .unwrap();
            Msg::Submit {
                job_id: job_id.clone(),
                extranonce2,
                ntime: ntime.clone(),
                nonce,
                version,
            }
        }

        /// Send a `Submit` and take the emission the node sends the share
        /// chain for it.
        async fn submit(&mut self, submit: Msg) -> (u64, Emission) {
            let id = self.send(submit).await;
            let emission = self.emissions_rx.recv().await.expect("an emission");
            (id, emission)
        }

        /// `share` and `reason` of the next frame, the `SubmitResult` for `id`.
        async fn result(&mut self, id: u64) -> (bool, Option<String>) {
            let reply = self.recv().await;
            assert_eq!(reply.id, id);
            let Msg::SubmitResult {
                share,
                block,
                reason,
                ..
            } = reply.msg
            else {
                panic!("not a SubmitResult: {:?}", reply.msg);
            };
            assert!(!block);
            (share, reason)
        }

        /// True when the node sends nothing for `wait`.
        async fn quiet_for(&mut self, wait: Duration) -> bool {
            tokio::time::timeout(wait, read_frame(&mut self.stream))
                .await
                .is_err()
        }
    }

    /// The list of the shared vectors: a P2WPKH and a P2TR payee.
    fn sample_payees() -> Vec<IpcPayee> {
        vec![
            IpcPayee {
                script: format!("0014{}", "44".repeat(20)),
                part: 0x4000_0000,
            },
            IpcPayee {
                script: format!("5120{}", "55".repeat(32)),
                part: 7,
            },
        ]
    }

    /// A SetRoot's payee list is committed by the work that answers it, and
    /// a share mined on that work carries the list in a body peers accept.
    #[tokio::test]
    async fn set_root_payees_are_committed_and_carried_by_shares() {
        let mut hub = TestHub::connect().await;
        let payees: Vec<Payee> = sample_payees()
            .iter()
            .map(|payee| Payee {
                script: ScriptBuf::from_hex(&payee.script).unwrap(),
                part: payee.part,
            })
            .collect();

        let work = hub.set_root(sample_payees()).await;
        let job = hub.job(&work);
        assert_eq!(
            job.share_commitment.as_ref().unwrap().payee_root,
            payee_root(&payees)
        );
        assert_eq!(job.payees, payees);

        let submit = hub.mine(&work, 0);
        let (_, mut emission) = hub.submit(submit).await;
        let _verdict = emission.outcome.take();
        let mut store = MockChainStoreHandle::default();
        store
            .expect_add_share_block_and_organise_header()
            .returning(|_| Ok(None));
        let share_block = handle_stratum_share(emission, &store).await.unwrap();
        assert_eq!(share_block.payees, payees);
        DefaultShareValidator::new(MockPoolDifficulty::default())
            .validate_body_matches_header(&share_block)
            .unwrap();
    }

    #[tokio::test]
    async fn below_target_hash_is_not_recorded_as_duplicate() {
        let mut hub = TestHub::connect().await;
        let work = hub.set_root(Vec::new()).await;
        let submission = hub.mine(&work, 0);
        let mut job = hub.job(&work);
        job.share_commitment.as_mut().unwrap().bits = CompactTarget::from_consensus(0);
        Arc::make_mut(&mut job.blocktemplate).bits = "00000000".into();
        hub.tracker.insert_job(
            job.blocktemplate,
            job.coinbase1,
            job.coinbase2,
            job.share_commitment,
            job.payees,
            job.coinbase_nsecs,
            job.template_merkle_branches,
            hub.tracker.get_latest_job_id(),
        );
        let first = hub.send(submission.clone()).await;
        let second = hub.send(submission).await;
        assert_eq!(
            hub.result(first).await,
            (false, Some("below the share chain target".into()))
        );
        assert_eq!(
            hub.result(second).await,
            (false, Some("below the share chain target".into()))
        );
    }

    #[tokio::test]
    async fn different_payout_cannot_submit_an_existing_job() {
        let mut hub = TestHub::connect().await;
        let work = hub.set_root(Vec::new()).await;
        let submission = hub.mine(&work, 1);
        let job_id = hub.tracker.get_latest_job_id();
        hub.context.jobs.0.get_mut(&job_id).unwrap().payout =
            Address::p2wsh(ScriptBuf::new().as_script(), Network::Signet);
        let id = hub.send(submission).await;
        assert_eq!(hub.result(id).await, (false, Some("job not found".into())));
    }

    #[cfg(not(feature = "sim"))]
    #[tokio::test]
    async fn duplicate_block_is_offered_again_with_real_hash() {
        let mut hub = TestHub::connect().await;
        let work = hub.set_root(Vec::new()).await;
        let job = hub.job(&work);
        let mut template = (*job.blocktemplate).clone();
        template.bits = "207fffff".into();
        hub.tracker.insert_job(
            Arc::new(template),
            job.coinbase1,
            job.coinbase2,
            job.share_commitment,
            job.payees,
            job.coinbase_nsecs,
            job.template_merkle_branches,
            hub.tracker.get_latest_job_id(),
        );
        let Msg::Submit {
            job_id,
            extranonce2,
            ntime,
            nonce,
            version,
        } = hub.mine(&work, 1)
        else {
            panic!("expected submission")
        };
        let (blocks, mut receiver) = BlockSender::channel();
        hub.context.blocks = blocks;
        let session = HubSession {
            agent: "test".into(),
            payout: PAYOUT_ADDRESS
                .parse::<Address<NetworkUnchecked>>()
                .unwrap()
                .assume_checked(),
            extranonce1_hex: "ffffffff".into(),
            root: None,
            served_work: false,
            waiting_for_sync: false,
            held_until: None,
        };
        let (first, verdict) = submit(
            &hub.context,
            &session,
            job_id.clone(),
            extranonce2.clone(),
            ntime.clone(),
            nonce.clone(),
            version.clone(),
        );
        assert!(verdict.is_some());
        assert!(matches!(first, Msg::SubmitResult { block: true, .. }));
        let block = receiver.try_recv().unwrap();
        let (duplicate, verdict) = submit(
            &hub.context,
            &session,
            job_id,
            extranonce2,
            ntime,
            nonce,
            version,
        );
        assert!(verdict.is_none());
        assert!(
            matches!(duplicate, Msg::SubmitResult { block: true, hash, reason: Some(reason), .. }
            if hash == block.block_hash().to_string() && reason == "duplicate share")
        );
        assert_eq!(receiver.try_recv().unwrap(), block);
    }

    #[tokio::test(start_paused = true)]
    async fn submit_survives_immediate_hub_eof() {
        let mut hub = TestHub::connect().await;
        let work = hub.set_root(Vec::new()).await;
        hub.send(hub.mine(&work, 1)).await;
        hub.stream.shutdown().await.unwrap();
        assert!(read_frame(&mut hub.stream).await.unwrap().is_none());
        assert!(hub.emissions_rx.try_recv().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn deferred_admission_survives_hub_eof() {
        let mut hub = TestHub::connect().await;
        let sender = hub.context.emissions_tx.clone();
        let reserved = sender.reserve_many(sender.max_capacity()).await.unwrap();
        let work = hub.set_root(Vec::new()).await;
        hub.send(hub.mine(&work, 1)).await;
        hub.stream.shutdown().await.unwrap();
        assert!(read_frame(&mut hub.stream).await.unwrap().is_none());
        drop(reserved);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), hub.emissions_rx.recv())
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn full_queue_allows_root_updates_then_times_out_without_retiring_replay() {
        let mut hub = TestHub::connect().await;
        let sender = hub.context.emissions_tx.clone();
        let reserved = sender.reserve_many(sender.max_capacity()).await.unwrap();
        let work = hub.set_root(Vec::new()).await;
        let submission = hub.mine(&work, 1);
        hub.send(submission.clone()).await;
        assert!(matches!(hub.set_root(Vec::new()).await, Msg::Work { .. }));
        let start = Instant::now();
        assert!(
            matches!(hub.recv().await.msg, Msg::Error { message } if message == "share emission queue unavailable")
        );
        assert!(start.elapsed() >= ADMISSION_TIMEOUT);
        assert!(read_frame(&mut hub.stream).await.unwrap().is_none());
        drop(reserved);
        assert!(hub.emissions_rx.try_recv().is_err());

        let (stream, node_end) = tokio::io::duplex(1 << 16);
        hub.stream = stream;
        tokio::spawn(run_connection(
            node_end,
            "reconnected",
            hub.context.clone(),
            ConnectionLimits::new().handshake().unwrap(),
        ));
        hub.send(Msg::Hello {
            token: TOKEN.into(),
            payout_address: PAYOUT_ADDRESS.into(),
            agent: "test".into(),
        })
        .await;
        assert!(matches!(hub.recv().await.msg, Msg::Welcome { .. }));
        let id = hub.send(submission).await;
        let emission = tokio::time::timeout(Duration::from_secs(1), hub.emissions_rx.recv())
            .await
            .unwrap()
            .unwrap();
        emission.outcome.unwrap().send(Ok(())).unwrap();
        assert_eq!(hub.result(id).await, (true, None));
    }

    #[tokio::test]
    async fn closed_queue_drops_link_without_submit_result() {
        let mut hub = TestHub::connect().await;
        let work = hub.set_root(Vec::new()).await;
        hub.emissions_rx.close();
        hub.send(hub.mine(&work, 1)).await;
        assert!(
            matches!(hub.recv().await.msg, Msg::Error { message } if message == "share emission queue unavailable")
        );
        assert!(read_frame(&mut hub.stream).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn expired_template_disconnects_work_holder() {
        let mut hub = TestHub::connect().await;
        hub.set_root(Vec::new()).await;
        hub._template_tx.send_replace(None);
        assert!(
            matches!(hub.recv().await.msg, Msg::Error { message } if message == "template expired: bitcoind unreachable")
        );
        assert!(read_frame(&mut hub.stream).await.unwrap().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn session_without_work_waits_for_template_recovery() {
        let mut hub = TestHub::connect().await;
        let template = hub._template_tx.send_replace(None);
        hub.send(Msg::SetRoot {
            snapshot_seq: 7,
            root: "11".repeat(32),
            payees: Vec::new(),
        })
        .await;
        assert!(hub.quiet_for(Duration::from_secs(1)).await);
        hub._template_tx.send_replace(template);
        assert!(matches!(hub.recv().await.msg, Msg::Work { .. }));
    }

    #[tokio::test]
    async fn refusal_echoes_at_most_32_ascii_characters() {
        let mut hub = TestHub::connect().await;
        hub.send(Msg::Submit {
            job_id: "\u{2603}".repeat(64),
            extranonce2: String::new(),
            ntime: String::new(),
            nonce: String::new(),
            version: String::new(),
        })
        .await;
        assert!(
            matches!(hub.recv().await.msg, Msg::SubmitResult { job_id, reason: Some(_), .. } if job_id == "?".repeat(32))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn handshake_timeout_releases_only_handshake_slot() {
        let hub = TestHub::connect().await;
        let limits = ConnectionLimits::new();
        let (mut stream, node_end) = tokio::io::duplex(1 << 16);
        let slot = limits.handshake().unwrap();
        let held = limits
            .handshakes
            .slots
            .try_acquire_many((MAX_HANDSHAKES - 1) as u32)
            .unwrap();
        assert!(limits.handshake().is_none());
        assert_eq!(limits.sessions.slots.available_permits(), MAX_CONNECTIONS);
        let task = tokio::spawn(run_connection(node_end, "idle", hub.context.clone(), slot));
        let start = Instant::now();
        assert!(
            matches!(read_frame(&mut stream).await.unwrap().unwrap().msg, Msg::Error { message } if message == "no Hello in time")
        );
        task.await.unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(5));
        assert!(limits.handshake().is_some());
        drop(held);
    }

    #[tokio::test]
    async fn mainnet_welcome_names_bitcoin() {
        let mut hub = TestHub::connect().await;
        hub.context.network = Network::Bitcoin;
        let (stream, node_end) = tokio::io::duplex(1 << 16);
        hub.stream = stream;
        tokio::spawn(run_connection(
            node_end,
            "test",
            hub.context.clone(),
            ConnectionLimits::new().handshake().unwrap(),
        ));
        hub.send(Msg::Hello {
            token: TOKEN.into(),
            payout_address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".into(),
            agent: "test".into(),
        })
        .await;
        let Msg::Welcome { network, .. } = hub.recv().await.msg else {
            panic!("no mainnet Welcome");
        };
        assert_eq!(network, "bitcoin");
    }

    #[tokio::test]
    async fn authenticated_session_releases_handshake_slot() {
        let mut hub = TestHub::connect().await;
        let limits = ConnectionLimits::new();
        let (stream, node_end) = tokio::io::duplex(1 << 16);
        hub.stream = stream;
        let held = limits
            .sessions
            .slots
            .try_acquire_many((MAX_CONNECTIONS - 1) as u32)
            .unwrap();
        tokio::spawn(run_connection(
            node_end,
            "test",
            hub.context.clone(),
            limits.handshake().unwrap(),
        ));
        hub.send(Msg::Hello {
            token: TOKEN.into(),
            payout_address: PAYOUT_ADDRESS.into(),
            agent: "test".into(),
        })
        .await;
        assert!(matches!(hub.recv().await.msg, Msg::Welcome { .. }));
        assert_eq!(limits.handshakes.slots.available_permits(), MAX_HANDSHAKES);
        assert!(limits.sessions.acquire("authenticated session").is_none());
        drop(held);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_link_expires_after_hello() {
        let mut hub = TestHub::connect().await;
        tokio::time::advance(READ_TIMEOUT + Duration::from_secs(1)).await;
        assert!(
            matches!(hub.recv().await.msg, Msg::Error { message } if message == "hub read timeout")
        );
    }

    #[tokio::test]
    async fn oversized_hub_frame_is_refused_before_body_read() {
        let prefix = (HUB_FRAME_LIMIT as u32 + 1).to_be_bytes();
        assert!(matches!(
            read_limited(&mut &prefix[..], HUB_FRAME_LIMIT).await,
            Err(IpcError::TooLarge(_))
        ));
    }

    #[test]
    fn invalid_payee_lists_are_refused() {
        let limits = PayeeLimits::for_network(Network::Signet);
        let mut reversed = sample_payees();
        reversed.reverse();
        assert!(
            payees_from_ipc(&reversed, limits)
                .unwrap_err()
                .contains("not sorted and unique")
        );
        let mut duplicate = sample_payees();
        duplicate[1] = duplicate[0].clone();
        assert!(
            payees_from_ipc(&duplicate, limits)
                .unwrap_err()
                .contains("not sorted and unique")
        );
        let mut invalid = sample_payees();
        invalid[0].part = 0;
        assert!(
            payees_from_ipc(&invalid, limits)
                .unwrap_err()
                .contains("zero part")
        );
        invalid[0].part = u32::MAX;
        assert!(
            payees_from_ipc(&invalid, limits)
                .unwrap_err()
                .contains("more than a share")
        );
        invalid[0].script = "6a0101".into();
        assert!(
            payees_from_ipc(&invalid[..1], limits)
                .unwrap_err()
                .contains("is not P2PKH")
        );
        let excess = vec![invalid[0].clone(); MAX_PAYEES + 1];
        assert!(
            payees_from_ipc(&excess, limits)
                .unwrap_err()
                .contains("more than")
        );
    }

    #[tokio::test]
    async fn invalid_root_retains_snapshot_and_link() {
        let mut hub = TestHub::connect().await;
        hub.set_root(Vec::new()).await;
        let id = hub
            .send(Msg::SetRoot {
                snapshot_seq: 8,
                root: "11".repeat(32),
                payees: vec![IpcPayee {
                    script: "00zz".into(),
                    part: 1,
                }],
            })
            .await;
        let reply = hub.recv().await;
        assert_eq!(reply.id, id);
        assert!(
            matches!(reply.msg, Msg::Error { message } if message.starts_with("root_refused: ") && message.contains("not hex"))
        );
        hub._template_tx.send_modify(|_| {});
        assert_eq!(snapshot_of(&hub.recv().await.msg), 7);
    }

    #[tokio::test]
    async fn replay_after_reconnect_uses_job_extranonce_and_returns_hash() {
        let mut hub = TestHub::connect().await;
        let work = hub.set_root(Vec::new()).await;
        let submit = hub.mine(&work, 1);
        let (_, emission) = hub.submit(submit.clone()).await;
        let (stream, node_end) = tokio::io::duplex(1 << 16);
        hub.stream = stream;
        tokio::spawn(run_connection(
            node_end,
            "reconnected",
            hub.context.clone(),
            ConnectionLimits::new().handshake().unwrap(),
        ));
        hub.send(Msg::Hello {
            token: TOKEN.into(),
            payout_address: PAYOUT_ADDRESS.into(),
            agent: "test".into(),
        })
        .await;
        assert!(matches!(hub.recv().await.msg, Msg::Welcome { .. }));
        hub.send(submit).await;
        assert!(
            matches!(hub.recv().await.msg, Msg::SubmitResult { hash, reason: Some(reason), .. }
            if hash == emission.header.block_hash().to_string() && reason == "duplicate share")
        );
    }

    #[tokio::test]
    async fn submit_time_must_be_in_template_window() {
        let mut hub = TestHub::connect().await;
        let work = hub.set_root(Vec::new()).await;
        let mut submission = hub.mine(&work, 0);
        if let Msg::Submit { ntime, .. } = &mut submission {
            *ntime = format!("{:08x}", hub.job(&work).blocktemplate.mintime - 1);
        }
        let id = hub.send(submission.clone()).await;
        assert_eq!(
            hub.result(id).await,
            (false, Some("ntime out of range".into()))
        );
        if let Msg::Submit { ntime, .. } = &mut submission {
            *ntime = "ffffffff".into();
        }
        let id = hub.send(submission).await;
        assert_eq!(
            hub.result(id).await,
            (false, Some("ntime out of range".into()))
        );
    }

    #[tokio::test]
    async fn malformed_submit_is_rejected_before_hashing() {
        let mut hub = TestHub::connect().await;
        let work = hub.set_root(Vec::new()).await;
        let mut submit = hub.mine(&work, 1);
        if let Msg::Submit { nonce, .. } = &mut submit {
            nonce.truncate(7);
        }
        let id = hub.send(submit).await;
        assert_eq!(
            hub.result(id).await,
            (false, Some("invalid extranonce2, ntime or nonce".into()))
        );
    }

    /// A share's SubmitResult waits for the share chain's verdict and says
    /// what it was. Results go out as verdicts arrive, not in submit order.
    #[tokio::test]
    async fn submit_result_carries_the_share_chain_verdict() {
        let mut hub = TestHub::connect().await;
        let work = hub.set_root(Vec::new()).await;
        let submit = hub.mine(&work, 0);
        let (accepted_id, mut accepted) = hub.submit(submit).await;
        let submit = hub.mine(&work, 1);
        let (rejected_id, mut rejected) = hub.submit(submit).await;

        let mtp = "Share timestamp 1747976802 is not greater than median time past 1747976803";
        rejected
            .outcome
            .take()
            .unwrap()
            .send(Err(mtp.to_string()))
            .unwrap();
        assert_eq!(
            hub.result(rejected_id).await,
            (false, Some(mtp.to_string()))
        );

        accepted.outcome.take().unwrap().send(Ok(())).unwrap();
        assert_eq!(hub.result(accepted_id).await, (true, None));
    }

    /// Without a verdict in time a share is reported not accepted, and the
    /// link serves the hub while the share waits.
    #[tokio::test(start_paused = true)]
    async fn submit_result_without_a_verdict_times_out() {
        let mut hub = TestHub::connect().await;
        let work = hub.set_root(Vec::new()).await;
        let submit = hub.mine(&work, 0);
        let (id, mut emission) = hub.submit(submit).await;
        let _undecided = emission.outcome.take();

        let work = hub.set_root(Vec::new()).await;
        assert!(matches!(work, Msg::Work { .. }), "{work:?}");

        assert_eq!(hub.result(id).await, (false, Some(NO_VERDICT.to_string())));
    }

    /// With the wait on and a stale share chain, the hub connects but gets no
    /// work, and a submit names no job the node knows. Work follows once the
    /// chain is current, and keeps coming if the tip then ages.
    #[tokio::test(start_paused = true)]
    async fn work_waits_until_the_share_chain_is_current() {
        let current = Arc::new(AtomicBool::new(false));
        let chain = Arc::clone(&current);
        let mut hub = TestHub::connect_with(
            ChainSyncGate::new(true, move || chain.load(Ordering::SeqCst)),
            Arc::new(|_| None),
        )
        .await;

        hub.send(Msg::SetRoot {
            snapshot_seq: 7,
            root: "11".repeat(32),
            payees: Vec::new(),
        })
        .await;
        let quiet = hub.quiet_for(Duration::from_secs(5)).await;
        assert!(quiet, "work on a stale chain");

        let id = hub
            .send(Msg::Submit {
                job_id: "0000000000000001".into(),
                extranonce2: "00".repeat(EXTRANONCE2_SIZE),
                ntime: "00000000".into(),
                nonce: "00000000".into(),
                version: "00000000".into(),
            })
            .await;
        assert_eq!(
            hub.result(id).await,
            (false, Some("job not found".to_string()))
        );

        current.store(true, Ordering::SeqCst);
        let work = hub.recv().await.msg;
        assert_eq!(snapshot_of(&work), 7);

        current.store(false, Ordering::SeqCst);
        let work = hub.set_root(Vec::new()).await;
        assert_eq!(snapshot_of(&work), 7);
    }

    /// With the wait off, a SetRoot is answered with work at once, however
    /// stale the share chain.
    #[tokio::test]
    async fn without_the_wait_work_goes_out_on_a_stale_chain() {
        let mut hub =
            TestHub::connect_with(ChainSyncGate::new(false, || false), Arc::new(|_| None)).await;
        let work = hub.set_root(Vec::new()).await;
        assert_eq!(snapshot_of(&work), 7);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_chain_disarms_elapsed_work_deadline_until_sync_tick() {
        let mut hub = TestHub::connect().await;
        hub.context.stalled = Arc::new(|| true);
        let limits = PayeeLimits::for_network(hub.context.network);
        let mut session = HubSession {
            agent: "test".into(),
            payout: PAYOUT_ADDRESS
                .parse::<Address<NetworkUnchecked>>()
                .unwrap()
                .assume_checked(),
            extranonce1_hex: hub.extranonce1,
            root: Some(HubRoot::checked(7, &"11".repeat(32), &[], limits).unwrap()),
            served_work: false,
            waiting_for_sync: false,
            held_until: Some(Instant::now()),
        };
        let (sender, mut receiver) = mpsc::channel(1);
        send_work(&sender, &hub.context, &mut session, 0).unwrap();
        assert!(session.held_until.is_none());
        assert!(session.waiting_for_sync);
        assert!(receiver.is_empty());
        hub.context.stalled = Arc::new(|| false);
        send_work(&sender, &hub.context, &mut session, 0).unwrap();
        assert!(matches!(receiver.try_recv(), Ok((0, Msg::Work { .. }))));
    }

    /// Work whose time would not pass its parent's median time past, which
    /// the share chain refuses every share of, waits until the clock passes
    /// that median, and then goes out.
    #[tokio::test]
    async fn work_waits_until_the_clock_passes_its_parents_median_time() {
        let median = SystemTimeProvider.seconds_since_epoch() as u32 + 1;
        let mut hub = TestHub::connect_with(
            ChainSyncGate::new(true, || true),
            Arc::new(move |parent| {
                (*parent == BlockHash::from_byte_array(PARENT)).then_some(median)
            }),
        )
        .await;

        hub.send(Msg::SetRoot {
            snapshot_seq: 7,
            root: "11".repeat(32),
            payees: Vec::new(),
        })
        .await;
        let work = tokio::time::timeout(Duration::from_secs(5), hub.recv())
            .await
            .expect("no work once the clock passed the median")
            .msg;
        let job = hub.job(&work);
        let time = job.share_commitment.as_ref().unwrap().time;
        assert!(time > median, "work at {time}, median time past {median}");
    }

    /// The snapshot `work` commits.
    fn snapshot_of(work: &Msg) -> u32 {
        let Msg::Work { snapshot_seq, .. } = work else {
            panic!("not Work: {work:?}");
        };
        *snapshot_seq
    }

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
