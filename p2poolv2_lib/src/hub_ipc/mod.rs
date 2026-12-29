// SPDX-FileCopyrightText: 2026 HashBridge contributors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The HashBridge hub's link to this node (ADR-006 steps 3 and 4, spec section 9
//! version 3).
//!
//! A hub is a pool front end: it runs its own miners and sends this node only
//! the shares that meet the share chain target. Over one authenticated
//! connection the hub names its payout address and, before each job refresh,
//! the snapshot root of its ledger with the snapshot's payee list (TDR 05).
//! The node answers with work from its mining pipeline (`stratum::work`),
//! committing the root and the list, and checks each share the hub submits
//! against its job. Hubs are the only miners: the node has no stratum server.
//! A share's `SubmitResult` waits for the share chain's verdict on it. Until
//! the share chain is first current (`[hub_ipc] wait_for_chain_sync`), the
//! node accepts hubs but sends them no work, so a `SetRoot` goes unanswered
//! until then.
//!
//! Frames are a 4-byte big-endian length followed by a CBOR [`Envelope`].
//! Byte strings travel as lowercase hex, and the work and submit fields use
//! their `mining.notify` / `mining.submit` encodings, so a hub that already
//! speaks stratum reuses its parsing.

pub mod server;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The message-set version. A peer speaking another version is refused.
pub const HUB_IPC_VERSION: u16 = 3;

/// Largest frame accepted, in bytes. Work for a full block is a few kilobytes.
pub const MAX_FRAME: usize = 4 * 1024 * 1024;

/// Prefix of the pool signature that carries the hub's root: `"HBR1" || root`.
pub const ROOT_TAG: &[u8; 4] = b"HBR1";

/// One frame's content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u16,
    pub id: u64,
    pub msg: Msg,
}

/// The message set. The hub sends `Hello`, `SetRoot` and `Submit`; the node
/// sends the rest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Msg {
    /// First frame from the hub: the shared token and the bitcoin address its
    /// shares are paid to.
    Hello {
        token: String,
        payout_address: String,
        agent: String,
    },
    /// Reply to `Hello`. The coinbase is `coinb1 || extranonce1 || extranonce2
    /// || coinb2`, with `extranonce2_size` bytes the hub divides as it likes.
    Welcome {
        extranonce1: String,
        extranonce2_size: u8,
        version_mask: u32,
        network: String,
        genesis: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ruleset_version: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_payees: Option<usize>,
    },
    /// Commit this ledger root, and pay this list from each share's body, in
    /// every job from now on.
    SetRoot {
        snapshot_seq: u32,
        root: String,
        /// The snapshot's payee list (TDR 05 section 4), sorted by script.
        payees: Vec<IpcPayee>,
    },
    /// A job. Fields as in `mining.notify`, plus the share chain target as a
    /// compact `share_bits` and the snapshot whose root the coinbase carries.
    Work {
        job_id: String,
        prevhash: String,
        coinb1: String,
        coinb2: String,
        merkle_branch: Vec<String>,
        version: String,
        nbits: String,
        ntime: String,
        clean: bool,
        share_bits: u32,
        snapshot_seq: u32,
    },
    /// A share for a job. Fields as in `mining.submit`; `version` is the
    /// rolled bits under the node's version mask.
    Submit {
        job_id: String,
        extranonce2: String,
        ntime: String,
        nonce: String,
        version: String,
    },
    /// The outcome of a `Submit`, with the same envelope id. `hash` is the
    /// bitcoin header hash; `share` says the share chain accepted the share
    /// (stored it and passed it through chain-context validation), `block`
    /// that it met the bitcoin target. Results can arrive out of order.
    /// A "pending: " reason means the chain verdict remains unknown.
    SubmitResult {
        job_id: String,
        hash: String,
        share: bool,
        block: bool,
        reason: Option<String>,
    },
    /// A "root_refused: " message rejects only the named update. Other
    /// errors precede connection close.
    Error { message: String },
}

/// A payee list entry: an output script in hex and its part of the share in
/// units of 2^-32.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcPayee {
    pub script: String,
    pub part: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame too large: {0} bytes")]
    TooLarge(usize),
    #[error("cbor: {0}")]
    Cbor(String),
    #[error("version mismatch: got {0}, speak {HUB_IPC_VERSION}")]
    Version(u16),
}

/// Encode an envelope as one frame.
pub fn encode(envelope: &Envelope) -> Vec<u8> {
    let mut body = Vec::new();
    ciborium::ser::into_writer(envelope, &mut body).expect("writing CBOR to a Vec cannot fail");
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

/// Decode one frame's body, checking the version.
pub fn decode_body(body: &[u8]) -> Result<Envelope, IpcError> {
    let envelope: Envelope =
        ciborium::de::from_reader(body).map_err(|error| IpcError::Cbor(error.to_string()))?;
    if envelope.v != HUB_IPC_VERSION {
        return Err(IpcError::Version(envelope.v));
    }
    Ok(envelope)
}

/// Read one frame. `Ok(None)` is a clean close between frames.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Envelope>, IpcError> {
    read_limited(reader, MAX_FRAME).await
}

/// Reject oversized inbound frames before allocating the body.
async fn read_limited<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<Envelope>, IpcError> {
    let mut length = [0u8; 4];
    match reader.read_exact(&mut length).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let length = u32::from_be_bytes(length) as usize;
    if length > limit {
        return Err(IpcError::TooLarge(length));
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).await?;
    decode_body(&body).map(Some)
}

/// Write one frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    id: u64,
    msg: Msg,
) -> Result<(), IpcError> {
    let frame = encode(&Envelope {
        v: HUB_IPC_VERSION,
        id,
        msg,
    });
    writer.write_all(&frame).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One of each message, as the hub and node test vectors list them.
    pub(crate) fn sample_messages() -> Vec<Msg> {
        vec![
            Msg::Hello {
                token: "secret".into(),
                payout_address: "tb1qm33t2l8lxf0wwrezecsmze6f8545e0spjze50k".into(),
                agent: "hashbridge-hub/0.1".into(),
            },
            Msg::Welcome {
                extranonce1: "0a0b0c0d".into(),
                extranonce2_size: 8,
                version_mask: 0x1fffe000,
                network: "signet".into(),
                ruleset_version: None,
                max_payees: None,
                genesis: "f4b9c349ee321f9c06dfaa641d31ea1e4210c98fc1cc071b1c386eff4c31709c".into(),
            },
            Msg::SetRoot {
                snapshot_seq: 42,
                root: "11".repeat(32),
                payees: vec![
                    IpcPayee {
                        script: format!("0014{}", "44".repeat(20)),
                        part: 0x4000_0000,
                    },
                    IpcPayee {
                        script: format!("5120{}", "55".repeat(32)),
                        part: 7,
                    },
                ],
            },
            Msg::Work {
                job_id: "1a2b".into(),
                prevhash: "00".repeat(32),
                coinb1: "01000000".into(),
                coinb2: "ffffffff".into(),
                merkle_branch: vec!["22".repeat(32)],
                version: "20000000".into(),
                nbits: "1d00ffff".into(),
                ntime: "6720a1b0".into(),
                clean: true,
                share_bits: 0x1b384bd7,
                snapshot_seq: 42,
            },
            Msg::Submit {
                job_id: "1a2b".into(),
                extranonce2: "0000000100000002".into(),
                ntime: "6720a1b0".into(),
                nonce: "deadbeef".into(),
                version: "00002000".into(),
            },
            Msg::SubmitResult {
                job_id: "1a2b".into(),
                hash: "33".repeat(32),
                share: true,
                block: false,
                reason: None,
            },
            Msg::Error {
                message: "bad token".into(),
            },
        ]
    }

    #[tokio::test]
    async fn frames_round_trip_through_a_stream() {
        let mut stream = Vec::new();
        for (id, msg) in sample_messages().into_iter().enumerate() {
            write_frame(&mut stream, id as u64, msg).await.unwrap();
        }
        let mut reader = stream.as_slice();
        for (id, msg) in sample_messages().into_iter().enumerate() {
            let envelope = read_frame(&mut reader).await.unwrap().unwrap();
            assert_eq!(envelope.id, id as u64);
            assert_eq!(envelope.msg, msg);
        }
        assert!(read_frame(&mut reader).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn refuses_large_frames_and_other_versions() {
        let mut reader: &[u8] = &[0xff, 0xff, 0xff, 0xff];
        assert!(matches!(
            read_frame(&mut reader).await,
            Err(IpcError::TooLarge(_))
        ));

        let frame = encode(&Envelope {
            v: 2,
            id: 0,
            msg: Msg::Error {
                message: "old".into(),
            },
        });
        let mut reader = frame.as_slice();
        assert!(matches!(
            read_frame(&mut reader).await,
            Err(IpcError::Version(2))
        ));
    }

    /// The frames match `vectors.txt`, which the hub's codec is checked
    /// against too, so the two implementations cannot drift apart.
    #[test]
    fn frames_match_the_shared_vectors() {
        let vectors: Vec<&str> = include_str!("vectors.txt")
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .collect();
        let messages = sample_messages();
        assert_eq!(vectors.len(), messages.len());
        for (id, (msg, vector)) in messages.into_iter().zip(vectors).enumerate() {
            let envelope = Envelope {
                v: HUB_IPC_VERSION,
                id: id as u64,
                msg,
            };
            assert_eq!(hex::encode(encode(&envelope)), vector);
            let frame = hex::decode(vector).unwrap();
            assert_eq!(decode_body(&frame[4..]).unwrap(), envelope);
        }
    }
}
