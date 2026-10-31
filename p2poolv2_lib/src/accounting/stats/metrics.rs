// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The node's runtime metrics that `/metrics` does not read from the store
//! or the P2P layer. Nothing here is persisted.

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

const METRICS_MESSAGE_BUFFER_SIZE: usize = 1000;

/// Metrics the node accumulates while it runs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PoolMetrics {
    /// Start time in unix timestamp
    pub start_time: u64,
    /// Confirmed sharechain pool difficulty since the last bitcoin block was
    /// found; reset to zero on each block find. Numerator of the block effort
    /// metric (`work_since_last_block / network_difficulty`), in
    /// mainnet-relative units matching network_difficulty. Pool hashrate is
    /// derived separately from confirmed-chain total work.
    pub work_since_last_block: f64,
}

impl Default for PoolMetrics {
    fn default() -> Self {
        Self {
            start_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            work_since_last_block: 0.0,
        }
    }
}

/// Messages that can be sent to the MetricsActor
#[derive(Debug)]
pub enum MetricsMessage {
    ResetBlockEffort {
        response: oneshot::Sender<()>,
    },
    RecordConfirmedShare {
        difficulty: f64,
        response: oneshot::Sender<()>,
    },
    GetMetrics {
        response: oneshot::Sender<PoolMetrics>,
    },
}

/// The actor that manages pool metrics state
pub struct MetricsActor {
    metrics: PoolMetrics,
    receiver: mpsc::Receiver<MetricsMessage>,
}

impl MetricsActor {
    /// Create a new metrics actor with default metrics
    pub fn new(receiver: mpsc::Receiver<MetricsMessage>) -> Self {
        Self {
            metrics: PoolMetrics::default(),
            receiver,
        }
    }

    /// Start the actor's message handling loop
    pub async fn run(mut self) {
        while let Some(msg) = self.receiver.recv().await {
            self.handle_message(msg);
        }
    }

    fn handle_message(&mut self, msg: MetricsMessage) {
        match msg {
            MetricsMessage::ResetBlockEffort { response } => {
                self.reset_block_effort();
                let _ = response.send(());
            }
            MetricsMessage::RecordConfirmedShare {
                difficulty,
                response,
            } => {
                self.record_confirmed_share(difficulty);
                let _ = response.send(());
            }
            MetricsMessage::GetMetrics { response } => {
                let _ = response.send(self.metrics.clone());
            }
        }
    }

    /// Reset the block effort accumulator after the pool finds a bitcoin
    /// block, so work counts toward the next block.
    ///
    /// The found block itself is recorded in the store, not here.
    fn reset_block_effort(&mut self) {
        self.metrics.work_since_last_block = 0.0;
    }

    /// Record the pool difficulty of a confirmed sharechain share for the
    /// per-block effort accumulator. Hashrate is derived separately from
    /// confirmed-chain total work.
    fn record_confirmed_share(&mut self, difficulty: f64) {
        self.metrics.work_since_last_block += difficulty;
    }
}

/// A handle to interact with the MetricsActor
#[derive(Clone)]
pub struct MetricsHandle {
    sender: mpsc::Sender<MetricsMessage>,
}

impl MetricsHandle {
    /// Reset the block effort accumulator after the pool finds a bitcoin
    /// block.
    pub async fn reset_block_effort(&self) -> Result<(), tokio::sync::oneshot::error::RecvError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::ResetBlockEffort {
                response: response_tx,
            })
            .await
            .expect("Error resetting block effort");
        response_rx.await
    }

    /// Record the pool difficulty of a confirmed sharechain share for the
    /// block effort metric.
    pub async fn record_confirmed_share(
        &self,
        difficulty: f64,
    ) -> Result<(), tokio::sync::oneshot::error::RecvError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::RecordConfirmedShare {
                difficulty,
                response: response_tx,
            })
            .await
            .expect("Error recording confirmed share");
        response_rx.await
    }

    /// Get current metrics
    pub async fn get_metrics(&self) -> PoolMetrics {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::GetMetrics {
                response: response_tx,
            })
            .await
            .expect("Error getting metrics");
        response_rx.await.expect("Error getting metrics")
    }
}

/// Spawn a metrics actor and return its handle.
pub fn start_metrics() -> MetricsHandle {
    let (sender, receiver) = mpsc::channel(METRICS_MESSAGE_BUFFER_SIZE);
    tokio::spawn(async move {
        MetricsActor::new(receiver).run().await;
    });
    MetricsHandle { sender }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_confirmed_share_and_block_effort_reset() {
        let handle = start_metrics();

        // Confirmed sharechain work accumulates into the effort numerator.
        let _ = handle.record_confirmed_share(500.0).await;
        let _ = handle.record_confirmed_share(250.0).await;

        let metrics = handle.get_metrics().await;
        assert_eq!(metrics.work_since_last_block, 750.0);

        let _ = handle.reset_block_effort().await;

        let metrics = handle.get_metrics().await;
        // Finding a block resets effort toward the next block.
        assert_eq!(metrics.work_since_last_block, 0.0);
    }
}
