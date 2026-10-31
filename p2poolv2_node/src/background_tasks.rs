// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::signal::ShutdownReason;
use p2poolv2_lib::shares::chain::chain_store_handle::ChainStoreHandle;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use tracing::{error, trace};

/// Seconds in one hour.
pub const SECONDS_PER_HOUR: u64 = 3600;

/// How often the background task runs. Fixed in code: block body pruning
/// only needs to keep pace with the chain, so it is not worth tuning.
///
/// The sim build runs it every 30 seconds, so its short prune depth sees
/// frequent pruning runs.
#[cfg(not(feature = "sim"))]
pub const BACKGROUND_TASK_INTERVAL: Duration = Duration::from_secs(6 * SECONDS_PER_HOUR);
#[cfg(feature = "sim")]
pub const BACKGROUND_TASK_INTERVAL: Duration = Duration::from_secs(30);

/// Spawn a task that prunes block bodies below the prune target.
///
/// Runs every `BACKGROUND_TASK_INTERVAL`, the first time immediately. A run
/// that overruns the interval delays the next tick rather than bursting. Sends
/// ShutdownReason::Error via exit_sender if pruning fails, unless shutdown
/// was already initiated by another component.
pub fn start_block_body_pruning(
    chain_store_handle: ChainStoreHandle,
    exit_sender: watch::Sender<ShutdownReason>,
    exit_receiver: watch::Receiver<ShutdownReason>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(BACKGROUND_TASK_INTERVAL);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut next_prune_start: Option<u32> = None;
        loop {
            interval.tick().await;
            trace!("Pruning block bodies");
            if let Err(prune_error) = chain_store_handle
                .prune_block_bodies_if_due(&mut next_prune_start)
                .await
            {
                error!("Block body pruning failed: {prune_error}");
                if *exit_receiver.borrow() == ShutdownReason::None {
                    let _ = exit_sender.send(ShutdownReason::Error);
                }
                return;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p2poolv2_lib::test_utils::setup_test_chain_store_handle;

    /// Block body pruning runs at once and, with nothing to prune, leaves the
    /// node running.
    #[tokio::test]
    async fn test_block_body_pruning_with_nothing_to_prune_keeps_the_node_running() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let (exit_sender, _exit_receiver) = watch::channel(ShutdownReason::None);
        let test_receiver = exit_sender.subscribe();

        let handle = start_block_body_pruning(
            chain_store_handle,
            exit_sender.clone(),
            exit_sender.subscribe(),
        );

        // The first run happens immediately
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert!(!test_receiver.has_changed().unwrap());

        handle.abort();
    }
}
