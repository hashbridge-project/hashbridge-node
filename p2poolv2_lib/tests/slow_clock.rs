// SPDX-FileCopyrightText: 2026 HashBridge contributors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Y5 uses sim for synthetic proof of work. Only the swarm transport is
//! replaced by channels between the real request and response handlers.

#![cfg(feature = "sim")]

use bitcoin::CompactTarget;
use libp2p::PeerId;
use p2poolv2_lib::accounting::payout::sharechain_pplns::PplnsWindow;
use p2poolv2_lib::accounting::stats::metrics;
use p2poolv2_lib::node::SwarmSend;
use p2poolv2_lib::node::messages::{GetData, Message};
use p2poolv2_lib::node::organise_worker::{OrganiseWorker, create_organise_channel};
use p2poolv2_lib::node::p2p_message_handlers::handle_request;
use p2poolv2_lib::node::p2p_message_handlers::receivers::block_receiver::{
    BlockReceiver, create_block_receiver_channel,
};
use p2poolv2_lib::node::p2p_message_handlers::receivers::share_headers::{
    HeaderSyncRetryTracker, PeerSyncFrontiers, handle_share_headers,
};
use p2poolv2_lib::node::request_response_handler::block_fetcher::{
    BlockFetcher, create_block_fetcher_channel,
};
use p2poolv2_lib::node::response_worker::{
    ResponseWorker, ResponseWorkerEvent, create_response_worker_channel,
};
use p2poolv2_lib::node::validation_worker::{ValidationWorker, create_validation_channel};
use p2poolv2_lib::pool_difficulty::PoolDifficulty;
use p2poolv2_lib::service::p2p_service::RequestContext;
use p2poolv2_lib::shares::share_block::MAX_POOL_TARGET;
use p2poolv2_lib::shares::validation::{
    DefaultShareValidator, FailureKind, MAX_FUTURE_TIME_SECS, ShareValidator,
};
use p2poolv2_lib::store::block_tx_metadata::Status;
use p2poolv2_lib::store::writer::StoreError;
use p2poolv2_lib::stratum::work::notify::NotifyCmd;
use p2poolv2_lib::test_utils::{
    TestShareBlockBuilder, confirm_test_block, setup_test_chain_store_handle,
};
use p2poolv2_lib::utils::time_provider::{SystemTimeProvider, TestTimeProvider, TimeProvider};
use std::sync::{Arc, RwLock};
use std::time::{Duration, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::time::timeout;

/// Header sync defers the refused parent until the clock catches up. Answer
/// only the parent GetData request so the child must come from pending.
#[tokio::test]
async fn slow_clock_recovers_via_parent_getdata_and_confirms_buffered_child() {
    // is_current checks the confirmed tip against wall time. Keep genesis
    // recent enough for steady-state sync and older than the slow clock.
    let now = SystemTimeProvider.seconds_since_epoch();
    let mut clock = TestTimeProvider::new(UNIX_EPOCH);
    clock.set_since_epoch(now - MAX_FUTURE_TIME_SECS - 1);
    let genesis = TestShareBlockBuilder::new()
        .time(u32::try_from(now - 180).unwrap())
        .bits(CompactTarget::from_consensus(MAX_POOL_TARGET))
        .build();
    let (local, _local_dir) = setup_test_chain_store_handle(true).await;
    let (remote, _remote_dir) = setup_test_chain_store_handle(true).await;
    local.init_or_setup_genesis(genesis.clone()).await.unwrap();
    remote.init_or_setup_genesis(genesis.clone()).await.unwrap();
    let difficulty = PoolDifficulty::build(&local).unwrap();
    let parent = TestShareBlockBuilder::new()
        .prev_share_blockhash(genesis.block_hash().to_string())
        .time(u32::try_from(now).unwrap())
        .bits(difficulty.calculate_target_clamped(genesis.header.time, 0))
        .build();
    let parent_hash = parent.block_hash();
    let child = TestShareBlockBuilder::new()
        .prev_share_blockhash(parent_hash.to_string())
        .time(parent.header.time + 10)
        .bits(difficulty.calculate_target_clamped(parent.header.time, 1))
        .build();
    let child_hash = child.block_hash();
    confirm_test_block(&remote, &parent).await;
    confirm_test_block(&remote, &child).await;

    let validator = Arc::new(DefaultShareValidator::with_time_provider(
        difficulty,
        Arc::new(clock.clone()),
    ));
    let (fetcher_tx, fetcher_rx) = create_block_fetcher_channel();
    let (receiver_tx, receiver_rx) = create_block_receiver_channel();
    let (validation_tx, validation_rx) = create_validation_channel();
    let (organise_tx, organise_rx) = create_organise_channel();
    let (response_tx, response_rx) = create_response_worker_channel();
    let (swarm_tx, mut swarm_rx) = mpsc::channel(8);
    let (notify_tx, mut notify_rx) = mpsc::channel(2);
    let receiver = BlockReceiver::new(
        receiver_rx,
        validator.clone(),
        local.clone(),
        fetcher_tx.clone(),
        validation_tx.clone(),
    )
    .with_time_provider(Arc::new(clock.clone()));
    let responses = ResponseWorker::new(
        response_rx,
        local.clone(),
        swarm_tx.clone(),
        fetcher_tx.clone(),
        validation_tx.clone(),
        receiver_tx.clone(),
        validator.clone(),
        PeerSyncFrontiers::new(),
    );
    let validation = ValidationWorker::new(
        validation_rx,
        local.clone(),
        organise_tx,
        swarm_tx.clone(),
        difficulty,
    );
    let organiser = OrganiseWorker::new(
        organise_rx,
        validation_tx.clone(),
        local.clone(),
        notify_tx,
        metrics::start_metrics(),
        Arc::new(RwLock::new(PplnsWindow::new(local.network()))),
        validator.clone(),
    );
    tokio::spawn(receiver.run());
    tokio::spawn(responses.run());
    tokio::spawn(BlockFetcher::new(fetcher_rx, swarm_tx).run());
    tokio::spawn(validation.run());
    tokio::spawn(organiser.run());

    // Request handlers accept a generic response channel. Use () in place
    // of a libp2p substream and relay their actual messages to ResponseWorker.
    let peer = PeerId::random();
    let (outbound, mut messages) = mpsc::channel(4);
    let request_clock = clock.clone();
    let request = |request, chain_store_handle| RequestContext {
        peer,
        request,
        chain_store_handle,
        response_channel: (),
        swarm_tx: outbound.clone(),
        time_provider: request_clock.clone(),
        block_fetcher_handle: fetcher_tx.clone(),
        validation_tx: validation_tx.clone(),
        block_receiver_handle: receiver_tx.clone(),
        share_validator: validator.clone(),
    };

    // The pre-store gate drops the broadcast before chain-context validation.
    // Check the timestamp verdict independently on the very same share.
    let refusal = validator
        .validate_timestamp(&parent, &local, &clock)
        .unwrap_err();
    assert_eq!(refusal.kind(), FailureKind::Recoverable);
    handle_request(request(Message::ShareBlock(parent), local.clone()))
        .await
        .unwrap();
    assert!(matches!(
        messages.try_recv(),
        Ok(SwarmSend::Response((), Message::Ack))
    ));
    assert!(!local.share_block_exists(&parent_hash));
    assert!(matches!(
        local.get_block_metadata(&parent_hash),
        Err(StoreError::NotFound(_))
    ));
    assert!(messages.is_empty());

    handle_request(request(Message::ShareBlock(child), local.clone()))
        .await
        .unwrap();
    assert!(matches!(
        messages.try_recv(),
        Ok(SwarmSend::Response((), Message::Ack))
    ));
    assert!(!local.share_block_exists(&child_hash));
    let Ok(SwarmSend::Request(destination, headers @ Message::GetShareHeaders(..))) =
        messages.try_recv()
    else {
        panic!("missing parent did not trigger GetShareHeaders");
    };
    assert_eq!(destination, peer);
    handle_request(request(headers, remote.clone()))
        .await
        .unwrap();
    let Ok(SwarmSend::Response((), Message::ShareHeaders(batch))) = messages.try_recv() else {
        panic!("peer did not serve the requested headers");
    };
    // Await the handler directly so the clock cannot advance before the
    // first page has been processed. Both headers are still premature.
    assert_eq!(batch.len(), 2);
    handle_share_headers(
        peer,
        batch.clone(),
        local.clone(),
        outbound.clone(),
        fetcher_tx.clone(),
        validator.as_ref(),
        &mut HeaderSyncRetryTracker::new(),
    )
    .await
    .unwrap();
    assert!(messages.is_empty());
    assert!(matches!(
        local.get_block_metadata(&parent_hash),
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        local.get_block_metadata(&child_hash),
        Err(StoreError::NotFound(_))
    ));

    // The next sync can accept the same page once local time catches up.
    clock.set_since_epoch(now);
    response_tx
        .send(ResponseWorkerEvent {
            peer,
            response: Message::ShareHeaders(batch),
        })
        .await
        .unwrap();

    let wait = Duration::from_secs(5);
    let Some(SwarmSend::Request(destination, get_data @ Message::GetData(GetData::Block(hash)))) =
        timeout(wait, swarm_rx.recv())
            .await
            .expect("no GetData for missing parent")
    else {
        panic!("expected the fetcher's GetData request");
    };
    assert_eq!(destination, peer);
    assert_eq!(hash, parent_hash);
    assert!(local.has_status(&parent_hash, Status::HeaderValid));
    assert_eq!(local.get_candidate_at_height(2).unwrap(), child_hash);
    assert!(!local.share_block_exists(&parent_hash));
    assert!(!local.share_block_exists(&child_hash));

    handle_request(request(get_data, remote)).await.unwrap();
    let Ok(SwarmSend::Response((), response @ Message::ShareBlock(_))) = messages.try_recv() else {
        panic!("peer did not serve the requested parent");
    };
    response_tx
        .send(ResponseWorkerEvent { peer, response })
        .await
        .unwrap();

    // Both headers are candidates. The organiser notifies when confirmation
    // catches up to the candidate tip, regardless of validation task order.
    assert!(matches!(
        timeout(wait, notify_rx.recv())
            .await
            .expect("buffered child did not confirm"),
        Some(NotifyCmd::NewNotify)
    ));
    assert!(local.has_status(&parent_hash, Status::BlockValid));
    assert!(local.has_status(&child_hash, Status::BlockValid));
    assert_eq!(local.get_confirmed_at_height(1).unwrap(), parent_hash);
    assert_eq!(local.get_confirmed_at_height(2).unwrap(), child_hash);
}
