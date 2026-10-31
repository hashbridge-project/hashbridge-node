// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::api::endpoints::MAX_NUM_SHARES_IN_RESPONSE;
use crate::api::error::ApiError;
use crate::api::server::AppState;
use axum::{
    Json,
    extract::{Query, State},
};
use bitcoin::BlockHash;
use p2poolv2_lib::shares::payee::Payee;
use p2poolv2_lib::store::Store;
use p2poolv2_lib::store::dag_store::ShareInfo;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

/// Query parameters for the /shares endpoint.
#[derive(Deserialize)]
pub struct SharesQuery {
    /// Height to query up to (inclusive). Defaults to confirmed chain tip.
    pub to: Option<u32>,
    /// Number of shares going back from `to`. Defaults to 10.
    pub num: Option<u32>,
}

/// JSON response for the /shares endpoint.
#[derive(Serialize)]
pub struct SharesResponse {
    pub from_height: u32,
    pub to_height: u32,
    pub shares: Vec<SharesEntry>,
}

/// A confirmed share of the range with its payee list (TDR 05).
#[derive(Serialize)]
pub struct SharesEntry {
    #[serde(flatten)]
    pub share: ShareInfo,
    /// The root of the share's payee list its header commits, hex.
    pub payee_root: String,
    /// The share's payee list in list order, `[]` for an empty list. Null
    /// when the body is not stored: pruned, or not yet received.
    pub payees: Option<Vec<Payee>>,
}

/// Add each share's payee root, from its header, and payee list, from its
/// body.
fn with_payee_lists(store: &Store, shares: Vec<ShareInfo>) -> Result<Vec<SharesEntry>, ApiError> {
    let blockhashes: Vec<BlockHash> = shares.iter().map(|share| share.blockhash).collect();
    let roots: HashMap<BlockHash, String> = store
        .get_share_headers(&blockhashes)
        .map_err(|error| ApiError::ServerError(format!("Failed to read share headers: {error}")))?
        .into_iter()
        .map(|(blockhash, header)| (blockhash, header.coinbase_proof.payee_root.to_string()))
        .collect();
    shares
        .into_iter()
        .map(|share| {
            let payee_root = roots.get(&share.blockhash).cloned().ok_or_else(|| {
                ApiError::ServerError(format!("Share header {} not found", share.blockhash))
            })?;
            let payees = store.get_payee_list(&share.blockhash).map_err(|error| {
                ApiError::ServerError(format!(
                    "Failed to read payee list for {}: {error}",
                    share.blockhash
                ))
            })?;
            Ok(SharesEntry {
                share,
                payee_root,
                payees,
            })
        })
        .collect()
}

/// Returns confirmed shares and their uncles for a height range.
///
/// The response includes height and blockhash, to be used by block
/// explorers, and each share's payee root and list, which hubs read. The
/// share_headers endpoint instead returns raw share headers and optional
/// merkle branches.
pub(crate) async fn shares(
    State(state): State<Arc<AppState>>,
    Query(query): Query<SharesQuery>,
) -> Result<Json<SharesResponse>, ApiError> {
    let chain_store_handle = &state.chain_store_handle;
    let num = query.num.unwrap_or(10);

    if !(1..=MAX_NUM_SHARES_IN_RESPONSE).contains(&num) {
        return Err(ApiError::BadRequest(format!(
            "num must be between 1 and {MAX_NUM_SHARES_IN_RESPONSE}, got {num}"
        )));
    }

    let tip_height = chain_store_handle
        .get_tip_height()
        .map_err(|error| ApiError::ServerError(format!("Failed to get tip height: {error}")))?
        .ok_or_else(|| ApiError::NotFound("No confirmed chain tip found".to_string()))?;

    let to_height = match query.to {
        Some(height) => {
            if height > tip_height {
                tip_height
            } else {
                height
            }
        }
        None => tip_height,
    };

    let from_height = to_height.saturating_sub(num.saturating_sub(1));

    let store = chain_store_handle.store_handle().store();
    let shares = store
        .query_shares(from_height, to_height)
        .map_err(|error| ApiError::ServerError(format!("Failed to query shares: {error}")))?;
    let shares = with_payee_lists(store, shares)?;

    Ok(Json(SharesResponse {
        from_height,
        to_height,
        shares,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::server::{AppConfig, AppState};
    use axum::extract::{Query, State};
    use p2poolv2_lib::accounting::stats::metrics;
    use p2poolv2_lib::monitoring_events::create_monitoring_event_channel;
    use p2poolv2_lib::node::actor::NodeHandle;
    use p2poolv2_lib::shares::payee::payee_root;
    use p2poolv2_lib::stratum::work::tracker::start_tracker_actor;
    use p2poolv2_lib::test_utils::{
        TestShareBlockBuilder, confirm_test_block, genesis_for_tests, setup_test_chain_store_handle,
    };

    async fn build_test_state(node_handle: NodeHandle) -> (Arc<AppState>, tempfile::TempDir) {
        let (chain_store_handle, temp_dir) = setup_test_chain_store_handle(true).await;
        let metrics_temp = tempfile::tempdir().unwrap();
        let metrics_handle =
            metrics::start_metrics(metrics_temp.path().to_str().unwrap().to_string())
                .await
                .unwrap();
        let tracker_handle = start_tracker_actor();
        let state = Arc::new(AppState {
            app_config: AppConfig {
                pool_signature_length: 0,
                network: bitcoin::Network::Signet,
                cors_allowed: false,
            },
            chain_store_handle,
            metrics_handle,
            tracker_handle,
            node_handle,
            monitoring_event_sender: create_monitoring_event_channel().0,
            auth_user: None,
            auth_token: None,
        });
        (state, temp_dir)
    }

    #[tokio::test]
    async fn test_shares_rejects_num_zero() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(SharesQuery {
            to: None,
            num: Some(0),
        });

        let result = shares(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_shares_rejects_num_above_max() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(SharesQuery {
            to: None,
            num: Some(1001),
        });

        let result = shares(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_shares_accepts_num_at_max() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let query = Query(SharesQuery {
            to: None,
            num: Some(100),
        });

        let result = shares(State(state), query).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_shares_returns_not_found_on_empty_store() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(SharesQuery {
            to: None,
            num: None,
        });

        let result = shares(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_shares_with_genesis() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let query = Query(SharesQuery {
            to: Some(0),
            num: Some(1),
        });

        let result = shares(State(state), query).await;
        assert!(result.is_ok());

        let response = result.unwrap().0;
        assert_eq!(response.from_height, 0);
        assert_eq!(response.to_height, 0);
        assert!(!response.shares.is_empty());
    }

    /// Every entry of the range carries its payee root and list, in list
    /// order, `[]` for an empty one: the hub reads lists this way.
    #[tokio::test]
    async fn test_shares_entries_carry_payee_root_and_payees() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;
        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();
        let payees = vec![
            Payee {
                script: bitcoin::ScriptBuf::from_hex(
                    "00141111111111111111111111111111111111111111",
                )
                .unwrap(),
                part: 7,
            },
            Payee {
                script: bitcoin::ScriptBuf::from_hex(
                    "51202222222222222222222222222222222222222222222222222222222222222222",
                )
                .unwrap(),
                part: 1 << 30,
            },
        ];
        let block = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .time(1_700_000_001)
            .payees(payees.clone())
            .build();
        confirm_test_block(&state.chain_store_handle, &block).await;

        let query = Query(SharesQuery {
            to: Some(1),
            num: Some(2),
        });
        let response = shares(State(state), query).await.unwrap().0;

        let json = serde_json::to_value(&response).unwrap();
        let entries = json["shares"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["blockhash"], block.block_hash().to_string());
        assert_eq!(entries[0]["payee_root"], payee_root(&payees).to_string());
        assert_eq!(
            entries[0]["payees"],
            serde_json::json!([
                {"script": "00141111111111111111111111111111111111111111", "part": 7},
                {
                    "script": "51202222222222222222222222222222222222222222222222222222222222222222",
                    "part": 1073741824u32
                },
            ])
        );
        assert_eq!(entries[1]["blockhash"], genesis.block_hash().to_string());
        assert_eq!(entries[1]["payees"], serde_json::json!([]));
        assert_eq!(entries[1]["payee_root"], payee_root(&[]).to_string());
    }

    #[tokio::test]
    async fn test_shares_defaults_num_to_ten() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let query = Query(SharesQuery {
            to: None,
            num: None,
        });

        let result = shares(State(state), query).await;
        assert!(result.is_ok());

        let response = result.unwrap().0;
        assert_eq!(response.from_height, 0);
        assert_eq!(response.to_height, 0);
    }

    #[tokio::test]
    async fn test_shares_clamps_to_height_to_tip() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let query = Query(SharesQuery {
            to: Some(9999),
            num: Some(1),
        });

        let result = shares(State(state), query).await;
        assert!(result.is_ok());

        let response = result.unwrap().0;
        // to_height should be clamped to tip (0)
        assert_eq!(response.to_height, 0);
    }
}
