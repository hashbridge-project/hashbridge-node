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
use bitcoin::TxMerkleNode;
use p2poolv2_lib::shares::share_block::ShareHeader;
use p2poolv2_lib::store::writer::StoreError;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Query parameters for the /share_headers endpoint.
#[derive(Deserialize)]
pub struct ShareHeadersQuery {
    /// Height to query up to (inclusive). Defaults to confirmed chain tip.
    pub to: Option<u32>,
    /// Number of headers going back from `to`. Defaults to 10.
    pub num: Option<u32>,
    /// Include template merkle branches in the response.
    pub template_merkle_branches: Option<bool>,
}

/// A share header entry with optional merkle branch data.
#[derive(Serialize)]
pub struct ShareHeaderEntry {
    #[serde(flatten)]
    pub header: ShareHeader,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_merkle_branches: Option<Vec<TxMerkleNode>>,
}

/// JSON response for the /share_headers endpoint.
#[derive(Serialize)]
pub struct ShareHeadersResponse {
    pub from_height: u32,
    pub to_height: u32,
    pub headers: Vec<ShareHeaderEntry>,
}

/// Returns raw share headers for a confirmed height range, ordered ascending.
///
/// Return every confirmed header. Only attach branches for retained bodies.
///
/// The /shares response in contrast, includes height and blockhash,
/// to be used by block explorers.
pub(crate) async fn share_headers(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ShareHeadersQuery>,
) -> Result<Json<ShareHeadersResponse>, ApiError> {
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

    let include_merkle_branches = query.template_merkle_branches.unwrap_or(false);

    let store = chain_store_handle.store_handle().store();

    let raw_headers = store
        .query_share_headers(from_height, to_height)
        .map_err(|error| match &error {
            StoreError::NotFound(_) => {
                ApiError::NotFound(format!("Share headers not found: {error}"))
            }
            _ => ApiError::ServerError(format!("Failed to query share headers: {error}")),
        })?;

    let mut headers = Vec::with_capacity(raw_headers.len());
    for header in raw_headers {
        let template_merkle_branches = if include_merkle_branches {
            let hash = header.block_hash();
            store
                .get_bitcoin_coinbase(&hash)
                .and_then(|body| {
                    body.map(|_| store.get_template_merkle_branches(&hash))
                        .transpose()
                })
                .map_err(|error| {
                    ApiError::ServerError(format!("Failed to query share body: {error}"))
                })?
        } else {
            None
        };
        headers.push(ShareHeaderEntry {
            header,
            template_merkle_branches,
        });
    }

    Ok(Json(ShareHeadersResponse {
        from_height,
        to_height,
        headers,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::server::{AppConfig, AppState};
    use axum::extract::{Query, State};
    use p2poolv2_lib::accounting::stats::metrics;
    use p2poolv2_lib::node::actor::NodeHandle;
    use p2poolv2_lib::stratum::work::tracker::start_tracker_actor;
    use p2poolv2_lib::test_utils::{
        build_confirmed_test_chain, genesis_for_tests, setup_test_chain_store_handle,
    };

    async fn build_test_state(node_handle: NodeHandle) -> (Arc<AppState>, tempfile::TempDir) {
        let (chain_store_handle, temp_dir) = setup_test_chain_store_handle(true).await;
        let metrics_handle = metrics::start_metrics();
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
            auth_user: None,
            auth_token: None,
        });
        (state, temp_dir)
    }

    #[tokio::test]
    async fn test_share_headers_rejects_num_zero() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(ShareHeadersQuery {
            to: None,
            num: Some(0),
            template_merkle_branches: None,
        });

        let result = share_headers(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_share_headers_rejects_num_above_max() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(ShareHeadersQuery {
            to: None,
            num: Some(1001),
            template_merkle_branches: None,
        });

        let result = share_headers(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_share_headers_with_genesis() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let query = Query(ShareHeadersQuery {
            to: Some(0),
            num: Some(1),
            template_merkle_branches: None,
        });

        let result = share_headers(State(state), query).await;
        assert!(result.is_ok());

        let response = serde_json::to_value(result.unwrap().0).unwrap();
        assert_eq!(response["from_height"], 0);
        assert_eq!(response["to_height"], 0);
        assert_eq!(response["headers"].as_array().unwrap().len(), 1);
        // ShareHeaderEntry flattens the header, so its fields sit at the top
        // level of the entry.
        assert_eq!(
            response["headers"][0]["prev_share_blockhash"],
            genesis.header.prev_share_blockhash.to_string()
        );
        assert!(response["headers"][0]["template_merkle_branches"].is_null());
    }

    #[tokio::test]
    async fn pruned_body_omits_only_its_own_branches() {
        let (state, _temp_dir) = build_test_state(NodeHandle::new_for_test()).await;
        let blocks = build_confirmed_test_chain(&state.chain_store_handle, 2).await;
        state
            .chain_store_handle
            .store_handle()
            .prune_block_bodies_chunk(1, 2)
            .await
            .unwrap();
        let query = Query(ShareHeadersQuery {
            to: Some(2),
            num: Some(2),
            template_merkle_branches: Some(true),
        });
        let response = share_headers(State(state), query).await.unwrap().0;
        assert_eq!(response.headers.len(), 2);
        assert_eq!(
            response.headers[0].header.block_hash(),
            blocks[1].block_hash()
        );
        assert!(response.headers[0].template_merkle_branches.is_none());
        assert_eq!(
            response.headers[1].template_merkle_branches.as_ref(),
            Some(&blocks[2].template_merkle_branches)
        );
    }

    #[tokio::test]
    async fn test_share_headers_with_template_merkle_branches() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let query = Query(ShareHeadersQuery {
            to: Some(0),
            num: Some(1),
            template_merkle_branches: Some(true),
        });

        let result = share_headers(State(state), query).await;
        assert!(result.is_ok());

        let response = serde_json::to_value(result.unwrap().0).unwrap();
        assert_eq!(response["from_height"], 0);
        assert_eq!(response["to_height"], 0);
        assert_eq!(response["headers"].as_array().unwrap().len(), 1);
        assert_eq!(
            response["headers"][0]["prev_share_blockhash"],
            genesis.header.prev_share_blockhash.to_string()
        );
        assert_eq!(
            response["headers"][0]["template_merkle_branches"],
            serde_json::to_value(&genesis.template_merkle_branches).unwrap()
        );
    }
}
