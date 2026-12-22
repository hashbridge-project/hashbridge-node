// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use base64::Engine;
use futures::{StreamExt, stream};
use p2poolv2_api::api::error::ApiError;
use p2poolv2_api::start_api_server;
use p2poolv2_lib::accounting::stats::metrics::start_metrics;
use p2poolv2_lib::config::ApiConfig;
use p2poolv2_lib::config::rules::{MAX_PAYEES, MAX_UNCLES, RULESET_VERSION};
use p2poolv2_lib::node::actor::NodeHandle;
use p2poolv2_lib::stratum::work::tracker::start_tracker_actor;
use p2poolv2_lib::test_utils::{build_confirmed_test_chain, setup_test_chain_store_handle};
use reqwest::{Client, StatusCode, header};
use std::io::ErrorKind;
use tokio::time::{Duration, sleep};

#[tokio::test]
async fn test_api_server_without_authentication() -> Result<(), ApiError> {
    let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

    let tracker_handle = start_tracker_actor();
    // Start metrics actor
    let metrics_handle = start_metrics();

    let api_config = ApiConfig {
        hostname: "127.0.0.1".into(),
        port: 0,
        auth_user: None,
        auth_token: None,
        auth_password: None,
        cors_allowed: false,
        trust_loopback_proxy: false,
        trusted_proxies: Vec::new(),
    };

    // Start API server with the new signature
    let node_handle = NodeHandle::new_for_test();
    let (shutdown_tx, actual_port) = start_api_server(
        api_config.clone(),
        chain_store_handle.clone(),
        metrics_handle,
        tracker_handle,
        node_handle,
        bitcoin::Network::Signet,
        Some("p2poolv2".to_string()),
    )
    .await
    .map_err(|e| ApiError::ServerError(e.to_string()))?;

    let client = Client::new();
    let base = format!("http://127.0.0.1:{actual_port}");

    // Check /health endpoint
    let response = client
        .get(format!("{base}/health"))
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    assert!(
        response.status().is_success(),
        "Health endpoint did not return 200 OK"
    );
    let body = response
        .text()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({
            "ok": true, "reason": null,
            "ruleset_version": RULESET_VERSION, "max_payees": MAX_PAYEES, "max_uncles": MAX_UNCLES
        })
    );

    chain_store_handle.flag_heavier_fork();
    chain_store_handle.flag_heavier_fork();
    let degraded = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(degraded.status().as_u16(), 503);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&degraded.text().await.unwrap()).unwrap(),
        serde_json::json!({
            "ok": false, "reason": "unresolvable_heavier_fork",
            "ruleset_version": RULESET_VERSION, "max_payees": MAX_PAYEES, "max_uncles": MAX_UNCLES
        })
    );
    let response = client.get(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "GET /metrics");
    let response = client.get(format!("{base}/peers")).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "GET /peers");
    let response = client
        .get(format!("{base}/blocked_ips"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "GET /blocked_ips"
    );

    // Send shutdown signal
    let _ = shutdown_tx.send(());

    // Give server a moment to shut down
    sleep(Duration::from_millis(200)).await;

    let result = client.get(format!("{base}/health")).send().await;

    assert!(
        result.is_err(),
        "API server should not respond after shutdown"
    );

    Ok(())
}

#[tokio::test]
async fn test_api_server_with_authentication() -> Result<(), ApiError> {
    let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
    let tracker_handle = start_tracker_actor();
    // Start metrics actor
    let metrics_handle = start_metrics();

    build_confirmed_test_chain(&chain_store_handle, 1).await;

    // Known test credentials from gen_auth with fixed salt
    // Generated with: gen_auth testuser testpassword
    // This is a test token with salt=0123456789abcdef0123456789abcdef
    let test_salt = "0123456789abcdef0123456789abcdef";
    let test_password = "testpassword";

    // Pre-computed HMAC-SHA256 for salt=0123456789abcdef0123456789abcdef, password=testpassword
    let test_hmac = "ae9b643bfa9f224a9c11accafec1ab89c3851c54ac036af2ac7f5b7a7d064fcb";
    let test_token = format!("{test_salt}${test_hmac}");

    let api_config = ApiConfig {
        hostname: "127.0.0.1".into(),
        port: 0,
        auth_user: Some("testuser".to_string()),
        auth_token: Some(test_token),
        auth_password: None,
        cors_allowed: false,
        trust_loopback_proxy: false,
        trusted_proxies: Vec::new(),
    };

    // Start API server with authentication
    let node_handle = NodeHandle::new_for_test();
    let (shutdown_tx, actual_port) = start_api_server(
        api_config.clone(),
        chain_store_handle.clone(),
        metrics_handle,
        tracker_handle,
        node_handle,
        bitcoin::Network::Signet,
        Some("p2poolv2".to_string()),
    )
    .await
    .map_err(|e| ApiError::ServerError(e.to_string()))?;

    let client = Client::new();
    let base = format!("http://127.0.0.1:{actual_port}");

    // Test 1: Public read-only health route succeeds without auth (R3/E1 split)
    let response = client
        .get(format!("{base}/health"))
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    assert!(
        response.status().is_success(),
        "Public read-only /health route should return 200 OK without auth"
    );

    let response = client
        .get(format!("{base}/chain_info"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "GET /chain_info");
    let response = client.get(format!("{base}/shares")).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "GET /shares");
    let response = client
        .get(format!("{base}/share_headers"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "GET /share_headers");
    let response = client
        .get(format!("{base}/share?height=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "GET /share?height=1");

    let response = client.get(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "GET /metrics");
    let response = client.get(format!("{base}/peers")).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "GET /peers");
    let response = client
        .post(format!("{base}/blocked_ips"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "POST /blocked_ips"
    );
    let response = client
        .delete(format!("{base}/blocked_ips"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "DELETE /blocked_ips"
    );

    let response = client
        .get(format!("{base}/blocked_ips"))
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "Admin route without auth should return 401"
    );

    // Test 3: Admin route with invalid credentials should fail
    let invalid_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("testuser:wrongpassword")
    );
    let response = client
        .get(format!("{base}/blocked_ips"))
        .header(header::AUTHORIZATION, invalid_auth)
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "Admin route with invalid password should return 401"
    );

    // Test 4: Admin route with valid credentials should succeed
    let valid_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("testuser:{test_password}"))
    );
    let response = client
        .get(format!("{base}/blocked_ips"))
        .header(header::AUTHORIZATION, valid_auth.clone())
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    assert!(
        response.status().is_success(),
        "Admin route with valid auth should return 200 OK"
    );

    // Also verify /health still returns expected JSON payload
    let response = client
        .get(format!("{base}/health"))
        .header(header::AUTHORIZATION, valid_auth.clone())
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;
    assert!(
        response.status().is_success(),
        "Health route with valid auth should return 200 OK"
    );
    let body = response
        .text()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({
            "ok": true, "reason": null,
            "ruleset_version": RULESET_VERSION, "max_payees": MAX_PAYEES, "max_uncles": MAX_UNCLES
        })
    );

    let response = client
        .get(format!("{base}/peers"))
        .basic_auth("testuser", Some(test_password))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "GET /peers");

    chain_store_handle.flag_heavier_fork();
    let response = client
        .get(format!("{base}/metrics"))
        .header(header::AUTHORIZATION, valid_auth)
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    assert!(
        response.status().is_success(),
        "Metrics endpoint with valid auth should return 200 OK"
    );

    let metrics = response.text().await.unwrap();
    assert!(metrics.contains("p2pool_api_requests_shed_total 0\n"));
    assert!(metrics.contains("p2pool_unresolvable_heavier_fork_total 1\n"));
    assert!(metrics.contains("# TYPE p2pool_pplns_folded_scripts gauge\n"));
    assert!(metrics.contains("p2pool_pplns_folded_scripts 0\n"));
    assert!(metrics.contains("p2pool_pplns_dropped_weight 0\n"));

    let _ = shutdown_tx.send(());
    Ok(())
}

/// The listed proxy, not the loopback flag, is what admits forwarded headers.
#[tokio::test]
async fn test_api_server_rate_limits_each_client_behind_a_trusted_proxy() {
    let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
    let api_config = ApiConfig {
        hostname: "127.0.0.1".into(),
        port: 0,
        auth_user: None,
        auth_token: None,
        auth_password: None,
        cors_allowed: false,
        trust_loopback_proxy: false,
        trusted_proxies: vec!["127.0.0.1".to_string()],
    };
    let (shutdown_tx, actual_port) = start_api_server(
        api_config,
        chain_store_handle,
        start_metrics(),
        start_tracker_actor(),
        NodeHandle::new_for_test(),
        bitcoin::Network::Signet,
        None,
    )
    .await
    .unwrap();
    let client = Client::new();
    let url = format!("http://127.0.0.1:{actual_port}/health");

    // 100 burst tokens plus 20 per second: 400 requests outrun the refill
    // unless they take 15 seconds.
    let exhausted = stream::repeat_with(|| {
        client
            .get(&url)
            .header("x-forwarded-for", "192.0.2.1")
            .send()
    })
    .take(400)
    .buffer_unordered(16)
    .any(|response| async move { response.unwrap().status() == StatusCode::TOO_MANY_REQUESTS })
    .await;
    assert!(exhausted, "first client should exhaust its bucket");

    let second_client = client
        .get(&url)
        .header("x-forwarded-for", "192.0.2.2")
        .send()
        .await
        .unwrap();
    assert_eq!(second_client.status(), StatusCode::OK);
    let _ = shutdown_tx.send(());
}

#[tokio::test]
async fn test_api_server_refuses_a_malformed_trusted_proxy() {
    let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
    let api_config = ApiConfig {
        hostname: "127.0.0.1".into(),
        port: 0,
        auth_user: None,
        auth_token: None,
        auth_password: None,
        cors_allowed: false,
        trust_loopback_proxy: false,
        trusted_proxies: vec!["172.16.0.0/40".to_string()],
    };
    let error = start_api_server(
        api_config,
        chain_store_handle,
        start_metrics(),
        start_tracker_actor(),
        NodeHandle::new_for_test(),
        bitcoin::Network::Signet,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}
