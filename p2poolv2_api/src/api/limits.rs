// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Per-listener HTTP admission and handler deadlines.

use axum::{
    Extension,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::Response,
};
use hashlink::LruCache;
use p2poolv2_lib::config::TrustedProxies;
use std::net::{IpAddr, SocketAddr};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::spawn_blocking;
use tokio::time::{Instant, timeout};

const MAX_IN_FLIGHT: usize = 64;
const MAX_CLIENTS: usize = 4096;
const HANDLER_TIMEOUT: Duration = Duration::from_secs(10);
const TOKEN_INTERVAL: Duration = Duration::from_millis(50); // 20 requests per second
const BURST: u32 = 100;

pub(super) struct RequestLimits {
    permits: Arc<Semaphore>,
    clients: mpsc::Sender<(IpAddr, oneshot::Sender<bool>)>,
    trusted_proxies: TrustedProxies,
    shed_total: AtomicU64,
}

impl RequestLimits {
    /// The bucket actor exits when the last router clone drops its sender.
    pub(super) fn new(trusted_proxies: TrustedProxies) -> Arc<Self> {
        let (clients, mut requests) =
            mpsc::channel::<(IpAddr, oneshot::Sender<bool>)>(MAX_IN_FLIGHT);
        tokio::spawn(async move {
            let mut buckets = LruCache::new(MAX_CLIENTS);
            while let Some((client, reply)) = requests.recv().await {
                let _ = reply.send(take_token(&mut buckets, client, Instant::now()));
            }
        });
        Arc::new(Self {
            permits: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            clients,
            trusted_proxies,
            shed_total: AtomicU64::new(0),
        })
    }

    /// Snapshot the count of requests rejected at the global limit.
    pub(super) fn shed_total(&self) -> u64 {
        self.shed_total.load(Ordering::Relaxed)
    }

    /// Shed excess work immediately. Only admitted handlers can queue a bucket check.
    async fn admit(&self, client: IpAddr) -> Result<OwnedSemaphorePermit, StatusCode> {
        let permit = self.permits.clone().try_acquire_owned().map_err(|_| {
            self.shed_total.fetch_add(1, Ordering::Relaxed);
            StatusCode::SERVICE_UNAVAILABLE
        })?;
        let (reply, decision) = oneshot::channel();
        self.clients
            .send((client, reply))
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if decision
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        {
            Ok(permit)
        } else {
            Err(StatusCode::TOO_MANY_REQUESTS)
        }
    }
}

/// Store the time each bucket will be full. Spending one token moves that
/// time forward by 50 ms, preserving fractional refills without a timer.
fn take_token(buckets: &mut LruCache<IpAddr, Instant>, client: IpAddr, now: Instant) -> bool {
    if let Some(full_at) = buckets.get_mut(&client) {
        let next = now.max(*full_at) + TOKEN_INTERVAL;
        if next > now + TOKEN_INTERVAL * BURST {
            return false;
        }
        *full_at = next;
    } else {
        buckets.insert(client, now + TOKEN_INTERVAL);
    }
    true
}

/// Resolve the client a request is charged to. Only a trusted peer can name
/// another address: walk `X-Forwarded-For` from the right, where proxies
/// append, and stop at the first hop that is not itself a trusted proxy.
/// Entries further left are client-supplied. A malformed hop, or a chain of
/// only trusted hops, charges the farthest trusted hop reached.
fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted_proxies: &TrustedProxies) -> IpAddr {
    let peer = peer.to_canonical();
    if !trusted_proxies.contains(peer) {
        return peer;
    }
    if !headers.contains_key("x-forwarded-for") {
        return headers
            .get("x-real-ip")
            .and_then(|value| parse_ip(value.as_bytes()))
            .unwrap_or(peer);
    }
    let walk = headers
        .get_all("x-forwarded-for")
        .iter()
        .rev()
        .flat_map(|line| line.as_bytes().rsplit(|byte| *byte == b','))
        .try_fold(peer, |nearest, hop| match parse_ip(hop) {
            Some(address) if trusted_proxies.contains(address) => ControlFlow::Continue(address),
            Some(client) => ControlFlow::Break(client),
            None => ControlFlow::Break(nearest),
        });
    match walk {
        ControlFlow::Continue(address) | ControlFlow::Break(address) => address,
    }
}

/// Parse one address from a header, with IPv4-mapped IPv6 as IPv4.
fn parse_ip(value: &[u8]) -> Option<IpAddr> {
    let address: IpAddr = str::from_utf8(value).ok()?.trim().parse().ok()?;
    Some(address.to_canonical())
}

/// Bound admission and handler time across all routes, including admin routes.
pub(super) async fn guard(
    State(limits): State<Arc<RequestLimits>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let client = client_ip(peer.ip(), request.headers(), &limits.trusted_proxies);
    timeout(HANDLER_TIMEOUT, async {
        let permit = Arc::new(limits.admit(client).await?);
        request.extensions_mut().insert(permit.clone());
        Ok(next.run(request).await)
    })
    .await
    .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
}

/// Synchronous store reads and JSON encoding must not block the deadline
/// timer. Keep the permit until the blocking work actually stops, even if
/// the caller disconnects or receives a timeout first.
pub(super) async fn store_read(
    Extension(permit): Extension<Arc<OwnedSemaphorePermit>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let (mut reply, result) = oneshot::channel();
    spawn_blocking(move || {
        let _permit = permit;
        Handle::current().block_on(async {
            // Skip queued reads and cancel async portions of a metrics scrape
            // if the outer deadline or the connection has already expired.
            tokio::select! {
                biased;
                _ = reply.closed() => {}
                response = next.run(request) => {
                    let _ = reply.send(response);
                }
            }
        });
    });
    result.await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, middleware, routing::get};
    use futures::{StreamExt, executor::block_on, stream};
    use http::Request as HttpRequest;
    use std::future::pending;
    use tokio::sync::{Notify, watch};
    use tokio::time::advance;
    use tower::ServiceExt;

    #[tokio::test(start_paused = true)]
    async fn burst_allows_100_then_refills_one_token_per_50_ms() {
        let peer = SocketAddr::from(([192, 0, 2, 1], 8080));
        let router =
            Router::new()
                .route("/", get(|| async {}))
                .layer(middleware::from_fn_with_state(
                    RequestLimits::new(TrustedProxies::new(&[], true).unwrap()),
                    guard,
                ));
        let app = router.clone().layer(Extension(ConnectInfo(peer)));

        let burst =
            stream::repeat_with(|| app.clone().oneshot(Request::new(Body::empty()))).take(100);
        assert!(
            burst
                .all(|response| async move { response.await.unwrap().status() == StatusCode::OK })
                .await
        );

        let mut spoofed = Request::new(Body::empty());
        spoofed
            .headers_mut()
            .insert("x-forwarded-for", "192.0.2.2".parse().unwrap());
        let rejected = app.clone().oneshot(spoofed).await.unwrap();
        assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);

        let proxy = SocketAddr::from(([127, 0, 0, 1], 8080));
        let proxied = router.layer(Extension(ConnectInfo(proxy)));
        let forwarded = HttpRequest::get("/")
            .header("x-forwarded-for", "192.0.2.1")
            .body(Body::empty())
            .unwrap();
        let same_client = proxied.clone().oneshot(forwarded).await.unwrap();
        assert_eq!(same_client.status(), StatusCode::TOO_MANY_REQUESTS);
        let independent = HttpRequest::get("/")
            .header("x-forwarded-for", "192.0.2.2")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            proxied.oneshot(independent).await.unwrap().status(),
            StatusCode::OK
        );

        advance(Duration::from_millis(49)).await;
        let early = app
            .clone()
            .oneshot(Request::new(Body::empty()))
            .await
            .unwrap();
        assert_eq!(early.status(), StatusCode::TOO_MANY_REQUESTS);
        advance(Duration::from_millis(1)).await;
        let recovered = app
            .clone()
            .oneshot(Request::new(Body::empty()))
            .await
            .unwrap();
        assert_eq!(recovered.status(), StatusCode::OK);
        let exhausted = app.oneshot(Request::new(Body::empty())).await.unwrap();
        assert_eq!(exhausted.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test(start_paused = true)]
    async fn request_65_is_shed_across_routes_until_a_handler_finishes() {
        let limits = RequestLimits::new(TrustedProxies::default());
        let reserved = limits.permits.try_acquire_many(63).unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let started = entered.clone();
        let finished = release.clone();
        let app = Router::new()
            .route(
                "/",
                get(move || async move {
                    started.notify_one();
                    finished.notified().await;
                }),
            )
            .route("/health", get(|| async {}))
            .layer(middleware::from_fn_with_state(limits.clone(), guard))
            .layer(Extension(ConnectInfo(SocketAddr::from((
                [192, 0, 2, 1],
                8080,
            )))));
        let last = tokio::spawn(app.clone().oneshot(Request::new(Body::empty())));
        entered.notified().await;
        let health = HttpRequest::get("/health").body(Body::empty()).unwrap();
        let rejected = app.clone().oneshot(health).await.unwrap();
        assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(limits.shed_total(), 1);
        release.notify_one();
        assert_eq!(last.await.unwrap().unwrap().status(), StatusCode::OK);
        let health = HttpRequest::get("/health").body(Body::empty()).unwrap();
        assert_eq!(app.oneshot(health).await.unwrap().status(), StatusCode::OK);
        drop(reserved);
        assert_eq!(limits.permits.available_permits(), 64);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_handler_times_out_at_ten_seconds_and_releases_permit() {
        let limits = RequestLimits::new(TrustedProxies::default());
        let app = Router::new()
            .route("/", get(pending::<()>))
            .layer(middleware::from_fn_with_state(limits.clone(), guard))
            .layer(Extension(ConnectInfo(SocketAddr::from((
                [192, 0, 2, 1],
                8080,
            )))));
        let start = Instant::now();
        let response = app.oneshot(Request::new(Body::empty())).await.unwrap();
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(start.elapsed(), Duration::from_secs(10));
        assert_eq!(limits.permits.available_permits(), 64);
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_store_read_keeps_its_slot_until_the_read_finishes() {
        let limits = RequestLimits::new(TrustedProxies::default());
        let entered = Arc::new(Notify::new());
        let started = entered.clone();
        let (release, mut read) = watch::channel(());
        let peer = SocketAddr::from(([192, 0, 2, 1], 8080));
        let app = Router::new()
            .route(
                "/",
                get(move || async move {
                    started.notify_one();
                    // Simulate a synchronous store call that cannot yield to Tokio.
                    let _ = block_on(read.changed());
                }),
            )
            .layer(middleware::from_fn(store_read))
            .layer(middleware::from_fn_with_state(limits.clone(), guard))
            .layer(Extension(ConnectInfo(peer)));
        let request = tokio::spawn(app.oneshot(Request::new(Body::empty())));
        entered.notified().await;
        advance(Duration::from_secs(11)).await;
        assert_eq!(
            request.await.unwrap().unwrap().status(),
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(limits.permits.available_permits(), 63);
        release.send(()).unwrap();
        let all_slots = limits.permits.acquire_many(64).await.unwrap();
        drop(all_slots);
        assert_eq!(limits.permits.available_permits(), 64);
    }

    #[test]
    fn only_opted_in_loopback_can_forward_the_last_hop() {
        let proxy = IpAddr::from([127, 0, 0, 1]);
        let remote = IpAddr::from([192, 0, 2, 1]);
        let untrusted = TrustedProxies::default();
        let loopback = TrustedProxies::new(&[], true).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", "192.0.2.2".parse().unwrap());
        assert_eq!(
            client_ip(proxy, &headers, &loopback),
            IpAddr::from([192, 0, 2, 2])
        );
        assert_eq!(client_ip(remote, &headers, &loopback), remote);
        headers.append("x-forwarded-for", "192.0.2.4".parse().unwrap());
        headers.append("x-forwarded-for", "192.0.2.3, 192.0.2.1".parse().unwrap());
        assert_eq!(client_ip(proxy, &headers, &untrusted), proxy);
        assert_eq!(client_ip(proxy, &headers, &loopback), remote);
        headers.append("x-forwarded-for", "invalid".parse().unwrap());
        assert_eq!(client_ip(proxy, &headers, &loopback), proxy);
    }

    #[tokio::test(start_paused = true)]
    async fn clients_behind_a_compose_proxy_have_independent_buckets() {
        let trusted = TrustedProxies::new(&["172.18.0.5".to_string()], false).unwrap();
        let proxy = SocketAddr::from(([172, 18, 0, 5], 8080));
        let app = Router::new()
            .route("/", get(|| async {}))
            .layer(middleware::from_fn_with_state(
                RequestLimits::new(trusted),
                guard,
            ))
            .layer(Extension(ConnectInfo(proxy)));

        let burst = stream::repeat_with(|| {
            let request = HttpRequest::get("/")
                .header("x-forwarded-for", "192.0.2.1")
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(request)
        })
        .take(100);
        assert!(
            burst
                .all(|response| async move { response.await.unwrap().status() == StatusCode::OK })
                .await
        );

        let exhausted = HttpRequest::get("/")
            .header("x-forwarded-for", "192.0.2.1")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(exhausted).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        let second_client = HttpRequest::get("/")
            .header("x-forwarded-for", "192.0.2.2")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(second_client).await.unwrap().status(),
            StatusCode::OK
        );
    }

    #[tokio::test(start_paused = true)]
    async fn untrusted_peer_cannot_rotate_buckets_with_forwarded_headers() {
        let trusted = TrustedProxies::new(&["172.18.0.5".to_string()], true).unwrap();
        let peer = SocketAddr::from(([203, 0, 113, 10], 8080));
        let app = Router::new()
            .route("/", get(|| async {}))
            .layer(middleware::from_fn_with_state(
                RequestLimits::new(trusted),
                guard,
            ))
            .layer(Extension(ConnectInfo(peer)));

        let burst = stream::iter(0..100).map(|host| {
            let request = HttpRequest::get("/")
                .header("x-forwarded-for", format!("192.0.2.{host}"))
                .header("x-real-ip", format!("192.0.2.{host}"))
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(request)
        });
        assert!(
            burst
                .all(|response| async move { response.await.unwrap().status() == StatusCode::OK })
                .await
        );

        let spoofed = HttpRequest::get("/")
            .header("x-forwarded-for", "192.0.2.200")
            .header("x-real-ip", "192.0.2.200")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(spoofed).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test(start_paused = true)]
    async fn client_supplied_forwarded_prefix_cannot_evade_the_bucket() {
        let trusted = TrustedProxies::new(&["172.18.0.5".to_string()], false).unwrap();
        let proxy = SocketAddr::from(([172, 18, 0, 5], 8080));
        let app = Router::new()
            .route("/", get(|| async {}))
            .layer(middleware::from_fn_with_state(
                RequestLimits::new(trusted),
                guard,
            ))
            .layer(Extension(ConnectInfo(proxy)));

        let burst = stream::iter(0..100).map(|host| {
            let request = HttpRequest::get("/")
                .header("x-forwarded-for", format!("198.51.100.{host}, 192.0.2.1"))
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(request)
        });
        assert!(
            burst
                .all(|response| async move { response.await.unwrap().status() == StatusCode::OK })
                .await
        );

        let evasion = HttpRequest::get("/")
            .header("x-forwarded-for", "198.51.100.200, 192.0.2.1")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(evasion).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        // The forged address was never charged.
        let impersonated = HttpRequest::get("/")
            .header("x-forwarded-for", "198.51.100.200")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(impersonated).await.unwrap().status(),
            StatusCode::OK
        );
    }

    #[test]
    fn rightmost_untrusted_hop_is_charged_across_a_proxy_chain() {
        let trusted =
            TrustedProxies::new(&["172.18.0.5".to_string(), "10.0.0.0/8".to_string()], false)
                .unwrap();
        let proxy = IpAddr::from([172, 18, 0, 5]);
        let client = IpAddr::from([192, 0, 2, 1]);
        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            "198.51.100.9, 192.0.2.1, 10.0.0.3".parse().unwrap(),
        );
        assert_eq!(client_ip(proxy, &headers, &trusted), client);
        // A second header line continues the same list.
        headers.append("x-forwarded-for", "10.0.0.2".parse().unwrap());
        assert_eq!(client_ip(proxy, &headers, &trusted), client);
    }

    #[test]
    fn forwarded_chain_of_only_trusted_hops_charges_the_farthest() {
        let trusted = TrustedProxies::new(&["10.0.0.0/8".to_string()], false).unwrap();
        let proxy = IpAddr::from([10, 0, 0, 1]);
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "10.0.0.3, 10.0.0.2".parse().unwrap());
        assert_eq!(
            client_ip(proxy, &headers, &trusted),
            IpAddr::from([10, 0, 0, 3])
        );
    }

    #[test]
    fn malformed_hop_charges_the_nearest_trusted_hop() {
        let trusted = TrustedProxies::new(&["10.0.0.0/8".to_string()], false).unwrap();
        let proxy = IpAddr::from([10, 0, 0, 1]);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "192.0.2.1, unknown, 10.0.0.2".parse().unwrap(),
        );
        assert_eq!(
            client_ip(proxy, &headers, &trusted),
            IpAddr::from([10, 0, 0, 2])
        );
    }

    #[test]
    fn ipv4_mapped_proxy_and_client_match_their_ipv4_addresses() {
        let trusted = TrustedProxies::new(&["172.18.0.5".to_string()], false).unwrap();
        let proxy = "::ffff:172.18.0.5".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "::ffff:192.0.2.1".parse().unwrap());
        assert_eq!(
            client_ip(proxy, &headers, &trusted),
            IpAddr::from([192, 0, 2, 1])
        );
    }

    #[test]
    fn compose_proxy_can_send_only_x_real_ip() {
        let trusted = TrustedProxies::new(&["172.18.0.5".to_string()], false).unwrap();
        let proxy = IpAddr::from([172, 18, 0, 5]);
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", "192.0.2.1".parse().unwrap());
        assert_eq!(
            client_ip(proxy, &headers, &trusted),
            IpAddr::from([192, 0, 2, 1])
        );
    }

    #[test]
    fn bucket_capacity_evicts_the_least_recently_used_client() {
        let mut buckets = LruCache::new(2);
        let active = IpAddr::from([192, 0, 2, 1]);
        let idle = IpAddr::from([192, 0, 2, 2]);
        let newcomer = IpAddr::from([192, 0, 2, 3]);
        let now = Instant::now();
        assert!(take_token(&mut buckets, active, now));
        assert!(take_token(&mut buckets, idle, now));
        assert!(take_token(&mut buckets, active, now));
        assert!(take_token(&mut buckets, newcomer, now));
        assert_eq!(buckets.len(), 2);
        assert!(buckets.contains_key(&active));
        assert!(!buckets.contains_key(&idle));
    }
}
