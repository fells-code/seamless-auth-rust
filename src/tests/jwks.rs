//! The JWKS cache under a slow key endpoint (#25).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::routing::get;
use serde_json::json;

use super::*;
use crate::jwks::JwksCache;

const SLOW_FETCH: Duration = Duration::from_secs(3);

/// A JWKS endpoint that answers the first fetch at once and every later one
/// after `SLOW_FETCH`.
async fn slow_jwks() -> (String, Arc<AtomicUsize>) {
    let fetches = Arc::new(AtomicUsize::new(0));
    let counter = fetches.clone();
    let app = Router::new().route(
        "/jwks",
        get(move || {
            let counter = counter.clone();
            async move {
                if counter.fetch_add(1, Ordering::SeqCst) > 0 {
                    tokio::time::sleep(SLOW_FETCH).await;
                }
                json_reply(
                    200,
                    json!({ "keys": [{ "kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig", "n": TEST_KEY_N.trim(), "e": "AQAB" }] }),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/jwks", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, fetches)
}

#[tokio::test]
async fn a_cached_kid_does_not_wait_on_a_slow_refetch() {
    let (url, fetches) = slow_jwks().await;
    let cache = Arc::new(JwksCache::at(url, reqwest::Client::new()));
    cache.key("k1").await.unwrap();
    cache.backdate_attempt().await;

    let unknown = {
        let cache = cache.clone();
        tokio::spawn(async move { cache.key("forged").await })
    };
    while fetches.load(Ordering::SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let started = Instant::now();
    let cached = tokio::time::timeout(Duration::from_millis(500), cache.key("k1")).await;
    assert!(
        matches!(cached, Ok(Ok(_))),
        "a cached, fresh kid waited {:?} behind the refetch",
        started.elapsed()
    );

    assert!(unknown.await.unwrap().is_err());
}

#[tokio::test]
async fn unknown_kids_share_one_refetch() {
    let (url, fetches) = slow_jwks().await;
    let cache = Arc::new(JwksCache::at(url, reqwest::Client::new()));
    cache.key("k1").await.unwrap();
    cache.backdate_attempt().await;

    let lookups: Vec<_> = (0..5)
        .map(|i| {
            let cache = cache.clone();
            tokio::spawn(async move { cache.key(&format!("forged-{i}")).await })
        })
        .collect();
    for lookup in lookups {
        assert!(lookup.await.unwrap().is_err());
    }

    assert_eq!(fetches.load(Ordering::SeqCst), 2);
}

/// A JWKS endpoint that publishes `key` (merged over the test key) until
/// `failing` is set, then answers 503. It also counts fetches.
async fn jwks_serving(
    key: serde_json::Value,
) -> (String, Arc<std::sync::atomic::AtomicBool>, Arc<AtomicUsize>) {
    let failing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fetches = Arc::new(AtomicUsize::new(0));
    let flag = failing.clone();
    let counter = fetches.clone();
    let mut jwk = json!({ "kty": "RSA", "kid": "k1", "n": TEST_KEY_N.trim(), "e": "AQAB" });
    for (k, v) in key.as_object().unwrap() {
        jwk[k] = v.clone();
    }
    let app = Router::new().route(
        "/jwks",
        get(move || {
            let flag = flag.clone();
            let jwk = jwk.clone();
            counter.fetch_add(1, Ordering::SeqCst);
            async move {
                if flag.load(Ordering::SeqCst) {
                    // A key marked "hang" stands for an endpoint that never
                    // answers once it fails, so the fetch runs to its timeout.
                    if jwk.get("hang").is_some() {
                        tokio::time::sleep(Duration::from_secs(6)).await;
                    }
                    json_reply(503, json!({}))
                } else {
                    json_reply(200, json!({ "keys": [jwk] }))
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/jwks", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, failing, fetches)
}

fn first_party_token() -> String {
    sign_rs256(json!({ "iss": "https://auth.example.test", "aud": "app", "sub": "u1" }))
}

async fn verify(cache: &JwksCache) -> Result<crate::jwt::Claims, String> {
    cache
        .verify(&first_party_token(), "https://auth.example.test", "app")
        .await
}

#[tokio::test]
async fn a_stale_key_set_verifies_only_up_to_the_limit() {
    let (url, failing, _) = jwks_serving(json!({ "alg": "RS256", "use": "sig" })).await;
    let cache = JwksCache::at(url, reqwest::Client::new());
    assert!(verify(&cache).await.is_ok());
    failing.store(true, Ordering::SeqCst);

    cache.backdate_fetch(Duration::from_secs(30 * 60)).await;
    assert!(
        verify(&cache).await.is_ok(),
        "a stale set under the limit stops verifying when the refetch fails"
    );

    cache.backdate_fetch(Duration::from_secs(61 * 60)).await;
    assert!(
        verify(&cache).await.is_err(),
        "a set past the stale limit still verifies"
    );
    assert!(
        verify(&cache).await.is_err(),
        "a set past the stale limit verifies while a refetch is not due"
    );

    failing.store(false, Ordering::SeqCst);
    cache.backdate_attempt().await;
    assert!(verify(&cache).await.is_ok());
}

#[tokio::test]
async fn first_party_tokens_need_a_key_published_for_rs256_signatures() {
    for (key, accepted) in [
        (json!({ "alg": "RS256", "use": "sig" }), true),
        (json!({}), true),
        (json!({ "use": "enc" }), false),
        (json!({ "alg": "RS512" }), false),
        (json!({ "alg": "RSA-OAEP", "use": "enc" }), false),
    ] {
        let (url, _, _) = jwks_serving(key.clone()).await;
        let cache = JwksCache::at(url, reqwest::Client::new());
        assert_eq!(verify(&cache).await.is_ok(), accepted, "key {key}");
    }
}

#[tokio::test]
async fn callers_queued_behind_a_timed_out_fetch_do_not_fetch_again() {
    let (url, failing, fetches) = jwks_serving(json!({ "hang": true })).await;
    let cache = Arc::new(JwksCache::at(url, reqwest::Client::new()));
    assert!(verify(&cache).await.is_ok());
    failing.store(true, Ordering::SeqCst);
    cache.backdate_fetch(Duration::from_secs(61 * 60)).await;

    let lookups: Vec<_> = (0..5)
        .map(|_| {
            let cache = cache.clone();
            tokio::spawn(async move { verify(&cache).await })
        })
        .collect();
    for lookup in lookups {
        assert!(lookup.await.unwrap().is_err());
    }
    assert_eq!(fetches.load(Ordering::SeqCst), 2);
}
