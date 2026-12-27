//! Public-API contract tests for `JwksResolver`, `HttpJwksFetcher`, and `MonotonicClock`.
#![cfg(feature = "oidc")]

use std::{
  collections::VecDeque,
  sync::{
    Arc, Mutex as StdMutex,
    atomic::{AtomicUsize, Ordering},
  },
  time::{Duration, Instant},
};

use async_trait::async_trait;
use jsonwebtoken::Algorithm;
use rath::{
  HttpJwksFetcher, JwksCachePolicy, JwksFetch, JwksFetchError, JwksFetcher, JwksResolver,
  MonotonicClock, RathError, SystemMonotonicClock,
};
use serde_json::json;
use tokio::{
  io::{AsyncReadExt as _, AsyncWriteExt as _},
  net::TcpListener,
  sync::Notify,
};
use url::Url;

const RSA_MODULUS: &str = concat!(
  "wzdDycZtaxRIGVBCu9XF0RCf6E23EAetUSHnZBu_5oynO2pvzTWiAlAZC0WNvsOvj4g054XtYSR7Uksa",
  "Sd0B8KDf1RwJZsgQQkcEkrsDPtJ6IuobrJ3CvcPrfLUZBmq3SnqLKeZ5CZYxNBa2LrWmhMs09Eg371jh",
  "tS9uVS7Ho3u5yY32JRakzUMm0OGWbj0ybu9WpwBfQ-7dXWdveTi8tDpl0anHg8sebnNM9QSsm-9SSO2U",
  "QPJFHgwim25oKIjO4SKWuoyIRhzsEaIOYTul1iapoH2du2iJXOPkkS6m2VYTBUsKJghEjur_2bWwk9cl",
  "NvRIdd9xy1Zy2lDz5_-WRw",
);
const P256_X: &str = "N96-5OT0hoSBIsAwcMRp-u5w9ptGY8rt7BeH7mUwOKM";
const P256_Y: &str = "97KynGDvZvL--RimDNZfjG5grYlDIfqpvgSccGTNJ-I";
const ED25519_X: &str = "oFJsjwxi2ZWhuBPFLmyh9ij7fbs9DILIIchhIQjmsPE";

const DEFAULT_TTL: Duration = Duration::from_hours(1);
const MAX_TTL: Duration = Duration::from_hours(24);
const LKG_TTL: Duration = Duration::from_hours(24);
const FAILURE_BACKOFF: Duration = Duration::from_secs(5);

fn jwks_bytes(kids: &[&str]) -> Vec<u8> {
  serde_json::to_vec(&json!({
    "keys": kids.iter().map(|kid| json!({
      "alg": "RS256",
      "e": "AQAB",
      "kid": kid,
      "kty": "RSA",
      "n": RSA_MODULUS,
      "use": "sig",
    })).collect::<Vec<_>>()
  }))
  .expect("JWKS JSON serializes")
}

struct ManualClock {
  now: StdMutex<Instant>,
}

impl ManualClock {
  fn new(start: Instant) -> Self {
    Self {
      now: StdMutex::new(start),
    }
  }

  fn set(&self, instant: Instant) {
    *self.now.lock().expect("clock lock") = instant;
  }

  fn advance(&self, delta: Duration) {
    let mut guard = self.now.lock().expect("clock lock");
    *guard += delta;
  }
}

impl MonotonicClock for ManualClock {
  fn now(&self) -> Instant {
    *self.now.lock().expect("clock lock")
  }
}

struct ScriptedFetcher {
  responses: StdMutex<VecDeque<Result<JwksFetch, JwksFetchError>>>,
  seen_etags: StdMutex<Vec<Option<String>>>,
  calls: AtomicUsize,
}

impl ScriptedFetcher {
  fn new(responses: Vec<Result<JwksFetch, JwksFetchError>>) -> Self {
    Self {
      responses: StdMutex::new(responses.into()),
      seen_etags: StdMutex::new(Vec::new()),
      calls: AtomicUsize::new(0),
    }
  }

  fn call_count(&self) -> usize {
    self.calls.load(Ordering::SeqCst)
  }

  fn etags(&self) -> Vec<Option<String>> {
    self.seen_etags.lock().expect("etags lock").clone()
  }
}

#[async_trait]
impl JwksFetcher for ScriptedFetcher {
  async fn fetch(&self, etag: Option<String>) -> Result<JwksFetch, JwksFetchError> {
    self.calls.fetch_add(1, Ordering::SeqCst);
    self.seen_etags.lock().expect("etags lock").push(etag);
    self
      .responses
      .lock()
      .expect("responses lock")
      .pop_front()
      .expect("scripted JWKS response must exist")
  }
}

struct BarrierFetcher {
  calls: AtomicUsize,
  started: Notify,
  release: Notify,
  responses: StdMutex<VecDeque<Result<JwksFetch, JwksFetchError>>>,
  block_on_call: usize,
  timeout: Box<dyn Fn(usize) -> Option<Duration> + Send + Sync>,
  age: Duration,
}

impl BarrierFetcher {
  fn new(block_on_call: usize, responses: Vec<Result<JwksFetch, JwksFetchError>>) -> Self {
    Self {
      calls: AtomicUsize::new(0),
      started: Notify::new(),
      release: Notify::new(),
      responses: StdMutex::new(responses.into()),
      block_on_call,
      timeout: Box::new(|_| None),
      age: Duration::ZERO,
    }
  }

  fn call_count(&self) -> usize {
    self.calls.load(Ordering::SeqCst)
  }
}

#[async_trait]
impl JwksFetcher for BarrierFetcher {
  fn refresh_timeout(&self) -> Option<Duration> {
    (self.timeout)(self.call_count())
  }

  async fn fetch(&self, _etag: Option<String>) -> Result<JwksFetch, JwksFetchError> {
    let call_idx = self.calls.fetch_add(1, Ordering::SeqCst);
    if call_idx == self.block_on_call {
      self.started.notify_one();
      self.release.notified().await;
    }
    self
      .responses
      .lock()
      .expect("barrier responses lock")
      .pop_front()
      .expect("barrier JWKS response must exist")
  }

  async fn fetch_with_age(
    &self,
    etag: Option<String>,
  ) -> Result<(JwksFetch, Duration), JwksFetchError> {
    self.fetch(etag).await.map(|response| (response, self.age))
  }
}

#[test]
fn system_monotonic_clock_is_non_decreasing() {
  let clock = SystemMonotonicClock;
  let first = clock.now();
  let second = clock.now();
  assert!(second >= first);
}

#[tokio::test]
async fn default_ttl_and_max_age_clamping_bound_cache_freshness() {
  let t0 = Instant::now();
  let clock = Arc::new(ManualClock::new(t0));
  let fetcher = Arc::new(ScriptedFetcher::new(vec![
    // max_age: None -> defaults to 1h
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["k1"]),
      max_age: None,
      etag: Some("\"e1\"".into()),
    }),
    // max_age: 48h -> clamped to 24h
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["k1"]),
      max_age: Some(Duration::from_hours(48)),
      etag: Some("\"e2\"".into()),
    }),
    // Refetch after clamped 24h TTL expires
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["k1"]),
      max_age: Some(Duration::from_secs(10)),
      etag: Some("\"e3\"".into()),
    }),
  ]));
  let resolver = JwksResolver::with_clock(fetcher.clone(), clock.clone());

  resolver.resolve("k1").await.expect("cold fetch loads k1");
  assert_eq!(fetcher.call_count(), 1);

  clock.set(t0 + Duration::from_secs(3599));
  resolver.resolve("k1").await.expect("still fresh before 1h");
  assert_eq!(fetcher.call_count(), 1);

  clock.set(t0 + DEFAULT_TTL);
  resolver
    .resolve("k1")
    .await
    .expect("refreshes at default 1h boundary");
  assert_eq!(fetcher.call_count(), 2);

  let t1 = t0 + DEFAULT_TTL;
  clock.set(t1 + Duration::from_secs(24 * 3600 - 1));
  resolver
    .resolve("k1")
    .await
    .expect("clamped 24h entry stays fresh until 24h - 1s");
  assert_eq!(fetcher.call_count(), 2);

  clock.set(t1 + MAX_TTL);
  resolver
    .resolve("k1")
    .await
    .expect("clamped 24h entry expires at 24h despite 48h header");
  assert_eq!(fetcher.call_count(), 3);
}

#[tokio::test]
async fn etag_revalidation_refetches_on_mismatch_and_preserves_omitted_ttl() {
  let t0 = Instant::now();
  let clock = Arc::new(ManualClock::new(t0));
  let fetcher = Arc::new(ScriptedFetcher::new(vec![
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["k1"]),
      max_age: Some(Duration::from_secs(10)),
      etag: Some("\"v1\"".into()),
    }),
    // A conflicting 304 must trigger one unconditional download.
    Ok(JwksFetch::NotModified {
      max_age: Some(Duration::from_secs(60)),
      etag: Some("\"v2\"".into()),
    }),
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["k2"]),
      max_age: Some(Duration::from_secs(20)),
      etag: Some("\"v2\"".into()),
    }),
    // 304 with etag: None keeps previous "v2"
    Ok(JwksFetch::NotModified {
      max_age: None,
      etag: None,
    }),
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["k2"]),
      max_age: Some(Duration::from_secs(60)),
      etag: Some("\"v3\"".into()),
    }),
  ]));
  let resolver = JwksResolver::with_clock(fetcher.clone(), clock.clone());

  resolver.resolve("k1").await.expect("cold fetch");
  clock.advance(Duration::from_secs(10));
  resolver
    .resolve("k2")
    .await
    .expect("reload after mismatched validator");
  clock.advance(Duration::from_secs(20));
  resolver
    .resolve("k2")
    .await
    .expect("304 without ttl or etag");
  clock.advance(Duration::from_secs(19));
  resolver
    .resolve("k2")
    .await
    .expect("previous ttl still applies");
  assert_eq!(fetcher.call_count(), 4);
  clock.advance(Duration::from_secs(1));
  resolver.resolve("k2").await.expect("previous ttl expires");

  assert_eq!(
    fetcher.etags(),
    vec![
      None,
      Some("\"v1\"".into()),
      None,
      Some("\"v2\"".into()),
      Some("\"v2\"".into())
    ]
  );

  // Cold cache 304 Not Modified must fail as InvalidProviderResponse
  let cold_304_resolver = JwksResolver::with_clock(
    Arc::new(ScriptedFetcher::new(vec![Ok(JwksFetch::NotModified {
      max_age: Some(Duration::from_secs(60)),
      etag: Some("\"cold\"".into()),
    })])),
    Arc::new(ManualClock::new(t0)),
  );
  assert_eq!(
    cold_304_resolver.resolve("k1").await.err(),
    Some(RathError::InvalidProviderResponse)
  );
}

#[tokio::test]
async fn single_flight_coalesces_cold_fetch_into_fresh_cache_hit_for_waiters() {
  let t0 = Instant::now();
  let clock = Arc::new(ManualClock::new(t0));
  let fetcher = Arc::new(BarrierFetcher::new(
    0,
    vec![Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["k1"]),
      max_age: Some(Duration::from_secs(60)),
      etag: Some("\"v1\"".into()),
    })],
  ));
  let resolver = Arc::new(JwksResolver::with_clock(fetcher.clone(), clock.clone()));

  let first = tokio::spawn({
    let resolver = resolver.clone();
    async move { resolver.resolve("k1").await }
  });
  tokio::time::timeout(Duration::from_secs(3), fetcher.started.notified())
    .await
    .expect("cold lookup starts a refresh");

  let mut second = std::pin::pin!(resolver.resolve("k1"));
  let mut context = std::task::Context::from_waker(std::task::Waker::noop());
  assert!(second.as_mut().poll(&mut context).is_pending());
  fetcher.release.notify_one();

  first.await.expect("first task").expect("first resolves k1");
  second.await.expect("second caller shares the refresh");
  assert_eq!(fetcher.call_count(), 1);
}

#[tokio::test]
async fn unknown_kid_forces_refresh_and_backoff_throttles_failed_retries() {
  let t0 = Instant::now();
  let clock = Arc::new(ManualClock::new(t0));
  let fetcher = Arc::new(ScriptedFetcher::new(vec![
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["k1"]),
      max_age: Some(Duration::from_secs(300)),
      etag: Some("\"v1\"".into()),
    }),
    // Key rotation introduces k2 while k1 cache is still fresh
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["k1", "k2"]),
      max_age: Some(Duration::from_secs(300)),
      etag: Some("\"v2\"".into()),
    }),
    // Still-unknown k3 triggers one refresh that fails with Unavailable
    Err(JwksFetchError::Unavailable),
    // After backoff expires, refresh succeeds without k3 -> InvalidIdentity
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["k1", "k2"]),
      max_age: Some(Duration::from_secs(300)),
      etag: Some("\"v2\"".into()),
    }),
  ]));
  let resolver = JwksResolver::with_clock(fetcher.clone(), clock.clone());

  resolver.resolve("k1").await.expect("k1 loads");
  resolver
    .resolve("k2")
    .await
    .expect("rotation within the same clock tick");
  assert_eq!(fetcher.call_count(), 2);

  clock.advance(Duration::from_secs(1));
  assert_eq!(
    resolver.resolve("k3").await.err(),
    Some(RathError::ProviderUnavailable)
  );
  assert_eq!(fetcher.call_count(), 3);

  // Within 5s backoff window, repeated unknown kid does NOT refetch
  clock.advance(Duration::from_secs(4));
  assert_eq!(
    resolver.resolve("k3").await.err(),
    Some(RathError::ProviderUnavailable)
  );
  assert_eq!(fetcher.call_count(), 3);

  // Known fresh key k1 still resolves immediately without hitting fetcher
  resolver
    .resolve("k1")
    .await
    .expect("fresh k1 remains available during backoff");
  assert_eq!(fetcher.call_count(), 3);

  // Once backoff expires, fetcher retries and returns InvalidIdentity for k3
  clock.advance(Duration::from_secs(1));
  assert_eq!(
    resolver.resolve("k3").await.err(),
    Some(RathError::InvalidIdentity)
  );
  assert_eq!(fetcher.call_count(), 4);
}

#[tokio::test]
async fn repeated_misses_wait_briefly_but_other_rotations_are_visible_immediately() {
  let clock = Arc::new(ManualClock::new(Instant::now()));
  let rotated = "r".repeat(256);
  let fetcher = Arc::new(ScriptedFetcher::new(vec![
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["existing"]),
      max_age: Some(Duration::from_secs(60)),
      etag: Some("v1".into()),
    }),
    Ok(JwksFetch::NotModified {
      max_age: None,
      etag: None,
    }),
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&[&rotated, "other"]),
      max_age: Some(Duration::from_secs(60)),
      etag: None,
    }),
  ]));
  let resolver = JwksResolver::with_clock(fetcher.clone(), clock.clone());

  resolver.resolve("existing").await.expect("warm cache");
  for _ in 0..3 {
    assert_eq!(
      resolver.resolve(&rotated).await.err(),
      Some(RathError::InvalidIdentity)
    );
    clock.advance(Duration::from_secs(1));
  }
  assert_eq!(fetcher.call_count(), 2);
  resolver
    .resolve("other")
    .await
    .expect("a new ID can trigger rotation");
  resolver
    .resolve(&rotated)
    .await
    .expect("the document replaced the previous miss");
  assert_eq!(fetcher.call_count(), 3);
}

#[tokio::test]
async fn large_key_ids_can_rotate_without_being_retained_as_misses() {
  let large_id = "k".repeat(257);
  let fetcher = Arc::new(ScriptedFetcher::new(
    [jwks_bytes(&["old"]), jwks_bytes(&[&large_id])]
      .into_iter()
      .map(|encoded| {
        Ok(JwksFetch::Modified {
          encoded,
          max_age: None,
          etag: None,
        })
      })
      .collect(),
  ));
  let resolver = JwksResolver::new(fetcher);
  assert_eq!(
    resolver.resolve(&large_id).await.err(),
    Some(RathError::InvalidIdentity)
  );
  resolver.resolve(&large_id).await.expect("fresh rotation");
}

#[tokio::test]
async fn missing_key_is_retried_after_backoff_or_document_expiry() {
  for (ttl, delay) in [(60, 5), (1, 1)] {
    let clock = Arc::new(ManualClock::new(Instant::now()));
    let fetcher = Arc::new(ScriptedFetcher::new(vec![
      Ok(JwksFetch::Modified {
        encoded: jwks_bytes(&["old"]),
        max_age: Some(Duration::from_secs(ttl)),
        etag: None,
      }),
      Ok(JwksFetch::Modified {
        encoded: jwks_bytes(&["new"]),
        max_age: None,
        etag: None,
      }),
    ]));
    let resolver = JwksResolver::with_clock(fetcher, clock.clone());
    assert_eq!(
      resolver.resolve("new").await.err(),
      Some(RathError::InvalidIdentity)
    );
    clock.advance(Duration::from_secs(delay));
    resolver
      .resolve("new")
      .await
      .expect("rotation becomes visible");
  }
}

#[tokio::test]
async fn last_known_good_applies_only_to_unavailable_and_expires_after_24h() {
  let t0 = Instant::now();
  let clock = Arc::new(ManualClock::new(t0));
  let fetcher = Arc::new(ScriptedFetcher::new(vec![
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["k1"]),
      max_age: Some(Duration::from_secs(60)),
      etag: Some("\"v1\"".into()),
    }),
    // InvalidResponse must NOT fall back to LKG
    Err(JwksFetchError::InvalidResponse),
    // Unavailable within LKG window falls back to k1
    Err(JwksFetchError::Unavailable),
    // Unavailable after LKG deadline fails with ProviderUnavailable
    Err(JwksFetchError::Unavailable),
  ]));
  let resolver = JwksResolver::with_clock(fetcher.clone(), clock.clone());

  resolver.resolve("k1").await.expect("cold fetch");

  clock.set(t0 + Duration::from_secs(60));
  assert_eq!(
    resolver.resolve("k1").await.err(),
    Some(RathError::InvalidProviderResponse)
  );

  clock.advance(FAILURE_BACKOFF);
  resolver
    .resolve("k1")
    .await
    .expect("Unavailable falls back to LKG within 24h");
  // Unknown kid cannot use k1 as LKG
  assert_eq!(
    resolver.resolve("other").await.err(),
    Some(RathError::ProviderUnavailable)
  );

  // Exact boundary (ttl + 24h) still valid; +1s expires
  clock.set(t0 + Duration::from_secs(60) + LKG_TTL + Duration::from_secs(1));
  assert_eq!(
    resolver.resolve("k1").await.err(),
    Some(RathError::ProviderUnavailable)
  );
  assert_eq!(fetcher.call_count(), 4);
}

#[tokio::test]
async fn the_jwks_envelope_must_be_an_object() {
  let payload: serde_json::Value = serde_json::from_slice(&jwks_bytes(&["k"])).expect("fixture");
  let resolver = JwksResolver::new(Arc::new(ScriptedFetcher::new(vec![Ok(
    JwksFetch::Modified {
      encoded: serde_json::to_vec(&json!([payload["keys"]])).expect("fixture"),
      max_age: None,
      etag: None,
    },
  )])));
  assert_eq!(
    resolver.resolve("k").await.err(),
    Some(RathError::InvalidProviderResponse)
  );
}

#[tokio::test]
async fn jwks_parser_handles_missing_kids_malformed_entries_and_policy_filters() {
  let mixed_payload = serde_json::to_vec(&json!({
    "keys": [
      // Missing kid and empty kid are silently skipped
      { "alg": "RS256", "e": "AQAB", "kty": "RSA", "n": RSA_MODULUS, "use": "sig" },
      { "alg": "RS256", "e": "AQAB", "kid": "", "kty": "RSA", "n": RSA_MODULUS, "use": "sig" },
      // Non-objects must not be interpreted as positional fields of a key.
      ["valid-ops", "RSA"],
      // Valid RSA key with explicit verify key_ops
      { "alg": "RS256", "e": "AQAB", "kid": "valid-ops", "kty": "RSA", "n": RSA_MODULUS, "key_ops": ["verify"] },
      // Valid RSA key with omitted optional alg/use/key_ops
      { "e": "AQAB", "kid": "valid-minimal", "kty": "RSA", "n": RSA_MODULUS },
      // Malformed JWK schema (key_ops must be an array) -> InvalidProviderResponse only for that kid
      { "kid": "bad-schema", "kty": "RSA", "key_ops": "not-an-array" },
      // Malformed RSA base64 modulus -> InvalidProviderResponse only for that kid
      { "alg": "RS256", "e": "AQAB", "kid": "bad-modulus", "kty": "RSA", "n": "not!base64", "use": "sig" },
      // Disallowed algorithm / use / ops / kty -> InvalidIdentity only for those kids
      { "alg": "RS512", "e": "AQAB", "kid": "wrong-alg", "kty": "RSA", "n": RSA_MODULUS, "use": "sig" },
      { "alg": "RS256", "e": "AQAB", "kid": "wrong-use", "kty": "RSA", "n": RSA_MODULUS, "use": "enc" },
      { "alg": "RS256", "e": "AQAB", "kid": "wrong-ops", "kty": "RSA", "n": RSA_MODULUS, "key_ops": ["sign"] },
      { "alg": "RS256", "e": "AQAB", "kid": "empty-ops", "kty": "RSA", "n": RSA_MODULUS, "key_ops": [] },
      { "alg": "RS256", "crv": "P-256", "kid": "ec-key", "kty": "EC", "x": "AA", "y": "AA" },
    ]
  }))
  .expect("mixed JWKS serializes");

  let fetcher = Arc::new(ScriptedFetcher::new(vec![Ok(JwksFetch::Modified {
    encoded: mixed_payload,
    max_age: Some(Duration::from_secs(300)),
    etag: None,
  })]));
  let resolver =
    JwksResolver::with_clock(fetcher.clone(), Arc::new(ManualClock::new(Instant::now())));

  resolver
    .resolve("valid-ops")
    .await
    .expect("valid RSA verify key resolves");
  resolver
    .resolve("valid-minimal")
    .await
    .expect("minimal RSA key resolves");

  for bad_provider_kid in ["bad-schema", "bad-modulus"] {
    assert_eq!(
      resolver.resolve(bad_provider_kid).await.err(),
      Some(RathError::InvalidProviderResponse),
      "{bad_provider_kid}"
    );
  }
  for disallowed_kid in ["wrong-alg", "wrong-use", "wrong-ops", "empty-ops", "ec-key"] {
    assert_eq!(
      resolver.resolve(disallowed_kid).await.err(),
      Some(RathError::InvalidIdentity),
      "{disallowed_kid}"
    );
  }
  // All lookups above (both valid and rejected) were served from the single cached document
  assert_eq!(fetcher.call_count(), 1);

  // Duplicate kid rejects the entire JWKS document
  let dup_resolver = JwksResolver::with_clock(
    Arc::new(ScriptedFetcher::new(vec![Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["dup", "dup"]),
      max_age: Some(Duration::from_secs(60)),
      etag: None,
    })])),
    Arc::new(ManualClock::new(Instant::now())),
  );
  assert_eq!(
    dup_resolver.resolve("dup").await.err(),
    Some(RathError::InvalidProviderResponse)
  );
}

async fn spawn_raw_jwks_server(
  responses: Vec<Vec<u8>>,
) -> (
  std::net::SocketAddr,
  Arc<StdMutex<Vec<String>>>,
  tokio::task::JoinHandle<()>,
) {
  let listener = TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind loopback listener");
  let addr = listener.local_addr().expect("listener addr");
  let seen = Arc::new(StdMutex::new(Vec::<String>::new()));
  let seen_task = Arc::clone(&seen);

  let handle = tokio::spawn(async move {
    for reply in responses {
      let Ok((mut stream, _)) = listener.accept().await else {
        break;
      };
      let mut buf = [0_u8; 2048];
      let read = stream.read(&mut buf).await.unwrap_or(0);
      seen_task
        .lock()
        .expect("requests lock")
        .push(String::from_utf8_lossy(&buf[..read]).into_owned());
      let _ = stream.write_all(&reply).await;
    }
  });

  (addr, seen, handle)
}

fn keys_response(headers: &str) -> Vec<u8> {
  keys_response_for(headers, "k")
}

fn keys_response_for(headers: &str, kid: &str) -> Vec<u8> {
  let body = jwks_bytes(&[kid]);
  [
    format!(
      "HTTP/1.1 200 OK\r\n{headers}\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
      body.len()
    ).into_bytes(),
    body,
  ].concat()
}

fn http_resolver(addr: std::net::SocketAddr, clock: Arc<ManualClock>) -> JwksResolver {
  let fetcher = HttpJwksFetcher::new(
    reqwest::Client::new(),
    Url::parse(&format!("http://{addr}/keys")).expect("url"),
  );
  JwksResolver::with_clock(Arc::new(fetcher), clock)
}

#[tokio::test]
async fn alternating_missing_ids_do_not_replace_each_other_or_extend_their_deadlines() {
  let clock = Arc::new(ManualClock::new(Instant::now()));
  let fetcher = Arc::new(ScriptedFetcher::new(
    [vec!["old"], vec!["old"], vec!["a", "new"]]
      .into_iter()
      .map(|keys| {
        Ok(JwksFetch::Modified {
          encoded: jwks_bytes(&keys),
          max_age: Some(Duration::from_secs(60)),
          etag: None,
        })
      })
      .collect(),
  ));
  let resolver = JwksResolver::with_clock(fetcher.clone(), clock.clone());
  for key in ["a", "b", "a", "b", "a"] {
    assert_eq!(
      resolver.resolve(key).await.err(),
      Some(RathError::InvalidIdentity)
    );
    clock.advance(Duration::from_secs(1));
  }
  assert_eq!(fetcher.call_count(), 2);
  resolver.resolve("a").await.expect("first miss has expired");
  resolver.resolve("new").await.expect("refreshed key");
  assert_eq!(fetcher.call_count(), 3);
}

#[tokio::test]
async fn a_delayed_waiter_retries_a_missing_key_after_backoff() {
  for (status, error) in [
    ("503 Service Unavailable", RathError::ProviderUnavailable),
    ("200 OK", RathError::InvalidIdentity),
    ("400 Bad Request", RathError::InvalidProviderResponse),
  ] {
    let control = "Cache-Control: must-revalidate, max-age=60";
    let warm = keys_response_for(control, "v");
    let reply = if status == "200 OK" {
      warm.clone()
    } else {
      format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
    };
    let (addr, _, server) = spawn_raw_jwks_server(vec![warm, reply, keys_response(control)]).await;
    let clock = Arc::new(ManualClock::new(Instant::now()));
    let resolver = http_resolver(addr, clock.clone());
    resolver.resolve("v").await.expect("initial key");
    let ((), waiting) = tokio::join!(biased;
      async {
        assert_eq!(resolver.resolve("k").await.err(), Some(error));
        clock.advance(FAILURE_BACKOFF);
      },
      resolver.resolve("k")
    );
    waiting.expect("a new key is visible when backoff ends");
    server.await.expect("server");
  }
}

#[tokio::test]
async fn a_full_miss_cache_evicts_old_entries_without_hiding_rotation() {
  let mut replies = vec![Ok(JwksFetch::Modified {
    encoded: jwks_bytes(&["stable"]),
    max_age: None,
    etag: Some("initial".into()),
  })];
  replies.extend((1..17).map(|_| {
    Ok(JwksFetch::NotModified {
      max_age: None,
      etag: None,
    })
  }));
  replies.push(Ok(JwksFetch::Modified {
    encoded: jwks_bytes(&["key-0", "key-16"]),
    max_age: None,
    etag: None,
  }));
  let fetcher = Arc::new(ScriptedFetcher::new(replies));
  let resolver = JwksResolver::new(fetcher.clone());
  for i in 0..17 {
    assert_eq!(
      resolver.resolve(&format!("key-{i}")).await.err(),
      Some(RathError::InvalidIdentity)
    );
  }
  assert_eq!(
    resolver.resolve("key-1").await.err(),
    Some(RathError::InvalidIdentity)
  );
  resolver
    .resolve("key-0")
    .await
    .expect("oldest entry can rotate");
  resolver
    .resolve("key-16")
    .await
    .expect("new document wins over the previous miss");
  assert_eq!(fetcher.call_count(), 18);
}

#[test]
fn a_reappearing_key_clears_its_old_miss_without_requiring_a_timer() {
  let fetcher = Arc::new(ScriptedFetcher::new(
    [vec!["old"], vec!["a", "b"], vec!["c"], vec!["a"]]
      .into_iter()
      .map(|keys| {
        Ok(JwksFetch::Modified {
          encoded: jwks_bytes(&keys),
          max_age: None,
          etag: None,
        })
      })
      .collect(),
  ));
  let resolver = JwksResolver::new(fetcher);
  let runtime = tokio::runtime::Builder::new_current_thread()
    .build()
    .expect("runtime");
  runtime.block_on(async {
    assert_eq!(
      resolver.resolve("a").await.err(),
      Some(RathError::InvalidIdentity)
    );
    for id in ["b", "a", "c", "a"] {
      resolver.resolve(id).await.expect("observed rotation");
    }
  });
}

#[tokio::test]
async fn must_revalidate_shares_a_fresh_response_with_waiting_misses() {
  let (addr, requests, server) = spawn_raw_jwks_server(vec![keys_response(
    r#"Cache-Control: must-revalidate, max-age="60""#,
  )])
  .await;
  let resolver = http_resolver(addr, Arc::new(ManualClock::new(Instant::now())));
  let (first, second, third) =
    tokio::join!(biased; resolver.resolve("k"),resolver.resolve("b"),resolver.resolve("c"));
  first.expect("key from a shared fresh response");
  for result in [second, third, resolver.resolve("b").await] {
    assert_eq!(result.err(), Some(RathError::InvalidIdentity));
  }
  assert_eq!(requests.lock().expect("requests").len(), 1);
  server.await.expect("server");
}

#[tokio::test]
async fn invalid_freshness_or_an_expired_age_cannot_make_a_key_fresh() {
  for age in ["86461, 0", "18446744073709551616"] {
    let (addr, _, server) = spawn_raw_jwks_server(vec![keys_response(&format!(
      "Cache-Control: max-age=60\r\nAge: {age}"
    ))])
    .await;
    let resolver = http_resolver(addr, Arc::new(ManualClock::new(Instant::now())));
    assert_eq!(
      resolver.resolve("k").await.err(),
      Some(RathError::InvalidProviderResponse)
    );
    server.await.expect("server");
  }
  let (addr, _, server) = spawn_raw_jwks_server(vec![keys_response(
    "Cache-Control: max-age=60\r\nAge: unknown",
  )])
  .await;
  let resolver = http_resolver(addr, Arc::new(ManualClock::new(Instant::now())));
  resolver
    .resolve("k")
    .await
    .expect("ignore a non-numeric Age");
  server.await.expect("server");

  for invalid in [
    "bad",
    "+600",
    "\"600",
    "600\"",
    "\"\"600\"\"",
    "18446744073709551616",
  ] {
    let (addr, _, server) = spawn_raw_jwks_server(vec![
      keys_response(&format!(
        "Cache-Control: must-revalidate, max-age={invalid}"
      )),
      b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        .to_vec(),
    ])
    .await;
    let resolver = http_resolver(addr, Arc::new(ManualClock::new(Instant::now())));
    resolver.resolve("k").await.expect("initial key");
    assert_eq!(
      resolver.resolve("k").await.err(),
      Some(RathError::ProviderUnavailable),
      "max-age={invalid}"
    );
    server.await.expect("server");
  }
}

#[tokio::test]
async fn slow_download_consumes_the_remaining_fallback_window() {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
  let resolver = http_resolver(
    listener.local_addr().expect("address"),
    Arc::new(ManualClock::new(Instant::now())),
  );
  let pending = tokio::spawn(async move { resolver.resolve("k").await });
  let (mut socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
    .await
    .expect("request")
    .expect("connection");
  let _ = socket.read(&mut [0; 1024]).await.expect("request headers");
  let response = keys_response("Cache-Control: max-age=60\r\nAge: 86459");
  let split = response.len() - 1;
  socket.write_all(&response[..split]).await.expect("headers");
  tokio::time::pause();
  tokio::time::advance(Duration::from_secs(2)).await;
  tokio::time::resume();
  socket.write_all(&response[split..]).await.expect("body");
  assert_eq!(
    pending.await.expect("task").err(),
    Some(RathError::InvalidProviderResponse)
  );
}

#[tokio::test]
async fn a_second_http_request_uses_the_remaining_refresh_time() {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
  let resolver = http_resolver(
    listener.local_addr().expect("address"),
    Arc::new(ManualClock::new(Instant::now())),
  );
  let resolver = Arc::new(resolver);
  let worker = resolver.clone();
  let pending = tokio::spawn(async move {
    worker.resolve("k").await.expect("initial key");
    worker.resolve("replacement").await
  });
  serve_delayed_documents(
    &listener,
    [
      (keys_response("Cache-Control: max-age=60"), 0),
      (
        b"HTTP/1.1 304 Not Modified\r\nETag: \"changed\"\r\nConnection: close\r\n\r\n".to_vec(),
        8,
      ),
      (keys_response("Cache-Control: max-age=60"), 8),
    ],
  )
  .await;
  assert_eq!(
    pending.await.expect("task").err(),
    Some(RathError::ProviderUnavailable)
  );
  tokio::select! {
    result = resolver.resolve("replacement") => assert_eq!(result.err(),Some(RathError::ProviderUnavailable)),
    _ = listener.accept() => panic!("a full download timeout must back off"),
  }
}

async fn serve_delayed_documents<const N: usize>(
  listener: &TcpListener,
  responses: [(Vec<u8>, u64); N],
) {
  for (reply, delay) in responses {
    let (mut socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
      .await
      .expect("request")
      .expect("connection");
    let _ = socket.read(&mut [0; 1024]).await.expect("request headers");
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(delay)).await;
    tokio::time::resume();
    let _ = socket.write_all(&reply).await;
  }
}

#[track_caller]
fn poll_pending(future: std::pin::Pin<&mut impl Future>) {
  let mut context = std::task::Context::from_waker(std::task::Waker::noop());
  assert!(future.poll(&mut context).is_pending());
}

struct SlowFetcher {
  latency_ms: u64,
  policy: JwksCachePolicy,
}

#[async_trait]
impl JwksFetcher for SlowFetcher {
  fn refresh_timeout(&self) -> Option<Duration> {
    Some(Duration::from_secs(1))
  }

  async fn fetch(&self, _: Option<String>) -> Result<JwksFetch, JwksFetchError> {
    tokio::time::sleep(Duration::from_millis(self.latency_ms)).await;
    Ok(JwksFetch::Modified {
      encoded: jwks_bytes(&["k"]),
      max_age: None,
      etag: None,
    })
  }

  async fn fetch_with_policy(
    &self,
    etag: Option<String>,
  ) -> Result<(JwksFetch, Duration, Option<JwksCachePolicy>), JwksFetchError> {
    Ok((self.fetch(etag).await?, Duration::ZERO, Some(self.policy)))
  }
}

#[tokio::test(start_paused = true)]
async fn an_exhausted_budget_cannot_start_even_an_immediate_refresh() {
  for (elapsed, limit, expected_error) in [
    (0, 0, Some(RathError::ProviderUnavailable)),
    (1, 1, Some(RathError::ProviderUnavailable)),
    (1, 2, None),
  ] {
    let clock = Arc::new(ManualClock::new(Instant::now()));
    let mut fetcher = BarrierFetcher::new(
      1,
      vec![Ok(JwksFetch::Modified {
        encoded: jwks_bytes(&["k"]),
        max_age: None,
        etag: None,
      })],
    );
    let budget_clock = clock.clone();
    fetcher.timeout = Box::new(move |_| {
      budget_clock.advance(Duration::from_secs(elapsed));
      Some(Duration::from_secs(limit))
    });
    let resolver = JwksResolver::with_clock(Arc::new(fetcher), clock);
    assert_eq!(
      resolver.resolve("k").await.err(),
      expected_error,
      "{elapsed}/{limit} s"
    );
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_budget_waiter_observes_a_concurrent_document_rejection() {
  let mut fetcher = BarrierFetcher::new(
    1,
    vec![
      Ok(JwksFetch::Modified {
        encoded: jwks_bytes(&["k"]),
        max_age: Some(Duration::ZERO),
        etag: None,
      }),
      Err(JwksFetchError::InvalidResponse),
    ],
  );
  let (resume, paused) = std::sync::mpsc::channel();
  let paused = StdMutex::new(paused);
  let checking = Arc::new(Notify::new());
  let entered = checking.clone();
  fetcher.timeout = Box::new(move |calls| {
    if calls < 2 {
      return Some(Duration::from_secs(10));
    }
    entered.notify_one();
    paused
      .lock()
      .expect("resume lock")
      .recv_timeout(Duration::from_secs(5))
      .expect("refresh finished");
    Some(Duration::ZERO)
  });
  let fetcher = Arc::new(fetcher);
  let resolver = Arc::new(JwksResolver::new(fetcher.clone()));
  resolver.resolve("k").await.expect("initial key");
  let mut owner = std::pin::pin!(resolver.resolve("k"));
  poll_pending(owner.as_mut());
  let other = resolver.clone();
  let waiter = tokio::spawn(async move { other.resolve("k").await });
  tokio::time::timeout(Duration::from_secs(5), checking.notified())
    .await
    .expect("waiter reached its timeout check");

  fetcher.release.notify_one();
  assert_eq!(owner.await.err(), Some(RathError::InvalidProviderResponse));
  resume.send(()).expect("resume waiter");
  assert_eq!(
    waiter.await.expect("waiter").err(),
    Some(RathError::InvalidProviderResponse)
  );
}

#[tokio::test(start_paused = true)]
async fn a_new_caller_cannot_resume_a_download_abandoned_by_every_waiter() {
  let resolver = JwksResolver::new(Arc::new(SlowFetcher {
    latency_ms: 700,
    policy: JwksCachePolicy::NoCache,
  }));
  resolver.resolve("k").await.expect("warm the idle queue");
  let (first, short) = tokio::join!(biased; resolver.resolve("k"), resolver.resolve("k"));
  first.expect("the first download fits");
  assert_eq!(short.err(), Some(RathError::ProviderUnavailable));

  // The abandoned transfer would finish in 400 ms. A new caller must
  // wait the full 700 ms for its own response.
  let mut next = std::pin::pin!(resolver.resolve("k"));
  poll_pending(next.as_mut());
  tokio::time::advance(Duration::from_millis(500)).await;
  poll_pending(next.as_mut());
  next.await.expect("a new download has a full budget");
}

#[tokio::test(start_paused = true)]
async fn short_waiter_deadlines_cannot_starve_later_logins() {
  for (latency_ms, policy) in [
    (310, JwksCachePolicy::NoStore),
    (700, JwksCachePolicy::Standard),
    (700, JwksCachePolicy::NoStore),
  ] {
    let resolver = Arc::new(JwksResolver::new(Arc::new(SlowFetcher {
      latency_ms,
      policy,
    })));
    if policy == JwksCachePolicy::Standard {
      let client = resolver.clone();
      let owner = tokio::spawn(async move { client.resolve("k").await });
      tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(650)).await;
        owner.abort();
      });
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut requests = Vec::new();
    // Each response is fast enough in isolation, but arrivals outpace serial downloads.
    for _ in 0..30 {
      let client = resolver.clone();
      requests.push(tokio::spawn(async move { client.resolve("k").await }));
      tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let mut recovered = false;
    for (position, task) in requests.into_iter().enumerate() {
      match task.await.expect("login") {
        Ok(_) => recovered |= position >= 20,
        Err(error) => assert_eq!(error, RathError::ProviderUnavailable),
      }
    }
    assert!(
      recovered,
      "new arrivals must still be able to finish a {latency_ms} ms {policy:?} download"
    );
  }
}

#[tokio::test(start_paused = true)]
async fn arrivals_around_a_shortened_download_keep_their_own_budget() {
  for arrival in [700, 750] {
    let resolver = JwksResolver::new(Arc::new(SlowFetcher {
      latency_ms: 310,
      policy: JwksCachePolicy::NoStore,
    }));
    let mut owner = std::pin::pin!(resolver.resolve("k"));
    let mut next = std::pin::pin!(resolver.resolve("k"));
    poll_pending(owner.as_mut());
    poll_pending(next.as_mut());

    tokio::time::advance(Duration::from_millis(arrival)).await;
    let mut early = std::pin::pin!(resolver.resolve("k"));
    poll_pending(early.as_mut());
    tokio::time::advance(Duration::from_millis(750 - arrival)).await;
    owner.await.expect("first download fits");
    poll_pending(next.as_mut());
    tokio::time::advance(Duration::from_millis(100)).await;
    let mut later = std::pin::pin!(resolver.resolve("k"));
    poll_pending(later.as_mut());

    assert_eq!(next.await.err(), Some(RathError::ProviderUnavailable));
    // The download started at 750 ms. At 1 s the next waiter only needs
    // the remaining 60 ms, not another complete 310 ms request.
    tokio::time::timeout(Duration::from_millis(150), early)
      .await
      .expect("finish the existing download")
      .expect("enough time remains despite joining before the download");
    later.await.expect("new caller during the download");
  }
}

#[tokio::test(start_paused = true)]
async fn cancelling_the_next_waiter_preserves_the_download_for_remaining_callers() {
  let resolver = JwksResolver::new(Arc::new(SlowFetcher {
    latency_ms: 700,
    policy: JwksCachePolicy::NoStore,
  }));
  let mut owner = std::pin::pin!(resolver.resolve("k"));
  let mut short = std::pin::pin!(resolver.resolve("k"));
  let mut cancelled = Box::pin(resolver.resolve("k"));
  let mut last = std::pin::pin!(resolver.resolve("k"));
  poll_pending(owner.as_mut());
  tokio::time::advance(Duration::from_millis(100)).await;
  poll_pending(short.as_mut());
  tokio::time::advance(Duration::from_millis(200)).await;
  poll_pending(cancelled.as_mut());
  tokio::time::advance(Duration::from_millis(150)).await;
  poll_pending(last.as_mut());

  owner.await.expect("first download");
  assert_eq!(short.await.err(), Some(RathError::ProviderUnavailable));
  poll_pending(cancelled.as_mut());
  tokio::time::advance(Duration::from_millis(100)).await;
  drop(cancelled);
  last
    .await
    .expect("the second download still fits the last caller's deadline");
}

#[tokio::test(start_paused = true)]
async fn a_ready_download_is_accepted_at_its_deadline_but_not_after() {
  for (elapsed_ms, expected_error) in [(1000, None), (1001, Some(RathError::ProviderUnavailable))] {
    let mut fetcher = BarrierFetcher::new(
      0,
      vec![Ok(JwksFetch::Modified {
        encoded: jwks_bytes(&["k"]),
        max_age: None,
        etag: None,
      })],
    );
    fetcher.timeout = Box::new(|_| Some(Duration::from_secs(1)));
    let fetcher = Arc::new(fetcher);
    let resolver = JwksResolver::new(fetcher.clone());
    let mut pending = std::pin::pin!(resolver.resolve("k"));
    poll_pending(pending.as_mut());

    // Make the response ready in the same poll that advances the clock,
    // before Tokio has a chance to wake registered timers.
    let ((), result) = tokio::join!(biased;
      tokio::time::advance(Duration::from_millis(elapsed_ms)),
      async {
        fetcher.release.notify_one();
        pending.await
      }
    );
    assert_eq!(result.err(), expected_error, "{elapsed_ms} ms");
  }
}

#[tokio::test(start_paused = true)]
async fn a_ready_transfer_can_be_claimed_at_the_waiters_deadline() {
  for (clock_ms, elapsed_ms, expected_error) in [
    (999, 999, None),
    (1000, 1000, None),
    (1001, 999, Some(RathError::ProviderUnavailable)),
    (999, 1001, Some(RathError::ProviderUnavailable)),
  ] {
    let clock = Arc::new(ManualClock::new(Instant::now()));
    let resolver = JwksResolver::with_clock(
      Arc::new(SlowFetcher {
        latency_ms: 650,
        policy: JwksCachePolicy::NoStore,
      }),
      clock.clone(),
    );
    let mut owner = Box::pin(resolver.resolve("k"));
    let mut short = std::pin::pin!(resolver.resolve("k"));
    let mut next = std::pin::pin!(resolver.resolve("k"));
    poll_pending(owner.as_mut());
    poll_pending(short.as_mut());
    tokio::time::advance(Duration::from_millis(100)).await;
    let arrival = tokio::time::Instant::now();
    poll_pending(next.as_mut());
    tokio::time::advance(Duration::from_millis(300)).await;
    drop(owner);
    poll_pending(short.as_mut());
    assert_eq!(short.await.err(), Some(RathError::ProviderUnavailable));

    // The transfer is ready at 1050 ms. The next waiter gets its first
    // chance to finish it just before, at, or after its 1100 ms deadline.
    clock.advance(Duration::from_millis(clock_ms));
    let remaining = Duration::from_millis(elapsed_ms)
      .checked_sub(arrival.elapsed())
      .expect("waiter has not resumed yet");
    tokio::time::advance(remaining).await;
    assert_eq!(
      next.await.err(),
      expected_error,
      "{clock_ms}/{elapsed_ms} ms"
    );
  }
}

#[tokio::test(start_paused = true)]
async fn a_shortened_download_uses_the_fallback_window_at_timeout() {
  for (elapsed, algorithm, eligible) in [
    (1, Algorithm::RS256, true),
    (2, Algorithm::RS256, false),
    (1, Algorithm::ES256, false),
  ] {
    let clock = Arc::new(ManualClock::new(Instant::now()));
    let resolver = JwksResolver::with_clock(
      Arc::new(SlowFetcher {
        latency_ms: 700,
        policy: JwksCachePolicy::Standard,
      }),
      clock.clone(),
    );
    let original = resolver.resolve("k").await.expect("initial key");
    clock.advance((DEFAULT_TTL + LKG_TTL).saturating_sub(Duration::from_secs(1)));

    let mut owner = Box::pin(resolver.resolve("k"));
    let mut short = std::pin::pin!(resolver.resolve_for_algorithm("k", algorithm));
    poll_pending(owner.as_mut());
    poll_pending(short.as_mut());
    tokio::time::advance(Duration::from_millis(650)).await;
    drop(owner);
    poll_pending(short.as_mut());
    clock.advance(Duration::from_secs(elapsed));
    let mut last = std::pin::pin!(resolver.resolve("k"));
    poll_pending(last.as_mut());

    let result = short.await;
    if eligible {
      assert!(Arc::ptr_eq(
        &original,
        &result.expect("last eligible instant")
      ));
    } else {
      assert_eq!(result.err(), Some(RathError::ProviderUnavailable));
    }
    let fresh = last.await.expect("remaining caller finishes the refresh");
    assert!(!Arc::ptr_eq(&original, &fresh));
  }
}

#[tokio::test(start_paused = true)]
async fn passing_a_download_to_another_waiter_does_not_extend_its_deadline() {
  for delay_ms in [0, 575] {
    let resolver = JwksResolver::new(Arc::new(SlowFetcher {
      latency_ms: 1150,
      policy: JwksCachePolicy::Standard,
    }));
    let mut owner = Box::pin(resolver.resolve("k"));
    let mut first = std::pin::pin!(resolver.resolve("k"));
    poll_pending(owner.as_mut());
    poll_pending(first.as_mut());
    tokio::time::advance(Duration::from_millis(400)).await;
    drop(owner);
    poll_pending(first.as_mut());

    tokio::time::advance(Duration::from_millis(200)).await;
    let mut second = std::pin::pin!(resolver.resolve("k"));
    poll_pending(second.as_mut());
    assert_eq!(first.await.err(), Some(RathError::ProviderUnavailable));
    // The download started at 400 ms and must end by 1400 ms. The second
    // caller has until 1600 ms, after the provider would have replied.
    tokio::time::advance(Duration::from_millis(delay_ms)).await;
    let result = tokio::time::timeout(Duration::from_millis(450), second)
      .await
      .expect("one deadline for the whole download");
    assert_eq!(result.err(), Some(RathError::ProviderUnavailable));
    let retry = tokio::time::timeout(Duration::from_millis(50), resolver.resolve("k"))
      .await
      .expect("a full transport timeout triggers shared backoff");
    assert_eq!(retry.err(), Some(RathError::ProviderUnavailable));
  }
}

#[tokio::test]
async fn the_next_waiter_finishes_one_http_download_and_selects_its_own_key() {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
  let resolver = http_resolver(
    listener.local_addr().expect("address"),
    Arc::new(ManualClock::new(Instant::now())),
  );
  let expired = Notify::new();
  let server = async {
    serve_delayed_documents(&listener, [(keys_response("Cache-Control: no-store"), 8)]).await;
    let (mut socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
      .await
      .expect("second request")
      .expect("connection");
    let _ = socket.read(&mut [0; 1024]).await.expect("request headers");
    let mut later = std::pin::pin!(resolver.resolve("rotated"));
    poll_pending(later.as_mut());

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(8)).await;
    tokio::time::resume();
    expired.notified().await;
    socket
      .write_all(&keys_response_for("Cache-Control: no-store", "rotated"))
      .await
      .expect("second response");
    tokio::select! {
      result = later => { result.expect("new key on the same connection"); }
      _ = listener.accept() => panic!("a third HTTP request would repeat the download"),
    }
  };
  let (first, short, ()) = tokio::join!(biased;
    resolver.resolve("k"),
    async {
      let result = resolver.resolve("old").await;
      expired.notify_one();
      result
    },
    server
  );
  first.expect("first key");
  assert_eq!(short.err(), Some(RathError::ProviderUnavailable));
}

#[tokio::test]
async fn a_waiters_shorter_deadline_does_not_create_shared_backoff() {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
  let resolver = http_resolver(
    listener.local_addr().expect("address"),
    Arc::new(ManualClock::new(Instant::now())),
  );
  let server = tokio::spawn(async move {
    serve_delayed_documents(
      &listener,
      [
        (keys_response("Cache-Control: no-store"), 8),
        (keys_response("Cache-Control: no-store"), 8),
        (keys_response("Cache-Control: max-age=60"), 0),
      ],
    )
    .await;
  });
  let (first, waiting) = tokio::join!(biased; resolver.resolve("k"),resolver.resolve("k"));
  first.expect("the first download fits");
  assert_eq!(waiting.err(), Some(RathError::ProviderUnavailable));
  resolver
    .resolve("k")
    .await
    .expect("a new caller gets the full deadline");
  server.await.expect("server");
}

#[tokio::test]
async fn a_cancelled_custom_refresh_does_not_restart_expired_waiters() {
  for (delay, expected) in [
    (13, None),
    (14, Some(RathError::ProviderUnavailable)),
    (15, Some(RathError::ProviderUnavailable)),
  ] {
    let clock = Arc::new(ManualClock::new(Instant::now()));
    let fetcher = Arc::new(BarrierFetcher::new(
      0,
      vec![Ok(JwksFetch::Modified {
        encoded: jwks_bytes(&["k"]),
        max_age: None,
        etag: None,
      })],
    ));
    let resolver = JwksResolver::with_clock(fetcher, clock.clone());
    let mut owner = Box::pin(resolver.resolve("k"));
    let mut waiter = std::pin::pin!(resolver.resolve("k"));
    poll_pending(owner.as_mut());
    poll_pending(waiter.as_mut());
    clock.advance(Duration::from_secs(delay));
    drop(owner);
    assert_eq!(waiter.await.err(), expected);
  }
}

#[tokio::test(start_paused = true)]
async fn timed_out_waiters_keep_eligible_keys_in_both_cancellation_orders() {
  for cancel_first in [false, true] {
    let clock = Arc::new(ManualClock::new(Instant::now()));
    let mut fetcher = BarrierFetcher::new(
      1,
      vec![Ok(JwksFetch::Modified {
        encoded: jwks_bytes(&["k"]),
        max_age: Some(Duration::ZERO),
        etag: None,
      })],
    );
    fetcher.timeout = Box::new(|_| Some(Duration::from_secs(1)));
    let resolver = JwksResolver::with_clock(Arc::new(fetcher), clock.clone());
    let key = resolver.resolve("k").await.expect("initial key");
    let mut owner = Box::pin(resolver.resolve("k"));
    let mut waiter = std::pin::pin!(resolver.resolve("k"));
    poll_pending(owner.as_mut());
    poll_pending(waiter.as_mut());

    let elapsed = Duration::from_secs(2);
    clock.advance(elapsed);
    tokio::time::advance(elapsed).await;
    if cancel_first {
      drop(owner);
    }
    let fallback = waiter.await.expect("a timeout allows the cached key");
    assert!(Arc::ptr_eq(&key, &fallback));
  }
}

#[tokio::test(start_paused = true)]
async fn expired_waiter_observes_an_invalid_document_instead_of_using_a_stale_key() {
  let mut fetcher = BarrierFetcher::new(
    1,
    vec![
      Ok(JwksFetch::Modified {
        encoded: jwks_bytes(&["k"]),
        max_age: Some(Duration::ZERO),
        etag: None,
      }),
      Err(JwksFetchError::InvalidResponse),
    ],
  );
  fetcher.timeout = Box::new(|_| Some(Duration::from_secs(10)));
  let fetcher = Arc::new(fetcher);
  let clock = Arc::new(ManualClock::new(Instant::now()));
  let resolver = JwksResolver::with_clock(fetcher.clone(), clock.clone());
  resolver.resolve("k").await.expect("initial key");

  let mut owner = std::pin::pin!(resolver.resolve("k"));
  let mut first = std::pin::pin!(resolver.resolve("k"));
  let mut last = std::pin::pin!(resolver.resolve("k"));
  poll_pending(owner.as_mut());
  poll_pending(first.as_mut());
  poll_pending(last.as_mut());

  fetcher.release.notify_one();
  assert_eq!(owner.await.err(), Some(RathError::InvalidProviderResponse));
  // The next waiter owns the permit but has not yet been scheduled.
  tokio::time::advance(Duration::from_secs(10)).await;
  assert_eq!(last.await.err(), Some(RathError::InvalidProviderResponse));
  clock.advance(FAILURE_BACKOFF);
  assert_eq!(first.await.err(), Some(RathError::InvalidProviderResponse));
}

#[tokio::test]
async fn paused_refresh_owner_does_not_block_waiters_indefinitely() {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
  let resolver = http_resolver(
    listener.local_addr().expect("address"),
    Arc::new(ManualClock::new(Instant::now())),
  );
  let mut held = std::pin::pin!(resolver.resolve("first"));
  let mut context = std::task::Context::from_waker(std::task::Waker::noop());
  assert!(held.as_mut().poll(&mut context).is_pending());
  tokio::time::pause();
  let result = tokio::time::timeout(Duration::from_secs(20), resolver.resolve("second"))
    .await
    .expect("wait must be bounded");
  assert_eq!(result.err(), Some(RathError::ProviderUnavailable));
}

#[tokio::test]
async fn response_age_consumes_the_last_known_good_window() {
  let clock = Arc::new(ManualClock::new(Instant::now()));
  let mut fetcher = BarrierFetcher::new(
    0,
    vec![
      Ok(JwksFetch::Modified {
        encoded: jwks_bytes(&["k"]),
        max_age: Some(Duration::from_secs(60)),
        etag: None,
      }),
      Err(JwksFetchError::Unavailable),
    ],
  );
  fetcher.age = Duration::from_secs(86_459);
  let fetcher = Arc::new(fetcher);
  let resolver = JwksResolver::with_clock(fetcher.clone(), clock.clone());
  let mut owner = std::pin::pin!(resolver.resolve("k"));
  let mut waiter = std::pin::pin!(resolver.resolve("k"));
  let mut context = std::task::Context::from_waker(std::task::Waker::noop());
  assert!(owner.as_mut().poll(&mut context).is_pending());
  assert!(waiter.as_mut().poll(&mut context).is_pending());
  fetcher.release.notify_one();
  owner.await.expect("first key");
  clock.advance(Duration::from_secs(1));
  waiter.await.expect("shared response at the exact deadline");
  assert_eq!(fetcher.call_count(), 1);
  resolver
    .resolve("k")
    .await
    .expect("fallback at the exact deadline");
  clock.advance(Duration::from_secs(1));
  assert_eq!(
    resolver.resolve("k").await.err(),
    Some(RathError::ProviderUnavailable)
  );
}

#[tokio::test]
async fn expired_documents_cannot_extend_the_fallback_window() {
  let (addr, _, server) = spawn_raw_jwks_server(vec![keys_response(
    "Cache-Control: max-age=60\r\nAge: 86461",
  )])
  .await;
  let resolver = http_resolver(addr, Arc::new(ManualClock::new(Instant::now())));
  assert_eq!(
    resolver.resolve("k").await.err(),
    Some(RathError::InvalidProviderResponse)
  );
  server.await.expect("server");
}

#[tokio::test]
async fn cache_directives_apply_to_refresh_and_outages() {
  for (control, conditional) in [
    ("no-cache", true),
    ("No-Store, no-cache", false),
    (r"invalid=unquoted\, no-store", false),
  ] {
    let (addr, requests, server) = spawn_raw_jwks_server(vec![
      keys_response(&format!(
        "Cache-Control: max-age=600\r\nCache-Control: {control}"
      )),
      b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        .to_vec(),
    ])
    .await;
    let resolver = http_resolver(addr, Arc::new(ManualClock::new(Instant::now())));
    resolver
      .resolve("k")
      .await
      .expect("current request can use key");
    assert_eq!(
      resolver.resolve("k").await.err(),
      Some(RathError::ProviderUnavailable)
    );
    server.await.expect("server");
    let requests = requests.lock().expect("requests");
    assert_eq!(
      requests[1].to_ascii_lowercase().contains("if-none-match:"),
      conditional
    );
  }
}

#[tokio::test]
async fn delayed_waiter_checks_deadlines_before_reusing_a_refresh() {
  for (policy, delay, requests_expected, expected_error) in [
    (
      "must-revalidate, max-age=1",
      1,
      2,
      Some(RathError::ProviderUnavailable),
    ),
    ("max-age=60\r\nAge: 86440", 1, 1, None),
    (
      "max-age=60\r\nAge: 86440",
      21,
      1,
      Some(RathError::ProviderUnavailable),
    ),
    ("no-store", 14, 1, Some(RathError::ProviderUnavailable)),
  ] {
    let (addr, requests, server) = spawn_raw_jwks_server(vec![
      keys_response(&format!("Cache-Control: {policy}")),
      b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        .to_vec(),
    ])
    .await;
    let clock = Arc::new(ManualClock::new(Instant::now()));
    let resolver = http_resolver(addr, clock.clone());
    let ((), waiting) = tokio::join!(biased;
      async {
        resolver.resolve("k").await.expect("first lookup");
        clock.advance(Duration::from_secs(delay));
      },
      resolver.resolve("k")
    );
    assert_eq!(waiting.err(), expected_error, "{policy}");
    server.abort();
    assert_eq!(requests.lock().expect("requests").len(), requests_expected);
  }
}

#[tokio::test]
async fn unreadable_cache_fields_do_not_enable_reuse() {
  let (addr, _, server) = spawn_raw_jwks_server(vec![
    keys_response("Cache-Control: no-cache"),
    b"HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=\xff\xfe\r\nConnection: close\r\n\r\n"
      .to_vec(),
    keys_response("Cache-Control: no-store, ext=\"café\""),
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
  ])
  .await;
  let resolver = http_resolver(addr, Arc::new(ManualClock::new(Instant::now())));
  for _ in 0..3 {
    resolver
      .resolve("k")
      .await
      .expect("current request succeeds");
  }
  assert_eq!(
    resolver.resolve("k").await.err(),
    Some(RathError::ProviderUnavailable)
  );
  server.await.expect("server");
}

#[tokio::test]
async fn waiters_revalidate_after_no_store_and_share_the_next_cacheable_response() {
  let (addr, requests, server) = spawn_raw_jwks_server(vec![
    keys_response("Cache-Control: max-age=0"),
    keys_response("Cache-Control: no-store"),
    keys_response("Cache-Control: max-age=0"),
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
  ])
  .await;
  let resolver = http_resolver(addr, Arc::new(ManualClock::new(Instant::now())));
  resolver.resolve("k").await.expect("initial key");
  let (first, second, third) =
    tokio::join!(biased; resolver.resolve("k"), resolver.resolve("k"), resolver.resolve("k"));
  first.expect("validated");
  second.expect("validated independently");
  third.expect("shared the response after no-store");
  assert_eq!(requests.lock().expect("requests").len(), 3);
  server.abort();
}

#[tokio::test]
async fn revalidation_preserves_cache_restrictions_until_replaced() {
  let (addr, _, server) = spawn_raw_jwks_server(vec![
    keys_response("Cache-Control: no-cache"),
    b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n".to_vec(),
    b"HTTP/1.1 304 Not Modified\r\nCache-Control: must-revalidate, max-age=30\r\nConnection: close\r\n\r\n".to_vec(),
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
  ]).await;
  let clock = Arc::new(ManualClock::new(Instant::now()));
  let resolver = http_resolver(addr, clock.clone());
  for _ in 0..3 {
    resolver.resolve("k").await.expect("validated");
  }
  clock.advance(Duration::from_secs(10));
  resolver.resolve("k").await.expect("still fresh");
  clock.advance(Duration::from_secs(20));
  assert_eq!(
    resolver.resolve("k").await.err(),
    Some(RathError::ProviderUnavailable)
  );
  server.await.expect("server");
}

#[tokio::test]
async fn revalidation_uses_the_original_lifetime_and_the_new_response_age() {
  let (addr, requests, server) = spawn_raw_jwks_server(vec![
    keys_response(
      "Cache-Control: ext=\"ignore\\\", no-store, max-age=0, end\", max-age=120\r\nAge: 119",
    ),
    b"HTTP/1.1 304 Not Modified\r\nAge: 10\r\nConnection: close\r\n\r\n".to_vec(),
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
  ])
  .await;
  let clock = Arc::new(ManualClock::new(Instant::now()));
  let resolver = http_resolver(addr, clock.clone());

  resolver.resolve("k").await.expect("initial key");
  clock.advance(Duration::from_secs(1));
  resolver.resolve("k").await.expect("revalidation");
  assert_eq!(requests.lock().expect("requests").len(), 2);
  clock.advance(Duration::from_secs(90));
  resolver.resolve("k").await.expect("still fresh");
  clock.advance(Duration::from_secs(20));
  assert_eq!(
    resolver.resolve("k").await.err(),
    Some(RathError::InvalidProviderResponse)
  );
  server.await.expect("server");
}

#[tokio::test]
async fn stalled_jwks_download_releases_the_refresh_lock() {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
  let addr = listener.local_addr().expect("address");
  let client = reqwest::Client::builder()
    .no_proxy()
    .build()
    .expect("client");
  let fetcher = HttpJwksFetcher::new(
    client,
    Url::parse(&format!("http://{addr}/keys")).expect("url"),
  );
  let resolver = Arc::new(JwksResolver::new(Arc::new(fetcher)));
  let pending = tokio::spawn({
    let resolver = resolver.clone();
    async move { resolver.resolve("key").await }
  });
  let (_socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
    .await
    .expect("resolver requests the document")
    .expect("accepted");
  tokio::time::pause();
  let first = tokio::time::timeout(Duration::from_secs(30), pending)
    .await
    .expect("download must be bounded")
    .expect("task");
  assert_eq!(first.err(), Some(RathError::ProviderUnavailable));
  assert_eq!(
    resolver.resolve("key").await.err(),
    Some(RathError::ProviderUnavailable)
  );
}

#[tokio::test]
async fn http_jwks_fetcher_handles_conditional_headers_and_status_errors() {
  let valid_body = jwks_bytes(&["k1"]);
  let (addr, seen_requests, server) = spawn_raw_jwks_server(vec![
    [
      format!(
        "HTTP/1.1 200 OK\r\nCache-Control: public\r\nCache-Control: MAX-AGE=\"120\"\r\nAge: 115\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        valid_body.len()
      )
      .into_bytes(),
      valid_body.clone(),
    ]
    .concat(),
    [
      b"HTTP/1.1 200 OK\r\nCache-Control: max-age=\xff\xfe\r\nContent-Length: ".to_vec(),
      valid_body.len().to_string().into_bytes(),
      b"\r\nConnection: close\r\n\r\n".to_vec(),
      valid_body,
    ]
    .concat(),
    b"HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=45\r\nETag: \"v2\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
  ])
  .await;

  let fetcher = HttpJwksFetcher::new(
    reqwest::Client::new(),
    Url::parse(&format!("http://{addr}/.well-known/jwks.json")).expect("valid URL"),
  );

  let first = fetcher.fetch(None).await.expect("first fetch succeeds");
  assert!(matches!(
    first,
    JwksFetch::Modified {
      max_age: Some(d),
      etag: Some(ref tag),
      ..
    } if d == Duration::from_secs(120) && tag == "\"v1\""
  ));

  let non_utf8 = fetcher
    .fetch(None)
    .await
    .expect("non-utf8 cache-control falls back safely");
  assert!(matches!(
    non_utf8,
    JwksFetch::Modified { max_age: None, .. }
  ));

  let not_mod = fetcher
    .fetch(Some("\"v1\"".into()))
    .await
    .expect("304 succeeds");
  assert!(matches!(
    not_mod,
    JwksFetch::NotModified {
      max_age: Some(d),
      etag: Some(ref tag),
    } if d == Duration::from_secs(45) && tag == "\"v2\""
  ));

  assert_eq!(
    fetcher.fetch(None).await.err(),
    Some(JwksFetchError::Unavailable)
  );
  assert_eq!(
    fetcher.fetch(None).await.err(),
    Some(JwksFetchError::Unavailable)
  );
  assert_eq!(
    fetcher.fetch(None).await.err(),
    Some(JwksFetchError::InvalidResponse)
  );

  server.await.expect("server completes");

  let captured = seen_requests.lock().expect("requests lock");
  assert!(
    captured[2]
      .to_ascii_lowercase()
      .contains("if-none-match: \"v1\"")
  );
}

#[tokio::test]
async fn http_jwks_fetcher_rejects_oversized_truncated_and_unreachable_responses() {
  let (addr, _, server) = spawn_raw_jwks_server(vec![
    format!(
      "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
      257 * 1024,
      "x".repeat(257 * 1024)
    )
    .into_bytes(),
    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\npart".to_vec(),
  ])
  .await;

  let fetcher = HttpJwksFetcher::new(
    reqwest::Client::new(),
    Url::parse(&format!("http://{addr}/.well-known/jwks.json")).expect("valid URL"),
  );

  assert_eq!(
    fetcher.fetch(None).await.err(),
    Some(JwksFetchError::InvalidResponse)
  );
  assert_eq!(
    fetcher.fetch(None).await.err(),
    Some(JwksFetchError::Unavailable)
  );
  server.await.expect("server completes");

  let closed = TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind ephemeral port");
  let closed_addr = closed.local_addr().expect("ephemeral addr");
  drop(closed);
  let dead_fetcher = HttpJwksFetcher::new(
    reqwest::Client::new(),
    Url::parse(&format!("http://{closed_addr}/jwks.json")).expect("valid URL"),
  );
  assert_eq!(
    dead_fetcher.fetch(None).await.err(),
    Some(JwksFetchError::Unavailable)
  );
}

fn multi_alg_jwks_payload() -> Vec<u8> {
  serde_json::to_vec(&json!({
    "keys": [
      { "alg": "RS256", "e": "AQAB", "kid": "oidc-1", "kty": "RSA", "n": RSA_MODULUS, "key_ops": ["verify"], "ext": true },
      { "alg": "ES256", "crv": "P-256", "kid": "oidc-es256-1", "kty": "EC", "x": P256_X, "y": P256_Y, "key_ops": ["verify"], "ext": true },
      { "alg": "EdDSA", "crv": "Ed25519", "kid": "oidc-eddsa-1", "kty": "OKP", "x": ED25519_X, "key_ops": ["verify"], "ext": true },
      { "alg": "ES256K", "crv": "secp256k1", "kid": "oidc-es256k-1", "kty": "EC", "x": P256_X, "y": P256_Y, "key_ops": ["verify"], "ext": true },
      { "crv": "P-256", "kid": "es256-no-alg", "kty": "EC", "x": P256_X, "y": P256_Y },
      { "crv": "Ed25519", "kid": "eddsa-no-alg", "kty": "OKP", "x": ED25519_X },
      { "alg": "ES256", "crv": "P-256", "kid": "bad-ec-len", "kty": "EC", "x": "AA", "y": "AA" },
      { "alg": "EdDSA", "crv": "Ed25519", "kid": "bad-ed-len", "kty": "OKP", "x": "AA" },
      { "alg": "ES384", "crv": "P-384", "kid": "p384-key", "kty": "EC", "x": P256_X, "y": P256_Y },
      null,
      123,
      { "kid": 999, "kty": "RSA" }
    ]
  }))
  .expect("multi-alg JWKS serializes")
}

#[tokio::test]
async fn jwks_resolver_supports_rs256_es256_eddsa_and_ignores_es256k() {
  let fetcher = Arc::new(ScriptedFetcher::new(vec![Ok(JwksFetch::Modified {
    encoded: multi_alg_jwks_payload(),
    max_age: Some(Duration::from_secs(60)),
    etag: Some("\"multi\"".into()),
  })]));
  let resolver =
    JwksResolver::with_clock(fetcher.clone(), Arc::new(ManualClock::new(Instant::now())));

  let rsa_a = resolver
    .resolve_for_algorithm("oidc-1", Algorithm::RS256)
    .await
    .expect("RS256 resolves");
  let rsa_b = resolver.resolve("oidc-1").await.expect("cached RS256 hit");
  assert!(Arc::ptr_eq(&rsa_a, &rsa_b));

  resolver
    .resolve_for_algorithm("oidc-es256-1", Algorithm::ES256)
    .await
    .expect("ES256 resolves");
  resolver
    .resolve_for_algorithm("es256-no-alg", Algorithm::ES256)
    .await
    .expect("ES256 without explicit alg resolves");
  resolver
    .resolve_for_algorithm("oidc-eddsa-1", Algorithm::EdDSA)
    .await
    .expect("EdDSA resolves");
  resolver
    .resolve_for_algorithm("eddsa-no-alg", Algorithm::EdDSA)
    .await
    .expect("EdDSA without explicit alg resolves");
  assert_eq!(fetcher.call_count(), 1);
}

#[tokio::test]
async fn jwks_resolver_pins_algorithms_on_fresh_and_lkg_lookups() {
  let t0 = Instant::now();
  let clock = Arc::new(ManualClock::new(t0));
  let fetcher = Arc::new(ScriptedFetcher::new(vec![
    Ok(JwksFetch::Modified {
      encoded: multi_alg_jwks_payload(),
      max_age: Some(Duration::from_secs(60)),
      etag: Some("\"multi\"".into()),
    }),
    Err(JwksFetchError::Unavailable),
  ]));
  let resolver = JwksResolver::with_clock(fetcher.clone(), clock.clone());

  // Unsupported algorithm fails immediately without fetching
  assert_eq!(
    resolver
      .resolve_for_algorithm("oidc-1", Algorithm::HS256)
      .await
      .err(),
    Some(RathError::InvalidIdentity)
  );
  assert_eq!(fetcher.call_count(), 0);

  // Load cache, then verify rejected keys and cross-algorithm rejections do not refetch
  assert_eq!(
    resolver
      .resolve_for_algorithm("oidc-es256k-1", Algorithm::ES256)
      .await
      .err(),
    Some(RathError::InvalidIdentity)
  );
  assert_eq!(
    resolver.resolve("p384-key").await.err(),
    Some(RathError::InvalidIdentity)
  );
  assert_eq!(
    resolver
      .resolve_for_algorithm("oidc-es256-1", Algorithm::RS256)
      .await
      .err(),
    Some(RathError::InvalidIdentity)
  );
  assert_eq!(
    resolver
      .resolve_for_algorithm("bad-ec-len", Algorithm::ES256)
      .await
      .err(),
    Some(RathError::InvalidProviderResponse)
  );
  assert_eq!(
    resolver
      .resolve_for_algorithm("bad-ed-len", Algorithm::EdDSA)
      .await
      .err(),
    Some(RathError::InvalidProviderResponse)
  );
  assert_eq!(fetcher.call_count(), 1);

  // During a temporary outage, LKG respects algorithm pinning
  clock.advance(Duration::from_secs(60));
  resolver
    .resolve_for_algorithm("oidc-es256-1", Algorithm::ES256)
    .await
    .expect("matching algorithm uses LKG key");
  assert_eq!(
    resolver
      .resolve_for_algorithm("oidc-es256-1", Algorithm::RS256)
      .await
      .err(),
    Some(RathError::ProviderUnavailable)
  );
  assert_eq!(fetcher.call_count(), 2);
}

#[tokio::test]
async fn jwks_raw_value_parser_handles_escaped_strings_and_detects_escaped_duplicate_kids() {
  let escaped_valid = format!(
    r#"{{"keys":[{{"alg":"RS256","e":"AQAB","kid":"esc\u0031","kty":"RSA","n":"{RSA_MODULUS}","use":"si\u0067"}}]}}"#
  );
  let resolver = JwksResolver::new(Arc::new(ScriptedFetcher::new(vec![Ok(
    JwksFetch::Modified {
      encoded: escaped_valid.into_bytes(),
      max_age: Some(Duration::from_secs(60)),
      etag: None,
    },
  )])));
  resolver
    .resolve_for_algorithm("esc1", Algorithm::RS256)
    .await
    .expect("JSON-escaped kid and use unescape cleanly");

  let escaped_dup = format!(
    r#"{{"keys":[{{"alg":"RS256","e":"AQAB","kid":"k1","kty":"RSA","n":"{RSA_MODULUS}"}},{{"alg":"RS256","e":"AQAB","kid":"k\u0031","kty":"RSA","n":"{RSA_MODULUS}"}}]}}"#
  );
  let dup_resolver = JwksResolver::new(Arc::new(ScriptedFetcher::new(vec![Ok(
    JwksFetch::Modified {
      encoded: escaped_dup.into_bytes(),
      max_age: Some(Duration::from_secs(60)),
      etag: None,
    },
  )])));
  assert_eq!(
    dup_resolver.resolve("k1").await.err(),
    Some(RathError::InvalidProviderResponse)
  );
}
