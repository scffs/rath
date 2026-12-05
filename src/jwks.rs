//! Single-flight JWKS caching, `ETag` revalidation, bounded last-known-good fallback,
//! and pinned RS256 key validation for OIDC ID token verification.

use std::{
  collections::{HashMap, HashSet},
  sync::Arc,
  time::{Duration, Instant},
};

use async_trait::async_trait;
use jsonwebtoken::{
  DecodingKey,
  jwk::{AlgorithmParameters, Jwk, KeyAlgorithm, KeyOperations, PublicKeyUse},
};
use reqwest::{Client, StatusCode, header};
use serde::Deserialize;
use serde_json::Value as JsonValue;
use tokio::sync::Mutex;
use tracing::warn;
use url::Url;

use crate::{
  error::RathError,
  http::{JWKS_RESPONSE_MAX_BYTES, ResponseBodyError, read_response_body},
};

const DEFAULT_JWKS_TTL: Duration = Duration::from_hours(1);
const MAX_JWKS_TTL: Duration = Duration::from_hours(24);
const LAST_KNOWN_GOOD_TTL: Duration = Duration::from_hours(24);
const JWKS_REFRESH_FAILURE_BACKOFF: Duration = Duration::from_secs(5);

/// Monotonic time source used by [`JwksResolver`] for TTL and backoff decisions.
pub trait MonotonicClock: Send + Sync {
  /// Returns the current monotonic instant.
  fn now(&self) -> Instant;
}

/// Default [`MonotonicClock`] backed by [`Instant::now`].
#[derive(Debug, Default)]
pub struct SystemMonotonicClock;

impl MonotonicClock for SystemMonotonicClock {
  fn now(&self) -> Instant {
    Instant::now()
  }
}

/// Outcome of fetching a provider's JWKS document.
#[derive(Debug)]
pub enum JwksFetch {
  /// Upstream returned a fresh JWKS JSON payload.
  Modified {
    /// Raw JSON bytes of the JWKS document.
    encoded: Vec<u8>,
    /// Parsed `Cache-Control: max-age` duration, if provided by upstream.
    max_age: Option<Duration>,
    /// Upstream `ETag` header value for subsequent conditional requests.
    etag: Option<String>,
  },
  /// Upstream returned `304 Not Modified` for the supplied `ETag`.
  NotModified {
    /// Parsed `Cache-Control: max-age` duration, if provided by upstream.
    max_age: Option<Duration>,
    /// Optional replacement `ETag` header value.
    etag: Option<String>,
  },
}

/// Transport or protocol error while fetching a provider's JWKS document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwksFetchError {
  /// Network, timeout, 429, or 5xx error; resolver may fall back to bounded last-known-good keys.
  Unavailable,
  /// Non-retryable 4xx or oversized response body.
  InvalidResponse,
}

/// Injectable JWKS transport boundary used by OIDC providers.
#[async_trait]
pub trait JwksFetcher: Send + Sync {
  /// Fetches the JWKS document, optionally sending `If-None-Match` with `etag`.
  async fn fetch(&self, etag: Option<String>) -> Result<JwksFetch, JwksFetchError>;
}

/// Default HTTP [`JwksFetcher`] backed by a configured `reqwest::Client`.
pub struct HttpJwksFetcher {
  client: Client,
  url: Url,
}

impl HttpJwksFetcher {
  /// Creates an HTTP fetcher targeting `url`.
  #[must_use]
  pub const fn new(client: Client, url: Url) -> Self {
    Self { client, url }
  }
}

#[async_trait]
impl JwksFetcher for HttpJwksFetcher {
  async fn fetch(&self, etag: Option<String>) -> Result<JwksFetch, JwksFetchError> {
    let mut request = self.client.get(self.url.clone());

    if let Some(etag) = etag {
      request = request.header(header::IF_NONE_MATCH, etag);
    }

    let response = request.send().await.map_err(|error| {
      warn!(
        timeout = error.is_timeout(),
        connect = error.is_connect(),
        "JWKS request failed"
      );
      JwksFetchError::Unavailable
    })?;

    let status = response.status();
    let max_age = cache_max_age(response.headers());
    let etag = response
      .headers()
      .get(header::ETAG)
      .and_then(|value| value.to_str().ok())
      .map(ToOwned::to_owned);

    if status == StatusCode::NOT_MODIFIED {
      return Ok(JwksFetch::NotModified { max_age, etag });
    }

    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
      return Err(JwksFetchError::Unavailable);
    }

    if !status.is_success() {
      return Err(JwksFetchError::InvalidResponse);
    }

    let encoded = read_response_body(response, JWKS_RESPONSE_MAX_BYTES)
      .await
      .map_err(|error| match error {
        ResponseBodyError::ReadFailed(_) => JwksFetchError::Unavailable,
        ResponseBodyError::TooLarge => JwksFetchError::InvalidResponse,
      })?
      .to_vec();

    Ok(JwksFetch::Modified {
      encoded,
      max_age,
      etag,
    })
  }
}

/// Caching, single-flight JWKS resolver supporting `ETag` revalidation, failure backoff,
/// and bounded last-known-good key fallback.
pub struct JwksResolver {
  fetcher: Arc<dyn JwksFetcher>,
  clock: Arc<dyn MonotonicClock>,
  cache: Mutex<JwksCache>,
  refresh: Mutex<()>,
}

impl JwksResolver {
  /// Creates a resolver using [`SystemMonotonicClock`].
  #[must_use]
  pub fn new(fetcher: Arc<dyn JwksFetcher>) -> Self {
    Self::with_clock(fetcher, Arc::new(SystemMonotonicClock))
  }

  /// Creates a resolver with an injectable [`MonotonicClock`] for deterministic testing.
  #[must_use]
  pub fn with_clock(fetcher: Arc<dyn JwksFetcher>, clock: Arc<dyn MonotonicClock>) -> Self {
    Self {
      fetcher,
      clock,
      cache: Mutex::new(JwksCache::default()),
      refresh: Mutex::new(()),
    }
  }

  /// Resolves the pinned RS256 [`DecodingKey`] for `key_id`, refreshing from upstream when needed.
  ///
  /// # Errors
  /// Returns [`RathError::InvalidIdentity`] for unknown/disallowed keys,
  /// [`RathError::InvalidProviderResponse`] for malformed JWKS payloads, or
  /// [`RathError::ProviderUnavailable`] when upstream is unreachable with no valid cached key.
  pub async fn resolve(&self, key_id: &str) -> Result<DecodingKey, RathError> {
    self.resolve_with_now(key_id, || self.clock.now()).await
  }

  #[cfg(test)]
  async fn resolve_at(&self, key_id: &str, now: Instant) -> Result<DecodingKey, RathError> {
    self.resolve_with_now(key_id, || now).await
  }

  async fn resolve_with_now(
    &self,
    key_id: &str,
    clock_now: impl Fn() -> Instant,
  ) -> Result<DecodingKey, RathError> {
    let started_at = clock_now();
    {
      let cache = self.cache.lock().await;
      if let Some(result) = cache.fresh_lookup(key_id, clock_now()) {
        return result;
      }
    }

    // Only refreshes serialize behind the network call; valid cached keys do
    // not wait for an unrelated key ID to be fetched.
    let _refresh = self.refresh.lock().await;
    let cache = self.cache.lock().await;
    let checked_at = clock_now();

    if let Some(result) = cache.fresh_lookup(key_id, checked_at) {
      return result;
    }

    if cache
      .last_refresh_completed_at
      .is_some_and(|completed_at| completed_at >= started_at)
      || cache
        .refresh_retry_after
        .is_some_and(|retry_after| checked_at < retry_after)
    {
      return cache.result_after_shared_refresh(key_id, checked_at);
    }

    let etag = cache.etag.clone();
    drop(cache);

    let fetch = self.fetcher.fetch(etag).await;
    let mut cache = self.cache.lock().await;
    cache.apply_fetch(key_id, fetch, clock_now())
  }
}

#[derive(Default)]
struct JwksCache {
  keys: HashMap<String, DecodingKey>,
  rejected_keys: HashMap<String, RathError>,
  etag: Option<String>,
  fresh_until: Option<Instant>,
  stale_until: Option<Instant>,
  refresh_error: Option<RathError>,
  refresh_retry_after: Option<Instant>,
  last_refresh_completed_at: Option<Instant>,
}

impl JwksCache {
  fn fresh_lookup(&self, key_id: &str, now: Instant) -> Option<Result<DecodingKey, RathError>> {
    if self
      .fresh_until
      .is_none_or(|fresh_until| now >= fresh_until)
    {
      return None;
    }

    if let Some(key) = self.keys.get(key_id) {
      return Some(Ok(key.clone()));
    }

    self
      .rejected_keys
      .get(key_id)
      .map(|error| Err(error.clone()))
  }

  fn lookup_key(&self, key_id: &str) -> Result<DecodingKey, RathError> {
    if let Some(key) = self.keys.get(key_id) {
      return Ok(key.clone());
    }

    Err(
      self
        .rejected_keys
        .get(key_id)
        .cloned()
        .unwrap_or(RathError::InvalidIdentity),
    )
  }

  fn last_known_good(&self, key_id: &str, now: Instant) -> Option<DecodingKey> {
    self
      .stale_until
      .is_some_and(|stale_until| now <= stale_until)
      .then(|| self.keys.get(key_id).cloned())
      .flatten()
  }

  fn result_after_shared_refresh(
    &self,
    key_id: &str,
    now: Instant,
  ) -> Result<DecodingKey, RathError> {
    match self.refresh_error.as_ref() {
      Some(RathError::ProviderUnavailable) => self.last_known_good(key_id, now).map_or_else(
        || Err(RathError::ProviderUnavailable),
        |key| {
          warn!("Using bounded last-known-good JWKS signing key");
          Ok(key)
        },
      ),
      Some(error) => Err(error.clone()),
      None => self.lookup_key(key_id),
    }
  }

  fn apply_fetch(
    &mut self,
    key_id: &str,
    fetch: Result<JwksFetch, JwksFetchError>,
    completed_at: Instant,
  ) -> Result<DecodingKey, RathError> {
    match fetch {
      Ok(JwksFetch::Modified {
        encoded,
        max_age,
        etag,
      }) => {
        let parsed = match parse_jwks(&encoded) {
          Ok(parsed) => parsed,
          Err(error) => {
            self.record_refresh_error(error.clone(), completed_at);
            return Err(error);
          }
        };

        let ttl = bounded_cache_ttl(max_age);
        self.keys = parsed.valid_keys;
        self.rejected_keys = parsed.rejected_keys;
        self.etag = etag;
        self.fresh_until = Some(completed_at + ttl);
        self.stale_until = Some(completed_at + ttl + LAST_KNOWN_GOOD_TTL);
        self.record_refresh_success(completed_at);
        self.lookup_key(key_id)
      }

      Ok(JwksFetch::NotModified { max_age, etag }) => {
        if self.keys.is_empty() {
          self.record_refresh_error(RathError::InvalidProviderResponse, completed_at);
          return Err(RathError::InvalidProviderResponse);
        }

        let ttl = bounded_cache_ttl(max_age);
        if etag.is_some() {
          self.etag = etag;
        }
        self.fresh_until = Some(completed_at + ttl);
        self.stale_until = Some(completed_at + ttl + LAST_KNOWN_GOOD_TTL);
        self.record_refresh_success(completed_at);
        self.lookup_key(key_id)
      }

      Err(JwksFetchError::Unavailable) => {
        self.record_refresh_error(RathError::ProviderUnavailable, completed_at);

        if let Some(key) = self.last_known_good(key_id, completed_at) {
          warn!("Using bounded last-known-good JWKS signing key");
          return Ok(key);
        }

        Err(RathError::ProviderUnavailable)
      }

      Err(JwksFetchError::InvalidResponse) => {
        self.record_refresh_error(RathError::InvalidProviderResponse, completed_at);
        Err(RathError::InvalidProviderResponse)
      }
    }
  }

  fn record_refresh_error(&mut self, error: RathError, now: Instant) {
    self.refresh_error = Some(error);
    self.refresh_retry_after = Some(now + JWKS_REFRESH_FAILURE_BACKOFF);
    self.last_refresh_completed_at = Some(now);
  }

  fn record_refresh_success(&mut self, now: Instant) {
    self.refresh_error = None;
    self.refresh_retry_after = None;
    self.last_refresh_completed_at = Some(now);
  }
}

fn cache_max_age(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
  headers
    .get(header::CACHE_CONTROL)?
    .to_str()
    .ok()?
    .split(',')
    .map(str::trim)
    .find_map(|directive| {
      directive
        .split_once('=')
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("max-age"))
        .and_then(|(_, value)| value.trim().trim_matches('"').parse::<u64>().ok())
    })
    .map(Duration::from_secs)
}

fn bounded_cache_ttl(max_age: Option<Duration>) -> Duration {
  max_age.unwrap_or(DEFAULT_JWKS_TTL).min(MAX_JWKS_TTL)
}

#[derive(Deserialize)]
struct RawJwkSet {
  keys: Vec<JsonValue>,
}

struct ParsedJwks {
  valid_keys: HashMap<String, DecodingKey>,
  rejected_keys: HashMap<String, RathError>,
}

fn parse_jwks(encoded_jwks: &[u8]) -> Result<ParsedJwks, RathError> {
  let jwks: RawJwkSet = serde_json::from_slice(encoded_jwks).map_err(|_| {
    warn!(
      bytes = encoded_jwks.len(),
      "JWKS response JSON could not be decoded"
    );
    RathError::InvalidProviderResponse
  })?;
  let mut seen = HashSet::with_capacity(jwks.keys.len());
  let mut valid_keys = HashMap::new();
  let mut rejected_keys = HashMap::new();

  for encoded_jwk in jwks.keys {
    let Some(key_id) = encoded_jwk
      .get("kid")
      .and_then(JsonValue::as_str)
      .filter(|key_id| !key_id.is_empty())
      .map(ToOwned::to_owned)
    else {
      continue;
    };

    if !seen.insert(key_id.clone()) {
      return Err(RathError::InvalidProviderResponse);
    }

    let Ok(jwk) = serde_json::from_value::<Jwk>(encoded_jwk) else {
      rejected_keys.insert(key_id, RathError::InvalidProviderResponse);
      continue;
    };

    if !jwk_is_allowed(&jwk) {
      rejected_keys.insert(key_id, RathError::InvalidIdentity);
      continue;
    }

    let Ok(key) = DecodingKey::from_jwk(&jwk) else {
      rejected_keys.insert(key_id, RathError::InvalidProviderResponse);
      continue;
    };

    valid_keys.insert(key_id, key);
  }

  Ok(ParsedJwks {
    valid_keys,
    rejected_keys,
  })
}

fn jwk_is_allowed(jwk: &Jwk) -> bool {
  let algorithm_matches = matches!(jwk.common.key_algorithm, None | Some(KeyAlgorithm::RS256));
  let use_matches = matches!(
    jwk.common.public_key_use,
    None | Some(PublicKeyUse::Signature)
  );
  let operations_match = jwk.common.key_operations.as_ref().is_none_or(|operations| {
    !operations.is_empty()
      && operations
        .iter()
        .all(|operation| matches!(operation, KeyOperations::Verify))
  });
  let key_type_matches = matches!(jwk.algorithm, AlgorithmParameters::RSA(_));

  algorithm_matches && use_matches && operations_match && key_type_matches
}

#[cfg(test)]
mod tests {
  use std::{
    collections::{HashMap, VecDeque},
    sync::{
      Arc, Mutex as StdMutex,
      atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
  };

  use async_trait::async_trait;
  use jsonwebtoken::DecodingKey;
  use serde_json::json;
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    sync::Notify,
  };

  use super::{
    HttpJwksFetcher, JwksFetch, JwksFetchError, JwksFetcher, JwksResolver, LAST_KNOWN_GOOD_TTL,
    MonotonicClock, jwk_is_allowed, parse_jwks,
  };
  use crate::error::RathError;

  const RSA_MODULUS: &str = concat!(
    "9O56-FuNRdwzRdCGNjikBLTdb5xKCNgqDSrdxINqjXPNGBodIPOQOKGQgoXmyPohzYAPgPhTvu8waijH",
    "2ULD5h50GBmIycgIrg2qlqu9jcZdX7Rvr-27cN1AZxSGbhCo-XFZGnI4dPxzNzsHAMFdO-UVZjPob67-",
    "6MrwUXGeK6IzVUAx0PT40O27UuBjhPawbqGW1iEsAfxfkHjzP4zbd-sU6zgSNszFAPLXN5TUSLOPsakE",
    "HR9sMoweh5ofhufzSdVoDKQ6YY1-PpvoXttZsMr0gEr9BcLqsysF2pCtBbkI_uvN6QvYZvlUWAMvVWvo",
    "nfx4gah6Qt-6ioSNmXQ1yw",
  );

  fn verified_keys(
    encoded_jwks: &[u8],
    requested_key_id: &str,
  ) -> Result<HashMap<String, DecodingKey>, RathError> {
    let parsed = parse_jwks(encoded_jwks)?;
    if let Some(error) = parsed.rejected_keys.get(requested_key_id) {
      return Err(error.clone());
    }
    Ok(parsed.valid_keys)
  }

  struct FakeFetcher {
    responses: StdMutex<VecDeque<Result<JwksFetch, JwksFetchError>>>,
    etags: StdMutex<Vec<Option<String>>>,
    calls: AtomicUsize,
  }

  impl FakeFetcher {
    fn new(responses: Vec<Result<JwksFetch, JwksFetchError>>) -> Self {
      Self {
        responses: StdMutex::new(responses.into()),
        etags: StdMutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
      }
    }
  }

  #[async_trait]
  impl JwksFetcher for FakeFetcher {
    async fn fetch(&self, etag: Option<String>) -> Result<JwksFetch, JwksFetchError> {
      self.calls.fetch_add(1, Ordering::SeqCst);
      self.etags.lock().expect("fake JWKS ETags lock").push(etag);
      self
        .responses
        .lock()
        .expect("fake JWKS responses lock")
        .pop_front()
        .expect("a fake JWKS response is configured")
    }
  }

  struct TestClock {
    now: StdMutex<Instant>,
    reads: AtomicUsize,
    read_completed: Notify,
  }

  impl TestClock {
    fn new(now: Instant) -> Self {
      Self {
        now: StdMutex::new(now),
        reads: AtomicUsize::new(0),
        read_completed: Notify::new(),
      }
    }

    fn set(&self, now: Instant) {
      *self.now.lock().expect("test clock lock") = now;
    }

    fn read_count(&self) -> usize {
      self.reads.load(Ordering::SeqCst)
    }

    async fn wait_for_reads(&self, expected: usize) {
      loop {
        let read_completed = self.read_completed.notified();
        if self.read_count() >= expected {
          return;
        }
        read_completed.await;
      }
    }
  }

  impl MonotonicClock for TestClock {
    fn now(&self) -> Instant {
      let now = *self.now.lock().expect("test clock lock");
      self.reads.fetch_add(1, Ordering::SeqCst);
      self.read_completed.notify_one();
      now
    }
  }

  #[derive(Clone, Copy)]
  enum BlockingRefreshFailure {
    Unavailable,
    MalformedResponse,
  }

  struct BlockingRefreshFetcher {
    calls: AtomicUsize,
    refresh_started: Notify,
    release_refresh: Notify,
    failure: BlockingRefreshFailure,
    initial_ttl: Duration,
  }

  impl BlockingRefreshFetcher {
    fn new(failure: BlockingRefreshFailure) -> Self {
      Self {
        calls: AtomicUsize::new(0),
        refresh_started: Notify::new(),
        release_refresh: Notify::new(),
        failure,
        initial_ttl: Duration::ZERO,
      }
    }

    fn failed_refresh(&self) -> Result<JwksFetch, JwksFetchError> {
      match self.failure {
        BlockingRefreshFailure::Unavailable => Err(JwksFetchError::Unavailable),
        BlockingRefreshFailure::MalformedResponse => Ok(JwksFetch::Modified {
          encoded: b"not-json".to_vec(),
          max_age: None,
          etag: Some("malformed".into()),
        }),
      }
    }
  }

  #[async_trait]
  impl JwksFetcher for BlockingRefreshFetcher {
    async fn fetch(&self, _etag: Option<String>) -> Result<JwksFetch, JwksFetchError> {
      match self.calls.fetch_add(1, Ordering::SeqCst) {
        0 => Ok(modified(&["key-1"], self.initial_ttl)),
        1 => {
          self.refresh_started.notify_one();
          self.release_refresh.notified().await;
          self.failed_refresh()
        }
        _ => self.failed_refresh(),
      }
    }
  }

  struct RecoveryFetcher {
    calls: AtomicUsize,
    refresh_started: Notify,
    release_refresh: Notify,
  }

  #[async_trait]
  impl JwksFetcher for RecoveryFetcher {
    async fn fetch(&self, _etag: Option<String>) -> Result<JwksFetch, JwksFetchError> {
      match self.calls.fetch_add(1, Ordering::SeqCst) {
        0 => Err(JwksFetchError::InvalidResponse),
        1 => {
          self.refresh_started.notify_one();
          self.release_refresh.notified().await;
          Ok(modified(&["key-1"], Duration::ZERO))
        }
        _ => Err(JwksFetchError::Unavailable),
      }
    }
  }

  fn jwks(key_ids: &[&str]) -> Vec<u8> {
    serde_json::to_vec(&json!({
      "keys": key_ids.iter().map(|key_id| json!({
        "alg": "RS256", "e": "AQAB", "kid": key_id, "kty": "RSA",
        "n": RSA_MODULUS, "use": "sig"
      })).collect::<Vec<_>>()
    }))
    .expect("JWKS fixture serializes")
  }

  fn modified(key_ids: &[&str], max_age: Duration) -> JwksFetch {
    JwksFetch::Modified {
      encoded: jwks(key_ids),
      max_age: Some(max_age),
      etag: Some("v1".into()),
    }
  }

  #[tokio::test]
  async fn known_key_is_reused_until_cache_expiry() {
    let fetcher = Arc::new(FakeFetcher::new(vec![Ok(modified(
      &["key-1"],
      Duration::from_secs(60),
    ))]));
    let resolver = JwksResolver::new(fetcher.clone());
    let now = Instant::now();

    resolver.resolve_at("key-1", now).await.expect("key loads");
    resolver
      .resolve_at("key-1", now + Duration::from_secs(30))
      .await
      .expect("fresh key is reused");

    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);
  }

  #[tokio::test]
  async fn unknown_key_forces_one_refresh_even_while_cache_is_fresh() {
    let fetcher = Arc::new(FakeFetcher::new(vec![
      Ok(modified(&["key-1"], Duration::from_secs(60))),
      Ok(modified(&["key-1", "key-2"], Duration::from_secs(60))),
    ]));
    let resolver = JwksResolver::new(fetcher.clone());
    let now = Instant::now();

    resolver
      .resolve_at("key-1", now)
      .await
      .expect("first key loads");
    resolver
      .resolve_at("key-2", now + Duration::from_secs(1))
      .await
      .expect("unknown key appears after refresh");

    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 2);
  }

  #[tokio::test]
  async fn expired_key_revalidates_with_etag_and_honors_not_modified_ttl() {
    let fetcher = Arc::new(FakeFetcher::new(vec![
      Ok(modified(&["key-1"], Duration::from_secs(1))),
      Ok(JwksFetch::NotModified {
        max_age: Some(Duration::from_secs(60)),
        etag: None,
      }),
    ]));
    let resolver = JwksResolver::new(fetcher.clone());
    let now = Instant::now();

    resolver.resolve_at("key-1", now).await.expect("key loads");
    resolver
      .resolve_at("key-1", now + Duration::from_secs(2))
      .await
      .expect("expired key revalidates");
    resolver
      .resolve_at("key-1", now + Duration::from_secs(30))
      .await
      .expect("304 TTL keeps the key fresh");

    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 2);
    assert_eq!(
      *fetcher.etags.lock().expect("fake JWKS ETags lock"),
      vec![None, Some("v1".into())]
    );
  }

  #[tokio::test]
  async fn last_known_good_key_is_bounded_after_network_failure() {
    let fetcher = Arc::new(FakeFetcher::new(vec![
      Ok(modified(&["key-1"], Duration::ZERO)),
      Err(JwksFetchError::Unavailable),
      Err(JwksFetchError::Unavailable),
    ]));
    let resolver = JwksResolver::new(fetcher);
    let now = Instant::now();
    resolver.resolve_at("key-1", now).await.expect("key loads");

    resolver
      .resolve_at("key-1", now + Duration::from_secs(1))
      .await
      .expect("known key survives a temporary outage");
    let expired = resolver
      .resolve_at("key-1", now + LAST_KNOWN_GOOD_TTL + Duration::from_secs(1))
      .await;

    assert!(matches!(expired, Err(RathError::ProviderUnavailable)));
  }

  #[tokio::test]
  async fn fresh_known_key_remains_available_while_an_unknown_key_refreshes() {
    let mut fetcher = BlockingRefreshFetcher::new(BlockingRefreshFailure::Unavailable);
    fetcher.initial_ttl = Duration::from_secs(60);
    let fetcher = Arc::new(fetcher);
    let resolver = Arc::new(JwksResolver::new(fetcher.clone()));
    resolver.resolve("key-1").await.expect("key loads");

    let pending = tokio::spawn({
      let resolver = resolver.clone();
      async move { resolver.resolve("unknown").await }
    });
    fetcher.refresh_started.notified().await;
    let known = tokio::time::timeout(Duration::from_millis(100), resolver.resolve("key-1")).await;
    fetcher.release_refresh.notify_one();
    let _ = pending.await;
    known
      .expect("a fresh key must not wait for network refresh")
      .expect("known key remains valid");
  }

  async fn setup_stale_resolver(
    failure: BlockingRefreshFailure,
  ) -> (
    Instant,
    Arc<TestClock>,
    Arc<BlockingRefreshFetcher>,
    Arc<JwksResolver>,
  ) {
    let started_at = Instant::now();
    let clock = Arc::new(TestClock::new(started_at));
    let fetcher = Arc::new(BlockingRefreshFetcher::new(failure));
    let resolver = Arc::new(JwksResolver::with_clock(fetcher.clone(), clock.clone()));
    resolver.resolve("key-1").await.expect("key loads");
    clock.set(started_at + Duration::from_secs(1));
    (started_at, clock, fetcher, resolver)
  }

  async fn run_concurrent_waiters(
    failure: BlockingRefreshFailure,
  ) -> (
    Result<DecodingKey, RathError>,
    Result<DecodingKey, RathError>,
    usize,
  ) {
    let (_, clock, fetcher, resolver) = setup_stale_resolver(failure).await;

    let first = tokio::spawn({
      let resolver = resolver.clone();
      async move { resolver.resolve("key-1").await }
    });
    fetcher.refresh_started.notified().await;
    let reads_before_second_waiter = clock.read_count();
    let second = tokio::spawn({
      let resolver = resolver.clone();
      async move { resolver.resolve("key-1").await }
    });
    clock.wait_for_reads(reads_before_second_waiter + 1).await;
    fetcher.release_refresh.notify_one();

    let first = first.await.expect("first resolver task completes");
    let second = second.await.expect("second resolver task completes");
    (first, second, fetcher.calls.load(Ordering::SeqCst))
  }

  #[tokio::test]
  async fn stale_key_is_rejected_when_refresh_finishes_after_its_deadline() {
    let (started_at, clock, fetcher, resolver) =
      setup_stale_resolver(BlockingRefreshFailure::Unavailable).await;

    let pending = tokio::spawn({
      let resolver = resolver.clone();
      async move { resolver.resolve("key-1").await }
    });
    fetcher.refresh_started.notified().await;
    clock.set(started_at + LAST_KNOWN_GOOD_TTL + Duration::from_secs(1));
    fetcher.release_refresh.notify_one();

    let result = pending.await.expect("resolver task completes");
    assert!(matches!(result, Err(RathError::ProviderUnavailable)));
  }

  #[tokio::test]
  async fn concurrent_waiters_share_one_failed_refresh() {
    let (first, second, calls) = run_concurrent_waiters(BlockingRefreshFailure::Unavailable).await;
    first.expect("first waiter uses last-known-good key");
    second.expect("second waiter uses the shared refresh result");
    assert_eq!(calls, 2);
  }

  #[tokio::test]
  async fn concurrent_waiters_share_one_malformed_refresh() {
    let (first, second, calls) =
      run_concurrent_waiters(BlockingRefreshFailure::MalformedResponse).await;
    assert!(matches!(first, Err(RathError::InvalidProviderResponse)));
    assert!(matches!(second, Err(RathError::InvalidProviderResponse)));
    assert_eq!(calls, 2);
  }

  #[test]
  fn jwks_ignores_an_unrelated_unsupported_key() {
    let encoded = serde_json::to_vec(&json!({
      "keys": [
        { "alg": "ES256", "crv": "P-256", "kid": "other", "kty": "EC", "x": "AA", "y": "AA" },
        { "alg": "RS256", "e": "AQAB", "kid": "expected", "kty": "RSA", "n": RSA_MODULUS, "use": "sig" }
      ]
    }))
    .expect("JWKS fixture serializes");

    let keys = verified_keys(&encoded, "expected").expect("requested key is valid");
    assert!(keys.contains_key("expected"));
  }

  #[test]
  fn malformed_or_duplicated_jwks_is_a_provider_response_failure() {
    assert_eq!(
      verified_keys(b"not-json", "expected").map(|_| ()),
      Err(RathError::InvalidProviderResponse)
    );
    assert_eq!(
      verified_keys(&jwks(&["duplicated", "duplicated"]), "duplicated").map(|_| ()),
      Err(RathError::InvalidProviderResponse)
    );
    let malformed_key = serde_json::to_vec(&json!({
      "keys": [{ "kid": "expected", "kty": "unsupported" }]
    }))
    .expect("JWKS fixture serializes");
    assert_eq!(
      verified_keys(&malformed_key, "expected").map(|_| ()),
      Err(RathError::InvalidIdentity)
    );
  }

  #[test]
  fn malformed_requested_key_material_is_a_provider_response_failure() {
    let malformed_key = serde_json::to_vec(&json!({
      "keys": [{
        "alg": "RS256", "e": "AQAB", "kid": "expected", "kty": "RSA",
        "n": "***", "use": "sig"
      }]
    }))
    .expect("JWKS fixture serializes");

    assert_eq!(
      verified_keys(&malformed_key, "expected").map(|_| ()),
      Err(RathError::InvalidProviderResponse)
    );
  }

  #[test]
  fn signing_key_must_match_the_pinned_policy() {
    let allowed = serde_json::from_value(json!({
      "alg": "RS256", "e": "AQAB", "kid": "key", "kty": "RSA",
      "n": RSA_MODULUS, "use": "sig"
    }))
    .expect("valid RSA JWK");
    let wrong_algorithm = serde_json::from_value(json!({
      "alg": "RS512", "e": "AQAB", "kid": "key", "kty": "RSA",
      "n": RSA_MODULUS, "use": "sig"
    }))
    .expect("valid RSA JWK");
    let wrong_use = serde_json::from_value(json!({
      "alg": "RS256", "e": "AQAB", "kid": "key", "kty": "RSA",
      "n": RSA_MODULUS, "use": "enc"
    }))
    .expect("RSA enc JWK");
    let wrong_ops = serde_json::from_value(json!({
      "alg": "RS256", "e": "AQAB", "kid": "key", "kty": "RSA",
      "n": RSA_MODULUS, "key_ops": ["sign"]
    }))
    .expect("RSA sign JWK");
    let empty_ops = serde_json::from_value(json!({
      "alg": "RS256", "e": "AQAB", "kid": "key", "kty": "RSA",
      "n": RSA_MODULUS, "key_ops": []
    }))
    .expect("RSA empty ops JWK");
    let ec_with_rs256 = serde_json::from_value(json!({
      "alg": "RS256", "crv": "P-256", "kid": "key", "kty": "EC", "x": "AA", "y": "AA"
    }))
    .expect("EC JWK");

    assert!(jwk_is_allowed(&allowed));
    assert!(!jwk_is_allowed(&wrong_algorithm));
    assert!(!jwk_is_allowed(&wrong_use));
    assert!(!jwk_is_allowed(&wrong_ops));
    assert!(!jwk_is_allowed(&empty_ops));
    assert!(!jwk_is_allowed(&ec_with_rs256));
  }

  #[tokio::test]
  async fn http_jwks_fetcher_decompresses_gzip_response_and_parses_jwks() {
    const GZIPPED_JWKS: &[u8] = &[
      0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0x4d, 0x92, 0xdb, 0x8e, 0xa2,
      0x40, 0x18, 0x84, 0x5f, 0xc5, 0x70, 0x3d, 0x24, 0xc8, 0x0a, 0xca, 0xde, 0x01, 0x0a, 0xb2,
      0x0a, 0x34, 0x22, 0x08, 0x6c, 0x26, 0x06, 0x68, 0xce, 0x6a, 0x0f, 0x34, 0xe7, 0x89, 0xef,
      0xbe, 0xe0, 0xec, 0x6c, 0xf6, 0xae, 0xaa, 0x92, 0xaf, 0x53, 0xf9, 0xab, 0x3f, 0x89, 0x22,
      0x1a, 0x30, 0xf1, 0x73, 0xf1, 0xfb, 0x93, 0xf0, 0x6f, 0xc9, 0x24, 0x88, 0x93, 0x49, 0x33,
      0x2c, 0xf1, 0xb6, 0x20, 0xa2, 0xd9, 0xf1, 0x06, 0x2f, 0xbc, 0x4c, 0x5f, 0x4f, 0xb6, 0xae,
      0x9a, 0x68, 0x32, 0x13, 0x73, 0x45, 0x1f, 0x2f, 0x8c, 0x68, 0xa3, 0x2a, 0x8b, 0x07, 0xe2,
      0x7d, 0x8e, 0xeb, 0xe1, 0xeb, 0x01, 0x7e, 0x26, 0x1e, 0xb3, 0xe6, 0x74, 0x86, 0x25, 0xa5,
      0x46, 0x3b, 0xc1, 0x6e, 0x3c, 0x41, 0x51, 0xd6, 0xf2, 0xac, 0x10, 0x8e, 0x67, 0x18, 0x30,
      0xfd, 0x41, 0xd4, 0x92, 0x72, 0x6b, 0x56, 0xb0, 0x57, 0xb4, 0x32, 0x77, 0x80, 0x26, 0x0b,
      0x08, 0x2a, 0x40, 0x37, 0xf4, 0x83, 0x6c, 0x24, 0xc8, 0xb9, 0x0f, 0x00, 0xa5, 0xa3, 0xcb,
      0x83, 0x04, 0xa4, 0xe7, 0xb6, 0xd9, 0x74, 0x7e, 0x96, 0xef, 0x69, 0xeb, 0xb8, 0x65, 0x52,
      0x86, 0x92, 0x85, 0xbb, 0x32, 0x84, 0x89, 0x52, 0x25, 0x74, 0x79, 0x2b, 0x1b, 0x2e, 0x0f,
      0x3d, 0xe8, 0xac, 0x4f, 0x6d, 0x45, 0xd2, 0xeb, 0x50, 0x5b, 0xf2, 0x5e, 0x6f, 0xca, 0x41,
      0x2a, 0x22, 0xd2, 0x91, 0x3c, 0xf9, 0xa1, 0xac, 0x20, 0xe8, 0x47, 0x6d, 0xc4, 0x7b, 0x5e,
      0x95, 0xa0, 0x4e, 0x5a, 0xb6, 0x97, 0x03, 0x14, 0xb0, 0x6b, 0x92, 0x55, 0xab, 0xce, 0x72,
      0xe4, 0xe8, 0xc0, 0x2a, 0xa3, 0x6d, 0xf1, 0x3d, 0x05, 0xce, 0x2b, 0x4a, 0xa7, 0xd7, 0x56,
      0x23, 0xe4, 0x29, 0xf0, 0xbb, 0xa0, 0x94, 0x2f, 0xcb, 0x6c, 0x87, 0xf9, 0xb8, 0x8f, 0x8b,
      0x7d, 0x3e, 0x82, 0xd5, 0x18, 0x40, 0x12, 0x5b, 0xec, 0x98, 0x98, 0x1a, 0x1e, 0x25, 0x1e,
      0x1c, 0x1d, 0x8d, 0x39, 0x5b, 0xe6, 0x51, 0x07, 0xd8, 0x2f, 0x76, 0xfb, 0x13, 0x87, 0x55,
      0xd4, 0x45, 0x29, 0x83, 0xe2, 0xb4, 0x89, 0x47, 0x13, 0xda, 0x68, 0x7b, 0x30, 0x58, 0xd7,
      0x5d, 0x92, 0xe0, 0xa3, 0x45, 0x4e, 0x5d, 0x7b, 0x58, 0xad, 0xa8, 0x64, 0x57, 0x71, 0x42,
      0x78, 0x2c, 0xf1, 0x80, 0x25, 0xfa, 0x43, 0xac, 0x85, 0xa0, 0x50, 0xae, 0x4d, 0xab, 0xb1,
      0x46, 0xeb, 0x7a, 0xed, 0xcd, 0xba, 0xf0, 0x6a, 0x6b, 0x5f, 0x5a, 0xf4, 0x88, 0xfb, 0x55,
      0xe2, 0xa7, 0xac, 0x51, 0x93, 0x6c, 0x86, 0x4c, 0xed, 0xee, 0x18, 0xcb, 0xa1, 0x9b, 0xcf,
      0x5b, 0x64, 0x70, 0x3e, 0x30, 0xca, 0x60, 0x48, 0x2e, 0x89, 0xe7, 0xdb, 0xe2, 0xdf, 0x80,
      0xbb, 0xef, 0x01, 0xff, 0xee, 0xb1, 0x13, 0x67, 0xd3, 0xcf, 0xd2, 0x4f, 0x6d, 0xb7, 0x42,
      0x69, 0xea, 0xb0, 0x2e, 0xbf, 0xee, 0x28, 0x40, 0x27, 0x96, 0x66, 0x76, 0xaa, 0x14, 0xf8,
      0x7e, 0x20, 0x26, 0x82, 0x27, 0x15, 0x51, 0xc9, 0x05, 0x17, 0x78, 0xef, 0xac, 0x99, 0xf9,
      0xc2, 0xfd, 0xcd, 0xe3, 0xf0, 0xeb, 0xc7, 0xca, 0x36, 0x54, 0x7e, 0x3d, 0xb6, 0x1b, 0xdf,
      0xdd, 0xc6, 0x63, 0x28, 0xa4, 0xce, 0x2e, 0x7f, 0x5c, 0x0c, 0x4e, 0xa4, 0xd8, 0xdc, 0x2e,
      0xa2, 0x6b, 0x64, 0xd9, 0xd4, 0xcc, 0x84, 0x55, 0x3b, 0x53, 0x80, 0xfc, 0x2e, 0xf1, 0x5f,
      0xcf, 0x08, 0x4f, 0xe1, 0xd4, 0x76, 0x8a, 0x1b, 0xfc, 0xfa, 0x5e, 0x38, 0x4b, 0x88, 0xe7,
      0xfb, 0xf3, 0x0f, 0x59, 0x37, 0xf3, 0x60, 0x87, 0x02, 0x00, 0x00,
    ];

    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");

    let server = tokio::spawn(async move {
      let (mut stream, _) = listener.accept().await.expect("accept connection");
      let mut buf = [0_u8; 1024];
      let _ = stream.read(&mut buf).await.expect("read request");
      let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        GZIPPED_JWKS.len()
      );
      stream
        .write_all(header.as_bytes())
        .await
        .expect("write header");
      stream
        .write_all(GZIPPED_JWKS)
        .await
        .expect("write gzip body");
    });

    let fetcher = HttpJwksFetcher::new(
      reqwest::Client::new(),
      reqwest::Url::parse(&format!("http://{addr}/.well-known/jwks.json")).expect("valid URL"),
    );

    let fetch_result = fetcher.fetch(None).await.expect("gzip JWKS fetch succeeds");
    server.await.expect("mock server task completes");

    let JwksFetch::Modified { encoded, .. } = fetch_result else {
      panic!("expected Modified JWKS fetch");
    };
    let keys = verified_keys(&encoded, "oidc-1").expect("decompressed JWKS parses");
    assert!(keys.contains_key("oidc-1"));
  }

  #[tokio::test]
  async fn jwks_resolver_does_not_poison_valid_keys_with_unrelated_bad_kid_errors() {
    let mixed_jwks = serde_json::to_vec(&json!({
      "keys": [
        { "alg": "RS256", "e": "AQAB", "kid": "key-1", "kty": "RSA", "n": RSA_MODULUS, "use": "sig" },
        { "kid": "bad-alg", "kty": "unsupported" },
        { "alg": "RS256", "e": "AQAB", "kid": "bad-mat", "kty": "RSA", "n": "***", "use": "sig" }
      ]
    }))
    .expect("mixed JWKS serializes");

    let fetcher = Arc::new(FakeFetcher::new(vec![Ok(JwksFetch::Modified {
      encoded: mixed_jwks,
      max_age: Some(Duration::from_secs(60)),
      etag: Some("v-mixed".into()),
    })]));
    let resolver = JwksResolver::new(fetcher.clone());
    let now = Instant::now();

    assert_eq!(
      resolver.resolve_at("bad-alg", now).await.err(),
      Some(RathError::InvalidIdentity)
    );
    assert_eq!(
      resolver.resolve_at("bad-mat", now).await.err(),
      Some(RathError::InvalidProviderResponse)
    );
    resolver
      .resolve_at("key-1", now)
      .await
      .expect("valid key-1 must remain resolvable after bad-kid requests");
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);
  }

  #[tokio::test]
  async fn http_jwks_fetcher_handles_304_errors_oversized_and_case_insensitive_cache_control() {
    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");

    let responses = vec![
      (
        "304 Not Modified",
        "Cache-Control: public, Max-Age=\"300\"\r\nETag: \"v2\"\r\n",
        String::new(),
      ),
      ("429 Too Many Requests", "", "rate limited".to_owned()),
      ("503 Service Unavailable", "", "down".to_owned()),
      ("404 Not Found", "", "missing".to_owned()),
      ("200 OK", "", "x".repeat(257 * 1024)),
    ];

    let server = tokio::spawn(async move {
      for (status_line, extra_headers, body) in responses {
        let Ok((mut stream, _)) = listener.accept().await else {
          break;
        };
        let mut buf = [0_u8; 2048];
        let _ = stream.read(&mut buf).await;
        let reply = format!(
          "HTTP/1.1 {status_line}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
          body.len()
        );
        let _ = stream.write_all(reply.as_bytes()).await;
      }
    });

    let fetcher = Arc::new(HttpJwksFetcher::new(
      reqwest::Client::new(),
      reqwest::Url::parse(&format!("http://{addr}/.well-known/jwks.json")).expect("valid URL"),
    ));

    let not_modified = fetcher
      .fetch(Some("\"v1\"".into()))
      .await
      .expect("304 parses");
    assert!(matches!(
      not_modified,
      JwksFetch::NotModified {
        max_age: Some(d),
        etag: Some(ref tag)
      } if d == Duration::from_secs(300) && tag == "\"v2\""
    ));

    let resolver = JwksResolver::new(Arc::new(FakeFetcher::new(vec![Ok(
      JwksFetch::NotModified {
        max_age: Some(Duration::from_secs(60)),
        etag: None,
      },
    )])));
    assert_eq!(
      resolver.resolve_at("key-1", Instant::now()).await.err(),
      Some(RathError::InvalidProviderResponse)
    );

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
    assert_eq!(
      fetcher.fetch(None).await.err(),
      Some(JwksFetchError::InvalidResponse)
    );

    server.await.expect("server completes");
  }

  #[tokio::test]
  async fn jwks_resolver_honors_failure_backoff_clears_error_on_recovery_and_respects_lkg_ttl() {
    let fetcher = Arc::new(FakeFetcher::new(vec![
      Err(JwksFetchError::InvalidResponse),
      Ok(modified(&["key-1"], Duration::from_secs(60))),
      Err(JwksFetchError::Unavailable),
      Ok(JwksFetch::NotModified {
        max_age: Some(Duration::from_secs(30)),
        etag: None,
      }),
      Err(JwksFetchError::Unavailable),
      Err(JwksFetchError::Unavailable),
    ]));
    let resolver = JwksResolver::new(fetcher.clone());
    let t0 = Instant::now();

    assert_eq!(
      resolver.resolve_at("key-1", t0).await.err(),
      Some(RathError::InvalidProviderResponse)
    );
    assert_eq!(
      resolver
        .resolve_at("key-1", t0 + Duration::from_secs(4))
        .await
        .err(),
      Some(RathError::InvalidProviderResponse)
    );
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);

    let t_recover = t0 + Duration::from_secs(5);
    resolver
      .resolve_at("key-1", t_recover)
      .await
      .expect("recovery fetch succeeds");
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 2);

    let t_mod_lkg = t_recover + Duration::from_secs(60) + LAST_KNOWN_GOOD_TTL;
    resolver
      .resolve_at("key-1", t_mod_lkg)
      .await
      .expect("LKG after Modified survives through ttl + LAST_KNOWN_GOOD_TTL");
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 3);

    let t_not_mod = t_mod_lkg + Duration::from_secs(5);
    resolver
      .resolve_at("key-1", t_not_mod)
      .await
      .expect("304 refreshes key-1");
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 4);

    let t_lkg_ok = t_not_mod + Duration::from_secs(30) + LAST_KNOWN_GOOD_TTL;
    resolver
      .resolve_at("key-1", t_lkg_ok)
      .await
      .expect("LKG key survives through ttl + LAST_KNOWN_GOOD_TTL");
    assert_eq!(
      resolver
        .resolve_at("key-1", t_lkg_ok + Duration::from_secs(1))
        .await
        .err(),
      Some(RathError::ProviderUnavailable)
    );
  }

  #[tokio::test]
  async fn concurrent_waiter_after_prior_error_sees_cleared_refresh_error_on_zero_ttl_recovery() {
    let t0 = Instant::now();
    let clock = Arc::new(TestClock::new(t0));
    let fetcher = Arc::new(RecoveryFetcher {
      calls: AtomicUsize::new(0),
      refresh_started: Notify::new(),
      release_refresh: Notify::new(),
    });
    let resolver = Arc::new(JwksResolver::with_clock(fetcher.clone(), clock.clone()));

    assert_eq!(
      resolver.resolve("key-1").await.err(),
      Some(RathError::InvalidProviderResponse)
    );

    clock.set(t0 + Duration::from_secs(5));
    let first = tokio::spawn({
      let resolver = resolver.clone();
      async move { resolver.resolve("key-1").await }
    });
    fetcher.refresh_started.notified().await;
    let reads_before_second = clock.read_count();
    let second = tokio::spawn({
      let resolver = resolver.clone();
      async move { resolver.resolve("key-1").await }
    });
    clock.wait_for_reads(reads_before_second + 1).await;
    fetcher.release_refresh.notify_one();

    first.await.expect("first task").expect("recovery succeeds");
    second
      .await
      .expect("second task")
      .expect("concurrent waiter must see cleared refresh_error");
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 2);
  }
}
