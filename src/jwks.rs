//! Single-flight JWKS caching, `ETag` revalidation, bounded last-known-good fallback,
//! and algorithm-pinned `RS256`, `ES256`, and `EdDSA` key validation for OIDC ID token verification.

use std::{
  borrow::Cow,
  collections::{HashMap, VecDeque},
  future::poll_fn,
  pin::{Pin, pin},
  sync::{Arc, Weak},
  task::Poll,
  time::{Duration, Instant},
};

use async_trait::async_trait;
use jsonwebtoken::{Algorithm, DecodingKey};
use reqwest::{Client, StatusCode, header};
use serde::Deserialize;
use serde_json::value::RawValue;
use tokio::{sync::Mutex, time};
use tracing::warn;
use url::Url;

use crate::{
  error::RathError,
  http::{
    JWKS_RESPONSE_MAX_BYTES, PROVIDER_REQUEST_TIMEOUT, ResponseBodyError, decode_object,
    header_value, is_unavailable, read_response_body, split_header,
  },
};

const DEFAULT_JWKS_TTL: Duration = Duration::from_hours(1);
const MAX_JWKS_TTL: Duration = Duration::from_hours(24);
const LAST_KNOWN_GOOD_TTL: Duration = Duration::from_hours(24);
const JWKS_REFRESH_BACKOFF: Duration = Duration::from_secs(5);
const MAX_CACHED_MISSES: usize = 16;
const MAX_CACHED_MISS_BYTES: usize = 256;
const P256_UNCOMPRESSED_POINT_BYTES: usize = 65;
const ED25519_PUBLIC_KEY_BYTES: usize = 32;
const B64URL_32_BYTE_UNPADDED_LEN: usize = 43;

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
    /// Freshness lifetime from `Cache-Control: max-age` before subtracting `Age`.
    max_age: Option<Duration>,
    /// Upstream `ETag` header value for subsequent conditional requests.
    etag: Option<String>,
  },
  /// Upstream returned `304 Not Modified` for the supplied `ETag`.
  NotModified {
    /// Freshness lifetime, or `None` to reuse the previously cached lifetime.
    max_age: Option<Duration>,
    /// Response `ETag`. A conflicting validator triggers a full download.
    etag: Option<String>,
  },
}

/// Transport or protocol error while fetching a provider's JWKS document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwksFetchError {
  /// Network error, timeout, rate limit, or 5xx. Cached keys may be used if permitted.
  Unavailable,
  /// Invalid status, document, or cache metadata, or oversized response body.
  InvalidResponse,
}

/// Reuse constraints on a JWKS response, in increasing order of strictness.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum JwksCachePolicy {
  /// Use fresh keys and allow bounded fallback during transient outages.
  #[default]
  Standard,
  /// Only use stale keys after successful validation.
  MustRevalidate,
  /// Consult the provider before each reuse, retaining the validator.
  NoCache,
  /// Discard keys and validators after this request.
  NoStore,
}

/// Injectable JWKS transport boundary used by OIDC providers.
#[async_trait]
pub trait JwksFetcher: Send + Sync {
  /// Limits time waiting for a refresh and fetching the document, including a retry.
  /// Returning a duration requires a Tokio timer. By default the transport owns its timeouts.
  fn refresh_timeout(&self) -> Option<Duration> {
    None
  }

  /// Fetches the JWKS document, optionally sending `If-None-Match` with `etag`.
  /// Custom transports must bound the wait because concurrent refreshes share this request.
  async fn fetch(&self, etag: Option<String>) -> Result<JwksFetch, JwksFetchError>;

  /// Returns the document and its current age. Transports behind a cache can
  /// report `Age` here while keeping the original `max_age` for later revalidation.
  async fn fetch_with_age(
    &self,
    etag: Option<String>,
  ) -> Result<(JwksFetch, Duration), JwksFetchError> {
    self
      .fetch(etag)
      .await
      .map(|response| (response, Duration::ZERO))
  }

  /// Fetches the document, its age, and any explicit cache restrictions.
  /// A 304 without a policy inherits the cached response's restrictions.
  async fn fetch_with_policy(
    &self,
    etag: Option<String>,
  ) -> Result<(JwksFetch, Duration, Option<JwksCachePolicy>), JwksFetchError> {
    self
      .fetch_with_age(etag)
      .await
      .map(|(doc, age)| (doc, age, None))
  }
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

  async fn fetch_document(
    &self,
    etag: Option<String>,
  ) -> Result<(JwksFetch, Duration, Option<JwksCachePolicy>), JwksFetchError> {
    let mut request = self.client.get(self.url.clone());

    if let Some(etag) = etag {
      request = request.header(header::IF_NONE_MATCH, etag);
    }

    let started = time::Instant::now();
    let response = request.send().await.map_err(|error| {
      warn!(
        timeout = error.is_timeout(),
        connect = error.is_connect(),
        "JWKS request failed"
      );
      JwksFetchError::Unavailable
    })?;

    let status = response.status();
    if is_unavailable(status, response.headers()) {
      return Err(JwksFetchError::Unavailable);
    }
    let (max_age, policy) = cache_control(response.headers());
    let age = response
      .headers()
      .get(header::AGE)
      .and_then(|value| value.to_str().ok())
      .and_then(|value| value.split(',').next())
      .and_then(|value| match value.trim().parse::<u64>() {
        Ok(age) => Some(age),
        Err(error) if matches!(error.kind(), std::num::IntErrorKind::PosOverflow) => Some(u64::MAX),
        Err(_) => None,
      })
      .unwrap_or_default();
    // Count the download time even when less than a second of freshness remains.
    let response_age = || Duration::from_secs(age).saturating_add(started.elapsed());
    let etag = response
      .headers()
      .get(header::ETAG)
      .and_then(|value| value.to_str().ok())
      .map(ToOwned::to_owned);

    if status == StatusCode::NOT_MODIFIED {
      return Ok((
        JwksFetch::NotModified { max_age, etag },
        response_age(),
        policy,
      ));
    }

    if status != StatusCode::OK {
      return Err(JwksFetchError::InvalidResponse);
    }

    let encoded = read_response_body(response, JWKS_RESPONSE_MAX_BYTES)
      .await
      .map_err(|error| {
        warn!(
          category = error.category(),
          timeout = error.is_timeout(),
          "JWKS response body could not be read"
        );
        match error {
          ResponseBodyError::ReadFailed(_) => JwksFetchError::Unavailable,
          ResponseBodyError::TooLarge => JwksFetchError::InvalidResponse,
        }
      })?
      .into();

    Ok((
      JwksFetch::Modified {
        encoded,
        max_age,
        etag,
      },
      response_age(),
      policy,
    ))
  }
}

#[async_trait]
impl JwksFetcher for HttpJwksFetcher {
  fn refresh_timeout(&self) -> Option<Duration> {
    Some(PROVIDER_REQUEST_TIMEOUT)
  }

  async fn fetch(&self, etag: Option<String>) -> Result<JwksFetch, JwksFetchError> {
    self
      .fetch_with_age(etag)
      .await
      .map(|(response, _)| response)
  }

  async fn fetch_with_age(
    &self,
    etag: Option<String>,
  ) -> Result<(JwksFetch, Duration), JwksFetchError> {
    self
      .fetch_with_policy(etag)
      .await
      .map(|(doc, age, _)| (doc, age))
  }

  async fn fetch_with_policy(
    &self,
    etag: Option<String>,
  ) -> Result<(JwksFetch, Duration, Option<JwksCachePolicy>), JwksFetchError> {
    // Limit the whole download even when the shared client has no timeout.
    finish_before(
      time::Instant::now() + PROVIDER_REQUEST_TIMEOUT,
      pin!(self.fetch_document(etag)),
    )
    .await
    .unwrap_or(Err(JwksFetchError::Unavailable))
  }
}

/// Caching, single-flight JWKS resolver supporting `ETag` revalidation, failure backoff,
/// algorithm-pinned key lookup, and bounded last-known-good key fallback.
///
/// Remembers up to 16 missing IDs of at most 256 bytes each for at most five
/// seconds while the document stays fresh. A new ID can trigger an immediate refresh.
pub struct JwksResolver {
  fetcher: Arc<dyn JwksFetcher>,
  clock: Arc<dyn MonotonicClock>,
  cache: Mutex<JwksCache>,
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
    }
  }

  /// Resolves the cached [`DecodingKey`] for `key_id` across supported signing algorithms
  /// (`RS256`, `ES256`, `EdDSA`), refreshing from upstream when needed.
  ///
  /// # Errors
  /// Returns [`RathError::InvalidIdentity`] for unknown/disallowed keys,
  /// [`RathError::InvalidProviderResponse`] for malformed JWKS payloads, or
  /// [`RathError::ProviderUnavailable`] when upstream is unreachable with no valid cached key.
  pub async fn resolve(&self, key_id: &str) -> Result<Arc<DecodingKey>, RathError> {
    self
      .resolve_with_now(key_id, None, || self.clock.now())
      .await
  }

  /// Resolves the cached [`DecodingKey`] for `key_id`, verifying that the JWK matches `algorithm`.
  ///
  /// # Errors
  /// Returns [`RathError::InvalidIdentity`] when `algorithm` is unsupported, `key_id` is unknown
  /// or disallowed, or the key belongs to a different signing algorithm;
  /// [`RathError::InvalidProviderResponse`] for malformed JWKS payloads; or
  /// [`RathError::ProviderUnavailable`] when upstream is unreachable with no matching cached key.
  pub async fn resolve_for_algorithm(
    &self,
    key_id: &str,
    algorithm: Algorithm,
  ) -> Result<Arc<DecodingKey>, RathError> {
    self
      .resolve_with_now(key_id, Some(algorithm), || self.clock.now())
      .await
  }

  #[cfg(test)]
  async fn resolve_at(&self, key_id: &str, now: Instant) -> Result<Arc<DecodingKey>, RathError> {
    self.resolve_with_now(key_id, None, || now).await
  }

  async fn resolve_with_now(
    &self,
    key_id: &str,
    expected_algorithm: Option<Algorithm>,
    clock_now: impl Fn() -> Instant,
  ) -> Result<Arc<DecodingKey>, RathError> {
    if expected_algorithm.is_some_and(|alg| !is_supported_algorithm(alg)) {
      return Err(RathError::InvalidIdentity);
    }

    // Take an idle refresh permit while the cache view is current. No
    // transport callbacks or waits for the permit run under the cache lock.
    let queue;
    let (generation, started_at, ready) = {
      let mut cache = self.cache.lock().await;
      let now = clock_now();
      if let Some(result) = cache.fresh_lookup(key_id, expected_algorithm, now) {
        return result;
      }
      if cache.refresh_error.is_some() && cache.active_backoff(now).is_some() {
        return cache.result_after_shared_refresh(key_id, expected_algorithm, now);
      }
      queue = cache.join_refresh();
      let ready = queue
        .try_lock()
        .ok()
        .map(|permit| (permit, cache.etag.clone(), cache.ttl));
      (cache.generation, now, ready)
    };

    let queued_at = time::Instant::now();
    let timeout = self.fetcher.refresh_timeout();
    let deadline = timeout.and_then(|limit| queued_at.checked_add(limit));
    // A ready transfer may finish on the deadline. Starting a new one
    // requires time left in both the resolver and Tokio budgets.
    let has_time = |now: Instant, downloading: bool| {
      let waited = now.saturating_duration_since(started_at);
      let elapsed = deadline.map_or(waited, |_| waited.max(queued_at.elapsed()));
      let limit = timeout.unwrap_or(PROVIDER_REQUEST_TIMEOUT);
      elapsed < limit || (elapsed == limit && downloading)
    };
    let queued = ready.is_none();
    let (mut pending, mut etag, ttl) =
      if let Some(ready) = ready.filter(|(permit, _, _)| has_time(clock_now(), permit.is_some())) {
        ready
      } else {
        // A caller whose budget expired in refresh_timeout still needs
        // to observe any response that completed while it was waiting.
        let permit = match (queued, deadline) {
          (false, _) => None,
          (true, Some(end)) => time::timeout_at(end, queue.lock()).await.ok(),
          (true, None) => Some(queue.lock().await),
        };
        let mut cache = self.cache.lock().await;
        let checked_at = clock_now();
        if let Some(result) = cache.fresh_lookup(key_id, expected_algorithm, checked_at) {
          return result;
        }

        let permit = permit.filter(|pending| has_time(checked_at, pending.is_some()));
        if cache.can_share_refresh(generation, checked_at, permit.is_none()) {
          return cache.result_after_shared_refresh(key_id, expected_algorithm, checked_at);
        }
        let Some(permit) = permit else {
          return cache.last_known_good(key_id, expected_algorithm, checked_at);
        };
        (permit, cache.etag.clone(), cache.ttl)
      };

    // Keep an ordinary refresh on the stack. Only a queued caller with a
    // shortened budget may need to pass its download to the next waiter.
    if pending.is_none()
      && let Some(end) = timeout
        .filter(|_| queued)
        .and_then(|limit| time::Instant::now().checked_add(limit))
    {
      *pending = Some(Download {
        deadline: end,
        request: Box::pin(Self::refresh_document(
          self.fetcher.clone(),
          etag.take(),
          ttl,
        )),
      });
    }
    let fetch = if let Some(download) = pending.as_mut() {
      // Keep the transfer in its slot until complete so cancelling the
      // current caller cannot interrupt another waiter's download.
      let result = download.finish_for(deadline).await;
      if result.is_some() {
        *pending = None;
      }
      result
    } else {
      let refresh = Self::refresh_document(self.fetcher.clone(), etag, ttl);
      Some(match deadline {
        Some(end) => finish_before(end, pin!(refresh))
          .await
          .unwrap_or(Err(JwksFetchError::Unavailable)),
        None => refresh.await,
      })
    };
    let mut cache = self.cache.lock().await;
    let now = clock_now();
    let Some(fetch) = fetch else {
      return cache.last_known_good(key_id, expected_algorithm, now);
    };
    let result = cache.apply_fetch(key_id, expected_algorithm, fetch, now);
    // Only the last caller can return an empty queue for reuse. New callers
    // must acquire the cache lock first, so none can join during this check.
    if Arc::strong_count(&queue) == 1 {
      cache.idle_queue = Some(Arc::clone(&queue));
    }
    result
  }

  async fn refresh_document(
    fetcher: Arc<dyn JwksFetcher>,
    etag: Option<String>,
    previous_ttl: Duration,
  ) -> Result<Refresh, JwksFetchError> {
    let mut response = fetcher.fetch_with_policy(etag.clone()).await?;
    if let JwksFetch::NotModified { etag: returned, .. } = &response.0 {
      let sent = etag.ok_or(JwksFetchError::InvalidResponse)?;
      if returned.as_ref().is_some_and(|tag| tag != &sent) {
        response = fetcher.fetch_with_policy(None).await?;
        if matches!(response.0, JwksFetch::NotModified { .. }) {
          return Err(JwksFetchError::InvalidResponse);
        }
      }
    }

    // Decode the new document before acquiring the cache lock. Readers of
    // other, still-fresh keys can keep using the previous document.
    let (document, age, policy) = response;
    let (replacement, ttl) = match document {
      JwksFetch::Modified {
        encoded,
        max_age,
        etag,
      } => {
        let keys = parse_jwks(&encoded).map_err(|_| JwksFetchError::InvalidResponse)?;
        (Some((keys, etag)), max_age.unwrap_or(DEFAULT_JWKS_TTL))
      }
      JwksFetch::NotModified { max_age, .. } => (None, max_age.unwrap_or(previous_ttl)),
    };
    // A proxy can have already consumed some or all of the fallback window.
    let fallback = LAST_KNOWN_GOOD_TTL
      .checked_sub(age.saturating_sub(ttl))
      .ok_or(JwksFetchError::InvalidResponse)?;
    Ok(Refresh {
      replacement,
      ttl,
      fresh_for: ttl.saturating_sub(age).min(MAX_JWKS_TTL),
      fallback,
      policy,
    })
  }
}

struct Download {
  deadline: time::Instant,
  request: Pin<Box<dyn Future<Output = Result<Refresh, JwksFetchError>> + Send>>,
}

impl Download {
  // None means only this caller ran out of time. A transport timeout,
  // like any complete response, is shared and ends the download.
  async fn finish_for(
    &mut self,
    deadline: Option<time::Instant>,
  ) -> Option<Result<Refresh, JwksFetchError>> {
    let until = deadline.map_or(self.deadline, |own| own.min(self.deadline));
    match finish_before(until, self.request.as_mut()).await {
      None if until == self.deadline => Some(Err(JwksFetchError::Unavailable)),
      response => response,
    }
  }
}

// A ready response wins a tie with its timer, but a delayed task can also
// be polled after both became ready. Never poll a transfer past its deadline.
async fn finish_before<T>(
  deadline: time::Instant,
  mut request: Pin<&mut (impl Future<Output = T> + ?Sized)>,
) -> Option<T> {
  let checked = poll_fn(|cx| {
    if time::Instant::now() > deadline {
      return Poll::Ready(None);
    }
    request.as_mut().poll(cx).map(Some)
  });
  time::timeout_at(deadline, checked)
    .await
    .unwrap_or_default()
}

struct Refresh {
  replacement: Option<(ParsedJwks, Option<String>)>,
  ttl: Duration,
  fresh_for: Duration,
  fallback: Duration,
  policy: Option<JwksCachePolicy>,
}

struct CachedKey {
  key: Arc<DecodingKey>,
  algorithm: Algorithm,
}

#[derive(Default)]
struct JwksCache {
  // The last caller leaving the queue drops any unfinished network request.
  refresh: Weak<Mutex<Option<Download>>>,
  idle_queue: Option<Arc<Mutex<Option<Download>>>>,
  keys: HashMap<String, CachedKey>,
  rejected_keys: HashMap<String, RathError>,
  etag: Option<String>,
  fresh_until: Option<Instant>,
  stale_until: Option<Instant>,
  refresh_error: Option<RathError>,
  backoff_until: Option<Instant>,
  generation: u64,
  ttl: Duration,
  policy: JwksCachePolicy,
  misses: VecDeque<(Box<str>, Instant)>,
}

impl JwksCache {
  fn join_refresh(&mut self) -> Arc<Mutex<Option<Download>>> {
    self
      .idle_queue
      .take()
      .or_else(|| self.refresh.upgrade())
      .unwrap_or_else(|| {
        let queue = Arc::new(Mutex::new(None));
        self.refresh = Arc::downgrade(&queue);
        queue
      })
  }

  fn is_fresh(&self, now: Instant) -> bool {
    self.fresh_until.is_some_and(|until| now < until)
  }

  fn fresh_lookup(
    &self,
    key_id: &str,
    expected_algorithm: Option<Algorithm>,
    now: Instant,
  ) -> Option<Result<Arc<DecodingKey>, RathError>> {
    if !self.is_fresh(now) {
      return None;
    }

    self.lookup_key(key_id, expected_algorithm).or_else(|| {
      self
        .misses
        .iter()
        .any(|(missing, retry_at)| missing.as_ref() == key_id && now < *retry_at)
        .then_some(Err(RathError::InvalidIdentity))
    })
  }

  // Waiters share the original refresh deadline even when they resume much later.
  fn active_backoff(&self, now: Instant) -> Option<Instant> {
    self.backoff_until.filter(|&deadline| now < deadline)
  }

  fn remember_miss(&mut self, key_id: &str, now: Instant) {
    if key_id.len() > MAX_CACHED_MISS_BYTES {
      return;
    }
    let Some(retry_at) = self.active_backoff(now) else {
      return;
    };
    if self.misses.len() == MAX_CACHED_MISSES {
      self.misses.pop_front();
    }
    self.misses.push_back((key_id.into(), retry_at));
  }

  fn lookup_key(
    &self,
    key_id: &str,
    expected_algorithm: Option<Algorithm>,
  ) -> Option<Result<Arc<DecodingKey>, RathError>> {
    if let Some(cached) = self.keys.get(key_id) {
      if expected_algorithm.is_some_and(|alg| cached.algorithm != alg) {
        return Some(Err(RathError::InvalidIdentity));
      }
      return Some(Ok(Arc::clone(&cached.key)));
    }

    self.rejected_keys.get(key_id).cloned().map(Err)
  }

  fn last_known_good(
    &self,
    key_id: &str,
    expected_algorithm: Option<Algorithm>,
    now: Instant,
  ) -> Result<Arc<DecodingKey>, RathError> {
    self
      .keys
      .get(key_id)
      .filter(|_| self.stale_until.is_some_and(|until| now <= until))
      .filter(|cached| expected_algorithm.is_none_or(|alg| cached.algorithm == alg))
      .map(|cached| Arc::clone(&cached.key))
      .ok_or(RathError::ProviderUnavailable)
  }

  fn can_share_refresh(&self, generation: u64, now: Instant, timed_out: bool) -> bool {
    let updated = self.generation != generation;
    let backoff = self.active_backoff(now).is_some();
    // An expired waiter must still respect a completed rejection of a
    // replacement document. Otherwise it can retry once the backoff ends.
    if self.refresh_error.is_some() {
      return backoff || (updated && timed_out);
    }
    updated && backoff && (self.is_fresh(now) || self.stale_until.is_some_and(|until| now <= until))
  }

  fn result_after_shared_refresh(
    &mut self,
    key_id: &str,
    expected_algorithm: Option<Algorithm>,
    now: Instant,
  ) -> Result<Arc<DecodingKey>, RathError> {
    match self.refresh_error.as_ref() {
      Some(RathError::ProviderUnavailable) => self
        .last_known_good(key_id, expected_algorithm, now)
        .inspect(|_| warn!("Using bounded last-known-good JWKS signing key")),
      Some(error) => Err(error.clone()),
      None => self
        .lookup_key(key_id, expected_algorithm)
        .unwrap_or_else(|| {
          self.remember_miss(key_id, now);
          Err(RathError::InvalidIdentity)
        }),
    }
  }

  fn apply_fetch(
    &mut self,
    key_id: &str,
    expected_algorithm: Option<Algorithm>,
    fetch: Result<Refresh, JwksFetchError>,
    now: Instant,
  ) -> Result<Arc<DecodingKey>, RathError> {
    self.generation = self.generation.wrapping_add(1);
    self.backoff_until = Some(now + JWKS_REFRESH_BACKOFF);
    let response = match fetch {
      Ok(response) => response,
      Err(error) => {
        self.refresh_error = Some(match error {
          JwksFetchError::Unavailable => RathError::ProviderUnavailable,
          JwksFetchError::InvalidResponse => RathError::InvalidProviderResponse,
        });
        return self.result_after_shared_refresh(key_id, expected_algorithm, now);
      }
    };

    if let Some((parsed, etag)) = response.replacement {
      self.misses.retain(|(id, _)| {
        !parsed.valid_keys.contains_key(id.as_ref())
          && !parsed.rejected_keys.contains_key(id.as_ref())
      });
      self.keys = parsed.valid_keys;
      self.rejected_keys = parsed.rejected_keys;
      self.etag = etag;
      self.policy = JwksCachePolicy::Standard;
    }

    self.ttl = response.ttl;
    self.policy = response.policy.unwrap_or(self.policy);
    if self.policy == JwksCachePolicy::NoStore {
      let found = self.lookup_key(key_id, expected_algorithm);
      *self = Self {
        refresh: std::mem::take(&mut self.refresh),
        generation: self.generation,
        ..Self::default()
      };
      return found.unwrap_or(Err(RathError::InvalidIdentity));
    }
    if !self.is_fresh(now) {
      self.misses.clear();
    }
    self.record_refresh_success(now, response.fresh_for, response.fallback);
    self.result_after_shared_refresh(key_id, expected_algorithm, now)
  }

  fn record_refresh_success(&mut self, now: Instant, fresh_for: Duration, fallback: Duration) {
    let fresh_until = match self.policy {
      JwksCachePolicy::NoCache | JwksCachePolicy::NoStore => now,
      _ => now + fresh_for,
    };
    self.fresh_until = Some(fresh_until);
    self.stale_until = (self.policy == JwksCachePolicy::Standard).then(|| fresh_until + fallback);
    self.refresh_error = None;
  }
}

fn max_age_seconds(value: &str) -> Option<u64> {
  let digits = header_value(value);
  if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
    return None;
  }
  digits.parse().ok()
}

fn cache_control(headers: &header::HeaderMap) -> (Option<Duration>, Option<JwksCachePolicy>) {
  let mut max_age = None;
  let mut policy = JwksCachePolicy::Standard;
  for field in headers.get_all(header::CACHE_CONTROL) {
    let Ok(value) = field.to_str() else {
      return (None, Some(JwksCachePolicy::NoStore));
    };
    for directive in split_header(value, ',') {
      let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
      let name = name.trim();
      if name.eq_ignore_ascii_case("max-age") {
        let Some(seconds) = max_age_seconds(value) else {
          return (None, Some(JwksCachePolicy::NoStore));
        };
        max_age = Some(seconds.min(max_age.unwrap_or(u64::MAX)));
      } else if name.eq_ignore_ascii_case("no-store") {
        policy = JwksCachePolicy::NoStore;
      } else if name.eq_ignore_ascii_case("no-cache") {
        policy = policy.max(JwksCachePolicy::NoCache);
      } else if name.eq_ignore_ascii_case("must-revalidate") {
        policy = policy.max(JwksCachePolicy::MustRevalidate);
      }
    }
  }
  (
    max_age.map(Duration::from_secs),
    headers
      .contains_key(header::CACHE_CONTROL)
      .then_some(policy),
  )
}

const fn is_supported_algorithm(algorithm: Algorithm) -> bool {
  matches!(
    algorithm,
    Algorithm::RS256 | Algorithm::ES256 | Algorithm::EdDSA
  )
}

#[derive(Deserialize)]
struct RawJwkSet<'a> {
  #[serde(borrow)]
  keys: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
struct RawJwkKid {
  kid: String,
}

// Serde only borrows a Cow directly annotated with borrow. Keep the
// annotation on the string inside optional fields and key_ops arrays.
#[derive(Deserialize)]
struct JwkText<'a>(#[serde(borrow)] Cow<'a, str>);

impl std::ops::Deref for JwkText<'_> {
  type Target = str;

  fn deref(&self) -> &str {
    &self.0
  }
}

#[derive(Deserialize)]
struct RawJwk<'a> {
  #[serde(default)]
  kid: String,
  #[serde(default, borrow)]
  kty: Option<JwkText<'a>>,
  #[serde(default, borrow)]
  alg: Option<JwkText<'a>>,
  #[serde(default, rename = "use", borrow)]
  public_key_use: Option<JwkText<'a>>,
  #[serde(default, borrow)]
  key_ops: Option<Vec<JwkText<'a>>>,
  #[serde(default, borrow)]
  crv: Option<JwkText<'a>>,
  #[serde(default, borrow)]
  n: Option<JwkText<'a>>,
  #[serde(default, borrow)]
  e: Option<JwkText<'a>>,
  #[serde(default, borrow)]
  x: Option<JwkText<'a>>,
  #[serde(default, borrow)]
  y: Option<JwkText<'a>>,
}

struct ParsedJwks {
  valid_keys: HashMap<String, CachedKey>,
  rejected_keys: HashMap<String, RathError>,
}

fn parse_jwks(encoded_jwks: &[u8]) -> Result<ParsedJwks, RathError> {
  let jwks: RawJwkSet<'_> = decode_object(encoded_jwks).inspect_err(|_| {
    warn!(
      bytes = encoded_jwks.len(),
      "JWKS response JSON could not be decoded"
    );
  })?;
  // The number of array entries can far exceed the number of usable keys.
  let mut valid_keys = HashMap::with_capacity(jwks.keys.len().min(16));
  let mut rejected_keys = HashMap::new();

  for raw_jwk in jwks.keys {
    // Serde also accepts positional arrays for structs, but only objects are JWKs.
    if !raw_jwk.get().starts_with('{') {
      continue;
    }
    let mut parsed = serde_json::from_str::<RawJwk<'_>>(raw_jwk.get()).ok();
    let key_id = if let Some(jwk) = &mut parsed {
      std::mem::take(&mut jwk.kid)
    } else {
      // Only malformed entries need a second pass to attribute the failure.
      let Ok(header) = serde_json::from_str::<RawJwkKid>(raw_jwk.get()) else {
        continue;
      };
      header.kid
    };
    if key_id.is_empty() {
      continue;
    }
    if valid_keys.contains_key(&key_id) || rejected_keys.contains_key(&key_id) {
      return Err(RathError::InvalidProviderResponse);
    }

    let Some(jwk) = parsed else {
      rejected_keys.insert(key_id, RathError::InvalidProviderResponse);
      continue;
    };

    let Some(algorithm) = jwk_allowed_algorithm(&jwk) else {
      rejected_keys.insert(key_id, RathError::InvalidIdentity);
      continue;
    };

    let Ok(key) = build_decoding_key(algorithm, &jwk) else {
      rejected_keys.insert(key_id, RathError::InvalidProviderResponse);
      continue;
    };

    valid_keys.insert(
      key_id,
      CachedKey {
        key: Arc::new(key),
        algorithm,
      },
    );
  }

  Ok(ParsedJwks {
    valid_keys,
    rejected_keys,
  })
}

fn jwk_allowed_algorithm(jwk: &RawJwk<'_>) -> Option<Algorithm> {
  let use_matches = matches!(jwk.public_key_use.as_deref(), None | Some("sig"));
  let operations_match = jwk.key_ops.as_ref().is_none_or(|operations| {
    !operations.is_empty() && operations.iter().all(|operation| operation.0 == "verify")
  });
  if !use_matches || !operations_match {
    return None;
  }

  match (jwk.kty.as_deref(), jwk.crv.as_deref(), jwk.alg.as_deref()) {
    (Some("RSA"), None, None | Some("RS256")) => Some(Algorithm::RS256),
    (Some("EC"), Some("P-256"), None | Some("ES256")) => Some(Algorithm::ES256),
    (Some("OKP"), Some("Ed25519"), None | Some("EdDSA")) => Some(Algorithm::EdDSA),
    _ => None,
  }
}

fn build_decoding_key(algorithm: Algorithm, jwk: &RawJwk<'_>) -> Result<DecodingKey, RathError> {
  match algorithm {
    Algorithm::RS256 => {
      let (Some(modulus), Some(exponent)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
        return Err(RathError::InvalidProviderResponse);
      };
      if modulus.is_empty() || exponent.is_empty() {
        return Err(RathError::InvalidProviderResponse);
      }
      DecodingKey::from_rsa_components(modulus, exponent)
        .map_err(|_| RathError::InvalidProviderResponse)
    }
    Algorithm::ES256 => {
      let (Some(x), Some(y)) = (jwk.x.as_deref(), jwk.y.as_deref()) else {
        return Err(RathError::InvalidProviderResponse);
      };
      if x.trim_end_matches('=').len() != B64URL_32_BYTE_UNPADDED_LEN
        || y.trim_end_matches('=').len() != B64URL_32_BYTE_UNPADDED_LEN
      {
        return Err(RathError::InvalidProviderResponse);
      }
      let key =
        DecodingKey::from_ec_components(x, y).map_err(|_| RathError::InvalidProviderResponse)?;
      if key
        .try_get_as_bytes()
        .is_ok_and(|bytes| bytes.len() == P256_UNCOMPRESSED_POINT_BYTES)
      {
        Ok(key)
      } else {
        Err(RathError::InvalidProviderResponse)
      }
    }
    Algorithm::EdDSA => {
      let Some(x) = jwk.x.as_deref() else {
        return Err(RathError::InvalidProviderResponse);
      };
      if x.trim_end_matches('=').len() != B64URL_32_BYTE_UNPADDED_LEN {
        return Err(RathError::InvalidProviderResponse);
      }
      let key =
        DecodingKey::from_ed_components(x).map_err(|_| RathError::InvalidProviderResponse)?;
      if key
        .try_get_as_bytes()
        .is_ok_and(|bytes| bytes.len() == ED25519_PUBLIC_KEY_BYTES)
      {
        Ok(key)
      } else {
        Err(RathError::InvalidProviderResponse)
      }
    }
    _ => Err(RathError::InvalidIdentity),
  }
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
  use jsonwebtoken::{Algorithm, DecodingKey};
  use serde_json::json;
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    sync::Notify,
  };

  use super::{
    HttpJwksFetcher, JwksFetch, JwksFetchError, JwksFetcher, JwksResolver, LAST_KNOWN_GOOD_TTL,
    MonotonicClock, RawJwk, jwk_allowed_algorithm, parse_jwks,
  };
  use crate::error::RathError;

  const RSA_MODULUS: &str = concat!(
    "9O56-FuNRdwzRdCGNjikBLTdb5xKCNgqDSrdxINqjXPNGBodIPOQOKGQgoXmyPohzYAPgPhTvu8waijH",
    "2ULD5h50GBmIycgIrg2qlqu9jcZdX7Rvr-27cN1AZxSGbhCo-XFZGnI4dPxzNzsHAMFdO-UVZjPob67-",
    "6MrwUXGeK6IzVUAx0PT40O27UuBjhPawbqGW1iEsAfxfkHjzP4zbd-sU6zgSNszFAPLXN5TUSLOPsakE",
    "HR9sMoweh5ofhufzSdVoDKQ6YY1-PpvoXttZsMr0gEr9BcLqsysF2pCtBbkI_uvN6QvYZvlUWAMvVWvo",
    "nfx4gah6Qt-6ioSNmXQ1yw",
  );
  const P256_X: &str = "N96-5OT0hoSBIsAwcMRp-u5w9ptGY8rt7BeH7mUwOKM";
  const P256_Y: &str = "97KynGDvZvL--RimDNZfjG5grYlDIfqpvgSccGTNJ-I";
  const ED25519_X: &str = "oFJsjwxi2ZWhuBPFLmyh9ij7fbs9DILIIchhIQjmsPE";

  fn verified_keys(
    encoded_jwks: &[u8],
    requested_key_id: &str,
  ) -> Result<HashMap<String, Arc<DecodingKey>>, RathError> {
    let parsed = parse_jwks(encoded_jwks)?;
    if let Some(error) = parsed.rejected_keys.get(requested_key_id) {
      return Err(error.clone());
    }
    Ok(
      parsed
        .valid_keys
        .into_iter()
        .map(|(kid, cached)| (kid, cached.key))
        .collect(),
    )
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

    let first = resolver.resolve_at("key-1", now).await.expect("key loads");
    let second = resolver
      .resolve_at("key-1", now + Duration::from_secs(30))
      .await
      .expect("fresh key is reused");

    assert!(Arc::ptr_eq(&first, &second));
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
        etag: Some("v1".into()),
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

  async fn wait_for_refresh(started: &Notify) {
    tokio::time::timeout(Duration::from_secs(3), started.notified())
      .await
      .expect("resolver starts the expected refresh");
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
    wait_for_refresh(&fetcher.refresh_started).await;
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
    Result<Arc<DecodingKey>, RathError>,
    Result<Arc<DecodingKey>, RathError>,
    usize,
  ) {
    let (_, clock, fetcher, resolver) = setup_stale_resolver(failure).await;

    let first = tokio::spawn({
      let resolver = resolver.clone();
      async move { resolver.resolve("key-1").await }
    });
    wait_for_refresh(&fetcher.refresh_started).await;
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
    wait_for_refresh(&fetcher.refresh_started).await;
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
  fn jwks_parses_rs256_es256_eddsa_and_ignores_unrelated_es256k_key() {
    let encoded = serde_json::to_vec(&json!({
      "keys": [
        { "alg": "ES256K", "crv": "secp256k1", "kid": "oidc-es256k-1", "kty": "EC", "x": P256_X, "y": P256_Y, "key_ops": ["verify"], "ext": true },
        { "alg": "ES256", "crv": "P-256", "kid": "oidc-es256-1", "kty": "EC", "x": P256_X, "y": P256_Y, "key_ops": ["verify"], "ext": true },
        { "alg": "EdDSA", "crv": "Ed25519", "kid": "oidc-eddsa-1", "kty": "OKP", "x": ED25519_X, "key_ops": ["verify"], "ext": true },
        { "alg": "RS256", "e": "AQAB", "kid": "oidc-1", "kty": "RSA", "n": RSA_MODULUS, "key_ops": ["verify"], "ext": true },
        null,
        123,
        { "kid": 42, "kty": "RSA" }
      ]
    }))
    .expect("JWKS fixture serializes");

    let keys = verified_keys(&encoded, "oidc-1").expect("RSA key is valid");
    assert!(keys.contains_key("oidc-1"));
    assert!(keys.contains_key("oidc-es256-1"));
    assert!(keys.contains_key("oidc-eddsa-1"));
    assert_eq!(
      verified_keys(&encoded, "oidc-es256k-1").map(|_| ()),
      Err(RathError::InvalidIdentity)
    );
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
    let cases = [
      json!({ "alg": "RS256", "e": "AQAB", "kid": "expected", "kty": "RSA", "n": "***", "use": "sig" }),
      json!({ "alg": "RS256", "e": "AQAB", "kid": "expected", "kty": "RSA", "use": "sig" }),
      json!({ "alg": "RS256", "e": "", "kid": "expected", "kty": "RSA", "n": RSA_MODULUS }),
      json!({ "alg": "ES256", "crv": "P-256", "kid": "expected", "kty": "EC", "x": "AA", "y": "AA" }),
      json!({ "alg": "ES256", "crv": "P-256", "kid": "expected", "kty": "EC", "x": P256_X }),
      json!({ "alg": "ES256", "crv": "P-256", "kid": "expected", "kty": "EC", "x": "!".repeat(43), "y": P256_Y }),
      json!({ "alg": "EdDSA", "crv": "Ed25519", "kid": "expected", "kty": "OKP", "x": "AA" }),
      json!({ "alg": "EdDSA", "crv": "Ed25519", "kid": "expected", "kty": "OKP" }),
      json!({ "alg": "EdDSA", "crv": "Ed25519", "kid": "expected", "kty": "OKP", "x": "!".repeat(43) }),
    ];

    for key in cases {
      let encoded = serde_json::to_vec(&json!({ "keys": [key] })).expect("JWKS fixture serializes");
      assert_eq!(
        verified_keys(&encoded, "expected").map(|_| ()),
        Err(RathError::InvalidProviderResponse)
      );
    }
  }

  #[test]
  fn signing_key_must_match_the_pinned_policy() {
    let parse_one = |value: serde_json::Value| -> Option<Algorithm> {
      let raw = serde_json::to_string(&value).expect("JWK serializes");
      let jwk: RawJwk<'_> = serde_json::from_str(&raw).expect("RawJwk parses");
      jwk_allowed_algorithm(&jwk)
    };

    assert_eq!(
      parse_one(json!({
        "alg": "RS256", "e": "AQAB", "kid": "key", "kty": "RSA",
        "n": RSA_MODULUS, "use": "sig"
      })),
      Some(Algorithm::RS256)
    );
    assert_eq!(
      parse_one(json!({
        "alg": "ES256", "crv": "P-256", "kid": "key", "kty": "EC",
        "x": P256_X, "y": P256_Y, "use": "sig"
      })),
      Some(Algorithm::ES256)
    );
    assert_eq!(
      parse_one(json!({
        "alg": "EdDSA", "crv": "Ed25519", "kid": "key", "kty": "OKP",
        "x": ED25519_X, "key_ops": ["verify"]
      })),
      Some(Algorithm::EdDSA)
    );

    for disallowed in [
      json!({ "alg": "RS512", "e": "AQAB", "kty": "RSA", "n": RSA_MODULUS, "use": "sig" }),
      json!({ "alg": "RS256", "e": "AQAB", "kty": "RSA", "n": RSA_MODULUS, "use": "enc" }),
      json!({ "alg": "RS256", "e": "AQAB", "kty": "RSA", "n": RSA_MODULUS, "key_ops": ["sign"] }),
      json!({ "alg": "RS256", "e": "AQAB", "kty": "RSA", "n": RSA_MODULUS, "key_ops": [] }),
      json!({ "alg": "RS256", "crv": "P-256", "kty": "EC", "x": P256_X, "y": P256_Y }),
      json!({ "alg": "ES256K", "crv": "secp256k1", "kty": "EC", "x": P256_X, "y": P256_Y }),
      json!({ "alg": "ES384", "crv": "P-384", "kty": "EC", "x": P256_X, "y": P256_Y }),
      json!({ "alg": "EdDSA", "crv": "Ed448", "kty": "OKP", "x": ED25519_X }),
      json!({ "alg": "HS256", "kty": "oct", "k": "secret" }),
    ] {
      assert_eq!(parse_one(disallowed), None);
    }
  }

  #[tokio::test]
  async fn resolve_for_algorithm_enforces_algorithm_binding_without_extra_refreshes() {
    let payload = serde_json::to_vec(&json!({
      "keys": [
        { "alg": "RS256", "e": "AQAB", "kid": "k-rsa", "kty": "RSA", "n": RSA_MODULUS },
        { "alg": "ES256", "crv": "P-256", "kid": "k-ec", "kty": "EC", "x": P256_X, "y": P256_Y },
        { "alg": "EdDSA", "crv": "Ed25519", "kid": "k-ed", "kty": "OKP", "x": ED25519_X }
      ]
    }))
    .expect("JWKS serializes");
    let fetcher = Arc::new(FakeFetcher::new(vec![Ok(JwksFetch::Modified {
      encoded: payload,
      max_age: Some(Duration::from_secs(60)),
      etag: None,
    })]));
    let resolver = JwksResolver::new(fetcher.clone());

    assert_eq!(
      resolver
        .resolve_for_algorithm("k-rsa", Algorithm::HS256)
        .await
        .err(),
      Some(RathError::InvalidIdentity)
    );
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 0);

    resolver
      .resolve_for_algorithm("k-rsa", Algorithm::RS256)
      .await
      .expect("RSA key matches RS256");
    resolver
      .resolve_for_algorithm("k-ec", Algorithm::ES256)
      .await
      .expect("EC key matches ES256");
    resolver
      .resolve_for_algorithm("k-ed", Algorithm::EdDSA)
      .await
      .expect("OKP key matches EdDSA");

    assert_eq!(
      resolver
        .resolve_for_algorithm("k-ec", Algorithm::RS256)
        .await
        .err(),
      Some(RathError::InvalidIdentity)
    );
    assert_eq!(
      resolver
        .resolve_for_algorithm("k-rsa", Algorithm::ES256)
        .await
        .err(),
      Some(RathError::InvalidIdentity)
    );
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);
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
    wait_for_refresh(&fetcher.refresh_started).await;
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
