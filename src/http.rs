use std::{ops::Deref, time::Duration};

#[cfg(any(feature = "telegram", feature = "yandex"))]
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
#[cfg(any(feature = "telegram", feature = "yandex", feature = "github"))]
use reqwest::header::HeaderValue;
use reqwest::{
  Client, RequestBuilder, Response, StatusCode,
  header::{self, HeaderMap},
};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use tracing::{debug, warn};
use url::{Url, form_urlencoded};

use crate::{
  error::{ConfigError, OAuthErrorCode, RathError},
  pkce::{CsrfState, Nonce, PkceChallenge},
  types::ProviderKind,
};

const PROVIDER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const PROVIDER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const PROVIDER_REQUEST_TIMEOUT: Duration = Duration::from_secs(14);
const TOKEN_RESPONSE_MAX_BYTES: usize = 64 * 1024;
#[cfg(any(feature = "yandex", feature = "vkid", feature = "github"))]
pub(crate) const USER_INFO_RESPONSE_MAX_BYTES: usize = 128 * 1024;
#[cfg(feature = "oidc")]
pub(crate) const JWKS_RESPONSE_MAX_BYTES: usize = 256 * 1024;

/// Bounded HTTP response body with a zero-copy fast path for single-chunk payloads.
#[derive(Debug)]
pub(crate) enum ResponseBody {
  Empty,
  Single(Bytes),
  Buffered(Vec<u8>),
}

impl Deref for ResponseBody {
  type Target = [u8];

  fn deref(&self) -> &[u8] {
    match self {
      Self::Empty => &[],
      Self::Single(bytes) => bytes.as_ref(),
      Self::Buffered(vec) => vec.as_slice(),
    }
  }
}

pub(crate) fn has_safe_transport(url: &Url) -> bool {
  url.scheme() == "https"
    || (url.scheme() == "http"
      && match url.host() {
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
      })
}

pub(crate) fn validate_client_id(client_id: &str) -> Result<Box<str>, RathError> {
  let client_id = client_id.trim();
  if client_id.is_empty() {
    return Err(RathError::InvalidConfig(ConfigError::MissingCredentials));
  }
  Ok(client_id.to_owned().into_boxed_str())
}

pub(crate) fn validate_secret(secret: &SecretString) -> Result<SecretString, RathError> {
  let secret = secret.expose_secret().trim();
  if secret.is_empty() {
    return Err(RathError::InvalidConfig(ConfigError::MissingCredentials));
  }
  Ok(SecretString::from(secret.to_owned()))
}

#[cfg(feature = "github")]
pub(crate) fn validate_user_agent(
  value: Option<&str>,
  default: &'static str,
) -> Result<HeaderValue, RathError> {
  let raw = value
    .map(str::trim)
    .filter(|candidate| !candidate.is_empty())
    .unwrap_or(default);
  HeaderValue::from_str(raw).map_err(|_| RathError::InvalidConfig(ConfigError::InvalidUserAgent))
}

#[cfg(any(feature = "telegram", feature = "yandex"))]
pub(crate) fn build_basic_auth_header(
  client_id: &str,
  client_secret: &SecretString,
) -> Result<HeaderValue, RathError> {
  let secret = client_secret.expose_secret();
  let mut raw = String::with_capacity(client_id.len() + 1 + secret.len());
  raw.push_str(client_id);
  raw.push(':');
  raw.push_str(secret);
  let encoded = STANDARD.encode(raw.as_bytes());
  let mut header_str = String::with_capacity("Basic ".len() + encoded.len());
  header_str.push_str("Basic ");
  header_str.push_str(&encoded);
  let mut value = HeaderValue::from_str(&header_str).map_err(|_| {
    RathError::InvalidConfig(ConfigError::InvalidValue("invalid basic credentials"))
  })?;
  value.set_sensitive(true);
  Ok(value)
}

pub(crate) fn is_valid_access_token(token: &str) -> bool {
  !token.is_empty() && token.bytes().all(|byte| (0x21..=0x7E).contains(&byte))
}

pub(crate) fn parse_endpoint(value: Option<&str>, fallback: &str) -> Result<Url, RathError> {
  let url = Url::parse(value.unwrap_or(fallback))
    .map_err(|error| RathError::InvalidConfig(ConfigError::InvalidUrl(error)))?;

  if url.query().is_some()
    || url.fragment().is_some()
    || !url.username().is_empty()
    || url.password().is_some()
    || !has_safe_transport(&url)
  {
    return Err(RathError::InvalidConfig(
      ConfigError::InsecureProviderEndpoint,
    ));
  }

  Ok(url)
}

pub(crate) fn parse_proxy_url(value: &SecretString) -> Result<Url, RathError> {
  let raw = value.expose_secret().trim();
  let Ok(url) = Url::parse(raw) else {
    return Err(RathError::InvalidConfig(ConfigError::InvalidProxyUrl));
  };

  let is_socks = matches!(url.scheme(), "socks5" | "socks5h");
  let is_http = matches!(url.scheme(), "http" | "https");

  #[cfg(not(feature = "socks"))]
  if is_socks {
    return Err(RathError::InvalidConfig(
      ConfigError::UnsupportedProxyScheme,
    ));
  }

  let valid_scheme = is_http || is_socks;
  let valid_host = url.host_str().is_some_and(|host| !host.is_empty());
  let valid_path = url.path().is_empty() || url.path() == "/";

  if !valid_scheme
    || url.cannot_be_a_base()
    || !valid_host
    || url.fragment().is_some()
    || url.query().is_some()
    || !valid_path
  {
    return Err(RathError::InvalidConfig(ConfigError::InvalidProxyUrl));
  }

  Ok(url)
}

pub(crate) fn build_http_client(proxy_url: Option<&SecretString>) -> Result<Client, RathError> {
  let mut builder = Client::builder()
    .redirect(reqwest::redirect::Policy::none())
    .connect_timeout(PROVIDER_CONNECT_TIMEOUT)
    .read_timeout(PROVIDER_READ_TIMEOUT)
    .timeout(PROVIDER_REQUEST_TIMEOUT);

  builder = if let Some(raw_proxy) = proxy_url {
    let parsed = parse_proxy_url(raw_proxy)?;
    let proxy = reqwest::Proxy::all(parsed.as_str())
      .map_err(|_| RathError::InvalidConfig(ConfigError::InvalidProxyUrl))?;
    builder.proxy(proxy)
  } else {
    builder.no_proxy()
  };

  builder.build().map_err(|error| {
    if proxy_url.is_some() {
      warn!("Provider proxy HTTP client could not be built");
    } else {
      warn!(%error, "Provider HTTP client could not be built");
    }
    RathError::InvalidConfig(ConfigError::HttpClientBuildFailed)
  })
}

/// Parameters for building a pre-sized OAuth 2.0 / OIDC authorization URL without reallocations.
pub(crate) struct AuthUrlParams<'a> {
  pub(crate) base: &'a Url,
  pub(crate) client_id: &'a str,
  pub(crate) redirect_uri: &'a str,
  pub(crate) scope: Option<&'a str>,
  pub(crate) state: &'a CsrfState,
  pub(crate) pkce_challenge: Option<PkceChallenge>,
  pub(crate) nonce: Option<&'a Nonce>,
  pub(crate) extra_params: &'a [(&'a str, &'a str)],
}

/// Builds an OAuth 2.0 / OIDC authorization URL using a pre-sized query buffer (zero reallocs).
pub(crate) fn build_authorization_url(params: &AuthUrlParams<'_>) -> Result<Url, RathError> {
  let scope = params.scope.map(str::trim).filter(|s| !s.is_empty());
  let mut estimated = params.base.as_str().len()
    + 128
    + params.client_id.len()
    + params.redirect_uri.len() * 2
    + params.state.as_str().len()
    + scope.map_or(0, |s| s.len() + 16)
    + params.nonce.map_or(0, |n| n.as_str().len() + 12);
  for &(k, v) in params.extra_params {
    estimated = estimated.saturating_add(k.len() + v.len() * 2 + 4);
  }

  let mut raw = String::with_capacity(estimated);
  raw.push_str(params.base.as_str());
  raw.push(if params.base.query().is_some() {
    '&'
  } else {
    '?'
  });

  {
    let mut serializer = form_urlencoded::Serializer::new(&mut raw);
    serializer
      .append_pair("response_type", "code")
      .append_pair("client_id", params.client_id)
      .append_pair("redirect_uri", params.redirect_uri);
    if let Some(scope_value) = scope {
      serializer.append_pair("scope", scope_value);
    }
    serializer.append_pair("state", params.state.as_str());
    if let Some(challenge) = params.pkce_challenge {
      serializer
        .append_pair("code_challenge", challenge.as_str())
        .append_pair("code_challenge_method", "S256");
    }
    if let Some(nonce) = params.nonce {
      serializer.append_pair("nonce", nonce.as_str());
    }
    for &(key, value) in params.extra_params {
      serializer.append_pair(key, value);
    }
  }

  Url::parse(&raw).map_err(|error| RathError::InvalidConfig(ConfigError::InvalidUrl(error)))
}

#[derive(Debug, Deserialize)]
struct OAuthErrorPayload {
  error: String,
  #[serde(default)]
  error_description: Option<String>,
}

pub(crate) fn classify_oauth_error(
  code: &OAuthErrorCode,
  description: Option<String>,
  status: Option<u16>,
) -> RathError {
  match code {
    OAuthErrorCode::InvalidClient
    | OAuthErrorCode::UnauthorizedClient
    | OAuthErrorCode::InvalidScope
    | OAuthErrorCode::UnsupportedGrantType
    | OAuthErrorCode::IncorrectClientCredentials
    | OAuthErrorCode::RedirectUriMismatch
    | OAuthErrorCode::ApplicationSuspended
    | OAuthErrorCode::BasicAuthRequired
    | OAuthErrorCode::MalformedAuthorization => {
      RathError::InvalidConfig(ConfigError::ClientRejected)
    }

    OAuthErrorCode::ServerError
    | OAuthErrorCode::TemporarilyUnavailable
    | OAuthErrorCode::SlowDown => RathError::ProviderUnavailable,

    OAuthErrorCode::AccessDenied => RathError::UserDenied { description },

    OAuthErrorCode::InvalidRequest
    | OAuthErrorCode::InvalidGrant
    | OAuthErrorCode::InvalidToken
    | OAuthErrorCode::InvalidIdToken
    | OAuthErrorCode::BadVerificationCode
    | OAuthErrorCode::BadRefreshToken
    | OAuthErrorCode::UnverifiedUserEmail => RathError::ProviderRejected {
      code: Some(code.clone()),
      status,
    },

    OAuthErrorCode::Other(_) => {
      if status.is_some_and(|s| (400..500).contains(&s)) {
        RathError::ProviderRejected {
          code: Some(code.clone()),
          status,
        }
      } else {
        RathError::InvalidProviderResponse
      }
    }
  }
}

pub(crate) fn decode_oauth_200_error(kind: ProviderKind, encoded: &[u8]) -> Option<RathError> {
  let payload = serde_json::from_slice::<OAuthErrorPayload>(encoded).ok()?;
  if payload.error.is_empty() {
    return None;
  }
  let code = OAuthErrorCode::from_wire(&payload.error);
  warn!(
    provider = kind.as_str(),
    oauth_error = code.as_str(),
    "Provider endpoint returned an OAuth error in HTTP 200 response"
  );
  Some(classify_oauth_error(
    &code,
    payload.error_description,
    Some(200),
  ))
}

pub(crate) fn is_rate_limited_403(headers: &HeaderMap) -> bool {
  headers.contains_key(header::RETRY_AFTER)
    || headers
      .get("x-ratelimit-remaining")
      .and_then(|value| value.to_str().ok())
      .is_some_and(|value| value.trim() == "0")
}

pub(crate) fn map_error_status(
  status: StatusCode,
  headers: &HeaderMap,
  encoded: &[u8],
) -> RathError {
  if status == StatusCode::TOO_MANY_REQUESTS
    || status.is_server_error()
    || (status == StatusCode::FORBIDDEN && is_rate_limited_403(headers))
  {
    return RathError::ProviderUnavailable;
  }

  if let Ok(payload) = serde_json::from_slice::<OAuthErrorPayload>(encoded)
    && !payload.error.is_empty()
  {
    let code = OAuthErrorCode::from_wire(&payload.error);
    return classify_oauth_error(&code, payload.error_description, Some(status.as_u16()));
  }

  if status.is_client_error() {
    RathError::ProviderRejected {
      code: None,
      status: Some(status.as_u16()),
    }
  } else {
    RathError::ProviderUnavailable
  }
}

pub(crate) async fn exchange_token(
  kind: ProviderKind,
  request: RequestBuilder,
) -> Result<ResponseBody, RathError> {
  let provider_name = kind.as_str();
  let response = request.send().await.map_err(|error| {
    warn!(
      provider = provider_name,
      timeout = error.is_timeout(),
      connect = error.is_connect(),
      "Provider token request failed"
    );
    RathError::ProviderUnavailable
  })?;

  let status = response.status();
  let headers = response.headers().clone();
  debug!(provider = provider_name, status = %status, "Provider token endpoint responded");

  if !status.is_success() {
    let body = read_response_body(response, TOKEN_RESPONSE_MAX_BYTES)
      .await
      .map_err(|error| {
        warn!(
          provider = provider_name,
          category = error.category(),
          timeout = error.is_timeout(),
          "Provider token error response body could not be read"
        );
        error.rath_error()
      })?;

    return Err(map_error_status(status, &headers, &body));
  }

  read_response_body(response, TOKEN_RESPONSE_MAX_BYTES)
    .await
    .map_err(|error| {
      warn!(
        provider = provider_name,
        category = error.category(),
        timeout = error.is_timeout(),
        "Provider token response body could not be read"
      );
      error.rath_error()
    })
}

#[cfg(any(feature = "yandex", feature = "vkid", feature = "github"))]
pub(crate) async fn fetch_user_info_bytes(
  kind: ProviderKind,
  request: RequestBuilder,
) -> Result<ResponseBody, RathError> {
  let provider_name = kind.as_str();
  let response = request.send().await.map_err(|error| {
    warn!(
      provider = provider_name,
      timeout = error.is_timeout(),
      connect = error.is_connect(),
      "Provider user info request failed"
    );
    RathError::ProviderUnavailable
  })?;

  let status = response.status();
  let headers = response.headers().clone();
  if !status.is_success() {
    if status == StatusCode::TOO_MANY_REQUESTS
      || status.is_server_error()
      || (status == StatusCode::FORBIDDEN && is_rate_limited_403(&headers))
    {
      warn!(provider = provider_name, %status, "Provider user info endpoint unavailable or rate-limited");
      return Err(RathError::ProviderUnavailable);
    }

    let body = read_response_body(response, USER_INFO_RESPONSE_MAX_BYTES)
      .await
      .unwrap_or(ResponseBody::Empty);

    if let Ok(payload) = serde_json::from_slice::<OAuthErrorPayload>(&body)
      && !payload.error.is_empty()
    {
      let code = OAuthErrorCode::from_wire(&payload.error);
      return Err(classify_oauth_error(
        &code,
        payload.error_description,
        Some(status.as_u16()),
      ));
    }

    warn!(provider = provider_name, %status, "Provider user info endpoint returned an error");
    return Err(
      if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        RathError::ProviderRejected {
          code: None,
          status: Some(status.as_u16()),
        }
      } else {
        RathError::InvalidProviderResponse
      },
    );
  }

  read_response_body(response, USER_INFO_RESPONSE_MAX_BYTES)
    .await
    .map_err(|error| {
      warn!(
        provider = provider_name,
        category = error.category(),
        timeout = error.is_timeout(),
        "Provider user info response body could not be read"
      );
      error.rath_error()
    })
}

#[derive(Debug)]
pub(crate) enum ResponseBodyError {
  ReadFailed(reqwest::Error),
  TooLarge,
}

impl ResponseBodyError {
  pub(crate) const fn category(&self) -> &'static str {
    match self {
      Self::ReadFailed(_) => "read_failed",
      Self::TooLarge => "too_large",
    }
  }

  pub(crate) fn is_timeout(&self) -> bool {
    matches!(self, Self::ReadFailed(error) if error.is_timeout())
  }

  pub(crate) const fn rath_error(&self) -> RathError {
    match self {
      Self::ReadFailed(_) => RathError::ProviderUnavailable,
      Self::TooLarge => RathError::InvalidProviderResponse,
    }
  }
}

pub(crate) async fn read_response_body(
  mut response: Response,
  max_bytes: usize,
) -> Result<ResponseBody, ResponseBodyError> {
  let content_length = response.content_length();
  if content_length.is_some_and(|length| length > max_bytes as u64) {
    return Err(ResponseBodyError::TooLarge);
  }

  let first = loop {
    match response
      .chunk()
      .await
      .map_err(ResponseBodyError::ReadFailed)?
    {
      Some(chunk) if chunk.is_empty() => {}
      Some(chunk) => break chunk,
      None => return Ok(ResponseBody::Empty),
    }
  };

  if first.len() > max_bytes {
    return Err(ResponseBodyError::TooLarge);
  }

  let second = loop {
    match response
      .chunk()
      .await
      .map_err(ResponseBodyError::ReadFailed)?
    {
      Some(chunk) if chunk.is_empty() => {}
      Some(chunk) => break chunk,
      None => return Ok(ResponseBody::Single(first)),
    }
  };

  let initial_capacity = content_length
    .and_then(|length| usize::try_from(length).ok())
    .unwrap_or_else(|| first.len().saturating_add(second.len()).max(2048))
    .min(max_bytes);
  let mut body = Vec::with_capacity(initial_capacity);
  append_response_chunk(&mut body, &first, max_bytes)?;
  append_response_chunk(&mut body, &second, max_bytes)?;

  while let Some(chunk) = response
    .chunk()
    .await
    .map_err(ResponseBodyError::ReadFailed)?
  {
    append_response_chunk(&mut body, &chunk, max_bytes)?;
  }

  Ok(ResponseBody::Buffered(body))
}

pub(crate) fn append_response_chunk(
  body: &mut Vec<u8>,
  chunk: &[u8],
  max_bytes: usize,
) -> Result<(), ResponseBodyError> {
  if chunk.len() > max_bytes.saturating_sub(body.len()) {
    return Err(ResponseBodyError::TooLarge);
  }
  body.extend_from_slice(chunk);
  Ok(())
}

pub(crate) fn split_scopes(scope: Option<&str>) -> Vec<String> {
  scope
    .map(|raw| {
      raw
        .split(|ch: char| ch.is_ascii_whitespace() || ch == ',')
        .filter(|part| !part.is_empty())
        .map(ToOwned::to_owned)
        .collect()
    })
    .unwrap_or_default()
}

#[cfg(any(feature = "yandex", feature = "vkid", feature = "github"))]
pub(crate) fn trim_non_empty(value: Option<&str>) -> Option<String> {
  value.and_then(|text| {
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
  })
}

#[cfg(feature = "telegram")]
pub(crate) fn trim_owned_non_empty(value: Option<String>) -> Option<String> {
  value.and_then(|mut text| {
    let trimmed_len = text.trim().len();
    if trimmed_len == 0 {
      return None;
    }
    if trimmed_len == text.len() {
      return Some(text);
    }
    let trimmed = text.trim().to_owned();
    text.clear();
    Some(trimmed)
  })
}
