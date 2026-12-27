use std::ops::Deref;
use std::time::Duration;

#[cfg(any(feature = "telegram", feature = "yandex"))]
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
#[cfg(any(feature = "telegram", feature = "yandex", feature = "github"))]
use reqwest::header::HeaderValue;
#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
use reqwest::{Client, RequestBuilder};
use reqwest::{
  Response, StatusCode,
  header::{self, HeaderMap},
};
#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
use tracing::{debug, warn};
#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
use url::Url;

use crate::error::RathError;
#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
use crate::{
  error::{ConfigError, OAuthErrorCode},
  pkce::{CsrfState, Nonce, PkceChallenge},
  types::ProviderKind,
};

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
const PROVIDER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
const PROVIDER_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const PROVIDER_REQUEST_TIMEOUT: Duration = Duration::from_secs(14);
#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
const TOKEN_RESPONSE_MAX_BYTES: usize = 64 * 1024;
#[cfg(any(feature = "yandex", feature = "vkid", feature = "github"))]
pub(crate) const USER_INFO_RESPONSE_MAX_BYTES: usize = 128 * 1024;
#[cfg(feature = "oidc")]
pub(crate) const JWKS_RESPONSE_MAX_BYTES: usize = 256 * 1024;

// A derived struct also accepts positional arrays. Protocol objects require named fields.
pub(crate) fn decode_object<'de, T: Deserialize<'de>>(body: &'de [u8]) -> Result<T, RathError> {
  if !body.trim_ascii_start().starts_with(b"{") {
    return Err(RathError::InvalidProviderResponse);
  }
  serde_json::from_slice(body).map_err(|_| RathError::InvalidProviderResponse)
}

/// Bounded HTTP response body with a zero-copy fast path for single-chunk payloads.
#[derive(Debug)]
pub(crate) enum ResponseBody {
  Empty,
  Single(Bytes),
  Buffered(Vec<u8>),
}

#[cfg(feature = "oidc")]
impl From<ResponseBody> for Vec<u8> {
  fn from(body: ResponseBody) -> Self {
    match body {
      ResponseBody::Empty => Self::new(),
      ResponseBody::Single(bytes) => bytes.into(),
      ResponseBody::Buffered(vec) => vec,
    }
  }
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

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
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

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
pub(crate) fn validate_client_id(client_id: &str) -> Result<Box<str>, RathError> {
  let client_id = client_id.trim();
  if client_id.is_empty() {
    return Err(RathError::InvalidConfig(ConfigError::MissingCredentials));
  }
  Ok(client_id.to_owned().into_boxed_str())
}

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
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

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
pub(crate) fn is_valid_access_token(token: &str) -> bool {
  !token.is_empty() && token.bytes().all(|byte| (0x21..=0x7E).contains(&byte))
}

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
pub(crate) fn validate_refresh_token<T: AsRef<str>>(
  token: &mut Option<T>,
) -> Result<(), RathError> {
  match token.as_ref().map(AsRef::as_ref) {
    Some("") => *token = None,
    Some(value) if !is_valid_access_token(value) => return Err(RathError::InvalidProviderResponse),
    _ => {}
  }
  Ok(())
}

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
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

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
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

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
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

/// Standard, provider-specific, and caller-supplied authorization parameters.
#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
pub(crate) struct AuthUrlParams<'a> {
  pub(crate) base: &'a Url,
  pub(crate) client_id: &'a str,
  pub(crate) redirect_uri: &'a str,
  pub(crate) scope: Option<&'a str>,
  pub(crate) state: &'a CsrfState,
  pub(crate) pkce_challenge: Option<PkceChallenge>,
  pub(crate) nonce: Option<&'a Nonce>,
  pub(crate) provider_params: &'a [(&'a str, &'a str)],
  pub(crate) extra_params: &'a [(&'a str, &'a str)],
}

/// Appends encoded parameters directly to a copy of the validated provider endpoint.
#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
pub(crate) fn build_authorization_url(params: &AuthUrlParams<'_>) -> Result<Url, RathError> {
  for &(key, _) in params.extra_params {
    if key.is_empty()
      || key.chars().any(|ch| ch.is_whitespace() || ch.is_control())
      || matches!(
        key,
        "response_type"
          | "client_id"
          | "redirect_uri"
          | "scope"
          | "state"
          | "code_challenge"
          | "code_challenge_method"
          | "nonce"
          | "code"
          | "code_verifier"
          | "grant_type"
          | "client_secret"
          | "client_assertion"
          | "service_token"
          | "access_token"
          | "refresh_token"
          | "id_token"
          | "password"
      )
      || params.provider_params.iter().any(|&(name, _)| name == key)
    {
      return Err(RathError::InvalidFlow);
    }
  }
  if let [_, _, ..] = params.extra_params {
    // RFC 8707 permits multiple resource indicators on a single authorization request.
    let mut names = std::collections::HashSet::with_capacity(params.extra_params.len());
    for &(key, _) in params.extra_params {
      if key != "resource" && !names.insert(key) {
        return Err(RathError::InvalidFlow);
      }
    }
  }

  let mut url = params.base.clone();
  {
    let mut query = url.query_pairs_mut();
    query
      .append_pair("response_type", "code")
      .append_pair("client_id", params.client_id)
      .append_pair("redirect_uri", params.redirect_uri);
    if let Some(scope) = params.scope.map(str::trim).filter(|s| !s.is_empty()) {
      query.append_pair("scope", scope);
    }
    query.append_pair("state", params.state.as_str());
    if let Some(challenge) = params.pkce_challenge {
      query
        .append_pair("code_challenge", challenge.as_str())
        .append_pair("code_challenge_method", "S256");
    }
    if let Some(nonce) = params.nonce {
      query.append_pair("nonce", nonce.as_str());
    }
    query
      .extend_pairs(params.provider_params)
      .extend_pairs(params.extra_params);
  }
  Ok(url)
}

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
#[derive(Debug, Deserialize)]
struct OAuthErrorPayload {
  error: String,
  #[serde(default)]
  error_description: Option<String>,
}

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
impl OAuthErrorPayload {
  fn code(&self, kind: ProviderKind) -> OAuthErrorCode {
    match (kind, self.error.as_str()) {
      (ProviderKind::Yandex, "Basic auth required") => OAuthErrorCode::BasicAuthRequired,
      (ProviderKind::Yandex, "Malformed Authorization header") => {
        OAuthErrorCode::MalformedAuthorization
      }
      (_, other) => OAuthErrorCode::from_wire(other),
    }
  }
}

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
pub(crate) fn classify_oauth_error(
  kind: ProviderKind,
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

    OAuthErrorCode::AccessDenied if kind != ProviderKind::VkId => {
      RathError::UserDenied { description }
    }

    OAuthErrorCode::AccessDenied
    | OAuthErrorCode::InvalidRequest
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

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
pub(crate) fn decode_oauth_200_error(kind: ProviderKind, encoded: &[u8]) -> Option<RathError> {
  let payload = decode_object::<OAuthErrorPayload>(encoded).ok()?;
  if payload.error.is_empty() {
    return None;
  }
  let code = payload.code(kind);
  warn!(
    provider = kind.as_str(),
    oauth_error = code.as_str(),
    "Provider endpoint returned an OAuth error in HTTP 200 response"
  );
  Some(classify_oauth_error(
    kind,
    &code,
    payload.error_description,
    Some(200),
  ))
}

// Ignore separators inside quoted HTTP parameters, including escaped quotes.
#[cfg(any(feature = "oidc", feature = "github"))]
pub(crate) fn split_header(field: &str, separator: char) -> impl Iterator<Item = &str> {
  let mut quoted = false;
  let mut escaped = false;
  field.split(move |ch| {
    match ch {
      _ if escaped => escaped = false,
      '\\' if quoted => escaped = true,
      '"' => quoted = !quoted,
      ch if ch == separator => return !quoted,
      _ => {}
    }
    false
  })
}

#[cfg(any(feature = "oidc", feature = "github"))]
pub(crate) fn header_value(value: &str) -> &str {
  let value = value.trim();
  value
    .strip_prefix('"')
    .and_then(|quoted| quoted.strip_suffix('"'))
    .unwrap_or(value)
}

pub(crate) fn is_unavailable(status: StatusCode, headers: &HeaderMap) -> bool {
  matches!(
    status,
    StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
  ) || status.is_server_error()
    || (status == StatusCode::FORBIDDEN
      && (headers.contains_key(header::RETRY_AFTER)
        || headers
          .get("x-ratelimit-remaining")
          .and_then(|value| value.to_str().ok())
          .is_some_and(|value| value.trim() == "0")))
}

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
fn map_error_status(kind: ProviderKind, status: StatusCode, encoded: &[u8]) -> RathError {
  if let Ok(payload) = decode_object::<OAuthErrorPayload>(encoded)
    && !payload.error.is_empty()
  {
    let code = payload.code(kind);
    return classify_oauth_error(
      kind,
      &code,
      payload.error_description,
      Some(status.as_u16()),
    );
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

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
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
  debug!(provider = provider_name, status = %status, "Provider token endpoint responded");

  if !status.is_success() {
    if is_unavailable(status, response.headers()) {
      return Err(RathError::ProviderUnavailable);
    }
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

    return Err(map_error_status(kind, status, &body));
  }

  // An accepted (202) or partial response cannot confirm token issuance or revocation.
  if status != StatusCode::OK {
    return Err(RathError::InvalidProviderResponse);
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
pub(crate) async fn fetch_user_info<T>(
  kind: ProviderKind,
  request: RequestBuilder,
  parse: impl FnOnce(&[u8], &HeaderMap) -> Result<T, RathError>,
) -> Result<T, RathError> {
  let (headers, body) = user_info_response(kind, request, USER_INFO_RESPONSE_MAX_BYTES)
    .await
    .map_err(RathError::after_code_exchange)?;
  parse(&body, &headers).map_err(RathError::after_code_exchange)
}

#[cfg(any(feature = "yandex", feature = "vkid", feature = "github"))]
pub(crate) async fn user_info_response(
  kind: ProviderKind,
  request: RequestBuilder,
  max_bytes: usize,
) -> Result<(HeaderMap, ResponseBody), RathError> {
  let provider_name = kind.as_str();
  let mut response = request.send().await.map_err(|error| {
    warn!(
      provider = provider_name,
      timeout = error.is_timeout(),
      connect = error.is_connect(),
      "Provider user info request failed"
    );
    RathError::ProviderUnavailable
  })?;

  let status = response.status();
  if is_unavailable(status, response.headers()) {
    warn!(provider = provider_name, %status, "Provider user info endpoint unavailable or rate-limited");
    return Err(RathError::ProviderUnavailable);
  }
  if status.is_success() && status != StatusCode::OK {
    return Err(RathError::InvalidProviderResponse);
  }

  let headers = std::mem::take(response.headers_mut());
  let body = read_response_body(response, max_bytes)
    .await
    .map_err(|error| {
      warn!(
        provider = provider_name,
        category = error.category(),
        timeout = error.is_timeout(),
        "Provider user info response body could not be read"
      );
      error.rath_error()
    })?;
  if status == StatusCode::OK {
    return Ok((headers, body));
  }

  #[cfg(feature = "github")]
  if kind == ProviderKind::Github
    && status == StatusCode::FORBIDDEN
    && decode_object::<GithubApiError>(&body).is_ok_and(|error| {
      error.message.starts_with("API rate limit exceeded")
        || error.message.contains("secondary rate limit")
    })
  {
    return Err(RathError::ProviderUnavailable);
  }

  if let Ok(payload) = decode_object::<OAuthErrorPayload>(&body)
    && !payload.error.is_empty()
  {
    let code = payload.code(kind);
    return Err(classify_oauth_error(
      kind,
      &code,
      payload.error_description,
      Some(status.as_u16()),
    ));
  }

  warn!(provider = provider_name, %status, "Provider user info endpoint returned an error");
  Err(
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
      RathError::ProviderRejected {
        code: None,
        status: Some(status.as_u16()),
      }
    } else {
      RathError::InvalidProviderResponse
    },
  )
}

#[cfg(feature = "github")]
#[derive(Deserialize)]
struct GithubApiError {
  message: String,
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

  #[cfg(any(
    feature = "telegram",
    feature = "yandex",
    feature = "vkid",
    feature = "github"
  ))]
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

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
pub(crate) fn scope_names(scope: &str) -> impl Iterator<Item = &str> {
  scope
    .split(|ch: char| ch.is_ascii_whitespace() || ch == ',')
    .filter(|part| !part.is_empty())
}

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
pub(crate) fn split_scopes(scope: Option<&str>) -> Vec<String> {
  scope_names(scope.unwrap_or_default())
    .map(ToOwned::to_owned)
    .collect()
}

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
pub(crate) fn trim_non_empty(value: Option<String>) -> Option<String> {
  let mut text = value?;
  text.truncate(text.trim_end().len());
  let prefix = text.len() - text.trim_start().len();
  text.drain(..prefix);
  (!text.is_empty()).then_some(text)
}

#[cfg(any(feature = "telegram", feature = "vkid", feature = "github"))]
pub(crate) fn profile_avatar(value: Option<String>) -> Option<String> {
  trim_non_empty(value).filter(|text| {
    Url::parse(text).is_ok_and(|url| {
      url.scheme() == "https" && url.username().is_empty() && url.password().is_none()
    })
  })
}

#[cfg(any(feature = "yandex", feature = "vkid", feature = "telegram"))]
pub(crate) fn full_name(first: Option<String>, last: Option<String>) -> Option<String> {
  match (trim_non_empty(first), trim_non_empty(last)) {
    (Some(mut first), Some(last)) => {
      first.reserve(last.len().saturating_add(1));
      first.push(' ');
      first.push_str(&last);
      Some(first)
    }
    (first, last) => first.or(last),
  }
}

#[cfg(all(
  test,
  any(
    feature = "telegram",
    feature = "yandex",
    feature = "vkid",
    feature = "github"
  )
))]
mod tests {
  use std::{sync::Arc, time::Duration};

  use reqwest::{
    StatusCode,
    header::{HeaderMap, HeaderValue},
  };
  use secrecy::SecretString;
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    sync::Notify,
  };

  use super::{
    AuthUrlParams, ResponseBody, ResponseBodyError, append_response_chunk, build_authorization_url,
    classify_oauth_error, decode_oauth_200_error, exchange_token, is_unavailable, map_error_status,
    parse_endpoint, parse_proxy_url, read_response_body, validate_client_id, validate_secret,
  };
  use crate::{
    error::{ConfigError, OAuthErrorCode, RathError},
    pkce::{CsrfState, Nonce, PkcePair},
    types::ProviderKind,
  };

  async fn read_request(socket: &mut tokio::net::TcpStream) {
    let mut buf = [0_u8; 4096];
    let mut received = Vec::new();
    while let Ok(read) = socket.read(&mut buf).await {
      if read == 0 {
        break;
      }
      received.extend_from_slice(&buf[..read]);
      if received.windows(4).any(|w| w == b"\r\n\r\n") {
        break;
      }
    }
  }

  #[test]
  fn validators_classify_endpoints_proxies_and_oauth_errors() {
    assert!(matches!(
      parse_endpoint(Some("not a url"), "https://fallback.example/"),
      Err(RathError::InvalidConfig(ConfigError::InvalidUrl(_)))
    ));
    for bad in [
      "http://provider.example/token",
      "https://provider.example/token?a=1",
      "https://provider.example/token#frag",
      "https://user:pass@provider.example/token",
    ] {
      assert_eq!(
        parse_endpoint(Some(bad), "https://fallback.example/"),
        Err(RathError::InvalidConfig(
          ConfigError::InsecureProviderEndpoint
        ))
      );
    }
    for good in [
      "https://provider.example/token",
      "http://localhost:8080/token",
      "http://127.0.0.1:8080/token",
      "http://[::1]:8080/token",
    ] {
      assert!(parse_endpoint(Some(good), "https://fallback.example/").is_ok());
    }

    assert_eq!(
      validate_client_id("   "),
      Err(RathError::InvalidConfig(ConfigError::MissingCredentials))
    );
    assert_eq!(
      validate_secret(&SecretString::from("  ".to_owned())).err(),
      Some(RathError::InvalidConfig(ConfigError::MissingCredentials))
    );

    assert!(parse_proxy_url(&SecretString::from("http://127.0.0.1:8080".to_owned())).is_ok());
    assert!(
      parse_proxy_url(&SecretString::from(
        "https://proxy.example:8443/".to_owned()
      ))
      .is_ok()
    );
    assert_eq!(
      parse_proxy_url(&SecretString::from("ftp://127.0.0.1:21".to_owned())),
      Err(RathError::InvalidConfig(ConfigError::InvalidProxyUrl))
    );

    let mut headers = HeaderMap::new();
    assert!(!is_unavailable(StatusCode::FORBIDDEN, &headers));
    headers.insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
    assert!(is_unavailable(StatusCode::FORBIDDEN, &headers));

    assert_eq!(
      map_error_status(ProviderKind::Github, StatusCode::BAD_REQUEST, b"not-json"),
      RathError::ProviderRejected {
        code: None,
        status: Some(400),
      }
    );
    assert_eq!(
      map_error_status(ProviderKind::Github, StatusCode::MOVED_PERMANENTLY, b"{}"),
      RathError::ProviderUnavailable
    );
    assert_eq!(
      classify_oauth_error(
        ProviderKind::Github,
        &OAuthErrorCode::Other("custom".into()),
        None,
        Some(400)
      ),
      RathError::ProviderRejected {
        code: Some(OAuthErrorCode::Other("custom".into())),
        status: Some(400),
      }
    );
    assert_eq!(
      classify_oauth_error(
        ProviderKind::Github,
        &OAuthErrorCode::Other("custom".into()),
        None,
        Some(200)
      ),
      RathError::InvalidProviderResponse
    );
    assert_eq!(
      decode_oauth_200_error(ProviderKind::Github, br#"{"error":""}"#),
      None
    );

    let mut body = Vec::new();
    append_response_chunk(&mut body, b"abcd", 4).expect("exact limit");
    assert!(matches!(
      append_response_chunk(&mut body, b"e", 4),
      Err(ResponseBodyError::TooLarge)
    ));
    assert_eq!(ResponseBodyError::TooLarge.category(), "too_large");
    assert!(!ResponseBodyError::TooLarge.is_timeout());
    assert_eq!(
      ResponseBodyError::TooLarge.rath_error(),
      RathError::InvalidProviderResponse
    );
  }

  #[test]
  fn build_authorization_url_omits_empty_query_separators() {
    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let nonce = Nonce::generate();
    let clean_base = url::Url::parse("https://id.vk.ru/authorize").expect("valid base url");
    let built = build_authorization_url(&AuthUrlParams {
      base: &clean_base,
      client_id: "54780036",
      redirect_uri: "https://trenivo.ru/api/v1/auth/vkid/callback",
      scope: None,
      state: &state,
      pkce_challenge: Some(pkce.challenge()),
      nonce: Some(&nonce),
      provider_params: &[("provider", "vkid")],
      extra_params: &[("prompt", "login")],
    })
    .expect("authorization url builds");
    assert!(!built.as_str().contains("?&"));
    assert!(
      built
        .query()
        .is_some_and(|query| query.starts_with("response_type=code&"))
    );

    let query_base =
      url::Url::parse("https://provider.example/authorize?mode=web").expect("valid query base url");
    let appended = build_authorization_url(&AuthUrlParams {
      base: &query_base,
      client_id: "cid",
      redirect_uri: "https://app.example/cb",
      scope: Some("openid profile"),
      state: &state,
      pkce_challenge: None,
      nonce: None,
      provider_params: &[],
      extra_params: &[],
    })
    .expect("appended authorization url builds");
    assert!(!appended.as_str().contains("?&"));
    assert!(!appended.as_str().contains("&&"));
    assert!(
      appended
        .query()
        .is_some_and(|query| query.starts_with("mode=web&response_type=code&"))
    );
  }

  #[tokio::test]
  async fn read_response_body_handles_empty_single_chunked_and_oversized() {
    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind loopback");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
      let replies: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\n123456\r\n0\r\n\r\n",
      ];
      for reply in replies {
        if let Ok((mut s, _)) = listener.accept().await {
          read_request(&mut s).await;
          let _ = s.write_all(reply).await;
        }
      }
      if let Ok((mut s, _)) = listener.accept().await {
        read_request(&mut s).await;
        let _ = s
          .write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n",
          )
          .await;
        let _ = s.flush().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        let _ = s.write_all(b"3\r\ndef\r\n0\r\n\r\n").await;
      }
    });

    let client = reqwest::Client::new();
    let empty = read_response_body(
      client
        .get(format!("http://{addr}/1"))
        .send()
        .await
        .expect("empty"),
      16,
    )
    .await
    .expect("empty succeeds");
    assert!(matches!(empty, ResponseBody::Empty));
    assert!(empty.is_empty());

    let single = read_response_body(
      client
        .get(format!("http://{addr}/2"))
        .send()
        .await
        .expect("single"),
      16,
    )
    .await
    .expect("single succeeds");
    assert!(matches!(single, ResponseBody::Single(_)));
    assert_eq!(&*single, b"hello");

    assert!(matches!(
      read_response_body(
        client
          .get(format!("http://{addr}/3"))
          .send()
          .await
          .expect("oversized"),
        4,
      )
      .await,
      Err(ResponseBodyError::TooLarge)
    ));

    let multi = read_response_body(
      client
        .get(format!("http://{addr}/4"))
        .send()
        .await
        .expect("multi"),
      16,
    )
    .await
    .expect("multi succeeds");
    assert_eq!(&*multi, b"abcdef");

    server.await.expect("server done");
  }

  #[tokio::test]
  async fn transport_truncation_timeout_and_refused_map_to_unavailable() {
    let done = Arc::new(Notify::new());
    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind loopback");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn({
      let done = Arc::clone(&done);
      async move {
        if let Ok((mut s, _)) = listener.accept().await {
          read_request(&mut s).await;
          let _ = s
            .write_all(
              b"HTTP/1.1 400 Bad Request\r\nContent-Length: 100\r\nConnection: close\r\n\r\npart",
            )
            .await;
        }
        if let Ok((mut s, _)) = listener.accept().await {
          read_request(&mut s).await;
          let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nhi")
            .await;
          done.notified().await;
        }
      }
    });

    let client = reqwest::Client::builder()
      .read_timeout(Duration::from_millis(60))
      .build()
      .expect("client builds");

    assert_eq!(
      exchange_token(
        ProviderKind::Github,
        client.post(format!("http://{addr}/truncated")),
      )
      .await
      .err(),
      Some(RathError::ProviderUnavailable)
    );

    let err = read_response_body(
      client
        .get(format!("http://{addr}/stalled"))
        .send()
        .await
        .expect("stalled"),
      1024,
    )
    .await
    .expect_err("stalled times out");
    assert_eq!(err.category(), "read_failed");
    assert!(err.is_timeout());
    assert_eq!(err.rath_error(), RathError::ProviderUnavailable);

    done.notify_waiters();
    server.await.expect("server done");

    let dead = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_addr = dead.local_addr().expect("addr");
    drop(dead);
    assert_eq!(
      exchange_token(
        ProviderKind::Github,
        client.post(format!("http://{dead_addr}/token")),
      )
      .await
      .err(),
      Some(RathError::ProviderUnavailable)
    );
  }
}
