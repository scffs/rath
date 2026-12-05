use std::time::Duration;

use reqwest::{Client, RequestBuilder, Response, StatusCode};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use tracing::{debug, warn};
use url::Url;

use crate::{
  error::{ConfigError, RathError},
  pkce::pkce_challenge,
  types::ProviderKind,
};

const PROVIDER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const PROVIDER_READ_TIMEOUT: Duration = Duration::from_secs(10);
// Keep two sequential provider calls (token + user_info/jwks = 28s) under
// a typical 30s upstream HTTP request timeout.
const PROVIDER_REQUEST_TIMEOUT: Duration = Duration::from_secs(14);
const TOKEN_RESPONSE_MAX_BYTES: usize = 64 * 1024;
pub(crate) const USER_INFO_RESPONSE_MAX_BYTES: usize = 128 * 1024;
pub(crate) const JWKS_RESPONSE_MAX_BYTES: usize = 256 * 1024;

pub(crate) fn is_placeholder_credential(value: &str) -> bool {
  value.eq_ignore_ascii_case("CHANGEME")
    || value
      .get(.."CHANGEME_".len())
      .is_some_and(|prefix| prefix.eq_ignore_ascii_case("CHANGEME_"))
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

pub(crate) async fn exchange_token(
  kind: ProviderKind,
  request: RequestBuilder,
) -> Result<Vec<u8>, RathError> {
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

    let category = provider_error_category(status, &body);
    warn!(
      provider = provider_name,
      status = %status,
      category = ?category,
      "Provider token endpoint rejected the authorization code"
    );

    return Err(category.rath_error());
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

pub(crate) fn validate_client_id(client_id: &str) -> Result<Box<str>, RathError> {
  let client_id = client_id.trim();

  if client_id.is_empty() || is_placeholder_credential(client_id) {
    return Err(RathError::InvalidConfig(ConfigError::MissingCredentials));
  }

  Ok(client_id.to_owned().into_boxed_str())
}

pub(crate) fn validate_secret(secret: &SecretString) -> Result<SecretString, RathError> {
  let secret = secret.expose_secret().trim();

  if secret.is_empty() || is_placeholder_credential(secret) {
    return Err(RathError::InvalidConfig(ConfigError::MissingCredentials));
  }

  Ok(SecretString::from(secret.to_owned()))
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

  let valid_scheme = matches!(url.scheme(), "http" | "https" | "socks5" | "socks5h");
  let valid_host = url
    .host_str()
    .is_some_and(|host| !host.is_empty() && !is_placeholder_credential(host));
  let valid_path = url.path().is_empty() || url.path() == "/";
  let placeholder_username = is_placeholder_credential(url.username().trim());
  let placeholder_password = url
    .password()
    .is_some_and(|password| is_placeholder_credential(password.trim()));

  if !valid_scheme
    || url.cannot_be_a_base()
    || !valid_host
    || placeholder_username
    || placeholder_password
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
      // Never log the error string here because it may include proxy URL credentials.
      warn!("Provider proxy HTTP client could not be built");
    } else {
      warn!(%error, "Provider HTTP client could not be built");
    }
    RathError::InvalidConfig(ConfigError::HttpClientBuildFailed)
  })
}

/// Builds an OAuth 2.0 / OIDC authorization request URL shared by all providers.
/// Providers that require a nonce (e.g. Telegram) pass it explicitly.
pub(crate) fn build_authorization_url(
  base: &Url,
  client_id: &str,
  redirect_uri: &str,
  scope: &str,
  state: &str,
  verifier: &str,
  nonce: Option<&str>,
) -> Url {
  let mut url = base.clone();
  {
    let mut pairs = url.query_pairs_mut();
    pairs
      .append_pair("response_type", "code")
      .append_pair("client_id", client_id)
      .append_pair("redirect_uri", redirect_uri)
      .append_pair("scope", scope)
      .append_pair("state", state)
      .append_pair("code_challenge", &pkce_challenge(verifier))
      .append_pair("code_challenge_method", "S256");

    if let Some(nonce) = nonce {
      pairs.append_pair("nonce", nonce);
    }
  }

  url
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProviderErrorCategory {
  Rejected,
  Configuration,
  Unavailable,
}

impl ProviderErrorCategory {
  pub(crate) const fn rath_error(self) -> RathError {
    match self {
      Self::Rejected => RathError::ProviderRejected,
      Self::Configuration => RathError::InvalidConfig(ConfigError::ClientRejected),
      Self::Unavailable => RathError::ProviderUnavailable,
    }
  }
}

#[derive(Debug, Deserialize)]
pub(crate) struct OAuthErrorResponse {
  pub(crate) error: String,
}

pub(crate) fn classify_oauth_error(error: &str) -> Option<ProviderErrorCategory> {
  match error {
    "invalid_client"
    | "invalid_request"
    | "unauthorized_client"
    | "invalid_scope"
    | "unsupported_grant_type"
    | "incorrect_client_credentials"
    | "redirect_uri_mismatch" => Some(ProviderErrorCategory::Configuration),

    "server_error" | "temporarily_unavailable" => Some(ProviderErrorCategory::Unavailable),

    "invalid_grant" | "bad_verification_code" | "access_denied" | "unverified_user_email" => {
      Some(ProviderErrorCategory::Rejected)
    }

    _ => None,
  }
}

pub(crate) fn decode_oauth_200_error(kind: ProviderKind, encoded: &[u8]) -> Option<RathError> {
  let oauth_error = serde_json::from_slice::<OAuthErrorResponse>(encoded).ok()?;
  let category = classify_oauth_error(&oauth_error.error);
  warn!(
    provider = kind.as_str(),
    oauth_error = %oauth_error.error,
    category = ?category,
    "Provider token endpoint returned an OAuth error in HTTP 200 response"
  );
  Some(category.map_or(
    RathError::InvalidProviderResponse,
    ProviderErrorCategory::rath_error,
  ))
}

pub(crate) async fn fetch_user_info_json(
  kind: ProviderKind,
  request: RequestBuilder,
) -> Result<serde_json::Value, RathError> {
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
  if !status.is_success() {
    warn!(provider = provider_name, %status, "Provider user info endpoint returned an error");
    return Err(
      if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
        RathError::ProviderUnavailable
      } else if status == StatusCode::UNAUTHORIZED {
        RathError::ProviderRejected
      } else {
        RathError::InvalidProviderResponse
      },
    );
  }

  let body = read_response_body(response, USER_INFO_RESPONSE_MAX_BYTES)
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

  serde_json::from_slice(&body).map_err(|error| {
    warn!(
      category = ?error.classify(),
      provider = provider_name,
      "Provider user info response could not be decoded"
    );
    RathError::InvalidProviderResponse
  })
}

pub(crate) fn json_non_empty_trimmed_str(value: &serde_json::Value, field: &str) -> Option<String> {
  value
    .get(field)
    .and_then(serde_json::Value::as_str)
    .map(str::trim)
    .filter(|text| !text.is_empty())
    .map(ToOwned::to_owned)
}

pub(crate) fn provider_error_category(status: StatusCode, encoded: &[u8]) -> ProviderErrorCategory {
  if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
    return ProviderErrorCategory::Unavailable;
  }

  let error = serde_json::from_slice::<OAuthErrorResponse>(encoded)
    .ok()
    .map(|response| response.error);

  if let Some(category) = error.as_deref().and_then(classify_oauth_error) {
    return category;
  }

  if status.is_client_error() {
    ProviderErrorCategory::Rejected
  } else {
    ProviderErrorCategory::Unavailable
  }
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
) -> Result<Vec<u8>, ResponseBodyError> {
  let content_length = response.content_length();

  if content_length.is_some_and(|length| length > max_bytes as u64) {
    return Err(ResponseBodyError::TooLarge);
  }

  let capacity = content_length
    .and_then(|length| usize::try_from(length).ok())
    .unwrap_or_default()
    .min(max_bytes);
  let mut body = Vec::with_capacity(capacity);

  while let Some(chunk) = response
    .chunk()
    .await
    .map_err(ResponseBodyError::ReadFailed)?
  {
    append_response_chunk(&mut body, &chunk, max_bytes)?;
  }

  Ok(body)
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

#[cfg(test)]
mod tests {
  use reqwest::StatusCode;
  use secrecy::{ExposeSecret as _, SecretString};
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
  };

  use super::{
    ProviderErrorCategory, ResponseBodyError, USER_INFO_RESPONSE_MAX_BYTES, append_response_chunk,
    parse_endpoint, parse_proxy_url, provider_error_category, read_response_body,
    validate_client_id, validate_secret,
  };
  use crate::error::{ConfigError, RathError};

  async fn read_request(socket: &mut tokio::net::TcpStream) {
    let mut buffer = [0_u8; 4096];
    let mut received = Vec::new();
    loop {
      let read = socket
        .read(&mut buffer)
        .await
        .expect("loopback HTTP request should be readable");
      if read == 0 {
        break;
      }
      received.extend_from_slice(&buffer[..read]);
      if received.windows(4).any(|window| window == b"\r\n\r\n") {
        break;
      }
    }
  }

  #[test]
  fn endpoint_and_credential_validators_reject_unsafe_inputs() {
    assert!(matches!(
      parse_endpoint(Some("not a url"), "https://fallback.example/"),
      Err(RathError::InvalidConfig(ConfigError::InvalidUrl(_)))
    ));
    for bad_endpoint in [
      "http://provider.example/token",
      "https://provider.example/token?extra=1",
      "https://provider.example/token#frag",
      "https://user:pass@provider.example/token",
      "https://user@provider.example/token",
      "https://:pass@provider.example/token",
    ] {
      assert!(
        matches!(
          parse_endpoint(Some(bad_endpoint), "https://fallback.example/"),
          Err(RathError::InvalidConfig(
            ConfigError::InsecureProviderEndpoint
          ))
        ),
        "{bad_endpoint}"
      );
    }
    for good_endpoint in [
      "https://provider.example/token",
      "http://localhost:8080/token",
      "http://127.0.0.1:8080/token",
      "http://[::1]:8080/token",
    ] {
      assert!(parse_endpoint(Some(good_endpoint), "https://fallback.example/").is_ok());
    }

    assert_eq!(
      validate_client_id(" telegram-client ")
        .expect("client ID is valid")
        .as_ref(),
      "telegram-client"
    );
    assert_eq!(
      validate_secret(&SecretString::from(" telegram-secret ".to_owned()))
        .expect("client secret is valid")
        .expose_secret(),
      "telegram-secret"
    );
    assert!(matches!(
      validate_client_id("CHANGEME_ID"),
      Err(RathError::InvalidConfig(ConfigError::MissingCredentials))
    ));
    assert!(matches!(
      validate_secret(&SecretString::from("   ".to_owned())),
      Err(RathError::InvalidConfig(ConfigError::MissingCredentials))
    ));
    assert!(matches!(
      validate_secret(&SecretString::from("CHANGEME".to_owned())),
      Err(RathError::InvalidConfig(ConfigError::MissingCredentials))
    ));
  }

  #[test]
  fn proxy_url_validates_scheme_host_and_structure() {
    for valid in [
      "http://127.0.0.1:8080",
      "https://user:pass@proxy.example:8443",
      "socks5://user:pass@198.51.100.10:1080",
      " socks5h://198.51.100.10:1080/ ",
    ] {
      let parsed = parse_proxy_url(&SecretString::from(valid.to_owned()))
        .expect("supported proxy URL should parse");
      assert_ne!(parsed.as_str(), "");
    }

    for invalid in [
      "",
      "   ",
      "CHANGEME",
      "http://CHANGEME:8080",
      "http://CHANGEME:secret@127.0.0.1:8080",
      "http://user:CHANGEME@127.0.0.1:8080",
      "http://user:CHANGEME_PASS@127.0.0.1:8080",
      "ftp://127.0.0.1:21",
      "not a url",
      "http://127.0.0.1:8080/path",
      "http://127.0.0.1:8080?x=1",
      "http://127.0.0.1:8080#frag",
      "mailto:user@example.com",
    ] {
      let error = parse_proxy_url(&SecretString::from(invalid.to_owned()))
        .expect_err("invalid proxy URL must be rejected");
      assert!(
        matches!(
          error,
          RathError::InvalidConfig(ConfigError::InvalidProxyUrl)
        ),
        "{invalid}: {error}"
      );
    }
  }

  #[test]
  fn token_endpoint_errors_keep_a_safe_operational_class() {
    assert_eq!(
      provider_error_category(StatusCode::BAD_REQUEST, br#"{"error":"invalid_grant"}"#),
      ProviderErrorCategory::Rejected
    );
    assert_eq!(
      provider_error_category(StatusCode::UNAUTHORIZED, br#"{"error":"invalid_client"}"#),
      ProviderErrorCategory::Configuration
    );
    assert_eq!(
      provider_error_category(StatusCode::TOO_MANY_REQUESTS, b"not-json"),
      ProviderErrorCategory::Unavailable
    );
    assert_eq!(
      provider_error_category(StatusCode::MOVED_PERMANENTLY, b"{}"),
      ProviderErrorCategory::Unavailable
    );
  }

  #[test]
  fn response_body_limit_is_enforced_while_streaming() {
    let mut body = Vec::new();
    append_response_chunk(&mut body, b"1234", 5).expect("body remains under the limit");
    append_response_chunk(&mut body, b"5", 5).expect("body reaches exact limit");
    let error = append_response_chunk(&mut body, b"6", 5).expect_err("body exceeds the limit");
    assert!(matches!(error, ResponseBodyError::TooLarge));
    assert_eq!(body, b"12345");
  }

  #[tokio::test]
  async fn read_response_body_accepts_exact_limit_and_rejects_one_byte_over() {
    let exact_body = "x".repeat(USER_INFO_RESPONSE_MAX_BYTES);
    let over_body = "x".repeat(USER_INFO_RESPONSE_MAX_BYTES + 1);
    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");

    tokio::spawn(async move {
      for payload in [exact_body, over_body] {
        let Ok((mut socket, _)) = listener.accept().await else {
          break;
        };
        read_request(&mut socket).await;
        let reply = format!(
          "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
          payload.len()
        );
        let _ = socket.write_all(reply.as_bytes()).await;
      }
    });

    let client = reqwest::Client::new();
    let ok_resp = client
      .get(format!("http://{addr}/exact"))
      .send()
      .await
      .expect("exact response");
    assert_eq!(
      read_response_body(ok_resp, USER_INFO_RESPONSE_MAX_BYTES)
        .await
        .expect("exact max bytes succeeds")
        .len(),
      USER_INFO_RESPONSE_MAX_BYTES
    );

    let over_resp = client
      .get(format!("http://{addr}/over"))
      .send()
      .await
      .expect("over response");
    assert!(matches!(
      read_response_body(over_resp, USER_INFO_RESPONSE_MAX_BYTES).await,
      Err(ResponseBodyError::TooLarge)
    ));
  }

  #[tokio::test]
  async fn response_body_and_transport_timeouts_classify_as_unavailable() {
    use std::{sync::Arc, time::Duration};

    use tokio::sync::Notify;

    use super::{exchange_token, fetch_user_info_json};
    use crate::types::ProviderKind;

    assert_eq!(ResponseBodyError::TooLarge.category(), "too_large");
    assert!(!ResponseBodyError::TooLarge.is_timeout());
    assert_eq!(
      ResponseBodyError::TooLarge.rath_error(),
      RathError::InvalidProviderResponse
    );

    let done = Arc::new(Notify::new());

    let stalled_headers = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind stalled-headers listener");
    let stalled_headers_addr = stalled_headers.local_addr().expect("listener addr");
    let headers_server = tokio::spawn({
      let done = Arc::clone(&done);
      async move {
        for _ in 0..2 {
          if let Ok((mut socket, _)) = stalled_headers.accept().await {
            let done = Arc::clone(&done);
            tokio::spawn(async move {
              read_request(&mut socket).await;
              done.notified().await;
            });
          }
        }
      }
    });

    let stalled_body = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind stalled-body listener");
    let stalled_body_addr = stalled_body.local_addr().expect("listener addr");
    let body_server = tokio::spawn({
      let done = Arc::clone(&done);
      async move {
        if let Ok((mut socket, _)) = stalled_body.accept().await {
          read_request(&mut socket).await;
          let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nhello")
            .await;
          done.notified().await;
        }
      }
    });

    let client = reqwest::Client::builder()
      .timeout(Duration::from_millis(50))
      .build()
      .expect("short-timeout client builds");

    assert_eq!(
      exchange_token(
        ProviderKind::Github,
        client.post(format!("http://{stalled_headers_addr}/token")),
      )
      .await,
      Err(RathError::ProviderUnavailable)
    );
    assert_eq!(
      fetch_user_info_json(
        ProviderKind::Github,
        client.get(format!("http://{stalled_headers_addr}/user")),
      )
      .await,
      Err(RathError::ProviderUnavailable)
    );

    let slow_body_client = reqwest::Client::builder()
      .read_timeout(Duration::from_millis(50))
      .build()
      .expect("short-read-timeout client builds");
    let resp = slow_body_client
      .get(format!("http://{stalled_body_addr}/slow-body"))
      .send()
      .await
      .expect("headers arrive immediately");
    let err = read_response_body(resp, 1024)
      .await
      .expect_err("stalled body must time out");
    assert_eq!(err.category(), "read_failed");
    assert!(err.is_timeout());
    assert_eq!(err.rath_error(), RathError::ProviderUnavailable);

    done.notify_waiters();
    headers_server.await.expect("headers server finishes");
    body_server.await.expect("body server finishes");
  }
}
