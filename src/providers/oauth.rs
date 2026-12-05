use reqwest::Client;
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde_json::Value as JsonValue;
use tracing::warn;
use url::Url;

use crate::{
  config::{GithubConfig, YandexConfig},
  error::RathError,
  http::{
    build_authorization_url, decode_oauth_200_error, exchange_token, fetch_user_info_json,
    json_non_empty_trimmed_str, parse_endpoint, validate_client_id, validate_secret,
  },
  types::{ProviderKind, VerifiedIdentity},
};

const YANDEX_AUTHORIZATION_URL: &str = "https://oauth.yandex.com/authorize";
const YANDEX_TOKEN_URL: &str = "https://oauth.yandex.com/token";
const YANDEX_USER_INFO_URL: &str = "https://login.yandex.ru/info";
const GITHUB_AUTHORIZATION_URL: &str = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
const GITHUB_USER_INFO_URL: &str = "https://api.github.com/user";
const DEFAULT_USER_AGENT: &str = "rath";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OAuthKind {
  Yandex,
  Github,
}

impl OAuthKind {
  const fn provider_kind(self) -> ProviderKind {
    match self {
      Self::Yandex => ProviderKind::Yandex,
      Self::Github => ProviderKind::Github,
    }
  }

  const fn scopes(self) -> &'static str {
    match self {
      Self::Yandex => "login:info login:avatar",
      Self::Github => "read:user",
    }
  }

  const fn defaults(self) -> (&'static str, &'static str, &'static str) {
    match self {
      Self::Yandex => (
        YANDEX_AUTHORIZATION_URL,
        YANDEX_TOKEN_URL,
        YANDEX_USER_INFO_URL,
      ),
      Self::Github => (
        GITHUB_AUTHORIZATION_URL,
        GITHUB_TOKEN_URL,
        GITHUB_USER_INFO_URL,
      ),
    }
  }
}

pub(crate) struct OAuthProvider {
  client: Client,
  kind: OAuthKind,
  client_id: Box<str>,
  client_secret: SecretString,
  authorization_url: Url,
  token_url: Url,
  user_info_url: Url,
  user_agent: Box<str>,
}

#[derive(Clone, Copy)]
struct OAuthEndpoints<'a> {
  authorization: Option<&'a str>,
  token: Option<&'a str>,
  user_info: Option<&'a str>,
}

impl OAuthProvider {
  pub(crate) fn from_yandex(client: Client, config: &YandexConfig) -> Result<Self, RathError> {
    Self::build(
      client,
      OAuthKind::Yandex,
      &config.client_id,
      &config.client_secret,
      OAuthEndpoints {
        authorization: config.authorization_url.as_deref(),
        token: config.token_url.as_deref(),
        user_info: config.user_info_url.as_deref(),
      },
      None,
    )
  }

  pub(crate) fn from_github(client: Client, config: &GithubConfig) -> Result<Self, RathError> {
    Self::build(
      client,
      OAuthKind::Github,
      &config.client_id,
      &config.client_secret,
      OAuthEndpoints {
        authorization: config.authorization_url.as_deref(),
        token: config.token_url.as_deref(),
        user_info: config.user_info_url.as_deref(),
      },
      config.user_agent.as_deref(),
    )
  }

  fn build(
    client: Client,
    kind: OAuthKind,
    client_id: &str,
    client_secret: &SecretString,
    endpoints: OAuthEndpoints<'_>,
    user_agent: Option<&str>,
  ) -> Result<Self, RathError> {
    let defaults = kind.defaults();
    let user_agent = user_agent
      .map(str::trim)
      .filter(|value| !value.is_empty())
      .unwrap_or(DEFAULT_USER_AGENT)
      .to_owned()
      .into_boxed_str();

    Ok(Self {
      client,
      kind,
      client_id: validate_client_id(client_id)?,
      client_secret: validate_secret(client_secret)?,
      authorization_url: parse_endpoint(endpoints.authorization, defaults.0)?,
      token_url: parse_endpoint(endpoints.token, defaults.1)?,
      user_info_url: parse_endpoint(endpoints.user_info, defaults.2)?,
      user_agent,
    })
  }

  pub(crate) fn authorization_url(&self, redirect_uri: &str, state: &str, verifier: &str) -> Url {
    build_authorization_url(
      &self.authorization_url,
      &self.client_id,
      redirect_uri,
      self.kind.scopes(),
      state,
      verifier,
      None,
    )
  }

  pub(crate) async fn authenticate(
    &self,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
  ) -> Result<VerifiedIdentity, RathError> {
    let form = [
      ("grant_type", "authorization_code"),
      ("code", code),
      ("client_id", self.client_id.as_ref()),
      ("client_secret", self.client_secret.expose_secret()),
      ("redirect_uri", redirect_uri),
      ("code_verifier", verifier),
    ];

    let body = exchange_token(
      self.kind.provider_kind(),
      self
        .client
        .post(self.token_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&form),
    )
    .await?;

    let token = decode_token_response(self.kind, &body)?;
    self.load_identity(&token.access_token).await
  }

  async fn load_identity(&self, access_token: &str) -> Result<VerifiedIdentity, RathError> {
    let request = match self.kind {
      OAuthKind::Yandex => self.client.get(self.user_info_url.clone()).header(
        reqwest::header::AUTHORIZATION,
        format!("OAuth {access_token}"),
      ),
      OAuthKind::Github => self
        .client
        .get(self.user_info_url.clone())
        .bearer_auth(access_token)
        .header(reqwest::header::USER_AGENT, self.user_agent.as_ref()),
    };

    let profile = fetch_user_info_json(
      self.kind.provider_kind(),
      request.header(reqwest::header::ACCEPT, "application/json"),
    )
    .await?;

    identity_from_profile(self.kind, &profile)
  }
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
  access_token: String,
}

fn decode_token_response(kind: OAuthKind, encoded: &[u8]) -> Result<OAuthTokenResponse, RathError> {
  if let Some(error) = decode_oauth_200_error(kind.provider_kind(), encoded) {
    return Err(error);
  }

  let token: OAuthTokenResponse = serde_json::from_slice(encoded).map_err(|error| {
    warn!(category = ?error.classify(), "Provider token response could not be decoded");
    RathError::InvalidProviderResponse
  })?;

  if token.access_token.trim().is_empty() || token.access_token.chars().any(char::is_control) {
    return Err(RathError::InvalidProviderResponse);
  }

  Ok(token)
}

fn identity_from_profile(
  kind: OAuthKind,
  profile: &JsonValue,
) -> Result<VerifiedIdentity, RathError> {
  let subject = profile
    .get("id")
    .and_then(|value| {
      value
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| value.as_u64().map(|id| id.to_string()))
    })
    .ok_or(RathError::InvalidIdentity)?;

  let (display_name, username, avatar_url) = match kind {
    OAuthKind::Github => {
      let username = json_non_empty_trimmed_str(profile, "login");
      (
        json_non_empty_trimmed_str(profile, "name").or_else(|| username.clone()),
        username,
        json_non_empty_trimmed_str(profile, "avatar_url"),
      )
    }

    OAuthKind::Yandex => {
      let username = json_non_empty_trimmed_str(profile, "login");
      let is_avatar_empty = profile
        .get("is_avatar_empty")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
      let avatar = (!is_avatar_empty)
        .then(|| json_non_empty_trimmed_str(profile, "default_avatar_id"))
        .flatten()
        .filter(|id| is_valid_yandex_avatar_id(id))
        .map(|id| format!("https://avatars.yandex.net/get-yapic/{id}/islands-200"));
      (
        json_non_empty_trimmed_str(profile, "display_name")
          .or_else(|| json_non_empty_trimmed_str(profile, "real_name"))
          .or_else(|| username.clone()),
        username,
        avatar,
      )
    }
  };

  Ok(VerifiedIdentity {
    provider: kind.provider_kind(),
    subject,
    display_name: display_name.unwrap_or_else(|| provider_display_name(kind).into()),
    avatar_url,
    username,
  })
}

fn is_valid_yandex_avatar_id(id: &str) -> bool {
  !id.is_empty()
    && id != "0/0-0"
    && !id.contains("..")
    && !id.starts_with('/')
    && !id.ends_with('/')
    && id
      .bytes()
      .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b'-'))
}

const fn provider_display_name(kind: OAuthKind) -> &'static str {
  match kind {
    OAuthKind::Yandex => "Yandex",
    OAuthKind::Github => "GitHub",
  }
}

#[cfg(test)]
mod tests {
  use std::{collections::HashMap, net::SocketAddr};

  use reqwest::Client;
  use serde_json::json;
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
  };

  use super::{OAuthKind, OAuthProvider, decode_token_response, identity_from_profile};
  use crate::{
    config::{GithubConfig, YandexConfig},
    error::{ConfigError, RathError},
    types::ProviderKind,
  };

  async fn spawn_http_sequence(responses: Vec<(&'static str, String)>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");

    tokio::spawn(async move {
      for (status_line, body) in responses {
        let Ok((mut socket, _)) = listener.accept().await else {
          break;
        };
        let mut buf = [0_u8; 4096];
        while let Ok(read) = socket.read(&mut buf).await {
          if read == 0 || buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
          }
        }
        let reply = format!(
          "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
          body.len()
        );
        let _ = socket.write_all(reply.as_bytes()).await;
      }
    });

    addr
  }

  #[test]
  fn github_identity_uses_the_stable_numeric_subject() {
    let identity = identity_from_profile(
      OAuthKind::Github,
      &json!({
        "id": 42,
        "login": "octocat",
        "name": "The Octocat",
        "avatar_url": "https://avatars.example/octocat"
      }),
    )
    .expect("valid GitHub identity");

    assert_eq!(identity.provider, ProviderKind::Github);
    assert_eq!(identity.subject, "42");
    assert_eq!(identity.display_name, "The Octocat");
    assert_eq!(identity.username.as_deref(), Some("octocat"));
  }

  #[test]
  fn authorization_urls_include_pkce_s256_and_expected_scopes() {
    let yandex = OAuthProvider::from_yandex(
      Client::new(),
      &YandexConfig::new("yandex-client", "yandex-secret"),
    )
    .expect("valid Yandex provider");
    let yandex_url = yandex.authorization_url(
      "https://app.example/api/v1/auth/yandex/callback",
      "state-y",
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    );
    let yandex_query = yandex_url.query_pairs().collect::<HashMap<_, _>>();
    assert_eq!(
      yandex_query.get("response_type").map(AsRef::as_ref),
      Some("code")
    );
    assert_eq!(
      yandex_query.get("client_id").map(AsRef::as_ref),
      Some("yandex-client")
    );
    assert_eq!(
      yandex_query.get("scope").map(AsRef::as_ref),
      Some("login:info login:avatar")
    );
    assert_eq!(
      yandex_query.get("code_challenge_method").map(AsRef::as_ref),
      Some("S256")
    );
    assert_eq!(
      yandex_query.get("state").map(AsRef::as_ref),
      Some("state-y")
    );

    let github = OAuthProvider::from_github(
      Client::new(),
      &GithubConfig::new("github-client", "github-secret"),
    )
    .expect("valid GitHub provider");
    let github_url = github.authorization_url(
      "https://app.example/api/v1/auth/github/callback",
      "state-g",
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    );
    let github_query = github_url.query_pairs().collect::<HashMap<_, _>>();
    assert_eq!(
      github_query.get("scope").map(AsRef::as_ref),
      Some("read:user")
    );
    assert_eq!(
      github_query.get("code_challenge_method").map(AsRef::as_ref),
      Some("S256")
    );
  }

  #[test]
  fn decode_token_response_maps_github_http_200_oauth_errors() {
    for (body, expected) in [
      (
        br#"{"error":"bad_verification_code"}"#.as_slice(),
        RathError::ProviderRejected,
      ),
      (
        br#"{"error":"access_denied"}"#.as_slice(),
        RathError::ProviderRejected,
      ),
      (
        br#"{"error":"unverified_user_email"}"#.as_slice(),
        RathError::ProviderRejected,
      ),
      (
        br#"{"error":"incorrect_client_credentials"}"#.as_slice(),
        RathError::InvalidConfig(ConfigError::ClientRejected),
      ),
      (
        br#"{"error":"redirect_uri_mismatch"}"#.as_slice(),
        RathError::InvalidConfig(ConfigError::ClientRejected),
      ),
      (
        br#"{"error":"temporarily_unavailable"}"#.as_slice(),
        RathError::ProviderUnavailable,
      ),
      (
        br#"{"error":"unexpected_vendor_error"}"#.as_slice(),
        RathError::InvalidProviderResponse,
      ),
      (
        br#"{"access_token":""}"#.as_slice(),
        RathError::InvalidProviderResponse,
      ),
      (
        br#"{"access_token":"   \t "}"#.as_slice(),
        RathError::InvalidProviderResponse,
      ),
      (
        br#"{"access_token":"tok\r\nbad"}"#.as_slice(),
        RathError::InvalidProviderResponse,
      ),
    ] {
      assert_eq!(
        decode_token_response(OAuthKind::Github, body).err(),
        Some(expected)
      );
    }
  }

  #[test]
  fn yandex_identity_handles_avatar_empty_fallbacks_and_whitespace_id() {
    let empty_avatar = identity_from_profile(
      OAuthKind::Yandex,
      &json!({
        "id": " 1001 ",
        "login": "ya_user",
        "real_name": "Real Name",
        "default_avatar_id": "abc/123",
        "is_avatar_empty": true
      }),
    )
    .expect("valid Yandex profile");
    assert_eq!(empty_avatar.provider, ProviderKind::Yandex);
    assert_eq!(empty_avatar.subject, "1001");
    assert_eq!(empty_avatar.display_name, "Real Name");
    assert_eq!(empty_avatar.avatar_url, None);

    let default_placeholder_avatar = identity_from_profile(
      OAuthKind::Yandex,
      &json!({
        "id": "1004",
        "default_avatar_id": "0/0-0"
      }),
    )
    .expect("placeholder avatar without is_avatar_empty flag");
    assert_eq!(default_placeholder_avatar.avatar_url, None);

    let with_avatar = identity_from_profile(
      OAuthKind::Yandex,
      &json!({
        "id": "1002",
        "display_name": "Display Name",
        "real_name": "Real Name",
        "default_avatar_id": "abc/123_45-6",
        "is_avatar_empty": false
      }),
    )
    .expect("valid Yandex profile with avatar");
    assert_eq!(with_avatar.display_name, "Display Name");
    assert_eq!(
      with_avatar.avatar_url.as_deref(),
      Some("https://avatars.yandex.net/get-yapic/abc/123_45-6/islands-200")
    );

    for bad_avatar_id in [
      "../evil",
      "abc/../evil",
      "/leading",
      "trailing/",
      "abc?query=1",
      "abc#frag",
      "abc\\def",
      "abc space",
    ] {
      let profile = identity_from_profile(
        OAuthKind::Yandex,
        &json!({
          "id": "1005",
          "default_avatar_id": bad_avatar_id,
          "is_avatar_empty": false
        }),
      )
      .expect("malformed avatar id drops only avatar_url");
      assert_eq!(profile.avatar_url, None, "{bad_avatar_id}");
    }

    let fallback_name = identity_from_profile(
      OAuthKind::Yandex,
      &json!({ "id": "1003", "display_name": "   " }),
    )
    .expect("fallback display name");
    assert_eq!(fallback_name.display_name, "Yandex");

    for bad in [
      json!({ "id": "   ", "login": "ya_user" }),
      json!({ "id": "", "login": "ya_user" }),
      json!({ "login": "ya_user" }),
    ] {
      assert_eq!(
        identity_from_profile(OAuthKind::Yandex, &bad),
        Err(RathError::InvalidIdentity)
      );
    }
  }

  #[tokio::test]
  async fn authenticate_maps_github_200_error_and_user_info_http_failures() {
    let addr = spawn_http_sequence(vec![
      ("200 OK", r#"{"error":"bad_verification_code"}"#.to_owned()),
      ("200 OK", r#"{"access_token":"tok-1"}"#.to_owned()),
      ("401 Unauthorized", r#"{"message":"bad creds"}"#.to_owned()),
      ("200 OK", r#"{"access_token":"tok-2"}"#.to_owned()),
      ("400 Bad Request", r#"{"message":"bad"}"#.to_owned()),
      ("200 OK", r#"{"access_token":"tok-3"}"#.to_owned()),
      ("429 Too Many Requests", "slow down".to_owned()),
      ("200 OK", r#"{"access_token":"tok-4"}"#.to_owned()),
      ("503 Service Unavailable", "down".to_owned()),
      ("200 OK", r#"{"access_token":"tok-5"}"#.to_owned()),
      ("200 OK", "x".repeat(129 * 1024)),
    ])
    .await;

    let provider = OAuthProvider::from_github(
      Client::new(),
      &GithubConfig::new("gh-client", "gh-secret")
        .with_token_url(format!("http://{addr}/token"))
        .with_user_info_url(format!("http://{addr}/user"))
        .with_user_agent("custom-agent"),
    )
    .expect("loopback GitHub provider");

    assert_eq!(
      provider
        .authenticate("https://app.example/cb", "code", "verifier")
        .await,
      Err(RathError::ProviderRejected)
    );
    assert_eq!(
      provider
        .authenticate("https://app.example/cb", "code", "verifier")
        .await,
      Err(RathError::ProviderRejected)
    );
    assert_eq!(
      provider
        .authenticate("https://app.example/cb", "code", "verifier")
        .await,
      Err(RathError::InvalidProviderResponse)
    );
    assert_eq!(
      provider
        .authenticate("https://app.example/cb", "code", "verifier")
        .await,
      Err(RathError::ProviderUnavailable)
    );
    assert_eq!(
      provider
        .authenticate("https://app.example/cb", "code", "verifier")
        .await,
      Err(RathError::ProviderUnavailable)
    );
    assert_eq!(
      provider
        .authenticate("https://app.example/cb", "code", "verifier")
        .await,
      Err(RathError::InvalidProviderResponse)
    );
  }
}
