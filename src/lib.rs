//! **rath** — async OAuth 2.0 and OIDC login client for Rust (`Rust + OAuth`).
//!
//! `rath` implements provider authorization URL generation (with RFC 7636 PKCE `S256`),
//! hardened server-to-server token exchange, OIDC ID-token verification with single-flight
//! JWKS caching, and normalized identity extraction for Telegram, Yandex ID, VK ID
//! (including OK.ru and Mail.ru), and GitHub.
//!
//! Applications keep full control over session persistence, state/PKCE/nonce storage,
//! cookies, and user models; `rath` owns only the external OAuth / OIDC protocol layer.
//!
//! # Quick start
//!
//! ```
//! use rath::{
//!   AuthorizationRequest, AuthorizationStart, GithubConfig, PkcePair, ProviderKind, Rath,
//!   random_token,
//! };
//!
//! let auth = Rath::builder()
//!   .github(GithubConfig::new("client-id", "client-secret"))
//!   .build()?;
//!
//! assert!(auth.is_enabled(ProviderKind::Github));
//!
//! let pkce = PkcePair::generate();
//! let state = random_token();
//! let nonce = random_token();
//!
//! let redirect = auth.authorization_url(AuthorizationRequest {
//!   start: AuthorizationStart::Github,
//!   redirect_uri: "https://app.example/auth/github/callback",
//!   state: &state,
//!   pkce_verifier: pkce.verifier(),
//!   nonce: &nonce,
//! })?;
//!
//! assert_eq!(redirect.scheme(), "https");
//! # Ok::<(), rath::RathError>(())
//! ```
//!
//! After the upstream provider redirects back to your `redirect_uri` with `code` and
//! `state`, verify `state` against your stored flow and exchange the callback:
//!
//! ```no_run
//! use rath::{CallbackCode, ExchangeRequest, GithubConfig, Rath};
//!
//! # async fn handle_callback(code: String, state: &str, verifier: &str, nonce: &str) -> Result<(), rath::RathError> {
//! let auth = Rath::builder()
//!   .github(GithubConfig::new("client-id", "client-secret"))
//!   .build()?;
//!
//! let callback = CallbackCode::Github { code };
//! let identity = auth
//!   .exchange(ExchangeRequest {
//!     callback: &callback,
//!     redirect_uri: "https://app.example/auth/github/callback",
//!     state,
//!     pkce_verifier: verifier,
//!     nonce,
//!   })
//!   .await?;
//!
//! println!("{}: {}", identity.provider, identity.subject);
//! # Ok(())
//! # }
//! ```

//! # Multi-provider setup
//!
//! Register any combination of providers via [`Rath::builder`] or [`Rath::from_configs`].
//! Each provider validates its credentials, endpoint URLs, and optional proxy once at build time:
//!
//! ```
//! use rath::{
//!   AuthorizationRequest, AuthorizationStart, GithubConfig, PkcePair, ProviderKind, Rath,
//!   TelegramConfig, VkIdConfig, VkIdService, YandexConfig, random_token,
//! };
//!
//! let auth = Rath::builder()
//!   .telegram(TelegramConfig::new("tg-client-id", "tg-client-secret"))
//!   .yandex(YandexConfig::new("yandex-client-id", "yandex-client-secret"))
//!   .vkid(VkIdConfig::new("vkid-app-id"))
//!   .github(GithubConfig::new("gh-client-id", "gh-client-secret").with_user_agent("my-app"))
//!   .build()?;
//!
//! assert_eq!(
//!   auth.enabled_providers(),
//!   vec![
//!     ProviderKind::Telegram,
//!     ProviderKind::Yandex,
//!     ProviderKind::VkId,
//!     ProviderKind::Github,
//!   ]
//! );
//!
//! let pkce = PkcePair::generate();
//! let state = random_token();
//! let nonce = random_token();
//!
//! let ok_ru_redirect = auth.authorization_url(AuthorizationRequest {
//!   start: AuthorizationStart::VkId {
//!     service: VkIdService::OkRu,
//!   },
//!   redirect_uri: "https://app.example/auth/vkid/callback",
//!   state: &state,
//!   pkce_verifier: pkce.verifier(),
//!   nonce: &nonce,
//! })?;
//!
//! assert_eq!(ok_ru_redirect.scheme(), "https");
//! # Ok::<(), rath::RathError>(())
//! ```

pub mod config;
pub mod error;
mod http;
pub mod jwks;
pub mod pkce;
mod providers;
pub mod types;

use std::{collections::HashMap, fmt};

use url::Url;

use crate::providers::Provider;
pub use crate::{
  config::{GithubConfig, ProviderConfig, TelegramConfig, VkIdConfig, YandexConfig},
  error::{ConfigError, RathError},
  jwks::{
    HttpJwksFetcher, JwksFetch, JwksFetchError, JwksFetcher, JwksResolver, MonotonicClock,
    SystemMonotonicClock,
  },
  pkce::{PkcePair, pkce_challenge, random_token},
  types::{
    AuthorizationRequest, AuthorizationStart, CallbackCode, ExchangeRequest, ProviderKind,
    UnknownProvider, UnknownVkIdService, VerifiedIdentity, VkIdService,
  },
};

/// Configured multi-provider OAuth 2.0 / OIDC client.
///
/// Construct with [`Rath::builder`] or [`Rath::from_configs`]. Each provider's credentials,
/// endpoint URLs, and optional proxy are validated once at build time.
pub struct Rath {
  providers: HashMap<ProviderKind, Provider>,
}

impl fmt::Debug for Rath {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("Rath")
      .field("enabled_providers", &self.enabled_providers())
      .finish()
  }
}

/// Fluent builder for [`Rath`].
#[derive(Default)]
pub struct RathBuilder {
  configs: Vec<ProviderConfig>,
}

impl RathBuilder {
  /// Starts an empty builder; register at least one provider before calling [`Self::build`].
  #[must_use]
  pub fn new() -> Self {
    Self::default()
  }

  /// Registers any [`ProviderConfig`] (or typed config struct implementing `Into<ProviderConfig>`).
  #[must_use]
  pub fn provider(mut self, config: impl Into<ProviderConfig>) -> Self {
    self.configs.push(config.into());
    self
  }

  /// Registers Telegram Login OIDC.
  #[must_use]
  pub fn telegram(self, config: TelegramConfig) -> Self {
    self.provider(config)
  }

  /// Registers Yandex ID OAuth 2.0.
  #[must_use]
  pub fn yandex(self, config: YandexConfig) -> Self {
    self.provider(config)
  }

  /// Registers VK ID (and OK.ru / Mail.ru sub-providers) PKCE OAuth 2.1.
  #[must_use]
  pub fn vkid(self, config: VkIdConfig) -> Self {
    self.provider(config)
  }

  /// Registers GitHub OAuth 2.0.
  #[must_use]
  pub fn github(self, config: GithubConfig) -> Self {
    self.provider(config)
  }

  /// Validates every configured provider and builds a [`Rath`] client.
  ///
  /// # Errors
  /// Returns [`RathError::InvalidConfig`] when no providers are registered, a provider is
  /// duplicated, credentials are blank or placeholder values, endpoints are unsafe or
  /// malformed, or the HTTP client cannot be constructed.
  pub fn build(self) -> Result<Rath, RathError> {
    Rath::from_configs(self.configs)
  }
}

impl Rath {
  /// Returns a fluent [`RathBuilder`] for registering providers.
  #[must_use]
  pub fn builder() -> RathBuilder {
    RathBuilder::new()
  }

  /// Builds a [`Rath`] client from an iterator of [`ProviderConfig`] values.
  ///
  /// # Errors
  /// Returns [`RathError::InvalidConfig`] for empty or duplicate provider lists, missing or
  /// placeholder credentials, invalid/insecure endpoint or proxy URLs, or HTTP client errors.
  pub fn from_configs(
    configs: impl IntoIterator<Item = ProviderConfig>,
  ) -> Result<Self, RathError> {
    let configs: Vec<ProviderConfig> = configs.into_iter().collect();
    if configs.is_empty() {
      return Err(RathError::InvalidConfig(ConfigError::NoProviders));
    }

    let mut direct_client: Option<reqwest::Client> = None;
    let mut providers = HashMap::with_capacity(configs.len());

    for config in &configs {
      let provider = Provider::from_config(config, &mut direct_client)?;
      let kind = provider.kind();

      if providers.insert(kind, provider).is_some() {
        return Err(RathError::InvalidConfig(ConfigError::DuplicateProvider));
      }
    }

    Ok(Self { providers })
  }

  /// Returns all enabled providers in canonical [`ProviderKind::ALL`] order.
  #[must_use]
  pub fn enabled_providers(&self) -> Vec<ProviderKind> {
    ProviderKind::ALL
      .into_iter()
      .filter(|kind| self.providers.contains_key(kind))
      .collect()
  }

  /// Reports whether `kind` is configured on this client.
  #[must_use]
  pub fn is_enabled(&self, kind: ProviderKind) -> bool {
    self.providers.contains_key(&kind)
  }

  /// Constructs the upstream provider's authorization redirect URL with PKCE `S256`.
  ///
  /// # Errors
  /// Returns [`RathError::ProviderNotFound`] if the requested provider is not enabled.
  pub fn authorization_url(&self, request: AuthorizationRequest<'_>) -> Result<Url, RathError> {
    self
      .provider(request.start.kind())?
      .authorization_url(request)
  }

  /// Exchanges an upstream callback code for a [`VerifiedIdentity`].
  ///
  /// # Errors
  /// Returns [`RathError::ProviderNotFound`] if the provider is not enabled,
  /// [`RathError::InvalidFlow`] if callback flow parameters violate the provider contract,
  /// [`RathError::ProviderRejected`] if the code/grant was rejected,
  /// [`RathError::InvalidIdentity`] if the returned profile or ID token fails verification,
  /// [`RathError::ProviderUnavailable`] for network/timeout/429/5xx failures, or
  /// [`RathError::InvalidProviderResponse`] for malformed or oversized upstream payloads.
  pub async fn exchange(
    &self,
    request: ExchangeRequest<'_>,
  ) -> Result<VerifiedIdentity, RathError> {
    self
      .provider(request.callback.kind())?
      .exchange(request)
      .await
  }

  fn provider(&self, kind: ProviderKind) -> Result<&Provider, RathError> {
    self.providers.get(&kind).ok_or(RathError::ProviderNotFound)
  }
}

#[cfg(test)]
mod tests {
  use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
  };

  use async_trait::async_trait;
  use serde_json::json;
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
  };

  use crate::{
    AuthorizationRequest, AuthorizationStart, CallbackCode, ConfigError, ExchangeRequest,
    GithubConfig, JwksFetch, JwksFetchError, JwksFetcher, ProviderKind, Rath, RathError,
    TelegramConfig, VkIdConfig, VkIdService, YandexConfig,
  };

  const RSA_MODULUS: &str = concat!(
    "9O56-FuNRdwzRdCGNjikBLTdb5xKCNgqDSrdxINqjXPNGBodIPOQOKGQgoXmyPohzYAPgPhTvu8waijH",
    "2ULD5h50GBmIycgIrg2qlqu9jcZdX7Rvr-27cN1AZxSGbhCo-XFZGnI4dPxzNzsHAMFdO-UVZjPob67-",
    "6MrwUXGeK6IzVUAx0PT40O27UuBjhPawbqGW1iEsAfxfkHjzP4zbd-sU6zgSNszFAPLXN5TUSLOPsakE",
    "HR9sMoweh5ofhufzSdVoDKQ6YY1-PpvoXttZsMr0gEr9BcLqsysF2pCtBbkI_uvN6QvYZvlUWAMvVWvo",
    "nfx4gah6Qt-6ioSNmXQ1yw",
  );
  const SIGNED_TELEGRAM_ID_TOKEN: &str = concat!(
    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL29h",
    "dXRoLnRlbGVncmFtLm9yZyIsImF1ZCI6InRlbGVncmFtLWNsaWVudCIsInN1YiI6IjEyMzQ1Njc4OSIs",
    "ImlhdCI6MTczNTY4OTYwMCwiZXhwIjo0MTAyNDQ0ODAwLCJub25jZSI6ImV4cGVjdGVkLW5vbmNlIiwi",
    "bmFtZSI6IlRlbGVncmFtIEZpeHR1cmUifQ.TV6ncBOUNaXCZxJzXOgaVMEgg0Taex7fV8OvC6IL8EUhM",
    "u1AHVHRh6dUyVsj1UNdvq3F6kZ_fZ4KJffvtiKsVUdm-NBs_MSuN0Q3M-gHq46e0c2mm_zPdyq3fqr2V",
    "lNyC9OoVr5xdPSTqPnRqY6HAGBs7fn6KUgKT7kluMe158cYIk6dAaSOfke18Js7k4VtxLDLyF4xn-eVi",
    "DoIg0pDGEqUEIsQGk1L1M6mgRvCcmxgj67_7-i6aZW7RZey3bMAHPa88SabxSQ2TFQ3txxcjfFUf9Re9",
    "8obw5ULVad_A3znEiBT1OBjHUlDFciykvIc4qX7qEp1xsB-HQX7JlDUSQ",
  );

  struct StaticJwksFetcher;

  #[async_trait]
  impl JwksFetcher for StaticJwksFetcher {
    async fn fetch(&self, _etag: Option<String>) -> Result<JwksFetch, JwksFetchError> {
      let encoded = serde_json::to_vec(&json!({
        "keys": [{
          "alg": "RS256", "e": "AQAB", "kid": "key-1", "kty": "RSA",
          "n": RSA_MODULUS, "use": "sig"
        }]
      }))
      .expect("JWKS fixture serializes");
      Ok(JwksFetch::Modified {
        encoded,
        max_age: Some(Duration::from_hours(1)),
        etag: Some("v1".into()),
      })
    }
  }

  async fn read_http_request(socket: &mut tokio::net::TcpStream) -> String {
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
    String::from_utf8_lossy(&received).into_owned()
  }

  async fn spawn_capture_server(
    responses: Vec<(&'static str, String)>,
  ) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("loopback listener should bind");
    let addr = listener.local_addr().expect("listener should have addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_task = Arc::clone(&captured);

    tokio::spawn(async move {
      for (status_line, body) in responses {
        let Ok((mut socket, _)) = listener.accept().await else {
          break;
        };
        let request = read_http_request(&mut socket).await;
        captured_task
          .lock()
          .expect("captured requests lock should succeed")
          .push(request);

        let reply = format!(
          "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
          body.len()
        );
        socket
          .write_all(reply.as_bytes())
          .await
          .expect("loopback HTTP response should write");
      }
    });

    (addr, captured)
  }

  #[test]
  fn builder_validates_empty_duplicate_and_missing_providers() {
    assert_eq!(
      Rath::builder().build().err(),
      Some(RathError::InvalidConfig(ConfigError::NoProviders))
    );
    assert_eq!(
      Rath::builder()
        .vkid(VkIdConfig::new("vk-1"))
        .vkid(VkIdConfig::new("vk-2"))
        .build()
        .err(),
      Some(RathError::InvalidConfig(ConfigError::DuplicateProvider))
    );
    assert_eq!(
      Rath::builder()
        .telegram(TelegramConfig::new("CHANGEME_TELEGRAM", "secret"))
        .build()
        .err(),
      Some(RathError::InvalidConfig(ConfigError::MissingCredentials))
    );

    let rath = Rath::builder()
      .github(GithubConfig::new("gh-id", "gh-secret"))
      .build()
      .expect("single provider builds");
    assert!(rath.is_enabled(ProviderKind::Github));
    assert!(!rath.is_enabled(ProviderKind::Telegram));
    assert!(format!("{rath:?}").contains("Github"));

    assert_eq!(
      rath.authorization_url(AuthorizationRequest {
        start: AuthorizationStart::Telegram,
        redirect_uri: "https://app.example/cb",
        state: "st",
        pkce_verifier: "ver",
        nonce: "non",
      }),
      Err(RathError::ProviderNotFound)
    );
  }

  #[tokio::test]
  async fn exchange_rejects_unconfigured_provider() {
    let rath = Rath::builder()
      .github(GithubConfig::new("gh-id", "gh-secret"))
      .build()
      .expect("single provider builds");
    let callback = CallbackCode::Yandex {
      code: "ya-code".into(),
    };
    assert_eq!(
      rath
        .exchange(ExchangeRequest {
          callback: &callback,
          redirect_uri: "https://app.example/cb",
          state: "st",
          pkce_verifier: "ver",
          nonce: "non",
        })
        .await,
      Err(RathError::ProviderNotFound)
    );
  }

  #[tokio::test]
  async fn telegram_uses_configured_proxy_while_other_providers_stay_direct() {
    let (proxy_addr, proxy_requests) = spawn_capture_server(vec![(
      "400 Bad Request",
      r#"{"error":"invalid_grant"}"#.to_owned(),
    )])
    .await;
    let (direct_addr, direct_requests) = spawn_capture_server(vec![
      ("200 OK", r#"{"access_token":"gh-access-token"}"#.to_owned()),
      ("200 OK", r#"{"id":42,"login":"octocat"}"#.to_owned()),
    ])
    .await;

    let rath = Rath::builder()
      .telegram(
        TelegramConfig::new("telegram-client", "telegram-secret")
          .with_token_url("http://127.0.0.1:9/token")
          .with_proxy_url(format!("http://user:pass@{proxy_addr}")),
      )
      .github(
        GithubConfig::new("github-client", "github-secret")
          .with_token_url(format!("http://{direct_addr}/token"))
          .with_user_info_url(format!("http://{direct_addr}/user"))
          .with_user_agent("example-app"),
      )
      .build()
      .expect("rath client builds");

    let tg_callback = CallbackCode::Telegram {
      code: "tg-code".into(),
    };
    let telegram_result = rath
      .exchange(ExchangeRequest {
        callback: &tg_callback,
        redirect_uri: "https://app.example/auth/telegram/callback",
        state: "state-1",
        pkce_verifier: "verifier-1",
        nonce: "nonce-1",
      })
      .await;
    assert_eq!(telegram_result, Err(RathError::ProviderRejected));

    let gh_callback = CallbackCode::Github {
      code: "gh-code".into(),
    };
    let github_identity = rath
      .exchange(ExchangeRequest {
        callback: &gh_callback,
        redirect_uri: "https://app.example/auth/github/callback",
        state: "state-2",
        pkce_verifier: "verifier-2",
        nonce: "nonce-2",
      })
      .await
      .expect("GitHub auth reaches direct endpoint");
    assert_eq!(github_identity.provider, ProviderKind::Github);
    assert_eq!(github_identity.subject, "42");

    let proxy_seen = proxy_requests
      .lock()
      .expect("proxy lock should succeed")
      .clone();
    assert_eq!(proxy_seen.len(), 1);
    assert!(proxy_seen[0].starts_with("POST http://127.0.0.1:9/token HTTP/1.1"));
    assert!(
      proxy_seen[0]
        .to_ascii_lowercase()
        .contains("proxy-authorization: basic ")
        && proxy_seen[0].contains("dXNlcjpwYXNz")
    );

    let direct_seen = direct_requests
      .lock()
      .expect("direct lock should succeed")
      .clone();
    assert_eq!(direct_seen.len(), 2);
    assert!(direct_seen[0].starts_with("POST /token HTTP/1.1"));
    assert!(direct_seen[1].starts_with("GET /user HTTP/1.1"));
    assert!(
      direct_seen[1]
        .to_ascii_lowercase()
        .contains("user-agent: example-app")
    );
  }

  #[tokio::test]
  async fn http_client_blocks_302_redirects() {
    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests_task = Arc::clone(&requests);

    tokio::spawn(async move {
      for status in ["302 Found", "200 OK"] {
        let Ok((mut socket, _)) = listener.accept().await else {
          break;
        };
        let req = read_http_request(&mut socket).await;
        requests_task.lock().expect("requests lock").push(req);
        let reply = if status.starts_with("302") {
          format!(
            "HTTP/1.1 {status}\r\nLocation: http://{addr}/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
          )
        } else {
          "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            .to_owned()
        };
        let _ = socket.write_all(reply.as_bytes()).await;
      }
    });

    let rath = Rath::builder()
      .github(
        GithubConfig::new("github-client", "github-secret")
          .with_token_url(format!("http://{addr}/token"))
          .with_user_info_url(format!("http://{addr}/user")),
      )
      .build()
      .expect("rath client builds");
    let callback = CallbackCode::Github {
      code: "gh-code".into(),
    };
    let result = rath
      .exchange(ExchangeRequest {
        callback: &callback,
        redirect_uri: "https://app.example/auth/github/callback",
        state: "state-redirect",
        pkce_verifier: "verifier-redirect",
        nonce: "nonce-redirect",
      })
      .await;

    assert_eq!(result, Err(RathError::ProviderUnavailable));
    assert_eq!(
      requests.lock().expect("requests lock").len(),
      1,
      "redirect must not be followed"
    );
  }

  fn four_provider_rath(addr: SocketAddr) -> Rath {
    Rath::builder()
      .github(GithubConfig::new("gh", "gh-sec"))
      .vkid(
        VkIdConfig::new("vk")
          .with_token_url(format!("http://{addr}/vk/token"))
          .with_user_info_url(format!("http://{addr}/vk/user")),
      )
      .yandex(
        YandexConfig::new("ya", "ya-sec")
          .with_token_url(format!("http://{addr}/ya/token"))
          .with_user_info_url(format!("http://{addr}/ya/user")),
      )
      .telegram(
        TelegramConfig::new("telegram-client", "tg-sec")
          .with_token_url(format!("http://{addr}/tg/token"))
          .with_jwks_fetcher(Arc::new(StaticJwksFetcher)),
      )
      .build()
      .expect("all four providers build")
  }

  #[tokio::test]
  async fn rath_dispatches_all_four_providers_end_to_end() {
    let (addr, _) = spawn_capture_server(vec![
      (
        "200 OK",
        json!({
          "access_token": "tg-access",
          "id_token": SIGNED_TELEGRAM_ID_TOKEN,
          "token_type": "Bearer"
        })
        .to_string(),
      ),
      ("200 OK", r#"{"access_token":"ya-access"}"#.to_owned()),
      (
        "200 OK",
        r#"{"id":"77","login":"ya_user","display_name":"Ya User"}"#.to_owned(),
      ),
      (
        "200 OK",
        r#"{"access_token":"vk-access","state":"st","token_type":"Bearer","user_id":42}"#
          .to_owned(),
      ),
      (
        "200 OK",
        r#"{"user":{"user_id":42,"first_name":"Ada","last_name":"Lovelace"}}"#.to_owned(),
      ),
    ])
    .await;

    let rath = four_provider_rath(addr);
    assert_eq!(
      rath.enabled_providers(),
      vec![
        ProviderKind::Telegram,
        ProviderKind::Yandex,
        ProviderKind::VkId,
        ProviderKind::Github,
      ]
    );

    for start in [
      AuthorizationStart::Telegram,
      AuthorizationStart::Yandex,
      AuthorizationStart::VkId {
        service: VkIdService::VkId,
      },
      AuthorizationStart::Github,
    ] {
      let url = rath
        .authorization_url(AuthorizationRequest {
          start,
          redirect_uri: "https://app.example/cb",
          state: "st",
          pkce_verifier: "ver",
          nonce: "expected-nonce",
        })
        .expect("authorization_url succeeds");
      assert_eq!(url.scheme(), "https");
    }

    let tg_id = rath
      .exchange(ExchangeRequest {
        callback: &CallbackCode::Telegram {
          code: "tg-code".into(),
        },
        redirect_uri: "https://app.example/cb",
        state: "st",
        pkce_verifier: "ver",
        nonce: "expected-nonce",
      })
      .await
      .expect("Telegram exchange succeeds");
    assert_eq!(tg_id.provider, ProviderKind::Telegram);
    assert_eq!(tg_id.subject, "123456789");

    let ya_id = rath
      .exchange(ExchangeRequest {
        callback: &CallbackCode::Yandex {
          code: "ya-code".into(),
        },
        redirect_uri: "https://app.example/cb",
        state: "st",
        pkce_verifier: "ver",
        nonce: "expected-nonce",
      })
      .await
      .expect("Yandex exchange succeeds");
    assert_eq!(ya_id.provider, ProviderKind::Yandex);
    assert_eq!(ya_id.subject, "77");
    assert_eq!(ya_id.display_name, "Ya User");

    let vk_id = rath
      .exchange(ExchangeRequest {
        callback: &CallbackCode::VkId {
          code: "vk-code".into(),
          device_id: Some("dev-1".into()),
        },
        redirect_uri: "https://app.example/cb",
        state: "st",
        pkce_verifier: "ver",
        nonce: "expected-nonce",
      })
      .await
      .expect("VK ID exchange succeeds");
    assert_eq!(vk_id.provider, ProviderKind::VkId);
    assert_eq!(vk_id.subject, "42");
    assert_eq!(vk_id.display_name, "Ada Lovelace");
  }
}
