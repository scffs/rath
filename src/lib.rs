//! **rath** — async OAuth 2.0 and OIDC login client for Rust (`Rust + OAuth`).
//!
//! `rath` handles authorization URL generation with RFC 7636 PKCE (`S256`), hardened
//! server-to-server token exchange, OIDC ID-token signature verification with single-flight
//! JWKS caching, token lifecycle operations, and normalized identity extraction for
//! Telegram, Yandex ID, VK ID (including OK.ru and Mail.ru), and GitHub.
//!
//! Applications keep full control over session persistence, state/PKCE/nonce storage,
//! cookies, and user models; `rath` owns only the external OAuth / OIDC protocol layer.
//!
//! # Quick start
//!
//! ```
//! # #[cfg(feature = "github")]
//! # fn main() -> Result<(), rath::RathError> {
//! use rath::{AuthorizationStart, GithubConfig, ProviderKind, Rath};
//!
//! let auth = Rath::builder()
//!   .github(GithubConfig::new("client-id", "client-secret"))
//!   .build()?;
//!
//! assert!(auth.is_enabled(ProviderKind::Github));
//!
//! let flow = auth.start_authorization(
//!   &AuthorizationStart::github(),
//!   "https://app.example/auth/github/callback",
//! )?;
//!
//! assert_eq!(flow.url.scheme(), "https");
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "github"))]
//! # fn main() {}
//! ```

pub mod config;
pub mod error;
#[cfg(any(
  feature = "oidc",
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
mod http;
#[cfg(feature = "oidc")]
pub mod jwks;
pub mod pkce;
mod providers;
pub mod types;

use std::fmt;

#[cfg(feature = "vkid")]
use secrecy::SecretString;
use url::Url;

#[cfg(feature = "github")]
pub use crate::config::GithubConfig;
pub use crate::config::ProviderConfig;
#[cfg(feature = "telegram")]
pub use crate::config::TelegramConfig;
#[cfg(feature = "vkid")]
pub use crate::config::VkIdConfig;
#[cfg(feature = "yandex")]
pub use crate::config::YandexConfig;
#[cfg(feature = "oidc")]
pub use crate::jwks::{
  HttpJwksFetcher, JwksCachePolicy, JwksFetch, JwksFetchError, JwksFetcher, JwksResolver,
  MonotonicClock, SystemMonotonicClock,
};
use crate::providers::Provider;
pub use crate::{
  error::{ConfigError, OAuthErrorCode, RathError},
  pkce::{CsrfState, Nonce, PkceChallenge, PkcePair, PkceVerifier},
  types::{
    AuthorizationFlow, AuthorizationRequest, AuthorizationStart, CallbackCode, CallbackOutcome,
    ExchangeRequest, ExchangeResult, GithubPrompt, ProviderKind, RefreshTokenRequest,
    RevokeTokenRequest, TelegramSigningAlg, TokenSet, UnknownProvider, UnknownVkIdService,
    VerifiedIdentity, VkIdPrompt, VkIdScheme, VkIdService, YandexDomain, parse_callback,
    parse_callback_with_state,
  },
};

/// Configured multi-provider OAuth 2.0 / OIDC client.
///
/// Construct with [`Rath::builder`] or [`Rath::from_configs`]. Each provider's credentials,
/// endpoint URLs, headers, and optional proxy are validated once at build time.
pub struct Rath {
  providers: Box<[Provider]>,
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
  http_client: Option<reqwest::Client>,
}

impl RathBuilder {
  /// Starts an empty builder; register at least one provider before calling [`Self::build`].
  #[must_use]
  pub fn new() -> Self {
    Self::default()
  }

  /// Reuses a caller-supplied [`reqwest::Client`] for direct (non-proxied) provider requests.
  ///
  /// Configure the supplied client with redirects disabled and a total request timeout.
  /// Providers configured with a `proxy_url` still build an isolated proxied client.
  #[must_use]
  pub fn http_client(mut self, client: reqwest::Client) -> Self {
    self.http_client = Some(client);
    self
  }

  /// Registers any [`ProviderConfig`] (or typed config struct implementing `Into<ProviderConfig>`).
  #[cfg(any(
    feature = "telegram",
    feature = "yandex",
    feature = "vkid",
    feature = "github"
  ))]
  #[must_use]
  pub fn provider(mut self, config: impl Into<ProviderConfig>) -> Self {
    self.configs.push(config.into());
    self
  }

  /// Registers Telegram Login OIDC.
  #[cfg(feature = "telegram")]
  #[must_use]
  pub fn telegram(self, config: TelegramConfig) -> Self {
    self.provider(config)
  }

  /// Registers Yandex ID OAuth 2.0.
  #[cfg(feature = "yandex")]
  #[must_use]
  pub fn yandex(self, config: YandexConfig) -> Self {
    self.provider(config)
  }

  /// Registers VK ID (and OK.ru / Mail.ru sub-providers) PKCE OAuth 2.1.
  #[cfg(feature = "vkid")]
  #[must_use]
  pub fn vkid(self, config: VkIdConfig) -> Self {
    self.provider(config)
  }

  /// Registers GitHub OAuth 2.0 / GitHub Apps.
  #[cfg(feature = "github")]
  #[must_use]
  pub fn github(self, config: GithubConfig) -> Self {
    self.provider(config)
  }

  /// Validates every configured provider and builds a [`Rath`] client.
  ///
  /// # Errors
  /// Returns [`RathError::InvalidConfig`] when no providers are registered, a provider is
  /// duplicated, credentials are blank, endpoints or headers are invalid, or the HTTP client
  /// cannot be constructed.
  pub fn build(self) -> Result<Rath, RathError> {
    #[cfg(not(any(
      feature = "telegram",
      feature = "yandex",
      feature = "vkid",
      feature = "github"
    )))]
    {
      drop(self.http_client);
      match self.configs.into_iter().next() {
        None => Err(RathError::InvalidConfig(ConfigError::NoProviders)),
        Some(config) => match config {},
      }
    }

    #[cfg(any(
      feature = "telegram",
      feature = "yandex",
      feature = "vkid",
      feature = "github"
    ))]
    {
      if self.configs.is_empty() {
        return Err(RathError::InvalidConfig(ConfigError::NoProviders));
      }

      let mut direct_client = self.http_client;
      let mut providers: Vec<Provider> = Vec::with_capacity(self.configs.len());
      for config in &self.configs {
        let provider = Provider::from_config(config, &mut direct_client)?;
        let kind = provider.kind();

        if providers.iter().any(|existing| existing.kind() == kind) {
          return Err(RathError::InvalidConfig(ConfigError::DuplicateProvider));
        }
        providers.push(provider);
      }

      Ok(Rath {
        providers: providers.into_boxed_slice(),
      })
    }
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
  /// Returns [`RathError::InvalidConfig`] for empty or duplicate provider lists, missing
  /// credentials, invalid/insecure endpoint or proxy URLs, or HTTP client errors.
  pub fn from_configs(
    configs: impl IntoIterator<Item = ProviderConfig>,
  ) -> Result<Self, RathError> {
    RathBuilder {
      configs: configs.into_iter().collect(),
      http_client: None,
    }
    .build()
  }

  /// Builds a [`Rath`] client from `configs`, sharing `client` across direct providers.
  ///
  /// # Errors
  /// Returns [`RathError::InvalidConfig`] for invalid provider configurations.
  pub fn from_configs_with_client(
    configs: impl IntoIterator<Item = ProviderConfig>,
    client: reqwest::Client,
  ) -> Result<Self, RathError> {
    RathBuilder {
      configs: configs.into_iter().collect(),
      http_client: Some(client),
    }
    .build()
  }

  /// Returns all enabled providers in canonical [`ProviderKind::ALL`] order.
  #[must_use]
  pub fn enabled_providers(&self) -> Vec<ProviderKind> {
    ProviderKind::ALL
      .into_iter()
      .filter(|kind| self.is_enabled(*kind))
      .collect()
  }

  /// Reports whether `kind` is configured on this client.
  #[must_use]
  pub fn is_enabled(&self, kind: ProviderKind) -> bool {
    self.provider(kind).is_ok()
  }

  /// Generates fresh protocol tokens (`state`, `pkce_verifier`, and OIDC `nonce` for Telegram)
  /// and builds the upstream authorization redirect URL in one call.
  ///
  /// # Errors
  /// Returns [`RathError::ProviderNotFound`] if the requested provider is not enabled, or
  /// [`RathError::InvalidFlow`] if provider-specific options are invalid.
  pub fn start_authorization(
    &self,
    start: &AuthorizationStart,
    redirect_uri: &str,
  ) -> Result<AuthorizationFlow, RathError> {
    self.start_authorization_with(start, redirect_uri, None, &[])
  }

  /// Like [`Self::start_authorization`], with optional per-request scope overrides and extra query parameters.
  ///
  /// # Errors
  /// Returns [`RathError::ProviderNotFound`] if the requested provider is not enabled, or
  /// [`RathError::InvalidFlow`] if provider-specific options are invalid.
  pub fn start_authorization_with(
    &self,
    start: &AuthorizationStart,
    redirect_uri: &str,
    scopes: Option<&[&str]>,
    extra_params: &[(&str, &str)],
  ) -> Result<AuthorizationFlow, RathError> {
    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let nonce = (start.kind() == ProviderKind::Telegram).then(Nonce::generate);
    let url = self.authorization_url(AuthorizationRequest {
      start,
      redirect_uri,
      state: &state,
      pkce_challenge: pkce.challenge(),
      nonce: nonce.as_ref(),
      scopes,
      extra_params,
    })?;

    Ok(AuthorizationFlow {
      url,
      state,
      pkce_verifier: pkce.into_parts().1,
      nonce,
    })
  }

  /// Constructs the upstream provider's authorization redirect URL with caller-managed protocol tokens.
  ///
  /// # Errors
  /// Returns [`RathError::ProviderNotFound`] if the requested provider is not enabled, or
  /// [`RathError::InvalidFlow`] if a required parameter (such as Telegram `nonce`) is missing or invalid.
  pub fn authorization_url(&self, request: AuthorizationRequest<'_>) -> Result<Url, RathError> {
    self
      .provider(request.start.kind())?
      .authorization_url(request)
  }

  /// Exchanges an upstream callback code for a [`VerifiedIdentity`] and [`TokenSet`].
  ///
  /// # Errors
  /// Returns [`RathError::ProviderNotFound`] if the provider is not enabled,
  /// [`RathError::InvalidFlow`] if callback flow parameters violate the provider contract,
  /// [`RathError::UserDenied`] if the user canceled authorization,
  /// [`RathError::ProviderRejected`] if the code/grant was rejected,
  /// [`RathError::InvalidIdentity`] if the returned profile or ID token fails verification,
  /// [`RathError::ProviderUnavailable`] for transient token endpoint failures,
  /// [`RathError::AuthorizationRestartRequired`] when the identity service is unavailable
  /// after the code was redeemed, or
  /// [`RathError::InvalidProviderResponse`] for malformed or oversized upstream payloads.
  pub async fn exchange(&self, request: ExchangeRequest<'_>) -> Result<ExchangeResult, RathError> {
    self
      .provider(request.callback.kind())?
      .exchange(request)
      .await
  }

  /// Verifies a Telegram OIDC ID token directly when the integration supports
  /// a server-generated nonce. Tokens without that nonce are rejected.
  ///
  /// # Errors
  /// Returns [`RathError::ProviderNotFound`] if Telegram is not enabled,
  /// [`RathError::InvalidIdentity`] if the token signature or claims fail verification,
  /// [`RathError::ProviderUnavailable`] if JWKS cannot be fetched, or
  /// [`RathError::InvalidProviderResponse`] for malformed JWKS responses.
  #[cfg(feature = "telegram")]
  pub async fn verify_telegram_id_token(
    &self,
    id_token: &str,
    nonce: &Nonce,
  ) -> Result<VerifiedIdentity, RathError> {
    self
      .provider(ProviderKind::Telegram)?
      .verify_telegram_id_token(id_token, nonce)
      .await
  }

  /// Refreshes an access token on providers that support `grant_type=refresh_token` (Yandex, VK ID, GitHub).
  ///
  /// # Errors
  /// Returns [`RathError::ProviderNotFound`] if the provider is not enabled,
  /// [`RathError::UnsupportedOperation`] if the provider does not support token refresh
  /// or if a GitHub refresh requests scopes,
  /// or transport/protocol errors on upstream failure.
  pub async fn refresh_token(
    &self,
    request: RefreshTokenRequest<'_>,
  ) -> Result<TokenSet, RathError> {
    self
      .provider(request.provider)?
      .refresh_token(request)
      .await
  }

  /// Revokes an access token on Yandex or VK ID.
  ///
  /// Yandex requires a client secret and a token issued for a specific device (`device_id`).
  ///
  /// # Errors
  /// Returns [`RathError::ProviderNotFound`] if the provider is not enabled,
  /// [`RathError::UnsupportedOperation`] if the provider does not support token revocation,
  /// or transport/protocol errors on upstream failure.
  pub async fn revoke_token(&self, request: RevokeTokenRequest<'_>) -> Result<(), RathError> {
    self.provider(request.provider)?.revoke_token(request).await
  }

  /// Terminates the user's VK ID OAuth session via `/oauth2/logout`.
  ///
  /// # Errors
  /// Returns [`RathError::ProviderNotFound`] if VK ID is not enabled, or upstream transport/protocol errors.
  #[cfg(feature = "vkid")]
  pub async fn logout_vkid(&self, access_token: &SecretString) -> Result<(), RathError> {
    self
      .provider(ProviderKind::VkId)?
      .logout_vkid(access_token)
      .await
  }

  fn provider(&self, kind: ProviderKind) -> Result<&Provider, RathError> {
    self
      .providers
      .iter()
      .find(|provider| provider.kind() == kind)
      .ok_or(RathError::ProviderNotFound)
  }
}

#[cfg(all(test, feature = "github"))]
mod tests {
  use crate::{
    AuthorizationStart, ConfigError, GithubConfig, ProviderKind, Rath, RathError,
    RevokeTokenRequest,
  };
  use secrecy::SecretString;

  #[tokio::test]
  async fn builder_custom_client_debug_and_unsupported_operations_behave_cleanly() {
    let custom_client = reqwest::Client::new();
    let rath = Rath::builder()
      .http_client(custom_client.clone())
      .github(GithubConfig::new("gh-id", "gh-secret"))
      .build()
      .expect("client builds with injected reqwest client");
    assert!(rath.is_enabled(ProviderKind::Github));
    assert!(!rath.is_enabled(ProviderKind::Telegram));
    assert_eq!(
      rath
        .start_authorization(&AuthorizationStart::telegram(), "https://app.example/cb")
        .err(),
      Some(RathError::ProviderNotFound)
    );
    assert_eq!(rath.enabled_providers(), vec![ProviderKind::Github]);
    assert!(format!("{rath:?}").contains("Github"));

    let flow = rath
      .start_authorization(&AuthorizationStart::github(), "https://app.example/cb")
      .expect("start_authorization builds flow");
    assert_eq!(flow.url.scheme(), "https");
    assert!(flow.nonce.is_none());

    assert_eq!(
      Rath::from_configs_with_client(
        [
          GithubConfig::new("gh-1", "sec-1").into(),
          #[cfg(feature = "telegram")]
          crate::TelegramConfig::new("tg-id", "tg-secret").into(),
          GithubConfig::new("gh-2", "sec-2").into(),
        ],
        custom_client,
      )
      .err(),
      Some(RathError::InvalidConfig(ConfigError::DuplicateProvider))
    );

    let tok = SecretString::from("tok".to_owned());
    assert_eq!(
      rath
        .revoke_token(RevokeTokenRequest::new(ProviderKind::Github, &tok))
        .await,
      Err(RathError::UnsupportedOperation)
    );
  }
}
