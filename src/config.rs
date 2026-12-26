//! Typed provider configuration builders for [`crate::RathBuilder`].

#[cfg(feature = "telegram")]
use std::sync::Arc;

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
use secrecy::SecretString;

#[cfg(feature = "telegram")]
use crate::jwks::JwksFetcher;
#[cfg(feature = "telegram")]
use crate::types::TelegramSigningAlg;
#[cfg(feature = "yandex")]
use crate::types::YandexDomain;
#[cfg(feature = "vkid")]
use crate::types::{VkIdPrompt, VkIdScheme};

/// Configuration for Telegram Login (OIDC + JWKS ID-token verification).
#[cfg(feature = "telegram")]
#[derive(Clone)]
pub struct TelegramConfig {
  /// OAuth client identifier issued by `BotFather`.
  pub client_id: String,
  /// OAuth client secret sent via HTTP Basic authentication to the token endpoint.
  pub client_secret: SecretString,
  /// Scopes requested during authorization; defaults to `["openid", "profile"]`.
  pub scopes: Vec<String>,
  /// Allowed ID-token JWS signing algorithms; defaults to `[Rs256, Es256]`.
  pub allowed_algs: Vec<TelegramSigningAlg>,
  /// Optional override for Telegram's authorization endpoint (HTTPS or loopback HTTP only).
  pub authorization_url: Option<String>,
  /// Optional override for Telegram's token endpoint (HTTPS or loopback HTTP only).
  pub token_url: Option<String>,
  /// Optional override for Telegram's JWKS endpoint (HTTPS or loopback HTTP only).
  pub jwks_url: Option<String>,
  /// Optional HTTP, HTTPS, or SOCKS5 proxy URL for outbound token and JWKS requests.
  pub proxy_url: Option<SecretString>,
  /// Optional custom [`JwksFetcher`] replacing the default HTTP fetcher.
  pub jwks_fetcher: Option<Arc<dyn JwksFetcher>>,
}

#[cfg(feature = "telegram")]
impl TelegramConfig {
  /// Creates a Telegram configuration using Telegram's default production OIDC endpoints.
  #[must_use]
  pub fn new(client_id: impl Into<String>, client_secret: impl Into<SecretString>) -> Self {
    Self {
      client_id: client_id.into(),
      client_secret: client_secret.into(),
      scopes: vec!["openid".to_owned(), "profile".to_owned()],
      allowed_algs: vec![TelegramSigningAlg::Rs256, TelegramSigningAlg::Es256],
      authorization_url: None,
      token_url: None,
      jwks_url: None,
      proxy_url: None,
      jwks_fetcher: None,
    }
  }

  /// Include `openid` for Telegram authorization. When allowing only `EdDSA`,
  /// request `openid` alone.
  #[must_use]
  pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
  where
    I: IntoIterator<Item = S>,
    S: Into<String>,
  {
    self.scopes = scopes.into_iter().map(Into::into).collect();
    self
  }

  /// Configures the allowlisted ID-token signing algorithms (must be non-empty).
  #[must_use]
  pub fn with_allowed_algs(mut self, algs: impl IntoIterator<Item = TelegramSigningAlg>) -> Self {
    self.allowed_algs = algs.into_iter().collect();
    self
  }

  /// Overrides the authorization endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_authorization_url(mut self, url: impl Into<String>) -> Self {
    self.authorization_url = Some(url.into());
    self
  }

  /// Overrides the token endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_token_url(mut self, url: impl Into<String>) -> Self {
    self.token_url = Some(url.into());
    self
  }

  /// Overrides the JWKS endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_jwks_url(mut self, url: impl Into<String>) -> Self {
    self.jwks_url = Some(url.into());
    self
  }

  /// Routes Telegram token and JWKS requests through an explicit HTTP, HTTPS, or SOCKS5 proxy.
  #[must_use]
  pub fn with_proxy_url(mut self, proxy_url: impl Into<SecretString>) -> Self {
    self.proxy_url = Some(proxy_url.into());
    self
  }

  /// Injects a custom [`JwksFetcher`] instead of the default HTTP fetcher.
  #[must_use]
  pub fn with_jwks_fetcher(mut self, fetcher: Arc<dyn JwksFetcher>) -> Self {
    self.jwks_fetcher = Some(fetcher);
    self
  }
}

/// Configuration for Yandex ID OAuth 2.0 login.
#[cfg(feature = "yandex")]
#[derive(Clone)]
pub struct YandexConfig {
  /// OAuth client identifier registered in Yandex OAuth.
  pub client_id: String,
  /// Optional OAuth client secret (omit for public PKCE-only clients).
  pub client_secret: Option<SecretString>,
  /// Yandex OAuth domain (`oauth.yandex.ru` by default).
  pub domain: YandexDomain,
  /// Optional explicit scopes; when `None`, omits `scope=` so Yandex uses app-registered scopes.
  pub scopes: Option<Vec<String>>,
  /// Optional non-blocking `optional_scope` list.
  pub optional_scopes: Vec<String>,
  /// When `true` and `client_secret` is set, sends `Authorization: Basic` to `/token`.
  pub use_basic_auth: bool,
  /// Optional override for Yandex's authorization endpoint (HTTPS or loopback HTTP only).
  pub authorization_url: Option<String>,
  /// Optional override for Yandex's token endpoint (HTTPS or loopback HTTP only).
  pub token_url: Option<String>,
  /// Optional override for Yandex's user-info endpoint (HTTPS or loopback HTTP only).
  pub user_info_url: Option<String>,
  /// Optional override for Yandex's token revocation endpoint (HTTPS or loopback HTTP only).
  pub revoke_url: Option<String>,
  /// Optional HTTP, HTTPS, or SOCKS5 proxy URL for outbound requests.
  pub proxy_url: Option<SecretString>,
}

#[cfg(feature = "yandex")]
impl YandexConfig {
  /// Creates a confidential Yandex ID configuration using `oauth.yandex.ru` by default.
  #[must_use]
  pub fn new(client_id: impl Into<String>, client_secret: impl Into<SecretString>) -> Self {
    Self {
      client_id: client_id.into(),
      client_secret: Some(client_secret.into()),
      domain: YandexDomain::Ru,
      scopes: None,
      optional_scopes: Vec::new(),
      use_basic_auth: false,
      authorization_url: None,
      token_url: None,
      user_info_url: None,
      revoke_url: None,
      proxy_url: None,
    }
  }

  /// Creates a public PKCE-only Yandex ID configuration without a client secret.
  #[must_use]
  pub fn new_public(client_id: impl Into<String>) -> Self {
    Self {
      client_id: client_id.into(),
      client_secret: None,
      domain: YandexDomain::Ru,
      scopes: None,
      optional_scopes: Vec::new(),
      use_basic_auth: false,
      authorization_url: None,
      token_url: None,
      user_info_url: None,
      revoke_url: None,
      proxy_url: None,
    }
  }

  /// Selects the Yandex OAuth domain (`oauth.yandex.ru` vs `oauth.yandex.com`).
  #[must_use]
  pub const fn with_domain(mut self, domain: YandexDomain) -> Self {
    self.domain = domain;
    self
  }

  /// Sets explicit required scopes sent in the `scope` parameter.
  #[must_use]
  pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
  where
    I: IntoIterator<Item = S>,
    S: Into<String>,
  {
    self.scopes = Some(scopes.into_iter().map(Into::into).collect());
    self
  }

  /// Sets non-blocking scopes sent in the `optional_scope` parameter.
  /// Rath omits any permission requested as required for the current login.
  #[must_use]
  pub fn with_optional_scopes<I, S>(mut self, scopes: I) -> Self
  where
    I: IntoIterator<Item = S>,
    S: Into<String>,
  {
    self.optional_scopes = scopes.into_iter().map(Into::into).collect();
    self
  }

  /// Enables or disables HTTP Basic authentication on the Yandex token endpoint.
  #[must_use]
  pub const fn with_basic_auth(mut self, use_basic_auth: bool) -> Self {
    self.use_basic_auth = use_basic_auth;
    self
  }

  /// Overrides the authorization endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_authorization_url(mut self, url: impl Into<String>) -> Self {
    self.authorization_url = Some(url.into());
    self
  }

  /// Overrides the token endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_token_url(mut self, url: impl Into<String>) -> Self {
    self.token_url = Some(url.into());
    self
  }

  /// Overrides the user-info endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_user_info_url(mut self, url: impl Into<String>) -> Self {
    self.user_info_url = Some(url.into());
    self
  }

  /// Overrides the token revocation endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_revoke_url(mut self, url: impl Into<String>) -> Self {
    self.revoke_url = Some(url.into());
    self
  }

  /// Routes Yandex requests through an explicit HTTP, HTTPS, or SOCKS5 proxy.
  #[must_use]
  pub fn with_proxy_url(mut self, proxy_url: impl Into<SecretString>) -> Self {
    self.proxy_url = Some(proxy_url.into());
    self
  }
}

/// Configuration for VK ID (and OK.ru / Mail.ru sub-providers) PKCE OAuth 2.1 login.
#[cfg(feature = "vkid")]
#[derive(Clone)]
pub struct VkIdConfig {
  /// VK ID application identifier.
  pub client_id: String,
  /// Optional confidential-app `service_token` sent in `/oauth2/auth` POST bodies.
  pub service_token: Option<SecretString>,
  /// Optional scopes (when empty, `scope` is omitted and VK ID defaults to `vkid.personal_info`).
  pub scopes: Vec<String>,
  /// Optional default UI language ID (`lang_id`).
  pub lang_id: Option<u16>,
  /// Optional default UI color scheme (`scheme`).
  pub scheme: Option<VkIdScheme>,
  /// Optional default prompt behavior (`prompt`).
  pub prompt: Option<VkIdPrompt>,
  /// Optional override for VK ID's authorization endpoint (HTTPS or loopback HTTP only).
  pub authorization_url: Option<String>,
  /// Optional override for VK ID's token endpoint (HTTPS or loopback HTTP only).
  pub token_url: Option<String>,
  /// Optional override for VK ID's user-info endpoint (HTTPS or loopback HTTP only).
  pub user_info_url: Option<String>,
  /// Optional override for VK ID's revocation endpoint (HTTPS or loopback HTTP only).
  pub revoke_url: Option<String>,
  /// Optional override for VK ID's logout endpoint (HTTPS or loopback HTTP only).
  pub logout_url: Option<String>,
  /// Optional HTTP, HTTPS, or SOCKS5 proxy URL for outbound requests.
  pub proxy_url: Option<SecretString>,
}

#[cfg(feature = "vkid")]
impl VkIdConfig {
  /// Creates a VK ID configuration using VK ID's default `id.vk.ru` production endpoints.
  #[must_use]
  pub fn new(client_id: impl Into<String>) -> Self {
    Self {
      client_id: client_id.into(),
      service_token: None,
      scopes: Vec::new(),
      lang_id: None,
      scheme: None,
      prompt: None,
      authorization_url: None,
      token_url: None,
      user_info_url: None,
      revoke_url: None,
      logout_url: None,
      proxy_url: None,
    }
  }

  /// Sets the confidential-app `service_token` sent on `/oauth2/auth` exchanges.
  #[must_use]
  pub fn with_service_token(mut self, service_token: impl Into<SecretString>) -> Self {
    self.service_token = Some(service_token.into());
    self
  }

  /// Sets the default VK ID scopes (for example `["vkid.personal_info", "email", "phone"]`).
  #[must_use]
  pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
  where
    I: IntoIterator<Item = S>,
    S: Into<String>,
  {
    self.scopes = scopes.into_iter().map(Into::into).collect();
    self
  }

  /// Sets the default UI language ID (`lang_id`).
  #[must_use]
  pub const fn with_lang_id(mut self, lang_id: u16) -> Self {
    self.lang_id = Some(lang_id);
    self
  }

  /// Sets the default UI color scheme (`light` or `dark`).
  #[must_use]
  pub const fn with_scheme(mut self, scheme: VkIdScheme) -> Self {
    self.scheme = Some(scheme);
    self
  }

  /// Sets the default `prompt` behavior (`none`, `login`, or `consent`).
  #[must_use]
  pub const fn with_prompt(mut self, prompt: VkIdPrompt) -> Self {
    self.prompt = Some(prompt);
    self
  }

  /// Overrides the authorization endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_authorization_url(mut self, url: impl Into<String>) -> Self {
    self.authorization_url = Some(url.into());
    self
  }

  /// Overrides the token endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_token_url(mut self, url: impl Into<String>) -> Self {
    self.token_url = Some(url.into());
    self
  }

  /// Overrides the user-info endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_user_info_url(mut self, url: impl Into<String>) -> Self {
    self.user_info_url = Some(url.into());
    self
  }

  /// Overrides the revocation endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_revoke_url(mut self, url: impl Into<String>) -> Self {
    self.revoke_url = Some(url.into());
    self
  }

  /// Overrides the logout endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_logout_url(mut self, url: impl Into<String>) -> Self {
    self.logout_url = Some(url.into());
    self
  }

  /// Routes VK ID requests through an explicit HTTP, HTTPS, or SOCKS5 proxy.
  #[must_use]
  pub fn with_proxy_url(mut self, proxy_url: impl Into<SecretString>) -> Self {
    self.proxy_url = Some(proxy_url.into());
    self
  }
}

/// Configuration for GitHub OAuth 2.0 and GitHub Apps login.
#[cfg(feature = "github")]
#[derive(Clone)]
pub struct GithubConfig {
  /// OAuth client identifier registered in GitHub.
  pub client_id: String,
  /// OAuth client secret used during authorization-code exchange.
  pub client_secret: SecretString,
  /// Scopes requested during authorization; defaults to `Some(["read:user"])`. Set to `None` for GitHub Apps.
  pub scopes: Option<Vec<String>>,
  /// When enabled, returns only a verified primary address from `GET /user/emails`.
  /// Skips the lookup when the reported OAuth grant excludes email access.
  pub fetch_primary_email: bool,
  /// Enables RFC 7636 PKCE `S256` (default `true`; disable only for legacy GHES <= 3.20).
  pub pkce_enabled: bool,
  /// Optional override for GitHub's authorization endpoint (HTTPS or loopback HTTP only).
  pub authorization_url: Option<String>,
  /// Optional override for GitHub's token endpoint (HTTPS or loopback HTTP only).
  pub token_url: Option<String>,
  /// Optional override for GitHub's user-info endpoint (HTTPS or loopback HTTP only).
  pub user_info_url: Option<String>,
  /// Optional override for GitHub's `/user/emails` endpoint (HTTPS or loopback HTTP only).
  pub user_emails_url: Option<String>,
  /// Custom `User-Agent` header sent to GitHub; validated at build time and defaults to `"rath"`.
  pub user_agent: Option<String>,
  /// Optional HTTP, HTTPS, or SOCKS5 proxy URL for outbound requests.
  pub proxy_url: Option<SecretString>,
}

#[cfg(feature = "github")]
impl GithubConfig {
  /// Creates a GitHub configuration using GitHub.com's default production endpoints.
  #[must_use]
  pub fn new(client_id: impl Into<String>, client_secret: impl Into<SecretString>) -> Self {
    Self {
      client_id: client_id.into(),
      client_secret: client_secret.into(),
      scopes: Some(vec!["read:user".to_owned()]),
      fetch_primary_email: false,
      pkce_enabled: true,
      authorization_url: None,
      token_url: None,
      user_info_url: None,
      user_emails_url: None,
      user_agent: None,
      proxy_url: None,
    }
  }

  /// Sets explicit scopes sent during authorization (for example `["read:user", "user:email"]`).
  #[must_use]
  pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
  where
    I: IntoIterator<Item = S>,
    S: Into<String>,
  {
    self.scopes = Some(scopes.into_iter().map(Into::into).collect());
    self
  }

  /// Omits the `scope` parameter during authorization (recommended for GitHub Apps).
  #[must_use]
  pub fn without_scopes(mut self) -> Self {
    self.scopes = None;
    self
  }

  /// Enables or disables fetching `GET /user/emails` to resolve a user's primary verified email.
  /// OAuth Apps must request `user:email` or `user`. GitHub Apps can use
  /// [`Self::without_scopes`] or `offline_access` with the email account permission.
  /// The lookup reads up to ten pages of 100 addresses, with 14 seconds and 128 KiB for all pages.
  #[must_use]
  pub const fn with_fetch_primary_email(mut self, enabled: bool) -> Self {
    self.fetch_primary_email = enabled;
    self
  }

  /// Enables or disables PKCE `S256` (disable only for legacy GitHub Enterprise Server <= 3.20).
  #[must_use]
  pub const fn with_pkce_enabled(mut self, enabled: bool) -> Self {
    self.pkce_enabled = enabled;
    self
  }

  /// Configures all GitHub endpoints from a GitHub Enterprise Server base URL (for example `"https://ghe.example"`).
  #[must_use]
  pub fn with_enterprise_base_url(mut self, base_url: impl AsRef<str>) -> Self {
    let base = base_url.as_ref().trim_end_matches('/');
    self.authorization_url = Some(format!("{base}/login/oauth/authorize"));
    self.token_url = Some(format!("{base}/login/oauth/access_token"));
    self.user_info_url = Some(format!("{base}/api/v3/user"));
    self.user_emails_url = Some(format!("{base}/api/v3/user/emails"));
    self
  }

  /// Overrides the authorization endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_authorization_url(mut self, url: impl Into<String>) -> Self {
    self.authorization_url = Some(url.into());
    self
  }

  /// Overrides the token endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_token_url(mut self, url: impl Into<String>) -> Self {
    self.token_url = Some(url.into());
    self
  }

  /// Overrides the user-info endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_user_info_url(mut self, url: impl Into<String>) -> Self {
    self.user_info_url = Some(url.into());
    self
  }

  /// Overrides the `/user/emails` endpoint URL (HTTPS or loopback HTTP only).
  #[must_use]
  pub fn with_user_emails_url(mut self, url: impl Into<String>) -> Self {
    self.user_emails_url = Some(url.into());
    self
  }

  /// Sets the `User-Agent` header sent to GitHub (defaults to `"rath"`).
  #[must_use]
  pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
    self.user_agent = Some(user_agent.into());
    self
  }

  /// Routes GitHub requests through an explicit HTTP, HTTPS, or SOCKS5 proxy.
  #[must_use]
  pub fn with_proxy_url(mut self, proxy_url: impl Into<SecretString>) -> Self {
    self.proxy_url = Some(proxy_url.into());
    self
  }
}

/// Unified provider configuration enum for config-file-driven setup via [`crate::Rath::from_configs`].
#[non_exhaustive]
#[derive(Clone)]
pub enum ProviderConfig {
  /// Telegram Login OIDC provider configuration.
  #[cfg(feature = "telegram")]
  Telegram(TelegramConfig),
  /// Yandex ID OAuth 2.0 provider configuration.
  #[cfg(feature = "yandex")]
  Yandex(YandexConfig),
  /// VK ID (including OK.ru and Mail.ru) PKCE OAuth 2.1 provider configuration.
  #[cfg(feature = "vkid")]
  VkId(VkIdConfig),
  /// GitHub OAuth 2.0 / GitHub Apps provider configuration.
  #[cfg(feature = "github")]
  Github(GithubConfig),
}

#[cfg(feature = "telegram")]
impl From<TelegramConfig> for ProviderConfig {
  fn from(config: TelegramConfig) -> Self {
    Self::Telegram(config)
  }
}

#[cfg(feature = "yandex")]
impl From<YandexConfig> for ProviderConfig {
  fn from(config: YandexConfig) -> Self {
    Self::Yandex(config)
  }
}

#[cfg(feature = "vkid")]
impl From<VkIdConfig> for ProviderConfig {
  fn from(config: VkIdConfig) -> Self {
    Self::VkId(config)
  }
}

#[cfg(feature = "github")]
impl From<GithubConfig> for ProviderConfig {
  fn from(config: GithubConfig) -> Self {
    Self::Github(config)
  }
}
