//! Typed provider configuration builders for [`crate::RathBuilder`].

use std::sync::Arc;

use secrecy::SecretString;

use crate::jwks::JwksFetcher;

/// Configuration for Telegram Login (OIDC + RS256 ID token + JWKS verification).
#[derive(Clone)]
pub struct TelegramConfig {
  /// OAuth client identifier issued by `BotFather`.
  pub client_id: String,
  /// OAuth client secret sent via HTTP Basic authentication to the token endpoint.
  pub client_secret: SecretString,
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

impl TelegramConfig {
  /// Creates a Telegram configuration using Telegram's default production OIDC endpoints.
  #[must_use]
  pub fn new(client_id: impl Into<String>, client_secret: impl Into<SecretString>) -> Self {
    Self {
      client_id: client_id.into(),
      client_secret: client_secret.into(),
      authorization_url: None,
      token_url: None,
      jwks_url: None,
      proxy_url: None,
      jwks_fetcher: None,
    }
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

  /// Injects a custom [`JwksFetcher`] instead of the default HTTP fetcher (useful for tests or custom caching).
  #[must_use]
  pub fn with_jwks_fetcher(mut self, fetcher: Arc<dyn JwksFetcher>) -> Self {
    self.jwks_fetcher = Some(fetcher);
    self
  }
}

/// Configuration for Yandex ID OAuth 2.0 login.
#[derive(Clone)]
pub struct YandexConfig {
  /// OAuth client identifier registered in Yandex OAuth.
  pub client_id: String,
  /// OAuth client secret used during authorization-code exchange.
  pub client_secret: SecretString,
  /// Optional override for Yandex's authorization endpoint (HTTPS or loopback HTTP only).
  pub authorization_url: Option<String>,
  /// Optional override for Yandex's token endpoint (HTTPS or loopback HTTP only).
  pub token_url: Option<String>,
  /// Optional override for Yandex's user-info endpoint (HTTPS or loopback HTTP only).
  pub user_info_url: Option<String>,
}

impl YandexConfig {
  /// Creates a Yandex ID configuration using Yandex's default production endpoints.
  #[must_use]
  pub fn new(client_id: impl Into<String>, client_secret: impl Into<SecretString>) -> Self {
    Self {
      client_id: client_id.into(),
      client_secret: client_secret.into(),
      authorization_url: None,
      token_url: None,
      user_info_url: None,
    }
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
}

/// Configuration for VK ID (and OK.ru / Mail.ru sub-providers) PKCE OAuth 2.1 login.
#[derive(Clone)]
pub struct VkIdConfig {
  /// Public VK ID application identifier (PKCE-protected, no client secret).
  pub client_id: String,
  /// Optional override for VK ID's authorization endpoint (HTTPS or loopback HTTP only).
  pub authorization_url: Option<String>,
  /// Optional override for VK ID's token endpoint (HTTPS or loopback HTTP only).
  pub token_url: Option<String>,
  /// Optional override for VK ID's user-info endpoint (HTTPS or loopback HTTP only).
  pub user_info_url: Option<String>,
}

impl VkIdConfig {
  /// Creates a VK ID configuration using VK ID's default production endpoints.
  #[must_use]
  pub fn new(client_id: impl Into<String>) -> Self {
    Self {
      client_id: client_id.into(),
      authorization_url: None,
      token_url: None,
      user_info_url: None,
    }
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
}

/// Configuration for GitHub OAuth 2.0 login.
#[derive(Clone)]
pub struct GithubConfig {
  /// OAuth client identifier registered in GitHub.
  pub client_id: String,
  /// OAuth client secret used during authorization-code exchange.
  pub client_secret: SecretString,
  /// Optional override for GitHub's authorization endpoint (HTTPS or loopback HTTP only).
  pub authorization_url: Option<String>,
  /// Optional override for GitHub's token endpoint (HTTPS or loopback HTTP only).
  pub token_url: Option<String>,
  /// Optional override for GitHub's user-info endpoint (HTTPS or loopback HTTP only).
  pub user_info_url: Option<String>,
  /// Custom `User-Agent` header sent to GitHub's API; defaults to `"rath"`.
  pub user_agent: Option<String>,
}

impl GithubConfig {
  /// Creates a GitHub configuration using GitHub's default production endpoints.
  #[must_use]
  pub fn new(client_id: impl Into<String>, client_secret: impl Into<SecretString>) -> Self {
    Self {
      client_id: client_id.into(),
      client_secret: client_secret.into(),
      authorization_url: None,
      token_url: None,
      user_info_url: None,
      user_agent: None,
    }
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

  /// Sets the `User-Agent` header sent to GitHub's API (defaults to `"rath"`).
  #[must_use]
  pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
    self.user_agent = Some(user_agent.into());
    self
  }
}

/// Unified provider configuration enum for config-file-driven setup via [`crate::Rath::from_configs`].
#[derive(Clone)]
pub enum ProviderConfig {
  /// Telegram Login OIDC provider configuration.
  Telegram(TelegramConfig),
  /// Yandex ID OAuth 2.0 provider configuration.
  Yandex(YandexConfig),
  /// VK ID (including OK.ru and Mail.ru) PKCE OAuth 2.1 provider configuration.
  VkId(VkIdConfig),
  /// GitHub OAuth 2.0 provider configuration.
  Github(GithubConfig),
}

impl From<TelegramConfig> for ProviderConfig {
  fn from(config: TelegramConfig) -> Self {
    Self::Telegram(config)
  }
}

impl From<YandexConfig> for ProviderConfig {
  fn from(config: YandexConfig) -> Self {
    Self::Yandex(config)
  }
}

impl From<VkIdConfig> for ProviderConfig {
  fn from(config: VkIdConfig) -> Self {
    Self::VkId(config)
  }
}

impl From<GithubConfig> for ProviderConfig {
  fn from(config: GithubConfig) -> Self {
    Self::Github(config)
  }
}

#[cfg(test)]
mod tests {
  use secrecy::ExposeSecret;

  use super::{GithubConfig, ProviderConfig, TelegramConfig, VkIdConfig, YandexConfig};

  #[test]
  fn provider_config_builders_populate_overrides_and_convert_into_enum() {
    let tg = TelegramConfig::new("tg-id", "tg-secret")
      .with_authorization_url("https://tg.example/auth")
      .with_token_url("https://tg.example/token")
      .with_jwks_url("https://tg.example/jwks")
      .with_proxy_url("http://127.0.0.1:8080");
    assert_eq!(
      tg.authorization_url.as_deref(),
      Some("https://tg.example/auth")
    );
    assert_eq!(tg.token_url.as_deref(), Some("https://tg.example/token"));
    assert_eq!(tg.jwks_url.as_deref(), Some("https://tg.example/jwks"));
    assert_eq!(
      tg.proxy_url.as_ref().map(ExposeSecret::expose_secret),
      Some("http://127.0.0.1:8080")
    );
    assert!(matches!(
      ProviderConfig::from(tg),
      ProviderConfig::Telegram(_)
    ));

    let ya = YandexConfig::new("ya-id", "ya-secret")
      .with_authorization_url("https://ya.example/auth")
      .with_token_url("https://ya.example/token")
      .with_user_info_url("https://ya.example/info");
    assert_eq!(
      ya.authorization_url.as_deref(),
      Some("https://ya.example/auth")
    );
    assert_eq!(ya.token_url.as_deref(), Some("https://ya.example/token"));
    assert_eq!(ya.user_info_url.as_deref(), Some("https://ya.example/info"));
    assert!(matches!(
      ProviderConfig::from(ya),
      ProviderConfig::Yandex(_)
    ));

    let vk = VkIdConfig::new("vk-id")
      .with_authorization_url("https://vk.example/auth")
      .with_token_url("https://vk.example/token")
      .with_user_info_url("https://vk.example/info");
    assert_eq!(
      vk.authorization_url.as_deref(),
      Some("https://vk.example/auth")
    );
    assert_eq!(vk.token_url.as_deref(), Some("https://vk.example/token"));
    assert_eq!(vk.user_info_url.as_deref(), Some("https://vk.example/info"));
    assert!(matches!(ProviderConfig::from(vk), ProviderConfig::VkId(_)));

    let gh = GithubConfig::new("gh-id", "gh-secret")
      .with_authorization_url("https://gh.example/auth")
      .with_token_url("https://gh.example/token")
      .with_user_info_url("https://gh.example/info")
      .with_user_agent("custom-agent");
    assert_eq!(
      gh.authorization_url.as_deref(),
      Some("https://gh.example/auth")
    );
    assert_eq!(gh.token_url.as_deref(), Some("https://gh.example/token"));
    assert_eq!(gh.user_info_url.as_deref(), Some("https://gh.example/info"));
    assert_eq!(gh.user_agent.as_deref(), Some("custom-agent"));
    assert!(matches!(
      ProviderConfig::from(gh),
      ProviderConfig::Github(_)
    ));
  }
}
