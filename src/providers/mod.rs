#[cfg(feature = "github")]
pub(crate) mod github;
#[cfg(feature = "telegram")]
pub(crate) mod telegram;
#[cfg(feature = "vkid")]
pub(crate) mod vkid;
#[cfg(feature = "yandex")]
pub(crate) mod yandex;

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
use secrecy::SecretString;
use url::Url;

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
use crate::types::ProviderKind;
#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
use crate::{config::ProviderConfig, http::build_http_client};
use crate::{
  error::RathError,
  types::{
    AuthorizationRequest, ExchangeRequest, ExchangeResult, RefreshTokenRequest, RevokeTokenRequest,
    TokenSet,
  },
};
#[cfg(feature = "telegram")]
use crate::{pkce::Nonce, types::VerifiedIdentity};

pub(crate) enum Provider {
  #[cfg(feature = "telegram")]
  Telegram(Box<telegram::TelegramProvider>),
  #[cfg(feature = "yandex")]
  Yandex(yandex::YandexProvider),
  #[cfg(feature = "vkid")]
  VkId(vkid::VkIdProvider),
  #[cfg(feature = "github")]
  Github(github::GithubProvider),
}

impl Provider {
  #[cfg(any(
    feature = "telegram",
    feature = "yandex",
    feature = "vkid",
    feature = "github"
  ))]
  pub(crate) fn from_config(
    config: &ProviderConfig,
    direct_client: &mut Option<reqwest::Client>,
  ) -> Result<Self, RathError> {
    match config {
      #[cfg(feature = "telegram")]
      ProviderConfig::Telegram(cfg) => {
        let client = resolve_client(cfg.proxy_url.as_ref(), direct_client)?;
        Ok(Self::Telegram(Box::new(telegram::TelegramProvider::new(
          client, cfg,
        )?)))
      }

      #[cfg(feature = "yandex")]
      ProviderConfig::Yandex(cfg) => {
        let client = resolve_client(cfg.proxy_url.as_ref(), direct_client)?;
        Ok(Self::Yandex(yandex::YandexProvider::new(client, cfg)?))
      }

      #[cfg(feature = "vkid")]
      ProviderConfig::VkId(cfg) => {
        let client = resolve_client(cfg.proxy_url.as_ref(), direct_client)?;
        Ok(Self::VkId(vkid::VkIdProvider::new(client, cfg)?))
      }

      #[cfg(feature = "github")]
      ProviderConfig::Github(cfg) => {
        let client = resolve_client(cfg.proxy_url.as_ref(), direct_client)?;
        Ok(Self::Github(github::GithubProvider::new(client, cfg)?))
      }
    }
  }

  #[cfg(any(
    feature = "telegram",
    feature = "yandex",
    feature = "vkid",
    feature = "github"
  ))]
  pub(crate) const fn kind(&self) -> ProviderKind {
    match *self {
      #[cfg(feature = "telegram")]
      Self::Telegram(_) => ProviderKind::Telegram,
      #[cfg(feature = "yandex")]
      Self::Yandex(_) => ProviderKind::Yandex,
      #[cfg(feature = "vkid")]
      Self::VkId(_) => ProviderKind::VkId,
      #[cfg(feature = "github")]
      Self::Github(_) => ProviderKind::Github,
    }
  }

  pub(crate) fn authorization_url(
    &self,
    request: AuthorizationRequest<'_>,
  ) -> Result<Url, RathError> {
    let _ = request;
    match *self {
      #[cfg(feature = "telegram")]
      Self::Telegram(ref provider) => provider.authorization_url(request),
      #[cfg(feature = "yandex")]
      Self::Yandex(ref provider) => provider.authorization_url(request),
      #[cfg(feature = "vkid")]
      Self::VkId(ref provider) => provider.authorization_url(request),
      #[cfg(feature = "github")]
      Self::Github(ref provider) => provider.authorization_url(request),
    }
  }

  pub(crate) async fn exchange(
    &self,
    request: ExchangeRequest<'_>,
  ) -> Result<ExchangeResult, RathError> {
    let _ = request;
    #[cfg(not(any(
      feature = "telegram",
      feature = "yandex",
      feature = "vkid",
      feature = "github"
    )))]
    {
      let _ = self;
      std::future::ready(Err(RathError::ProviderNotFound)).await
    }
    #[cfg(any(
      feature = "telegram",
      feature = "yandex",
      feature = "vkid",
      feature = "github"
    ))]
    match self {
      #[cfg(feature = "telegram")]
      Self::Telegram(provider) => provider.authenticate(request).await,
      #[cfg(feature = "yandex")]
      Self::Yandex(provider) => provider.authenticate(request).await,
      #[cfg(feature = "vkid")]
      Self::VkId(provider) => provider.authenticate(request).await,
      #[cfg(feature = "github")]
      Self::Github(provider) => provider.authenticate(request).await,
    }
  }

  #[cfg(feature = "telegram")]
  pub(crate) async fn verify_telegram_id_token(
    &self,
    id_token: &str,
    nonce: &Nonce,
  ) -> Result<VerifiedIdentity, RathError> {
    match self {
      Self::Telegram(provider) => provider.verify_id_token(id_token, nonce).await,
      #[cfg(any(feature = "yandex", feature = "vkid", feature = "github"))]
      _ => Err(RathError::InvalidFlow),
    }
  }

  pub(crate) async fn refresh_token(
    &self,
    request: RefreshTokenRequest<'_>,
  ) -> Result<TokenSet, RathError> {
    let _ = request;
    #[cfg(not(any(feature = "yandex", feature = "vkid", feature = "github")))]
    {
      let _ = self;
      std::future::ready(Err(RathError::UnsupportedOperation)).await
    }
    #[cfg(any(feature = "yandex", feature = "vkid", feature = "github"))]
    match self {
      #[cfg(feature = "telegram")]
      Self::Telegram(_) => Err(RathError::UnsupportedOperation),
      #[cfg(feature = "yandex")]
      Self::Yandex(provider) => provider.refresh_token(request).await,
      #[cfg(feature = "vkid")]
      Self::VkId(provider) => provider.refresh_token(request).await,
      #[cfg(feature = "github")]
      Self::Github(provider) => provider.refresh_token(request).await,
    }
  }

  pub(crate) async fn revoke_token(
    &self,
    request: RevokeTokenRequest<'_>,
  ) -> Result<(), RathError> {
    let _ = request;
    #[cfg(not(any(feature = "yandex", feature = "vkid")))]
    {
      let _ = self;
      std::future::ready(Err(RathError::UnsupportedOperation)).await
    }
    #[cfg(any(feature = "yandex", feature = "vkid"))]
    match self {
      #[cfg(feature = "telegram")]
      Self::Telegram(_) => Err(RathError::UnsupportedOperation),
      #[cfg(feature = "yandex")]
      Self::Yandex(provider) => provider.revoke_token(request.access_token).await,
      #[cfg(feature = "vkid")]
      Self::VkId(provider) => provider.revoke_token(request.access_token).await,
      #[cfg(feature = "github")]
      Self::Github(_) => Err(RathError::UnsupportedOperation),
    }
  }

  #[cfg(feature = "vkid")]
  pub(crate) async fn logout_vkid(&self, access_token: &SecretString) -> Result<(), RathError> {
    match self {
      Self::VkId(provider) => provider.logout(access_token).await,
      #[cfg(any(feature = "telegram", feature = "yandex", feature = "github"))]
      _ => Err(RathError::InvalidFlow),
    }
  }
}

#[cfg(any(
  feature = "telegram",
  feature = "yandex",
  feature = "vkid",
  feature = "github"
))]
fn resolve_client(
  proxy_url: Option<&SecretString>,
  direct_slot: &mut Option<reqwest::Client>,
) -> Result<reqwest::Client, RathError> {
  if let Some(proxy) = proxy_url {
    return build_http_client(Some(proxy));
  }
  if let Some(client) = direct_slot {
    return Ok(client.clone());
  }
  let client = build_http_client(None)?;
  *direct_slot = Some(client.clone());
  Ok(client)
}
