pub(crate) mod oauth;
pub(crate) mod telegram;
pub(crate) mod vkid;

use url::Url;

use crate::{
  config::ProviderConfig,
  error::RathError,
  http::build_http_client,
  types::{
    AuthorizationRequest, AuthorizationStart, CallbackCode, ExchangeRequest, ProviderKind,
    VerifiedIdentity,
  },
};

pub(crate) enum Provider {
  Telegram(Box<telegram::TelegramProvider>),
  Yandex(oauth::OAuthProvider),
  VkId(vkid::VkIdProvider),
  Github(oauth::OAuthProvider),
}

impl Provider {
  pub(crate) fn from_config(
    config: &ProviderConfig,
    direct_client: &mut Option<reqwest::Client>,
  ) -> Result<Self, RathError> {
    match config {
      ProviderConfig::Telegram(cfg) => {
        let client = match cfg.proxy_url.as_ref() {
          Some(proxy) => build_http_client(Some(proxy))?,
          None => shared_direct_client(direct_client)?,
        };
        Ok(Self::Telegram(Box::new(telegram::TelegramProvider::new(
          client, cfg,
        )?)))
      }

      ProviderConfig::Yandex(cfg) => Ok(Self::Yandex(oauth::OAuthProvider::from_yandex(
        shared_direct_client(direct_client)?,
        cfg,
      )?)),

      ProviderConfig::VkId(cfg) => Ok(Self::VkId(vkid::VkIdProvider::new(
        shared_direct_client(direct_client)?,
        cfg,
      )?)),

      ProviderConfig::Github(cfg) => Ok(Self::Github(oauth::OAuthProvider::from_github(
        shared_direct_client(direct_client)?,
        cfg,
      )?)),
    }
  }

  pub(crate) const fn kind(&self) -> ProviderKind {
    match self {
      Self::Telegram(_) => ProviderKind::Telegram,
      Self::Yandex(_) => ProviderKind::Yandex,
      Self::VkId(_) => ProviderKind::VkId,
      Self::Github(_) => ProviderKind::Github,
    }
  }

  pub(crate) fn authorization_url(
    &self,
    request: AuthorizationRequest<'_>,
  ) -> Result<Url, RathError> {
    let AuthorizationRequest {
      start,
      redirect_uri,
      state,
      pkce_verifier,
      nonce,
    } = request;

    match (self, start) {
      (Self::Telegram(provider), AuthorizationStart::Telegram) => {
        Ok(provider.authorization_url(redirect_uri, state, pkce_verifier, nonce))
      }

      (Self::Yandex(provider), AuthorizationStart::Yandex)
      | (Self::Github(provider), AuthorizationStart::Github) => {
        Ok(provider.authorization_url(redirect_uri, state, pkce_verifier))
      }

      (Self::VkId(provider), AuthorizationStart::VkId { service }) => {
        Ok(provider.authorization_url(redirect_uri, state, pkce_verifier, service))
      }

      _ => Err(RathError::InvalidFlow),
    }
  }

  pub(crate) async fn exchange(
    &self,
    request: ExchangeRequest<'_>,
  ) -> Result<VerifiedIdentity, RathError> {
    let ExchangeRequest {
      callback,
      redirect_uri,
      state,
      pkce_verifier,
      nonce,
    } = request;

    match (self, callback) {
      (Self::Telegram(provider), CallbackCode::Telegram { code }) => {
        provider
          .authenticate(redirect_uri, code, pkce_verifier, nonce)
          .await
      }

      (Self::Yandex(provider), CallbackCode::Yandex { code })
      | (Self::Github(provider), CallbackCode::Github { code }) => {
        provider
          .authenticate(redirect_uri, code, pkce_verifier)
          .await
      }

      (Self::VkId(provider), CallbackCode::VkId { code, device_id }) => {
        provider
          .authenticate(
            redirect_uri,
            code,
            pkce_verifier,
            state,
            device_id.as_deref(),
          )
          .await
      }

      _ => Err(RathError::InvalidFlow),
    }
  }
}

fn shared_direct_client(slot: &mut Option<reqwest::Client>) -> Result<reqwest::Client, RathError> {
  if let Some(client) = slot {
    return Ok(client.clone());
  }

  let client = build_http_client(None)?;
  *slot = Some(client.clone());
  Ok(client)
}
