use std::time::Duration;

use reqwest::Client;
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use tracing::warn;
use url::Url;

use crate::{
  config::VkIdConfig,
  error::RathError,
  http::{
    AuthUrlParams, build_authorization_url, decode_oauth_200_error, exchange_token,
    fetch_user_info_bytes, is_valid_access_token, parse_endpoint, split_scopes, trim_non_empty,
    validate_client_id, validate_secret,
  },
  types::{
    AuthorizationRequest, AuthorizationStart, CallbackCode, ExchangeRequest, ExchangeResult,
    ProviderKind, RefreshTokenRequest, TokenSet, VerifiedIdentity, VkIdPrompt, VkIdScheme,
  },
};

const AUTHORIZATION_URL: &str = "https://id.vk.ru/authorize";
const TOKEN_URL: &str = "https://id.vk.ru/oauth2/auth";
const USER_INFO_URL: &str = "https://id.vk.ru/oauth2/user_info";
const REVOKE_URL: &str = "https://id.vk.ru/oauth2/revoke";
const LOGOUT_URL: &str = "https://id.vk.ru/oauth2/logout";

pub(crate) struct VkIdProvider {
  client: Client,
  client_id: Box<str>,
  service_token: Option<SecretString>,
  default_scope: Box<str>,
  default_lang_id: Option<u16>,
  default_scheme: Option<VkIdScheme>,
  default_prompt: Option<VkIdPrompt>,
  authorization_url: Url,
  token_url: Url,
  user_info_url: Url,
  revoke_url: Url,
  logout_url: Url,
}

impl VkIdProvider {
  pub(crate) fn new(client: Client, config: &VkIdConfig) -> Result<Self, RathError> {
    let service_token = config
      .service_token
      .as_ref()
      .map(validate_secret)
      .transpose()?;

    Ok(Self {
      client,
      client_id: validate_client_id(&config.client_id)?,
      service_token,
      default_scope: config.scopes.join(" ").into_boxed_str(),
      default_lang_id: config.lang_id,
      default_scheme: config.scheme,
      default_prompt: config.prompt,
      authorization_url: parse_endpoint(config.authorization_url.as_deref(), AUTHORIZATION_URL)?,
      token_url: parse_endpoint(config.token_url.as_deref(), TOKEN_URL)?,
      user_info_url: parse_endpoint(config.user_info_url.as_deref(), USER_INFO_URL)?,
      revoke_url: parse_endpoint(config.revoke_url.as_deref(), REVOKE_URL)?,
      logout_url: parse_endpoint(config.logout_url.as_deref(), LOGOUT_URL)?,
    })
  }

  pub(crate) fn authorization_url(
    &self,
    request: AuthorizationRequest<'_>,
  ) -> Result<Url, RathError> {
    let AuthorizationStart::VkId {
      service,
      lang_id,
      scheme,
      prompt,
    } = *request.start
    else {
      return Err(RathError::InvalidFlow);
    };

    let owned_scope;
    let scope = if let Some(scopes) = request.scopes {
      owned_scope = scopes.join(" ");
      owned_scope.as_str()
    } else {
      self.default_scope.as_ref()
    };

    let lang_owned = lang_id.or(self.default_lang_id).map(|id| id.to_string());
    let mut extras: Vec<(&str, &str)> = Vec::with_capacity(request.extra_params.len() + 4);
    extras.push(("provider", service.as_str()));
    if let Some(ref lang) = lang_owned {
      extras.push(("lang_id", lang.as_str()));
    }
    if let Some(selected_scheme) = scheme.or(self.default_scheme) {
      extras.push(("scheme", selected_scheme.as_str()));
    }
    if let Some(selected_prompt) = prompt.or(self.default_prompt) {
      extras.push(("prompt", selected_prompt.as_str()));
    }
    extras.extend_from_slice(request.extra_params);

    build_authorization_url(&AuthUrlParams {
      base: &self.authorization_url,
      client_id: &self.client_id,
      redirect_uri: request.redirect_uri,
      scope: (!scope.is_empty()).then_some(scope),
      state: request.state,
      pkce_challenge: Some(request.pkce_challenge),
      nonce: None,
      extra_params: &extras,
    })
  }

  pub(crate) async fn authenticate(
    &self,
    request: ExchangeRequest<'_>,
  ) -> Result<ExchangeResult, RathError> {
    let CallbackCode::VkId { code, device_id } = request.callback else {
      return Err(RathError::InvalidFlow);
    };
    let device_id = device_id
      .as_deref()
      .filter(|value| !value.is_empty() && value.len() <= 1024)
      .ok_or(RathError::InvalidFlow)?;

    let mut form: Vec<(&str, &str)> = Vec::with_capacity(9);
    form.push(("grant_type", "authorization_code"));
    form.push(("code", code.as_str()));
    form.push(("code_verifier", request.pkce_verifier.as_str()));
    form.push(("client_id", self.client_id.as_ref()));
    form.push(("redirect_uri", request.redirect_uri));
    form.push(("device_id", device_id));
    form.push(("state", request.state.as_str()));
    if let Some(ref svc) = self.service_token {
      form.push(("service_token", svc.expose_secret()));
    }
    if let Some(ip) = request.client_ip {
      form.push(("ip", ip));
    }

    let body = exchange_token(
      ProviderKind::VkId,
      self
        .client
        .post(self.token_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&form),
    )
    .await?;

    let token = decode_token_response(&body, request.state.as_str())?;
    let subject = token.user_id.to_string();
    let profile_body = fetch_user_info_bytes(
      ProviderKind::VkId,
      self
        .client
        .post(self.user_info_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&[
          ("client_id", self.client_id.as_ref()),
          ("access_token", token.access_token.as_str()),
        ]),
    )
    .await?;

    let identity = parse_user_info(&subject, &profile_body)?;
    let tokens = TokenSet {
      access_token: SecretString::from(token.access_token),
      token_type: token.token_type.unwrap_or_else(|| "Bearer".to_owned()),
      expires_in: token.expires_in.map(Duration::from_secs),
      refresh_token: token.refresh_token.map(SecretString::from),
      refresh_token_expires_in: None,
      id_token: token.id_token.map(SecretString::from),
      scopes: split_scopes(token.scope.as_deref()),
    };

    Ok(ExchangeResult { identity, tokens })
  }

  pub(crate) async fn refresh_token(
    &self,
    request: RefreshTokenRequest<'_>,
  ) -> Result<TokenSet, RathError> {
    let device_id = request
      .device_id
      .filter(|value| !value.is_empty() && value.len() <= 1024)
      .ok_or(RathError::InvalidFlow)?;
    let scope_owned = request.scopes.map(|s| s.join(" "));
    let mut form: Vec<(&str, &str)> = Vec::with_capacity(7);
    form.push(("grant_type", "refresh_token"));
    form.push(("refresh_token", request.refresh_token.expose_secret()));
    form.push(("client_id", self.client_id.as_ref()));
    form.push(("device_id", device_id));
    if let Some(state) = request.state {
      form.push(("state", state.as_str()));
    }
    if let Some(ip) = request.client_ip {
      form.push(("ip", ip));
    }
    if let Some(ref scope) = scope_owned
      && !scope.is_empty()
    {
      form.push(("scope", scope.as_str()));
    }

    let body = exchange_token(
      ProviderKind::VkId,
      self
        .client
        .post(self.token_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&form),
    )
    .await?;

    let token = decode_refresh_response(&body, request.state.map(crate::CsrfState::as_str))?;
    Ok(TokenSet {
      access_token: SecretString::from(token.access_token),
      token_type: token.token_type.unwrap_or_else(|| "Bearer".to_owned()),
      expires_in: token.expires_in.map(Duration::from_secs),
      refresh_token: token.refresh_token.map(SecretString::from),
      refresh_token_expires_in: None,
      id_token: token.id_token.map(SecretString::from),
      scopes: split_scopes(token.scope.as_deref()),
    })
  }

  pub(crate) async fn revoke_token(&self, access_token: &SecretString) -> Result<(), RathError> {
    let body = exchange_token(
      ProviderKind::VkId,
      self
        .client
        .post(self.revoke_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&[
          ("client_id", self.client_id.as_ref()),
          ("access_token", access_token.expose_secret()),
        ]),
    )
    .await?;

    if let Some(err) = decode_oauth_200_error(ProviderKind::VkId, &body) {
      return Err(err);
    }
    Ok(())
  }

  pub(crate) async fn logout(&self, access_token: &SecretString) -> Result<(), RathError> {
    let body = exchange_token(
      ProviderKind::VkId,
      self
        .client
        .post(self.logout_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&[
          ("client_id", self.client_id.as_ref()),
          ("access_token", access_token.expose_secret()),
        ]),
    )
    .await?;

    if let Some(err) = decode_oauth_200_error(ProviderKind::VkId, &body) {
      return Err(err);
    }
    Ok(())
  }
}

#[derive(Debug, Deserialize)]
struct VkIdTokenResponse {
  access_token: String,
  state: String,
  #[serde(default)]
  token_type: Option<String>,
  user_id: u64,
  #[serde(default)]
  expires_in: Option<u64>,
  #[serde(default)]
  refresh_token: Option<String>,
  #[serde(default)]
  id_token: Option<String>,
  #[serde(default)]
  scope: Option<String>,
}

#[derive(Debug, Deserialize)]
struct VkIdRefreshResponse {
  access_token: String,
  #[serde(default)]
  state: Option<String>,
  #[serde(default)]
  token_type: Option<String>,
  #[serde(default)]
  expires_in: Option<u64>,
  #[serde(default)]
  refresh_token: Option<String>,
  #[serde(default)]
  id_token: Option<String>,
  #[serde(default)]
  scope: Option<String>,
}

fn decode_token_response(
  encoded: &[u8],
  expected_state: &str,
) -> Result<VkIdTokenResponse, RathError> {
  let Ok(token) = serde_json::from_slice::<VkIdTokenResponse>(encoded) else {
    if let Some(error) = decode_oauth_200_error(ProviderKind::VkId, encoded) {
      return Err(error);
    }
    warn!("VK ID token response could not be decoded");
    return Err(RathError::InvalidProviderResponse);
  };

  if token.state != expected_state {
    return Err(RathError::InvalidFlow);
  }
  if !is_valid_access_token(&token.access_token)
    || token
      .token_type
      .as_deref()
      .is_some_and(|tt| !tt.eq_ignore_ascii_case("Bearer"))
    || token.user_id == 0
  {
    return Err(RathError::InvalidProviderResponse);
  }
  Ok(token)
}

fn decode_refresh_response(
  encoded: &[u8],
  expected_state: Option<&str>,
) -> Result<VkIdRefreshResponse, RathError> {
  let Ok(token) = serde_json::from_slice::<VkIdRefreshResponse>(encoded) else {
    if let Some(error) = decode_oauth_200_error(ProviderKind::VkId, encoded) {
      return Err(error);
    }
    return Err(RathError::InvalidProviderResponse);
  };

  if let Some(expected) = expected_state
    && token.state.as_deref() != Some(expected)
  {
    return Err(RathError::InvalidFlow);
  }
  if !is_valid_access_token(&token.access_token)
    || token
      .token_type
      .as_deref()
      .is_some_and(|tt| !tt.eq_ignore_ascii_case("Bearer"))
  {
    return Err(RathError::InvalidProviderResponse);
  }
  Ok(token)
}

#[derive(Deserialize)]
struct VkIdUserInfoEnvelope<'a> {
  #[serde(borrow)]
  user: Option<VkIdUser<'a>>,
}

#[derive(Deserialize)]
struct VkIdUser<'a> {
  #[serde(default)]
  first_name: Option<&'a str>,
  #[serde(default)]
  last_name: Option<&'a str>,
  #[serde(default)]
  avatar: Option<&'a str>,
  #[serde(default)]
  email: Option<&'a str>,
  #[serde(default)]
  phone: Option<&'a str>,
  #[serde(default)]
  verified: Option<bool>,
}

fn parse_user_info(subject: &str, encoded: &[u8]) -> Result<VerifiedIdentity, RathError> {
  if let Some(err) = decode_oauth_200_error(ProviderKind::VkId, encoded) {
    return Err(err);
  }
  let envelope: VkIdUserInfoEnvelope<'_> =
    serde_json::from_slice(encoded).map_err(|_| RathError::InvalidProviderResponse)?;
  let user = envelope.user.ok_or(RathError::InvalidIdentity)?;

  let first = user.first_name.map(str::trim).filter(|s| !s.is_empty());
  let last = user.last_name.map(str::trim).filter(|s| !s.is_empty());
  let display_name = match (first, last) {
    (Some(f), Some(l)) => {
      let mut out = String::with_capacity(f.len() + 1 + l.len());
      out.push_str(f);
      out.push(' ');
      out.push_str(l);
      out
    }
    (Some(f), None) => f.to_owned(),
    (None, Some(l)) => l.to_owned(),
    (None, None) => "VK ID".to_owned(),
  };

  Ok(VerifiedIdentity {
    provider: ProviderKind::VkId,
    subject: subject.to_owned(),
    provider_numeric_id: None,
    display_name,
    username: None,
    avatar_url: trim_non_empty(user.avatar),
    email: trim_non_empty(user.email),
    email_verified: None,
    phone: trim_non_empty(user.phone),
    phone_verified: None,
    verified: user.verified,
  })
}
