use std::{borrow::Cow, time::Duration};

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
const VKID_MIN_STATE_LEN: usize = 32;
const VKID_MAX_DEVICE_ID_LEN: usize = 1024;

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
      default_scope: join_scopes(config.scopes.iter().map(String::as_str)).into_boxed_str(),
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
    if !is_valid_vkid_state(request.state.as_str()) {
      return Err(RathError::InvalidFlow);
    }

    let owned_scope;
    let scope = if let Some(scopes) = request.scopes {
      owned_scope = join_scopes(scopes.iter().copied());
      owned_scope.as_str()
    } else {
      self.default_scope.as_ref()
    };

    let mut lang_buf = [0_u8; 5];
    let mut stack_extras = [("", ""); 4];
    let mut stack_len = 0_usize;

    stack_extras[stack_len] = ("provider", service.as_str());
    stack_len += 1;
    if let Some(selected_lang) = lang_id.or(self.default_lang_id) {
      stack_extras[stack_len] = ("lang_id", format_u16(selected_lang, &mut lang_buf));
      stack_len += 1;
    }
    if let Some(selected_scheme) = scheme.or(self.default_scheme) {
      stack_extras[stack_len] = ("scheme", selected_scheme.as_str());
      stack_len += 1;
    }
    if let Some(selected_prompt) = prompt.or(self.default_prompt) {
      stack_extras[stack_len] = ("prompt", selected_prompt.as_str());
      stack_len += 1;
    }

    let combined_extras;
    let extra_params = if request.extra_params.is_empty() {
      &stack_extras[..stack_len]
    } else {
      combined_extras = stack_extras[..stack_len]
        .iter()
        .chain(request.extra_params.iter())
        .copied()
        .collect::<Vec<_>>();
      combined_extras.as_slice()
    };

    build_authorization_url(&AuthUrlParams {
      base: &self.authorization_url,
      client_id: &self.client_id,
      redirect_uri: request.redirect_uri,
      scope: (!scope.is_empty()).then_some(scope),
      state: request.state,
      pkce_challenge: Some(request.pkce_challenge),
      nonce: None,
      extra_params,
    })
  }

  pub(crate) async fn authenticate(
    &self,
    request: ExchangeRequest<'_>,
  ) -> Result<ExchangeResult, RathError> {
    let CallbackCode::VkId { code, device_id } = request.callback else {
      return Err(RathError::InvalidFlow);
    };
    if code.is_empty() || !is_valid_vkid_state(request.state.as_str()) {
      return Err(RathError::InvalidFlow);
    }
    let device_id = validate_device_id(device_id.as_deref())?;
    let client_ip = validate_client_ip(request.client_ip)?;

    let mut form = [("", ""); 9];
    let mut len = 0_usize;
    form[len] = ("grant_type", "authorization_code");
    len += 1;
    form[len] = ("code", code.as_str());
    len += 1;
    form[len] = ("code_verifier", request.pkce_verifier.as_str());
    len += 1;
    form[len] = ("client_id", self.client_id.as_ref());
    len += 1;
    form[len] = ("redirect_uri", request.redirect_uri);
    len += 1;
    form[len] = ("device_id", device_id);
    len += 1;
    form[len] = ("state", request.state.as_str());
    len += 1;
    if let Some(ref svc) = self.service_token {
      form[len] = ("service_token", svc.expose_secret());
      len += 1;
    }
    if let Some(ip) = client_ip {
      form[len] = ("ip", ip);
      len += 1;
    }

    let body = exchange_token(
      ProviderKind::VkId,
      self
        .client
        .post(self.token_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&form[..len]),
    )
    .await?;

    let token = decode_token_response(&body, request.state.as_str())?;
    let profile_body = fetch_user_info_bytes(
      ProviderKind::VkId,
      self
        .client
        .post(self.user_info_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&[
          ("client_id", self.client_id.as_ref()),
          ("access_token", token.access_token.as_ref()),
        ]),
    )
    .await?;

    let identity = parse_user_info(token.user_id, token.user_id.to_string(), &profile_body)?;
    let tokens = TokenSet {
      access_token: cow_to_secret(token.access_token),
      token_type: token
        .token_type
        .map_or_else(|| "Bearer".to_owned(), Cow::into_owned),
      expires_in: token.expires_in.map(Duration::from_secs),
      refresh_token: token.refresh_token.map(cow_to_secret),
      refresh_token_expires_in: None,
      id_token: token.id_token.map(cow_to_secret),
      scopes: split_scopes(token.scope.as_deref()),
    };

    Ok(ExchangeResult { identity, tokens })
  }

  pub(crate) async fn refresh_token(
    &self,
    request: RefreshTokenRequest<'_>,
  ) -> Result<TokenSet, RathError> {
    let device_id = validate_device_id(request.device_id)?;
    let refresh_token = request.refresh_token.expose_secret();
    if !is_valid_access_token(refresh_token) {
      return Err(RathError::InvalidFlow);
    }
    if let Some(state) = request.state
      && !is_valid_vkid_state(state.as_str())
    {
      return Err(RathError::InvalidFlow);
    }
    let client_ip = validate_client_ip(request.client_ip)?;

    let scope_owned = request
      .scopes
      .map(|scopes| join_scopes(scopes.iter().copied()));
    let mut form = [("", ""); 7];
    let mut len = 0_usize;
    form[len] = ("grant_type", "refresh_token");
    len += 1;
    form[len] = ("refresh_token", refresh_token);
    len += 1;
    form[len] = ("client_id", self.client_id.as_ref());
    len += 1;
    form[len] = ("device_id", device_id);
    len += 1;
    if let Some(state) = request.state {
      form[len] = ("state", state.as_str());
      len += 1;
    }
    if let Some(ip) = client_ip {
      form[len] = ("ip", ip);
      len += 1;
    }
    if let Some(ref scope) = scope_owned
      && !scope.is_empty()
    {
      form[len] = ("scope", scope.as_str());
      len += 1;
    }

    let body = exchange_token(
      ProviderKind::VkId,
      self
        .client
        .post(self.token_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&form[..len]),
    )
    .await?;

    let token = decode_refresh_response(&body, request.state.map(crate::CsrfState::as_str))?;
    Ok(TokenSet {
      access_token: cow_to_secret(token.access_token),
      token_type: token
        .token_type
        .map_or_else(|| "Bearer".to_owned(), Cow::into_owned),
      expires_in: token.expires_in.map(Duration::from_secs),
      refresh_token: token.refresh_token.map(cow_to_secret),
      refresh_token_expires_in: None,
      id_token: token.id_token.map(cow_to_secret),
      scopes: split_scopes(token.scope.as_deref()),
    })
  }

  pub(crate) async fn revoke_token(&self, access_token: &SecretString) -> Result<(), RathError> {
    self.post_token_action(&self.revoke_url, access_token).await
  }

  pub(crate) async fn logout(&self, access_token: &SecretString) -> Result<(), RathError> {
    self.post_token_action(&self.logout_url, access_token).await
  }

  async fn post_token_action(
    &self,
    url: &Url,
    access_token: &SecretString,
  ) -> Result<(), RathError> {
    let raw_token = access_token.expose_secret();
    if !is_valid_access_token(raw_token) {
      return Err(RathError::InvalidFlow);
    }

    let body = exchange_token(
      ProviderKind::VkId,
      self
        .client
        .post(url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&[
          ("client_id", self.client_id.as_ref()),
          ("access_token", raw_token),
        ]),
    )
    .await?;

    parse_action_response(&body)
  }
}

fn is_valid_vkid_state(state: &str) -> bool {
  state.len() >= VKID_MIN_STATE_LEN
    && state
      .bytes()
      .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn validate_device_id(device_id: Option<&str>) -> Result<&str, RathError> {
  device_id
    .filter(|value| !value.is_empty() && value.len() <= VKID_MAX_DEVICE_ID_LEN)
    .ok_or(RathError::InvalidFlow)
}

fn validate_client_ip(client_ip: Option<&str>) -> Result<Option<&str>, RathError> {
  client_ip
    .map(|raw| {
      let trimmed = raw.trim();
      if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(RathError::InvalidFlow);
      }
      Ok(trimmed)
    })
    .transpose()
}

fn join_scopes<'a>(scopes: impl IntoIterator<Item = &'a str>) -> String {
  let mut out = String::new();
  for scope in scopes {
    let trimmed = scope.trim();
    if trimmed.is_empty() {
      continue;
    }
    if !out.is_empty() {
      out.push(' ');
    }
    out.push_str(trimmed);
  }
  out
}

fn format_u16(mut value: u16, buf: &mut [u8; 5]) -> &str {
  let mut index = buf.len();
  loop {
    index -= 1;
    let digit = u8::try_from(value % 10).unwrap_or(0);
    buf[index] = b'0' + digit;
    value /= 10;
    if value == 0 {
      break;
    }
  }
  std::str::from_utf8(&buf[index..]).unwrap_or_default()
}

fn cow_to_secret(value: Cow<'_, str>) -> SecretString {
  match value {
    Cow::Borrowed(text) => SecretString::from(text),
    Cow::Owned(text) => SecretString::from(text),
  }
}

#[derive(Deserialize)]
struct VkIdTokenResponse<'a> {
  #[serde(borrow)]
  access_token: Cow<'a, str>,
  #[serde(borrow)]
  state: Cow<'a, str>,
  #[serde(default, borrow)]
  token_type: Option<Cow<'a, str>>,
  user_id: u64,
  #[serde(default)]
  expires_in: Option<u64>,
  #[serde(default, borrow)]
  refresh_token: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  id_token: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  scope: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct VkIdRefreshResponse<'a> {
  #[serde(borrow)]
  access_token: Cow<'a, str>,
  #[serde(default, borrow)]
  state: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  token_type: Option<Cow<'a, str>>,
  #[serde(default)]
  expires_in: Option<u64>,
  #[serde(default, borrow)]
  refresh_token: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  id_token: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  scope: Option<Cow<'a, str>>,
}

fn decode_token_response<'a>(
  encoded: &'a [u8],
  expected_state: &str,
) -> Result<VkIdTokenResponse<'a>, RathError> {
  let Ok(token) = serde_json::from_slice::<VkIdTokenResponse<'a>>(encoded) else {
    if let Some(error) = decode_oauth_200_error(ProviderKind::VkId, encoded) {
      return Err(error);
    }
    warn!("VK ID token response could not be decoded");
    return Err(RathError::InvalidProviderResponse);
  };

  if token.state.as_ref() != expected_state {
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

fn decode_refresh_response<'a>(
  encoded: &'a [u8],
  expected_state: Option<&str>,
) -> Result<VkIdRefreshResponse<'a>, RathError> {
  let Ok(token) = serde_json::from_slice::<VkIdRefreshResponse<'a>>(encoded) else {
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
struct VkIdActionResponse<'a> {
  #[serde(default)]
  response: Option<u8>,
  #[serde(default, borrow)]
  error: Option<Cow<'a, str>>,
}

fn parse_action_response(encoded: &[u8]) -> Result<(), RathError> {
  if encoded.is_empty() {
    return Ok(());
  }

  let Ok(action) = serde_json::from_slice::<VkIdActionResponse<'_>>(encoded) else {
    if let Some(err) = decode_oauth_200_error(ProviderKind::VkId, encoded) {
      return Err(err);
    }
    return Err(RathError::InvalidProviderResponse);
  };

  if action.error.is_some() {
    return Err(
      decode_oauth_200_error(ProviderKind::VkId, encoded)
        .unwrap_or(RathError::InvalidProviderResponse),
    );
  }

  if action.response == Some(0) {
    return Err(RathError::ProviderRejected {
      code: None,
      status: Some(200),
    });
  }

  Ok(())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum VkIdUserId<'a> {
  Number(u64),
  Str(#[serde(borrow)] Cow<'a, str>),
  Other(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
struct VkIdUserInfoEnvelope<'a> {
  #[serde(default, borrow)]
  error: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  user: Option<VkIdUser<'a>>,
}

#[derive(Deserialize)]
struct VkIdUser<'a> {
  #[serde(default, borrow)]
  user_id: Option<VkIdUserId<'a>>,
  #[serde(default, borrow)]
  first_name: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  last_name: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  avatar: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  email: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  phone: Option<Cow<'a, str>>,
  #[serde(default)]
  verified: Option<bool>,
}

fn parse_user_info(
  expected_user_id: u64,
  subject: String,
  encoded: &[u8],
) -> Result<VerifiedIdentity, RathError> {
  let Ok(envelope) = serde_json::from_slice::<VkIdUserInfoEnvelope<'_>>(encoded) else {
    if let Some(err) = decode_oauth_200_error(ProviderKind::VkId, encoded) {
      return Err(err);
    }
    return Err(RathError::InvalidProviderResponse);
  };

  if envelope.error.is_some() {
    return Err(
      decode_oauth_200_error(ProviderKind::VkId, encoded)
        .unwrap_or(RathError::InvalidProviderResponse),
    );
  }

  let user = envelope.user.ok_or(RathError::InvalidIdentity)?;
  if let Some(raw_user_id) = user.user_id {
    let matches = match raw_user_id {
      VkIdUserId::Number(id) => id == expected_user_id,
      VkIdUserId::Str(text) => text.trim() == subject,
      VkIdUserId::Other(_) => false,
    };
    if !matches {
      return Err(RathError::InvalidIdentity);
    }
  }

  let first = user
    .first_name
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let last = user
    .last_name
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty());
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
    subject,
    provider_numeric_id: None,
    display_name,
    username: None,
    avatar_url: trim_non_empty(user.avatar.as_deref()),
    email: trim_non_empty(user.email.as_deref()),
    email_verified: None,
    phone: trim_non_empty(user.phone.as_deref()),
    phone_verified: None,
    verified: user.verified,
  })
}

#[cfg(test)]
mod tests {
  use std::borrow::Cow;

  use reqwest::Client;
  use secrecy::ExposeSecret as _;

  use super::{VkIdProvider, cow_to_secret, parse_action_response, parse_user_info};
  use crate::{
    config::VkIdConfig,
    error::{OAuthErrorCode, RathError},
    pkce::{CsrfState, PkcePair},
    types::{AuthorizationRequest, AuthorizationStart, CallbackCode, ExchangeRequest},
  };

  #[tokio::test]
  async fn vkid_provider_defensive_guards_and_error_fallbacks() {
    let provider = VkIdProvider::new(Client::new(), &VkIdConfig::new("51800001"))
      .expect("VK ID provider builds");
    let state = CsrfState::generate();
    let pkce = PkcePair::generate();

    assert_eq!(
      provider
        .authorization_url(AuthorizationRequest::new(
          &AuthorizationStart::telegram(),
          "https://app.example/cb",
          &state,
          pkce.challenge(),
        ))
        .err(),
      Some(RathError::InvalidFlow)
    );
    let wrong_cb = CallbackCode::Telegram { code: "c".into() };
    assert_eq!(
      provider
        .authenticate(ExchangeRequest::new(
          &wrong_cb,
          "https://app.example/cb",
          &state,
          pkce.verifier(),
        ))
        .await
        .err(),
      Some(RathError::InvalidFlow)
    );

    assert_eq!(
      cow_to_secret(Cow::Owned("owned-tok".into())).expose_secret(),
      "owned-tok"
    );
    assert_eq!(
      parse_action_response(br#"{"error":"invalid_token","response":"bad"}"#),
      Err(RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidToken),
        status: Some(200),
      })
    );
    assert_eq!(
      parse_user_info(1, "1".into(), br#"{"error":"invalid_token","user":"bad"}"#),
      Err(RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidToken),
        status: Some(200),
      })
    );
  }
}
