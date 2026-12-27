use std::{borrow::Cow, net::IpAddr, time::Duration};

use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::value::RawValue;
use tracing::warn;
use url::Url;

use crate::{
  config::VkIdConfig,
  error::RathError,
  http::{
    AuthUrlParams, build_authorization_url, decode_oauth_200_error, decode_object, exchange_token,
    fetch_user_info, full_name, is_valid_access_token, parse_endpoint, profile_avatar,
    split_scopes, trim_non_empty, validate_client_id, validate_refresh_token, validate_secret,
  },
  pkce::CsrfState,
  types::{
    AuthorizationRequest, AuthorizationStart, CallbackCode, ExchangeRequest, ExchangeResult,
    ProviderKind, RefreshTokenRequest, TokenSet, VerifiedIdentity, VkIdPrompt, VkIdScheme,
    validate_vkid_device_id,
  },
};

const AUTHORIZATION_URL: &str = "https://id.vk.ru/authorize";
const TOKEN_URL: &str = "https://id.vk.ru/oauth2/auth";
const USER_INFO_URL: &str = "https://id.vk.ru/oauth2/user_info";
const REVOKE_URL: &str = "https://id.vk.ru/oauth2/revoke";
const LOGOUT_URL: &str = "https://id.vk.ru/oauth2/logout";
const VKID_MIN_STATE_LEN: usize = 32;
// https://id.vk.ru/about/business/go/docs/ru/vkid/latest/vk-id/connection/tokens/refresh-token
const REFRESH_TOKEN_LIFETIME: Duration = Duration::from_hours(180 * 24);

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

    build_authorization_url(&AuthUrlParams {
      base: &self.authorization_url,
      client_id: &self.client_id,
      redirect_uri: request.redirect_uri,
      scope: (!scope.is_empty()).then_some(scope),
      state: request.state,
      pkce_challenge: Some(request.pkce_challenge),
      nonce: None,
      provider_params: &stack_extras[..stack_len],
      extra_params: request.extra_params,
    })
  }

  pub(crate) async fn authenticate(
    &self,
    request: ExchangeRequest<'_>,
  ) -> Result<ExchangeResult, RathError> {
    let CallbackCode::VkId { code, device_id } = request.callback else {
      return Err(RathError::InvalidFlow);
    };
    if code.trim().is_empty()
      || !is_valid_vkid_state(request.state.as_str())
      || !uses_vkid_alphabet(request.pkce_verifier.as_str())
    {
      return Err(RathError::InvalidFlow);
    }
    let device_id = validate_vkid_device_id(device_id.as_deref())?;
    let client_ip = self.validate_client_ip(request.client_ip)?;

    let state = request.state.as_str();
    let form = [
      ("grant_type", Some("authorization_code")),
      ("code", Some(code.as_str())),
      ("code_verifier", Some(request.pkce_verifier.as_str())),
      ("client_id", Some(self.client_id.as_ref())),
      ("redirect_uri", Some(request.redirect_uri)),
      ("device_id", Some(device_id)),
      ("state", Some(state)),
      (
        "service_token",
        self.service_token.as_ref().map(ExposeSecret::expose_secret),
      ),
      ("ip", client_ip),
    ];
    let (tokens, user_id) = self.request_tokens(&form, state).await?;
    let user_id = user_id.ok_or(RathError::InvalidProviderResponse)?;
    let identity = fetch_user_info(
      ProviderKind::VkId,
      self
        .client
        .post(self.user_info_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&[
          ("client_id", self.client_id.as_ref()),
          ("access_token", tokens.access_token.expose_secret()),
        ]),
      |body, _| parse_user_info(user_id, user_id.to_string(), body),
    )
    .await?;
    Ok(ExchangeResult { identity, tokens })
  }

  pub(crate) async fn refresh_token(
    &self,
    request: RefreshTokenRequest<'_>,
  ) -> Result<TokenSet, RathError> {
    let device_id = validate_vkid_device_id(request.device_id)?;
    let refresh_token = request.refresh_token.expose_secret();
    if !is_valid_access_token(refresh_token) {
      return Err(RathError::InvalidFlow);
    }
    let generated;
    let state = if let Some(state) = request.state {
      if !is_valid_vkid_state(state.as_str()) {
        return Err(RathError::InvalidFlow);
      }
      state.as_str()
    } else {
      generated = CsrfState::generate();
      generated.as_str()
    };

    let scope = request
      .scopes
      .map(|scopes| join_scopes(scopes.iter().copied()));
    let form = [
      ("grant_type", Some("refresh_token")),
      ("refresh_token", Some(refresh_token)),
      ("client_id", Some(self.client_id.as_ref())),
      ("device_id", Some(device_id)),
      ("state", Some(state)),
      (
        "service_token",
        self.service_token.as_ref().map(ExposeSecret::expose_secret),
      ),
      ("ip", self.validate_client_ip(request.client_ip)?),
      ("scope", scope.as_deref().filter(|s| !s.is_empty())),
    ];
    let (tokens, _) = self.request_tokens(&form, state).await?;
    Ok(tokens)
  }

  fn validate_client_ip<'a>(
    &self,
    client_ip: Option<&'a str>,
  ) -> Result<Option<&'a str>, RathError> {
    let Some(ip) = client_ip.map(str::trim) else {
      return Ok(None);
    };
    if self.service_token.is_none() || ip.parse::<IpAddr>().is_err() {
      return Err(RathError::InvalidFlow);
    }
    Ok(Some(ip))
  }

  async fn request_tokens(
    &self,
    form: &[(&str, Option<&str>)],
    state: &str,
  ) -> Result<(TokenSet, Option<u64>), RathError> {
    let body = exchange_token(
      ProviderKind::VkId,
      self
        .client
        .post(self.token_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(form),
    )
    .await?;

    let token = decode_token_response(&body, state)?;
    let tokens = TokenSet {
      access_token: cow_to_secret(token.access_token),
      token_type: token
        .token_type
        .map_or_else(|| "Bearer".to_owned(), Cow::into_owned),
      expires_in: token.expires_in.map(Duration::from_secs),
      refresh_token_expires_in: token.refresh_token.as_ref().map(|_| REFRESH_TOKEN_LIFETIME),
      refresh_token: token.refresh_token.map(cow_to_secret),
      id_token: token.id_token.map(cow_to_secret),
      scopes: split_scopes(token.scope.as_deref()),
    };
    Ok((tokens, token.user_id))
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
  state.len() >= VKID_MIN_STATE_LEN && uses_vkid_alphabet(state)
}

fn uses_vkid_alphabet(value: &str) -> bool {
  value
    .bytes()
    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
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
  error: Option<serde::de::IgnoredAny>,
  #[serde(borrow)]
  access_token: Cow<'a, str>,
  #[serde(default, borrow)]
  state: Cow<'a, str>,
  #[serde(default, borrow)]
  token_type: Option<Cow<'a, str>>,
  user_id: Option<u64>,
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
  let Ok(mut token) = decode_object::<VkIdTokenResponse<'a>>(encoded) else {
    if let Some(error) = decode_oauth_200_error(ProviderKind::VkId, encoded) {
      return Err(error);
    }
    warn!("VK ID token response could not be decoded");
    return Err(RathError::InvalidProviderResponse);
  };

  if token.error.is_some()
    || !is_valid_access_token(&token.access_token)
    || token
      .token_type
      .as_deref()
      .is_some_and(|tt| !tt.eq_ignore_ascii_case("Bearer"))
    || token.user_id == Some(0)
  {
    return Err(RathError::InvalidProviderResponse);
  }
  validate_refresh_token(&mut token.refresh_token)?;
  if token.state.as_ref() != expected_state {
    return Err(RathError::InvalidFlow);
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
  let Ok(action) = decode_object::<VkIdActionResponse<'_>>(encoded) else {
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

  match action.response {
    Some(1) => Ok(()),
    Some(0) => Err(RathError::ProviderRejected {
      code: None,
      status: Some(200),
    }),
    _ => Err(RathError::InvalidProviderResponse),
  }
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
  user: Option<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum VkIdVerified<'a> {
  Flag(bool),
  Text(#[serde(borrow)] Cow<'a, str>),
}

#[derive(Deserialize)]
struct VkIdUser<'a> {
  #[serde(default, borrow)]
  user_id: Option<VkIdUserId<'a>>,
  first_name: Option<String>,
  last_name: Option<String>,
  avatar: Option<String>,
  email: Option<String>,
  phone: Option<String>,
  #[serde(default, borrow)]
  verified: Option<VkIdVerified<'a>>,
}

fn parse_user_info(
  expected_user_id: u64,
  subject: String,
  encoded: &[u8],
) -> Result<VerifiedIdentity, RathError> {
  let Ok(envelope) = decode_object::<VkIdUserInfoEnvelope<'_>>(encoded) else {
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

  let raw = envelope.user.ok_or(RathError::InvalidIdentity)?;
  let user: VkIdUser<'_> = decode_object(raw.get().as_bytes())?;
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

  let display_name =
    full_name(user.first_name, user.last_name).unwrap_or_else(|| "VK ID".to_owned());

  Ok(VerifiedIdentity {
    provider: ProviderKind::VkId,
    subject,
    provider_numeric_id: Some(expected_user_id),
    display_name,
    username: None,
    avatar_url: profile_avatar(user.avatar),
    email: trim_non_empty(user.email),
    email_verified: None,
    phone: trim_non_empty(user.phone),
    phone_verified: None,
    verified: match user.verified {
      Some(VkIdVerified::Flag(value)) => Some(value),
      Some(VkIdVerified::Text(text)) => Some(
        text
          .parse()
          .map_err(|_| RathError::InvalidProviderResponse)?,
      ),
      None => None,
    },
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
