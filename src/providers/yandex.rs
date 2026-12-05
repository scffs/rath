use std::{borrow::Cow, time::Duration};

use reqwest::{Client, header::HeaderValue};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use tracing::warn;
use url::Url;

use crate::{
  config::YandexConfig,
  error::RathError,
  http::{
    AuthUrlParams, build_authorization_url, build_basic_auth_header, decode_oauth_200_error,
    exchange_token, fetch_user_info_bytes, is_valid_access_token, parse_endpoint, split_scopes,
    trim_non_empty, validate_client_id, validate_secret,
  },
  types::{
    AuthorizationRequest, AuthorizationStart, CallbackCode, ExchangeRequest, ExchangeResult,
    ProviderKind, RefreshTokenRequest, TokenSet, VerifiedIdentity,
  },
};

const YANDEX_USER_INFO_URL: &str = "https://login.yandex.ru/info";

pub(crate) struct YandexProvider {
  client: Client,
  client_id: Box<str>,
  client_secret: Option<SecretString>,
  basic_auth: Option<HeaderValue>,
  default_scope: Option<Box<str>>,
  optional_scope: Option<Box<str>>,
  authorization_url: Url,
  token_url: Url,
  user_info_url: Url,
  revoke_url: Url,
}

impl YandexProvider {
  pub(crate) fn new(client: Client, config: &YandexConfig) -> Result<Self, RathError> {
    let client_id = validate_client_id(&config.client_id)?;
    let client_secret = config
      .client_secret
      .as_ref()
      .map(validate_secret)
      .transpose()?;
    let basic_auth = match (config.use_basic_auth, client_secret.as_ref()) {
      (true, Some(secret)) => Some(build_basic_auth_header(&client_id, secret)?),
      _ => None,
    };

    let origin = config.domain.oauth_origin();
    let default_auth = format!("{origin}/authorize");
    let default_token = format!("{origin}/token");
    let default_revoke = format!("{origin}/revoke_token");

    let default_scope = config
      .scopes
      .as_ref()
      .map(|s| s.join(" "))
      .filter(|s| !s.trim().is_empty())
      .map(String::into_boxed_str);
    let optional_scope = (!config.optional_scopes.is_empty())
      .then(|| config.optional_scopes.join(" ").into_boxed_str());

    Ok(Self {
      client,
      client_id,
      client_secret,
      basic_auth,
      default_scope,
      optional_scope,
      authorization_url: parse_endpoint(config.authorization_url.as_deref(), &default_auth)?,
      token_url: parse_endpoint(config.token_url.as_deref(), &default_token)?,
      user_info_url: parse_endpoint(config.user_info_url.as_deref(), YANDEX_USER_INFO_URL)?,
      revoke_url: parse_endpoint(config.revoke_url.as_deref(), &default_revoke)?,
    })
  }

  pub(crate) fn authorization_url(
    &self,
    request: AuthorizationRequest<'_>,
  ) -> Result<Url, RathError> {
    let AuthorizationStart::Yandex {
      force_confirm,
      ref login_hint,
      ref device_id,
      ref device_name,
    } = *request.start
    else {
      return Err(RathError::InvalidFlow);
    };

    let owned_scope;
    let scope = if let Some(scopes) = request.scopes {
      owned_scope = scopes.join(" ");
      (!owned_scope.trim().is_empty()).then_some(owned_scope.as_str())
    } else {
      self.default_scope.as_deref()
    };

    let mut extras: Vec<(&str, &str)> = Vec::with_capacity(request.extra_params.len() + 5);
    if let Some(opt_scope) = self.optional_scope.as_deref() {
      extras.push(("optional_scope", opt_scope));
    }
    if force_confirm {
      extras.push(("force_confirm", "yes"));
    }
    if let Some(hint) = login_hint.as_deref() {
      extras.push(("login_hint", hint));
    }
    if let Some(id) = device_id.as_deref() {
      extras.push(("device_id", id));
    }
    if let Some(name) = device_name.as_deref() {
      extras.push(("device_name", name));
    }
    extras.extend_from_slice(request.extra_params);

    build_authorization_url(&AuthUrlParams {
      base: &self.authorization_url,
      client_id: &self.client_id,
      redirect_uri: request.redirect_uri,
      scope,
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
    let CallbackCode::Yandex { code } = request.callback else {
      return Err(RathError::InvalidFlow);
    };

    let mut form: Vec<(&str, &str)> = Vec::with_capacity(6);
    form.push(("grant_type", "authorization_code"));
    form.push(("code", code.as_str()));
    form.push(("redirect_uri", request.redirect_uri));
    form.push(("code_verifier", request.pkce_verifier.as_str()));
    if self.basic_auth.is_none() {
      form.push(("client_id", self.client_id.as_ref()));
      if let Some(ref secret) = self.client_secret {
        form.push(("client_secret", secret.expose_secret()));
      }
    }

    let mut req = self
      .client
      .post(self.token_url.clone())
      .header(reqwest::header::ACCEPT, "application/json");
    if let Some(ref auth_header) = self.basic_auth {
      req = req.header(reqwest::header::AUTHORIZATION, auth_header.clone());
    }

    let body = exchange_token(ProviderKind::Yandex, req.form(&form)).await?;
    let token = decode_token_response(&body)?;
    let profile_body = fetch_user_info_bytes(
      ProviderKind::Yandex,
      self
        .client
        .get(self.user_info_url.clone())
        .query(&[("format", "json")])
        .header(
          reqwest::header::AUTHORIZATION,
          format!("OAuth {}", token.access_token),
        )
        .header(reqwest::header::ACCEPT, "application/json"),
    )
    .await?;

    let identity = parse_profile(&profile_body)?;
    let tokens = TokenSet {
      access_token: SecretString::from(token.access_token),
      token_type: token.token_type.unwrap_or_else(|| "Bearer".to_owned()),
      expires_in: token.expires_in.map(Duration::from_secs),
      refresh_token: token.refresh_token.map(SecretString::from),
      refresh_token_expires_in: None,
      id_token: None,
      scopes: split_scopes(token.scope.as_deref()),
    };

    Ok(ExchangeResult { identity, tokens })
  }

  pub(crate) async fn refresh_token(
    &self,
    request: RefreshTokenRequest<'_>,
  ) -> Result<TokenSet, RathError> {
    let mut form: Vec<(&str, &str)> = Vec::with_capacity(4);
    form.push(("grant_type", "refresh_token"));
    form.push(("refresh_token", request.refresh_token.expose_secret()));
    if self.basic_auth.is_none() {
      form.push(("client_id", self.client_id.as_ref()));
      if let Some(ref secret) = self.client_secret {
        form.push(("client_secret", secret.expose_secret()));
      }
    }
    let mut req = self
      .client
      .post(self.token_url.clone())
      .header(reqwest::header::ACCEPT, "application/json");
    if let Some(ref auth_header) = self.basic_auth {
      req = req.header(reqwest::header::AUTHORIZATION, auth_header.clone());
    }

    let body = exchange_token(ProviderKind::Yandex, req.form(&form)).await?;
    let token = decode_token_response(&body)?;
    Ok(TokenSet {
      access_token: SecretString::from(token.access_token),
      token_type: token.token_type.unwrap_or_else(|| "Bearer".to_owned()),
      expires_in: token.expires_in.map(Duration::from_secs),
      refresh_token: token.refresh_token.map(SecretString::from),
      refresh_token_expires_in: None,
      id_token: None,
      scopes: split_scopes(token.scope.as_deref()),
    })
  }

  pub(crate) async fn revoke_token(&self, access_token: &SecretString) -> Result<(), RathError> {
    let mut form: Vec<(&str, &str)> = Vec::with_capacity(3);
    form.push(("access_token", access_token.expose_secret()));
    if self.basic_auth.is_none() {
      form.push(("client_id", self.client_id.as_ref()));
      if let Some(ref secret) = self.client_secret {
        form.push(("client_secret", secret.expose_secret()));
      }
    }
    let mut req = self
      .client
      .post(self.revoke_url.clone())
      .header(reqwest::header::ACCEPT, "application/json");
    if let Some(ref auth_header) = self.basic_auth {
      req = req.header(reqwest::header::AUTHORIZATION, auth_header.clone());
    }

    let body = exchange_token(ProviderKind::Yandex, req.form(&form)).await?;
    if let Some(err) = decode_oauth_200_error(ProviderKind::Yandex, &body) {
      return Err(err);
    }
    Ok(())
  }
}

#[derive(Debug, Deserialize)]
struct YandexTokenResponse {
  access_token: String,
  #[serde(default)]
  token_type: Option<String>,
  #[serde(default)]
  expires_in: Option<u64>,
  #[serde(default)]
  refresh_token: Option<String>,
  #[serde(default)]
  scope: Option<String>,
}

fn decode_token_response(encoded: &[u8]) -> Result<YandexTokenResponse, RathError> {
  let Ok(token) = serde_json::from_slice::<YandexTokenResponse>(encoded) else {
    if let Some(error) = decode_oauth_200_error(ProviderKind::Yandex, encoded) {
      return Err(error);
    }
    warn!("Yandex token response could not be decoded");
    return Err(RathError::InvalidProviderResponse);
  };
  if !is_valid_access_token(&token.access_token) {
    return Err(RathError::InvalidProviderResponse);
  }
  Ok(token)
}

#[derive(Deserialize)]
struct YandexProfile<'a> {
  #[serde(borrow)]
  id: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  login: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  display_name: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  real_name: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  default_avatar_id: Option<Cow<'a, str>>,
  #[serde(default)]
  is_avatar_empty: bool,
  #[serde(default, borrow)]
  default_email: Option<Cow<'a, str>>,
}

fn parse_profile(encoded: &[u8]) -> Result<VerifiedIdentity, RathError> {
  let profile: YandexProfile<'_> =
    serde_json::from_slice(encoded).map_err(|_| RathError::InvalidProviderResponse)?;
  let subject = profile
    .id
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToOwned::to_owned)
    .ok_or(RathError::InvalidIdentity)?;
  let username = trim_non_empty(profile.login.as_deref());
  let display_name = trim_non_empty(profile.display_name.as_deref())
    .or_else(|| trim_non_empty(profile.real_name.as_deref()))
    .or_else(|| username.clone())
    .unwrap_or_else(|| "Yandex".to_owned());
  let avatar_url = (!profile.is_avatar_empty)
    .then(|| trim_non_empty(profile.default_avatar_id.as_deref()))
    .flatten()
    .filter(|id| is_valid_yandex_avatar_id(id))
    .map(|id| format!("https://avatars.yandex.net/get-yapic/{id}/islands-200"));

  Ok(VerifiedIdentity {
    provider: ProviderKind::Yandex,
    subject,
    provider_numeric_id: None,
    display_name,
    username,
    avatar_url,
    email: trim_non_empty(profile.default_email.as_deref()),
    email_verified: None,
    phone: None,
    phone_verified: None,
    verified: None,
  })
}

fn is_valid_yandex_avatar_id(id: &str) -> bool {
  let Some((prefix, suffix)) = id.split_once('/') else {
    return false;
  };
  !prefix.is_empty()
    && !suffix.is_empty()
    && !suffix.contains('/')
    && id != "0/0-0"
    && prefix
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    && suffix
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
