use std::{borrow::Cow, time::Duration};

use reqwest::{Client, RequestBuilder, header::HeaderValue};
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
const YANDEX_AVATAR_PREFIX: &str = "https://avatars.yandex.net/get-yapic/";
const YANDEX_AVATAR_SUFFIX: &str = "/islands-200";
const JSON_ACCEPT: HeaderValue = HeaderValue::from_static("application/json");
const YANDEX_DEVICE_ID_MIN_LEN: usize = 6;
const YANDEX_DEVICE_ID_MAX_LEN: usize = 50;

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

    let mut user_info_url = parse_endpoint(config.user_info_url.as_deref(), YANDEX_USER_INFO_URL)?;
    user_info_url.set_query(Some("format=json"));

    let default_scope = config
      .scopes
      .as_deref()
      .and_then(join_non_empty_scopes)
      .map(String::into_boxed_str);
    let optional_scope = join_non_empty_scopes(&config.optional_scopes).map(String::into_boxed_str);

    Ok(Self {
      client,
      client_id,
      client_secret,
      basic_auth,
      default_scope,
      optional_scope,
      authorization_url: parse_endpoint(config.authorization_url.as_deref(), &default_auth)?,
      token_url: parse_endpoint(config.token_url.as_deref(), &default_token)?,
      user_info_url,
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

    let validated_device_id = match device_id.as_deref() {
      Some(id) if is_valid_yandex_device_id(id) => Some(id),
      Some(_) => return Err(RathError::InvalidFlow),
      None => None,
    };

    let owned_scope;
    let scope = match request.scopes {
      Some([single]) => {
        let trimmed = single.trim();
        (!trimmed.is_empty()).then_some(trimmed)
      }
      Some(scopes) => {
        owned_scope = join_non_empty_scopes(scopes);
        owned_scope.as_deref()
      }
      None => self.default_scope.as_deref(),
    };

    let mut fixed = [("", ""); 5];
    let mut fixed_len = 0;
    if let Some(opt_scope) = self.optional_scope.as_deref() {
      fixed[fixed_len] = ("optional_scope", opt_scope);
      fixed_len += 1;
    }
    if force_confirm {
      fixed[fixed_len] = ("force_confirm", "yes");
      fixed_len += 1;
    }
    if let Some(hint) = login_hint
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      fixed[fixed_len] = ("login_hint", hint);
      fixed_len += 1;
    }
    if let Some(id) = validated_device_id {
      fixed[fixed_len] = ("device_id", id);
      fixed_len += 1;
    }
    if let Some(name) = device_name
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      fixed[fixed_len] = ("device_name", name);
      fixed_len += 1;
    }

    let combined;
    let extra_params: &[(&str, &str)] = if request.extra_params.is_empty() {
      &fixed[..fixed_len]
    } else if fixed_len == 0 {
      request.extra_params
    } else {
      let mut all = Vec::with_capacity(fixed_len + request.extra_params.len());
      all.extend_from_slice(&fixed[..fixed_len]);
      all.extend_from_slice(request.extra_params);
      combined = all;
      combined.as_slice()
    };

    build_authorization_url(&AuthUrlParams {
      base: &self.authorization_url,
      client_id: &self.client_id,
      redirect_uri: request.redirect_uri,
      scope,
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
    let CallbackCode::Yandex { code } = request.callback else {
      return Err(RathError::InvalidFlow);
    };
    if code.trim().is_empty() {
      return Err(RathError::InvalidFlow);
    }

    let mut form = [("", ""); 6];
    let mut len = 0;
    form[len] = ("grant_type", "authorization_code");
    len += 1;
    form[len] = ("code", code.as_str());
    len += 1;
    form[len] = ("redirect_uri", request.redirect_uri);
    len += 1;
    form[len] = ("code_verifier", request.pkce_verifier.as_str());
    len += 1;
    if self.basic_auth.is_none() {
      form[len] = ("client_id", self.client_id.as_ref());
      len += 1;
      if let Some(ref secret) = self.client_secret {
        form[len] = ("client_secret", secret.expose_secret());
        len += 1;
      }
    }

    let body = exchange_token(
      ProviderKind::Yandex,
      self.post_authenticated(&self.token_url, &form[..len]),
    )
    .await?;
    let token = decode_token_response(&body)?;
    let oauth_header = build_oauth_header(&token.access_token)?;

    let profile_body = fetch_user_info_bytes(
      ProviderKind::Yandex,
      self
        .client
        .get(self.user_info_url.clone())
        .header(reqwest::header::AUTHORIZATION, oauth_header)
        .header(reqwest::header::ACCEPT, JSON_ACCEPT),
    )
    .await?;

    let identity = parse_profile(&profile_body)?;
    let tokens = into_token_set(token);

    Ok(ExchangeResult { identity, tokens })
  }

  pub(crate) async fn refresh_token(
    &self,
    request: RefreshTokenRequest<'_>,
  ) -> Result<TokenSet, RathError> {
    let refresh_token = request.refresh_token.expose_secret();
    if refresh_token.trim().is_empty() {
      return Err(RathError::InvalidFlow);
    }

    let owned_scope = request.scopes.and_then(join_non_empty_scopes);
    let mut form = [("", ""); 5];
    let mut len = 0;
    form[len] = ("grant_type", "refresh_token");
    len += 1;
    form[len] = ("refresh_token", refresh_token);
    len += 1;
    if self.basic_auth.is_none() {
      form[len] = ("client_id", self.client_id.as_ref());
      len += 1;
      if let Some(ref secret) = self.client_secret {
        form[len] = ("client_secret", secret.expose_secret());
        len += 1;
      }
    }
    if let Some(scope) = owned_scope.as_deref() {
      form[len] = ("scope", scope);
      len += 1;
    }

    let body = exchange_token(
      ProviderKind::Yandex,
      self.post_authenticated(&self.token_url, &form[..len]),
    )
    .await?;
    let token = decode_token_response(&body)?;
    Ok(into_token_set(token))
  }

  pub(crate) async fn revoke_token(&self, access_token: &SecretString) -> Result<(), RathError> {
    let raw_token = access_token.expose_secret();
    if raw_token.trim().is_empty() {
      return Err(RathError::InvalidFlow);
    }

    let mut form = [("", ""); 3];
    let mut len = 0;
    form[len] = ("access_token", raw_token);
    len += 1;
    if self.basic_auth.is_none() {
      form[len] = ("client_id", self.client_id.as_ref());
      len += 1;
      if let Some(ref secret) = self.client_secret {
        form[len] = ("client_secret", secret.expose_secret());
        len += 1;
      }
    }

    let body = exchange_token(
      ProviderKind::Yandex,
      self.post_authenticated(&self.revoke_url, &form[..len]),
    )
    .await?;

    validate_revoke_response(&body)
  }

  fn post_authenticated(&self, url: &Url, form: &[(&str, &str)]) -> RequestBuilder {
    let mut req = self
      .client
      .post(url.clone())
      .header(reqwest::header::ACCEPT, JSON_ACCEPT);
    if let Some(ref auth_header) = self.basic_auth {
      req = req.header(reqwest::header::AUTHORIZATION, auth_header.clone());
    }
    req.form(form)
  }
}

#[derive(Debug, Deserialize)]
struct YandexTokenResponse<'a> {
  access_token: String,
  #[serde(default)]
  token_type: Option<String>,
  #[serde(default)]
  expires_in: Option<u64>,
  #[serde(default)]
  refresh_token: Option<String>,
  #[serde(default, borrow)]
  scope: Option<Cow<'a, str>>,
}

fn decode_token_response(encoded: &[u8]) -> Result<YandexTokenResponse<'_>, RathError> {
  let Ok(mut token) = serde_json::from_slice::<YandexTokenResponse<'_>>(encoded) else {
    if let Some(error) = decode_oauth_200_error(ProviderKind::Yandex, encoded) {
      return Err(error);
    }
    warn!("Yandex token response could not be decoded");
    return Err(RathError::InvalidProviderResponse);
  };
  if !is_valid_access_token(&token.access_token)
    || token
      .token_type
      .as_deref()
      .is_some_and(|tt| !tt.eq_ignore_ascii_case("bearer") && !tt.eq_ignore_ascii_case("oauth"))
  {
    return Err(RathError::InvalidProviderResponse);
  }
  if let Some(ref refresh) = token.refresh_token {
    if refresh.is_empty() {
      token.refresh_token = None;
    } else if !is_valid_access_token(refresh) {
      return Err(RathError::InvalidProviderResponse);
    }
  }
  Ok(token)
}

fn into_token_set(token: YandexTokenResponse<'_>) -> TokenSet {
  TokenSet {
    access_token: SecretString::from(token.access_token),
    token_type: token.token_type.unwrap_or_else(|| "Bearer".to_owned()),
    expires_in: token.expires_in.map(Duration::from_secs),
    refresh_token: token.refresh_token.map(SecretString::from),
    refresh_token_expires_in: None,
    id_token: None,
    scopes: split_scopes(token.scope.as_deref()),
  }
}

#[derive(Deserialize)]
struct YandexRevokeResponse<'a> {
  #[serde(default, borrow)]
  status: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  error: Option<Cow<'a, str>>,
}

fn validate_revoke_response(encoded: &[u8]) -> Result<(), RathError> {
  if encoded.is_empty() {
    return Ok(());
  }
  let Ok(response) = serde_json::from_slice::<YandexRevokeResponse<'_>>(encoded) else {
    return Err(RathError::InvalidProviderResponse);
  };
  if response.error.as_deref().is_some_and(|err| !err.is_empty())
    && let Some(err) = decode_oauth_200_error(ProviderKind::Yandex, encoded)
  {
    return Err(err);
  }
  if response
    .status
    .as_deref()
    .is_some_and(|status| status.eq_ignore_ascii_case("error"))
  {
    return Err(RathError::InvalidProviderResponse);
  }
  Ok(())
}

#[derive(Deserialize)]
struct YandexPhone<'a> {
  #[serde(default, borrow)]
  number: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct YandexProfile<'a> {
  #[serde(default, borrow)]
  id: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  login: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  display_name: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  real_name: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  first_name: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  last_name: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  default_avatar_id: Option<Cow<'a, str>>,
  #[serde(default)]
  is_avatar_empty: Option<bool>,
  #[serde(default, borrow)]
  default_email: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  default_phone: Option<YandexPhone<'a>>,
}

fn parse_profile(encoded: &[u8]) -> Result<VerifiedIdentity, RathError> {
  let profile: YandexProfile<'_> =
    serde_json::from_slice(encoded).map_err(|_| RathError::InvalidProviderResponse)?;
  let Some(subject) = profile
    .id
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToOwned::to_owned)
  else {
    if let Some(err) = decode_oauth_200_error(ProviderKind::Yandex, encoded) {
      return Err(err);
    }
    return Err(RathError::InvalidIdentity);
  };

  let username = trim_non_empty(profile.login.as_deref());
  let display_name = trim_non_empty(profile.display_name.as_deref())
    .or_else(|| trim_non_empty(profile.real_name.as_deref()))
    .or_else(|| format_full_name(profile.first_name.as_deref(), profile.last_name.as_deref()))
    .or_else(|| username.clone())
    .unwrap_or_else(|| "Yandex".to_owned());
  let is_avatar_empty = profile.is_avatar_empty.unwrap_or(false);
  let avatar_url = (!is_avatar_empty)
    .then(|| profile.default_avatar_id.as_deref().map(str::trim))
    .flatten()
    .filter(|id| is_valid_yandex_avatar_id(id))
    .map(build_yandex_avatar_url);
  let email = trim_non_empty(profile.default_email.as_deref());
  let email_verified = email.as_ref().map(|_| true);
  let phone = profile
    .default_phone
    .as_ref()
    .and_then(|phone| trim_non_empty(phone.number.as_deref()));

  Ok(VerifiedIdentity {
    provider: ProviderKind::Yandex,
    subject,
    provider_numeric_id: None,
    display_name,
    username,
    avatar_url,
    email,
    email_verified,
    phone,
    phone_verified: None,
    verified: None,
  })
}

fn build_oauth_header(access_token: &str) -> Result<HeaderValue, RathError> {
  let mut raw = String::with_capacity("OAuth ".len() + access_token.len());
  raw.push_str("OAuth ");
  raw.push_str(access_token);
  let mut value = HeaderValue::try_from(raw).map_err(|_| RathError::InvalidProviderResponse)?;
  value.set_sensitive(true);
  Ok(value)
}

fn build_yandex_avatar_url(avatar_id: &str) -> String {
  let mut url = String::with_capacity(
    YANDEX_AVATAR_PREFIX.len() + avatar_id.len() + YANDEX_AVATAR_SUFFIX.len(),
  );
  url.push_str(YANDEX_AVATAR_PREFIX);
  url.push_str(avatar_id);
  url.push_str(YANDEX_AVATAR_SUFFIX);
  url
}

fn format_full_name(first_name: Option<&str>, last_name: Option<&str>) -> Option<String> {
  let first = first_name.map(str::trim).filter(|s| !s.is_empty());
  let last = last_name.map(str::trim).filter(|s| !s.is_empty());
  match (first, last) {
    (Some(f), Some(l)) => {
      let mut out = String::with_capacity(f.len() + 1 + l.len());
      out.push_str(f);
      out.push(' ');
      out.push_str(l);
      Some(out)
    }
    (Some(f), None) => Some(f.to_owned()),
    (None, Some(l)) => Some(l.to_owned()),
    (None, None) => None,
  }
}

fn join_non_empty_scopes<S: AsRef<str>>(scopes: &[S]) -> Option<String> {
  let mut total_len = 0usize;
  let mut count = 0usize;
  for raw in scopes {
    let trimmed = raw.as_ref().trim();
    if !trimmed.is_empty() {
      total_len = total_len.saturating_add(trimmed.len());
      count += 1;
    }
  }
  if count == 0 {
    return None;
  }
  let mut joined = String::with_capacity(total_len + count - 1);
  for raw in scopes {
    let trimmed = raw.as_ref().trim();
    if !trimmed.is_empty() {
      if !joined.is_empty() {
        joined.push(' ');
      }
      joined.push_str(trimmed);
    }
  }
  Some(joined)
}

fn is_valid_yandex_device_id(id: &str) -> bool {
  (YANDEX_DEVICE_ID_MIN_LEN..=YANDEX_DEVICE_ID_MAX_LEN).contains(&id.len())
    && !id.trim().is_empty()
    && id.bytes().all(|byte| (0x20..=0x7E).contains(&byte))
}

fn is_valid_yandex_avatar_id(id: &str) -> bool {
  let Some((group, hash)) = id.split_once('/') else {
    return false;
  };
  !group.is_empty()
    && !hash.is_empty()
    && !hash.contains('/')
    && id != "0/0-0"
    && group.bytes().all(|b| b.is_ascii_digit())
    && hash
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

#[cfg(test)]
mod tests {
  use reqwest::Client;

  use super::YandexProvider;
  use crate::{
    config::YandexConfig,
    error::RathError,
    pkce::{CsrfState, PkcePair},
    types::{AuthorizationRequest, AuthorizationStart, CallbackCode, ExchangeRequest},
  };

  #[tokio::test]
  async fn rejects_mismatched_flow_variants() {
    let provider =
      YandexProvider::new(Client::new(), &YandexConfig::new("ya-id", "ya-secret")).expect("build");
    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let wrong_start = AuthorizationStart::github();
    assert_eq!(
      provider
        .authorization_url(AuthorizationRequest::new(
          &wrong_start,
          "https://app.example/cb",
          &state,
          pkce.challenge(),
        ))
        .err(),
      Some(RathError::InvalidFlow)
    );
    let wrong_callback = CallbackCode::Github {
      code: "code-1".to_owned(),
    };
    assert_eq!(
      provider
        .authenticate(ExchangeRequest::new(
          &wrong_callback,
          "https://app.example/cb",
          &state,
          pkce.verifier(),
        ))
        .await
        .err(),
      Some(RathError::InvalidFlow)
    );
  }
}
