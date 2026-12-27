use std::{borrow::Cow, time::Duration};

use reqwest::{
  Client, RequestBuilder,
  header::{HeaderName, HeaderValue, LINK},
};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde_json::value::RawValue;
use tracing::warn;
use url::Url;

use crate::{
  config::GithubConfig,
  error::RathError,
  http::{
    AuthUrlParams, PROVIDER_REQUEST_TIMEOUT, USER_INFO_RESPONSE_MAX_BYTES, build_authorization_url,
    decode_oauth_200_error, decode_object, exchange_token, fetch_user_info, header_value,
    is_valid_access_token, parse_endpoint, profile_avatar, scope_names, split_header, split_scopes,
    trim_non_empty, user_info_response, validate_client_id, validate_refresh_token,
    validate_secret, validate_user_agent,
  },
  types::{
    AuthorizationRequest, AuthorizationStart, CallbackCode, ExchangeRequest, ExchangeResult,
    ProviderKind, RefreshTokenRequest, TokenSet, VerifiedIdentity,
  },
};

const GITHUB_AUTHORIZATION_URL: &str = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
const GITHUB_USER_INFO_URL: &str = "https://api.github.com/user";
const GITHUB_USER_EMAILS_URL: &str = "https://api.github.com/user/emails";
const DEFAULT_USER_AGENT: &str = "rath";
const JSON_ACCEPT: HeaderValue = HeaderValue::from_static("application/json");
const GITHUB_API_ACCEPT: HeaderValue = HeaderValue::from_static("application/vnd.github+json");
const GITHUB_API_VERSION: HeaderValue = HeaderValue::from_static("2022-11-28");
const GITHUB_API_VERSION_HEADER: HeaderName = HeaderName::from_static("x-github-api-version");

pub(crate) struct GithubProvider {
  client: Client,
  client_id: Box<str>,
  client_secret: SecretString,
  default_scope: Option<Box<str>>,
  fetch_primary_email: bool,
  app_permissions: bool,
  pkce_enabled: bool,
  authorization_url: Url,
  token_url: Url,
  user_info_url: Url,
  user_emails_url: Url,
  user_agent: HeaderValue,
}

impl GithubProvider {
  pub(crate) fn new(client: Client, config: &GithubConfig) -> Result<Self, RathError> {
    let default_scope = config
      .scopes
      .as_deref()
      .and_then(join_non_empty_scopes)
      .map(String::into_boxed_str);

    Ok(Self {
      client,
      client_id: validate_client_id(&config.client_id)?,
      client_secret: validate_secret(&config.client_secret)?,
      app_permissions: config.scopes.is_none()
        || default_scope.as_deref() == Some("offline_access"),
      default_scope,
      fetch_primary_email: config.fetch_primary_email,
      pkce_enabled: config.pkce_enabled,
      authorization_url: parse_endpoint(
        config.authorization_url.as_deref(),
        GITHUB_AUTHORIZATION_URL,
      )?,
      token_url: parse_endpoint(config.token_url.as_deref(), GITHUB_TOKEN_URL)?,
      user_info_url: parse_endpoint(config.user_info_url.as_deref(), GITHUB_USER_INFO_URL)?,
      user_emails_url: parse_endpoint(config.user_emails_url.as_deref(), GITHUB_USER_EMAILS_URL)?,
      user_agent: validate_user_agent(config.user_agent.as_deref(), DEFAULT_USER_AGENT)?,
    })
  }

  pub(crate) fn authorization_url(
    &self,
    request: AuthorizationRequest<'_>,
  ) -> Result<Url, RathError> {
    let AuthorizationStart::Github {
      allow_signup,
      ref login,
      prompt,
    } = *request.start
    else {
      return Err(RathError::InvalidFlow);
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

    if self.fetch_primary_email
      && !self.uses_app_permissions(scope.unwrap_or_default())
      && !scope.is_some_and(has_email_scope)
    {
      return Err(RathError::InvalidFlow);
    }

    let mut fixed = [("", ""); 3];
    let mut fixed_len = 0;
    if let Some(allow) = allow_signup {
      fixed[fixed_len] = ("allow_signup", if allow { "true" } else { "false" });
      fixed_len += 1;
    }
    if let Some(login_hint) = login.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      fixed[fixed_len] = ("login", login_hint);
      fixed_len += 1;
    }
    if let Some(selected_prompt) = prompt {
      fixed[fixed_len] = ("prompt", selected_prompt.as_str());
      fixed_len += 1;
    }

    build_authorization_url(&AuthUrlParams {
      base: &self.authorization_url,
      client_id: &self.client_id,
      redirect_uri: request.redirect_uri,
      scope,
      state: request.state,
      pkce_challenge: self.pkce_enabled.then_some(request.pkce_challenge),
      nonce: None,
      provider_params: &fixed[..fixed_len],
      extra_params: request.extra_params,
    })
  }

  pub(crate) async fn authenticate(
    &self,
    request: ExchangeRequest<'_>,
  ) -> Result<ExchangeResult, RathError> {
    let CallbackCode::Github { code } = request.callback else {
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
    form[len] = ("client_id", self.client_id.as_ref());
    len += 1;
    form[len] = ("client_secret", self.client_secret.expose_secret());
    len += 1;
    form[len] = ("redirect_uri", request.redirect_uri);
    len += 1;
    if self.pkce_enabled {
      form[len] = ("code_verifier", request.pkce_verifier.as_str());
      len += 1;
    }

    let body = exchange_token(
      ProviderKind::Github,
      self
        .client
        .post(self.token_url.clone())
        .header(reqwest::header::ACCEPT, JSON_ACCEPT)
        .header(reqwest::header::USER_AGENT, self.user_agent.clone())
        .form(&form[..len]),
    )
    .await?;

    let token = decode_token_response(&body)?;
    let bearer_header = build_bearer_header(&token.access_token)?;
    // A user can grant fewer permissions than the application requested.
    let scope = token.scope.as_deref();
    let app_permissions = self.uses_app_permissions(scope.unwrap_or_default());
    let emails_auth = (self.fetch_primary_email
      && (app_permissions || scope.is_none_or(has_email_scope)))
    .then(|| bearer_header.clone());
    let tokens = into_token_set(token);
    drop(body);
    let (mut identity, email_grant) = fetch_user_info(
      ProviderKind::Github,
      self.get_api(&self.user_info_url, bearer_header),
      |body, headers| {
        let grant = headers.contains_key("x-oauth-scopes").then(|| {
          headers
            .get_all("x-oauth-scopes")
            .iter()
            .any(|value| value.to_str().is_ok_and(has_email_scope))
        });
        Ok((parse_profile(body)?, grant))
      },
    )
    .await?;
    if self.fetch_primary_email {
      identity.email = match emails_auth {
        Some(auth) if email_grant != Some(false) => {
          // GitHub Apps expose permissions instead of a list of OAuth scopes.
          tokio::time::timeout(
            PROVIDER_REQUEST_TIMEOUT,
            self.primary_email(&auth, app_permissions && email_grant.is_none()),
          )
          .await
          .map_err(|_| RathError::AuthorizationRestartRequired)?
          .map_err(RathError::after_code_exchange)?
        }
        _ => None,
      };
      identity.email_verified = identity.email.as_ref().map(|_| true);
    }
    Ok(ExchangeResult { identity, tokens })
  }

  fn uses_app_permissions(&self, scope: &str) -> bool {
    self.app_permissions && matches!(scope, "" | "offline_access")
  }

  async fn primary_email(
    &self,
    auth: &HeaderValue,
    app_permissions: bool,
  ) -> Result<Option<String>, RathError> {
    let mut remaining = USER_INFO_RESPONSE_MAX_BYTES;
    // Keep requests on the configured endpoint, even if a Link URL points elsewhere.
    for page in 1..=10 {
      let request = self
        .get_api(&self.user_emails_url, auth.clone())
        .query(&[("per_page", 100), ("page", page)]);
      let (headers, body) = match user_info_response(ProviderKind::Github, request, remaining).await
      {
        Err(RathError::ProviderRejected {
          code: None,
          status: Some(403),
        }) if app_permissions && page == 1 => return Ok(None),
        result => result?,
      };
      let next = headers
        .get_all(LINK)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .any(has_next_page);
      let email = parse_primary_verified_email(&body)?;
      if email.is_some() || !next {
        return Ok(email);
      }
      remaining -= body.len();
      if remaining < b"[]".len() {
        break;
      }
    }
    Err(RathError::InvalidProviderResponse)
  }

  pub(crate) async fn refresh_token(
    &self,
    request: RefreshTokenRequest<'_>,
  ) -> Result<TokenSet, RathError> {
    let refresh_token = request.refresh_token.expose_secret();
    if !is_valid_access_token(refresh_token) {
      return Err(RathError::InvalidFlow);
    }

    if request
      .scopes
      .is_some_and(|scopes| scopes.iter().any(|scope| !scope.trim().is_empty()))
    {
      return Err(RathError::UnsupportedOperation);
    }

    let form = [
      ("grant_type", "refresh_token"),
      ("refresh_token", refresh_token),
      ("client_id", self.client_id.as_ref()),
      ("client_secret", self.client_secret.expose_secret()),
    ];

    let body = exchange_token(
      ProviderKind::Github,
      self
        .client
        .post(self.token_url.clone())
        .header(reqwest::header::ACCEPT, JSON_ACCEPT)
        .header(reqwest::header::USER_AGENT, self.user_agent.clone())
        .form(&form),
    )
    .await?;

    let token = decode_token_response(&body)?;
    Ok(into_token_set(token))
  }

  fn get_api(&self, url: &Url, authorization: HeaderValue) -> RequestBuilder {
    self
      .client
      .get(url.clone())
      .header(reqwest::header::AUTHORIZATION, authorization)
      .header(reqwest::header::USER_AGENT, self.user_agent.clone())
      .header(reqwest::header::ACCEPT, GITHUB_API_ACCEPT)
      .header(GITHUB_API_VERSION_HEADER, GITHUB_API_VERSION)
  }
}

#[derive(Debug, Deserialize)]
struct GithubTokenResponse<'a> {
  error: Option<serde::de::IgnoredAny>,
  access_token: String,
  #[serde(default)]
  token_type: Option<String>,
  #[serde(default)]
  expires_in: Option<u64>,
  #[serde(default)]
  refresh_token: Option<String>,
  #[serde(default)]
  refresh_token_expires_in: Option<u64>,
  #[serde(default, borrow)]
  scope: Option<Cow<'a, str>>,
}

fn decode_token_response(encoded: &[u8]) -> Result<GithubTokenResponse<'_>, RathError> {
  let Ok(mut token) = decode_object::<GithubTokenResponse<'_>>(encoded) else {
    if let Some(error) = decode_oauth_200_error(ProviderKind::Github, encoded) {
      return Err(error);
    }
    warn!("GitHub token response could not be decoded");
    return Err(RathError::InvalidProviderResponse);
  };
  if token.error.is_some()
    || !is_valid_access_token(&token.access_token)
    || token
      .token_type
      .as_deref()
      .is_some_and(|tt| !tt.eq_ignore_ascii_case("bearer"))
  {
    return Err(RathError::InvalidProviderResponse);
  }
  validate_refresh_token(&mut token.refresh_token)?;
  Ok(token)
}

fn into_token_set(token: GithubTokenResponse<'_>) -> TokenSet {
  TokenSet {
    access_token: SecretString::from(token.access_token),
    token_type: token.token_type.unwrap_or_else(|| "Bearer".to_owned()),
    expires_in: token.expires_in.map(Duration::from_secs),
    refresh_token_expires_in: token
      .refresh_token
      .as_ref()
      .and(token.refresh_token_expires_in)
      .map(Duration::from_secs),
    refresh_token: token.refresh_token.map(SecretString::from),
    id_token: None,
    scopes: split_scopes(token.scope.as_deref()),
  }
}

#[derive(Deserialize)]
struct GithubProfile {
  error: Option<serde::de::IgnoredAny>,
  #[serde(default)]
  id: Option<u64>,
  login: Option<String>,
  name: Option<String>,
  avatar_url: Option<String>,
  email: Option<String>,
}

#[derive(Deserialize)]
struct GithubEmail {
  email: Option<String>,
  #[serde(default)]
  primary: bool,
  #[serde(default)]
  verified: bool,
}

fn parse_profile(encoded: &[u8]) -> Result<VerifiedIdentity, RathError> {
  let profile: GithubProfile = decode_object(encoded)?;
  let Some(id) = profile.id.filter(|&id| id > 0) else {
    if let Some(err) = decode_oauth_200_error(ProviderKind::Github, encoded) {
      return Err(err);
    }
    return Err(RathError::InvalidIdentity);
  };
  if profile.error.is_some() {
    return Err(RathError::InvalidProviderResponse);
  }
  let username = trim_non_empty(profile.login);
  let display_name = trim_non_empty(profile.name)
    .or_else(|| username.clone())
    .unwrap_or_else(|| "GitHub".to_owned());

  Ok(VerifiedIdentity {
    provider: ProviderKind::Github,
    subject: id.to_string(),
    provider_numeric_id: Some(id),
    display_name,
    username,
    avatar_url: profile_avatar(profile.avatar_url),
    email: trim_non_empty(profile.email),
    email_verified: None,
    phone: None,
    phone_verified: None,
    verified: None,
  })
}

fn has_email_scope(scope: &str) -> bool {
  scope_names(scope).any(|name| matches!(name, "user:email" | "user"))
}

// Look only at the relation. The configured API endpoint owns the bearer token.
fn has_next_page(mut links: &str) -> bool {
  while let Some((_, tail)) = links
    .trim_start()
    .strip_prefix('<')
    .and_then(|s| s.split_once('>'))
  {
    // Commas in a target URI or quoted title are not link separators.
    let params = split_header(tail, ',').next().unwrap_or_default();
    let relation = split_header(params, ';')
      .skip(1)
      .filter_map(|param| param.split_once('='))
      .find(|(name, _)| name.trim().eq_ignore_ascii_case("rel"));
    if let Some((_, value)) = relation
      && header_value(value)
        .split_ascii_whitespace()
        .any(|name| name.eq_ignore_ascii_case("next"))
    {
      return true;
    }
    links = tail[params.len()..].strip_prefix(',').unwrap_or_default();
  }
  false
}

fn parse_primary_verified_email(encoded: &[u8]) -> Result<Option<String>, RathError> {
  let emails: Vec<&RawValue> =
    serde_json::from_slice(encoded).map_err(|_| RathError::InvalidProviderResponse)?;
  let mut primary = None;
  for raw in emails {
    let entry: GithubEmail = decode_object(raw.get().as_bytes())?;
    if primary.is_none() && entry.primary && entry.verified {
      primary = trim_non_empty(entry.email);
    }
  }
  Ok(primary)
}

fn build_bearer_header(access_token: &str) -> Result<HeaderValue, RathError> {
  let mut raw = String::with_capacity("Bearer ".len() + access_token.len());
  raw.push_str("Bearer ");
  raw.push_str(access_token);
  let mut value = HeaderValue::try_from(raw).map_err(|_| RathError::InvalidProviderResponse)?;
  value.set_sensitive(true);
  Ok(value)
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

#[cfg(test)]
mod tests {
  use reqwest::Client;

  use super::GithubProvider;
  use crate::{
    config::GithubConfig,
    error::RathError,
    pkce::{CsrfState, PkcePair},
    types::{AuthorizationRequest, AuthorizationStart, CallbackCode, ExchangeRequest},
  };

  #[tokio::test]
  async fn rejects_mismatched_flow_variants() {
    let provider =
      GithubProvider::new(Client::new(), &GithubConfig::new("gh-id", "gh-secret")).expect("build");
    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let wrong_start = AuthorizationStart::yandex();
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
    let wrong_callback = CallbackCode::Yandex {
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
