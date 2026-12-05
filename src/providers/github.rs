use std::{borrow::Cow, time::Duration};

use reqwest::{
  Client, RequestBuilder,
  header::{HeaderName, HeaderValue},
};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use tracing::warn;
use url::Url;

use crate::{
  config::GithubConfig,
  error::RathError,
  http::{
    AuthUrlParams, build_authorization_url, decode_oauth_200_error, exchange_token,
    fetch_user_info_bytes, is_valid_access_token, parse_endpoint, split_scopes, trim_non_empty,
    validate_client_id, validate_secret, validate_user_agent,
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
      pkce_challenge: self.pkce_enabled.then_some(request.pkce_challenge),
      nonce: None,
      extra_params,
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
    let emails_auth = self.fetch_primary_email.then(|| bearer_header.clone());

    let profile_body = fetch_user_info_bytes(
      ProviderKind::Github,
      self.get_api(&self.user_info_url, bearer_header),
    )
    .await?;

    let mut identity = parse_profile(&profile_body)?;
    if let Some(emails_auth) = emails_auth {
      let emails_body = fetch_user_info_bytes(
        ProviderKind::Github,
        self.get_api(&self.user_emails_url, emails_auth),
      )
      .await?;
      if let Some(primary) = parse_primary_verified_email(&emails_body)? {
        identity.email = Some(primary);
        identity.email_verified = Some(true);
      } else {
        identity.email = None;
        identity.email_verified = None;
      }
    }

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
  let Ok(mut token) = serde_json::from_slice::<GithubTokenResponse<'_>>(encoded) else {
    if let Some(error) = decode_oauth_200_error(ProviderKind::Github, encoded) {
      return Err(error);
    }
    warn!("GitHub token response could not be decoded");
    return Err(RathError::InvalidProviderResponse);
  };
  if !is_valid_access_token(&token.access_token)
    || token
      .token_type
      .as_deref()
      .is_some_and(|tt| !tt.eq_ignore_ascii_case("bearer"))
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

fn into_token_set(token: GithubTokenResponse<'_>) -> TokenSet {
  TokenSet {
    access_token: SecretString::from(token.access_token),
    token_type: token.token_type.unwrap_or_else(|| "Bearer".to_owned()),
    expires_in: token.expires_in.map(Duration::from_secs),
    refresh_token: token.refresh_token.map(SecretString::from),
    refresh_token_expires_in: token.refresh_token_expires_in.map(Duration::from_secs),
    id_token: None,
    scopes: split_scopes(token.scope.as_deref()),
  }
}

#[derive(Deserialize)]
struct GithubProfile<'a> {
  #[serde(default)]
  id: Option<u64>,
  #[serde(default, borrow)]
  login: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  name: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  avatar_url: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  email: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct GithubEmail<'a> {
  #[serde(default, borrow)]
  email: Option<Cow<'a, str>>,
  #[serde(default)]
  primary: bool,
  #[serde(default)]
  verified: bool,
}

fn parse_profile(encoded: &[u8]) -> Result<VerifiedIdentity, RathError> {
  let profile: GithubProfile<'_> =
    serde_json::from_slice(encoded).map_err(|_| RathError::InvalidProviderResponse)?;
  let Some(id) = profile.id.filter(|&id| id > 0) else {
    if let Some(err) = decode_oauth_200_error(ProviderKind::Github, encoded) {
      return Err(err);
    }
    return Err(RathError::InvalidIdentity);
  };
  let username = trim_non_empty(profile.login.as_deref());
  let display_name = trim_non_empty(profile.name.as_deref())
    .or_else(|| username.clone())
    .unwrap_or_else(|| "GitHub".to_owned());

  Ok(VerifiedIdentity {
    provider: ProviderKind::Github,
    subject: id.to_string(),
    provider_numeric_id: Some(id),
    display_name,
    username,
    avatar_url: trim_non_empty(profile.avatar_url.as_deref()),
    email: trim_non_empty(profile.email.as_deref()),
    email_verified: None,
    phone: None,
    phone_verified: None,
    verified: None,
  })
}

fn parse_primary_verified_email(encoded: &[u8]) -> Result<Option<String>, RathError> {
  let emails: Vec<GithubEmail<'_>> =
    serde_json::from_slice(encoded).map_err(|_| RathError::InvalidProviderResponse)?;
  Ok(emails.into_iter().find_map(|entry| {
    (entry.primary && entry.verified)
      .then(|| trim_non_empty(entry.email.as_deref()))
      .flatten()
  }))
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
