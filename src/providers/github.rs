use std::{borrow::Cow, time::Duration};

use reqwest::{Client, header::HeaderValue};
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
const GITHUB_API_ACCEPT: &str = "application/vnd.github+json";
const GITHUB_API_VERSION: &str = "2022-11-28";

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
      .as_ref()
      .map(|s| s.join(" "))
      .filter(|s| !s.trim().is_empty())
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
    let scope = if let Some(scopes) = request.scopes {
      owned_scope = scopes.join(" ");
      (!owned_scope.trim().is_empty()).then_some(owned_scope.as_str())
    } else {
      self.default_scope.as_deref()
    };

    let mut extras: Vec<(&str, &str)> = Vec::with_capacity(request.extra_params.len() + 3);
    if let Some(allow) = allow_signup {
      extras.push(("allow_signup", if allow { "true" } else { "false" }));
    }
    if let Some(login_hint) = login.as_deref() {
      extras.push(("login", login_hint));
    }
    if let Some(selected_prompt) = prompt {
      extras.push(("prompt", selected_prompt.as_str()));
    }
    extras.extend_from_slice(request.extra_params);

    build_authorization_url(&AuthUrlParams {
      base: &self.authorization_url,
      client_id: &self.client_id,
      redirect_uri: request.redirect_uri,
      scope,
      state: request.state,
      pkce_challenge: self.pkce_enabled.then_some(request.pkce_challenge),
      nonce: None,
      extra_params: &extras,
    })
  }

  pub(crate) async fn authenticate(
    &self,
    request: ExchangeRequest<'_>,
  ) -> Result<ExchangeResult, RathError> {
    let CallbackCode::Github { code } = request.callback else {
      return Err(RathError::InvalidFlow);
    };

    let mut form: Vec<(&str, &str)> = Vec::with_capacity(6);
    form.push(("grant_type", "authorization_code"));
    form.push(("code", code.as_str()));
    form.push(("client_id", self.client_id.as_ref()));
    form.push(("client_secret", self.client_secret.expose_secret()));
    form.push(("redirect_uri", request.redirect_uri));
    if self.pkce_enabled {
      form.push(("code_verifier", request.pkce_verifier.as_str()));
    }

    let body = exchange_token(
      ProviderKind::Github,
      self
        .client
        .post(self.token_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::USER_AGENT, self.user_agent.clone())
        .form(&form),
    )
    .await?;

    let token = decode_token_response(&body)?;
    let profile_body = fetch_user_info_bytes(
      ProviderKind::Github,
      self
        .client
        .get(self.user_info_url.clone())
        .bearer_auth(&token.access_token)
        .header(reqwest::header::USER_AGENT, self.user_agent.clone())
        .header(reqwest::header::ACCEPT, GITHUB_API_ACCEPT)
        .header("X-GitHub-Api-Version", GITHUB_API_VERSION),
    )
    .await?;

    let mut identity = parse_profile(&profile_body)?;
    if self.fetch_primary_email && identity.email_verified != Some(true) {
      let emails_body = fetch_user_info_bytes(
        ProviderKind::Github,
        self
          .client
          .get(self.user_emails_url.clone())
          .bearer_auth(&token.access_token)
          .header(reqwest::header::USER_AGENT, self.user_agent.clone())
          .header(reqwest::header::ACCEPT, GITHUB_API_ACCEPT)
          .header("X-GitHub-Api-Version", GITHUB_API_VERSION),
      )
      .await?;
      if let Some(primary) = parse_primary_verified_email(&emails_body)? {
        identity.email = Some(primary);
        identity.email_verified = Some(true);
      }
    }

    let tokens = TokenSet {
      access_token: SecretString::from(token.access_token),
      token_type: token.token_type.unwrap_or_else(|| "Bearer".to_owned()),
      expires_in: token.expires_in.map(Duration::from_secs),
      refresh_token: token.refresh_token.map(SecretString::from),
      refresh_token_expires_in: token.refresh_token_expires_in.map(Duration::from_secs),
      id_token: None,
      scopes: split_scopes(token.scope.as_deref()),
    };

    Ok(ExchangeResult { identity, tokens })
  }

  pub(crate) async fn refresh_token(
    &self,
    request: RefreshTokenRequest<'_>,
  ) -> Result<TokenSet, RathError> {
    let form = [
      ("grant_type", "refresh_token"),
      ("refresh_token", request.refresh_token.expose_secret()),
      ("client_id", self.client_id.as_ref()),
      ("client_secret", self.client_secret.expose_secret()),
    ];

    let body = exchange_token(
      ProviderKind::Github,
      self
        .client
        .post(self.token_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::USER_AGENT, self.user_agent.clone())
        .form(&form),
    )
    .await?;

    let token = decode_token_response(&body)?;
    Ok(TokenSet {
      access_token: SecretString::from(token.access_token),
      token_type: token.token_type.unwrap_or_else(|| "Bearer".to_owned()),
      expires_in: token.expires_in.map(Duration::from_secs),
      refresh_token: token.refresh_token.map(SecretString::from),
      refresh_token_expires_in: token.refresh_token_expires_in.map(Duration::from_secs),
      id_token: None,
      scopes: split_scopes(token.scope.as_deref()),
    })
  }
}

#[derive(Debug, Deserialize)]
struct GithubTokenResponse {
  access_token: String,
  #[serde(default)]
  token_type: Option<String>,
  #[serde(default)]
  expires_in: Option<u64>,
  #[serde(default)]
  refresh_token: Option<String>,
  #[serde(default)]
  refresh_token_expires_in: Option<u64>,
  #[serde(default)]
  scope: Option<String>,
}

fn decode_token_response(encoded: &[u8]) -> Result<GithubTokenResponse, RathError> {
  let Ok(token) = serde_json::from_slice::<GithubTokenResponse>(encoded) else {
    if let Some(error) = decode_oauth_200_error(ProviderKind::Github, encoded) {
      return Err(error);
    }
    warn!("GitHub token response could not be decoded");
    return Err(RathError::InvalidProviderResponse);
  };
  if !is_valid_access_token(&token.access_token) {
    return Err(RathError::InvalidProviderResponse);
  }
  Ok(token)
}

#[derive(Deserialize)]
struct GithubProfile<'a> {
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
  #[serde(borrow)]
  email: Cow<'a, str>,
  primary: bool,
  verified: bool,
}

fn parse_profile(encoded: &[u8]) -> Result<VerifiedIdentity, RathError> {
  let profile: GithubProfile<'_> =
    serde_json::from_slice(encoded).map_err(|_| RathError::InvalidProviderResponse)?;
  let id = profile.id.ok_or(RathError::InvalidIdentity)?;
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
  Ok(
    emails
      .into_iter()
      .find(|entry| entry.primary && entry.verified)
      .and_then(|entry| trim_non_empty(Some(entry.email.as_ref()))),
  )
}
