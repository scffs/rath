use std::{borrow::Cow, sync::Arc, time::Duration};

use jsonwebtoken::{
  Algorithm, Validation, decode, decode_header, errors::ErrorKind, get_current_timestamp,
};
use reqwest::{Client, header::HeaderValue};
use secrecy::SecretString;
use serde::Deserialize;
use tracing::warn;
use url::Url;

use crate::{
  config::TelegramConfig,
  error::{ConfigError, RathError},
  http::{
    AuthUrlParams, build_authorization_url, build_basic_auth_header, decode_oauth_200_error,
    decode_object, exchange_token, full_name, is_valid_access_token, parse_endpoint,
    profile_avatar, split_scopes, trim_non_empty, validate_client_id, validate_refresh_token,
    validate_secret,
  },
  jwks::{HttpJwksFetcher, JwksResolver},
  pkce::Nonce,
  types::{
    AuthorizationRequest, AuthorizationStart, CallbackCode, ExchangeRequest, ExchangeResult,
    ProviderKind, TelegramSigningAlg, TokenSet, VerifiedIdentity,
  },
};

const TELEGRAM_ISSUER: &str = "https://oauth.telegram.org";
const AUTHORIZATION_URL: &str = "https://oauth.telegram.org/auth";
const TOKEN_URL: &str = "https://oauth.telegram.org/token";
const JWKS_URL: &str = "https://oauth.telegram.org/.well-known/jwks.json";

struct AllowedValidations {
  rs256: Option<Validation>,
  es256: Option<Validation>,
  eddsa: Option<Validation>,
}

impl AllowedValidations {
  fn from_config(allowed_algs: &[TelegramSigningAlg], client_id: &str) -> Result<Self, RathError> {
    if allowed_algs.is_empty() {
      return Err(RathError::InvalidConfig(
        ConfigError::InvalidAllowedAlgorithms,
      ));
    }

    let mut validations = Self {
      rs256: None,
      es256: None,
      eddsa: None,
    };

    for alg in allowed_algs {
      match alg {
        TelegramSigningAlg::Rs256 => {
          validations
            .rs256
            .get_or_insert_with(|| build_validation(Algorithm::RS256, client_id));
        }
        TelegramSigningAlg::Es256 => {
          validations
            .es256
            .get_or_insert_with(|| build_validation(Algorithm::ES256, client_id));
        }
        TelegramSigningAlg::EdDsa => {
          validations
            .eddsa
            .get_or_insert_with(|| build_validation(Algorithm::EdDSA, client_id));
        }
      }
    }

    Ok(validations)
  }

  const fn validation_for(&self, algorithm: Algorithm) -> Option<&Validation> {
    match algorithm {
      Algorithm::RS256 => self.rs256.as_ref(),
      Algorithm::ES256 => self.es256.as_ref(),
      Algorithm::EdDSA => self.eddsa.as_ref(),
      _ => None,
    }
  }
}

fn build_validation(algorithm: Algorithm, client_id: &str) -> Validation {
  let mut validation = Validation::new(algorithm);
  validation.validate_nbf = true;
  validation.set_issuer(&[TELEGRAM_ISSUER]);
  validation.set_audience(&[client_id]);
  validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
  validation
}

pub(crate) struct TelegramProvider {
  client: Client,
  client_id: Box<str>,
  basic_auth: HeaderValue,
  default_scope: Box<str>,
  validations: AllowedValidations,
  authorization_url: Url,
  token_url: Url,
  jwks: JwksResolver,
}

impl TelegramProvider {
  pub(crate) fn new(client: Client, config: &TelegramConfig) -> Result<Self, RathError> {
    let client_id = validate_client_id(&config.client_id)?;
    let client_secret = validate_secret(&config.client_secret)?;
    let validations = AllowedValidations::from_config(&config.allowed_algs, &client_id)?;
    let basic_auth = build_basic_auth_header(&client_id, &client_secret)?;
    let jwks_url = parse_endpoint(config.jwks_url.as_deref(), JWKS_URL)?;
    let fetcher = config
      .jwks_fetcher
      .clone()
      .unwrap_or_else(|| Arc::new(HttpJwksFetcher::new(client.clone(), jwks_url)));

    Ok(Self {
      client,
      client_id,
      basic_auth,
      default_scope: join_scopes(config.scopes.iter().map(String::as_str)).into_boxed_str(),
      validations,
      authorization_url: parse_endpoint(config.authorization_url.as_deref(), AUTHORIZATION_URL)?,
      token_url: parse_endpoint(config.token_url.as_deref(), TOKEN_URL)?,
      jwks: JwksResolver::new(fetcher),
    })
  }

  pub(crate) fn authorization_url(
    &self,
    request: AuthorizationRequest<'_>,
  ) -> Result<Url, RathError> {
    if !matches!(request.start, AuthorizationStart::Telegram) {
      return Err(RathError::InvalidFlow);
    }
    let nonce = request.nonce.ok_or(RathError::InvalidFlow)?;
    let owned_scope;
    let scope = if let Some(scopes) = request.scopes {
      owned_scope = join_scopes(scopes.iter().copied());
      owned_scope.as_str()
    } else {
      self.default_scope.as_ref()
    };

    let eddsa_only = self.validations.rs256.is_none() && self.validations.es256.is_none();
    if !scope.split_ascii_whitespace().any(|name| name == "openid")
      || (eddsa_only && scope != "openid")
    {
      return Err(RathError::InvalidFlow);
    }

    build_authorization_url(&AuthUrlParams {
      base: &self.authorization_url,
      client_id: &self.client_id,
      redirect_uri: request.redirect_uri,
      scope: Some(scope),
      state: request.state,
      pkce_challenge: Some(request.pkce_challenge),
      nonce: Some(nonce),
      provider_params: &[],
      extra_params: request.extra_params,
    })
  }

  pub(crate) async fn authenticate(
    &self,
    request: ExchangeRequest<'_>,
  ) -> Result<ExchangeResult, RathError> {
    let CallbackCode::Telegram { code } = request.callback else {
      return Err(RathError::InvalidFlow);
    };
    if code.trim().is_empty() {
      return Err(RathError::InvalidFlow);
    }
    let nonce = request.nonce.ok_or(RathError::InvalidFlow)?;
    let form = [
      ("grant_type", "authorization_code"),
      ("code", code.as_str()),
      ("client_id", self.client_id.as_ref()),
      ("redirect_uri", request.redirect_uri),
      ("code_verifier", request.pkce_verifier.as_str()),
    ];

    let body = exchange_token(
      ProviderKind::Telegram,
      self
        .client
        .post(self.token_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::AUTHORIZATION, self.basic_auth.clone())
        .form(&form),
    )
    .await?;

    let token = decode_token_response(&body)?;
    let identity = self
      .verify_id_token_claims(&token.id_token, nonce, false)
      .await
      .map_err(RathError::after_code_exchange)?;
    let tokens = TokenSet {
      access_token: cow_to_secret(token.access_token),
      token_type: token.token_type.into_owned(),
      expires_in: token.expires_in.map(Duration::from_secs),
      refresh_token: token.refresh_token.map(cow_to_secret),
      refresh_token_expires_in: None,
      id_token: Some(cow_to_secret(token.id_token)),
      scopes: split_scopes(token.scope.as_deref()),
    };

    Ok(ExchangeResult { identity, tokens })
  }

  pub(crate) async fn verify_id_token(
    &self,
    id_token: &str,
    nonce: &Nonce,
  ) -> Result<VerifiedIdentity, RathError> {
    self.verify_id_token_claims(id_token, nonce, true).await
  }

  async fn verify_id_token_claims(
    &self,
    id_token: &str,
    nonce: &Nonce,
    require_nonce: bool,
  ) -> Result<VerifiedIdentity, RathError> {
    let header = decode_header(id_token).map_err(|_| RathError::InvalidIdentity)?;
    let validation = self
      .validations
      .validation_for(header.alg)
      .ok_or(RathError::InvalidIdentity)?;
    let key_id = header
      .kid
      .as_deref()
      .filter(|kid| !kid.is_empty())
      .ok_or(RathError::InvalidIdentity)?;
    let decoding_key = self.jwks.resolve_for_algorithm(key_id, header.alg).await?;

    let claims = decode::<TelegramClaims>(id_token, &decoding_key, validation)
      .map_err(|error| {
        let category = jwt_error_category(error.kind());
        warn!(category, "Telegram ID token validation failed");
        RathError::InvalidIdentity
      })?
      .claims;

    validate_claims(
      &claims,
      self.client_id.as_ref(),
      nonce.as_str(),
      require_nonce,
      get_current_timestamp().saturating_add(validation.leeway),
    )?;
    let phone = trim_non_empty(claims.phone_number);
    let username = trim_non_empty(claims.preferred_username);
    let avatar_url = profile_avatar(claims.picture);
    let display_name = trim_non_empty(claims.name)
      .or_else(|| full_name(claims.given_name, claims.family_name))
      .or_else(|| username.clone())
      .unwrap_or_else(|| "Telegram user".to_owned());

    Ok(VerifiedIdentity {
      provider: ProviderKind::Telegram,
      subject: claims.sub,
      provider_numeric_id: claims.id,
      display_name,
      username,
      avatar_url,
      email: None,
      email_verified: None,
      phone_verified: phone.as_ref().and(claims.phone_number_verified),
      phone,
      verified: None,
    })
  }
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

fn cow_to_secret(value: Cow<'_, str>) -> SecretString {
  match value {
    Cow::Borrowed(text) => SecretString::from(text),
    Cow::Owned(text) => SecretString::from(text),
  }
}

const fn jwt_error_category(kind: &ErrorKind) -> &'static str {
  match kind {
    ErrorKind::InvalidSignature => "invalid_signature",
    ErrorKind::ExpiredSignature => "expired",
    ErrorKind::ImmatureSignature => "not_before",
    _ => "invalid_token",
  }
}

#[derive(Deserialize)]
struct TelegramTokenResponse<'a> {
  error: Option<serde::de::IgnoredAny>,
  #[serde(borrow)]
  access_token: Cow<'a, str>,
  #[serde(borrow)]
  id_token: Cow<'a, str>,
  #[serde(borrow)]
  token_type: Cow<'a, str>,
  #[serde(default)]
  expires_in: Option<u64>,
  #[serde(default, borrow)]
  refresh_token: Option<Cow<'a, str>>,
  #[serde(default, borrow)]
  scope: Option<Cow<'a, str>>,
}

fn decode_token_response(encoded: &[u8]) -> Result<TelegramTokenResponse<'_>, RathError> {
  let Ok(mut token) = decode_object::<TelegramTokenResponse<'_>>(encoded) else {
    if let Some(error) = decode_oauth_200_error(ProviderKind::Telegram, encoded) {
      return Err(error);
    }
    warn!("Telegram token response JSON could not be decoded");
    return Err(RathError::InvalidProviderResponse);
  };

  if token.error.is_some()
    || !is_valid_access_token(&token.access_token)
    || token.id_token.is_empty()
    || !token.token_type.eq_ignore_ascii_case("Bearer")
  {
    return Err(RathError::InvalidProviderResponse);
  }

  validate_refresh_token(&mut token.refresh_token)?;
  Ok(token)
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum TelegramAudience {
  Single(String),
  Multiple(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct TelegramClaims {
  sub: String,
  #[serde(default)]
  id: Option<u64>,
  aud: TelegramAudience,
  #[serde(rename = "exp")]
  expires_at: u64,
  #[serde(rename = "iat")]
  issued_at: u64,
  #[serde(default)]
  nonce: Option<String>,
  #[serde(default)]
  azp: Option<String>,
  #[serde(default)]
  name: Option<String>,
  #[serde(default)]
  given_name: Option<String>,
  #[serde(default)]
  family_name: Option<String>,
  #[serde(default)]
  preferred_username: Option<String>,
  #[serde(default)]
  picture: Option<String>,
  #[serde(default)]
  phone_number: Option<String>,
  #[serde(default)]
  phone_number_verified: Option<bool>,
}

fn validate_claims(
  claims: &TelegramClaims,
  client_id: &str,
  expected_nonce: &str,
  require_nonce: bool,
  latest_issue_time: u64,
) -> Result<(), RathError> {
  if claims.issued_at >= claims.expires_at || claims.issued_at > latest_issue_time {
    return Err(RathError::InvalidIdentity);
  }
  let audience_matches = match &claims.aud {
    TelegramAudience::Single(audience) => audience == client_id,
    TelegramAudience::Multiple(audiences) => {
      audiences.len() == 1
        && audiences
          .first()
          .is_some_and(|audience| audience == client_id)
    }
  };
  let authorized_party_matches = claims
    .azp
    .as_deref()
    .is_none_or(|authorized_party| authorized_party == client_id);
  let nonce_matches = match claims.nonce.as_deref() {
    Some(actual) => actual == expected_nonce,
    None => !require_nonce,
  };
  let subject_valid = !claims.sub.trim().is_empty()
    && claims.sub.len() <= 255
    && claims.sub.is_ascii()
    && !claims.sub.bytes().any(|b| b.is_ascii_control());

  if audience_matches && authorized_party_matches && nonce_matches && subject_valid {
    Ok(())
  } else {
    Err(RathError::InvalidIdentity)
  }
}

#[cfg(test)]
mod tests {
  use std::borrow::Cow;

  use jsonwebtoken::Algorithm;
  use reqwest::Client;
  use secrecy::ExposeSecret as _;

  use super::{TelegramProvider, cow_to_secret, decode_token_response, validate_claims};
  use crate::{
    config::TelegramConfig,
    error::RathError,
    pkce::{CsrfState, Nonce, PkcePair},
    types::{AuthorizationRequest, AuthorizationStart, CallbackCode, ExchangeRequest},
  };

  #[test]
  fn telegram_accepts_issuance_up_to_the_clock_skew_boundary() {
    let claims =
      serde_json::from_str(r#"{"aud":"client","sub":"user","iat":160,"exp":200,"nonce":"saved"}"#)
        .expect("claims");
    assert_eq!(
      validate_claims(&claims, "client", "saved", true, 160),
      Ok(())
    );
    assert_eq!(
      validate_claims(&claims, "client", "saved", true, 159),
      Err(RathError::InvalidIdentity)
    );
  }

  #[tokio::test]
  async fn telegram_provider_defensive_guards_and_escaped_tokens() {
    let provider = TelegramProvider::new(Client::new(), &TelegramConfig::new("cid", "csec"))
      .expect("provider builds");
    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let nonce = Nonce::generate();

    assert!(
      provider
        .validations
        .validation_for(Algorithm::HS256)
        .is_none()
    );
    assert_eq!(
      provider
        .authorization_url(
          AuthorizationRequest::new(
            &AuthorizationStart::github(),
            "https://app.example/cb",
            &state,
            pkce.challenge(),
          )
          .with_nonce(&nonce)
        )
        .err(),
      Some(RathError::InvalidFlow)
    );

    let wrong_cb = CallbackCode::Github { code: "c".into() };
    assert_eq!(
      provider
        .authenticate(
          ExchangeRequest::new(&wrong_cb, "https://app.example/cb", &state, pkce.verifier())
            .with_nonce(&nonce)
        )
        .await
        .err(),
      Some(RathError::InvalidFlow)
    );

    let token = decode_token_response(
      br#"{"access_token":"tok\u002d1","id_token":"id\u002d1","token_type":"Bearer"}"#,
    )
    .expect("escaped token JSON decodes");
    assert_eq!(cow_to_secret(token.access_token).expose_secret(), "tok-1");
    assert_eq!(
      cow_to_secret(Cow::Borrowed("borrowed")).expose_secret(),
      "borrowed"
    );
  }
}
