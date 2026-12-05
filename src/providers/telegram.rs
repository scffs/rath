use std::{sync::Arc, time::Duration};

use jsonwebtoken::{Algorithm, Validation, decode, decode_header};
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
    exchange_token, is_valid_access_token, parse_endpoint, split_scopes, trim_owned_non_empty,
    validate_client_id, validate_secret,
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

pub(crate) struct TelegramProvider {
  client: Client,
  client_id: Box<str>,
  basic_auth: HeaderValue,
  default_scope: Box<str>,
  allowed_algs: Vec<TelegramSigningAlg>,
  authorization_url: Url,
  token_url: Url,
  jwks: JwksResolver,
}

impl TelegramProvider {
  pub(crate) fn new(client: Client, config: &TelegramConfig) -> Result<Self, RathError> {
    if config.allowed_algs.is_empty() {
      return Err(RathError::InvalidConfig(
        ConfigError::InvalidAllowedAlgorithms,
      ));
    }

    let client_id = validate_client_id(&config.client_id)?;
    let client_secret = validate_secret(&config.client_secret)?;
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
      default_scope: config.scopes.join(" ").into_boxed_str(),
      allowed_algs: config.allowed_algs.clone(),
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
      owned_scope = scopes.join(" ");
      owned_scope.as_str()
    } else {
      self.default_scope.as_ref()
    };

    build_authorization_url(&AuthUrlParams {
      base: &self.authorization_url,
      client_id: &self.client_id,
      redirect_uri: request.redirect_uri,
      scope: Some(scope),
      state: request.state,
      pkce_challenge: Some(request.pkce_challenge),
      nonce: Some(nonce),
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
    let identity = self.verify_id_token(&token.id_token, nonce).await?;
    let tokens = TokenSet {
      access_token: SecretString::from(token.access_token),
      token_type: token.token_type,
      expires_in: token.expires_in.map(Duration::from_secs),
      refresh_token: token.refresh_token.map(SecretString::from),
      refresh_token_expires_in: None,
      id_token: Some(SecretString::from(token.id_token)),
      scopes: split_scopes(token.scope.as_deref()),
    };

    Ok(ExchangeResult { identity, tokens })
  }

  pub(crate) async fn verify_id_token(
    &self,
    id_token: &str,
    nonce: &Nonce,
  ) -> Result<VerifiedIdentity, RathError> {
    let header = decode_header(id_token).map_err(|_| RathError::InvalidIdentity)?;
    let allowed = self.allowed_algs.iter().any(|alg| match alg {
      TelegramSigningAlg::Rs256 => header.alg == Algorithm::RS256,
      TelegramSigningAlg::Es256 => header.alg == Algorithm::ES256,
      TelegramSigningAlg::EdDsa => header.alg == Algorithm::EdDSA,
    });
    if !allowed {
      return Err(RathError::InvalidIdentity);
    }

    let key_id = header.kid.ok_or(RathError::InvalidIdentity)?;
    let decoding_key = self.jwks.resolve(&key_id).await?;
    let mut validation = Validation::new(header.alg);
    validation.validate_nbf = true;
    validation.set_issuer(&[TELEGRAM_ISSUER]);
    validation.set_audience(&[self.client_id.as_ref()]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

    let claims = decode::<TelegramClaims>(id_token, &decoding_key, &validation)
      .map_err(|_| RathError::InvalidIdentity)?
      .claims;

    validate_claims(&claims, self.client_id.as_ref(), nonce.as_str())?;
    let name = trim_owned_non_empty(claims.name);
    let username = trim_owned_non_empty(claims.preferred_username);
    let avatar_url = trim_owned_non_empty(claims.picture);
    let display_name = name
      .or_else(|| username.clone())
      .unwrap_or_else(|| "Telegram user".into());

    Ok(VerifiedIdentity {
      provider: ProviderKind::Telegram,
      subject: claims.sub,
      provider_numeric_id: claims.id,
      display_name,
      username,
      avatar_url,
      email: None,
      email_verified: None,
      phone: trim_owned_non_empty(claims.phone_number),
      phone_verified: claims.phone_number_verified,
      verified: None,
    })
  }
}

#[derive(Debug, Deserialize)]
struct TelegramTokenResponse {
  access_token: String,
  id_token: String,
  token_type: String,
  #[serde(default)]
  expires_in: Option<u64>,
  #[serde(default)]
  refresh_token: Option<String>,
  #[serde(default)]
  scope: Option<String>,
}

fn decode_token_response(encoded: &[u8]) -> Result<TelegramTokenResponse, RathError> {
  let Ok(token) = serde_json::from_slice::<TelegramTokenResponse>(encoded) else {
    if let Some(error) = decode_oauth_200_error(ProviderKind::Telegram, encoded) {
      return Err(error);
    }
    warn!(
      bytes = encoded.len(),
      "Telegram token response JSON could not be decoded"
    );
    return Err(RathError::InvalidProviderResponse);
  };

  if !is_valid_access_token(&token.access_token)
    || token.id_token.is_empty()
    || !token.token_type.eq_ignore_ascii_case("Bearer")
  {
    return Err(RathError::InvalidProviderResponse);
  }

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
  _expires_at: u64,
  #[serde(rename = "iat")]
  _issued_at: u64,
  nonce: String,
  #[serde(default)]
  azp: Option<String>,
  #[serde(default)]
  name: Option<String>,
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
) -> Result<(), RathError> {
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
  let nonce_matches = claims.nonce == expected_nonce;
  let subject_valid =
    !claims.sub.trim().is_empty() && claims.sub.len() <= 255 && claims.sub.is_ascii();

  if audience_matches && authorized_party_matches && nonce_matches && subject_valid {
    Ok(())
  } else {
    Err(RathError::InvalidIdentity)
  }
}
