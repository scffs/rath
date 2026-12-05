use std::sync::Arc;

use jsonwebtoken::{
  Algorithm, Validation, decode, decode_header,
  errors::{Error as JwtError, ErrorKind as JwtErrorKind},
};
use reqwest::{Client, RequestBuilder};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use tracing::warn;
use url::Url;

use crate::{
  config::TelegramConfig,
  error::RathError,
  http::{
    build_authorization_url, decode_oauth_200_error, exchange_token, parse_endpoint,
    validate_client_id, validate_secret,
  },
  jwks::{HttpJwksFetcher, JwksResolver},
  types::{ProviderKind, VerifiedIdentity},
};

const TELEGRAM_ISSUER: &str = "https://oauth.telegram.org";
const AUTHORIZATION_URL: &str = "https://oauth.telegram.org/auth";
const TOKEN_URL: &str = "https://oauth.telegram.org/token";
const JWKS_URL: &str = "https://oauth.telegram.org/.well-known/jwks.json";

pub(crate) struct TelegramProvider {
  client: Client,
  client_id: Box<str>,
  client_secret: SecretString,
  authorization_url: Url,
  token_url: Url,
  jwks: JwksResolver,
}

impl TelegramProvider {
  pub(crate) fn new(client: Client, config: &TelegramConfig) -> Result<Self, RathError> {
    let jwks_url = parse_endpoint(config.jwks_url.as_deref(), JWKS_URL)?;
    let fetcher = config
      .jwks_fetcher
      .clone()
      .unwrap_or_else(|| Arc::new(HttpJwksFetcher::new(client.clone(), jwks_url)));

    Ok(Self {
      client,
      client_id: validate_client_id(&config.client_id)?,
      client_secret: validate_secret(&config.client_secret)?,
      authorization_url: parse_endpoint(config.authorization_url.as_deref(), AUTHORIZATION_URL)?,
      token_url: parse_endpoint(config.token_url.as_deref(), TOKEN_URL)?,
      jwks: JwksResolver::new(fetcher),
    })
  }

  pub(crate) fn authorization_url(
    &self,
    redirect_uri: &str,
    state: &str,
    verifier: &str,
    nonce: &str,
  ) -> Url {
    build_authorization_url(
      &self.authorization_url,
      &self.client_id,
      redirect_uri,
      "openid profile",
      state,
      verifier,
      Some(nonce),
    )
  }

  pub(crate) async fn authenticate(
    &self,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
    nonce: &str,
  ) -> Result<VerifiedIdentity, RathError> {
    let body = exchange_token(
      ProviderKind::Telegram,
      self.token_request(redirect_uri, code, verifier),
    )
    .await?;

    let token = decode_token_response(&body)?;
    self.identity(&token.id_token, nonce).await
  }

  fn token_request(&self, redirect_uri: &str, code: &str, verifier: &str) -> RequestBuilder {
    let form = [
      ("grant_type", "authorization_code"),
      ("code", code),
      ("client_id", self.client_id.as_ref()),
      ("redirect_uri", redirect_uri),
      ("code_verifier", verifier),
    ];

    self
      .client
      .post(self.token_url.clone())
      .header(reqwest::header::ACCEPT, "application/json")
      .form(&form)
      .basic_auth(
        self.client_id.as_ref(),
        Some(self.client_secret.expose_secret()),
      )
  }

  async fn identity(&self, id_token: &str, nonce: &str) -> Result<VerifiedIdentity, RathError> {
    let header = decode_header(id_token).map_err(|error| {
      warn!(
        category = jwt_error_category(&error),
        "Telegram ID token header could not be decoded"
      );
      RathError::InvalidIdentity
    })?;

    if header.alg != Algorithm::RS256 {
      warn!(algorithm = ?header.alg, "Telegram ID token uses an unsupported signing algorithm");
      return Err(RathError::InvalidIdentity);
    }

    let key_id = header.kid.ok_or_else(|| {
      warn!("Telegram ID token header does not contain a key ID");
      RathError::InvalidIdentity
    })?;
    let decoding_key = self.jwks.resolve(&key_id).await?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_nbf = true;
    validation.set_issuer(&[TELEGRAM_ISSUER]);
    validation.set_audience(&[self.client_id.as_ref()]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

    let claims = decode::<TelegramClaims>(id_token, &decoding_key, &validation)
      .map_err(|error| {
        warn!(
          algorithm = ?header.alg,
          category = jwt_error_category(&error),
          "Telegram ID token validation failed"
        );
        RathError::InvalidIdentity
      })?
      .claims;

    validate_claims(&claims, self.client_id.as_ref(), nonce)?;
    let name = non_empty_trimmed(claims.name);
    let username = non_empty_trimmed(claims.preferred_username);
    let avatar_url = non_empty_trimmed(claims.picture);
    let display_name = name
      .or_else(|| username.clone())
      .unwrap_or_else(|| "Telegram user".into());

    Ok(VerifiedIdentity {
      provider: ProviderKind::Telegram,
      subject: claims.sub,
      display_name,
      avatar_url,
      username,
    })
  }
}

fn non_empty_trimmed(value: Option<String>) -> Option<String> {
  value.and_then(|text| {
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
  })
}

#[derive(Debug, Deserialize)]
struct TelegramTokenResponse {
  access_token: String,
  id_token: String,
  token_type: String,
}

#[derive(Debug, PartialEq, Eq)]
struct VerifiedTelegramToken {
  id_token: String,
}

fn decode_token_response(encoded: &[u8]) -> Result<VerifiedTelegramToken, RathError> {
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

  if token.access_token.is_empty()
    || token.id_token.is_empty()
    || !token.token_type.eq_ignore_ascii_case("Bearer")
  {
    return Err(RathError::InvalidProviderResponse);
  }

  Ok(VerifiedTelegramToken {
    id_token: token.id_token,
  })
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
  #[serde(rename = "iss")]
  _issuer: String,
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

fn jwt_error_category(error: &JwtError) -> &'static str {
  match error.kind() {
    JwtErrorKind::InvalidToken => "invalid_token",
    JwtErrorKind::InvalidSignature => "invalid_signature",
    JwtErrorKind::InvalidEcdsaKey => "invalid_ecdsa_key",
    JwtErrorKind::InvalidEddsaKey => "invalid_eddsa_key",
    JwtErrorKind::InvalidRsaKey(_) => "invalid_rsa_key",
    JwtErrorKind::RsaFailedSigning => "rsa_failed_signing",
    JwtErrorKind::Signing(_) => "signing_failed",
    JwtErrorKind::InvalidAlgorithmName => "invalid_algorithm_name",
    JwtErrorKind::InvalidKeyFormat => "invalid_key_format",
    JwtErrorKind::MissingRequiredClaim(_) => "missing_required_claim",
    JwtErrorKind::InvalidClaimFormat(_) => "invalid_claim_format",
    JwtErrorKind::ExpiredSignature => "expired_signature",
    JwtErrorKind::InvalidIssuer => "invalid_issuer",
    JwtErrorKind::InvalidAudience => "invalid_audience",
    JwtErrorKind::InvalidSubject => "invalid_subject",
    JwtErrorKind::ImmatureSignature => "immature_signature",
    JwtErrorKind::InvalidAlgorithm => "invalid_algorithm",
    JwtErrorKind::MissingAlgorithm => "missing_algorithm",
    JwtErrorKind::Base64(_) => "invalid_base64",
    JwtErrorKind::Json(_) => "invalid_json",
    JwtErrorKind::Utf8(_) => "invalid_utf8",
    JwtErrorKind::Provider(_) => "provider_error",
    _ => "unknown",
  }
}

#[cfg(test)]
mod tests {
  use std::{
    collections::{HashMap, VecDeque},
    sync::{
      Arc, Mutex as StdMutex,
      atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
  };

  use async_trait::async_trait;
  use serde_json::json;

  use super::{TelegramClaims, TelegramProvider, decode_token_response, validate_claims};
  use crate::{
    config::TelegramConfig,
    error::{ConfigError, RathError},
    jwks::{JwksFetch, JwksFetchError, JwksFetcher},
    types::ProviderKind,
  };

  const RSA_MODULUS: &str = concat!(
    "9O56-FuNRdwzRdCGNjikBLTdb5xKCNgqDSrdxINqjXPNGBodIPOQOKGQgoXmyPohzYAPgPhTvu8waijH",
    "2ULD5h50GBmIycgIrg2qlqu9jcZdX7Rvr-27cN1AZxSGbhCo-XFZGnI4dPxzNzsHAMFdO-UVZjPob67-",
    "6MrwUXGeK6IzVUAx0PT40O27UuBjhPawbqGW1iEsAfxfkHjzP4zbd-sU6zgSNszFAPLXN5TUSLOPsakE",
    "HR9sMoweh5ofhufzSdVoDKQ6YY1-PpvoXttZsMr0gEr9BcLqsysF2pCtBbkI_uvN6QvYZvlUWAMvVWvo",
    "nfx4gah6Qt-6ioSNmXQ1yw",
  );

  const TEST_RSA_MODULUS: &str = concat!(
    "s68Jfxs6CUTYwiw5eLUK4iVBXLaoT_O2frWCP7h8EfxhDCIt-Se1nCebnN8r9KOgjDseY30XSLGC7-2X",
    "hiU5h-8UOcVx51xQP6uxFdiOWEb58p40Ih_-BLFKyQ-cpcM3f6-oguoA0shC5V3ybWV8LQWg6IbsRS5I",
    "8AKKRVNKBp3c3-aKEYwCuuvm2oOka43eZ1Vl3NXJ1XKWch61ukhlbK6Cu9lZAnFfWwm9fNj_DSQjzEYe",
    "9UaXpP7oN1ZKnUCbp2EnTTFydlUz908gJPKjS2MWl5RCHCpjK1TvYg5qjPAPuO2-r1VkOgr0BCycl450",
    "yyzhDSVpVkYGoDYkFDTLXw",
  );
  const FUTURE_NBF_TOKEN: &str = concat!(
    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIiwidHlwIjoiSldUIn0.",
    "eyJpc3MiOiJodHRwczovL29hdXRoLnRlbGVncmFtLm9yZyIsImF1ZCI6InRlbGVncmFtLWNsaWVudCIs",
    "InN1YiI6IjEyMzQ1Njc4OSIsImlhdCI6MTczNTY4OTYwMCwiZXhwIjo0MTAyNDQ0ODAwLCJub25jZSI6",
    "ImV4cGVjdGVkLW5vbmNlIiwibmJmIjo0MTAyNDQ0ODAwfQ.",
    "Z7dzPe5NPGCTgovLAIUQXeaKcPXa3Dler-gAWwuxCDJVrbc0PdliLwKOdumy60Lo0dvlqjSevkKZUgNw",
    "UGWXaCyxeJuQi_1DJG2Jk0kD3-AT1NG1GVBXKv6twcYIu5QO3i7wKFK7H1V-3izH8UKCxV3f8xsPH-cx",
    "xJy0lHznCRcwdCRLf2QlrNq547McVPEOab9X3TUvGElVbgMKA4f04KEBZyFU-g6BfhQ7DTHt3xUuHk5e",
    "QScw-4t-sHeRxKv0lG149yXZpB1DzJPyLFqi2l0hPQDQgyD64f8gnRkX4-MddBKp55oWzxtvSbLqpyBj",
    "9UG4OCW6uv1lEiOB9HRp6A",
  );
  const EXPIRED_EXP_TOKEN: &str = concat!(
    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIiwidHlwIjoiSldUIn0.",
    "eyJpc3MiOiJodHRwczovL29hdXRoLnRlbGVncmFtLm9yZyIsImF1ZCI6InRlbGVncmFtLWNsaWVudCIs",
    "InN1YiI6IjEyMzQ1Njc4OSIsImlhdCI6MTczNTY4OTYwMCwiZXhwIjoxMDAwMDAwMDAwLCJub25jZSI6",
    "ImV4cGVjdGVkLW5vbmNlIn0.",
    "nezsK-6K-xjpJ7m19o4lUxuPTaJMIu2jPItSZ6yGT3_inX3rPToyLUWK4E3bw1gwzesR-2XEfad3Y1vb",
    "0wcj6VP7TNjGeJSe7Cn5C9TrfXir4sPi4ttAAdHzwn77773analh3kLGaCmyYN7T66zLVnhleTdEOAkF",
    "5mbQ-E-S9FN4gTSnpAGu3Kpjnb1BgxRRjuqNzNlypoc7LdkF-A8DqCCRX8fStrckQurDVX12ZTZwZaTR",
    "GVGSz_lwmzaMIKe4K3MTT2r5_LkFWDz409bXjusa--5Ml_fp7KuQ_S5M5eSiFPjxyQItnyN4u-1wge3f",
    "jwZ5yN9ILf5w2ccx3UfMUg",
  );
  const WRONG_ISS_TOKEN: &str = concat!(
    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIiwidHlwIjoiSldUIn0.",
    "eyJpc3MiOiJodHRwczovL2V2aWwuZXhhbXBsZSIsImF1ZCI6InRlbGVncmFtLWNsaWVudCIsInN1YiI6",
    "IjEyMzQ1Njc4OSIsImlhdCI6MTczNTY4OTYwMCwiZXhwIjo0MTAyNDQ0ODAwLCJub25jZSI6ImV4cGVj",
    "dGVkLW5vbmNlIn0.",
    "bhic1dcSZM_RHQpdlHzhBikw0ExcOKND0CC2dmLIWHkMGoovHjNM1l3pgL08EctSrn2o6xarUwBqjUCL",
    "xhS023m6khKM7GRRfW62VnDyF4-aRX3DcDpGiUi0KlZdZB10kh2do6EIFo2xRfZbdJ6AhXZXVAE3AL6l",
    "hLnNYBEIIVGCrMrWjxJeqi0MZOg-lgYRRi_2O7CHO6sOvEwGa44tLEt_6Bdbx6xMXUuVyLI897PHnOSd",
    "8pAhFll_ZRtBiDNhdomuRd9DR9VjRO9Z3LH35KwBjZ6VkySagjc2disjaQq_eef6912nIiQDCiGbwecw",
    "Mb3sX09YHyv6-ZOAxWxSLg",
  );
  const WRONG_AUD_TOKEN: &str = concat!(
    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIiwidHlwIjoiSldUIn0.",
    "eyJpc3MiOiJodHRwczovL29hdXRoLnRlbGVncmFtLm9yZyIsImF1ZCI6Im90aGVyLWNsaWVudCIsInN1",
    "YiI6IjEyMzQ1Njc4OSIsImlhdCI6MTczNTY4OTYwMCwiZXhwIjo0MTAyNDQ0ODAwLCJub25jZSI6ImV4",
    "cGVjdGVkLW5vbmNlIn0.",
    "kjmZVGsraJo6APnOVEzXkws2u2ZnL6bj62SOxouoSGDHwcCtqQPXq_ynyy4HTPszlxgmnRTaZ8s1fkU-",
    "wLPt-PQiKI85Ew2uuaXtLwauDh-y5hEoTNmqjo_haIUyzsJnuW5U9gNCDhxQVx9S1iA87CVF07TcKHMf",
    "7EhvqkHzYtcXK7twgp7Q3APGzXTPJcTNHvjIho9HpTsxrRiy8qLbkL-uIEQV6BuO8Mo8g09ZerE3x4Uy",
    "gUkqAb5bdTyUREj7fBWstyfxSyg02xl_FVyJXFNEHi6XJRXEMsV3Z2CObLSzXsEwVvcqmdLzlwmJal7g",
    "WTFNqTTH8mKti_HjjKVeGQ",
  );
  const WHITESPACE_CLAIMS_TOKEN: &str = concat!(
    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIiwidHlwIjoiSldUIn0.",
    "eyJpc3MiOiJodHRwczovL29hdXRoLnRlbGVncmFtLm9yZyIsImF1ZCI6InRlbGVncmFtLWNsaWVudCIs",
    "InN1YiI6IjEyMzQ1Njc4OSIsImlhdCI6MTczNTY4OTYwMCwiZXhwIjo0MTAyNDQ0ODAwLCJub25jZSI6",
    "ImV4cGVjdGVkLW5vbmNlIiwibmFtZSI6IiAgICIsInByZWZlcnJlZF91c2VybmFtZSI6IiAgIiwicGlj",
    "dHVyZSI6IiBcdCAifQ.",
    "El9q64lPgPDv7Dv-TgyqdsiF6CTwlZ24io2UIC6D5tiFMs78phKGO8ZSBmHN6TfaSF_DBkuLRqYc_tEV",
    "yBNgdfXfKrqxHLI4KWhR7DoKBiQO2CI9S9_KfdHv0MmA-obijR3QlKYuEQtZWvKl7Z98US1u7L2ys5a_",
    "KQ3WbozlcLn7dWtyM0P7JSrrPYRx7kmUsvJyP-AmMEhpHtQT2VsAascHXDxYwjjtmBXnCq1FqtsIAYGK",
    "OlINZmPhVf33oeftwEB0FFB3J2onrSgRIQavNPosRwWD-6crtUFN6gQd06exOKhOp0DBP3sD1nz3WzWd",
    "_EdHDkRn09LviR_Vc6cyFw",
  );
  const VALID_TRIMMED_CLAIMS_TOKEN: &str = concat!(
    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIiwidHlwIjoiSldUIn0.",
    "eyJpc3MiOiJodHRwczovL29hdXRoLnRlbGVncmFtLm9yZyIsImF1ZCI6InRlbGVncmFtLWNsaWVudCIs",
    "InN1YiI6IjEyMzQ1Njc4OSIsImlhdCI6MTczNTY4OTYwMCwiZXhwIjo0MTAyNDQ0ODAwLCJub25jZSI6",
    "ImV4cGVjdGVkLW5vbmNlIiwibmFtZSI6IiAgQWxpY2UgICIsInByZWZlcnJlZF91c2VybmFtZSI6IiBh",
    "bGljZV91ICIsInBpY3R1cmUiOiIgaHR0cHM6Ly90Lm1lL2EucG5nICJ9.",
    "AmjckihMXtEzPDjDbQW9czfvwwPcUcK0pj1hbFPbQDX_KBINmDFdjO_IljFUE-5dgIbeckLaoQ57erXO",
    "w--ucpYbXBikUPDkX2_gKlDjmjpYPKqM-3BNyiHlek9fNSdlu-wRDfOPIVOvbHmGD_sjP_NxcR45xPMs",
    "8KyncOdTfKXPIXIZt5pJpOczcb7NQfAJ7fsDgK-9KBlt1hagMNtM_T4sb2zb7s8A3aGRTpRvsxo8hnvu",
    "I_6MlycK3EsfCev8w4TRBQrqd9ypLjeWZ2fsUio-rgfCJkZso1WsOklDLmYXAKO8-pzSxXMyRFTiHh1k",
    "pdS7asSOt3T-YKS5WQP_9A",
  );

  struct StaticFetcher {
    responses: StdMutex<VecDeque<Result<JwksFetch, JwksFetchError>>>,
    calls: AtomicUsize,
  }

  impl StaticFetcher {
    fn new(modulus: &str) -> Self {
      let encoded = serde_json::to_vec(&json!({
        "keys": [{
          "alg": "RS256", "e": "AQAB", "kid": "key-1", "kty": "RSA",
          "n": modulus, "use": "sig"
        }]
      }))
      .expect("JWKS fixture serializes");
      Self {
        responses: StdMutex::new(VecDeque::from([Ok(JwksFetch::Modified {
          encoded,
          max_age: Some(Duration::from_hours(1)),
          etag: Some("v1".into()),
        })])),
        calls: AtomicUsize::new(0),
      }
    }
  }

  #[async_trait]
  impl JwksFetcher for StaticFetcher {
    async fn fetch(&self, _etag: Option<String>) -> Result<JwksFetch, JwksFetchError> {
      self.calls.fetch_add(1, Ordering::SeqCst);
      self
        .responses
        .lock()
        .expect("static JWKS responses lock")
        .pop_front()
        .expect("static JWKS response configured")
    }
  }

  #[test]
  fn authorization_url_includes_oidc_scope_nonce_and_pkce() {
    let provider = TelegramProvider::new(
      reqwest::Client::new(),
      &TelegramConfig::new("telegram-client", "client-secret"),
    )
    .expect("valid Telegram provider");
    let url = provider.authorization_url(
      "https://app.example/callback",
      "state-1",
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      "nonce-1",
    );
    let query = url.query_pairs().collect::<HashMap<_, _>>();
    assert_eq!(
      query.get("scope").map(AsRef::as_ref),
      Some("openid profile")
    );
    assert_eq!(query.get("nonce").map(AsRef::as_ref), Some("nonce-1"));
    assert_eq!(
      query.get("code_challenge_method").map(AsRef::as_ref),
      Some("S256")
    );
  }

  #[test]
  fn token_response_requires_a_non_empty_id_token() {
    let token = decode_token_response(
      br#"{"access_token":"access","id_token":"identity","token_type":"Bearer"}"#,
    )
    .expect("valid Telegram token response");
    assert_eq!(token.id_token, "identity");
    for invalid in [
      br#"{"access_token":"access","id_token":"identity"}"#.as_slice(),
      br#"{"access_token":"access","id_token":"identity","token_type":"MAC"}"#.as_slice(),
      br#"{"access_token":"access","id_token":"","token_type":"Bearer"}"#.as_slice(),
    ] {
      assert!(decode_token_response(invalid).is_err());
    }
  }

  #[tokio::test]
  async fn identity_accepts_valid_rs256_token_and_rejects_tampered_signature() {
    // shortcut: the signed fixture expires in 2100, regenerate it before then.
    let token = concat!(
      "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL29h",
      "dXRoLnRlbGVncmFtLm9yZyIsImF1ZCI6InRlbGVncmFtLWNsaWVudCIsInN1YiI6IjEyMzQ1Njc4OSIs",
      "ImlhdCI6MTczNTY4OTYwMCwiZXhwIjo0MTAyNDQ0ODAwLCJub25jZSI6ImV4cGVjdGVkLW5vbmNlIiwi",
      "bmFtZSI6IlRlbGVncmFtIEZpeHR1cmUifQ.TV6ncBOUNaXCZxJzXOgaVMEgg0Taex7fV8OvC6IL8EUhM",
      "u1AHVHRh6dUyVsj1UNdvq3F6kZ_fZ4KJffvtiKsVUdm-NBs_MSuN0Q3M-gHq46e0c2mm_zPdyq3fqr2V",
      "lNyC9OoVr5xdPSTqPnRqY6HAGBs7fn6KUgKT7kluMe158cYIk6dAaSOfke18Js7k4VtxLDLyF4xn-eVi",
      "DoIg0pDGEqUEIsQGk1L1M6mgRvCcmxgj67_7-i6aZW7RZey3bMAHPa88SabxSQ2TFQ3txxcjfFUf9Re9",
      "8obw5ULVad_A3znEiBT1OBjHUlDFciykvIc4qX7qEp1xsB-HQX7JlDUSQ",
    );
    let fetcher = Arc::new(StaticFetcher::new(RSA_MODULUS));
    let config =
      TelegramConfig::new("telegram-client", "client-secret").with_jwks_fetcher(fetcher.clone());
    let provider =
      TelegramProvider::new(reqwest::Client::new(), &config).expect("valid Telegram provider");

    let identity = provider
      .identity(token, "expected-nonce")
      .await
      .expect("valid signed token");
    assert_eq!(identity.provider, ProviderKind::Telegram);
    assert_eq!(identity.subject, "123456789");
    assert_eq!(identity.display_name, "Telegram Fixture");
    let (payload, signature) = token.rsplit_once('.').expect("signed token");
    let replacement = if signature.starts_with('A') { 'B' } else { 'A' };
    let tampered = format!("{payload}.{replacement}{}", &signature[1..]);
    assert!(matches!(
      provider.identity(&tampered, "expected-nonce").await,
      Err(RathError::InvalidIdentity)
    ));
    assert!(matches!(
      provider.identity(token, "wrong-nonce").await,
      Err(RathError::InvalidIdentity)
    ));
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);
  }

  #[tokio::test]
  async fn identity_enforces_nbf_exp_iss_aud_alg_and_trims_profile_claims() {
    let fetcher = Arc::new(StaticFetcher::new(TEST_RSA_MODULUS));
    let config = TelegramConfig::new("telegram-client", "client-secret").with_jwks_fetcher(fetcher);
    let provider =
      TelegramProvider::new(reqwest::Client::new(), &config).expect("valid Telegram provider");

    for bad_token in [
      "not-a-jwt",
      FUTURE_NBF_TOKEN,
      EXPIRED_EXP_TOKEN,
      WRONG_ISS_TOKEN,
      WRONG_AUD_TOKEN,
      "eyJhbGciOiJIUzI1NiIsImtpZCI6ImtleS0xIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL29hdXRoLnRlbGVncmFtLm9yZyJ9.sig",
      "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL29hdXRoLnRlbGVncmFtLm9yZyJ9.sig",
    ] {
      assert_eq!(
        provider.identity(bad_token, "expected-nonce").await,
        Err(RathError::InvalidIdentity)
      );
    }

    let whitespace_filtered = provider
      .identity(WHITESPACE_CLAIMS_TOKEN, "expected-nonce")
      .await
      .expect("valid signature with whitespace-only optional claims");
    assert_eq!(whitespace_filtered.display_name, "Telegram user");
    assert_eq!(whitespace_filtered.username, None);
    assert_eq!(whitespace_filtered.avatar_url, None);

    let trimmed = provider
      .identity(VALID_TRIMMED_CLAIMS_TOKEN, "expected-nonce")
      .await
      .expect("valid signature with padded optional claims");
    assert_eq!(trimmed.display_name, "Alice");
    assert_eq!(trimmed.username.as_deref(), Some("alice_u"));
    assert_eq!(trimmed.avatar_url.as_deref(), Some("https://t.me/a.png"));
  }

  #[test]
  fn claims_require_a_single_trusted_audience_and_nonce() {
    let valid = json!({
      "aud": "telegram-client", "exp": 2_000_000_000_u64, "iat": 1_999_999_000_u64,
      "iss": "https://oauth.telegram.org", "nonce": "expected-nonce", "sub": "123456789"
    });
    let claims: TelegramClaims =
      serde_json::from_value(valid.clone()).expect("valid claims fixture");
    assert!(validate_claims(&claims, "telegram-client", "expected-nonce").is_ok());
    assert!(validate_claims(&claims, "telegram-client", "other-nonce").is_err());

    let mut single_array_audience = valid.clone();
    single_array_audience["aud"] = json!(["telegram-client"]);
    let claims = serde_json::from_value(single_array_audience).expect("single-element array aud");
    assert!(validate_claims(&claims, "telegram-client", "expected-nonce").is_ok());

    let mut empty_array_audience = valid.clone();
    empty_array_audience["aud"] = json!([]);
    let claims = serde_json::from_value(empty_array_audience).expect("empty array aud");
    assert!(validate_claims(&claims, "telegram-client", "expected-nonce").is_err());

    let mut missing_iat = valid.clone();
    missing_iat
      .as_object_mut()
      .expect("claims object")
      .remove("iat");
    assert!(serde_json::from_value::<TelegramClaims>(missing_iat).is_err());

    let mut extra_audience = valid.clone();
    extra_audience["aud"] = json!(["telegram-client", "untrusted-client"]);
    extra_audience["azp"] = json!("telegram-client");
    let claims = serde_json::from_value(extra_audience).expect("typed audience array");
    assert!(validate_claims(&claims, "telegram-client", "expected-nonce").is_err());

    let mut wrong_authorized_party = valid;
    wrong_authorized_party["azp"] = json!("other-client");
    let claims = serde_json::from_value(wrong_authorized_party).expect("typed azp");
    assert!(validate_claims(&claims, "telegram-client", "expected-nonce").is_err());
  }

  #[test]
  fn claims_enforce_subject_length_and_ascii_bounds() {
    let valid_base = json!({
      "aud": "telegram-client", "exp": 2_000_000_000_u64, "iat": 1_999_999_000_u64,
      "iss": "https://oauth.telegram.org", "nonce": "expected-nonce", "sub": "a".repeat(255)
    });
    let max_sub: TelegramClaims = serde_json::from_value(valid_base.clone()).expect("255-char sub");
    assert!(validate_claims(&max_sub, "telegram-client", "expected-nonce").is_ok());

    for bad_sub in [
      String::new(),
      "   ".to_owned(),
      "a".repeat(256),
      "юзер-1".to_owned(),
    ] {
      let mut invalid = valid_base.clone();
      invalid["sub"] = json!(bad_sub);
      let claims: TelegramClaims =
        serde_json::from_value(invalid).expect("sub string deserializes");
      assert_eq!(
        validate_claims(&claims, "telegram-client", "expected-nonce"),
        Err(RathError::InvalidIdentity)
      );
    }
  }

  #[test]
  fn decode_token_response_maps_http_200_oauth_errors() {
    assert_eq!(
      decode_token_response(br#"{"error":"invalid_grant"}"#),
      Err(RathError::ProviderRejected)
    );
    assert_eq!(
      decode_token_response(br#"{"error":"invalid_client"}"#),
      Err(RathError::InvalidConfig(ConfigError::ClientRejected))
    );
    assert_eq!(
      decode_token_response(br#"{"error":"temporarily_unavailable"}"#),
      Err(RathError::ProviderUnavailable)
    );
    assert_eq!(
      decode_token_response(br#"{"error":"unknown_error"}"#),
      Err(RathError::InvalidProviderResponse)
    );
  }
}
