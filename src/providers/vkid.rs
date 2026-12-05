use reqwest::{Client, RequestBuilder};
use serde::Deserialize;
use serde_json::Value as JsonValue;
use tracing::warn;
use url::Url;

use crate::{
  config::VkIdConfig,
  error::RathError,
  http::{
    ProviderErrorCategory, build_authorization_url, classify_oauth_error, decode_oauth_200_error,
    exchange_token, fetch_user_info_json, json_non_empty_trimmed_str, parse_endpoint,
    validate_client_id,
  },
  types::{ProviderKind, VerifiedIdentity, VkIdService},
};

const AUTHORIZATION_URL: &str = "https://id.vk.ru/authorize";
const TOKEN_URL: &str = "https://id.vk.ru/oauth2/auth";
const USER_INFO_URL: &str = "https://id.vk.ru/oauth2/user_info";

pub(crate) struct VkIdProvider {
  client: Client,
  client_id: Box<str>,
  authorization_url: Url,
  token_url: Url,
  user_info_url: Url,
}

impl VkIdProvider {
  pub(crate) fn new(client: Client, config: &VkIdConfig) -> Result<Self, RathError> {
    Ok(Self {
      client,
      client_id: validate_client_id(&config.client_id)?,
      authorization_url: parse_endpoint(config.authorization_url.as_deref(), AUTHORIZATION_URL)?,
      token_url: parse_endpoint(config.token_url.as_deref(), TOKEN_URL)?,
      user_info_url: parse_endpoint(config.user_info_url.as_deref(), USER_INFO_URL)?,
    })
  }

  pub(crate) fn authorization_url(
    &self,
    redirect_uri: &str,
    state: &str,
    verifier: &str,
    service: VkIdService,
  ) -> Url {
    let mut url = build_authorization_url(
      &self.authorization_url,
      &self.client_id,
      redirect_uri,
      "",
      state,
      verifier,
      None,
    );
    {
      let mut query = url.query_pairs_mut();
      query.append_pair("provider", service.as_str());

      if service.requires_login_prompt() {
        query.append_pair("prompt", "login");
      }
    }

    url
  }

  pub(crate) async fn authenticate(
    &self,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
    state: &str,
    device_id: Option<&str>,
  ) -> Result<VerifiedIdentity, RathError> {
    let request = self.token_request(redirect_uri, code, verifier, state, device_id)?;
    let body = exchange_token(ProviderKind::VkId, request).await?;
    let token = decode_token_response(&body, state)?;

    self
      .load_identity(&token.access_token, &token.subject)
      .await
  }

  fn token_request(
    &self,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
    state: &str,
    device_id: Option<&str>,
  ) -> Result<RequestBuilder, RathError> {
    let device_id = device_id
      .filter(|value| !value.is_empty() && value.len() <= 1024)
      .ok_or(RathError::InvalidFlow)?;

    let query = [
      ("grant_type", "authorization_code"),
      ("redirect_uri", redirect_uri),
      ("client_id", self.client_id.as_ref()),
      ("code_verifier", verifier),
      ("state", state),
      ("device_id", device_id),
    ];

    Ok(
      self
        .client
        .post(self.token_url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .query(&query)
        .form(&[("code", code)]),
    )
  }

  async fn load_identity(
    &self,
    access_token: &str,
    subject: &str,
  ) -> Result<VerifiedIdentity, RathError> {
    let profile =
      fetch_user_info_json(ProviderKind::VkId, self.user_info_request(access_token)).await?;

    identity_from_profile(subject, &profile)
  }

  fn user_info_request(&self, access_token: &str) -> RequestBuilder {
    self
      .client
      .post(self.user_info_url.clone())
      .header(reqwest::header::ACCEPT, "application/json")
      .query(&[("client_id", self.client_id.as_ref())])
      .form(&[("access_token", access_token)])
  }
}

#[derive(Debug, Deserialize)]
struct VkIdTokenResponse {
  access_token: String,
  state: String,
  token_type: String,
  user_id: u64,
}

#[derive(Debug, PartialEq, Eq)]
struct VerifiedVkIdToken {
  access_token: String,
  subject: String,
}

fn decode_token_response(
  encoded: &[u8],
  expected_state: &str,
) -> Result<VerifiedVkIdToken, RathError> {
  if let Some(error) = decode_oauth_200_error(ProviderKind::VkId, encoded) {
    return Err(error);
  }

  let token: VkIdTokenResponse = serde_json::from_slice(encoded).map_err(|error| {
    warn!(category = ?error.classify(), "VK ID token response could not be decoded");
    RathError::InvalidProviderResponse
  })?;

  if token.state != expected_state {
    return Err(RathError::InvalidFlow);
  }

  if token.access_token.is_empty()
    || !token.token_type.eq_ignore_ascii_case("Bearer")
    || token.user_id == 0
  {
    return Err(RathError::InvalidProviderResponse);
  }

  Ok(VerifiedVkIdToken {
    access_token: token.access_token,
    subject: token.user_id.to_string(),
  })
}

fn identity_from_profile(
  subject: &str,
  profile: &JsonValue,
) -> Result<VerifiedIdentity, RathError> {
  if let Some(error_val) = profile.get("error").filter(|value| !value.is_null()) {
    let category = error_val.as_str().and_then(classify_oauth_error);
    warn!(
      provider = ProviderKind::VkId.as_str(),
      category = ?category,
      "VK ID user info endpoint returned an error payload"
    );
    return Err(category.map_or(
      RathError::InvalidProviderResponse,
      ProviderErrorCategory::rath_error,
    ));
  }

  let Some(user_value) = profile.get("user").filter(|value| value.is_object()) else {
    return Err(RathError::InvalidIdentity);
  };

  if let Some(raw_user_id) = user_value.get("user_id") {
    let matches = match raw_user_id {
      JsonValue::String(text) => text.trim() == subject,
      JsonValue::Number(num) => num.as_u64().is_some_and(|id| id.to_string() == subject),
      JsonValue::Null => true,
      _ => false,
    };
    if !matches {
      return Err(RathError::InvalidIdentity);
    }
  }

  let display_name = [
    json_non_empty_trimmed_str(user_value, "first_name"),
    json_non_empty_trimmed_str(user_value, "last_name"),
  ]
  .into_iter()
  .flatten()
  .collect::<Vec<_>>()
  .join(" ");

  Ok(VerifiedIdentity {
    provider: ProviderKind::VkId,
    subject: subject.to_owned(),
    display_name: if display_name.is_empty() {
      "VK ID".into()
    } else {
      display_name
    },
    avatar_url: json_non_empty_trimmed_str(user_value, "avatar"),
    // VK ID oauth2/user_info does not return a username/screen_name field.
    username: None,
  })
}

#[cfg(test)]
mod tests {
  use std::{collections::HashMap, net::SocketAddr};

  use reqwest::Client;
  use serde_json::json;
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
  };

  use super::{VkIdProvider, decode_token_response, identity_from_profile};
  use crate::{
    config::VkIdConfig,
    error::RathError,
    types::{ProviderKind, VkIdService},
  };

  fn provider() -> VkIdProvider {
    VkIdProvider::new(Client::new(), &VkIdConfig::new("12345678")).expect("valid VK ID provider")
  }

  #[test]
  fn authorization_selects_the_requested_service() {
    let url = provider().authorization_url(
      "https://app.example/api/v1/auth/vkid/callback",
      "expected-state",
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      VkIdService::OkRu,
    );
    let query = url.query_pairs().collect::<HashMap<_, _>>();

    assert_eq!(query.get("provider").map(AsRef::as_ref), Some("ok_ru"));
    assert_eq!(query.get("prompt").map(AsRef::as_ref), Some("login"));
    assert_eq!(
      query.get("code_challenge_method").map(AsRef::as_ref),
      Some("S256")
    );

    let mail_ru = provider().authorization_url(
      "https://app.example/api/v1/auth/vkid/callback",
      "expected-state",
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      VkIdService::MailRu,
    );
    let mail_query = mail_ru.query_pairs().collect::<HashMap<_, _>>();
    assert_eq!(
      mail_query.get("provider").map(AsRef::as_ref),
      Some("mail_ru")
    );
    assert_eq!(mail_query.get("prompt").map(AsRef::as_ref), Some("login"));

    let vkid = provider().authorization_url(
      "https://app.example/api/v1/auth/vkid/callback",
      "expected-state",
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
      VkIdService::VkId,
    );
    let vkid_query = vkid.query_pairs().collect::<HashMap<_, _>>();
    assert_eq!(vkid_query.get("provider").map(AsRef::as_ref), Some("vkid"));
    assert!(!vkid_query.contains_key("prompt"));
    assert_eq!(
      vkid_query.get("code_challenge_method").map(AsRef::as_ref),
      Some("S256")
    );
  }

  #[test]
  fn token_response_requires_state_bearer_token_and_subject() {
    let token = decode_token_response(
      br#"{"access_token":"access","state":"expected-state","token_type":"Bearer","user_id":42}"#,
      "expected-state",
    )
    .expect("valid VK ID token response");
    assert_eq!(token.subject, "42");
    assert_eq!(
      decode_token_response(
        br#"{"access_token":"access","state":"other","token_type":"Bearer","user_id":42}"#,
        "expected-state"
      ),
      Err(RathError::InvalidFlow)
    );
    for invalid in [
      br#"{"access_token":"","state":"expected-state","token_type":"Bearer","user_id":42}"#
        .as_slice(),
      br#"{"access_token":"access","state":"expected-state","token_type":"MAC","user_id":42}"#
        .as_slice(),
      br#"{"access_token":"access","state":"expected-state","token_type":"Bearer","user_id":0}"#
        .as_slice(),
    ] {
      assert_eq!(
        decode_token_response(invalid, "expected-state"),
        Err(RathError::InvalidProviderResponse)
      );
    }
  }

  #[test]
  fn token_request_keeps_provider_specific_data_out_of_other_adapters() {
    let request = provider()
      .token_request(
        "https://app.example/api/v1/auth/vkid/callback",
        "authorization-code",
        "pkce-verifier",
        "expected-state",
        Some("device-id"),
      )
      .expect("valid VK ID token request")
      .build()
      .expect("request must build");
    let query = request.url().query_pairs().collect::<HashMap<_, _>>();

    assert_eq!(query.get("device_id").map(AsRef::as_ref), Some("device-id"));
    assert!(!query.contains_key("code"));
    assert_eq!(
      request.body().and_then(reqwest::Body::as_bytes),
      Some(b"code=authorization-code".as_slice())
    );
  }

  #[test]
  fn token_request_rejects_missing_empty_or_oversized_device_ids() {
    let oversized = "x".repeat(1025);
    for device_id in [None, Some(""), Some(oversized.as_str())] {
      assert!(matches!(
        provider().token_request(
          "https://app.example/callback",
          "code",
          "verifier",
          "state",
          device_id
        ),
        Err(RathError::InvalidFlow)
      ));
    }
    let boundary = "x".repeat(1024);
    assert!(
      provider()
        .token_request(
          "https://app.example/callback",
          "code",
          "verifier",
          "state",
          Some(&boundary)
        )
        .is_ok()
    );
  }

  #[test]
  fn user_info_request_keeps_the_access_token_in_the_body() {
    let request = provider()
      .user_info_request("access-token")
      .build()
      .expect("request must build");
    let query = request.url().query_pairs().collect::<HashMap<_, _>>();

    assert_eq!(query.get("client_id").map(AsRef::as_ref), Some("12345678"));
    assert_eq!(
      request.body().and_then(reqwest::Body::as_bytes),
      Some(b"access_token=access-token".as_slice())
    );
    assert!(
      !request
        .headers()
        .contains_key(reqwest::header::AUTHORIZATION)
    );
  }

  #[test]
  fn identity_uses_the_token_subject_and_profile_data() {
    let identity = identity_from_profile(
      "42",
      &json!({
        "user": {
          "avatar": "https://images.example/vkid-user",
          "first_name": "Ada",
          "last_name": "Lovelace",
          "user_id": "42"
        }
      }),
    )
    .expect("matching VK ID profile");

    assert_eq!(identity.provider, ProviderKind::VkId);
    assert_eq!(identity.subject, "42");
    assert_eq!(identity.display_name, "Ada Lovelace");

    let numeric_match = identity_from_profile(
      "42",
      &json!({
        "user": {
          "user_id": 42
        }
      }),
    )
    .expect("matching numeric user_id");
    assert_eq!(numeric_match.display_name, "VK ID");

    let null_user_id = identity_from_profile(
      "42",
      &json!({
        "user": {
          "user_id": null
        }
      }),
    )
    .expect("null user_id is permitted");
    assert_eq!(null_user_id.subject, "42");

    for bad_profile in [
      json!({ "user": { "user_id": 999 } }),
      json!({ "user": { "user_id": "999" } }),
      json!({ "user": { "user_id": true } }),
      json!({ "user": { "user_id": -42 } }),
      json!({ "other": {} }),
    ] {
      assert_eq!(
        identity_from_profile("42", &bad_profile),
        Err(RathError::InvalidIdentity)
      );
    }

    assert_eq!(
      identity_from_profile("42", &json!({ "error": "invalid_grant" })),
      Err(RathError::ProviderRejected)
    );
    assert_eq!(
      identity_from_profile("42", &json!({ "error": { "error_code": 5 } })),
      Err(RathError::InvalidProviderResponse)
    );
    let null_error =
      identity_from_profile("42", &json!({ "error": null, "user": { "user_id": 42 } }))
        .expect("null error field must be ignored");
    assert_eq!(null_error.subject, "42");
  }

  async fn spawn_vkid_http_sequence(responses: Vec<(&'static str, String)>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");

    tokio::spawn(async move {
      for (status_line, body) in responses {
        let Ok((mut socket, _)) = listener.accept().await else {
          break;
        };
        let mut buf = [0_u8; 4096];
        while let Ok(read) = socket.read(&mut buf).await {
          if read == 0 || buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
          }
        }
        let reply = format!(
          "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
          body.len()
        );
        let _ = socket.write_all(reply.as_bytes()).await;
      }
    });

    addr
  }

  #[tokio::test]
  async fn load_identity_maps_http_status_and_oversized_body_errors() {
    let token_ok = r#"{"access_token":"tok","state":"st","token_type":"Bearer","user_id":42}"#;
    let addr = spawn_vkid_http_sequence(vec![
      ("200 OK", r#"{"error":"invalid_grant"}"#.to_owned()),
      ("200 OK", token_ok.to_owned()),
      ("401 Unauthorized", "{}".to_owned()),
      ("200 OK", token_ok.to_owned()),
      ("400 Bad Request", "{}".to_owned()),
      ("200 OK", token_ok.to_owned()),
      ("429 Too Many Requests", "{}".to_owned()),
      ("200 OK", token_ok.to_owned()),
      ("500 Internal Server Error", "{}".to_owned()),
      ("200 OK", token_ok.to_owned()),
      ("200 OK", "x".repeat(129 * 1024)),
    ])
    .await;

    let config = VkIdConfig::new("12345678")
      .with_token_url(format!("http://{addr}/token"))
      .with_user_info_url(format!("http://{addr}/user_info"));
    let provider = VkIdProvider::new(Client::new(), &config).expect("loopback VK ID provider");

    for expected in [
      RathError::ProviderRejected,
      RathError::ProviderRejected,
      RathError::InvalidProviderResponse,
      RathError::ProviderUnavailable,
      RathError::ProviderUnavailable,
      RathError::InvalidProviderResponse,
    ] {
      assert_eq!(
        provider
          .authenticate(
            "https://app.example/cb",
            "code",
            "verifier",
            "st",
            Some("dev")
          )
          .await,
        Err(expected)
      );
    }
  }
}
