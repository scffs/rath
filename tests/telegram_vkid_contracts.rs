//! End-to-end public-API contract tests for Telegram OIDC and VK ID providers.
#![cfg(any(feature = "telegram", feature = "vkid"))]

use std::{
  collections::HashMap,
  net::SocketAddr,
  sync::{Arc, Mutex},
};

use tokio::{
  io::{AsyncReadExt as _, AsyncWriteExt as _},
  net::TcpListener,
};

#[derive(Debug, Clone)]
struct CapturedRequest {
  method: String,
  target: String,
  headers: HashMap<String, String>,
  body: String,
}

impl CapturedRequest {
  fn form_pairs(&self) -> HashMap<String, String> {
    url::form_urlencoded::parse(self.body.as_bytes())
      .into_owned()
      .collect()
  }
}

fn json_response(status: &str, body: &str) -> Vec<u8> {
  format!(
    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
    body.len()
  )
  .into_bytes()
}

#[cfg(feature = "vkid")]
fn raw_response(status: &str, extra_headers: &str, body: &str) -> Vec<u8> {
  format!(
    "HTTP/1.1 {status}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
    body.len()
  )
  .into_bytes()
}

async fn read_full_http_request(socket: &mut tokio::net::TcpStream) -> CapturedRequest {
  let mut buffer = [0_u8; 4096];
  let mut received = Vec::new();
  let mut header_end = None;
  let mut content_length = 0_usize;

  loop {
    let read = socket.read(&mut buffer).await.unwrap_or(0);
    if read == 0 {
      break;
    }
    received.extend_from_slice(&buffer[..read]);
    if header_end.is_none()
      && let Some(pos) = received.windows(4).position(|window| window == b"\r\n\r\n")
    {
      let end = pos + 4;
      header_end = Some(end);
      let headers = String::from_utf8_lossy(&received[..end]);
      for line in headers.lines() {
        if let Some((name, value)) = line.split_once(':')
          && name.eq_ignore_ascii_case("content-length")
        {
          content_length = value.trim().parse::<usize>().unwrap_or(0);
        }
      }
    }
    if let Some(end) = header_end
      && received.len() >= end + content_length
    {
      break;
    }
  }

  let end = header_end.unwrap_or(received.len());
  let header_text = String::from_utf8_lossy(&received[..end]);
  let mut lines = header_text.lines();
  let request_line = lines.next().unwrap_or_default();
  let mut parts = request_line.split_whitespace();
  let method = parts.next().unwrap_or_default().to_owned();
  let target = parts.next().unwrap_or_default().to_owned();

  let mut headers = HashMap::new();
  for line in lines {
    if let Some((name, value)) = line.split_once(':') {
      headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
    }
  }

  let body_end = (end + content_length).min(received.len());
  let body = String::from_utf8_lossy(&received[end..body_end]).into_owned();

  CapturedRequest {
    method,
    target,
    headers,
    body,
  }
}

async fn spawn_mock_server(
  routes: HashMap<String, Vec<u8>>,
) -> (
  SocketAddr,
  Arc<Mutex<Vec<CapturedRequest>>>,
  tokio::task::JoinHandle<()>,
) {
  let listener = TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind loopback listener");
  let addr = listener.local_addr().expect("listener addr");
  let captured = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
  let captured_task = Arc::clone(&captured);

  let handle = tokio::spawn(async move {
    let expected_requests = routes.len();
    for _ in 0..expected_requests {
      let Ok((mut socket, _)) = listener.accept().await else {
        break;
      };
      let req = read_full_http_request(&mut socket).await;
      let path = req.target.split('?').next().unwrap_or_default().to_owned();
      let reply = routes
        .get(&path)
        .cloned()
        .unwrap_or_else(|| json_response("404 Not Found", r#"{"error":"not_found"}"#));
      captured_task.lock().expect("captured lock").push(req);
      let _ = socket.write_all(&reply).await;
    }
  });

  (addr, captured, handle)
}

async fn spawn_sequential_server(
  replies: Vec<Vec<u8>>,
) -> (
  SocketAddr,
  Arc<Mutex<Vec<CapturedRequest>>>,
  tokio::task::JoinHandle<()>,
) {
  let listener = TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind loopback listener");
  let addr = listener.local_addr().expect("listener addr");
  let captured = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
  let captured_task = Arc::clone(&captured);

  let handle = tokio::spawn(async move {
    for reply in replies {
      let Ok((mut socket, _)) = listener.accept().await else {
        break;
      };
      let req = read_full_http_request(&mut socket).await;
      captured_task.lock().expect("captured lock").push(req);
      let _ = socket.write_all(&reply).await;
    }
  });

  (addr, captured, handle)
}

#[cfg(feature = "telegram")]
mod telegram_contracts {
  use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
  };

  use async_trait::async_trait;
  use base64::{Engine as _, engine::general_purpose::STANDARD};
  use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
  use rath::{
    AuthorizationRequest, AuthorizationStart, CallbackCode, ConfigError, CsrfState,
    ExchangeRequest, JwksFetch, JwksFetchError, JwksFetcher, Nonce, OAuthErrorCode, PkcePair,
    ProviderKind, Rath, RathError, RefreshTokenRequest, RevokeTokenRequest, TelegramConfig,
    TelegramSigningAlg,
  };
  use secrecy::{ExposeSecret as _, SecretString};
  use serde_json::json;

  use super::{json_response, spawn_mock_server, spawn_sequential_server};

  const TEST_RSA_MODULUS: &str = concat!(
    "wzdDycZtaxRIGVBCu9XF0RCf6E23EAetUSHnZBu_5oynO2pvzTWiAlAZC0WNvsOvj4g054XtYSR7Uksa",
    "Sd0B8KDf1RwJZsgQQkcEkrsDPtJ6IuobrJ3CvcPrfLUZBmq3SnqLKeZ5CZYxNBa2LrWmhMs09Eg371jh",
    "tS9uVS7Ho3u5yY32JRakzUMm0OGWbj0ybu9WpwBfQ-7dXWdveTi8tDpl0anHg8sebnNM9QSsm-9SSO2U",
    "QPJFHgwim25oKIjO4SKWuoyIRhzsEaIOYTul1iapoH2du2iJXOPkkS6m2VYTBUsKJghEjur_2bWwk9cl",
    "NvRIdd9xy1Zy2lDz5_-WRw",
  );

  const TEST_RSA_PKCS1_DER_B64: &str = concat!(
    "MIIEpAIBAAKCAQEAwzdDycZtaxRIGVBCu9XF0RCf6E23EAetUSHnZBu/5oynO2pvzTWiAlAZC0WNvsOv",
    "j4g054XtYSR7UksaSd0B8KDf1RwJZsgQQkcEkrsDPtJ6IuobrJ3CvcPrfLUZBmq3SnqLKeZ5CZYxNBa2",
    "LrWmhMs09Eg371jhtS9uVS7Ho3u5yY32JRakzUMm0OGWbj0ybu9WpwBfQ+7dXWdveTi8tDpl0anHg8se",
    "bnNM9QSsm+9SSO2UQPJFHgwim25oKIjO4SKWuoyIRhzsEaIOYTul1iapoH2du2iJXOPkkS6m2VYTBUsK",
    "JghEjur/2bWwk9clNvRIdd9xy1Zy2lDz5/+WRwIDAQABAoIBAA0H7d77GPrqXJIczbxjHZrO7/wReZRS",
    "c6sBE94wJtDf3hpOiKfOmjUEUSYNXqDEYdfRB3lvv7PZ1XkqgtbTL80QhN1Hy1R2+CescCCcgJZB3FEW",
    "hoIw+VRlTrb0eCpGlyibruY9OIjyye/VSkdducyO3sbyesVf2suXUgqenkkjz2j1YfsQvSEtBB90iVOb",
    "jt7WDkZjjzB77S/y2v3j0ZtLyCtBFG3iV9ahWl2SKh0OMITL8b5e1VVV3JPvGuZMxiOWV07gSZK/pIoo",
    "FjPVqiUqb3DNzJOV15QIERb8HWr2t/zR7kN7qFt/2Rmn0Ahta0mIaSrad9JMeItkzmjKqs0CgYEA5lCc",
    "x2CsfYpBvag/voHpxzCtO3BxUvgzbWaaMtU4/L4bLG2LRfkE0/hegDt6pYNXaZPPCg3bViXI+6WG1b1G",
    "BW1eqDLWwhxMbRU5M96adz/1dPmBQtbpMZr1nOapcKCoQhFXifJUzlMEJwQtFlDCwcgbDVmVi/Tslxqe",
    "91ISxbsCgYEA2PyXVlWh7W1gPWCDgjV1AnvsW9mNu447P7SackybcB/Ap6Gwc53pY4mz88FMBEw30s+N",
    "3lkXvCYBoOO5VC26/jDwSfVGLUI+sUnQ6EdDxTkDwQ8NaI64YHpysyNFyJ4tRB1bjxmTxBbY/ulpWUBv",
    "+vsL+9q0g4XdD5MecD3HwuUCgYAHsVebPTplsxGBETaX2WUClziiDJ5sZAfrtoqd+gs+PedQc5Q8URX9",
    "MoWNiO8OyjVIPHyk3FOgLADrjtrTFtBY7A9GVPRhZWqUFipj9iJ4qzU6o/7SSbVeR8u+YuHz9hnIoyWm",
    "YOa+QX2ZBAWxgh8PM+zbZEufch3Y6jW3ExG3cwKBgQCukGdf+XxP+pJWTnL+Ket8mB3KtvcjUIWx9qXa",
    "Fm9mgOUI9zdxjDTa80lmbLevLXIrkvbbTmmd4CWnPg02/6NUJCLsHPrcJlMxZeU/OTX4UKoIgweSel8y",
    "ns/v9gyKHVblWYjzUuxh8M+aJEWwm/p6u8UkVQqsVOFHSmBOhCVVUQKBgQDS7noeHGjzu61zs1RcGlr/",
    "A6O6YQ0PfIja2tB/VGXvNTeWIwu+NXcV6YkbYmD667eXe56nzZTVCx5+jKAU4k2g/Nh8sNovjZ/OQWy+",
    "uZiiUGa1L+9e7dwxmaQQ4gB+oEH5lUOybGn8Djgo4fL+oUcVQfp2WnS6DOCSyv2jf3/VhQ==",
  );

  const TEST_P256_PKCS8_DER_B64: &str = concat!(
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg/rKUOHF0gRX1gbMY65H1iKm11j5JBvVW",
    "Lf+qLtpw+DuhRANCAAQ33r7k5PSGhIEiwDBwxGn67nD2m0Zjyu3sF4fuZTA4o/eyspxg72by/vkYpgzW",
    "X4xuYK2JQyH6qb4EnHBkzSfi",
  );
  const TEST_P256_X: &str = "N96-5OT0hoSBIsAwcMRp-u5w9ptGY8rt7BeH7mUwOKM";
  const TEST_P256_Y: &str = "97KynGDvZvL--RimDNZfjG5grYlDIfqpvgSccGTNJ-I";

  const TEST_ED25519_PKCS8_DER_B64: &str =
    "MC4CAQAwBQYDK2VwBCIEIEeANUduvg3AOIbaKExlktB+C1XQaNtnwAJ9mhI0uY5u";
  const TEST_ED25519_X: &str = "oFJsjwxi2ZWhuBPFLmyh9ij7fbs9DILIIchhIQjmsPE";

  fn now_unix() -> u64 {
    SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .expect("system clock after epoch")
      .as_secs()
  }

  fn sign_rs256(kid: Option<&str>, claims: &serde_json::Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = kid.map(ToOwned::to_owned);
    let der = STANDARD
      .decode(TEST_RSA_PKCS1_DER_B64)
      .expect("valid RSA DER");
    encode(&header, claims, &EncodingKey::from_rsa_der(&der)).expect("RS256 JWT signs")
  }

  fn sign_es256(kid: Option<&str>, claims: &serde_json::Value) -> String {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = kid.map(ToOwned::to_owned);
    let der = STANDARD
      .decode(TEST_P256_PKCS8_DER_B64)
      .expect("valid EC PKCS8 DER");
    encode(&header, claims, &EncodingKey::from_ec_der(&der)).expect("ES256 JWT signs")
  }

  fn sign_eddsa(kid: Option<&str>, claims: &serde_json::Value) -> String {
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = kid.map(ToOwned::to_owned);
    let der = STANDARD
      .decode(TEST_ED25519_PKCS8_DER_B64)
      .expect("valid Ed25519 PKCS8 DER");
    encode(&header, claims, &EncodingKey::from_ed_der(&der)).expect("EdDSA JWT signs")
  }

  fn live_shaped_telegram_jwks() -> Vec<u8> {
    serde_json::to_vec(&json!({
      "keys": [
        {
          "alg": "RS256",
          "e": "AQAB",
          "ext": true,
          "key_ops": ["verify"],
          "kid": "oidc-1",
          "kty": "RSA",
          "n": TEST_RSA_MODULUS
        },
        {
          "alg": "ES256",
          "crv": "P-256",
          "ext": true,
          "key_ops": ["verify"],
          "kid": "oidc-es256-1",
          "kty": "EC",
          "x": TEST_P256_X,
          "y": TEST_P256_Y
        },
        {
          "alg": "EdDSA",
          "crv": "Ed25519",
          "ext": true,
          "key_ops": ["verify"],
          "kid": "oidc-eddsa-1",
          "kty": "OKP",
          "x": TEST_ED25519_X
        },
        {
          "alg": "ES256K",
          "crv": "secp256k1",
          "ext": true,
          "key_ops": ["verify"],
          "kid": "oidc-es256k-1",
          "kty": "EC",
          "x": TEST_P256_X,
          "y": TEST_P256_Y
        }
      ]
    }))
    .expect("live-shaped JWKS serializes")
  }

  struct StaticJwksFetcher(Vec<u8>);

  #[async_trait]
  impl JwksFetcher for StaticJwksFetcher {
    async fn fetch(&self, _etag: Option<String>) -> Result<JwksFetch, JwksFetchError> {
      Ok(JwksFetch::Modified {
        encoded: self.0.clone(),
        max_age: Some(Duration::from_mins(5)),
        etag: Some("\"tg-v1\"".into()),
      })
    }
  }

  fn telegram_rath_with_static_jwks(algs: &[TelegramSigningAlg]) -> Rath {
    Rath::builder()
      .telegram(
        TelegramConfig::new("tg-bot-client", "tg-bot-secret")
          .with_allowed_algs(algs.iter().copied())
          .with_jwks_fetcher(Arc::new(StaticJwksFetcher(live_shaped_telegram_jwks()))),
      )
      .build()
      .expect("Telegram Rath builds")
  }

  #[test]
  fn telegram_config_validation_rejects_invalid_settings() {
    assert_eq!(
      Rath::builder()
        .telegram(TelegramConfig::new("tg-client", "tg-secret").with_allowed_algs([]))
        .build()
        .err(),
      Some(RathError::InvalidConfig(
        ConfigError::InvalidAllowedAlgorithms
      ))
    );
    assert_eq!(
      Rath::builder()
        .telegram(TelegramConfig::new("  ", "tg-secret"))
        .build()
        .err(),
      Some(RathError::InvalidConfig(ConfigError::MissingCredentials))
    );
    assert_eq!(
      Rath::builder()
        .telegram(
          TelegramConfig::new("tg-client", "tg-secret")
            .with_token_url("http://oauth.telegram.org/token")
        )
        .build()
        .err(),
      Some(RathError::InvalidConfig(
        ConfigError::InsecureProviderEndpoint
      ))
    );
  }

  #[test]
  fn telegram_authorization_url_supports_configurable_scopes_and_requires_nonce() {
    let auth = Rath::builder()
      .telegram(TelegramConfig::new("tg-client", "tg-secret").with_scopes([
        "openid",
        " ",
        "profile",
        "phone",
        "telegram:bot_access",
      ]))
      .build()
      .expect("valid Telegram config");

    let flow = auth
      .start_authorization(
        &AuthorizationStart::telegram(),
        "https://app.example/auth/telegram/callback",
      )
      .expect("start_authorization succeeds");
    let debug = format!("{flow:?}");
    assert!(!debug.contains(flow.state.as_str()));
    assert!(!debug.contains(flow.nonce.as_ref().expect("Telegram nonce").as_str()));
    assert!(!flow.url.as_str().contains("?&"));
    assert!(
      flow
        .url
        .query()
        .is_some_and(|q| q.starts_with("response_type=code&"))
    );
    let query: HashMap<_, _> = flow.url.query_pairs().into_owned().collect();
    assert_eq!(
      flow.url.origin().ascii_serialization(),
      "https://oauth.telegram.org"
    );
    assert_eq!(flow.url.path(), "/auth");
    assert_eq!(
      query.get("scope").map(String::as_str),
      Some("openid profile phone telegram:bot_access")
    );
    assert_eq!(
      query.get("code_challenge_method").map(String::as_str),
      Some("S256")
    );
    assert_eq!(
      query.get("nonce").map(String::as_str),
      flow.nonce.as_ref().map(Nonce::as_str)
    );

    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let nonce = Nonce::generate();
    let start = AuthorizationStart::telegram();
    let req = AuthorizationRequest::new(&start, "https://app.example/cb", &state, pkce.challenge());
    assert_eq!(auth.authorization_url(req), Err(RathError::InvalidFlow));
    let req = req.with_nonce(&nonce);
    let custom_url = auth
      .authorization_url(
        req
          .with_scopes(&["openid", "ton:wallet"])
          .with_extra_params(&[("lang", "en")]),
      )
      .expect("custom auth url");
    let custom_q: HashMap<_, _> = custom_url.query_pairs().into_owned().collect();
    assert_eq!(
      custom_q.get("scope").map(String::as_str),
      Some("openid ton:wallet")
    );
    assert_eq!(custom_q.get("lang").map(String::as_str), Some("en"));

    for scopes in [&[][..], &["phone"][..], &["not-openid"][..]] {
      assert_eq!(
        auth.authorization_url(req.with_scopes(scopes)),
        Err(RathError::InvalidFlow)
      );
    }
    let eddsa = telegram_rath_with_static_jwks(&[TelegramSigningAlg::EdDsa]);
    assert_eq!(eddsa.authorization_url(req), Err(RathError::InvalidFlow));
    let url = eddsa
      .authorization_url(req.with_scopes(&["openid"]))
      .expect("EdDSA login");
    assert!(
      url
        .query_pairs()
        .any(|(key, value)| key == "scope" && value == "openid")
    );
    for alg in [TelegramSigningAlg::Rs256, TelegramSigningAlg::Es256] {
      assert!(
        telegram_rath_with_static_jwks(&[alg])
          .authorization_url(req)
          .is_ok()
      );
    }
  }

  fn assert_telegram_token_request(requests: &[super::CapturedRequest], expected_verifier: &str) {
    let token_req = requests
      .iter()
      .find(|req| req.target == "/token")
      .expect("POST /token captured");
    assert_eq!(token_req.method, "POST");
    let expected_basic = format!("Basic {}", STANDARD.encode("tg-bot-client:tg-bot-secret"));
    assert_eq!(
      token_req.headers.get("authorization").map(String::as_str),
      Some(expected_basic.as_str())
    );
    let form = token_req.form_pairs();
    assert_eq!(
      form.get("grant_type").map(String::as_str),
      Some("authorization_code")
    );
    assert_eq!(form.get("code").map(String::as_str), Some("tg-auth-code"));
    assert_eq!(
      form.get("client_id").map(String::as_str),
      Some("tg-bot-client")
    );
    assert_eq!(
      form.get("code_verifier").map(String::as_str),
      Some(expected_verifier)
    );
  }

  #[test]
  fn provider_selection_and_canonical_order_are_independent_of_registration_order() {
    let routes = [
      (
        rath::ProviderConfig::from(TelegramConfig::new("tg-id", "secret")),
        AuthorizationStart::telegram(),
        "tg-id",
      ),
      #[cfg(feature = "yandex")]
      (
        rath::YandexConfig::new("ya-id", "secret").into(),
        AuthorizationStart::yandex(),
        "ya-id",
      ),
      #[cfg(feature = "vkid")]
      (
        rath::VkIdConfig::new("vk-id").into(),
        AuthorizationStart::vkid(rath::VkIdService::VkId),
        "vk-id",
      ),
      #[cfg(feature = "github")]
      (
        rath::GithubConfig::new("gh-id", "secret").into(),
        AuthorizationStart::github(),
        "gh-id",
      ),
    ];
    let client = Rath::from_configs(routes.iter().rev().map(|(config, ..)| config.clone()))
      .expect("register providers in reverse order");
    assert_eq!(
      client.enabled_providers(),
      routes.each_ref().map(|(_, start, _)| start.kind())
    );
    for (_, start, client_id) in routes {
      let flow = client
        .start_authorization(&start, "https://app.example/callback")
        .expect("registered provider starts its own flow");
      assert!(
        flow
          .url
          .query_pairs()
          .any(|(key, value)| key == "client_id" && value == client_id)
      );
    }
  }

  #[tokio::test]
  async fn telegram_exchange_verifies_wire_contract_claims_and_token_set() {
    let now = now_unix();
    let nonce = Nonce::generate();
    let id_token = sign_rs256(
      Some("oidc-1"),
      &json!({
        "iss": "https://oauth.telegram.org",
        "sub": "tg-sub-12345",
        "id": 987_654_321_u64,
        "aud": "tg-bot-client",
        "exp": now + 300,
        "iat": now,
        "nonce": nonce.as_str(),
        "azp": "tg-bot-client",
        "name": "  Ada Lovelace  ",
        "preferred_username": "ada_tg",
        "picture": "https://cdn.telegram.org/ada.jpg",
        "phone_number": "+15550001234",
        "phone_number_verified": true,
      }),
    );
    let token_payload = json!({
      "access_token": "tg-access-tok",
      "id_token": id_token,
      "token_type": "Bearer",
      "expires_in": 3600,
      "refresh_token": "tg-refresh-tok",
      "scope": "openid profile phone"
    })
    .to_string();

    let mut routes = HashMap::new();
    routes.insert("/token".to_owned(), json_response("200 OK", &token_payload));
    routes.insert(
      "/.well-known/jwks.json".to_owned(),
      json_response(
        "200 OK",
        &String::from_utf8(live_shaped_telegram_jwks()).expect("utf8 jwks"),
      ),
    );
    let (addr, captured, server) = spawn_mock_server(routes).await;

    let auth = Rath::builder()
      .telegram(
        TelegramConfig::new("tg-bot-client", "tg-bot-secret")
          .with_token_url(format!("http://{addr}/token"))
          .with_jwks_url(format!("http://{addr}/.well-known/jwks.json")),
      )
      .build()
      .expect("Telegram Rath builds");

    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let callback = CallbackCode::Telegram {
      code: "tg-auth-code".into(),
    };
    let result = auth
      .exchange(
        ExchangeRequest::new(
          &callback,
          "https://app.example/auth/telegram/callback",
          &state,
          pkce.verifier(),
        )
        .with_nonce(&nonce),
      )
      .await
      .expect("Telegram RS256 exchange succeeds");
    server.await.expect("mock server joins");

    assert_telegram_token_request(
      &captured.lock().expect("captured lock"),
      pkce.verifier().as_str(),
    );

    assert_eq!(result.identity.provider, ProviderKind::Telegram);
    assert_eq!(result.identity.subject, "tg-sub-12345");
    assert_eq!(result.identity.provider_numeric_id, Some(987_654_321));
    assert_eq!(result.identity.display_name, "Ada Lovelace");
    assert_eq!(result.identity.username.as_deref(), Some("ada_tg"));
    assert_eq!(
      result.identity.avatar_url.as_deref(),
      Some("https://cdn.telegram.org/ada.jpg")
    );
    assert_eq!(result.identity.phone.as_deref(), Some("+15550001234"));
    assert_eq!(result.identity.phone_verified, Some(true));
    assert_eq!(result.tokens.access_token.expose_secret(), "tg-access-tok");
    assert_eq!(result.tokens.token_type, "Bearer");
    assert_eq!(result.tokens.expires_in, Some(Duration::from_hours(1)));
    assert_eq!(
      result
        .tokens
        .refresh_token
        .as_ref()
        .map(SecretString::expose_secret),
      Some("tg-refresh-tok")
    );
    assert_eq!(
      result
        .tokens
        .id_token
        .as_ref()
        .map(SecretString::expose_secret),
      Some(id_token.as_str())
    );
    assert_eq!(result.tokens.scopes, vec!["openid", "profile", "phone"]);
  }

  #[tokio::test]
  async fn telegram_direct_verify_supports_es256_eddsa_and_respects_allowed_algs() {
    let now = now_unix();
    let nonce = Nonce::generate();
    let default_auth =
      telegram_rath_with_static_jwks(&[TelegramSigningAlg::Rs256, TelegramSigningAlg::Es256]);

    let es256_token = sign_es256(
      Some("oidc-es256-1"),
      &json!({
        "iss": "https://oauth.telegram.org",
        "sub": "es256-user",
        "id": 42_u64,
        "aud": ["tg-bot-client"],
        "exp": now + 300,
        "iat": now,
        "nonce": nonce.as_str(),
        "given_name": "Grace",
        "family_name": "Hopper",
      }),
    );
    let es256_id = default_auth
      .verify_telegram_id_token(&es256_token, &nonce)
      .await
      .expect("default config verifies ES256 ID token directly");
    assert_eq!(es256_id.subject, "es256-user");
    assert_eq!(es256_id.provider_numeric_id, Some(42));
    assert_eq!(es256_id.display_name, "Grace Hopper");

    let eddsa_token = sign_eddsa(
      Some("oidc-eddsa-1"),
      &json!({
        "iss": "https://oauth.telegram.org",
        "sub": "eddsa-user",
        "aud": "tg-bot-client",
        "exp": now + 300,
        "iat": now,
        "nonce": nonce.as_str(),
      }),
    );
    assert_eq!(
      default_auth
        .verify_telegram_id_token(&eddsa_token, &nonce)
        .await
        .err(),
      Some(RathError::InvalidIdentity)
    );

    let eddsa_auth = telegram_rath_with_static_jwks(&[TelegramSigningAlg::EdDsa]);
    let ed_id = eddsa_auth
      .verify_telegram_id_token(&eddsa_token, &nonce)
      .await
      .expect("EdDSA ID token verifies when allowed");
    assert_eq!(ed_id.subject, "eddsa-user");
    assert_eq!(ed_id.display_name, "Telegram user");
    assert_eq!(
      eddsa_auth
        .verify_telegram_id_token(&es256_token, &nonce)
        .await
        .err(),
      Some(RathError::InvalidIdentity)
    );

    let dummy_tok = SecretString::from("tok".to_owned());
    assert_eq!(
      default_auth
        .refresh_token(RefreshTokenRequest::new(ProviderKind::Telegram, &dummy_tok))
        .await
        .err(),
      Some(RathError::UnsupportedOperation)
    );
    assert_eq!(
      default_auth
        .revoke_token(RevokeTokenRequest::new(ProviderKind::Telegram, &dummy_tok))
        .await
        .err(),
      Some(RathError::UnsupportedOperation)
    );
  }

  #[tokio::test]
  async fn telegram_verify_id_token_handles_display_name_fallbacks() {
    let now = now_unix();
    let nonce = Nonce::generate();
    let auth =
      telegram_rath_with_static_jwks(&[TelegramSigningAlg::Rs256, TelegramSigningAlg::Es256]);

    let cases = [
      (json!({ "name": "   ", "given_name": "Linus" }), "Linus"),
      (json!({ "family_name": "Torvalds" }), "Torvalds"),
      (json!({ "preferred_username": "rustacean" }), "rustacean"),
    ];

    for (extra, expected_name) in cases {
      let mut claims = json!({
        "iss": "https://oauth.telegram.org",
        "sub": "u-fallback",
        "picture": "http://cdn.example/portrait.jpg",
        "aud": "tg-bot-client",
        "exp": now + 300,
        "iat": now,
        "nonce": nonce.as_str(),
      });
      if let (Some(base), Some(add)) = (claims.as_object_mut(), extra.as_object()) {
        for (k, v) in add {
          base.insert(k.clone(), v.clone());
        }
      }
      let token = sign_rs256(Some("oidc-1"), &claims);
      let id = auth
        .verify_telegram_id_token(&token, &nonce)
        .await
        .expect("fallback token verifies");
      assert_eq!(id.display_name, expected_name);
      assert_eq!(id.avatar_url, None);
    }
  }

  #[tokio::test]
  async fn telegram_checks_subject_and_issuance_time_and_requires_a_phone_for_verification() {
    let now = now_unix();
    let nonce = Nonce::generate();
    let auth = telegram_rath_with_static_jwks(&[TelegramSigningAlg::Rs256]);
    let longest = "x".repeat(255);
    let mut claims = json!({
      "iss": "https://oauth.telegram.org",
      "sub": longest,
      "aud": "tg-bot-client",
      "exp": now + 300,
      "iat": now + 10,
      "nonce": nonce.as_str(),
      "phone_number": " ",
      "phone_number_verified": true
    });
    let signed = sign_rs256(Some("oidc-1"), &claims);
    let identity = auth
      .verify_telegram_id_token(&signed, &nonce)
      .await
      .expect("small clock skew");
    assert_eq!(identity.subject, longest);
    assert_eq!(identity.phone, None);
    assert_eq!(identity.phone_verified, None);

    claims["phone_number"] = json!("+123456789");
    for flag in [Some(false), None] {
      if let Some(value) = flag {
        claims["phone_number_verified"] = json!(value);
      } else {
        claims
          .as_object_mut()
          .expect("claims")
          .remove("phone_number_verified");
      }
      let signed = sign_rs256(Some("oidc-1"), &claims);
      let identity = auth
        .verify_telegram_id_token(&signed, &nonce)
        .await
        .expect("phone");
      assert_eq!(identity.phone.as_deref(), Some("+123456789"));
      assert_eq!(identity.phone_verified, flag);
    }

    for (sub, issued, expires) in [
      ("valid", now + 600, now + 900),
      ("valid", now, now),
      ("valid", now + 10, now + 5),
      ("user\nname", now, now + 300),
      (&"x".repeat(256), now, now + 300),
    ] {
      claims["sub"] = json!(sub);
      claims["iat"] = json!(issued);
      claims["exp"] = json!(expires);
      let token = sign_rs256(Some("oidc-1"), &claims);
      assert_eq!(
        auth.verify_telegram_id_token(&token, &nonce).await.err(),
        Some(RathError::InvalidIdentity),
        "sub={sub:?} iat={issued} exp={expires}"
      );
    }
  }

  #[tokio::test]
  async fn telegram_verify_id_token_rejects_forged_expired_and_mismatched_tokens() {
    let now = now_unix();
    let nonce = Nonce::generate();
    let auth =
      telegram_rath_with_static_jwks(&[TelegramSigningAlg::Rs256, TelegramSigningAlg::Es256]);
    let base = json!({
      "iss": "https://oauth.telegram.org",
      "sub": "u1",
      "aud": "tg-bot-client",
      "exp": now + 300,
      "iat": now,
      "nonce": nonce.as_str(),
    });
    let valid_token = sign_rs256(Some("oidc-1"), &base);
    let mut tampered = valid_token.clone();
    tampered.pop();
    tampered.push(if valid_token.ends_with('A') { 'B' } else { 'A' });

    let invalid_tokens = [
      "not-a-jwt".to_owned(),
      sign_rs256(None, &base),
      sign_rs256(Some(""), &base),
      // Algorithm confusion: RS256 header referencing ES256 kid
      sign_rs256(Some("oidc-es256-1"), &base),
      tampered,
      sign_rs256(
        Some("oidc-1"),
        &json!({ "iss": "https://oauth.telegram.org", "sub": "u", "aud": "tg-bot-client", "exp": now.saturating_sub(600), "iat": now.saturating_sub(900), "nonce": nonce.as_str() }),
      ),
      sign_rs256(
        Some("oidc-1"),
        &json!({ "iss": "https://oauth.telegram.org", "sub": "u", "aud": "tg-bot-client", "exp": now + 900, "nbf": now + 600, "iat": now, "nonce": nonce.as_str() }),
      ),
      sign_rs256(
        Some("oidc-1"),
        &json!({ "iss": "https://evil.example", "sub": "u", "aud": "tg-bot-client", "exp": now + 300, "iat": now, "nonce": nonce.as_str() }),
      ),
      sign_rs256(
        Some("oidc-1"),
        &json!({ "iss": "https://oauth.telegram.org", "sub": "u", "aud": ["tg-bot-client", "other"], "exp": now + 300, "iat": now, "nonce": nonce.as_str() }),
      ),
      sign_rs256(
        Some("oidc-1"),
        &json!({ "iss": "https://oauth.telegram.org", "sub": "u", "aud": "tg-bot-client", "azp": "other", "exp": now + 300, "iat": now, "nonce": nonce.as_str() }),
      ),
      sign_rs256(
        Some("oidc-1"),
        &json!({ "iss": "https://oauth.telegram.org", "sub": "u", "aud": "tg-bot-client", "exp": now + 300, "iat": now, "nonce": "different" }),
      ),
      sign_rs256(
        Some("oidc-1"),
        &json!({ "iss": "https://oauth.telegram.org", "sub": "u", "aud": "tg-bot-client", "exp": now + 300, "iat": now }),
      ),
      sign_rs256(
        Some("oidc-1"),
        &json!({ "iss": "https://oauth.telegram.org", "sub": "   ", "aud": "tg-bot-client", "exp": now + 300, "iat": now, "nonce": nonce.as_str() }),
      ),
      sign_rs256(
        Some("oidc-1"),
        &json!({ "iss": "https://oauth.telegram.org", "sub": "user-\u{00e9}", "aud": "tg-bot-client", "exp": now + 300, "iat": now, "nonce": nonce.as_str() }),
      ),
    ];

    for bad_token in invalid_tokens {
      assert_eq!(
        auth
          .verify_telegram_id_token(&bad_token, &nonce)
          .await
          .err(),
        Some(RathError::InvalidIdentity)
      );
    }
  }

  #[tokio::test]
  async fn telegram_jwks_outage_requires_a_new_code_only_after_exchange() {
    let token = sign_rs256(Some("oidc-1"), &json!({"sub": "test"}));
    let payload = json!({"access_token":"issued","token_type":"Bearer","id_token":token});
    let (addr, requests, server) = spawn_sequential_server(vec![
      json_response("200 OK", &payload.to_string()),
      json_response("503 Service Unavailable", "{}"),
    ])
    .await;
    let auth = Rath::builder()
      .telegram(
        TelegramConfig::new("tg-client", "tg-secret")
          .with_token_url(format!("http://{addr}/token"))
          .with_jwks_url(format!("http://{addr}/keys")),
      )
      .build()
      .expect("client");
    let nonce = Nonce::generate();
    let callback = CallbackCode::Telegram {
      code: "one-time".into(),
    };
    let result = auth
      .exchange(
        ExchangeRequest::new(
          &callback,
          "https://app.example/cb",
          &CsrfState::generate(),
          PkcePair::generate().verifier(),
        )
        .with_nonce(&nonce),
      )
      .await;
    assert_eq!(result.err(), Some(RathError::AuthorizationRestartRequired));
    assert_eq!(
      requests
        .lock()
        .expect("requests")
        .last()
        .map(|req| req.target.as_str()),
      Some("/keys")
    );
    assert_eq!(
      auth.verify_telegram_id_token(&token, &nonce).await.err(),
      Some(RathError::ProviderUnavailable)
    );
    server.await.expect("server completes");
  }

  #[tokio::test]
  async fn telegram_exchange_maps_flow_and_token_endpoint_errors() {
    let (addr, _, server) = spawn_sequential_server(vec![
      json_response("200 OK", r#"{"error":"invalid_grant"}"#),
      json_response("200 OK", r#"{"error":"slow_down"}"#),
      json_response(
        "200 OK",
        r#"{"access_token":"tok","id_token":"id","token_type":"MAC"}"#,
      ),
      json_response(
        "200 OK",
        r#"{"access_token":"bad token","id_token":"id","token_type":"Bearer"}"#,
      ),
      json_response("200 OK", "not-json"),
      json_response(
        "200 OK",
        r#"{"access_token":"t","token_type":"Bearer","id_token":"id","refresh_token":"bad token"}"#,
      ),
      json_response(
        "200 OK",
        r#"{"access_token":"t","token_type":"Bearer","id_token":"id","error":"invalid_grant"}"#,
      ),
      json_response("400 Bad Request", r#"{"error":"invalid_client"}"#),
    ])
    .await;

    let auth = Rath::builder()
      .telegram(
        TelegramConfig::new("tg-client", "tg-secret")
          .with_token_url(format!("http://{addr}/token"))
          .with_jwks_fetcher(Arc::new(StaticJwksFetcher(live_shaped_telegram_jwks()))),
      )
      .build()
      .expect("Telegram Rath builds");

    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let nonce = Nonce::generate();

    let empty_cb = CallbackCode::Telegram { code: "  ".into() };
    assert_eq!(
      auth
        .exchange(
          ExchangeRequest::new(&empty_cb, "https://app.example/cb", &state, pkce.verifier())
            .with_nonce(&nonce)
        )
        .await
        .err(),
      Some(RathError::InvalidFlow)
    );
    let valid_cb = CallbackCode::Telegram { code: "c1".into() };
    assert_eq!(
      auth
        .exchange(ExchangeRequest::new(
          &valid_cb,
          "https://app.example/cb",
          &state,
          pkce.verifier(),
        ))
        .await
        .err(),
      Some(RathError::InvalidFlow)
    );

    for want in [
      RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidGrant),
        status: Some(200),
      },
      RathError::ProviderUnavailable,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidConfig(ConfigError::ClientRejected),
    ] {
      assert_eq!(
        auth
          .exchange(
            ExchangeRequest::new(&valid_cb, "https://app.example/cb", &state, pkce.verifier())
              .with_nonce(&nonce)
          )
          .await
          .err(),
        Some(want)
      );
    }

    server.await.expect("server completes");
  }

  #[tokio::test]
  async fn telegram_exchange_accepts_omitted_nonce_in_code_flow_and_rejects_mismatched_nonce() {
    let now = now_unix();
    let nonce = Nonce::generate();
    let no_nonce_token = sign_rs256(
      Some("oidc-1"),
      &json!({
        "iss": "https://oauth.telegram.org",
        "sub": "tg-live-777",
        "id": 777_u64,
        "aud": "tg-bot-client",
        "exp": now + 300,
        "iat": now,
        "name": "Pavel",
        "preferred_username": "durov",
      }),
    );
    let wrong_nonce_token = sign_rs256(
      Some("oidc-1"),
      &json!({
        "iss": "https://oauth.telegram.org",
        "sub": "tg-live-777",
        "aud": "tg-bot-client",
        "exp": now + 300,
        "iat": now,
        "nonce": "forged-other-nonce",
      }),
    );

    let (addr, _, server) = spawn_sequential_server(vec![
      json_response(
        "200 OK",
        &json!({
          "access_token": "tg-live-tok",
          "id_token": no_nonce_token,
          "token_type": "Bearer",
        })
        .to_string(),
      ),
      json_response(
        "200 OK",
        &json!({
          "access_token": "tg-live-tok-2",
          "id_token": wrong_nonce_token,
          "token_type": "Bearer",
        })
        .to_string(),
      ),
    ])
    .await;

    let auth = Rath::builder()
      .telegram(
        TelegramConfig::new("tg-bot-client", "tg-bot-secret")
          .with_token_url(format!("http://{addr}/token"))
          .with_jwks_fetcher(Arc::new(StaticJwksFetcher(live_shaped_telegram_jwks()))),
      )
      .build()
      .expect("Telegram Rath builds");

    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let callback = CallbackCode::Telegram {
      code: "tg-live-code".into(),
    };
    let exchanged = auth
      .exchange(
        ExchangeRequest::new(
          &callback,
          "https://trenivo.ru/api/v1/auth/telegram/callback",
          &state,
          pkce.verifier(),
        )
        .with_nonce(&nonce),
      )
      .await
      .expect("PKCE code exchange succeeds when Telegram omits nonce from id_token");
    assert_eq!(exchanged.identity.subject, "tg-live-777");
    assert_eq!(exchanged.identity.provider_numeric_id, Some(777));
    assert_eq!(exchanged.identity.display_name, "Pavel");

    assert_eq!(
      auth
        .exchange(
          ExchangeRequest::new(
            &callback,
            "https://trenivo.ru/api/v1/auth/telegram/callback",
            &state,
            pkce.verifier(),
          )
          .with_nonce(&nonce),
        )
        .await
        .err(),
      Some(RathError::InvalidIdentity)
    );

    server.await.expect("server completes");
  }
}

#[cfg(feature = "vkid")]
mod vkid_contracts {
  use std::{collections::HashMap, time::Duration};

  use rath::{
    AuthorizationRequest, AuthorizationStart, CallbackCode, ConfigError, CsrfState,
    ExchangeRequest, OAuthErrorCode, PkcePair, PkceVerifier, ProviderKind, Rath, RathError,
    RefreshTokenRequest, RevokeTokenRequest, TokenSet, VkIdConfig, VkIdPrompt, VkIdScheme,
    VkIdService,
  };
  use secrecy::{ExposeSecret, SecretString};
  use serde_json::json;

  use tokio::{io::AsyncWriteExt as _, net::TcpListener};

  use super::{
    json_response, raw_response, read_full_http_request, spawn_mock_server, spawn_sequential_server,
  };

  fn valid_vkid_state() -> CsrfState {
    CsrfState::new("vkid_state_0123456789abcdef_ABCD").expect("32-char VK ID state")
  }

  #[test]
  fn vkid_authorization_url_defaults_omit_empty_scope_and_prompt() {
    assert_eq!(
      Rath::builder().vkid(VkIdConfig::new("   ")).build().err(),
      Some(RathError::InvalidConfig(ConfigError::MissingCredentials))
    );
    assert_eq!(
      Rath::builder()
        .vkid(VkIdConfig::new("12345").with_service_token("   "))
        .build()
        .err(),
      Some(RathError::InvalidConfig(ConfigError::MissingCredentials))
    );

    let default_auth = Rath::builder()
      .vkid(VkIdConfig::new("51800001"))
      .build()
      .expect("default VK ID builds");
    let state = valid_vkid_state();
    let pkce = PkcePair::generate();

    for service in [VkIdService::VkId, VkIdService::OkRu, VkIdService::MailRu] {
      let start = AuthorizationStart::vkid(service);
      let url = default_auth
        .authorization_url(AuthorizationRequest::new(
          &start,
          "https://app.example/auth/vkid/callback",
          &state,
          pkce.challenge(),
        ))
        .expect("VK ID auth URL builds");
      assert!(!url.as_str().contains("?&"));
      assert!(
        url
          .query()
          .is_some_and(|q| q.starts_with("response_type=code&"))
      );
      let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
      assert_eq!(url.origin().ascii_serialization(), "https://id.vk.ru");
      assert_eq!(url.path(), "/authorize");
      assert!(!query.contains_key("scope"), "empty scope must be omitted");
      assert!(
        !query.contains_key("prompt"),
        "prompt must not be hardcoded on {service}"
      );
      assert_eq!(
        query.get("provider").map(String::as_str),
        Some(service.as_str())
      );
      assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
      );
    }

    let short_state = CsrfState::new("a".repeat(31)).expect("generic state");
    let bad_chars_state =
      CsrfState::new("vkid.state.with.dots.over.thirty.two.chars").expect("generic state");
    for bad in [&short_state, &bad_chars_state] {
      assert_eq!(
        default_auth
          .authorization_url(AuthorizationRequest::new(
            &AuthorizationStart::vkid(VkIdService::VkId),
            "https://app.example/cb",
            bad,
            pkce.challenge(),
          ))
          .err(),
        Some(RathError::InvalidFlow)
      );
    }
  }

  #[test]
  fn vkid_authorization_url_applies_configured_and_per_request_options() {
    let state = valid_vkid_state();
    let pkce = PkcePair::generate();
    let configured = Rath::builder()
      .vkid(
        VkIdConfig::new("51800001")
          .with_scopes(["vkid.personal_info", " ", "email", "phone"])
          .with_lang_id(3)
          .with_scheme(VkIdScheme::Dark)
          .with_prompt(VkIdPrompt::Consent),
      )
      .build()
      .expect("configured VK ID builds");

    let flow = configured
      .start_authorization(
        &AuthorizationStart::vkid(VkIdService::VkId),
        "https://app.example/cb",
      )
      .expect("start_authorization succeeds");
    assert!(flow.nonce.is_none());
    let flow_q: HashMap<_, _> = flow.url.query_pairs().into_owned().collect();
    assert_eq!(
      flow_q.get("scope").map(String::as_str),
      Some("vkid.personal_info email phone")
    );
    assert_eq!(flow_q.get("lang_id").map(String::as_str), Some("3"));
    assert_eq!(flow_q.get("scheme").map(String::as_str), Some("dark"));
    assert_eq!(flow_q.get("prompt").map(String::as_str), Some("consent"));

    let override_start = AuthorizationStart::VkId {
      service: VkIdService::OkRu,
      lang_id: Some(0),
      scheme: Some(VkIdScheme::Light),
      prompt: Some(VkIdPrompt::None),
    };
    let overridden = configured
      .authorization_url(
        AuthorizationRequest::new(
          &override_start,
          "https://app.example/cb",
          &state,
          pkce.challenge(),
        )
        .with_scopes(&["email"])
        .with_extra_params(&[("custom", "кириллица +&=%?#")]),
      )
      .expect("overridden VK ID auth URL builds");
    let over_q: HashMap<_, _> = overridden.query_pairs().into_owned().collect();
    assert_eq!(over_q.get("provider").map(String::as_str), Some("ok_ru"));
    assert_eq!(over_q.get("scope").map(String::as_str), Some("email"));
    assert_eq!(over_q.get("lang_id").map(String::as_str), Some("0"));
    assert_eq!(over_q.get("scheme").map(String::as_str), Some("light"));
    assert_eq!(over_q.get("prompt").map(String::as_str), Some("none"));
    assert_eq!(
      over_q.get("custom").map(String::as_str),
      Some("кириллица +&=%?#")
    );
  }

  #[test]
  fn extra_parameters_cannot_replace_protocol_or_provider_fields() {
    let auth = Rath::builder()
      .vkid(VkIdConfig::new("vk-client"))
      .build()
      .expect("client");
    let start = AuthorizationStart::vkid(VkIdService::OkRu);
    for key in [
      "response_type",
      "client_id",
      "state",
      "redirect_uri",
      "scope",
      "code_challenge",
      "code_challenge_method",
      "nonce",
      "code_verifier",
      "client_secret",
      "service_token",
      "access_token",
      "refresh_token",
      "id_token",
      "client_assertion",
      "password",
      "grant_type",
      "code",
      "",
      " state",
      "a\tb",
      "provider",
    ] {
      assert_eq!(
        auth
          .start_authorization_with(
            &start,
            "https://app.example/cb",
            None,
            &[(key, "duplicate")]
          )
          .err(),
        Some(RathError::InvalidFlow),
        "{key}"
      );
    }
  }

  #[test]
  fn authorization_rejects_duplicate_options_but_allows_multiple_resource_indicators() {
    let auth = Rath::builder()
      .vkid(VkIdConfig::new("vk-client"))
      .build()
      .expect("client");
    let start = AuthorizationStart::vkid(VkIdService::VkId);
    let flow = |options: &[(&str, &str)]| {
      auth.start_authorization_with(&start, "https://app.example/cb", None, options)
    };
    assert_eq!(
      flow(&[("prompt", "login"), ("other", "ok"), ("prompt", "consent")]).err(),
      Some(RathError::InvalidFlow)
    );
    let resources = ["https://first.example/", "https://second.example/"];
    let result = flow(&[
      ("resource", resources[0]),
      ("prompt", "login consent"),
      ("resource", resources[1]),
    ])
    .expect("single prompt");
    let values = |name: &str| {
      result
        .url
        .query_pairs()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .collect::<Vec<_>>()
    };
    assert_eq!(values("resource"), resources);
    assert_eq!(values("prompt"), ["login consent"]);
  }

  fn assert_vkid_post_form_wire(
    requests: &[super::CapturedRequest],
    expected_verifier: &str,
    expected_state: &str,
  ) {
    assert_eq!(requests.len(), 2);
    // P0: NEVER send code_verifier, state, device_id, or client_id in URL query strings!
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].target, "/oauth2/auth");
    assert!(!requests[0].target.contains('?'));
    assert!(
      requests[0]
        .headers
        .get("content-type")
        .is_some_and(|ct| ct.starts_with("application/x-www-form-urlencoded"))
    );
    assert_eq!(
      requests[0].headers.get("accept").map(String::as_str),
      Some("application/json")
    );
    let auth_form = requests[0].form_pairs();
    assert_eq!(auth_form["code"], "vk-auth-code");
    assert_eq!(auth_form["client_id"], "51800001");
    assert_eq!(
      auth_form["redirect_uri"],
      "https://app.example/auth/vkid/callback"
    );
    assert_eq!(
      auth_form.get("grant_type").map(String::as_str),
      Some("authorization_code")
    );
    assert_eq!(
      auth_form.get("code_verifier").map(String::as_str),
      Some(expected_verifier)
    );
    assert_eq!(
      auth_form.get("service_token").map(String::as_str),
      Some("vk-confidential-service-token")
    );
    assert_eq!(
      auth_form.get("ip").map(String::as_str),
      Some("203.0.113.55")
    );
    assert_eq!(
      auth_form.get("device_id").map(String::as_str),
      Some("vk-device-42")
    );
    assert_eq!(
      auth_form.get("state").map(String::as_str),
      Some(expected_state)
    );

    assert_eq!(requests[1].method, "POST");
    assert_eq!(requests[1].target, "/oauth2/user_info");
    assert!(!requests[1].target.contains('?'));
    let info_form = requests[1].form_pairs();
    assert_eq!(
      info_form.get("client_id").map(String::as_str),
      Some("51800001")
    );
    assert_eq!(
      info_form.get("access_token").map(String::as_str),
      Some("vk-access-1")
    );
  }

  fn assert_vkid_tokens(tokens: &TokenSet, refresh: &str, id: &str) {
    assert_eq!(
      tokens
        .refresh_token
        .as_ref()
        .map(ExposeSecret::expose_secret),
      Some(refresh)
    );
    assert_eq!(
      tokens.refresh_token_expires_in,
      Some(Duration::from_hours(180 * 24))
    );
    assert_eq!(
      tokens.id_token.as_ref().map(ExposeSecret::expose_secret),
      Some(id)
    );
    assert_eq!(tokens.token_type, "Bearer");
  }

  #[tokio::test]
  async fn vkid_exchange_sends_all_params_in_post_form_body_and_extracts_profile() {
    let state = valid_vkid_state();
    let pkce = PkcePair::generate();
    let token_body = json!({
      "access_token": "vk-access-1",
      "refresh_token": "vk-refresh-1",
      "id_token": "vk-id-jwt-1",
      "expires_in": 3600,
      "user_id": 777_001_u64,
      "state": state.as_str(),
      "scope": "vkid.personal_info email phone"
    })
    .to_string();
    let user_info_body = r#"{
      "user": {
        "user_id": "777001",
        "first_name": "  Ivan ",
        "last_name": " Petrov ",
        "avatar": "https:\/\/sun9-1.userapi.com\/ava.jpg",
        "email": "ivan@vk.ru",
        "phone": "+79991112233",
        "verified": true
      }
    }"#;

    let mut routes = HashMap::new();
    routes.insert(
      "/oauth2/auth".to_owned(),
      json_response("200 OK", &token_body),
    );
    routes.insert(
      "/oauth2/user_info".to_owned(),
      json_response("200 OK", user_info_body),
    );
    let (addr, captured, server) = spawn_mock_server(routes).await;

    let auth = Rath::builder()
      .vkid(
        VkIdConfig::new("51800001")
          .with_service_token("vk-confidential-service-token")
          .with_token_url(format!("http://{addr}/oauth2/auth"))
          .with_user_info_url(format!("http://{addr}/oauth2/user_info")),
      )
      .build()
      .expect("VK ID builds");

    let callback = CallbackCode::VkId {
      code: "vk-auth-code".into(),
      device_id: Some("vk-device-42".into()),
    };
    let result = auth
      .exchange(
        ExchangeRequest::new(
          &callback,
          "https://app.example/auth/vkid/callback",
          &state,
          pkce.verifier(),
        )
        .with_client_ip("203.0.113.55"),
      )
      .await
      .expect("VK ID confidential exchange succeeds");
    server.await.expect("server completes");

    assert_vkid_post_form_wire(
      &captured.lock().expect("captured lock"),
      pkce.verifier().as_str(),
      state.as_str(),
    );

    assert_eq!(result.identity.provider, ProviderKind::VkId);
    assert_eq!(result.identity.subject, "777001");
    assert_eq!(result.identity.provider_numeric_id, Some(777_001));
    assert_eq!(result.identity.display_name, "Ivan Petrov");
    assert_eq!(
      result.identity.avatar_url.as_deref(),
      Some("https://sun9-1.userapi.com/ava.jpg")
    );
    assert_eq!(result.identity.email.as_deref(), Some("ivan@vk.ru"));
    assert_eq!(result.identity.phone.as_deref(), Some("+79991112233"));
    assert_eq!(result.identity.verified, Some(true));
    assert_eq!(result.tokens.access_token.expose_secret(), "vk-access-1");
    assert_vkid_tokens(&result.tokens, "vk-refresh-1", "vk-id-jwt-1");
    assert_eq!(result.tokens.expires_in, Some(Duration::from_hours(1)));
    assert_eq!(
      result.tokens.scopes,
      vec!["vkid.personal_info", "email", "phone"]
    );
  }

  #[tokio::test]
  async fn vkid_user_info_handles_fallbacks_and_user_id_mismatch() {
    let state = valid_vkid_state();
    let pkce = PkcePair::generate();
    let ok_token = json!({
      "access_token": "vk-tok",
      "token_type": "Bearer",
      "user_id": 55_u64,
      "state": state.as_str(),
    })
    .to_string();

    let (addr, _, server) = spawn_sequential_server(vec![
      json_response("200 OK", &ok_token),
      json_response("200 OK", r#"{"user":{"user_id":55,"verified":"false","first_name":"Elena","avatar":"https://name@cdn.example/avatar"}}"#),
      json_response("200 OK", &ok_token),
      json_response(
        "200 OK",
        r#"{"user":{"user_id":null,"last_name":"Smirnova","verified":"true"}}"#,
      ),
      json_response("200 OK", &ok_token),
      json_response("200 OK", r#"{"user":{"first_name":"  ","last_name":""}}"#),
      json_response("200 OK", &ok_token),
      json_response("200 OK", r#"{"user":{"verified":"yes"}}"#),
      json_response("200 OK", &ok_token),
      json_response("200 OK", r#"{"user":{"user_id":"999"}}"#),
      json_response("200 OK", &ok_token),
      json_response("200 OK", r#"{"user":{"user_id":999}}"#),
      json_response("200 OK", &ok_token),
      json_response("200 OK", r#"{"user":{"user_id":true}}"#),
      json_response("200 OK", &ok_token),
      json_response("200 OK", "{}"),
    ])
    .await;

    let auth = Rath::builder()
      .vkid(
        VkIdConfig::new("51800001")
          .with_token_url(format!("http://{addr}/oauth2/auth"))
          .with_user_info_url(format!("http://{addr}/oauth2/user_info")),
      )
      .build()
      .expect("VK ID builds");

    let cb = CallbackCode::VkId {
      code: "c".into(),
      device_id: Some("d".into()),
    };
    let req = || ExchangeRequest::new(&cb, "https://app.example/cb", &state, pkce.verifier());

    let first = auth.exchange(req()).await.expect("first_name").identity;
    assert_eq!(first.display_name, "Elena");
    assert_eq!(first.avatar_url, None);
    assert_eq!(first.verified, Some(false));
    let second = auth.exchange(req()).await.expect("last_name").identity;
    assert_eq!(second.display_name, "Smirnova");
    assert_eq!(second.verified, Some(true));
    let fallback = auth.exchange(req()).await.expect("fallback").identity;
    assert_eq!(fallback.display_name, "VK ID");
    assert_eq!(fallback.verified, None);
    assert_eq!(
      auth.exchange(req()).await.err(),
      Some(RathError::InvalidProviderResponse)
    );
    for _ in 0..4 {
      assert_eq!(
        auth.exchange(req()).await.err(),
        Some(RathError::InvalidIdentity)
      );
    }

    server.await.expect("server completes");
  }

  #[tokio::test]
  async fn vkid_user_info_decodes_200_and_non_2xx_oauth_errors() {
    let state = valid_vkid_state();
    let pkce = PkcePair::generate();
    let ok_token = json!({
      "access_token": "vk-tok",
      "token_type": "Bearer",
      "user_id": 55_u64,
      "state": state.as_str(),
    })
    .to_string();

    let (addr, _, server) = spawn_sequential_server(vec![
      json_response("200 OK", &ok_token),
      json_response("200 OK", r#"{"error":"invalid_token"}"#),
      json_response("200 OK", &ok_token),
      json_response("200 OK", r#"{"error":"slow_down"}"#),
      json_response("200 OK", &ok_token),
      json_response("400 Bad Request", r#"{"error":"invalid_token"}"#),
      json_response("200 OK", &ok_token),
      json_response("400 Bad Request", r#"{"error":"slow_down"}"#),
      json_response("200 OK", &ok_token),
      json_response("200 OK", r#"{"user":[55,null,null,null,null,null,true]}"#),
      json_response("200 OK", &ok_token),
      json_response("200 OK", "not-json"),
    ])
    .await;

    let auth = Rath::builder()
      .vkid(
        VkIdConfig::new("51800001")
          .with_token_url(format!("http://{addr}/oauth2/auth"))
          .with_user_info_url(format!("http://{addr}/oauth2/user_info")),
      )
      .build()
      .expect("VK ID builds");

    let cb = CallbackCode::VkId {
      code: "c".into(),
      device_id: Some("d".into()),
    };
    let req = || ExchangeRequest::new(&cb, "https://app.example/cb", &state, pkce.verifier());

    for want in [
      RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidToken),
        status: Some(200),
      },
      RathError::AuthorizationRestartRequired,
      RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidToken),
        status: Some(400),
      },
      RathError::AuthorizationRestartRequired,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
    ] {
      assert_eq!(auth.exchange(req()).await.err(), Some(want));
    }

    server.await.expect("server completes");
  }

  #[tokio::test]
  async fn vkid_exchange_rejects_invalid_flow_inputs_before_network() {
    let (addr, requests, server) =
      spawn_sequential_server(vec![json_response("400 Bad Request", "{}")]).await;
    let auth = Rath::builder()
      .vkid(VkIdConfig::new("51800001").with_token_url(format!("http://{addr}/token")))
      .build()
      .expect("VK ID builds");
    let state = valid_vkid_state();
    let short_state = CsrfState::new("short").expect("short state");
    let pkce = PkcePair::generate();

    let missing_dev = CallbackCode::VkId {
      code: "c".into(),
      device_id: None,
    };
    let empty_code = CallbackCode::VkId {
      code: "  ".to_owned(),
      device_id: Some("d".into()),
    };
    let valid_cb = CallbackCode::VkId {
      code: "c".into(),
      device_id: Some("d".into()),
    };

    let dotted = PkceVerifier::new(format!("{}.", "a".repeat(42))).expect("RFC 7636");
    let tilde = PkceVerifier::new(format!("{}~", "a".repeat(42))).expect("RFC 7636");
    for req in [
      ExchangeRequest::new(
        &missing_dev,
        "https://app.example/cb",
        &state,
        pkce.verifier(),
      ),
      ExchangeRequest::new(
        &empty_code,
        "https://app.example/cb",
        &state,
        pkce.verifier(),
      ),
      ExchangeRequest::new(
        &valid_cb,
        "https://app.example/cb",
        &short_state,
        pkce.verifier(),
      ),
      ExchangeRequest::new(&valid_cb, "https://app.example/cb", &state, pkce.verifier())
        .with_client_ip("   "),
      ExchangeRequest::new(&valid_cb, "https://app.example/cb", &state, pkce.verifier())
        .with_client_ip("203.0.113.1, 198.51.100.2"),
      ExchangeRequest::new(&valid_cb, "https://app.example/cb", &state, &dotted),
      ExchangeRequest::new(&valid_cb, "https://app.example/cb", &state, &tilde),
      ExchangeRequest::new(&valid_cb, "https://app.example/cb", &state, pkce.verifier())
        .with_client_ip("203.0.113.55"),
    ] {
      assert_eq!(auth.exchange(req).await.err(), Some(RathError::InvalidFlow));
    }
    server.abort();
    assert!(requests.lock().expect("requests").is_empty());
  }

  #[tokio::test]
  async fn vkid_token_errors_match_spec() {
    let state = valid_vkid_state();
    let pkce = PkcePair::generate();

    let (addr, _, server) = spawn_sequential_server(vec![
      json_response(
        "400 Bad Request",
        r#"{"error":"invalid_request","error_description":"code expired"}"#,
      ),
      json_response("200 OK", r#"{"error":"invalid_request"}"#),
      json_response("200 OK", r#"{"error":"slow_down"}"#),
      json_response("400 Bad Request", r#"{"error":"invalid_id_token"}"#),
      json_response("400 Bad Request", r#"{"error":"invalid_client"}"#),
      json_response(
        "400 Bad Request",
        r#"{"error":"access_denied","error_description":"denied"}"#,
      ),
      json_response(
        "200 OK",
        r#"{"access_token":"t","user_id":1,"state":"wrong_state_0123456789abcdef_ABCD"}"#,
      ),
      json_response(
        "200 OK",
        &json!({"access_token":"t","token_type":"MAC","user_id":1,"state":state.as_str()})
          .to_string(),
      ),
      json_response(
        "200 OK",
        &json!({"access_token":"t","user_id":0,"state":state.as_str()}).to_string(),
      ),
      json_response("200 OK", "bad-json"),
      json_response(
        "200 OK",
        &json!({"access_token":"t","refresh_token":"bad token","user_id":1,"state":state.as_str()})
          .to_string(),
      ),
      json_response(
        "200 OK",
        &json!({"access_token":"t","error":"invalid_grant","user_id":1,"state":state.as_str()})
          .to_string(),
      ),
    ])
    .await;

    let auth = Rath::builder()
      .vkid(
        VkIdConfig::new("51800001")
          .with_token_url(format!("http://{addr}/oauth2/auth"))
          .with_user_info_url(format!("http://{addr}/oauth2/user_info")),
      )
      .build()
      .expect("VK ID builds");

    let valid_cb = CallbackCode::VkId {
      code: "c".into(),
      device_id: Some("d".into()),
    };

    for want in [
      RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidRequest),
        status: Some(400),
      },
      RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidRequest),
        status: Some(200),
      },
      RathError::ProviderUnavailable,
      RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidIdToken),
        status: Some(400),
      },
      RathError::InvalidConfig(ConfigError::ClientRejected),
      RathError::ProviderRejected {
        code: Some(OAuthErrorCode::AccessDenied),
        status: Some(400),
      },
      RathError::InvalidFlow,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
    ] {
      assert_eq!(
        auth
          .exchange(ExchangeRequest::new(
            &valid_cb,
            "https://app.example/cb",
            &state,
            pkce.verifier(),
          ))
          .await
          .err(),
        Some(want)
      );
    }

    server.await.expect("server completes");
  }

  #[tokio::test]
  async fn vkid_rejects_invalid_refresh_inputs_before_network() {
    let (addr, requests, server) =
      spawn_sequential_server(vec![json_response("400 Bad Request", "{}")]).await;
    let auth = Rath::builder()
      .vkid(VkIdConfig::new("51800001").with_token_url(format!("http://{addr}/token")))
      .build()
      .expect("VK ID builds");
    let ref_tok = SecretString::from("vk-old-refresh");
    let bad_tok = SecretString::from("bad token".to_owned());
    let short_state = CsrfState::new("short").expect("short state");

    for bad_req in [
      RefreshTokenRequest::new(ProviderKind::VkId, &ref_tok),
      RefreshTokenRequest::new(ProviderKind::VkId, &ref_tok)
        .with_device_id("dev-1")
        .with_client_ip("client.example.org"),
      RefreshTokenRequest::new(ProviderKind::VkId, &bad_tok).with_device_id("dev-1"),
      RefreshTokenRequest::new(ProviderKind::VkId, &ref_tok)
        .with_device_id("dev-1")
        .with_state(&short_state),
      RefreshTokenRequest::new(ProviderKind::VkId, &ref_tok)
        .with_device_id("dev-1")
        .with_client_ip("2001:db8::1"),
    ] {
      assert_eq!(
        auth.refresh_token(bad_req).await.err(),
        Some(RathError::InvalidFlow)
      );
    }

    server.abort();
    assert!(requests.lock().expect("requests").is_empty());
  }

  #[tokio::test]
  async fn vkid_refresh_token_contract_and_error_cases() {
    let state = valid_vkid_state();
    let refresh_ok = json!({
      "access_token": "vk-new-access",
      "refresh_token": "vk-new-refresh",
      "id_token": "vk-new-id",
      "expires_in": 1800,
      "state": state.as_str(),
      "scope": "email phone"
    })
    .to_string();

    let (addr, captured, server) = spawn_sequential_server(vec![
      json_response("200 OK", &refresh_ok),
      json_response(
        "200 OK",
        r#"{"access_token":"t","state":"other_state_0123456789abcdef_ABCD"}"#,
      ),
      json_response("200 OK", r#"{"access_token":"t","token_type":"MAC"}"#),
      json_response("200 OK", r#"{"error":"slow_down"}"#),
      json_response("200 OK", "bad-json"),
      json_response(
        "200 OK",
        r#"{"access_token":"t","refresh_token":"bad token"}"#,
      ),
      json_response("200 OK", r#"{"access_token":"t","error":"invalid_grant"}"#),
      json_response(
        "200 OK",
        &json!({"access_token":"t","refresh_token":"","state":state.as_str()}).to_string(),
      ),
    ])
    .await;

    let auth = Rath::builder()
      .vkid(
        VkIdConfig::new("51800001")
          .with_service_token("service-credential")
          .with_token_url(format!("http://{addr}/oauth2/auth")),
      )
      .build()
      .expect("VK ID builds");

    let ref_tok = SecretString::from("vk-old-refresh".to_owned());
    let malformed_ip = RefreshTokenRequest::new(ProviderKind::VkId, &ref_tok)
      .with_device_id("dev-9")
      .with_client_ip("203.0.113.1, 198.51.100.2");
    assert_eq!(
      auth.refresh_token(malformed_ip).await.err(),
      Some(RathError::InvalidFlow)
    );
    let refreshed = auth
      .refresh_token(
        RefreshTokenRequest::new(ProviderKind::VkId, &ref_tok)
          .with_device_id("dev-9")
          .with_state(&state)
          .with_client_ip("198.51.100.7")
          .with_scopes(&["email", "phone"]),
      )
      .await
      .expect("VK ID refresh succeeds");
    assert_eq!(refreshed.access_token.expose_secret(), "vk-new-access");
    assert_vkid_tokens(&refreshed, "vk-new-refresh", "vk-new-id");
    assert_eq!(refreshed.expires_in, Some(Duration::from_mins(30)));
    assert_eq!(refreshed.scopes, vec!["email", "phone"]);

    for (with_state, want) in [
      (true, RathError::InvalidFlow),
      (false, RathError::InvalidProviderResponse),
      (false, RathError::ProviderUnavailable),
      (false, RathError::InvalidProviderResponse),
      (false, RathError::InvalidProviderResponse),
      (false, RathError::InvalidProviderResponse),
    ] {
      let mut req = RefreshTokenRequest::new(ProviderKind::VkId, &ref_tok).with_device_id("dev-9");
      if with_state {
        req = req.with_state(&state);
      }
      assert_eq!(auth.refresh_token(req).await.err(), Some(want));
    }

    let without_refresh = auth
      .refresh_token(
        RefreshTokenRequest::new(ProviderKind::VkId, &ref_tok)
          .with_device_id("dev-9")
          .with_state(&state),
      )
      .await
      .expect("empty refresh token is absent");
    assert!(without_refresh.refresh_token.is_none());
    assert!(without_refresh.refresh_token_expires_in.is_none());
    server.await.expect("server completes");

    let reqs = captured.lock().expect("captured lock");
    assert_eq!(reqs[0].target, "/oauth2/auth");
    let rf = reqs[0].form_pairs();
    assert_eq!(rf["grant_type"], "refresh_token");
    assert_eq!(rf["refresh_token"], "vk-old-refresh");
    assert_eq!(rf["device_id"], "dev-9");
    assert_eq!(rf["client_id"], "51800001");
    assert_eq!(rf["service_token"], "service-credential");
    assert_eq!(rf["state"], state.as_str());
    assert_eq!(rf["ip"], "198.51.100.7");
    assert_eq!(rf["scope"], "email phone");
  }

  #[tokio::test]
  async fn vkid_refresh_generates_a_fresh_state_and_requires_its_echo() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("loopback");
    let addr = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
      let mut previous = String::new();
      for i in 0..3 {
        let (mut socket, _) = listener.accept().await.expect("refresh");
        let fields = read_full_http_request(&mut socket).await.form_pairs();
        assert!(!fields.contains_key("service_token"));
        let state = &fields["state"];
        assert!(
          state.len() >= 32
            && state
              .bytes()
              .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        );
        assert_ne!(state, &previous);
        let mut reply = json!({"access_token":"ok"});
        match i {
          0 => reply["state"] = json!(state),
          1 => reply["state"] = json!(previous),
          _ => {}
        }
        previous.clone_from(state);
        socket
          .write_all(&json_response("200 OK", &reply.to_string()))
          .await
          .expect("reply");
      }
    });
    let auth = Rath::builder()
      .vkid(VkIdConfig::new("51800001").with_token_url(format!("http://{addr}/token")))
      .build()
      .expect("VK ID builds");
    let token = SecretString::from("vk-refresh");
    let refresh = || RefreshTokenRequest::new(ProviderKind::VkId, &token).with_device_id("dev");
    let tokens = auth.refresh_token(refresh()).await.expect("matching echo");
    assert_eq!(tokens.access_token.expose_secret(), "ok");
    assert!(tokens.refresh_token_expires_in.is_none());
    for _ in 0..2 {
      assert_eq!(
        auth.refresh_token(refresh()).await.err(),
        Some(RathError::InvalidFlow)
      );
    }
    server.await.expect("server completes");
  }

  #[tokio::test]
  async fn vkid_revoke_and_logout_contracts() {
    let (addr, captured, server) = spawn_sequential_server(vec![
      json_response("200 OK", r#"{"response":1}"#),
      raw_response("200 OK", "", ""),
      json_response("200 OK", r#"{"response":0}"#),
      json_response("200 OK", r#"{"error":"invalid_token"}"#),
      json_response("200 OK", r#"{"response":1}"#),
      raw_response("200 OK", "Content-Type: text/html\r\n", "<html>oops</html>"),
      json_response("200 OK", "{}"),
      json_response("200 OK", r#"{"response":2}"#),
      raw_response("200 OK", "", ""),
      json_response("202 Accepted", r#"{"response":1}"#),
      raw_response("202 Accepted", "", ""),
      raw_response("204 No Content", "", ""),
      json_response("200 OK", "[1]"),
    ])
    .await;

    let auth = Rath::builder()
      .vkid(
        VkIdConfig::new("51800001")
          .with_revoke_url(format!("http://{addr}/oauth2/revoke"))
          .with_logout_url(format!("http://{addr}/oauth2/logout")),
      )
      .build()
      .expect("VK ID builds");

    let acc_tok = SecretString::from("vk-active-access".to_owned());
    let bad_tok = SecretString::from("bad token".to_owned());
    assert_eq!(
      auth
        .revoke_token(RevokeTokenRequest::new(ProviderKind::VkId, &bad_tok))
        .await
        .err(),
      Some(RathError::InvalidFlow)
    );
    assert_eq!(
      auth.logout_vkid(&bad_tok).await.err(),
      Some(RathError::InvalidFlow)
    );

    let revoke = RevokeTokenRequest::new(ProviderKind::VkId, &acc_tok);
    auth.revoke_token(revoke).await.expect("revoke response=1");
    assert_eq!(
      auth.revoke_token(revoke).await,
      Err(RathError::InvalidProviderResponse)
    );
    for code in [None, Some(OAuthErrorCode::InvalidToken)] {
      assert_eq!(
        auth.revoke_token(revoke).await,
        Err(RathError::ProviderRejected {
          code,
          status: Some(200)
        })
      );
    }
    auth.logout_vkid(&acc_tok).await.expect("logout succeeds");
    for _ in 0..5 {
      assert_eq!(
        auth.logout_vkid(&acc_tok).await,
        Err(RathError::InvalidProviderResponse)
      );
    }
    for _ in 0..3 {
      assert_eq!(
        auth.revoke_token(revoke).await,
        Err(RathError::InvalidProviderResponse)
      );
    }
    server.await.expect("server completes");

    let reqs = captured.lock().expect("captured lock");
    assert_eq!(reqs[0].target, "/oauth2/revoke");
    let rev = reqs[0].form_pairs();
    assert_eq!(rev.get("client_id").map(String::as_str), Some("51800001"));
    assert_eq!(
      rev.get("access_token").map(String::as_str),
      Some("vk-active-access")
    );
    assert_eq!(reqs[4].target, "/oauth2/logout");
    let log = reqs[4].form_pairs();
    assert_eq!(log.get("client_id").map(String::as_str), Some("51800001"));
    assert_eq!(
      log.get("access_token").map(String::as_str),
      Some("vk-active-access")
    );
  }
}
