//! End-to-end public-API contract tests for `Rath` across all four providers and HTTP transport limits.

use std::{
  collections::HashMap,
  net::SocketAddr,
  sync::{Arc, Mutex},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rath::{
  AuthorizationRequest, AuthorizationStart, CallbackCode, ConfigError, ExchangeRequest,
  GithubConfig, ProviderConfig, ProviderKind, Rath, RathError, TelegramConfig, VkIdConfig,
  VkIdService, YandexConfig, pkce_challenge,
};
use serde_json::json;
use tokio::{
  io::{AsyncReadExt as _, AsyncWriteExt as _},
  net::TcpListener,
};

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

fn sign_rs256(kid: Option<&str>, claims: &serde_json::Value) -> String {
  let mut header = Header::new(Algorithm::RS256);
  header.kid = kid.map(ToOwned::to_owned);
  let der = STANDARD
    .decode(TEST_RSA_PKCS1_DER_B64)
    .expect("valid base64 RSA DER");
  let key = EncodingKey::from_rsa_der(&der);
  encode(&header, claims, &key).expect("RS256 JWT signs")
}

fn test_jwks_json() -> String {
  json!({
    "keys": [{
      "alg": "RS256",
      "e": "AQAB",
      "kid": "key-1",
      "kty": "RSA",
      "n": TEST_RSA_MODULUS,
      "use": "sig",
    }]
  })
  .to_string()
}

fn json_response(status: &str, body: &str) -> Vec<u8> {
  format!(
    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
    body.len()
  )
  .into_bytes()
}

async fn read_full_http_request(socket: &mut tokio::net::TcpStream) -> String {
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

  String::from_utf8_lossy(&received).into_owned()
}

async fn spawn_raw_server(responses: Vec<Vec<u8>>) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
  let listener = TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind loopback listener");
  let addr = listener.local_addr().expect("listener addr");
  let captured = Arc::new(Mutex::new(Vec::new()));
  let captured_task = Arc::clone(&captured);

  tokio::spawn(async move {
    for reply in responses {
      let Ok((mut socket, _)) = listener.accept().await else {
        break;
      };
      let req = read_full_http_request(&mut socket).await;
      captured_task.lock().expect("captured lock").push(req);
      let _ = socket.write_all(&reply).await;
    }
  });

  (addr, captured)
}

async fn closed_loopback_addr() -> SocketAddr {
  let listener = TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind ephemeral port");
  let addr = listener.local_addr().expect("ephemeral addr");
  drop(listener);
  addr
}

#[test]
fn config_validation_rejects_bad_credentials_endpoints_proxies_and_duplicates() {
  // Missing / placeholder credentials across all 4 providers
  for bad in [
    ProviderConfig::Telegram(TelegramConfig::new("   ", "valid-secret")),
    ProviderConfig::Telegram(TelegramConfig::new("valid-id", "CHANGEME")),
    ProviderConfig::Telegram(TelegramConfig::new("valid-id", "changeme_token")),
    ProviderConfig::Yandex(YandexConfig::new("CHANGEME_ID", "valid-secret")),
    ProviderConfig::Yandex(YandexConfig::new("valid-id", "")),
    ProviderConfig::VkId(VkIdConfig::new("   ")),
    ProviderConfig::VkId(VkIdConfig::new("CHANGEME")),
    ProviderConfig::Github(GithubConfig::new("", "valid-secret")),
    ProviderConfig::Github(GithubConfig::new("valid-id", "CHANGEME_GH")),
  ] {
    assert_eq!(
      Rath::from_configs([bad]).err(),
      Some(RathError::InvalidConfig(ConfigError::MissingCredentials))
    );
  }

  // Invalid / insecure endpoint URLs
  assert!(matches!(
    Rath::builder()
      .github(GithubConfig::new("id", "sec").with_token_url("not a url"))
      .build(),
    Err(RathError::InvalidConfig(ConfigError::InvalidUrl(_)))
  ));

  for unsafe_url in [
    "http://oauth.example/token",
    "https://oauth.example/token?foo=bar",
    "https://oauth.example/token#frag",
    "https://user:pass@oauth.example/token",
    "ftp://oauth.example/token",
  ] {
    assert_eq!(
      Rath::builder()
        .yandex(YandexConfig::new("id", "sec").with_user_info_url(unsafe_url))
        .build()
        .err(),
      Some(RathError::InvalidConfig(
        ConfigError::InsecureProviderEndpoint
      )),
      "{unsafe_url}"
    );
  }

  // Loopback HTTP (localhost, 127.0.0.1, [::1]) is allowed
  let loopback = Rath::builder()
    .telegram(
      TelegramConfig::new("tg", "tg-sec")
        .with_authorization_url("http://localhost:8080/auth")
        .with_token_url("http://127.0.0.1:8080/token")
        .with_jwks_url("http://[::1]:8080/jwks"),
    )
    .build()
    .expect("loopback HTTP endpoints are valid");
  assert!(loopback.is_enabled(ProviderKind::Telegram));

  // Invalid proxy URLs
  for bad_proxy in [
    "",
    "ftp://127.0.0.1:21",
    "http://CHANGEME:8080",
    "http://CHANGEME:pass@127.0.0.1:8080",
    "http://user:CHANGEME_PASS@127.0.0.1:8080",
    "http://127.0.0.1:8080/path",
    "http://127.0.0.1:8080?x=1",
    "http://127.0.0.1:8080#frag",
  ] {
    assert_eq!(
      Rath::builder()
        .telegram(TelegramConfig::new("tg", "sec").with_proxy_url(bad_proxy))
        .build()
        .err(),
      Some(RathError::InvalidConfig(ConfigError::InvalidProxyUrl)),
      "{bad_proxy}"
    );
  }

  // Duplicate provider rejection
  assert_eq!(
    Rath::builder()
      .github(GithubConfig::new("gh1", "sec1"))
      .github(GithubConfig::new("gh2", "sec2"))
      .build()
      .err(),
    Some(RathError::InvalidConfig(ConfigError::DuplicateProvider))
  );
}

#[test]
fn authorization_url_produces_canonical_parameters_for_all_providers_and_services() {
  let auth = Rath::builder()
    .github(GithubConfig::new("gh-id", "gh-sec"))
    .vkid(VkIdConfig::new("vk-id"))
    .yandex(YandexConfig::new("ya-id", "ya-sec"))
    .telegram(TelegramConfig::new("tg-id", "tg-sec"))
    .build()
    .expect("all four providers build");

  assert_eq!(auth.enabled_providers(), ProviderKind::ALL.to_vec());

  let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  let expected_challenge = pkce_challenge(verifier);

  let tg_url = auth
    .authorization_url(AuthorizationRequest {
      start: AuthorizationStart::Telegram,
      redirect_uri: "https://app.example/cb/tg",
      state: "st-tg",
      pkce_verifier: verifier,
      nonce: "nonce-tg",
    })
    .expect("telegram auth url");
  let tg_q: HashMap<_, _> = tg_url.query_pairs().collect();
  assert_eq!(tg_url.host_str(), Some("oauth.telegram.org"));
  assert_eq!(tg_q.get("scope").map(AsRef::as_ref), Some("openid profile"));
  assert_eq!(tg_q.get("nonce").map(AsRef::as_ref), Some("nonce-tg"));
  assert_eq!(
    tg_q.get("code_challenge").map(AsRef::as_ref),
    Some(expected_challenge.as_str())
  );
  assert_eq!(
    tg_q.get("code_challenge_method").map(AsRef::as_ref),
    Some("S256")
  );

  let ya_url = auth
    .authorization_url(AuthorizationRequest {
      start: AuthorizationStart::Yandex,
      redirect_uri: "https://app.example/cb/ya",
      state: "st-ya",
      pkce_verifier: verifier,
      nonce: "unused-nonce",
    })
    .expect("yandex auth url");
  let ya_q: HashMap<_, _> = ya_url.query_pairs().collect();
  assert_eq!(
    ya_q.get("scope").map(AsRef::as_ref),
    Some("login:info login:avatar")
  );
  assert!(!ya_q.contains_key("nonce"));

  let gh_url = auth
    .authorization_url(AuthorizationRequest {
      start: AuthorizationStart::Github,
      redirect_uri: "https://app.example/cb/gh",
      state: "st-gh",
      pkce_verifier: verifier,
      nonce: "unused-nonce",
    })
    .expect("github auth url");
  let gh_q: HashMap<_, _> = gh_url.query_pairs().collect();
  assert_eq!(gh_q.get("scope").map(AsRef::as_ref), Some("read:user"));
  assert!(!gh_q.contains_key("nonce"));

  for (service, expected_provider, expect_prompt) in [
    (VkIdService::VkId, "vkid", false),
    (VkIdService::OkRu, "ok_ru", true),
    (VkIdService::MailRu, "mail_ru", true),
  ] {
    let vk_url = auth
      .authorization_url(AuthorizationRequest {
        start: AuthorizationStart::VkId { service },
        redirect_uri: "https://app.example/cb/vk",
        state: "st-vk",
        pkce_verifier: verifier,
        nonce: "unused-nonce",
      })
      .expect("vkid auth url");
    let vk_q: HashMap<_, _> = vk_url.query_pairs().collect();
    assert_eq!(
      vk_q.get("provider").map(AsRef::as_ref),
      Some(expected_provider)
    );
    assert_eq!(
      vk_q.get("prompt").map(AsRef::as_ref),
      expect_prompt.then_some("login")
    );
    assert_eq!(vk_q.get("scope").map(AsRef::as_ref), Some(""));
  }
}

fn telegram_base_claims() -> serde_json::Value {
  json!({
    "iss": "https://oauth.telegram.org",
    "aud": "tg-client",
    "sub": "987654321",
    "iat": 1_735_689_600_u64,
    "exp": 4_102_444_800_u64,
    "nonce": "expected-nonce",
    "azp": "tg-client",
    "name": "  Ada Lovelace  ",
    "preferred_username": "  adal  ",
    "picture": " https://t.me/ada.png "
  })
}

fn telegram_token_reply(id_token: &str) -> Vec<u8> {
  json_response(
    "200 OK",
    &json!({
      "access_token": "tg-access",
      "id_token": id_token,
      "token_type": "Bearer"
    })
    .to_string(),
  )
}

fn invalid_telegram_tokens(valid_claims: &serde_json::Value) -> Vec<(&'static str, String)> {
  let with_override = |field: &str, value: serde_json::Value| {
    let mut c = valid_claims.clone();
    c[field] = value;
    sign_rs256(Some("key-1"), &c)
  };
  let hs256 = encode(
    &Header::new(Algorithm::HS256),
    valid_claims,
    &EncodingKey::from_secret(b"not-rsa").expect("hmac key"),
  )
  .expect("hs256 signs");

  vec![
    ("wrong_nonce", with_override("nonce", json!("wrong-nonce"))),
    (
      "wrong_iss",
      with_override("iss", json!("https://evil.example")),
    ),
    ("wrong_aud", with_override("aud", json!("other-client"))),
    (
      "multi_aud",
      with_override("aud", json!(["tg-client", "extra-client"])),
    ),
    ("wrong_azp", with_override("azp", json!("other-azp"))),
    ("expired", with_override("exp", json!(1_000_000_000_u64))),
    ("future_nbf", with_override("nbf", json!(4_102_444_800_u64))),
    ("bad_sub", with_override("sub", json!("юзер"))),
    ("missing_kid", sign_rs256(None, valid_claims)),
    ("hs256", hs256),
    ("malformed", "not-a-jwt".into()),
  ]
}

#[tokio::test]
async fn telegram_oidc_verifies_rs256_claims_via_http_jwks_and_rejects_bad_tokens() {
  let valid_claims = telegram_base_claims();
  let mut array_aud_claims = valid_claims.clone();
  array_aud_claims["aud"] = json!(["tg-client"]);
  array_aud_claims["name"] = json!("   ");

  let mut fallback_claims = valid_claims.clone();
  fallback_claims["name"] = json!(null);
  fallback_claims["preferred_username"] = json!("  ");
  fallback_claims["picture"] = json!("");

  let invalid_cases = invalid_telegram_tokens(&valid_claims);
  let mut responses = vec![
    telegram_token_reply(&sign_rs256(Some("key-1"), &valid_claims)),
    telegram_token_reply(&sign_rs256(Some("key-1"), &array_aud_claims)),
    telegram_token_reply(&sign_rs256(Some("key-1"), &fallback_claims)),
  ];
  responses.extend(
    invalid_cases
      .iter()
      .map(|(_, jwt)| telegram_token_reply(jwt)),
  );
  responses.push(json_response("200 OK", "not-json"));
  responses.push(json_response("200 OK", r#"{"error":"invalid_grant"}"#));

  let (jwks_addr, jwks_reqs) =
    spawn_raw_server(vec![json_response("200 OK", &test_jwks_json())]).await;
  let (token_addr, token_reqs) = spawn_raw_server(responses).await;

  let auth = Rath::builder()
    .telegram(
      TelegramConfig::new("tg-client", "tg-secret")
        .with_token_url(format!("http://{token_addr}/token"))
        .with_jwks_url(format!("http://{jwks_addr}/jwks.json")),
    )
    .build()
    .expect("telegram client builds");

  let cb = CallbackCode::Telegram {
    code: "tg-code".into(),
  };
  let req = ExchangeRequest {
    callback: &cb,
    redirect_uri: "https://app.example/cb/tg",
    state: "st",
    pkce_verifier: "ver",
    nonce: "expected-nonce",
  };

  let id1 = auth.exchange(req).await.expect("valid telegram exchange");
  assert_eq!(id1.provider, ProviderKind::Telegram);
  assert_eq!(id1.subject, "987654321");
  assert_eq!(id1.display_name, "Ada Lovelace");
  assert_eq!(id1.username.as_deref(), Some("adal"));
  assert_eq!(id1.avatar_url.as_deref(), Some("https://t.me/ada.png"));

  let id2 = auth
    .exchange(req)
    .await
    .expect("array aud + username fallback");
  assert_eq!(id2.display_name, "adal");

  let id3 = auth
    .exchange(req)
    .await
    .expect("default telegram display_name fallback");
  assert_eq!(id3.display_name, "Telegram user");
  assert_eq!(id3.username, None);
  assert_eq!(id3.avatar_url, None);

  for (case, _) in &invalid_cases {
    assert_eq!(
      auth.exchange(req).await,
      Err(RathError::InvalidIdentity),
      "telegram rejection case: {case}"
    );
  }

  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::InvalidProviderResponse)
  );
  assert_eq!(auth.exchange(req).await, Err(RathError::ProviderRejected));

  assert_eq!(jwks_reqs.lock().expect("jwks lock").len(), 1);
  let first_token_req = &token_reqs.lock().expect("token lock")[0];
  assert!(
    first_token_req
      .to_ascii_lowercase()
      .contains("authorization: basic ")
  );
  assert!(first_token_req.contains("code=tg-code"));
  assert!(first_token_req.contains("code_verifier=ver"));
}

#[tokio::test]
async fn yandex_end_to_end_covers_auth_header_profile_fallbacks_and_avatars() {
  let (addr, reqs) = spawn_raw_server(vec![
    json_response("200 OK", r#"{"access_token":"ya-tok-1"}"#),
    json_response(
      "200 OK",
      r#"{"id":" 101 ","login":"ya_login","display_name":"Ya Display","default_avatar_id":"abc/123-45","is_avatar_empty":false}"#,
    ),
    json_response("200 OK", r#"{"access_token":"ya-tok-2"}"#),
    json_response(
      "200 OK",
      r#"{"id":202,"real_name":"Real Name","default_avatar_id":"../evil","is_avatar_empty":false}"#,
    ),
    json_response("200 OK", r#"{"access_token":"ya-tok-3"}"#),
    json_response(
      "200 OK",
      r#"{"id":"303","default_avatar_id":"0/0-0","is_avatar_empty":false}"#,
    ),
    json_response("200 OK", r#"{"access_token":"ya-tok-4"}"#),
    json_response("200 OK", r#"{"id":"   "}"#),
    json_response("200 OK", "not-json"),
  ])
  .await;

  let auth = Rath::builder()
    .yandex(
      YandexConfig::new("ya-client", "ya-secret")
        .with_token_url(format!("http://{addr}/token"))
        .with_user_info_url(format!("http://{addr}/info")),
    )
    .build()
    .expect("yandex client builds");

  let cb = CallbackCode::Yandex {
    code: "ya-code".into(),
  };
  let req = ExchangeRequest {
    callback: &cb,
    redirect_uri: "https://app.example/cb/ya",
    state: "st",
    pkce_verifier: "ver",
    nonce: "non",
  };

  let id1 = auth.exchange(req).await.expect("yandex full profile");
  assert_eq!(id1.provider, ProviderKind::Yandex);
  assert_eq!(id1.subject, "101");
  assert_eq!(id1.display_name, "Ya Display");
  assert_eq!(id1.username.as_deref(), Some("ya_login"));
  assert_eq!(
    id1.avatar_url.as_deref(),
    Some("https://avatars.yandex.net/get-yapic/abc/123-45/islands-200")
  );

  let id2 = auth
    .exchange(req)
    .await
    .expect("yandex numeric id and unsafe avatar rejected");
  assert_eq!(id2.subject, "202");
  assert_eq!(id2.display_name, "Real Name");
  assert_eq!(id2.avatar_url, None);

  let id3 = auth
    .exchange(req)
    .await
    .expect("yandex placeholder avatar and default display name");
  assert_eq!(id3.display_name, "Yandex");
  assert_eq!(id3.avatar_url, None);

  assert_eq!(auth.exchange(req).await, Err(RathError::InvalidIdentity));
  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::InvalidProviderResponse)
  );

  let captured = reqs.lock().expect("reqs lock");
  assert!(
    captured[1]
      .to_ascii_lowercase()
      .contains("authorization: oauth ya-tok-1")
  );
}

#[tokio::test]
async fn vkid_end_to_end_covers_device_id_state_user_id_and_errors() {
  let token_ok = r#"{"access_token":"vk-tok","state":"st-vk","token_type":"Bearer","user_id":42}"#;
  let (addr, reqs) = spawn_raw_server(vec![
    // 1. Happy path with omitted user_id in profile (uses token subject)
    json_response("200 OK", token_ok),
    json_response(
      "200 OK",
      r#"{"user":{"first_name":"Grace","last_name":"Hopper","avatar":"https://vk.example/g.png"}}"#,
    ),
    // 2. State mismatch -> InvalidFlow
    json_response(
      "200 OK",
      r#"{"access_token":"vk-tok","state":"wrong","token_type":"Bearer","user_id":42}"#,
    ),
    // 3. Invalid JSON token response -> InvalidProviderResponse
    json_response("200 OK", "not-json"),
    // 4. User info error payload -> ProviderUnavailable
    json_response("200 OK", token_ok),
    json_response("200 OK", r#"{"error":"server_error"}"#),
    // 5. User info mismatched user_id -> InvalidIdentity
    json_response("200 OK", token_ok),
    json_response("200 OK", r#"{"user":{"user_id":999}}"#),
  ])
  .await;

  let auth = Rath::builder()
    .vkid(
      VkIdConfig::new("vk-app-id")
        .with_token_url(format!("http://{addr}/token"))
        .with_user_info_url(format!("http://{addr}/user")),
    )
    .build()
    .expect("vkid client builds");

  // Missing / empty / oversized device_id rejected before any HTTP request
  for bad_device in [None, Some(String::new()), Some("d".repeat(1025))] {
    let cb = CallbackCode::VkId {
      code: "c".into(),
      device_id: bad_device,
    };
    assert_eq!(
      auth
        .exchange(ExchangeRequest {
          callback: &cb,
          redirect_uri: "https://app.example/cb/vk",
          state: "st-vk",
          pkce_verifier: "ver",
          nonce: "non",
        })
        .await,
      Err(RathError::InvalidFlow)
    );
  }
  assert!(reqs.lock().expect("reqs lock").is_empty());

  let cb = CallbackCode::VkId {
    code: "vk-code".into(),
    device_id: Some("dev-42".into()),
  };
  let req = ExchangeRequest {
    callback: &cb,
    redirect_uri: "https://app.example/cb/vk",
    state: "st-vk",
    pkce_verifier: "ver",
    nonce: "non",
  };

  let id = auth.exchange(req).await.expect("vkid exchange succeeds");
  assert_eq!(id.provider, ProviderKind::VkId);
  assert_eq!(id.subject, "42");
  assert_eq!(id.display_name, "Grace Hopper");
  assert_eq!(id.avatar_url.as_deref(), Some("https://vk.example/g.png"));
  assert_eq!(id.username, None);

  assert_eq!(auth.exchange(req).await, Err(RathError::InvalidFlow));
  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::InvalidProviderResponse)
  );
  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::ProviderUnavailable)
  );
  assert_eq!(auth.exchange(req).await, Err(RathError::InvalidIdentity));

  let captured = reqs.lock().expect("reqs lock");
  assert!(captured[0].contains("device_id=dev-42"));
  assert!(captured[0].contains("code=vk-code"));
  assert!(captured[1].contains("client_id=vk-app-id"));
  assert!(captured[1].contains("access_token=vk-tok"));
  assert!(!captured[1].to_ascii_lowercase().contains("authorization:"));
}

#[tokio::test]
async fn github_end_to_end_covers_user_agent_fallbacks_and_transport_limits() {
  let (addr, reqs) = spawn_raw_server(vec![
    // 1. Default UA (whitespace custom UA falls back to "rath") + fallback display_name "GitHub"
    json_response("200 OK", r#"{"access_token":"gh-tok-1"}"#),
    json_response("200 OK", r#"{"id":7}"#),
    // 2. HTTP 200 OAuth error -> InvalidConfig(ClientRejected)
    json_response("200 OK", r#"{"error":"incorrect_client_credentials"}"#),
    // 3. HTTP 400 non-JSON token error -> ProviderRejected (exercises is_client_error fallback)
    json_response("400 Bad Request", "plain error text"),
    // 4. HTTP 400 oversized token error (>64 KiB) -> InvalidProviderResponse
    json_response("400 Bad Request", &"e".repeat(65 * 1024)),
    // 5. HTTP 200 oversized token response (>64 KiB) -> InvalidProviderResponse
    json_response("200 OK", &"t".repeat(65 * 1024)),
    // 6. HTTP 400 truncated token error body -> ProviderUnavailable
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 100\r\nConnection: close\r\n\r\npart".to_vec(),
    // 7. HTTP 200 truncated token body -> ProviderUnavailable
    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\npart".to_vec(),
    // 8. User-info 200 malformed JSON -> InvalidProviderResponse
    json_response("200 OK", r#"{"access_token":"gh-tok-8"}"#),
    json_response("200 OK", "not-json"),
    // 9. User-info 200 truncated body -> ProviderUnavailable
    json_response("200 OK", r#"{"access_token":"gh-tok-9"}"#),
    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\npart".to_vec(),
    // 10. Redirect refusal on token (302) -> ProviderUnavailable without following Location
    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    // 11. Redirect refusal on user-info (302) -> InvalidProviderResponse without following Location
    json_response("200 OK", r#"{"access_token":"gh-tok-11"}"#),
    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
  ])
  .await;

  let auth = Rath::builder()
    .github(
      GithubConfig::new("gh-id", "gh-sec")
        .with_token_url(format!("http://{addr}/token"))
        .with_user_info_url(format!("http://{addr}/user"))
        .with_user_agent("   "),
    )
    .build()
    .expect("github client builds");

  let cb = CallbackCode::Github {
    code: "gh-code".into(),
  };
  let req = ExchangeRequest {
    callback: &cb,
    redirect_uri: "https://app.example/cb/gh",
    state: "st",
    pkce_verifier: "ver",
    nonce: "non",
  };

  let id = auth
    .exchange(req)
    .await
    .expect("minimal github profile falls back to GitHub");
  assert_eq!(id.provider, ProviderKind::Github);
  assert_eq!(id.subject, "7");
  assert_eq!(id.display_name, "GitHub");
  assert_eq!(id.username, None);
  assert_eq!(id.avatar_url, None);

  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::InvalidConfig(ConfigError::ClientRejected))
  );
  assert_eq!(auth.exchange(req).await, Err(RathError::ProviderRejected));
  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::InvalidProviderResponse)
  );
  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::InvalidProviderResponse)
  );
  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::ProviderUnavailable)
  );
  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::ProviderUnavailable)
  );
  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::InvalidProviderResponse)
  );
  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::ProviderUnavailable)
  );
  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::ProviderUnavailable)
  );
  assert_eq!(
    auth.exchange(req).await,
    Err(RathError::InvalidProviderResponse)
  );

  let captured = reqs.lock().expect("reqs lock");
  assert_eq!(captured.len(), 15, "redirects must never be followed");
  assert!(
    captured[1]
      .to_ascii_lowercase()
      .contains("user-agent: rath")
  );
  assert!(
    captured[1]
      .to_ascii_lowercase()
      .contains("authorization: bearer gh-tok-1")
  );
}

#[tokio::test]
async fn unreachable_token_and_user_info_endpoints_return_provider_unavailable() {
  let dead = closed_loopback_addr().await;
  let (live_addr, _) =
    spawn_raw_server(vec![json_response("200 OK", r#"{"access_token":"tok"}"#)]).await;

  let dead_token_auth = Rath::builder()
    .github(
      GithubConfig::new("gh-id", "gh-sec")
        .with_token_url(format!("http://{dead}/token"))
        .with_user_info_url(format!("http://{dead}/user")),
    )
    .build()
    .expect("client builds");

  let cb = CallbackCode::Github {
    code: "code".into(),
  };
  let req = ExchangeRequest {
    callback: &cb,
    redirect_uri: "https://app.example/cb",
    state: "st",
    pkce_verifier: "ver",
    nonce: "non",
  };
  assert_eq!(
    dead_token_auth.exchange(req).await,
    Err(RathError::ProviderUnavailable)
  );

  let dead_userinfo_auth = Rath::builder()
    .github(
      GithubConfig::new("gh-id", "gh-sec")
        .with_token_url(format!("http://{live_addr}/token"))
        .with_user_info_url(format!("http://{dead}/user")),
    )
    .build()
    .expect("client builds");

  assert_eq!(
    dead_userinfo_auth.exchange(req).await,
    Err(RathError::ProviderUnavailable)
  );
}
