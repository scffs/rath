//! End-to-end loopback HTTP contract tests for Yandex ID and GitHub OAuth providers.

#![cfg(any(feature = "yandex", feature = "github"))]

use std::{
  collections::{HashMap, VecDeque},
  fmt::Write as _,
  sync::{Arc, Mutex},
  time::Duration,
};

use tokio::{
  io::{AsyncReadExt as _, AsyncWriteExt as _},
  net::TcpListener,
  task::JoinHandle,
};
use url::{Url, form_urlencoded};

#[derive(Debug, Clone)]
struct CapturedRequest {
  method: String,
  target: String,
  headers: HashMap<String, String>,
  body: String,
}

impl CapturedRequest {
  fn header(&self, name: &str) -> Option<&str> {
    self
      .headers
      .get(&name.to_ascii_lowercase())
      .map(String::as_str)
  }

  fn form_params(&self) -> HashMap<String, String> {
    form_urlencoded::parse(self.body.as_bytes())
      .into_owned()
      .collect()
  }
}

#[derive(Debug, Clone)]
enum MockResponse {
  Plain {
    status: &'static str,
    headers: Vec<(String, String)>,
    body: String,
  },
  Chunked {
    status: &'static str,
    headers: Vec<(String, String)>,
    chunks: Vec<String>,
  },
}

impl MockResponse {
  fn json(body: impl Into<String>) -> Self {
    Self::Plain {
      status: "200 OK",
      headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
      body: body.into(),
    }
  }

  fn status_json(status: &'static str, body: impl Into<String>) -> Self {
    Self::Plain {
      status,
      headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
      body: body.into(),
    }
  }

  #[cfg(feature = "github")]
  fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    match &mut self {
      Self::Plain { headers, .. } | Self::Chunked { headers, .. } => {
        headers.push((name.into(), value.into()));
      }
    }
    self
  }

  fn chunked_json(chunks: Vec<&str>) -> Self {
    Self::Chunked {
      status: "200 OK",
      headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
      chunks: chunks.into_iter().map(str::to_owned).collect(),
    }
  }

  fn into_http_bytes(self) -> Vec<u8> {
    match self {
      Self::Plain {
        status,
        headers,
        body,
      } => {
        let mut out = format!(
          "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
          body.len()
        );
        for (name, value) in headers {
          out.push_str(&name);
          out.push_str(": ");
          out.push_str(&value);
          out.push_str("\r\n");
        }
        out.push_str("\r\n");
        out.push_str(&body);
        out.into_bytes()
      }
      Self::Chunked {
        status,
        headers,
        chunks,
      } => {
        let mut out =
          format!("HTTP/1.1 {status}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n");
        for (name, value) in headers {
          out.push_str(&name);
          out.push_str(": ");
          out.push_str(&value);
          out.push_str("\r\n");
        }
        out.push_str("\r\n");
        for chunk in chunks {
          let _ = write!(out, "{:x}\r\n{chunk}\r\n", chunk.len());
        }
        out.push_str("0\r\n\r\n");
        out.into_bytes()
      }
    }
  }
}

struct MockServer {
  base_url: String,
  requests: Arc<Mutex<Vec<CapturedRequest>>>,
  task: JoinHandle<()>,
}

impl MockServer {
  async fn spawn(responses: Vec<MockResponse>) -> Self {
    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let queue = Arc::new(Mutex::new(VecDeque::from(responses)));
    let captured_ref = Arc::clone(&requests);

    let task = tokio::spawn(async move {
      loop {
        let next_response = {
          let mut guard = queue.lock().expect("queue lock");
          guard.pop_front()
        };
        let Some(response) = next_response else {
          break;
        };

        let Ok((mut stream, _)) = listener.accept().await else {
          break;
        };
        let request = read_http_request(&mut stream).await;
        captured_ref.lock().expect("requests lock").push(request);
        let bytes = response.into_http_bytes();
        let _ = stream.write_all(&bytes).await;
        let _ = stream.shutdown().await;
      }
    });

    Self {
      base_url: format!("http://{addr}"),
      requests,
      task,
    }
  }

  fn url(&self, path: &str) -> String {
    format!("{}{path}", self.base_url)
  }

  async fn finish(self) -> Vec<CapturedRequest> {
    let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    self.requests.lock().expect("requests lock").clone()
  }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> CapturedRequest {
  let mut buffer = Vec::new();
  let mut chunk = [0u8; 4096];
  let header_end = loop {
    let read = stream.read(&mut chunk).await.expect("read request headers");
    assert!(read > 0, "unexpected EOF reading request headers");
    buffer.extend_from_slice(&chunk[..read]);
    if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
      break pos;
    }
  };

  let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
  let mut lines = head.split("\r\n");
  let request_line = lines.next().expect("request line");
  let mut parts = request_line.split_whitespace();
  let method = parts.next().expect("method").to_owned();
  let target = parts.next().expect("target").to_owned();

  let mut headers = HashMap::new();
  let mut content_length = 0usize;
  for line in lines {
    if let Some((name, value)) = line.split_once(':') {
      let lower = name.trim().to_ascii_lowercase();
      let trimmed = value.trim().to_owned();
      if lower == "content-length" {
        content_length = trimmed.parse().unwrap_or(0);
      }
      headers.insert(lower, trimmed);
    }
  }

  let body_start = header_end + 4;
  while buffer.len().saturating_sub(body_start) < content_length {
    let read = stream.read(&mut chunk).await.expect("read request body");
    if read == 0 {
      break;
    }
    buffer.extend_from_slice(&chunk[..read]);
  }
  let body_end = (body_start + content_length).min(buffer.len());
  let body = String::from_utf8_lossy(&buffer[body_start..body_end]).into_owned();

  CapturedRequest {
    method,
    target,
    headers,
    body,
  }
}

fn query_map(url: &Url) -> HashMap<String, String> {
  url.query_pairs().into_owned().collect()
}

#[cfg(feature = "yandex")]
mod yandex_contracts {
  use std::time::Duration;

  use base64::{Engine as _, engine::general_purpose::STANDARD};
  use rath::{
    AuthorizationRequest, AuthorizationStart, CallbackCode, ConfigError, CsrfState,
    ExchangeRequest, OAuthErrorCode, PkcePair, ProviderKind, Rath, RathError, RefreshTokenRequest,
    RevokeTokenRequest, YandexConfig, YandexDomain,
  };
  use secrecy::{ExposeSecret as _, SecretString};

  use super::{MockResponse, MockServer, query_map};

  const REDIRECT_URI: &str = "https://app.example/auth/yandex/callback";
  const YANDEX_FULL_TOKEN_JSON: &str = r#"{
    "access_token": "ya-access-123",
    "token_type": "bearer",
    "expires_in": 31536000,
    "refresh_token": "ya-refresh-456",
    "scope": "login:info login:email login:default_phone"
  }"#;
  const YANDEX_FULL_PROFILE_JSON: &str = r#"{
    "id": "1000034426",
    "login": "ivan",
    "client_id": "ya-client",
    "psuid": "1.AAceCw.example",
    "default_email": "ivan@yandex.ru",
    "emails": ["ivan@yandex.ru"],
    "default_phone": {"id": 12345678, "number": "+79037659418"},
    "display_name": "\u0418\u0432\u0430\u043d",
    "real_name": "Ivan Ivanov",
    "first_name": "Ivan",
    "last_name": "Ivanov",
    "is_avatar_empty": false,
    "default_avatar_id": "31804/BYkogAC6AoB17bN1HKRFAyKiM4-1"
  }"#;

  fn yandex_client_for(server: &MockServer) -> Rath {
    Rath::builder()
      .yandex(
        YandexConfig::new("ya-client", "ya-secret")
          .with_authorization_url(server.url("/authorize"))
          .with_token_url(server.url("/token"))
          .with_user_info_url(server.url("/info"))
          .with_revoke_url(server.url("/revoke_token")),
      )
      .build()
      .expect("build Yandex Rath")
  }

  #[test]
  fn yandex_authorization_url_defaults_and_domain_selection() {
    let default_auth = Rath::builder()
      .yandex(YandexConfig::new("ya-id", "ya-secret"))
      .build()
      .expect("default Yandex build");
    let flow = default_auth
      .start_authorization(&AuthorizationStart::yandex(), REDIRECT_URI)
      .expect("default Yandex URL");
    assert_eq!(
      flow.url.origin().ascii_serialization(),
      "https://oauth.yandex.ru"
    );
    assert_eq!(flow.url.path(), "/authorize");
    let params = query_map(&flow.url);
    assert_eq!(
      params.get("response_type").map(String::as_str),
      Some("code")
    );
    assert_eq!(params.get("client_id").map(String::as_str), Some("ya-id"));
    assert_eq!(
      params.get("redirect_uri").map(String::as_str),
      Some(REDIRECT_URI)
    );
    assert_eq!(
      params.get("state").map(String::as_str),
      Some(flow.state.as_str())
    );
    assert_eq!(
      params.get("code_challenge").map(String::as_str),
      Some(flow.pkce_verifier.challenge().as_str())
    );
    assert_eq!(
      params.get("code_challenge_method").map(String::as_str),
      Some("S256")
    );
    assert!(!params.contains_key("scope"));
    assert!(!params.contains_key("optional_scope"));
    assert!(flow.nonce.is_none());

    let com_auth = Rath::builder()
      .yandex(
        YandexConfig::new("ya-id", "ya-secret")
          .with_domain(YandexDomain::Com)
          .with_scopes([" login:info ", "", "login:email"])
          .with_optional_scopes(["login:avatar", " ", "login:default_phone"]),
      )
      .build()
      .expect("Yandex .com build");
    let custom_start = AuthorizationStart::Yandex {
      force_confirm: true,
      login_hint: Some("  alice@yandex.ru  ".to_owned()),
      device_id: Some("device-123456".to_owned()),
      device_name: Some("  MacBook Pro  ".to_owned()),
    };
    let com_flow = com_auth
      .start_authorization_with(&custom_start, REDIRECT_URI, None, &[("custom", "yes")])
      .expect("Yandex .com URL");
    assert_eq!(
      com_flow.url.origin().ascii_serialization(),
      "https://oauth.yandex.com"
    );
    let com_params = query_map(&com_flow.url);
    assert_eq!(
      com_params.get("scope").map(String::as_str),
      Some("login:info login:email")
    );
    assert_eq!(
      com_params.get("optional_scope").map(String::as_str),
      Some("login:avatar login:default_phone")
    );
    assert_eq!(
      com_params.get("force_confirm").map(String::as_str),
      Some("yes")
    );
    assert_eq!(
      com_params.get("login_hint").map(String::as_str),
      Some("alice@yandex.ru")
    );
    assert_eq!(
      com_params.get("device_id").map(String::as_str),
      Some("device-123456")
    );
    assert_eq!(
      com_params.get("device_name").map(String::as_str),
      Some("MacBook Pro")
    );
    assert_eq!(com_params.get("custom").map(String::as_str), Some("yes"));
  }

  #[test]
  fn yandex_per_request_scopes_can_promote_optional_permissions() {
    let auth = Rath::builder()
      .yandex(
        YandexConfig::new("ya-id", "secret").with_optional_scopes(["login:email", "login:avatar"]),
      )
      .build()
      .expect("client");
    assert_eq!(
      auth
        .start_authorization_with(
          &AuthorizationStart::yandex(),
          REDIRECT_URI,
          Some(&["login:email", "login:avatar"]),
          &[("optional_scope", "login:email")],
        )
        .err(),
      Some(RathError::InvalidFlow)
    );
    for (required, optional) in [
      ("login:info login:email", Some("login:avatar")),
      ("login:email login:avatar", None),
      ("login:emails", Some("login:email login:avatar")),
    ] {
      let flow = auth
        .start_authorization_with(
          &AuthorizationStart::yandex(),
          REDIRECT_URI,
          Some(&[required]),
          &[],
        )
        .expect("scope override");
      let query = query_map(&flow.url);
      assert_eq!(query["scope"], required);
      assert_eq!(query.get("optional_scope").map(String::as_str), optional);
    }
  }

  #[test]
  fn yandex_extra_optional_scope_must_be_disjoint_from_required_scopes() {
    let auth = Rath::builder()
      .yandex(YandexConfig::new("ya-id", "secret"))
      .build()
      .expect("client");
    for (extra, expected) in [
      ("login:avatar login:email", Err(RathError::InvalidFlow)),
      ("login:avatar", Ok("login:avatar".to_owned())),
    ] {
      let result = auth.start_authorization_with(
        &AuthorizationStart::yandex(),
        REDIRECT_URI,
        Some(&["login:email"]),
        &[("optional_scope", extra)],
      );
      assert_eq!(
        result.map(|flow| query_map(&flow.url)["optional_scope"].clone()),
        expected
      );
    }
  }

  #[test]
  fn yandex_authorization_url_scope_overrides_and_device_id_validation() {
    let auth = Rath::builder()
      .yandex(
        YandexConfig::new("ya-id", "ya-secret")
          .with_scopes(["login:info"])
          .with_optional_scopes(["login:avatar"]),
      )
      .build()
      .expect("Yandex build");

    let single = auth
      .start_authorization_with(
        &AuthorizationStart::yandex(),
        REDIRECT_URI,
        Some(&["login:email"]),
        &[],
      )
      .expect("single scope override");
    assert_eq!(
      query_map(&single.url).get("scope").map(String::as_str),
      Some("login:email")
    );

    let multi = auth
      .start_authorization_with(
        &AuthorizationStart::yandex(),
        REDIRECT_URI,
        Some(&["login:info", "login:email"]),
        &[("utm", "app")],
      )
      .expect("multi scope + extra_params");
    let multi_params = query_map(&multi.url);
    assert_eq!(
      multi_params.get("scope").map(String::as_str),
      Some("login:info login:email")
    );
    assert_eq!(multi_params.get("utm").map(String::as_str), Some("app"));

    let empty = auth
      .start_authorization_with(&AuthorizationStart::yandex(), REDIRECT_URI, Some(&[]), &[])
      .expect("empty scope override omits scope");
    assert!(!query_map(&empty.url).contains_key("scope"));

    let blank_auth = Rath::builder()
      .yandex(
        YandexConfig::new("ya-id", "ya-secret")
          .with_scopes(["", "   "])
          .with_optional_scopes(["  "]),
      )
      .build()
      .expect("blank scopes build");
    let blank_start = AuthorizationStart::Yandex {
      force_confirm: false,
      login_hint: Some("   ".to_owned()),
      device_id: None,
      device_name: Some("  ".to_owned()),
    };
    let blank_flow = blank_auth
      .start_authorization_with(&blank_start, REDIRECT_URI, None, &[("k", "v")])
      .expect("blank optionals omitted with caller extras");
    let blank_params = query_map(&blank_flow.url);
    assert!(!blank_params.contains_key("scope"));
    assert!(!blank_params.contains_key("optional_scope"));
    assert!(!blank_params.contains_key("login_hint"));
    assert!(!blank_params.contains_key("device_name"));
    assert_eq!(blank_params.get("k").map(String::as_str), Some("v"));

    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    for bad_device_id in [
      "short".to_owned(),
      "a".repeat(51),
      "      ".to_owned(),
      "dev\nid123".to_owned(),
      "девайс123".to_owned(),
    ] {
      let start = AuthorizationStart::Yandex {
        force_confirm: false,
        login_hint: None,
        device_id: Some(bad_device_id),
        device_name: None,
      };
      assert_eq!(
        auth
          .authorization_url(AuthorizationRequest::new(
            &start,
            REDIRECT_URI,
            &state,
            pkce.challenge(),
          ))
          .err(),
        Some(RathError::InvalidFlow)
      );
    }
  }

  #[tokio::test]
  async fn yandex_confidential_exchange_extracts_full_profile_and_token_set() {
    let server = MockServer::spawn(vec![
      MockResponse::json(YANDEX_FULL_TOKEN_JSON),
      MockResponse::json(YANDEX_FULL_PROFILE_JSON),
    ])
    .await;

    let auth = yandex_client_for(&server);
    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let callback = CallbackCode::Yandex {
      code: "ya-code-1".to_owned(),
    };

    let result = auth
      .exchange(ExchangeRequest::new(
        &callback,
        REDIRECT_URI,
        &state,
        pkce.verifier(),
      ))
      .await
      .expect("Yandex exchange succeeds");

    assert_eq!(result.identity.provider, ProviderKind::Yandex);
    assert_eq!(result.identity.subject, "1000034426");
    assert_eq!(result.identity.provider_numeric_id, None);
    assert_eq!(result.identity.display_name, "Иван");
    assert_eq!(result.identity.username.as_deref(), Some("ivan"));
    assert_eq!(
      result.identity.avatar_url.as_deref(),
      Some("https://avatars.yandex.net/get-yapic/31804/BYkogAC6AoB17bN1HKRFAyKiM4-1/islands-200")
    );
    assert_eq!(result.identity.email.as_deref(), Some("ivan@yandex.ru"));
    assert_eq!(result.identity.email_verified, None);
    assert_eq!(result.identity.phone.as_deref(), Some("+79037659418"));
    assert_eq!(result.identity.phone_verified, None);
    assert_eq!(result.identity.verified, None);

    assert_eq!(result.tokens.access_token.expose_secret(), "ya-access-123");
    assert_eq!(result.tokens.token_type, "bearer");
    assert_eq!(result.tokens.expires_in, Some(Duration::from_hours(8760)));
    assert_eq!(
      result.tokens.refresh_token_expires_in,
      result.tokens.expires_in
    );
    assert_eq!(
      result
        .tokens
        .refresh_token
        .as_ref()
        .map(SecretString::expose_secret),
      Some("ya-refresh-456")
    );
    assert_eq!(
      result.tokens.scopes,
      vec!["login:info", "login:email", "login:default_phone"]
    );

    let captured = server.finish().await;
    assert_eq!(captured.len(), 2);
    assert_eq!(captured[0].method, "POST");
    assert_eq!(captured[0].target, "/token");
    assert_eq!(captured[0].header("accept"), Some("application/json"));
    assert_eq!(captured[0].header("authorization"), None);
    let form = captured[0].form_params();
    assert_eq!(
      form.get("grant_type").map(String::as_str),
      Some("authorization_code")
    );
    assert_eq!(form.get("code").map(String::as_str), Some("ya-code-1"));
    assert_eq!(form.get("client_id").map(String::as_str), Some("ya-client"));
    assert_eq!(
      form.get("client_secret").map(String::as_str),
      Some("ya-secret")
    );
    assert_eq!(
      form.get("redirect_uri").map(String::as_str),
      Some(REDIRECT_URI)
    );
    assert_eq!(
      form.get("code_verifier").map(String::as_str),
      Some(pkce.verifier().as_str())
    );

    assert_eq!(captured[1].method, "GET");
    assert_eq!(captured[1].target, "/info?format=json");
    assert_eq!(
      captured[1].header("authorization"),
      Some("OAuth ya-access-123")
    );
    assert_eq!(captured[1].header("accept"), Some("application/json"));
  }

  #[tokio::test]
  async fn yandex_public_pkce_only_and_basic_auth_modes() {
    let server = MockServer::spawn(vec![
      MockResponse::json(r#"{"access_token": "pub-tok", "token_type": "OAuth"}"#),
      MockResponse::json(r#"{"id": "pub-1", "login": "pubuser"}"#),
      MockResponse::json(r#"{"access_token": "basic-tok"}"#),
      MockResponse::json(r#"{"id": "basic-1", "login": "basicuser"}"#),
    ])
    .await;

    let pub_auth = Rath::builder()
      .yandex(
        YandexConfig::new_public("ya-pub")
          .with_basic_auth(true)
          .with_token_url(server.url("/token"))
          .with_user_info_url(server.url("/info")),
      )
      .build()
      .expect("public Yandex client");
    let basic_auth = Rath::builder()
      .yandex(
        YandexConfig::new("ya-id", "ya-secret")
          .with_basic_auth(true)
          .with_token_url(server.url("/token"))
          .with_user_info_url(server.url("/info")),
      )
      .build()
      .expect("basic-auth Yandex client");

    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let callback = CallbackCode::Yandex {
      code: "code-pub".to_owned(),
    };
    let pub_res = pub_auth
      .exchange(ExchangeRequest::new(
        &callback,
        REDIRECT_URI,
        &state,
        pkce.verifier(),
      ))
      .await
      .expect("public exchange");
    assert_eq!(pub_res.identity.subject, "pub-1");
    assert_eq!(pub_res.tokens.token_type, "OAuth");

    let basic_res = basic_auth
      .exchange(ExchangeRequest::new(
        &callback,
        REDIRECT_URI,
        &state,
        pkce.verifier(),
      ))
      .await
      .expect("basic exchange");
    assert_eq!(basic_res.identity.subject, "basic-1");
    assert_eq!(basic_res.tokens.token_type, "Bearer");

    let captured = server.finish().await;
    assert_eq!(captured[0].header("authorization"), None);
    let pub_form = captured[0].form_params();
    assert_eq!(
      pub_form.get("client_id").map(String::as_str),
      Some("ya-pub")
    );
    assert!(!pub_form.contains_key("client_secret"));

    let expected_basic = format!("Basic {}", STANDARD.encode("ya-id:ya-secret"));
    assert_eq!(
      captured[2].header("authorization"),
      Some(expected_basic.as_str())
    );
    let basic_form = captured[2].form_params();
    assert!(!basic_form.contains_key("client_id"));
    assert!(!basic_form.contains_key("client_secret"));
  }

  #[tokio::test]
  async fn yandex_profile_fallbacks_and_strict_avatar_validation() {
    let cases = [
      (
        r#"{"id":"1000034426","is_avatar_empty":false,"default_avatar_id":"131652443"}"#,
        "Yandex",
        Some("https://avatars.yandex.net/get-yapic/131652443/islands-200"),
      ),
      (r#"{"id":"10","default_avatar_id":""}"#, "Yandex", None),
      (
        r#"{"id":"1","real_name":"Real Name","first_name":"A","last_name":"B","is_avatar_empty":true,"default_avatar_id":"31804/valid-1"}"#,
        "Real Name",
        None,
      ),
      (
        r#"{"id":"2","first_name":"Ada","last_name":"Lovelace","is_avatar_empty":null,"default_avatar_id":"12345/abc_DEF-01"}"#,
        "Ada Lovelace",
        Some("https://avatars.yandex.net/get-yapic/12345/abc_DEF-01/islands-200"),
      ),
      (
        r#"{"id":"3","first_name":"OnlyFirst","default_avatar_id":"0/0-0"}"#,
        "OnlyFirst",
        None,
      ),
      (
        r#"{"id":"4","last_name":"OnlyLast","default_avatar_id":"123//456"}"#,
        "OnlyLast",
        None,
      ),
      (
        r#"{"id":"5","login":"justlogin","default_avatar_id":"abc/def"}"#,
        "justlogin",
        None,
      ),
      (
        r#"{"id":"6","default_avatar_id":"123/456/789","default_phone":null}"#,
        "Yandex",
        None,
      ),
      (
        r#"{"id":"7","default_avatar_id":"no-slash","default_phone":{"number":"  "}}"#,
        "Yandex",
        None,
      ),
      (
        r#"{"id":"8","default_avatar_id":"/leading"}"#,
        "Yandex",
        None,
      ),
      (
        r#"{"id":"9","default_avatar_id":"123/bad?x=1"}"#,
        "Yandex",
        None,
      ),
    ];

    let mut responses = Vec::with_capacity(cases.len() * 2);
    for (profile_json, _, _) in &cases {
      responses.push(MockResponse::json(r#"{"access_token":"tok"}"#));
      responses.push(MockResponse::json(*profile_json));
    }

    let server = MockServer::spawn(responses).await;
    let auth = yandex_client_for(&server);
    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let callback = CallbackCode::Yandex {
      code: "c".to_owned(),
    };

    for (_, expected_name, expected_avatar) in &cases {
      let res = auth
        .exchange(ExchangeRequest::new(
          &callback,
          REDIRECT_URI,
          &state,
          pkce.verifier(),
        ))
        .await
        .expect("profile case");
      assert_eq!(res.identity.display_name, *expected_name);
      assert_eq!(res.identity.avatar_url.as_deref(), *expected_avatar);
      assert_eq!(res.identity.email, None);
      assert_eq!(res.identity.email_verified, None);
      assert_eq!(res.identity.phone, None);
    }

    let _ = server.finish().await;
  }

  #[tokio::test]
  async fn yandex_profile_invalid_payloads_return_typed_errors() {
    let server = MockServer::spawn(vec![
      MockResponse::json(r#"{"access_token":"tok"}"#),
      MockResponse::json(r#"{"id":"   "}"#),
      MockResponse::json(r#"{"access_token":"tok"}"#),
      MockResponse::json(r#"{"error":"invalid_token"}"#),
      MockResponse::json(r#"{"access_token":"tok"}"#),
      MockResponse::json(r#"{"id":"42","error":"invalid_token"}"#),
      MockResponse::json(r#"{"access_token":"tok"}"#),
      MockResponse::json(r#"{"id":"42","default_phone":["+123456789"]}"#),
      MockResponse::json(r#"{"access_token":"tok"}"#),
      MockResponse::json("not-json"),
    ])
    .await;

    let auth = yandex_client_for(&server);
    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let callback = CallbackCode::Yandex {
      code: "c".to_owned(),
    };

    for expected in [
      RathError::InvalidIdentity,
      RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidToken),
        status: Some(200),
      },
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
    ] {
      assert_eq!(
        auth
          .exchange(ExchangeRequest::new(
            &callback,
            REDIRECT_URI,
            &state,
            pkce.verifier(),
          ))
          .await
          .err(),
        Some(expected)
      );
    }

    let _ = server.finish().await;
  }

  #[tokio::test]
  async fn yandex_refresh_token_supports_form_basic_and_public_clients() {
    let server = MockServer::spawn(vec![
      MockResponse::json(
        r#"{"access_token":"new-acc","token_type":"bearer","expires_in":3600,"refresh_token":"new-ref","scope":"login:info"}"#,
      ),
      MockResponse::json(r#"{"access_token":"basic-acc","refresh_token":"","expires_in":300}"#),
      MockResponse::json(r#"{"access_token":"pub-acc"}"#),
    ])
    .await;

    let form_auth = yandex_client_for(&server);
    let basic_auth = Rath::builder()
      .yandex(
        YandexConfig::new("ya-client", "ya-secret")
          .with_basic_auth(true)
          .with_token_url(server.url("/token")),
      )
      .build()
      .expect("basic Yandex build");
    let pub_auth = Rath::builder()
      .yandex(YandexConfig::new_public("ya-pub").with_token_url(server.url("/token")))
      .build()
      .expect("public Yandex build");

    let refresh_tok = SecretString::from("old-ref".to_owned());
    let refreshed = form_auth
      .refresh_token(
        RefreshTokenRequest::new(ProviderKind::Yandex, &refresh_tok)
          .with_scopes(&["login:info", ""]),
      )
      .await
      .expect("form refresh");
    assert_eq!(refreshed.access_token.expose_secret(), "new-acc");
    assert_eq!(refreshed.expires_in, Some(Duration::from_hours(1)));
    assert_eq!(refreshed.refresh_token_expires_in, refreshed.expires_in);
    assert_eq!(
      refreshed
        .refresh_token
        .as_ref()
        .map(SecretString::expose_secret),
      Some("new-ref")
    );
    assert_eq!(refreshed.scopes, vec!["login:info"]);

    let basic_refreshed = basic_auth
      .refresh_token(RefreshTokenRequest::new(ProviderKind::Yandex, &refresh_tok))
      .await
      .expect("basic refresh");
    assert_eq!(basic_refreshed.access_token.expose_secret(), "basic-acc");
    assert!(basic_refreshed.refresh_token.is_none());
    assert_eq!(basic_refreshed.refresh_token_expires_in, None);

    let pub_refreshed = pub_auth
      .refresh_token(RefreshTokenRequest::new(ProviderKind::Yandex, &refresh_tok))
      .await
      .expect("public refresh");
    assert_eq!(pub_refreshed.access_token.expose_secret(), "pub-acc");

    let blank = SecretString::from("  ".to_owned());
    assert_eq!(
      form_auth
        .refresh_token(RefreshTokenRequest::new(ProviderKind::Yandex, &blank))
        .await
        .err(),
      Some(RathError::InvalidFlow)
    );

    let captured = server.finish().await;
    let params = captured[0].form_params();
    assert_eq!(
      params.get("grant_type").map(String::as_str),
      Some("refresh_token")
    );
    assert_eq!(params.get("scope").map(String::as_str), Some("login:info"));
    assert_eq!(
      params.get("client_secret").map(String::as_str),
      Some("ya-secret")
    );
    assert!(captured[1].header("authorization").is_some());
    assert!(!captured[1].form_params().contains_key("client_id"));
    assert!(!captured[2].form_params().contains_key("client_secret"));
  }

  #[tokio::test]
  async fn yandex_revoke_token_handles_success_and_error_payloads() {
    let server = MockServer::spawn(vec![
      MockResponse::json(r#"{"status":"ok"}"#),
      MockResponse::json(r#"{"status":"ok"}"#),
      MockResponse::json(r#"{"status":"error","error":"invalid_token"}"#),
      MockResponse::json(r#"{"status":"ok","error":"invalid_token","error_description":42}"#),
      MockResponse::json(r#"{"status":"failed"}"#),
      MockResponse::json("{}"),
      MockResponse::json(""),
      MockResponse::json("not-json"),
      MockResponse::json(r#"["ok"]"#),
    ])
    .await;

    let form_auth = yandex_client_for(&server);
    let basic_auth = Rath::builder()
      .yandex(
        YandexConfig::new("ya-client", "ya-secret")
          .with_basic_auth(true)
          .with_revoke_url(server.url("/revoke_token")),
      )
      .build()
      .expect("basic Yandex build");
    let pub_auth = Rath::builder()
      .yandex(YandexConfig::new_public("ya-pub").with_revoke_url(server.url("/revoke_token")))
      .build()
      .expect("public Yandex build");

    let access_tok = SecretString::from("acc-to-revoke".to_owned());
    let req = RevokeTokenRequest::new(ProviderKind::Yandex, &access_tok);
    assert_eq!(
      pub_auth.revoke_token(req).await,
      Err(RathError::UnsupportedOperation)
    );
    form_auth.revoke_token(req).await.expect("form revoke");
    basic_auth.revoke_token(req).await.expect("basic revoke");
    assert_eq!(
      form_auth.revoke_token(req).await,
      Err(RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidToken),
        status: Some(200),
      })
    );
    for _ in 0..6 {
      assert_eq!(
        form_auth.revoke_token(req).await,
        Err(RathError::InvalidProviderResponse)
      );
    }
    let blank = SecretString::from(" ".to_owned());
    assert_eq!(
      form_auth
        .revoke_token(RevokeTokenRequest::new(ProviderKind::Yandex, &blank))
        .await
        .err(),
      Some(RathError::InvalidFlow)
    );

    let captured = server.finish().await;
    assert_eq!(captured[0].target, "/revoke_token");
    assert_eq!(
      captured[0]
        .form_params()
        .get("access_token")
        .map(String::as_str),
      Some("acc-to-revoke")
    );
    assert!(captured[1].header("authorization").is_some());
    assert!(!captured[1].form_params().contains_key("client_secret"));
    assert_eq!(
      captured[0]
        .form_params()
        .get("client_secret")
        .map(String::as_str),
      Some("ya-secret")
    );
  }

  #[tokio::test]
  async fn yandex_error_mappings_and_chunked_bodies() {
    let server = MockServer::spawn(vec![
      MockResponse::status_json("400 Bad Request", r#"{"error":"Basic auth required"}"#),
      MockResponse::status_json(
        "400 Bad Request",
        r#"{"error":"Malformed Authorization header"}"#,
      ),
      MockResponse::status_json("400 Bad Request", r#"{"error":"basic_auth_required"}"#),
      MockResponse::status_json("400 Bad Request", r#"{"error":"malformed_authorization"}"#),
      MockResponse::json(r#"{"error":"invalid_scope"}"#),
      MockResponse::status_json("400 Bad Request", r#"{"error":"invalid_grant"}"#),
      MockResponse::json(r#"{"error":"access_denied","error_description":"Nope"}"#),
      MockResponse::status_json("503 Service Unavailable", "x".repeat(70_000)),
      MockResponse::status_json("429 Too Many Requests", "x".repeat(70_000)),
      MockResponse::json(r#"{"access_token":"redeemed"}"#),
      MockResponse::status_json("503 Service Unavailable", "profile offline"),
      MockResponse::status_json("408 Request Timeout", ""),
      MockResponse::json(r#"{"access_token":"redeemed"}"#),
      MockResponse::status_json("408 Request Timeout", ""),
      MockResponse::json(r#"{"access_token":"mixed","error":"invalid_grant"}"#),
      MockResponse::json(r#"{"access_token":"bad\u0007token"}"#),
      MockResponse::json(r#"{"access_token":"tok","token_type":"Basic"}"#),
      MockResponse::json(r#"{"access_token":"tok","refresh_token":"bad\u0007ref"}"#),
      MockResponse::json("invalid-json"),
      MockResponse::chunked_json(vec![r#"{"access_token":"#, r#""chunk-tok"}"#]),
      MockResponse::chunked_json(vec![r#"{"id":"chunk-1","#, r#""login":"chunked"}"#]),
    ])
    .await;

    let shared_client = reqwest::Client::builder()
      .no_proxy()
      .build()
      .expect("shared reqwest client");
    let auth = Rath::builder()
      .http_client(shared_client)
      .yandex(
        YandexConfig::new("ya-client", "ya-secret")
          .with_token_url(server.url("/token"))
          .with_user_info_url(server.url("/info")),
      )
      .build()
      .expect("shared client Yandex build");

    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let blank_cb = CallbackCode::Yandex {
      code: "  ".to_owned(),
    };
    assert_eq!(
      auth
        .exchange(ExchangeRequest::new(
          &blank_cb,
          REDIRECT_URI,
          &state,
          pkce.verifier(),
        ))
        .await
        .err(),
      Some(RathError::InvalidFlow)
    );

    let cb = CallbackCode::Yandex {
      code: "c".to_owned(),
    };
    let request = ExchangeRequest::new(&cb, REDIRECT_URI, &state, pkce.verifier());
    for expected in [
      RathError::InvalidConfig(ConfigError::ClientRejected),
      RathError::InvalidConfig(ConfigError::ClientRejected),
      RathError::InvalidConfig(ConfigError::ClientRejected),
      RathError::InvalidConfig(ConfigError::ClientRejected),
      RathError::InvalidConfig(ConfigError::ClientRejected),
      RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidGrant),
        status: Some(400),
      },
      RathError::UserDenied {
        description: Some("Nope".to_owned()),
      },
      RathError::ProviderUnavailable,
      RathError::ProviderUnavailable,
      RathError::AuthorizationRestartRequired,
      RathError::ProviderUnavailable,
      RathError::AuthorizationRestartRequired,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
    ] {
      assert_eq!(auth.exchange(request).await.err(), Some(expected));
    }

    let chunked = auth
      .exchange(request)
      .await
      .expect("chunked Yandex exchange");
    assert_eq!(chunked.identity.subject, "chunk-1");
    assert_eq!(chunked.identity.username.as_deref(), Some("chunked"));
    assert_eq!(chunked.tokens.access_token.expose_secret(), "chunk-tok");

    let _ = server.finish().await;
  }

  #[test]
  fn yandex_config_validation_and_proxy_support() {
    assert_eq!(
      Rath::builder()
        .yandex(YandexConfig::new("  ", "secret"))
        .build()
        .err(),
      Some(RathError::InvalidConfig(ConfigError::MissingCredentials))
    );
    assert_eq!(
      Rath::builder()
        .yandex(YandexConfig::new("id", "   "))
        .build()
        .err(),
      Some(RathError::InvalidConfig(ConfigError::MissingCredentials))
    );
    assert_eq!(
      Rath::builder()
        .yandex(
          YandexConfig::new("id", "secret")
            .with_user_info_url("https://login.yandex.ru/info?format=xml"),
        )
        .build()
        .err(),
      Some(RathError::InvalidConfig(
        ConfigError::InsecureProviderEndpoint
      ))
    );
    assert!(
      Rath::builder()
        .yandex(YandexConfig::new("id", "secret").with_proxy_url("http://127.0.0.1:8080"))
        .build()
        .is_ok()
    );
    assert_eq!(
      Rath::builder()
        .yandex(YandexConfig::new("id", "secret").with_proxy_url("ftp://127.0.0.1:21"))
        .build()
        .err(),
      Some(RathError::InvalidConfig(ConfigError::InvalidProxyUrl))
    );
  }
}

#[cfg(feature = "github")]
mod github_contracts {
  use std::time::Duration;

  use rath::{
    AuthorizationStart, CallbackCode, ConfigError, CsrfState, ExchangeRequest, ExchangeResult,
    GithubConfig, GithubPrompt, OAuthErrorCode, PkcePair, ProviderKind, Rath, RathError,
    RefreshTokenRequest, RevokeTokenRequest,
  };
  use secrecy::{ExposeSecret as _, SecretString};
  use tokio::{io::AsyncWriteExt as _, net::TcpListener};

  use super::{MockResponse, MockServer, query_map, read_http_request};

  const REDIRECT_URI: &str = "https://app.example/auth/github/callback";
  const GITHUB_FULL_TOKEN_JSON: &str = r#"{
    "access_token": "ghu_access123",
    "token_type": "bearer",
    "expires_in": 28800,
    "refresh_token": "ghr_refresh456",
    "refresh_token_expires_in": 15897600,
    "scope": "read:user,user:email"
  }"#;
  const GITHUB_33_FIELD_USER_JSON: &str = r#"{
    "login": "octocat",
    "id": 583231,
    "node_id": "MDQ6VXNlcjU4MzIzMQ==",
    "avatar_url": "https://avatars.githubusercontent.com/u/583231?v=4",
    "gravatar_id": "",
    "url": "https://api.github.com/users/octocat",
    "html_url": "https://github.com/octocat",
    "followers_url": "https://api.github.com/users/octocat/followers",
    "following_url": "https://api.github.com/users/octocat/following{/other_user}",
    "gists_url": "https://api.github.com/users/octocat/gists{/gist_id}",
    "starred_url": "https://api.github.com/users/octocat/starred{/owner}{/repo}",
    "subscriptions_url": "https://api.github.com/users/octocat/subscriptions",
    "organizations_url": "https://api.github.com/users/octocat/orgs",
    "repos_url": "https://api.github.com/users/octocat/repos",
    "events_url": "https://api.github.com/users/octocat/events{/privacy}",
    "received_events_url": "https://api.github.com/users/octocat/received_events",
    "type": "User",
    "user_view_type": "public",
    "site_admin": false,
    "name": "The \u004f\u0063tocat",
    "company": "@github",
    "blog": "https://github.blog",
    "location": "San Francisco",
    "email": "octocat@github.com",
    "hireable": null,
    "bio": "There once was...",
    "twitter_username": "monatheoctocat",
    "public_repos": 8,
    "public_gists": 8,
    "followers": 1000,
    "following": 9,
    "created_at": "2011-01-25T18:44:36Z",
    "updated_at": "2026-01-01T00:00:00Z"
  }"#;

  fn github_client_for(server: &MockServer) -> Rath {
    Rath::builder()
      .github(
        GithubConfig::new("gh-client", "gh-secret")
          .with_authorization_url(server.url("/login/oauth/authorize"))
          .with_token_url(server.url("/login/oauth/access_token"))
          .with_user_info_url(server.url("/user"))
          .with_user_emails_url(server.url("/user/emails"))
          .with_user_agent("my-app/1.0"),
      )
      .build()
      .expect("build GitHub Rath")
  }

  #[test]
  fn github_authorization_url_defaults_enterprise_and_pkce_toggle() {
    let default_auth = Rath::builder()
      .github(GithubConfig::new("gh-id", "gh-secret"))
      .build()
      .expect("default GitHub build");
    let flow = default_auth
      .start_authorization(&AuthorizationStart::github(), REDIRECT_URI)
      .expect("default GitHub URL");
    assert_eq!(
      flow.url.origin().ascii_serialization(),
      "https://github.com"
    );
    assert_eq!(flow.url.path(), "/login/oauth/authorize");
    let params = query_map(&flow.url);
    assert_eq!(params.get("scope").map(String::as_str), Some("read:user"));
    assert_eq!(
      params.get("code_challenge").map(String::as_str),
      Some(flow.pkce_verifier.challenge().as_str())
    );
    assert_eq!(
      params.get("code_challenge_method").map(String::as_str),
      Some("S256")
    );

    let app_auth = Rath::builder()
      .github(
        GithubConfig::new("gh-app", "gh-secret")
          .without_scopes()
          .with_enterprise_base_url("https://ghe.example/")
          .with_pkce_enabled(false),
      )
      .build()
      .expect("GHES GitHub App build");
    let start = AuthorizationStart::Github {
      allow_signup: Some(false),
      login: Some("  octocat  ".to_owned()),
      prompt: Some(GithubPrompt::SelectAccount),
    };
    let app_flow = app_auth
      .start_authorization_with(&start, REDIRECT_URI, None, &[("extra", "1")])
      .expect("GHES GitHub App URL");
    assert_eq!(
      app_flow.url.origin().ascii_serialization(),
      "https://ghe.example"
    );
    assert_eq!(app_flow.url.path(), "/login/oauth/authorize");
    let app_params = query_map(&app_flow.url);
    assert!(!app_params.contains_key("scope"));
    assert!(!app_params.contains_key("code_challenge"));
    assert!(!app_params.contains_key("code_challenge_method"));
    assert_eq!(
      app_params.get("allow_signup").map(String::as_str),
      Some("false")
    );
    assert_eq!(app_params.get("login").map(String::as_str), Some("octocat"));
    assert_eq!(
      app_params.get("prompt").map(String::as_str),
      Some("select_account")
    );
    assert_eq!(app_params.get("extra").map(String::as_str), Some("1"));
  }

  #[test]
  fn github_email_lookup_requires_permission_on_oauth_app_redirects() {
    let config = GithubConfig::new("gh-id", "gh-secret").with_fetch_primary_email(true);
    let oauth = Rath::builder()
      .github(config.clone())
      .build()
      .expect("OAuth app");
    let start = AuthorizationStart::github();
    for scopes in [None, Some(&[][..]), Some(&["read:user"][..])] {
      assert_eq!(
        oauth
          .start_authorization_with(&start, REDIRECT_URI, scopes, &[])
          .err(),
        Some(RathError::InvalidFlow)
      );
    }
    for scopes in [&["user"][..], &["read:user", "user:email"][..]] {
      let flow = oauth
        .start_authorization_with(&start, REDIRECT_URI, Some(scopes), &[])
        .expect("email access");
      assert_eq!(query_map(&flow.url)["scope"], scopes.join(" "));
    }
    let app = Rath::builder()
      .github(config.without_scopes())
      .build()
      .expect("GitHub app");
    let flow = app
      .start_authorization(&start, REDIRECT_URI)
      .expect("app permissions");
    assert!(!query_map(&flow.url).contains_key("scope"));
  }

  #[test]
  fn github_app_permissions_and_explicit_empty_oauth_scopes_are_distinct() {
    let config = GithubConfig::new("gh-id", "gh-secret").with_fetch_primary_email(true);
    let start = AuthorizationStart::github();
    let oauth = Rath::builder()
      .github(config.clone().with_scopes([" "]))
      .build()
      .expect("client");
    for scopes in [None, Some(&["read:user"][..])] {
      assert_eq!(
        oauth
          .start_authorization_with(&start, REDIRECT_URI, scopes, &[])
          .err(),
        Some(RathError::InvalidFlow)
      );
    }
    for app in [
      config.clone().without_scopes(),
      config.with_scopes(["offline_access"]),
    ] {
      let auth = Rath::builder().github(app).build().expect("app");
      auth
        .start_authorization(&start, REDIRECT_URI)
        .expect("app permissions");
      let flow = auth
        .start_authorization_with(&start, REDIRECT_URI, Some(&["offline_access"]), &[])
        .expect("expiring app tokens");
      assert_eq!(query_map(&flow.url)["scope"], "offline_access");
      auth
        .start_authorization_with(
          &start,
          REDIRECT_URI,
          Some(&["offline_access", "user:email"]),
          &[],
        )
        .expect("an explicit email grant works with either default");
      assert_eq!(
        auth
          .start_authorization_with(&start, REDIRECT_URI, Some(&["read:user"]), &[])
          .err(),
        Some(RathError::InvalidFlow)
      );
    }
  }

  #[test]
  fn github_authorization_url_scope_overrides_and_options() {
    let default_auth = Rath::builder()
      .github(GithubConfig::new("gh-id", "gh-secret"))
      .build()
      .expect("default GitHub build");
    let signup_true = AuthorizationStart::Github {
      allow_signup: Some(true),
      login: Some("   ".to_owned()),
      prompt: None,
    };
    let override_flow = default_auth
      .start_authorization_with(
        &signup_true,
        REDIRECT_URI,
        Some(&["read:user", "user:email"]),
        &[],
      )
      .expect("multi scope override");
    let override_params = query_map(&override_flow.url);
    assert_eq!(
      override_params.get("scope").map(String::as_str),
      Some("read:user user:email")
    );
    assert_eq!(
      override_params.get("allow_signup").map(String::as_str),
      Some("true")
    );
    assert!(!override_params.contains_key("login"));

    let single_flow = default_auth
      .start_authorization_with(
        &AuthorizationStart::github(),
        REDIRECT_URI,
        Some(&["user:email"]),
        &[("k", "v")],
      )
      .expect("single scope + extra_params");
    let single_params = query_map(&single_flow.url);
    assert_eq!(
      single_params.get("scope").map(String::as_str),
      Some("user:email")
    );
    assert_eq!(single_params.get("k").map(String::as_str), Some("v"));

    let empty_flow = default_auth
      .start_authorization_with(&AuthorizationStart::github(), REDIRECT_URI, Some(&[]), &[])
      .expect("empty scope override");
    assert!(!query_map(&empty_flow.url).contains_key("scope"));

    let blank_scopes = Rath::builder()
      .github(GithubConfig::new("gh-id", "gh-secret").with_scopes(["", "  "]))
      .build()
      .expect("blank scopes build");
    let blank_flow = blank_scopes
      .start_authorization(&AuthorizationStart::github(), REDIRECT_URI)
      .expect("blank scopes omitted");
    assert!(!query_map(&blank_flow.url).contains_key("scope"));
  }

  #[tokio::test]
  async fn github_exchange_sends_recommended_headers_and_parses_33_field_user() {
    let server = MockServer::spawn(vec![
      MockResponse::json(GITHUB_FULL_TOKEN_JSON),
      MockResponse::json(GITHUB_33_FIELD_USER_JSON),
    ])
    .await;

    let auth = github_client_for(&server);
    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let callback = CallbackCode::Github {
      code: "gh-code-1".to_owned(),
    };

    let result = auth
      .exchange(ExchangeRequest::new(
        &callback,
        REDIRECT_URI,
        &state,
        pkce.verifier(),
      ))
      .await
      .expect("GitHub exchange succeeds");

    assert_eq!(result.identity.provider, ProviderKind::Github);
    assert_eq!(result.identity.subject, "583231");
    assert_eq!(result.identity.provider_numeric_id, Some(583_231));
    assert_eq!(result.identity.display_name, "The Octocat");
    assert_eq!(result.identity.username.as_deref(), Some("octocat"));
    assert_eq!(
      result.identity.avatar_url.as_deref(),
      Some("https://avatars.githubusercontent.com/u/583231?v=4")
    );
    assert_eq!(result.identity.email.as_deref(), Some("octocat@github.com"));
    assert_eq!(result.identity.email_verified, None);

    assert_eq!(result.tokens.access_token.expose_secret(), "ghu_access123");
    assert_eq!(result.tokens.token_type, "bearer");
    assert_eq!(result.tokens.expires_in, Some(Duration::from_hours(8)));
    assert_eq!(
      result
        .tokens
        .refresh_token
        .as_ref()
        .map(SecretString::expose_secret),
      Some("ghr_refresh456")
    );
    assert_eq!(
      result.tokens.refresh_token_expires_in,
      Some(Duration::from_hours(4416))
    );
    assert_eq!(result.tokens.scopes, vec!["read:user", "user:email"]);

    let captured = server.finish().await;
    assert_eq!(captured[0].method, "POST");
    assert_eq!(captured[0].target, "/login/oauth/access_token");
    assert_eq!(captured[0].header("accept"), Some("application/json"));
    assert_eq!(captured[0].header("user-agent"), Some("my-app/1.0"));
    let form = captured[0].form_params();
    assert_eq!(
      form.get("grant_type").map(String::as_str),
      Some("authorization_code")
    );
    assert_eq!(form.get("code").map(String::as_str), Some("gh-code-1"));
    assert_eq!(form.get("client_id").map(String::as_str), Some("gh-client"));
    assert_eq!(
      form.get("client_secret").map(String::as_str),
      Some("gh-secret")
    );
    assert_eq!(
      form.get("redirect_uri").map(String::as_str),
      Some(REDIRECT_URI)
    );
    assert_eq!(
      form.get("code_verifier").map(String::as_str),
      Some(pkce.verifier().as_str())
    );

    assert_eq!(captured[1].method, "GET");
    assert_eq!(captured[1].target, "/user");
    assert_eq!(
      captured[1].header("authorization"),
      Some("Bearer ghu_access123")
    );
    assert_eq!(captured[1].header("user-agent"), Some("my-app/1.0"));
    assert_eq!(
      captured[1].header("accept"),
      Some("application/vnd.github+json")
    );
    assert_eq!(
      captured[1].header("x-github-api-version"),
      Some("2022-11-28")
    );
  }

  #[tokio::test]
  async fn github_profile_fallbacks_and_invalid_user_payloads() {
    let server = MockServer::spawn(vec![
      MockResponse::json(r#"{"access_token": "gho_fallback"}"#),
      MockResponse::json(r#"{"id": 7, "login": "  onlylogin  ", "name": null, "avatar_url":"https://name@cdn.example/avatar"}"#),
      MockResponse::json(r#"{"access_token": "gho_default"}"#),
      MockResponse::json(r#"{"id": 8,"avatar_url":"no image"}"#),
      MockResponse::json(r#"{"access_token":"partial"}"#),
      MockResponse::status_json("206 Partial Content", r#"{"id":999}"#),
      MockResponse::json(r#"{"access_token": "gho_zero"}"#),
      MockResponse::json(r#"{"id": 0, "login": "zero"}"#),
      MockResponse::json(r#"{"access_token": "gho_err"}"#),
      MockResponse::json(r#"{"error": "invalid_token"}"#),
      MockResponse::json(r#"{"access_token": "gho_bad"}"#),
      MockResponse::json(r#"{"id":42,"error":"invalid_token"}"#),
      MockResponse::json(r#"{"access_token":"tok"}"#),
      MockResponse::json("not-json"),
    ])
    .await;

    let auth = github_client_for(&server);
    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let cb = CallbackCode::Github {
      code: "c".to_owned(),
    };

    let login_fallback = auth
      .exchange(ExchangeRequest::new(
        &cb,
        REDIRECT_URI,
        &state,
        pkce.verifier(),
      ))
      .await
      .expect("login fallback");
    assert_eq!(login_fallback.identity.display_name, "onlylogin");
    assert_eq!(login_fallback.identity.avatar_url, None);
    assert_eq!(login_fallback.tokens.token_type, "Bearer");

    let provider_fallback = auth
      .exchange(ExchangeRequest::new(
        &cb,
        REDIRECT_URI,
        &state,
        pkce.verifier(),
      ))
      .await
      .expect("provider fallback");
    assert_eq!(provider_fallback.identity.display_name, "GitHub");
    assert_eq!(provider_fallback.identity.avatar_url, None);

    for expected in [
      RathError::InvalidProviderResponse,
      RathError::InvalidIdentity,
      RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidToken),
        status: Some(200),
      },
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
    ] {
      assert_eq!(
        auth
          .exchange(ExchangeRequest::new(
            &cb,
            REDIRECT_URI,
            &state,
            pkce.verifier(),
          ))
          .await
          .err(),
        Some(expected)
      );
    }

    let _ = server.finish().await;
  }

  #[tokio::test]
  async fn github_respects_reduced_grants_and_app_permissions() {
    for (config, grant, expected) in [
      (
        GithubConfig::new("id", "secret").with_scopes(["user:email"]),
        "read:user",
        None,
      ),
      (
        GithubConfig::new("id", "secret").with_scopes(["user"]),
        "",
        None,
      ),
      (
        GithubConfig::new("id", "secret").without_scopes(),
        "",
        Some("app@example.com"),
      ),
      (
        GithubConfig::new("id", "secret").with_scopes(["offline_access"]),
        "",
        Some("app@example.com"),
      ),
      (
        GithubConfig::new("id", "secret").with_scopes(["offline_access"]),
        "user:email,read:user",
        Some("app@example.com"),
      ),
      (
        GithubConfig::new("id", "secret").with_scopes(["user:email"]),
        r"read:user\tuser:email",
        Some("app@example.com"),
      ),
      (
        GithubConfig::new("id", "secret").with_scopes(["user"]),
        "user",
        Some("app@example.com"),
      ),
    ] {
      let mut responses = vec![
        MockResponse::json(format!(r#"{{"access_token":"token","scope":"{grant}"}}"#)),
        MockResponse::json(r#"{"id":42,"email":"public@example.com"}"#),
      ];
      if expected.is_some() {
        responses.push(MockResponse::json(
          r#"[{"email":"app@example.com","primary":true,"verified":true}]"#,
        ));
      }
      let server = MockServer::spawn(responses).await;
      let auth = Rath::builder()
        .github(
          config
            .with_fetch_primary_email(true)
            .with_enterprise_base_url(&server.base_url),
        )
        .build()
        .expect("build");
      let callback = CallbackCode::Github { code: "c".into() };
      let result = auth
        .exchange(ExchangeRequest::new(
          &callback,
          REDIRECT_URI,
          &CsrfState::generate(),
          PkcePair::generate().verifier(),
        ))
        .await
        .expect("profile remains available");
      assert_eq!(result.identity.email.as_deref(), expected);
      assert_eq!(result.identity.email_verified, expected.map(|_| true));
      assert_eq!(
        server.finish().await.len(),
        if expected.is_some() { 3 } else { 2 }
      );
    }
  }

  #[tokio::test]
  async fn github_looks_for_a_verified_primary_email_on_subsequent_pages() {
    for link in [
      r#"<https://other.invalid/private?page=2>; rel="next", <https://other.invalid/private?page=3>; rel="last""#,
      "<https://other.invalid/private?page=2>; rel=next",
      r#"<a>; rel="prev", <b,c>; title="more, pages"; REL = "last Next""#,
    ] {
      let server = MockServer::spawn(vec![
        MockResponse::json(GITHUB_FULL_TOKEN_JSON),
        MockResponse::json(GITHUB_33_FIELD_USER_JSON),
        MockResponse::json(format!(
          r#"[{{"email":"secondary@example.com","verified":true}}{}]"#,
          " ".repeat(4096)
        ))
        .with_header("Link", link),
        MockResponse::json(r#"[{"email":"primary@example.com","primary":true,"verified":true}]"#)
          .with_header("Link", NEXT_PAGE),
      ])
      .await;
      let config = GithubConfig::new("id", "secret").with_scopes(["user:email"]);
      let result = exchange_for_email(&server.base_url, config)
        .await
        .expect("second page");
      assert_eq!(
        result.identity.email.as_deref(),
        Some("primary@example.com"),
        "{link}"
      );
      assert_eq!(result.identity.email_verified, Some(true));
      let requests = server.finish().await;
      assert_eq!(
        requests[3].target,
        "/api/v3/user/emails?per_page=100&page=2"
      );
      assert_eq!(
        requests[3].header("authorization"),
        Some("Bearer ghu_access123")
      );
    }
  }

  #[tokio::test]
  async fn github_does_not_follow_next_outside_a_link_relation() {
    for link in [
      r#"<a>; other-rel="next"; rel="last""#,
      r#"<a>; title="more, pages; rel=next"; rel=prev"#,
      "<a>; rel=last; rel=next",
      "<https://other.invalid/path;rel=next;more>; rel=last",
    ] {
      let server = MockServer::spawn(vec![
        MockResponse::json(GITHUB_FULL_TOKEN_JSON),
        MockResponse::json(GITHUB_33_FIELD_USER_JSON),
        MockResponse::json("[]").with_header("Link", link),
      ])
      .await;
      let config = GithubConfig::new("id", "secret").with_scopes(["user:email"]);
      let result = exchange_for_email(&server.base_url, config)
        .await
        .expect("last page");
      assert_eq!(result.identity.email, None);
      assert_eq!(server.finish().await.len(), 3);
    }
  }

  async fn exchange_for_email(
    base_url: &str,
    config: GithubConfig,
  ) -> Result<ExchangeResult, RathError> {
    let auth = Rath::builder()
      .github(
        config
          .with_fetch_primary_email(true)
          .with_enterprise_base_url(base_url),
      )
      .build()
      .expect("GitHub client");
    auth
      .exchange(ExchangeRequest::new(
        &CallbackCode::Github { code: "c".into() },
        REDIRECT_URI,
        &CsrfState::generate(),
        PkcePair::generate().verifier(),
      ))
      .await
  }

  #[tokio::test]
  async fn github_checks_oauth_grants_on_the_profile_before_fetching_email() {
    for (scope, grant) in [
      ("", ""),
      ("offline_access", "read:user"),
      ("user:email", "repo, read:user"),
    ] {
      let server = MockServer::spawn(vec![
        MockResponse::json(format!(r#"{{"access_token":"tok","scope":"{scope}"}}"#)),
        MockResponse::json(r#"{"id":42,"email":"public@example.com"}"#)
          .with_header("X-OAuth-Scopes", grant),
      ])
      .await;
      let config = GithubConfig::new("id", "secret").with_scopes(["offline_access"]);
      let result = exchange_for_email(&server.base_url, config)
        .await
        .expect("profile without an email grant");
      assert_eq!(result.identity.email, None);
      assert_eq!(result.identity.email_verified, None);
      assert_eq!(server.finish().await.len(), 2);
    }
    let server = MockServer::spawn(vec![
      MockResponse::json(r#"{"access_token":"tok"}"#),
      MockResponse::json(r#"{"id":42}"#)
        .with_header("X-OAuth-Scopes", "read:user")
        .with_header("X-OAuth-Scopes", "repo, user:email"),
      MockResponse::json(r#"[{"email":"primary@example.com","primary":true,"verified":true}]"#),
    ])
    .await;
    let config = GithubConfig::new("id", "secret").with_scopes(["user:email"]);
    let result = exchange_for_email(&server.base_url, config)
      .await
      .expect("email grant");
    assert_eq!(
      result.identity.email.as_deref(),
      Some("primary@example.com")
    );
    assert_eq!(server.finish().await.len(), 3);
  }

  #[tokio::test]
  async fn github_app_without_email_permission_keeps_the_profile_but_reports_outages() {
    let denied = MockResponse::status_json("403 Forbidden", "{}");
    let plain_denial = Some(RathError::ProviderRejected {
      code: None,
      status: Some(403),
    });
    for (config_scope, token_scope, header, response, failure) in [
      ("offline_access", "", None, denied.clone(), None),
      (
        "offline_access",
        "",
        Some("user"),
        denied.clone(),
        plain_denial.clone(),
      ),
      (
        "offline_access",
        "user",
        None,
        denied.clone(),
        plain_denial.clone(),
      ),
      (
        "user:email",
        "user:email",
        None,
        denied.clone(),
        plain_denial,
      ),
      (
        "offline_access",
        "",
        None,
        MockResponse::status_json(
          "403 Forbidden",
          r#"{"message":"API rate limit exceeded for user ID 42."}"#,
        ),
        Some(RathError::AuthorizationRestartRequired),
      ),
      (
        "offline_access",
        "",
        None,
        MockResponse::status_json(
          "403 Forbidden",
          r#"{"message":"You have exceeded a secondary rate limit."}"#,
        ),
        Some(RathError::AuthorizationRestartRequired),
      ),
      (
        "offline_access",
        "",
        None,
        denied.with_header("Retry-After", "30"),
        Some(RathError::AuthorizationRestartRequired),
      ),
      (
        "offline_access",
        "",
        None,
        MockResponse::status_json("401 Unauthorized", "{}"),
        Some(RathError::ProviderRejected {
          code: None,
          status: Some(401),
        }),
      ),
    ] {
      let mut profile = MockResponse::json(r#"{"id":42,"email":"public@example.com"}"#);
      if let Some(grant) = header {
        profile = profile.with_header("X-OAuth-Scopes", grant);
      }
      let server = MockServer::spawn(vec![
        MockResponse::json(format!(
          r#"{{"access_token":"token","scope":"{token_scope}"}}"#
        )),
        profile,
        response,
      ])
      .await;
      let config = GithubConfig::new("id", "secret").with_scopes([config_scope]);
      let result = exchange_for_email(&server.base_url, config).await;
      if let Some(error) = failure {
        assert_eq!(result.err(), Some(error));
      } else {
        let user = result.expect("profile remains available").identity;
        assert_eq!(user.subject, "42");
        assert_eq!(user.email, None);
        assert_eq!(user.email_verified, None);
      }
      assert_eq!(server.finish().await.len(), 3);
    }
  }

  const NEXT_PAGE: &str = r#"<https://api.github.com/user/emails?page=2>; rel="next""#;

  #[tokio::test]
  async fn github_app_reports_a_denial_after_the_first_email_page() {
    let server = MockServer::spawn(vec![
      MockResponse::json(r#"{"access_token":"token","scope":""}"#),
      MockResponse::json(GITHUB_33_FIELD_USER_JSON),
      MockResponse::json("[]").with_header("Link", NEXT_PAGE),
      MockResponse::status_json("403 Forbidden", "{}"),
    ])
    .await;
    let config = GithubConfig::new("id", "secret").without_scopes();
    let result = exchange_for_email(&server.base_url, config).await;
    assert_eq!(
      result.err(),
      Some(RathError::ProviderRejected {
        code: None,
        status: Some(403)
      })
    );
    assert_eq!(server.finish().await.len(), 4);
  }

  #[tokio::test]
  async fn github_email_pages_share_a_byte_limit_and_report_late_outages() {
    let page = format!("[{}]", " ".repeat(70_000));
    for (response, expected) in [
      (
        MockResponse::json(&page),
        RathError::InvalidProviderResponse,
      ),
      (
        MockResponse::status_json("403 Forbidden", &page),
        RathError::InvalidProviderResponse,
      ),
      (
        MockResponse::status_json("403 Forbidden", "truncated")
          .with_header("Content-Encoding", "gzip"),
        RathError::AuthorizationRestartRequired,
      ),
      (
        MockResponse::status_json("408 Request Timeout", ""),
        RathError::AuthorizationRestartRequired,
      ),
    ] {
      let server = MockServer::spawn(vec![
        MockResponse::json(GITHUB_FULL_TOKEN_JSON),
        MockResponse::json(GITHUB_33_FIELD_USER_JSON),
        MockResponse::json(&page).with_header("Link", NEXT_PAGE),
        response,
      ])
      .await;
      let config = GithubConfig::new("id", "secret").with_scopes(["user:email"]);
      let result = exchange_for_email(&server.base_url, config).await;
      assert_eq!(result.err(), Some(expected));
      assert_eq!(server.finish().await.len(), 4);
    }
  }

  #[tokio::test]
  async fn github_stops_when_the_smallest_next_email_page_cannot_fit() {
    for remaining in [0, 1, 2] {
      let page = format!("[{}]", " ".repeat(128 * 1024 - remaining - 2));
      let mut responses = vec![
        MockResponse::json(GITHUB_FULL_TOKEN_JSON),
        MockResponse::json(GITHUB_33_FIELD_USER_JSON),
        MockResponse::json(page).with_header("Link", NEXT_PAGE),
      ];
      if remaining == 2 {
        responses.push(MockResponse::json("[]"));
      }
      let server = MockServer::spawn(responses).await;
      let config = GithubConfig::new("id", "secret").with_scopes(["user:email"]);
      let result = exchange_for_email(&server.base_url, config).await;
      if remaining == 2 {
        assert_eq!(result.expect("exactly fits").identity.email, None);
        assert_eq!(server.finish().await.len(), 4);
      } else {
        assert_eq!(result.err(), Some(RathError::InvalidProviderResponse));
        assert_eq!(server.finish().await.len(), 3);
      }
    }
  }

  #[tokio::test]
  async fn github_rejects_positional_arrays_in_identity_responses() {
    for (profile, email_page) in [
      ("[null,42,null,null,null,null]", None),
      (
        GITHUB_33_FIELD_USER_JSON,
        Some(r#"[["address@example.com",true,true]]"#),
      ),
      (
        GITHUB_33_FIELD_USER_JSON,
        Some(r#"[{"email":"primary@example.com","primary":true,"verified":true},[]]"#),
      ),
    ] {
      let mut responses = vec![
        MockResponse::json(GITHUB_FULL_TOKEN_JSON),
        MockResponse::json(profile),
      ];
      if let Some(page) = email_page {
        responses.push(MockResponse::json(page));
      }
      let server = MockServer::spawn(responses).await;
      let config = GithubConfig::new("id", "secret").with_scopes(["user:email"]);
      let result = exchange_for_email(&server.base_url, config).await;
      assert_eq!(result.err(), Some(RathError::InvalidProviderResponse));
      assert_eq!(
        server.finish().await.len(),
        if email_page.is_some() { 3 } else { 2 }
      );
    }
  }

  #[tokio::test]
  async fn github_email_pages_share_one_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("loopback");
    let base_url = format!("http://{}", listener.local_addr().expect("address"));
    let server = tokio::spawn(async move {
      for (delay, response) in [
        (0, MockResponse::json(GITHUB_FULL_TOKEN_JSON)),
        (0, MockResponse::json(GITHUB_33_FIELD_USER_JSON)),
        (8, MockResponse::json("[]").with_header("Link", NEXT_PAGE)),
        (8, MockResponse::json("[]")),
      ] {
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
          .await
          .expect("request")
          .expect("connection");
        read_http_request(&mut socket).await;
        if delay > 0 {
          tokio::time::pause();
          tokio::time::advance(Duration::from_secs(delay)).await;
          tokio::time::resume();
          tokio::task::yield_now().await;
        }
        let _ = socket.write_all(&response.into_http_bytes()).await;
      }
    });
    let config = GithubConfig::new("id", "secret").with_scopes(["user:email"]);
    let result = exchange_for_email(&base_url, config).await;
    server.await.expect("server completes");
    assert_eq!(result.err(), Some(RathError::AuthorizationRestartRequired));
  }

  #[tokio::test]
  async fn github_private_email_resolution_selects_only_primary_and_verified() {
    let server = MockServer::spawn(vec![
      MockResponse::json(r#"{"access_token": "tok-1"}"#),
      MockResponse::json(r#"{"id": 101, "login": "private-user", "email": null}"#),
      MockResponse::json(
        r#"[
          {"email": "secondary@example.com", "primary": false, "verified": true},
          {"email": "unverified@example.com", "primary": true, "verified": false},
          {"email": "   ", "primary": true, "verified": true},
          {"email": "primary@example.com", "primary": true, "verified": true},
          {"email": "later@example.com", "primary": true, "verified": true}
        ]"#,
      ),
      MockResponse::json(r#"{"access_token": "tok-2"}"#),
      MockResponse::json(r#"{"id": 102, "login": "spoof", "email": "unverified@example.com"}"#),
      MockResponse::json(
        r#"[
          {"email": "unverified@example.com", "primary": true, "verified": false},
          {"email": "secondary@example.com", "primary": false, "verified": true}
        ]"#,
      ),
      MockResponse::json(r#"{"access_token": "tok-3"}"#),
      MockResponse::json(r#"{"id": 103, "login": "bad-emails"}"#),
      MockResponse::json("not-json"),
      MockResponse::json(r#"{"access_token": "tok-4"}"#),
      MockResponse::json(r#"{"id": 104, "login": "email-outage"}"#),
      MockResponse::status_json("503 Service Unavailable", "{}"),
    ])
    .await;

    let auth = Rath::builder()
      .github(
        GithubConfig::new("gh-client", "gh-secret")
          .with_scopes(["read:user", "user:email"])
          .with_fetch_primary_email(true)
          .with_token_url(server.url("/login/oauth/access_token"))
          .with_user_info_url(server.url("/user"))
          .with_user_emails_url(server.url("/user/emails"))
          .with_user_agent("email-agent/2.0"),
      )
      .build()
      .expect("build email GitHub client");

    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let cb = CallbackCode::Github {
      code: "c".to_owned(),
    };

    let verified = auth
      .exchange(ExchangeRequest::new(
        &cb,
        REDIRECT_URI,
        &state,
        pkce.verifier(),
      ))
      .await
      .expect("primary verified email");
    assert_eq!(
      verified.identity.email.as_deref(),
      Some("primary@example.com")
    );
    assert_eq!(verified.identity.email_verified, Some(true));

    let unverified = auth
      .exchange(ExchangeRequest::new(
        &cb,
        REDIRECT_URI,
        &state,
        pkce.verifier(),
      ))
      .await
      .expect("unverified primary never trusted");
    assert_eq!(unverified.identity.email, None);
    assert_eq!(unverified.identity.email_verified, None);

    for expected in [
      RathError::InvalidProviderResponse,
      RathError::AuthorizationRestartRequired,
    ] {
      assert_eq!(
        auth
          .exchange(ExchangeRequest::new(
            &cb,
            REDIRECT_URI,
            &state,
            pkce.verifier()
          ))
          .await
          .err(),
        Some(expected)
      );
    }

    let captured = server.finish().await;
    assert_eq!(captured[2].method, "GET");
    assert_eq!(captured[2].target, "/user/emails?per_page=100&page=1");
    assert_eq!(captured[2].header("authorization"), Some("Bearer tok-1"));
    assert_eq!(captured[2].header("user-agent"), Some("email-agent/2.0"));
    assert_eq!(
      captured[2].header("accept"),
      Some("application/vnd.github+json")
    );
    assert_eq!(
      captured[2].header("x-github-api-version"),
      Some("2022-11-28")
    );
  }

  #[tokio::test]
  async fn github_403_rate_limits_and_error_mappings() {
    let server = MockServer::spawn(vec![
      MockResponse::json(r#"{"access_token": "tok"}"#),
      MockResponse::status_json("403 Forbidden", r#"{"message":"API rate limit exceeded"}"#)
        .with_header("x-ratelimit-remaining", "0"),
      MockResponse::json(r#"{"access_token": "tok"}"#),
      MockResponse::status_json("403 Forbidden", "{}").with_header("retry-after", "60"),
      MockResponse::json(r#"{"access_token": "tok"}"#),
      MockResponse::status_json(
        "403 Forbidden",
        r#"{"message":"You have exceeded a secondary rate limit."}"#,
      )
      .with_header("x-ratelimit-remaining", "12"),
      MockResponse::json(r#"{"access_token": "tok"}"#),
      MockResponse::status_json("403 Forbidden", r#"{"message":"Resource not accessible"}"#),
      MockResponse::json(r#"{"access_token": "tok"}"#),
      MockResponse::status_json("401 Unauthorized", r#"{"message":"Bad credentials"}"#)
        .with_header("x-ratelimit-remaining", "0"),
      MockResponse::json(r#"{"error": "application_suspended"}"#),
      MockResponse::json(r#"{"error": "incorrect_client_credentials"}"#),
      MockResponse::json(r#"{"error": "bad_verification_code"}"#),
      MockResponse::json(r#"{"error": "access_denied", "error_description": "Denied"}"#),
      MockResponse::json(r#"{"error": "slow_down"}"#),
      MockResponse::json(r#"{"access_token": "bad\u0007tok"}"#),
      MockResponse::json(r#"{"access_token": "tok", "token_type": "MAC"}"#),
      MockResponse::json(r#"{"access_token": "tok", "refresh_token": "bad\u0007ref"}"#),
      MockResponse::json("not-json"),
      MockResponse::json(r#"{"access_token":"mixed","error":"bad_verification_code"}"#),
    ])
    .await;

    let auth = github_client_for(&server);
    let state = CsrfState::generate();
    let pkce = PkcePair::generate();

    let blank_cb = CallbackCode::Github {
      code: " ".to_owned(),
    };
    assert_eq!(
      auth
        .exchange(ExchangeRequest::new(
          &blank_cb,
          REDIRECT_URI,
          &state,
          pkce.verifier(),
        ))
        .await
        .err(),
      Some(RathError::InvalidFlow)
    );

    let cb = CallbackCode::Github {
      code: "c".to_owned(),
    };
    let expected = [
      RathError::AuthorizationRestartRequired,
      RathError::AuthorizationRestartRequired,
      RathError::AuthorizationRestartRequired,
      RathError::ProviderRejected {
        code: None,
        status: Some(403),
      },
      RathError::ProviderRejected {
        code: None,
        status: Some(401),
      },
      RathError::InvalidConfig(ConfigError::ClientRejected),
      RathError::InvalidConfig(ConfigError::ClientRejected),
      RathError::ProviderRejected {
        code: Some(OAuthErrorCode::BadVerificationCode),
        status: Some(200),
      },
      RathError::UserDenied {
        description: Some("Denied".to_owned()),
      },
      RathError::ProviderUnavailable,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
      RathError::InvalidProviderResponse,
    ];

    for want in expected {
      let got = auth
        .exchange(ExchangeRequest::new(
          &cb,
          REDIRECT_URI,
          &state,
          pkce.verifier(),
        ))
        .await
        .expect_err("expected GitHub error");
      assert_eq!(got, want);
    }

    let _ = server.finish().await;
  }

  #[tokio::test]
  async fn github_refresh_token_rotation_and_revoke_unsupported() {
    let server = MockServer::spawn(vec![
      MockResponse::json(
        r#"{
          "access_token": "ghu_rotated_1",
          "token_type": "bearer",
          "expires_in": 28800,
          "refresh_token": "ghr_rotated_2",
          "refresh_token_expires_in": 15897600,
          "scope": ""
        }"#,
      ),
      MockResponse::json(
        r#"{"access_token": "ghu_no_ref", "refresh_token": "", "refresh_token_expires_in": 600}"#,
      ),
      MockResponse::json(r#"{"error": "bad_refresh_token"}"#),
    ])
    .await;

    let auth = github_client_for(&server);
    let old_refresh = SecretString::from("ghr_old_1".to_owned());

    assert_eq!(
      auth
        .refresh_token(
          RefreshTokenRequest::new(ProviderKind::Github, &old_refresh).with_scopes(&["gist"])
        )
        .await
        .err(),
      Some(RathError::UnsupportedOperation)
    );

    let rotated = auth
      .refresh_token(RefreshTokenRequest::new(ProviderKind::Github, &old_refresh))
      .await
      .expect("GitHub refresh rotation");
    assert_eq!(rotated.access_token.expose_secret(), "ghu_rotated_1");
    assert_eq!(rotated.expires_in, Some(Duration::from_hours(8)));
    assert_eq!(
      rotated
        .refresh_token
        .as_ref()
        .map(SecretString::expose_secret),
      Some("ghr_rotated_2")
    );
    assert_eq!(
      rotated.refresh_token_expires_in,
      Some(Duration::from_hours(4416))
    );
    assert_eq!(rotated.scopes, Vec::<String>::new());

    let no_ref = auth
      .refresh_token(RefreshTokenRequest::new(ProviderKind::Github, &old_refresh))
      .await
      .expect("empty refresh normalized to None");
    assert!(no_ref.refresh_token.is_none());
    assert_eq!(no_ref.refresh_token_expires_in, None);

    assert_eq!(
      auth
        .refresh_token(RefreshTokenRequest::new(ProviderKind::Github, &old_refresh))
        .await
        .err(),
      Some(RathError::ProviderRejected {
        code: Some(OAuthErrorCode::BadRefreshToken),
        status: Some(200),
      })
    );

    let blank = SecretString::from(" ".to_owned());
    assert_eq!(
      auth
        .refresh_token(RefreshTokenRequest::new(ProviderKind::Github, &blank))
        .await
        .err(),
      Some(RathError::InvalidFlow)
    );

    let access_tok = SecretString::from("ghu_access".to_owned());
    assert_eq!(
      auth
        .revoke_token(RevokeTokenRequest::new(ProviderKind::Github, &access_tok))
        .await
        .err(),
      Some(RathError::UnsupportedOperation)
    );

    let captured = server.finish().await;
    assert_eq!(captured[0].method, "POST");
    assert_eq!(captured[0].target, "/login/oauth/access_token");
    assert_eq!(captured[0].header("user-agent"), Some("my-app/1.0"));
    let form = captured[0].form_params();
    assert_eq!(
      form.get("grant_type").map(String::as_str),
      Some("refresh_token")
    );
    assert_eq!(
      form.get("refresh_token").map(String::as_str),
      Some("ghr_old_1")
    );
    assert_eq!(form.get("client_id").map(String::as_str), Some("gh-client"));
    assert_eq!(
      form.get("client_secret").map(String::as_str),
      Some("gh-secret")
    );
  }

  #[tokio::test]
  async fn github_enterprise_pkce_off_user_agent_validation_chunked_and_proxy() {
    let server = MockServer::spawn(vec![
      MockResponse::chunked_json(vec![r#"{"access_token":"#, r#""ghe-tok"}"#]),
      MockResponse::chunked_json(vec![r#"{"id":42,"#, r#""login":"ghe-user"}"#]),
      MockResponse::json(r#"[{"email":"ghe@corp.example","primary":true,"verified":true}]"#),
    ])
    .await;

    let shared_client = reqwest::Client::builder()
      .no_proxy()
      .build()
      .expect("shared reqwest client");
    let auth = Rath::builder()
      .http_client(shared_client)
      .github(
        GithubConfig::new("ghe-id", "ghe-secret")
          .with_enterprise_base_url(&server.base_url)
          .with_pkce_enabled(false)
          .with_fetch_primary_email(true)
          .with_user_agent("   "),
      )
      .build()
      .expect("GHES Rath build");

    let state = CsrfState::generate();
    let pkce = PkcePair::generate();
    let cb = CallbackCode::Github {
      code: "ghe-code".to_owned(),
    };
    let result = auth
      .exchange(ExchangeRequest::new(
        &cb,
        REDIRECT_URI,
        &state,
        pkce.verifier(),
      ))
      .await
      .expect("GHES chunked exchange");

    assert_eq!(result.identity.subject, "42");
    assert_eq!(result.identity.username.as_deref(), Some("ghe-user"));
    assert_eq!(result.identity.email.as_deref(), Some("ghe@corp.example"));
    assert_eq!(result.identity.email_verified, Some(true));

    let captured = server.finish().await;
    assert_eq!(captured.len(), 3);
    assert_eq!(captured[0].target, "/login/oauth/access_token");
    assert_eq!(captured[0].header("user-agent"), Some("rath"));
    assert!(!captured[0].form_params().contains_key("code_verifier"));
    assert_eq!(captured[1].target, "/api/v3/user");
    assert_eq!(
      captured[2].target,
      "/api/v3/user/emails?per_page=100&page=1"
    );

    for bad_ua in ["bad\r\nagent", "агент"] {
      assert_eq!(
        Rath::builder()
          .github(GithubConfig::new("id", "secret").with_user_agent(bad_ua))
          .build()
          .err(),
        Some(RathError::InvalidConfig(ConfigError::InvalidUserAgent))
      );
    }
    assert!(
      Rath::builder()
        .github(GithubConfig::new("id", "secret").with_proxy_url("http://127.0.0.1:8080"))
        .build()
        .is_ok()
    );
    assert_eq!(
      Rath::builder()
        .github(GithubConfig::new("id", "secret").with_proxy_url("ftp://127.0.0.1:21"))
        .build()
        .err(),
      Some(RathError::InvalidConfig(ConfigError::InvalidProxyUrl))
    );
  }
}
