//! Pure synchronous contract tests for `rath` (Miri-safe, zero C FFI, zero sockets).

use std::{error::Error as _, time::Duration};

use rath::{
  AuthorizationRequest, AuthorizationStart, CallbackCode, ConfigError, ExchangeRequest,
  GithubConfig, JwksFetch, JwksFetchError, PkcePair, ProviderConfig, ProviderKind, Rath, RathError,
  TelegramConfig, UnknownProvider, UnknownVkIdService, VerifiedIdentity, VkIdConfig, VkIdService,
  YandexConfig, pkce_challenge, random_token,
};
use secrecy::ExposeSecret;
use url::Url;

#[test]
fn pkce_challenge_matches_rfc7636_vector_and_edge_inputs() {
  assert_eq!(
    pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  );

  for verifier in ["", "short", "unicode-ключ-🔐", &"a".repeat(256)] {
    let challenge = pkce_challenge(verifier);
    assert_eq!(challenge.len(), 43);
    assert!(
      challenge
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
      "challenge must be URL-safe base64 without padding: {challenge}"
    );
    assert_eq!(challenge, pkce_challenge(verifier));

    let pair = PkcePair::from_verifier(verifier);
    assert_eq!(pair.verifier(), verifier);
    assert_eq!(pair.challenge(), challenge);
    assert_eq!(pair, pair.clone());

    let debug = format!("{pair:?}");
    assert!(debug.contains("PkcePair"));
    assert!(debug.contains("[REDACTED]"));
    assert!(debug.contains(&challenge));
    if !verifier.is_empty() && verifier.len() > 8 {
      assert!(!debug.contains(verifier));
    }
  }
}

#[test]
fn random_token_and_pkce_generate_produce_distinct_url_safe_values() {
  let first = random_token();
  let second = random_token();
  assert_eq!(first.len(), 43);
  assert_eq!(second.len(), 43);
  assert_ne!(first, second);
  for token in [&first, &second] {
    assert!(
      token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
  }

  let pair_a = PkcePair::generate();
  let pair_b = PkcePair::generate();
  assert_eq!(pair_a.verifier().len(), 43);
  assert_eq!(pair_a.challenge(), pkce_challenge(pair_a.verifier()));
  assert_ne!(pair_a, pair_b);
  assert!(!format!("{pair_a:?}").contains(pair_a.verifier()));
}

#[test]
fn provider_kind_parsing_display_ordering_and_serde_round_trip() {
  assert_eq!(
    ProviderKind::ALL,
    [
      ProviderKind::Telegram,
      ProviderKind::Yandex,
      ProviderKind::VkId,
      ProviderKind::Github,
    ]
  );

  for (wire, kind) in [
    ("telegram", ProviderKind::Telegram),
    ("yandex", ProviderKind::Yandex),
    ("vkid", ProviderKind::VkId),
    ("github", ProviderKind::Github),
  ] {
    assert_eq!(kind.as_str(), wire);
    assert_eq!(kind.to_string(), wire);
    assert_eq!(wire.parse::<ProviderKind>(), Ok(kind));

    let encoded = serde_json::to_string(&kind).expect("ProviderKind serializes");
    assert_eq!(encoded, format!("\"{wire}\""));
    let decoded: ProviderKind = serde_json::from_str(&encoded).expect("ProviderKind deserializes");
    assert_eq!(decoded, kind);
  }

  for invalid in ["", " ", "Telegram", "GITHUB", "vk", "google", "yandex "] {
    let err = invalid
      .parse::<ProviderKind>()
      .expect_err("unknown provider must fail");
    assert_eq!(err, UnknownProvider);
    assert_ne!(err.to_string(), "");
    assert!(err.source().is_none());
  }

  assert!(serde_json::from_str::<ProviderKind>("\"unknown\"").is_err());
}

#[test]
fn vkid_service_parsing_display_default_and_prompt_rules() {
  assert_eq!(VkIdService::default(), VkIdService::VkId);

  for (wire, service, requires_prompt) in [
    ("vkid", VkIdService::VkId, false),
    ("ok_ru", VkIdService::OkRu, true),
    ("mail_ru", VkIdService::MailRu, true),
  ] {
    assert_eq!(service.as_str(), wire);
    assert_eq!(service.to_string(), wire);
    assert_eq!(wire.parse::<VkIdService>(), Ok(service));
    assert_eq!(service.requires_login_prompt(), requires_prompt);
  }

  for invalid in ["", "VKID", "ok", "mail", "ok.ru", "mail.ru"] {
    let err = invalid
      .parse::<VkIdService>()
      .expect_err("unknown VK ID service must fail");
    assert_eq!(err, UnknownVkIdService);
    assert_ne!(err.to_string(), "");
    assert!(err.source().is_none());
  }
}

#[test]
fn authorization_start_and_request_report_kind_and_copy() {
  for (start, kind) in [
    (AuthorizationStart::Telegram, ProviderKind::Telegram),
    (AuthorizationStart::Yandex, ProviderKind::Yandex),
    (
      AuthorizationStart::VkId {
        service: VkIdService::VkId,
      },
      ProviderKind::VkId,
    ),
    (
      AuthorizationStart::VkId {
        service: VkIdService::OkRu,
      },
      ProviderKind::VkId,
    ),
    (
      AuthorizationStart::VkId {
        service: VkIdService::MailRu,
      },
      ProviderKind::VkId,
    ),
    (AuthorizationStart::Github, ProviderKind::Github),
  ] {
    assert_eq!(start.kind(), kind);
    let request = AuthorizationRequest {
      start,
      redirect_uri: "https://app.example/cb",
      state: "csrf-state",
      pkce_verifier: "secret-verifier",
      nonce: "oidc-nonce",
    };
    let copied = request;
    assert_eq!(copied.start, start);
    assert_eq!(copied.redirect_uri, "https://app.example/cb");
  }
}

#[test]
fn callback_code_and_exchange_request_enforce_kind_and_redact_secrets() {
  let callbacks = [
    (
      CallbackCode::Telegram {
        code: "tg-super-secret-code".into(),
      },
      ProviderKind::Telegram,
      "Telegram",
      "tg-super-secret-code",
      None,
    ),
    (
      CallbackCode::Yandex {
        code: "ya-super-secret-code".into(),
      },
      ProviderKind::Yandex,
      "Yandex",
      "ya-super-secret-code",
      None,
    ),
    (
      CallbackCode::VkId {
        code: "vk-super-secret-code".into(),
        device_id: Some("vk-super-secret-device".into()),
      },
      ProviderKind::VkId,
      "VkId",
      "vk-super-secret-code",
      Some("vk-super-secret-device"),
    ),
    (
      CallbackCode::VkId {
        code: "vk-no-device-secret".into(),
        device_id: None,
      },
      ProviderKind::VkId,
      "VkId",
      "vk-no-device-secret",
      None,
    ),
    (
      CallbackCode::Github {
        code: "gh-super-secret-code".into(),
      },
      ProviderKind::Github,
      "Github",
      "gh-super-secret-code",
      None,
    ),
  ];

  for (callback, expected_kind, label, secret_code, secret_device) in callbacks {
    assert_eq!(callback.kind(), expected_kind);
    assert_eq!(callback, callback.clone());

    let debug = format!("{callback:?}");
    assert!(debug.contains("CallbackCode"));
    assert!(debug.contains(label));
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(secret_code));
    if let Some(device) = secret_device {
      assert!(!debug.contains(device));
    }

    let exchange = ExchangeRequest {
      callback: &callback,
      redirect_uri: "https://app.example/cb",
      state: "csrf-state",
      pkce_verifier: "secret-verifier",
      nonce: "oidc-nonce",
    };
    let copied = exchange;
    assert_eq!(copied.callback.kind(), expected_kind);
  }
}

#[test]
fn verified_identity_preserves_fields_equality_and_debug() {
  let identity = VerifiedIdentity {
    provider: ProviderKind::Telegram,
    subject: "12345".into(),
    display_name: "Alice".into(),
    avatar_url: Some("https://cdn.example/a.png".into()),
    username: Some("alice".into()),
  };
  let cloned = identity.clone();
  assert_eq!(identity, cloned);
  let debug = format!("{identity:?}");
  assert!(debug.contains("Telegram"));
  assert!(debug.contains("12345"));
  assert!(debug.contains("Alice"));
}

#[test]
fn provider_configs_support_fluent_builders_cloning_and_conversions() {
  let tg = TelegramConfig::new("tg-id", "tg-secret")
    .with_authorization_url("https://tg.example/auth")
    .with_token_url("https://tg.example/token")
    .with_jwks_url("https://tg.example/jwks")
    .with_proxy_url("socks5h://user:pass@proxy.example:1080");
  assert_eq!(tg.client_id, "tg-id");
  assert_eq!(tg.client_secret.expose_secret(), "tg-secret");
  assert_eq!(
    tg.authorization_url.as_deref(),
    Some("https://tg.example/auth")
  );
  assert_eq!(tg.token_url.as_deref(), Some("https://tg.example/token"));
  assert_eq!(tg.jwks_url.as_deref(), Some("https://tg.example/jwks"));
  assert_eq!(
    tg.proxy_url.as_ref().map(ExposeSecret::expose_secret),
    Some("socks5h://user:pass@proxy.example:1080")
  );
  assert!(tg.jwks_fetcher.is_none());
  assert!(matches!(
    ProviderConfig::from(tg.clone()),
    ProviderConfig::Telegram(_)
  ));

  let ya = YandexConfig::new("ya-id", "ya-secret")
    .with_authorization_url("https://ya.example/auth")
    .with_token_url("https://ya.example/token")
    .with_user_info_url("https://ya.example/info");
  assert_eq!(ya.client_id, "ya-id");
  assert_eq!(ya.client_secret.expose_secret(), "ya-secret");
  assert_eq!(
    ya.authorization_url.as_deref(),
    Some("https://ya.example/auth")
  );
  assert_eq!(ya.token_url.as_deref(), Some("https://ya.example/token"));
  assert_eq!(ya.user_info_url.as_deref(), Some("https://ya.example/info"));
  assert!(matches!(
    ProviderConfig::from(ya.clone()),
    ProviderConfig::Yandex(_)
  ));

  let vk = VkIdConfig::new("vk-id")
    .with_authorization_url("https://vk.example/auth")
    .with_token_url("https://vk.example/token")
    .with_user_info_url("https://vk.example/info");
  assert_eq!(vk.client_id, "vk-id");
  assert_eq!(
    vk.authorization_url.as_deref(),
    Some("https://vk.example/auth")
  );
  assert_eq!(vk.token_url.as_deref(), Some("https://vk.example/token"));
  assert_eq!(vk.user_info_url.as_deref(), Some("https://vk.example/info"));
  assert!(matches!(
    ProviderConfig::from(vk.clone()),
    ProviderConfig::VkId(_)
  ));

  let gh = GithubConfig::new("gh-id", "gh-secret")
    .with_authorization_url("https://gh.example/auth")
    .with_token_url("https://gh.example/token")
    .with_user_info_url("https://gh.example/info")
    .with_user_agent("custom-ua");
  assert_eq!(gh.client_id, "gh-id");
  assert_eq!(gh.client_secret.expose_secret(), "gh-secret");
  assert_eq!(
    gh.authorization_url.as_deref(),
    Some("https://gh.example/auth")
  );
  assert_eq!(gh.token_url.as_deref(), Some("https://gh.example/token"));
  assert_eq!(gh.user_info_url.as_deref(), Some("https://gh.example/info"));
  assert_eq!(gh.user_agent.as_deref(), Some("custom-ua"));
  assert!(matches!(
    ProviderConfig::from(gh.clone()),
    ProviderConfig::Github(_)
  ));

  let boxed: Vec<ProviderConfig> = vec![tg.into(), ya.into(), vk.into(), gh.into()];
  assert_eq!(boxed.clone().len(), 4);
}

#[test]
fn empty_builder_and_from_configs_return_no_providers() {
  assert_eq!(
    Rath::builder().build().err(),
    Some(RathError::InvalidConfig(ConfigError::NoProviders))
  );
  assert_eq!(
    Rath::from_configs(std::iter::empty()).err(),
    Some(RathError::InvalidConfig(ConfigError::NoProviders))
  );
}

#[test]
fn invalid_proxy_urls_are_rejected_without_touching_network_or_tls() {
  for bad_proxy in [
    "",
    "   ",
    "ftp://127.0.0.1:21",
    "not a url",
    "http://CHANGEME:8080",
    "http://CHANGEME:secret@127.0.0.1:8080",
    "http://user:CHANGEME_PASS@127.0.0.1:8080",
    "http://127.0.0.1:8080/path",
    "http://127.0.0.1:8080?x=1",
    "http://127.0.0.1:8080#frag",
    "mailto:user@example.com",
  ] {
    assert_eq!(
      Rath::builder()
        .telegram(TelegramConfig::new("tg-id", "tg-secret").with_proxy_url(bad_proxy))
        .build()
        .err(),
      Some(RathError::InvalidConfig(ConfigError::InvalidProxyUrl)),
      "{bad_proxy}"
    );
  }
}

#[test]
fn error_variants_format_preserve_sources_and_convert() {
  let parse_err = Url::parse("not a valid url").expect_err("invalid url");
  let config_errors = [
    (ConfigError::NoProviders, false),
    (ConfigError::HttpClientBuildFailed, false),
    (ConfigError::DuplicateProvider, false),
    (ConfigError::ClientRejected, false),
    (ConfigError::MissingCredentials, false),
    (ConfigError::InvalidUrl(parse_err), true),
    (ConfigError::InsecureProviderEndpoint, false),
    (ConfigError::InvalidProxyUrl, false),
  ];

  for (cfg_err, has_source) in config_errors {
    assert_ne!(cfg_err.to_string(), "");
    assert_eq!(cfg_err.source().is_some(), has_source);
    assert_eq!(cfg_err, cfg_err.clone());

    let rath_err = RathError::from(cfg_err.clone());
    assert_eq!(rath_err, RathError::InvalidConfig(cfg_err));
    assert_ne!(rath_err.to_string(), "");
    assert!(rath_err.source().is_some());
  }

  for rath_err in [
    RathError::ProviderNotFound,
    RathError::InvalidFlow,
    RathError::InvalidIdentity,
    RathError::ProviderRejected,
    RathError::ProviderUnavailable,
    RathError::InvalidProviderResponse,
  ] {
    assert_ne!(rath_err.to_string(), "");
    assert!(rath_err.source().is_none());
    assert_eq!(rath_err, rath_err.clone());
  }
}

#[test]
fn jwks_fetch_and_error_types_expose_clean_value_semantics() {
  assert_eq!(JwksFetchError::Unavailable, JwksFetchError::Unavailable);
  assert_ne!(JwksFetchError::Unavailable, JwksFetchError::InvalidResponse);
  assert!(format!("{:?}", JwksFetchError::InvalidResponse).contains("InvalidResponse"));

  let modified = JwksFetch::Modified {
    encoded: br#"{"keys":[]}"#.to_vec(),
    max_age: Some(Duration::from_secs(60)),
    etag: Some("\"v1\"".into()),
  };
  assert!(format!("{modified:?}").contains("Modified"));

  let not_modified = JwksFetch::NotModified {
    max_age: None,
    etag: Some("\"v2\"".into()),
  };
  assert!(format!("{not_modified:?}").contains("NotModified"));
}
