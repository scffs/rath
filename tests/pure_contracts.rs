//! Pure synchronous contract tests for `rath` (Miri-safe, zero C FFI, zero sockets).

use std::{error::Error as _, time::Duration};

use rath::{
  AuthorizationFlow, AuthorizationRequest, AuthorizationStart, CallbackCode, CallbackOutcome,
  ConfigError, CsrfState, ExchangeRequest, GithubPrompt, Nonce, OAuthErrorCode, PkceChallenge,
  PkcePair, PkceVerifier, ProviderKind, Rath, RathError, RefreshTokenRequest, RevokeTokenRequest,
  TelegramSigningAlg, TokenSet, UnknownProvider, UnknownVkIdService, VerifiedIdentity, VkIdPrompt,
  VkIdScheme, VkIdService, YandexDomain, parse_callback, parse_callback_with_state,
};
use secrecy::{ExposeSecret, SecretString};
use url::Url;

#[test]
fn pkce_challenge_matches_rfc7636_vector_and_validates_verifier_bounds() {
  let verifier =
    PkceVerifier::new("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").expect("RFC 7636 verifier");
  let challenge = PkceChallenge::from_verifier(&verifier);
  assert_eq!(
    challenge.as_str(),
    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  );
  assert_eq!(challenge.as_ref(), challenge.as_str());
  assert_eq!(challenge.to_string(), challenge.as_str());
  assert!(format!("{challenge:?}").contains(challenge.as_str()));
  assert_eq!(verifier.challenge(), challenge);
  assert_eq!(verifier.secret().expose_secret(), verifier.as_str());

  let pair = PkcePair::from_verifier(verifier.clone());
  assert_eq!(pair.verifier(), &verifier);
  assert_eq!(pair.challenge(), challenge);
  assert_eq!(pair, pair.clone());

  let (split_challenge, split_verifier) = pair.clone().into_parts();
  assert_eq!(split_challenge, challenge);
  assert_eq!(split_verifier, verifier);
  assert_eq!(
    split_verifier.into_secret().expose_secret(),
    verifier.as_str()
  );

  let debug = format!("{pair:?}");
  assert!(debug.contains("PkcePair"));
  assert!(debug.contains("[REDACTED]"));
  assert!(debug.contains(challenge.as_str()));
  assert!(!debug.contains(verifier.as_str()));

  let longer = PkceVerifier::new("a".repeat(128)).expect("128-char verifier");
  assert_ne!(verifier, longer);

  for bad in [
    String::new(),
    "a".repeat(42),
    "a".repeat(129),
    format!("{}!", "a".repeat(42)),
    format!("{} ", "a".repeat(42)),
  ] {
    assert_eq!(PkceVerifier::new(bad).err(), Some(RathError::InvalidFlow));
  }
}

#[test]
fn generated_protocol_tokens_are_distinct_url_safe_and_redacted() {
  let state_a = CsrfState::generate();
  let state_b = CsrfState::generate();
  let short_state = CsrfState::new("short").expect("short state");
  assert_eq!(state_a.as_str().len(), 43);
  assert_ne!(state_a, state_b);
  assert_ne!(state_a, short_state);
  assert!(!format!("{state_a:?}").contains(state_a.as_str()));
  assert_eq!(
    short_state.clone().into_secret().expose_secret(),
    short_state.as_str()
  );
  assert_eq!(CsrfState::new("").err(), Some(RathError::InvalidFlow));
  assert_eq!(CsrfState::new("a\nb").err(), Some(RathError::InvalidFlow));

  let nonce_a = Nonce::generate();
  let nonce_b = Nonce::generate();
  let short_nonce = Nonce::new("short-n").expect("short nonce");
  assert_eq!(nonce_a.as_str().len(), 43);
  assert_ne!(nonce_a, nonce_b);
  assert_eq!(Nonce::new(nonce_a.as_str()).expect("stored nonce"), nonce_a);
  assert_ne!(nonce_a, short_nonce);
  assert!(!format!("{nonce_a:?}").contains(nonce_a.as_str()));
  assert_eq!(
    short_nonce.clone().into_secret().expose_secret(),
    short_nonce.as_str()
  );
  assert_eq!(Nonce::new("").err(), Some(RathError::InvalidFlow));

  let pair_a = PkcePair::generate();
  let pair_b = PkcePair::generate();
  assert_eq!(pair_a.verifier().as_str().len(), 43);
  assert_eq!(pair_a.challenge(), pair_a.verifier().challenge());
  assert_ne!(pair_a, pair_b);
  assert!(!format!("{pair_a:?}").contains(pair_a.verifier().as_str()));
}

#[test]
fn provider_kind_and_enums_round_trip_wire_strings() {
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
    assert_eq!(
      serde_json::from_str::<ProviderKind>(&encoded).expect("ProviderKind deserializes"),
      kind
    );
  }

  let err = "google"
    .parse::<ProviderKind>()
    .expect_err("unknown provider fails");
  assert_eq!(err, UnknownProvider);
  assert_ne!(err.to_string(), "");

  assert_eq!(VkIdService::default(), VkIdService::VkId);
  for (wire, svc) in [
    ("vkid", VkIdService::VkId),
    ("ok_ru", VkIdService::OkRu),
    ("mail_ru", VkIdService::MailRu),
  ] {
    assert_eq!(svc.as_str(), wire);
    assert_eq!(svc.to_string(), wire);
    assert_eq!(wire.parse::<VkIdService>(), Ok(svc));
  }
  assert_eq!("bad".parse::<VkIdService>(), Err(UnknownVkIdService));

  assert_eq!(VkIdScheme::Light.as_str(), "light");
  assert_eq!(VkIdScheme::Dark.as_str(), "dark");
  assert_eq!(VkIdPrompt::None.as_str(), "none");
  assert_eq!(VkIdPrompt::Login.as_str(), "login");
  assert_eq!(VkIdPrompt::Consent.as_str(), "consent");
  assert_eq!(YandexDomain::default(), YandexDomain::Ru);
  assert_eq!(YandexDomain::Ru.oauth_origin(), "https://oauth.yandex.ru");
  assert_eq!(YandexDomain::Com.oauth_origin(), "https://oauth.yandex.com");
  assert_eq!(TelegramSigningAlg::Rs256.as_str(), "RS256");
  assert_eq!(TelegramSigningAlg::Es256.as_str(), "ES256");
  assert_eq!(TelegramSigningAlg::EdDsa.as_str(), "EdDSA");
  assert_eq!(GithubPrompt::SelectAccount.as_str(), "select_account");
}

#[test]
fn parse_callback_handles_all_providers_and_denials() {
  for (kind, expected) in [
    (
      ProviderKind::Telegram,
      CallbackCode::Telegram {
        code: "c-tg".into(),
      },
    ),
    (
      ProviderKind::Yandex,
      CallbackCode::Yandex {
        code: "c-ya".into(),
      },
    ),
    (
      ProviderKind::VkId,
      CallbackCode::VkId {
        code: "c-vk".into(),
        device_id: Some("dev-1".into()),
      },
    ),
    (
      ProviderKind::Github,
      CallbackCode::Github {
        code: "c-gh".into(),
      },
    ),
  ] {
    let code_str = match kind {
      ProviderKind::Telegram => "c-tg",
      ProviderKind::Yandex => "c-ya",
      ProviderKind::VkId => "c-vk",
      ProviderKind::Github => "c-gh",
      _ => unreachable!(),
    };
    let parsed = parse_callback(
      kind,
      [
        ("code", code_str),
        ("state", "st-1"),
        ("device_id", "dev-1"),
        ("ignored", "val"),
      ],
    )
    .expect("valid callback");
    let (cb, state) = parsed.into_result().expect("code outcome");
    assert_eq!(cb, expected);
    assert_eq!(cb.kind(), kind);
    assert_eq!(state.as_str(), "st-1");
    let debug = format!("{cb:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(code_str));
    assert!(!debug.contains("dev-1"));
  }

  let denied = parse_callback(
    ProviderKind::Github,
    [
      ("error", "access_denied"),
      ("error_description", "Cancelled"),
    ],
  )
  .expect("denied outcome");
  assert_eq!(
    denied,
    CallbackOutcome::Denied {
      description: Some("Cancelled".into()),
    }
  );
  assert_eq!(
    denied.into_result(),
    Err(RathError::UserDenied {
      description: Some("Cancelled".into()),
    })
  );
}

#[test]
fn callback_checks_state_before_returning_codes_or_errors() {
  let state = CsrfState::new("saved").expect("state");
  let kind = ProviderKind::Github;
  for field in [
    ("code", "one"),
    ("error", ""),
    ("error", "access_denied"),
    ("error", "invalid_scope"),
  ] {
    assert_eq!(
      parse_callback_with_state(kind, [field], &state),
      Err(RathError::InvalidFlow)
    );
    assert_eq!(
      parse_callback_with_state(kind, [field, ("state", "other")], &state),
      Err(RathError::InvalidFlow)
    );
  }
  assert_eq!(
    parse_callback_with_state(kind, [("code", "one"), ("state", "saved")], &state),
    Ok(CallbackCode::Github { code: "one".into() })
  );
  assert_eq!(
    parse_callback_with_state(
      kind,
      [("state", "saved"), ("error", "access_denied")],
      &state
    ),
    Err(RathError::UserDenied { description: None })
  );
  assert_eq!(
    parse_callback_with_state(
      kind,
      [("state", "saved"), ("error", "invalid_scope")],
      &state
    ),
    Err(RathError::ProviderRejected {
      code: Some(OAuthErrorCode::InvalidScope),
      status: None
    })
  );
}

#[test]
fn callback_rejects_ambiguous_responses() {
  let valid = [("state", "first"), ("code", "one")];
  for extra in [
    ("state", "second"),
    ("state", ""),
    ("code", "one"),
    ("error", "access_denied"),
  ] {
    assert_eq!(
      parse_callback(ProviderKind::Github, valid.into_iter().chain([extra])),
      Err(RathError::InvalidFlow),
      "{extra:?}"
    );
  }
  assert_eq!(
    parse_callback(ProviderKind::Github, [("error", " ")]),
    Err(RathError::InvalidFlow)
  );
  assert_eq!(
    parse_callback(
      ProviderKind::Github,
      [("code", ""), ("error", "access_denied")]
    ),
    Err(RathError::InvalidFlow)
  );
  let duplicate_device = valid
    .into_iter()
    .chain([("device_id", "a"), ("device_id", "b")]);
  assert_eq!(
    parse_callback(ProviderKind::VkId, duplicate_device.clone()),
    Err(RathError::InvalidFlow)
  );
  assert!(parse_callback(ProviderKind::Github, duplicate_device).is_ok());
}

#[test]
fn vkid_only_requires_a_valid_device_for_successful_callbacks() {
  let state = CsrfState::new("0123456789abcdef0123456789abcdef").expect("state");
  let params = [("state", state.as_str()), ("code", "c")];
  let too_long = "x".repeat(1025);
  for id in [
    None,
    Some(""),
    Some("   "),
    Some("a\nb"),
    Some(too_long.as_str()),
  ] {
    let query = params
      .into_iter()
      .chain(id.map(|value| ("device_id", value)));
    assert_eq!(
      parse_callback_with_state(ProviderKind::VkId, query, &state),
      Err(RathError::InvalidFlow)
    );
  }
  let longest = "x".repeat(1024);
  let query = params.into_iter().chain([("device_id", longest.as_str())]);
  assert!(parse_callback_with_state(ProviderKind::VkId, query, &state).is_ok());
  assert!(matches!(
    parse_callback_with_state(
      ProviderKind::VkId,
      [("state", state.as_str()), ("error", "access_denied")],
      &state
    ),
    Err(RathError::ProviderRejected {
      code: Some(OAuthErrorCode::AccessDenied),
      status: None
    })
  ));
}

#[test]
fn authorization_flow_token_set_and_identity_redact_secrets() {
  let flow = AuthorizationFlow {
    url: Url::parse("https://oauth.example/authorize?state=super-secret-state-token&nonce=super-secret-nonce-token").expect("url"),
    state: CsrfState::new("super-secret-state-token").expect("state"),
    pkce_verifier: PkceVerifier::generate(),
    nonce: Some(Nonce::new("super-secret-nonce-token").expect("nonce")),
  };
  let flow_dbg = format!("{flow:?}");
  assert!(flow_dbg.contains("AuthorizationFlow"));
  assert!(flow_dbg.contains("https://oauth.example/authorize"));
  assert!(!flow_dbg.contains("super-secret-state-token"));
  assert!(!flow_dbg.contains("super-secret-nonce-token"));
  assert!(!flow_dbg.contains(flow.pkce_verifier.as_str()));

  let tokens = TokenSet {
    access_token: SecretString::from("super-secret-access".to_owned()),
    token_type: "Bearer".into(),
    expires_in: Some(Duration::from_hours(1)),
    refresh_token: Some(SecretString::from("super-secret-refresh".to_owned())),
    refresh_token_expires_in: Some(Duration::from_hours(24)),
    id_token: Some(SecretString::from("super-secret-id".to_owned())),
    scopes: vec!["read:user".into()],
  };
  let rendered = format!("{tokens:?}");
  assert!(rendered.contains("[REDACTED]"));
  assert!(!rendered.contains("super-secret-access"));
  assert!(!rendered.contains("super-secret-refresh"));
  assert!(!rendered.contains("super-secret-id"));

  let identity = VerifiedIdentity {
    provider: ProviderKind::Github,
    subject: "42".into(),
    provider_numeric_id: Some(42),
    display_name: "Octocat".into(),
    username: Some("octocat".into()),
    avatar_url: None,
    email: Some("octo@example.com".into()),
    email_verified: Some(true),
    phone: None,
    phone_verified: None,
    verified: None,
  };
  assert_eq!(identity, identity.clone());
}

#[test]
fn oauth_error_codes_round_trip_every_variant() {
  for wire in [
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
    "access_denied",
    "server_error",
    "temporarily_unavailable",
    "slow_down",
    "invalid_token",
    "invalid_id_token",
    "bad_verification_code",
    "bad_refresh_token",
    "incorrect_client_credentials",
    "redirect_uri_mismatch",
    "unverified_user_email",
    "application_suspended",
    "basic_auth_required",
    "malformed_authorization",
    "Basic auth required",
    "Malformed Authorization header",
    "vendor_custom_error",
  ] {
    let code = OAuthErrorCode::from_wire(wire);
    assert_eq!(code.as_str(), wire);
    assert_eq!(code.to_string(), wire);
  }
}

#[test]
fn requests_errors_and_empty_builder_enforce_contracts() {
  let start = AuthorizationStart::github();
  let state = CsrfState::generate();
  let pkce = PkcePair::generate();
  let nonce = Nonce::generate();
  let auth_req =
    AuthorizationRequest::new(&start, "https://app.example/cb", &state, pkce.challenge())
      .with_nonce(&nonce)
      .with_scopes(&["read:user"])
      .with_extra_params(&[("k", "v")]);
  assert_eq!(auth_req.start.kind(), ProviderKind::Github);

  let callback = CallbackCode::Github {
    code: "secret-code".into(),
  };
  let exchange_req =
    ExchangeRequest::new(&callback, "https://app.example/cb", &state, pkce.verifier())
      .with_nonce(&nonce)
      .with_client_ip("203.0.113.10");
  assert_eq!(exchange_req.callback.kind(), ProviderKind::Github);

  let refresh_tok = SecretString::from("ref-tok".to_owned());
  let refresh_req = RefreshTokenRequest::new(ProviderKind::VkId, &refresh_tok)
    .with_device_id("dev")
    .with_state(&state)
    .with_client_ip("203.0.113.10")
    .with_scopes(&["email"]);
  assert_eq!(refresh_req.provider, ProviderKind::VkId);

  let access_tok = SecretString::from("acc-tok".to_owned());
  let revoke_req = RevokeTokenRequest::new(ProviderKind::Yandex, &access_tok);
  assert_eq!(revoke_req.provider, ProviderKind::Yandex);

  assert_eq!(
    Rath::builder().build().err(),
    Some(RathError::InvalidConfig(ConfigError::NoProviders))
  );
  assert_eq!(
    Rath::from_configs(std::iter::empty()).err(),
    Some(RathError::InvalidConfig(ConfigError::NoProviders))
  );

  let parse_err = Url::parse("not a url").expect_err("invalid url");
  for (cfg_err, has_source) in [
    (ConfigError::NoProviders, false),
    (ConfigError::HttpClientBuildFailed, false),
    (ConfigError::DuplicateProvider, false),
    (ConfigError::ClientRejected, false),
    (ConfigError::MissingCredentials, false),
    (ConfigError::InvalidUrl(parse_err), true),
    (ConfigError::InsecureProviderEndpoint, false),
    (ConfigError::InvalidProxyUrl, false),
    (ConfigError::UnsupportedProxyScheme, false),
    (ConfigError::InvalidUserAgent, false),
    (ConfigError::InvalidAllowedAlgorithms, false),
    (ConfigError::InvalidValue("bad"), false),
  ] {
    assert_ne!(cfg_err.to_string(), "");
    assert_eq!(cfg_err.source().is_some(), has_source);
    let wrapped = RathError::from(cfg_err);
    assert!(!wrapped.is_retryable());
    assert!(wrapped.source().is_some());
  }

  assert!(RathError::ProviderUnavailable.is_retryable());
  assert!(!RathError::AuthorizationRestartRequired.is_retryable());
  assert!(!RathError::ProviderNotFound.is_retryable());
  assert!(!RathError::UnsupportedOperation.is_retryable());
  assert!(!RathError::InvalidFlow.is_retryable());
  assert!(!RathError::InvalidIdentity.is_retryable());
  assert!(!RathError::InvalidProviderResponse.is_retryable());
  assert!(!RathError::UserDenied { description: None }.is_retryable());
  assert!(
    !RathError::ProviderRejected {
      code: Some(OAuthErrorCode::from_wire("slow_down")),
      status: Some(400),
    }
    .is_retryable()
  );
}

#[test]
fn provider_config_builders_populate_all_fields() {
  #[cfg(feature = "telegram")]
  {
    use rath::{ProviderConfig, TelegramConfig};

    let tg = TelegramConfig::new("tg-id", "tg-sec")
      .with_scopes(["openid", "profile", "phone"])
      .with_allowed_algs([TelegramSigningAlg::Rs256, TelegramSigningAlg::EdDsa])
      .with_authorization_url("https://tg.example/auth")
      .with_token_url("https://tg.example/token")
      .with_jwks_url("https://tg.example/jwks")
      .with_proxy_url("http://127.0.0.1:8080");
    assert_eq!(
      tg.authorization_url.as_deref(),
      Some("https://tg.example/auth")
    );
    assert_eq!(
      tg.proxy_url.as_ref().map(ExposeSecret::expose_secret),
      Some("http://127.0.0.1:8080")
    );
    assert!(matches!(
      ProviderConfig::from(tg),
      ProviderConfig::Telegram(_)
    ));
  }

  #[cfg(feature = "vkid")]
  {
    use rath::{ProviderConfig, VkIdConfig};

    let vk = VkIdConfig::new("vk-id")
      .with_service_token("vk-svc")
      .with_scopes(["vkid.personal_info", "email"])
      .with_lang_id(3)
      .with_scheme(VkIdScheme::Dark)
      .with_prompt(VkIdPrompt::Consent)
      .with_authorization_url("https://vk.example/auth")
      .with_token_url("https://vk.example/token")
      .with_user_info_url("https://vk.example/info")
      .with_revoke_url("https://vk.example/revoke")
      .with_logout_url("https://vk.example/logout")
      .with_proxy_url("http://127.0.0.1:8081");
    assert_eq!(
      vk.authorization_url.as_deref(),
      Some("https://vk.example/auth")
    );
    assert_eq!(
      vk.proxy_url.as_ref().map(ExposeSecret::expose_secret),
      Some("http://127.0.0.1:8081")
    );
    assert!(matches!(ProviderConfig::from(vk), ProviderConfig::VkId(_)));
  }

  #[cfg(feature = "yandex")]
  {
    use rath::{ProviderConfig, YandexConfig};

    let ya = YandexConfig::new_public("ya-id")
      .with_domain(YandexDomain::Com)
      .with_scopes(["login:info"])
      .with_optional_scopes(["login:avatar"])
      .with_basic_auth(true)
      .with_authorization_url("https://ya.example/auth")
      .with_token_url("https://ya.example/token")
      .with_user_info_url("https://ya.example/info")
      .with_revoke_url("https://ya.example/revoke")
      .with_proxy_url("http://127.0.0.1:8082");
    assert_eq!(ya.domain, YandexDomain::Com);
    assert!(matches!(
      ProviderConfig::from(ya),
      ProviderConfig::Yandex(_)
    ));
  }

  #[cfg(feature = "github")]
  {
    use rath::{GithubConfig, ProviderConfig};

    let gh = GithubConfig::new("gh-id", "gh-sec")
      .with_enterprise_base_url("https://ghe.example/")
      .without_scopes()
      .with_fetch_primary_email(true)
      .with_pkce_enabled(false)
      .with_user_agent("custom-ua")
      .with_proxy_url("http://127.0.0.1:8083");
    assert_eq!(
      gh.user_emails_url.as_deref(),
      Some("https://ghe.example/api/v3/user/emails")
    );
    assert!(matches!(
      ProviderConfig::from(gh),
      ProviderConfig::Github(_)
    ));
  }
}

#[cfg(feature = "telegram")]
#[test]
fn invalid_proxy_urls_are_rejected_without_touching_network_or_tls() {
  use rath::TelegramConfig;

  for bad_proxy in [
    "",
    "ftp://127.0.0.1:21",
    "not a url",
    "http://127.0.0.1:8080/path",
    "http://127.0.0.1:8080?x=1",
    "http://127.0.0.1:8080#frag",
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

  #[cfg(not(feature = "socks"))]
  assert_eq!(
    Rath::builder()
      .telegram(
        TelegramConfig::new("tg-id", "tg-secret").with_proxy_url("socks5h://127.0.0.1:1080")
      )
      .build()
      .err(),
    Some(RathError::InvalidConfig(
      ConfigError::UnsupportedProxyScheme
    ))
  );
}
