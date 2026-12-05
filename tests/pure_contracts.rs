//! Pure synchronous contract tests for `rath` (Miri-safe, zero C FFI, zero sockets).

use std::{error::Error as _, time::Duration};

use rath::{
  AuthorizationRequest, AuthorizationStart, CallbackCode, CallbackOutcome, ConfigError, CsrfState,
  ExchangeRequest, GithubPrompt, Nonce, OAuthErrorCode, PkceChallenge, PkcePair, PkceVerifier,
  ProviderKind, Rath, RathError, RefreshTokenRequest, RevokeTokenRequest, TelegramSigningAlg,
  TokenSet, UnknownProvider, UnknownVkIdService, VerifiedIdentity, VkIdPrompt, VkIdScheme,
  VkIdService, YandexDomain, parse_callback,
};
use secrecy::SecretString;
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
  assert_eq!(challenge.to_string(), challenge.as_str());
  assert_eq!(verifier.challenge(), challenge);

  let pair = PkcePair::from_verifier(verifier.clone());
  assert_eq!(pair.verifier(), &verifier);
  assert_eq!(pair.challenge(), challenge);
  assert_eq!(pair, pair.clone());

  let debug = format!("{pair:?}");
  assert!(debug.contains("PkcePair"));
  assert!(debug.contains("[REDACTED]"));
  assert!(debug.contains(challenge.as_str()));
  assert!(!debug.contains(verifier.as_str()));

  for bad in [
    String::new(),
    "a".repeat(42),
    "a".repeat(129),
    format!("{}!", "a".repeat(42)),
    format!("{} ", "a".repeat(42)),
  ] {
    assert_eq!(PkceVerifier::new(bad).err(), Some(RathError::InvalidFlow));
  }
  assert!(PkceVerifier::new("a".repeat(128)).is_ok());
}

#[test]
fn generated_protocol_tokens_are_distinct_url_safe_and_redacted() {
  let state_a = CsrfState::generate();
  let state_b = CsrfState::generate();
  assert_eq!(state_a.as_str().len(), 43);
  assert_ne!(state_a, state_b);
  assert!(!format!("{state_a:?}").contains(state_a.as_str()));
  assert_eq!(CsrfState::new("").err(), Some(RathError::InvalidFlow));
  assert_eq!(CsrfState::new("a\nb").err(), Some(RathError::InvalidFlow));

  let nonce_a = Nonce::generate();
  let nonce_b = Nonce::generate();
  assert_eq!(nonce_a.as_str().len(), 43);
  assert_ne!(nonce_a, nonce_b);
  assert!(!format!("{nonce_a:?}").contains(nonce_a.as_str()));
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
fn parse_callback_and_token_set_redact_secrets() {
  let ok = parse_callback(
    ProviderKind::VkId,
    [
      ("code", "vk-code"),
      ("state", "st-1"),
      ("device_id", "dev-1"),
    ],
  )
  .expect("valid callback");
  let (callback, state) = ok.into_result().expect("code outcome");
  assert_eq!(state.as_str(), "st-1");
  let debug = format!("{callback:?}");
  assert!(debug.contains("[REDACTED]"));
  assert!(!debug.contains("vk-code"));
  assert!(!debug.contains("dev-1"));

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
  assert_eq!(OAuthErrorCode::from_wire("slow_down").as_str(), "slow_down");
  assert_eq!(
    OAuthErrorCode::from_wire("vendor_custom").as_str(),
    "vendor_custom"
  );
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
