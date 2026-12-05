#![no_main]

use std::{collections::HashMap, sync::OnceLock};

use libfuzzer_sys::fuzz_target;
use rath::{
  AuthorizationRequest, AuthorizationStart, GithubConfig, Rath, TelegramConfig, VkIdConfig,
  VkIdService, YandexConfig, pkce_challenge,
};

fn shared_rath() -> &'static Rath {
  static CLIENT: OnceLock<Rath> = OnceLock::new();
  CLIENT.get_or_init(|| {
    Rath::builder()
      .telegram(TelegramConfig::new("tg-client", "tg-secret"))
      .yandex(YandexConfig::new("ya-client", "ya-secret"))
      .vkid(VkIdConfig::new("vk-client"))
      .github(GithubConfig::new("gh-client", "gh-secret"))
      .build()
      .expect("static fuzz Rath client builds")
  })
}

fuzz_target!(|input: &[u8]| {
  let Some((&selector, rest)) = input.split_first() else {
    return;
  };
  let Ok(text) = std::str::from_utf8(rest) else {
    return;
  };

  let mut parts = text.splitn(4, '\0');
  let redirect_uri = parts.next().unwrap_or("");
  let state = parts.next().unwrap_or("");
  let pkce_verifier = parts.next().unwrap_or("");
  let nonce = parts.next().unwrap_or("");

  let start = match selector % 6 {
    0 => AuthorizationStart::Telegram,
    1 => AuthorizationStart::Yandex,
    2 => AuthorizationStart::VkId {
      service: VkIdService::VkId,
    },
    3 => AuthorizationStart::VkId {
      service: VkIdService::OkRu,
    },
    4 => AuthorizationStart::VkId {
      service: VkIdService::MailRu,
    },
    _ => AuthorizationStart::Github,
  };

  let url = shared_rath()
    .authorization_url(AuthorizationRequest {
      start,
      redirect_uri,
      state,
      pkce_verifier,
      nonce,
    })
    .expect("configured provider produces authorization URL");

  let query: HashMap<_, _> = url.query_pairs().collect();
  assert_eq!(query.get("response_type").map(AsRef::as_ref), Some("code"));
  assert_eq!(
    query.get("redirect_uri").map(AsRef::as_ref),
    Some(redirect_uri)
  );
  assert_eq!(query.get("state").map(AsRef::as_ref), Some(state));
  assert_eq!(
    query.get("code_challenge_method").map(AsRef::as_ref),
    Some("S256")
  );
  assert_eq!(
    query.get("code_challenge").map(AsRef::as_ref),
    Some(pkce_challenge(pkce_verifier).as_str())
  );

  match start {
    AuthorizationStart::Telegram => {
      assert_eq!(query.get("nonce").map(AsRef::as_ref), Some(nonce));
    }
    AuthorizationStart::VkId { service } => {
      assert!(!query.contains_key("nonce"));
      assert_eq!(
        query.get("provider").map(AsRef::as_ref),
        Some(service.as_str())
      );
      assert_eq!(
        query.get("prompt").map(AsRef::as_ref),
        service.requires_login_prompt().then_some("login")
      );
    }
    AuthorizationStart::Yandex | AuthorizationStart::Github => {
      assert!(!query.contains_key("nonce"));
    }
  }
});
