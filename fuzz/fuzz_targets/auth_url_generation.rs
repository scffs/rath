#![no_main]

use std::{collections::HashMap, sync::OnceLock};

use libfuzzer_sys::fuzz_target;
use rath::{
  AuthorizationRequest, AuthorizationStart, CsrfState, GithubConfig, Nonce, PkceVerifier, Rath,
  TelegramConfig, VkIdConfig, VkIdService, YandexConfig,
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
  let state_raw = parts.next().unwrap_or("");
  let verifier_raw = parts.next().unwrap_or("");
  let nonce_raw = parts.next().unwrap_or("");

  let Ok(state) = CsrfState::new(state_raw) else {
    return;
  };
  let Ok(verifier) = PkceVerifier::new(verifier_raw) else {
    return;
  };
  let challenge = verifier.challenge();
  let nonce = Nonce::new(nonce_raw).ok();

  let start = match selector % 6 {
    0 => AuthorizationStart::telegram(),
    1 => AuthorizationStart::yandex(),
    2 => AuthorizationStart::vkid(VkIdService::VkId),
    3 => AuthorizationStart::vkid(VkIdService::OkRu),
    4 => AuthorizationStart::vkid(VkIdService::MailRu),
    _ => AuthorizationStart::github(),
  };

  let result = shared_rath().authorization_url(AuthorizationRequest {
    start: &start,
    redirect_uri,
    state: &state,
    pkce_challenge: challenge,
    nonce: nonce.as_ref(),
    scopes: None,
    extra_params: &[],
  });

  if let Ok(url) = result {
    let query: HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(query.get("response_type").map(AsRef::as_ref), Some("code"));
    assert_eq!(
      query.get("redirect_uri").map(AsRef::as_ref),
      Some(redirect_uri)
    );
    assert_eq!(query.get("state").map(AsRef::as_ref), Some(state.as_str()));
    assert_eq!(
      query.get("code_challenge_method").map(AsRef::as_ref),
      Some("S256")
    );
    assert_eq!(
      query.get("code_challenge").map(AsRef::as_ref),
      Some(challenge.as_str())
    );
  }
});
