#![no_main]

use libfuzzer_sys::fuzz_target;
use rath::{
  GithubConfig, ProviderConfig, Rath, TelegramConfig, VkIdConfig, VkIdPrompt, VkIdScheme,
  YandexConfig, YandexDomain,
};

fuzz_target!(|input: &[u8]| {
  let Some((&selector, rest)) = input.split_first() else {
    return;
  };
  let Ok(text) = std::str::from_utf8(rest) else {
    return;
  };

  let mut parts = text.splitn(6, '\0');
  let client_id = parts.next().unwrap_or("");
  let raw_secret = parts.next().unwrap_or("");
  let auth_url = parts.next().unwrap_or("");
  let token_url = parts.next().unwrap_or("");
  let extra_url = parts.next().unwrap_or("");
  let proxy_or_ua = parts.next().unwrap_or("");

  let secret_sentinel = format!("rath-fuzz-secret-{raw_secret}");
  let secret_value = if selector & 0x40 != 0 {
    raw_secret.to_owned()
  } else {
    secret_sentinel.clone()
  };

  let config = match selector % 4 {
    0 => {
      let mut cfg = TelegramConfig::new(client_id, secret_value.clone());
      if !auth_url.is_empty() {
        cfg = cfg.with_authorization_url(auth_url);
      }
      if !token_url.is_empty() {
        cfg = cfg.with_token_url(token_url);
      }
      if !extra_url.is_empty() {
        cfg = cfg.with_jwks_url(extra_url);
      }
      if !proxy_or_ua.is_empty() {
        cfg = cfg.with_proxy_url(proxy_or_ua);
      }
      ProviderConfig::Telegram(cfg)
    }
    1 => {
      let mut cfg = if selector & 0x20 != 0 {
        YandexConfig::new_public(client_id)
      } else {
        YandexConfig::new(client_id, secret_value.clone())
      };
      if selector & 0x10 != 0 {
        cfg = cfg.with_domain(YandexDomain::Com).with_basic_auth(true);
      }
      if !auth_url.is_empty() {
        cfg = cfg.with_authorization_url(auth_url);
      }
      if !token_url.is_empty() {
        cfg = cfg.with_token_url(token_url);
      }
      if !extra_url.is_empty() {
        cfg = cfg.with_user_info_url(extra_url);
      }
      if !proxy_or_ua.is_empty() {
        cfg = cfg.with_proxy_url(proxy_or_ua);
      }
      ProviderConfig::Yandex(cfg)
    }
    2 => {
      let mut cfg = VkIdConfig::new(client_id)
        .with_scheme(VkIdScheme::Dark)
        .with_prompt(VkIdPrompt::Login);
      if !auth_url.is_empty() {
        cfg = cfg.with_authorization_url(auth_url);
      }
      if !token_url.is_empty() {
        cfg = cfg.with_token_url(token_url);
      }
      if !extra_url.is_empty() {
        cfg = cfg.with_user_info_url(extra_url);
      }
      if !proxy_or_ua.is_empty() {
        cfg = cfg.with_proxy_url(proxy_or_ua);
      }
      ProviderConfig::VkId(cfg)
    }
    _ => {
      let mut cfg = GithubConfig::new(client_id, secret_value.clone());
      if !auth_url.is_empty() {
        cfg = cfg.with_authorization_url(auth_url);
      }
      if !token_url.is_empty() {
        cfg = cfg.with_token_url(token_url);
      }
      if !extra_url.is_empty() {
        cfg = cfg.with_user_info_url(extra_url);
      }
      if !proxy_or_ua.is_empty() {
        cfg = cfg.with_user_agent(proxy_or_ua);
      }
      ProviderConfig::Github(cfg)
    }
  };

  if let Ok(client) = Rath::from_configs([config]) {
    let debug = format!("{client:?}");
    assert!(debug.contains("Rath"));
    assert!(!debug.contains(&secret_sentinel));
    assert_eq!(client.enabled_providers().len(), 1);
  }
});
