//! Provider identifiers, authorization requests, callbacks, and verified identities.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Supported external OAuth / OIDC identity providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
  /// Telegram Login (OIDC + RS256 ID token).
  Telegram,
  /// Yandex ID OAuth 2.0.
  Yandex,
  /// VK ID PKCE OAuth 2.1 (also covers OK.ru and Mail.ru sub-providers).
  VkId,
  /// GitHub OAuth 2.0.
  Github,
}

impl ProviderKind {
  /// Canonical lowercase wire identifier for this provider (`"telegram"`, `"yandex"`, `"vkid"`, `"github"`).
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Telegram => "telegram",
      Self::Yandex => "yandex",
      Self::VkId => "vkid",
      Self::Github => "github",
    }
  }

  /// Canonical ordering of all supported providers.
  pub const ALL: [Self; 4] = [Self::Telegram, Self::Yandex, Self::VkId, Self::Github];
}

impl fmt::Display for ProviderKind {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(self.as_str())
  }
}

/// Returned when parsing an unrecognized provider name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("unknown OAuth provider")]
pub struct UnknownProvider;

impl FromStr for ProviderKind {
  type Err = UnknownProvider;

  fn from_str(value: &str) -> Result<Self, Self::Err> {
    match value {
      "telegram" => Ok(Self::Telegram),
      "yandex" => Ok(Self::Yandex),
      "vkid" => Ok(Self::VkId),
      "github" => Ok(Self::Github),
      _ => Err(UnknownProvider),
    }
  }
}

/// Branded login sub-provider selectable through the VK ID authorization endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum VkIdService {
  /// Standard VK ID sign-in screen (`provider=vkid`).
  #[default]
  VkId,
  /// Odnoklassniki sign-in via VK ID (`provider=ok_ru`, adds `prompt=login`).
  OkRu,
  /// Mail.ru sign-in via VK ID (`provider=mail_ru`, adds `prompt=login`).
  MailRu,
}

impl VkIdService {
  /// Wire value passed in VK ID's `provider` query parameter.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::VkId => "vkid",
      Self::OkRu => "ok_ru",
      Self::MailRu => "mail_ru",
    }
  }

  /// Whether VK ID requires `prompt=login` so the sub-provider picker is shown instead of reusing a VK session.
  #[must_use]
  pub const fn requires_login_prompt(self) -> bool {
    matches!(self, Self::OkRu | Self::MailRu)
  }
}

impl fmt::Display for VkIdService {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(self.as_str())
  }
}

/// Returned when parsing an unrecognized VK ID sub-provider name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("unknown VK ID service")]
pub struct UnknownVkIdService;

impl FromStr for VkIdService {
  type Err = UnknownVkIdService;

  fn from_str(value: &str) -> Result<Self, Self::Err> {
    match value {
      "vkid" => Ok(Self::VkId),
      "ok_ru" => Ok(Self::OkRu),
      "mail_ru" => Ok(Self::MailRu),
      _ => Err(UnknownVkIdService),
    }
  }
}

/// Provider-specific parameters needed to start an authorization redirect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationStart {
  /// Start a Telegram Login OIDC redirect.
  Telegram,
  /// Start a Yandex ID OAuth 2.0 redirect.
  Yandex,
  /// Start a VK ID PKCE redirect targeting a specific branded sub-provider.
  VkId {
    /// Branded login service requested from VK ID.
    service: VkIdService,
  },
  /// Start a GitHub OAuth 2.0 redirect.
  Github,
}

impl AuthorizationStart {
  /// Returns the [`ProviderKind`] targeted by this start request.
  #[must_use]
  pub const fn kind(self) -> ProviderKind {
    match self {
      Self::Telegram => ProviderKind::Telegram,
      Self::Yandex => ProviderKind::Yandex,
      Self::VkId { .. } => ProviderKind::VkId,
      Self::Github => ProviderKind::Github,
    }
  }
}

/// Borrowed inputs for constructing a provider's authorization redirect URL.
///
/// The caller owns generating and persisting `state`, `pkce_verifier`, and `nonce`
/// (see [`crate::PkcePair`] and [`crate::random_token`]).
#[derive(Clone, Copy)]
pub struct AuthorizationRequest<'a> {
  /// Target provider (and sub-provider for VK ID).
  pub start: AuthorizationStart,
  /// Registered callback URL on your server.
  pub redirect_uri: &'a str,
  /// Server-generated CSRF token to verify on callback.
  pub state: &'a str,
  /// Secret PKCE code verifier; hashed to an `S256` challenge automatically.
  pub pkce_verifier: &'a str,
  /// Server-generated OIDC nonce (sent to Telegram and verified against the ID token).
  pub nonce: &'a str,
}

/// Authorization code and provider-specific callback parameters returned by the upstream redirect.
///
/// Sensitive fields (`code`, `device_id`) are redacted from `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub enum CallbackCode {
  /// Callback parameters returned by Telegram Login.
  Telegram {
    /// One-time authorization code from the callback query string.
    code: String,
  },
  /// Callback parameters returned by Yandex ID.
  Yandex {
    /// One-time authorization code from the callback query string.
    code: String,
  },
  /// Callback parameters returned by VK ID.
  VkId {
    /// One-time authorization code from the callback query string.
    code: String,
    /// Required `device_id` query parameter returned alongside the VK ID code.
    device_id: Option<String>,
  },
  /// Callback parameters returned by GitHub.
  Github {
    /// One-time authorization code from the callback query string.
    code: String,
  },
}

impl CallbackCode {
  /// Returns the [`ProviderKind`] for this callback payload.
  #[must_use]
  pub const fn kind(&self) -> ProviderKind {
    match self {
      Self::Telegram { .. } => ProviderKind::Telegram,
      Self::Yandex { .. } => ProviderKind::Yandex,
      Self::VkId { .. } => ProviderKind::VkId,
      Self::Github { .. } => ProviderKind::Github,
    }
  }
}

impl fmt::Debug for CallbackCode {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("CallbackCode")
      .field("provider", &self.kind())
      .field("code", &"[REDACTED]")
      .finish_non_exhaustive()
  }
}

/// Borrowed inputs for exchanging an authorization callback for a [`VerifiedIdentity`].
#[derive(Clone, Copy)]
pub struct ExchangeRequest<'a> {
  /// Provider-specific callback payload extracted from the redirect query parameters.
  pub callback: &'a CallbackCode,
  /// Exact callback URL used when generating the authorization redirect.
  pub redirect_uri: &'a str,
  /// Previously persisted flow `state` (verified against VK ID's token response).
  pub state: &'a str,
  /// Previously persisted PKCE code verifier for this flow.
  pub pkce_verifier: &'a str,
  /// Previously persisted OIDC `nonce` (verified against Telegram's signed ID token).
  pub nonce: &'a str,
}

/// Normalized, verified user profile returned after a successful OAuth / OIDC exchange.
///
/// Provider access and refresh tokens are discarded inside `rath` and never exposed here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
  /// Provider that authenticated this user.
  pub provider: ProviderKind,
  /// Stable provider-scoped user identifier (`sub` / numeric ID).
  pub subject: String,
  /// Human-readable display name, falling back to username or provider name when absent.
  pub display_name: String,
  /// Validated profile avatar URL if supplied by the provider.
  pub avatar_url: Option<String>,
  /// Optional login handle / username if supplied by the provider.
  pub username: Option<String>,
}

#[cfg(test)]
mod tests {
  use super::{
    AuthorizationStart, CallbackCode, ProviderKind, UnknownProvider, UnknownVkIdService,
    VkIdService,
  };

  #[test]
  fn provider_kind_and_vkid_service_round_trip_strings() {
    for (raw, kind) in [
      ("telegram", ProviderKind::Telegram),
      ("yandex", ProviderKind::Yandex),
      ("vkid", ProviderKind::VkId),
      ("github", ProviderKind::Github),
    ] {
      assert_eq!(raw.parse::<ProviderKind>(), Ok(kind));
      assert_eq!(kind.to_string(), raw);
    }
    assert_eq!("google".parse::<ProviderKind>(), Err(UnknownProvider));

    for (raw, service, prompt) in [
      ("vkid", VkIdService::VkId, false),
      ("ok_ru", VkIdService::OkRu, true),
      ("mail_ru", VkIdService::MailRu, true),
    ] {
      assert_eq!(raw.parse::<VkIdService>(), Ok(service));
      assert_eq!(service.to_string(), raw);
      assert_eq!(service.requires_login_prompt(), prompt);
    }
    assert_eq!("other".parse::<VkIdService>(), Err(UnknownVkIdService));
  }

  #[test]
  fn authorization_start_and_callback_code_report_kind_and_redact_secrets() {
    assert_eq!(AuthorizationStart::Telegram.kind(), ProviderKind::Telegram);
    assert_eq!(AuthorizationStart::Yandex.kind(), ProviderKind::Yandex);
    assert_eq!(
      AuthorizationStart::VkId {
        service: VkIdService::VkId
      }
      .kind(),
      ProviderKind::VkId
    );
    assert_eq!(AuthorizationStart::Github.kind(), ProviderKind::Github);

    let callback = CallbackCode::VkId {
      code: "secret-code".into(),
      device_id: Some("secret-device".into()),
    };
    assert_eq!(callback.kind(), ProviderKind::VkId);
    let rendered = format!("{callback:?}");
    assert!(rendered.contains("VkId"));
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("secret-code"));
    assert!(!rendered.contains("secret-device"));
  }
}
