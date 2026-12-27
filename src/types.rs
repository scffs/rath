//! Provider identifiers, authorization requests, callbacks, token sets, and verified identities.

use std::{fmt, str::FromStr, time::Duration};

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::{
  error::{OAuthErrorCode, RathError},
  pkce::{CsrfState, Nonce, PkceChallenge, PkceVerifier},
};

/// Supported external OAuth / OIDC identity providers.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
  /// Telegram Login (OIDC + JWKS ID-token verification).
  Telegram,
  /// Yandex ID OAuth 2.0.
  Yandex,
  /// VK ID PKCE OAuth 2.1 (also covers OK.ru and Mail.ru sub-providers).
  VkId,
  /// GitHub OAuth 2.0 / GitHub Apps.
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
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum VkIdService {
  /// Standard VK ID sign-in screen (`provider=vkid`).
  #[default]
  VkId,
  /// Odnoklassniki sign-in via VK ID (`provider=ok_ru`).
  OkRu,
  /// Mail.ru sign-in via VK ID (`provider=mail_ru`).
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

/// UI color scheme hint for VK ID's authorization screen (`scheme`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VkIdScheme {
  /// Light theme (`scheme=light`).
  Light,
  /// Dark theme (`scheme=dark`).
  Dark,
}

impl VkIdScheme {
  /// Wire value passed in VK ID's `scheme` query parameter.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Light => "light",
      Self::Dark => "dark",
    }
  }
}

impl fmt::Display for VkIdScheme {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(self.as_str())
  }
}

/// Prompt behavior for VK ID's authorization endpoint (`prompt`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VkIdPrompt {
  /// Do not display login or consent screens (`prompt=none`).
  None,
  /// Force re-authentication (`prompt=login`).
  Login,
  /// Force the consent dialog (`prompt=consent`).
  Consent,
}

impl VkIdPrompt {
  /// Wire value passed in VK ID's `prompt` query parameter.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::None => "none",
      Self::Login => "login",
      Self::Consent => "consent",
    }
  }
}

impl fmt::Display for VkIdPrompt {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(self.as_str())
  }
}

/// Yandex OAuth domain selector (`oauth.yandex.ru` vs `oauth.yandex.com`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum YandexDomain {
  /// Russian / CIS default domain (`oauth.yandex.ru`, shares `yandex.ru` browser SSO cookies).
  #[default]
  Ru,
  /// International English-UI domain (`oauth.yandex.com`).
  Com,
}

impl YandexDomain {
  /// Base OAuth origin URL for this Yandex domain.
  #[must_use]
  pub const fn oauth_origin(self) -> &'static str {
    match self {
      Self::Ru => "https://oauth.yandex.ru",
      Self::Com => "https://oauth.yandex.com",
    }
  }
}

/// Supported JWS signing algorithms for Telegram OIDC ID tokens.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TelegramSigningAlg {
  /// RSASSA-PKCS1-v1_5 using SHA-256 (`RS256`).
  Rs256,
  /// ECDSA using P-256 and SHA-256 (`ES256`).
  Es256,
  /// `EdDSA` using Ed25519 (`EdDSA`).
  EdDsa,
}

impl TelegramSigningAlg {
  /// Canonical JWS `alg` header string.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Rs256 => "RS256",
      Self::Es256 => "ES256",
      Self::EdDsa => "EdDSA",
    }
  }
}

impl fmt::Display for TelegramSigningAlg {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(self.as_str())
  }
}

/// Prompt behavior supported by GitHub's authorization endpoint.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GithubPrompt {
  /// Prompt the user to select an account (`prompt=select_account`).
  SelectAccount,
}

impl GithubPrompt {
  /// Wire value passed in GitHub's `prompt` query parameter.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::SelectAccount => "select_account",
    }
  }
}

impl fmt::Display for GithubPrompt {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(self.as_str())
  }
}

/// Provider-specific parameters needed to start an authorization redirect.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationStart {
  /// Start a Telegram Login OIDC redirect.
  Telegram,
  /// Start a Yandex ID OAuth 2.0 redirect.
  Yandex {
    /// When `true`, sends `force_confirm=yes` to require explicit user confirmation.
    force_confirm: bool,
    /// Optional username or email hint (`login_hint`).
    login_hint: Option<String>,
    /// Optional client device identifier (`device_id`, 6..=50 ASCII characters).
    device_id: Option<String>,
    /// Optional human-readable device name (`device_name`, used with `device_id`).
    device_name: Option<String>,
  },
  /// Start a VK ID PKCE redirect targeting a specific branded sub-provider.
  VkId {
    /// Branded login service requested from VK ID.
    service: VkIdService,
    /// Optional per-request UI language ID override (`lang_id`).
    lang_id: Option<u16>,
    /// Optional per-request color scheme override (`scheme`).
    scheme: Option<VkIdScheme>,
    /// Optional per-request prompt override (`prompt`).
    prompt: Option<VkIdPrompt>,
  },
  /// Start a GitHub OAuth 2.0 / GitHub App redirect.
  Github {
    /// Optional `allow_signup` query parameter (`true` or `false`).
    allow_signup: Option<bool>,
    /// Optional account login hint (`login`).
    login: Option<String>,
    /// Optional prompt selector (`prompt=select_account`).
    prompt: Option<GithubPrompt>,
  },
}

impl AuthorizationStart {
  /// Convenience constructor for Telegram authorization start.
  #[must_use]
  pub const fn telegram() -> Self {
    Self::Telegram
  }

  /// Convenience constructor for Yandex authorization start with default per-request options.
  #[must_use]
  pub const fn yandex() -> Self {
    Self::Yandex {
      force_confirm: false,
      login_hint: None,
      device_id: None,
      device_name: None,
    }
  }

  /// Convenience constructor for VK ID authorization start targeting `service`.
  #[must_use]
  pub const fn vkid(service: VkIdService) -> Self {
    Self::VkId {
      service,
      lang_id: None,
      scheme: None,
      prompt: None,
    }
  }

  /// Convenience constructor for GitHub authorization start with default per-request options.
  #[must_use]
  pub const fn github() -> Self {
    Self::Github {
      allow_signup: None,
      login: None,
      prompt: None,
    }
  }

  /// Returns the [`ProviderKind`] targeted by this start request.
  #[must_use]
  pub const fn kind(&self) -> ProviderKind {
    match self {
      Self::Telegram => ProviderKind::Telegram,
      Self::Yandex { .. } => ProviderKind::Yandex,
      Self::VkId { .. } => ProviderKind::VkId,
      Self::Github { .. } => ProviderKind::Github,
    }
  }
}

/// Borrowed inputs for constructing a provider's authorization redirect URL.
#[derive(Clone, Copy)]
pub struct AuthorizationRequest<'a> {
  /// Target provider and per-request provider options.
  pub start: &'a AuthorizationStart,
  /// Registered callback URL on your server.
  pub redirect_uri: &'a str,
  /// Server-generated CSRF token to verify on callback.
  pub state: &'a CsrfState,
  /// Public PKCE `S256` challenge derived from a [`PkceVerifier`].
  pub pkce_challenge: PkceChallenge,
  /// Server-generated OIDC nonce (required for Telegram; ignored by non-OIDC providers).
  pub nonce: Option<&'a Nonce>,
  /// Optional per-request scope override replacing the provider's configured scopes.
  pub scopes: Option<&'a [&'a str]>,
  /// Extra query parameters cannot override protocol fields or configured provider options.
  /// Supply each name once (except `resource`) and keep token credentials out of redirects.
  pub extra_params: &'a [(&'a str, &'a str)],
}

impl<'a> AuthorizationRequest<'a> {
  /// Creates an authorization request with no nonce, scope override, or extra query parameters.
  #[must_use]
  pub const fn new(
    start: &'a AuthorizationStart,
    redirect_uri: &'a str,
    state: &'a CsrfState,
    pkce_challenge: PkceChallenge,
  ) -> Self {
    Self {
      start,
      redirect_uri,
      state,
      pkce_challenge,
      nonce: None,
      scopes: None,
      extra_params: &[],
    }
  }

  /// Attaches an OIDC [`Nonce`] (required when targeting Telegram).
  #[must_use]
  pub const fn with_nonce(mut self, nonce: &'a Nonce) -> Self {
    self.nonce = Some(nonce);
    self
  }

  /// Overrides the configured scopes for this single authorization request.
  #[must_use]
  pub const fn with_scopes(mut self, scopes: &'a [&'a str]) -> Self {
    self.scopes = Some(scopes);
    self
  }

  /// Appends additional query parameters to the generated authorization URL.
  #[must_use]
  pub const fn with_extra_params(mut self, extra_params: &'a [(&'a str, &'a str)]) -> Self {
    self.extra_params = extra_params;
    self
  }
}

/// One-shot authorization flow generated by [`crate::Rath::start_authorization`].
///
/// Redirect the user to `url` and persist `state`, `pkce_verifier`, and `nonce` server-side until
/// the callback arrives.
pub struct AuthorizationFlow {
  /// Upstream provider authorization redirect URL.
  pub url: Url,
  /// Generated CSRF `state` token to validate on callback.
  pub state: CsrfState,
  /// Generated PKCE verifier to send during code exchange.
  pub pkce_verifier: PkceVerifier,
  /// Generated OIDC nonce (populated for OIDC providers such as Telegram).
  pub nonce: Option<Nonce>,
}

impl fmt::Debug for AuthorizationFlow {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("AuthorizationFlow")
      .field("url", &&self.url[..url::Position::AfterPath])
      .field("state", &self.state)
      .field("pkce_verifier", &self.pkce_verifier)
      .field("nonce", &self.nonce)
      .finish()
  }
}

pub(crate) fn validate_vkid_device_id(device_id: Option<&str>) -> Result<&str, RathError> {
  const MAX_DEVICE_ID_BYTES: usize = 1024;
  device_id
    .filter(|value| {
      value.len() <= MAX_DEVICE_ID_BYTES
        && !value.trim().is_empty()
        && !value.chars().any(char::is_control)
    })
    .ok_or(RathError::InvalidFlow)
}

/// Authorization code and provider-specific callback parameters returned by the upstream redirect.
///
/// Sensitive fields (`code`, `device_id`) are redacted from `Debug` output.
#[non_exhaustive]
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

/// Classified outcome of parsing an OAuth callback query string with [`parse_callback`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallbackOutcome {
  /// Upstream returned an authorization code and CSRF `state`.
  Code {
    /// Extracted callback payload ready for [`crate::Rath::exchange`].
    callback: CallbackCode,
    /// Returned CSRF `state` token to compare against your stored flow state.
    state: CsrfState,
  },
  /// The user denied consent. VK ID uses `access_denied` for account restrictions instead.
  Denied {
    /// Optional human-readable description returned by the provider.
    description: Option<String>,
  },
  /// Upstream returned a non-cancellation OAuth callback error.
  ProviderError {
    /// Parsed OAuth error code.
    code: OAuthErrorCode,
    /// Optional human-readable description returned by the provider.
    description: Option<String>,
  },
}

impl CallbackOutcome {
  /// Converts this callback outcome into `(CallbackCode, CsrfState)` or a typed [`RathError`].
  ///
  /// # Errors
  /// Returns [`RathError::UserDenied`] for `Denied` and [`RathError::ProviderRejected`] for `ProviderError`.
  pub fn into_result(self) -> Result<(CallbackCode, CsrfState), RathError> {
    match self {
      Self::Code { callback, state } => Ok((callback, state)),
      Self::Denied { description } => Err(RathError::UserDenied { description }),
      Self::ProviderError { code, .. } => Err(RathError::ProviderRejected {
        code: Some(code),
        status: None,
      }),
    }
  }
}

/// Parses raw callback query pairs (`code`, `state`, `device_id`, `error`, `error_description`)
/// into a classified [`CallbackOutcome`].
///
/// This does not compare the returned state to your stored flow. Use
/// [`parse_callback_with_state`] to check it, including on provider errors.
///
/// # Errors
/// Returns [`RathError::InvalidFlow`] for repeated callback fields, conflicting
/// `code` and `error`, a success response without a code and valid state,
/// or a successful VK ID redirect without a valid device ID.
pub fn parse_callback<I, K, V>(
  provider: ProviderKind,
  params: I,
) -> Result<CallbackOutcome, RathError>
where
  I: IntoIterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  parse_callback_inner(provider, params, None)
}

/// Validates the state of a successful or failed redirect before returning its code or error.
///
/// Pass the original query pairs, preserving duplicates, and the state stored at login start.
///
/// # Errors
/// Returns [`RathError::InvalidFlow`] for malformed callbacks or missing or mismatched state.
/// Valid errors are mapped to [`RathError::UserDenied`] or [`RathError::ProviderRejected`].
pub fn parse_callback_with_state<I, K, V>(
  provider: ProviderKind,
  params: I,
  expected_state: &CsrfState,
) -> Result<CallbackCode, RathError>
where
  I: IntoIterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  let (callback, _) =
    parse_callback_inner(provider, params, Some(expected_state))?.into_result()?;
  Ok(callback)
}

fn parse_callback_inner<I, K, V>(
  provider: ProviderKind,
  params: I,
  expected_state: Option<&CsrfState>,
) -> Result<CallbackOutcome, RathError>
where
  I: IntoIterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  let (mut code, mut state, mut device_id, mut error, mut description) =
    (None, None, None, None, None);

  for (key, value) in params {
    let field = match key.as_ref() {
      "code" => &mut code,
      "state" => &mut state,
      "device_id" if provider == ProviderKind::VkId => &mut device_id,
      "error" => &mut error,
      "error_description" => &mut description,
      _ => continue,
    };
    if field.replace(value).is_some() {
      return Err(RathError::InvalidFlow);
    }
  }

  let state = state.map(|s| CsrfState::new(s.as_ref())).transpose()?;
  if expected_state.is_some() && state.as_ref() != expected_state {
    return Err(RathError::InvalidFlow);
  }
  if let Some(error_code) = error {
    if code.is_some() || error_code.as_ref().trim().is_empty() {
      return Err(RathError::InvalidFlow);
    }
    let parsed = OAuthErrorCode::from_wire(error_code.as_ref());
    let description = description
      .as_ref()
      .map(|d| d.as_ref().trim())
      .filter(|s| !s.is_empty())
      .map(str::to_owned);
    return Ok(
      if parsed == OAuthErrorCode::AccessDenied && provider != ProviderKind::VkId {
        CallbackOutcome::Denied { description }
      } else {
        CallbackOutcome::ProviderError {
          code: parsed,
          description,
        }
      },
    );
  }

  let code = code
    .filter(|v| !v.as_ref().trim().is_empty())
    .ok_or(RathError::InvalidFlow)?
    .as_ref()
    .to_owned();
  let state = state.ok_or(RathError::InvalidFlow)?;
  let callback = match provider {
    ProviderKind::Telegram => CallbackCode::Telegram { code },
    ProviderKind::Yandex => CallbackCode::Yandex { code },
    ProviderKind::VkId => CallbackCode::VkId {
      code,
      device_id: Some(validate_vkid_device_id(device_id.as_ref().map(AsRef::as_ref))?.to_owned()),
    },
    ProviderKind::Github => CallbackCode::Github { code },
  };

  Ok(CallbackOutcome::Code { callback, state })
}

/// Borrowed inputs for exchanging an authorization callback for an [`ExchangeResult`].
#[derive(Clone, Copy)]
pub struct ExchangeRequest<'a> {
  /// Provider-specific callback payload extracted from the redirect query parameters.
  pub callback: &'a CallbackCode,
  /// Exact callback URL used when generating the authorization redirect.
  pub redirect_uri: &'a str,
  /// Previously persisted flow `state` (verified against VK ID's token response).
  pub state: &'a CsrfState,
  /// Previously persisted PKCE code verifier for this flow.
  pub pkce_verifier: &'a PkceVerifier,
  /// Previously persisted OIDC `nonce` (required for Telegram ID-token verification).
  pub nonce: Option<&'a Nonce>,
  /// Optional end-user IP address forwarded to confidential VK ID token exchanges.
  pub client_ip: Option<&'a str>,
}

impl<'a> ExchangeRequest<'a> {
  /// Creates an exchange request without a nonce or client IP.
  #[must_use]
  pub const fn new(
    callback: &'a CallbackCode,
    redirect_uri: &'a str,
    state: &'a CsrfState,
    pkce_verifier: &'a PkceVerifier,
  ) -> Self {
    Self {
      callback,
      redirect_uri,
      state,
      pkce_verifier,
      nonce: None,
      client_ip: None,
    }
  }

  /// Attaches the OIDC [`Nonce`] required when exchanging a Telegram callback.
  #[must_use]
  pub const fn with_nonce(mut self, nonce: &'a Nonce) -> Self {
    self.nonce = Some(nonce);
    self
  }

  /// Attaches the end-user IP address. VK ID requires a service token to bind an IP address.
  #[must_use]
  pub const fn with_client_ip(mut self, client_ip: &'a str) -> Self {
    self.client_ip = Some(client_ip);
    self
  }
}

/// Provider-issued OAuth 2.0 / OIDC tokens returned by [`crate::Rath::exchange`] and [`crate::Rath::refresh_token`].
///
/// All token values are wrapped in [`SecretString`] (zeroized on drop and redacted in `Debug`).
/// Applications performing login-only authentication can safely ignore or drop this struct.
#[derive(Clone)]
pub struct TokenSet {
  /// Provider access token.
  pub access_token: SecretString,
  /// Token type (typically `"Bearer"`).
  pub token_type: String,
  /// Access token lifetime if reported by the provider.
  pub expires_in: Option<Duration>,
  /// Refresh token if issued by the provider.
  pub refresh_token: Option<SecretString>,
  /// Refresh token lifetime, if known. VK ID uses 180 days and Yandex uses the access token lifetime.
  pub refresh_token_expires_in: Option<Duration>,
  /// Raw OIDC ID token if issued by the provider (for example Telegram or VK ID).
  pub id_token: Option<SecretString>,
  /// Granted scopes parsed from the token response when provided.
  pub scopes: Vec<String>,
}

impl fmt::Debug for TokenSet {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("TokenSet")
      .field("access_token", &"[REDACTED]")
      .field("token_type", &self.token_type)
      .field("expires_in", &self.expires_in)
      .field("has_refresh_token", &self.refresh_token.is_some())
      .field("refresh_token_expires_in", &self.refresh_token_expires_in)
      .field("has_id_token", &self.id_token.is_some())
      .field("scopes", &self.scopes)
      .finish()
  }
}

/// Normalized, verified user profile returned after a successful OAuth / OIDC exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
  /// Provider that authenticated this user.
  pub provider: ProviderKind,
  /// Stable provider-scoped user identifier (`sub` / numeric ID string).
  pub subject: String,
  /// Provider-specific numeric user ID when available (e.g., Telegram Bot API `id` or GitHub `id`).
  pub provider_numeric_id: Option<u64>,
  /// Human-readable display name, falling back to username or provider name when absent.
  pub display_name: String,
  /// Optional login handle / username if supplied by the provider.
  pub username: Option<String>,
  /// HTTPS profile avatar URL without embedded credentials, if available.
  pub avatar_url: Option<String>,
  /// User email address when granted and present.
  pub email: Option<String>,
  /// Whether `email` is verified by the provider when explicitly known.
  pub email_verified: Option<bool>,
  /// User phone number when granted and present.
  pub phone: Option<String>,
  /// Whether `phone` is verified by the provider when explicitly known.
  pub phone_verified: Option<bool>,
  /// Whether the provider marks the account as verified (for example VK ID `verified`).
  pub verified: Option<bool>,
}

/// Combined identity and token output returned by [`crate::Rath::exchange`].
#[derive(Debug, Clone)]
pub struct ExchangeResult {
  /// Normalized, verified user identity.
  pub identity: VerifiedIdentity,
  /// Provider-issued token set (zeroized on drop if ignored).
  pub tokens: TokenSet,
}

/// Borrowed inputs for refreshing an access token via [`crate::Rath::refresh_token`].
#[derive(Clone, Copy)]
pub struct RefreshTokenRequest<'a> {
  /// Target provider whose token endpoint should be called.
  pub provider: ProviderKind,
  /// Previously issued refresh token.
  pub refresh_token: &'a SecretString,
  /// Required VK ID `device_id` when refreshing VK ID tokens.
  pub device_id: Option<&'a str>,
  /// VK ID checks the echoed `state` on every refresh. A fresh value is generated when omitted.
  pub state: Option<&'a CsrfState>,
  /// Optional end-user IP address for confidential VK ID refresh requests.
  pub client_ip: Option<&'a str>,
  /// Optional scope subset requested on refresh.
  pub scopes: Option<&'a [&'a str]>,
}

impl<'a> RefreshTokenRequest<'a> {
  /// Creates a refresh-token request for `provider`.
  #[must_use]
  pub const fn new(provider: ProviderKind, refresh_token: &'a SecretString) -> Self {
    Self {
      provider,
      refresh_token,
      device_id: None,
      state: None,
      client_ip: None,
      scopes: None,
    }
  }

  /// Attaches VK ID's `device_id`.
  #[must_use]
  pub const fn with_device_id(mut self, device_id: &'a str) -> Self {
    self.device_id = Some(device_id);
    self
  }

  /// Attaches a CSRF `state` for VK ID refresh verification.
  #[must_use]
  pub const fn with_state(mut self, state: &'a CsrfState) -> Self {
    self.state = Some(state);
    self
  }

  /// Attaches the end-user IP address. VK ID requires a service token to bind an IP address.
  #[must_use]
  pub const fn with_client_ip(mut self, client_ip: &'a str) -> Self {
    self.client_ip = Some(client_ip);
    self
  }

  /// Requests an explicit scope list during token refresh.
  /// GitHub rejects nonempty scope lists with [`RathError::UnsupportedOperation`].
  #[must_use]
  pub const fn with_scopes(mut self, scopes: &'a [&'a str]) -> Self {
    self.scopes = Some(scopes);
    self
  }
}

/// Borrowed inputs for revoking an access token via [`crate::Rath::revoke_token`].
#[derive(Clone, Copy)]
pub struct RevokeTokenRequest<'a> {
  /// Target provider whose revocation endpoint should be called.
  pub provider: ProviderKind,
  /// Access token to revoke.
  pub access_token: &'a SecretString,
}

impl<'a> RevokeTokenRequest<'a> {
  /// Creates a token revocation request for `provider`.
  #[must_use]
  pub const fn new(provider: ProviderKind, access_token: &'a SecretString) -> Self {
    Self {
      provider,
      access_token,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::{
    AuthorizationStart, CallbackCode, CallbackOutcome, GithubPrompt, ProviderKind,
    TelegramSigningAlg, UnknownProvider, UnknownVkIdService, VkIdPrompt, VkIdScheme, VkIdService,
    YandexDomain, parse_callback,
  };
  use crate::error::{OAuthErrorCode, RathError};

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

    for (raw, service) in [
      ("vkid", VkIdService::VkId),
      ("ok_ru", VkIdService::OkRu),
      ("mail_ru", VkIdService::MailRu),
    ] {
      assert_eq!(raw.parse::<VkIdService>(), Ok(service));
      assert_eq!(service.to_string(), raw);
    }
    assert_eq!("other".parse::<VkIdService>(), Err(UnknownVkIdService));

    assert_eq!(VkIdScheme::Light.to_string(), "light");
    assert_eq!(VkIdScheme::Dark.to_string(), "dark");
    assert_eq!(VkIdPrompt::None.to_string(), "none");
    assert_eq!(VkIdPrompt::Login.to_string(), "login");
    assert_eq!(VkIdPrompt::Consent.to_string(), "consent");
    assert_eq!(YandexDomain::Ru.oauth_origin(), "https://oauth.yandex.ru");
    assert_eq!(YandexDomain::Com.oauth_origin(), "https://oauth.yandex.com");
    assert_eq!(TelegramSigningAlg::Rs256.to_string(), "RS256");
    assert_eq!(TelegramSigningAlg::Es256.to_string(), "ES256");
    assert_eq!(TelegramSigningAlg::EdDsa.to_string(), "EdDSA");
    assert_eq!(GithubPrompt::SelectAccount.to_string(), "select_account");
  }

  #[test]
  fn authorization_start_callback_code_and_parser_work() {
    assert_eq!(
      AuthorizationStart::telegram().kind(),
      ProviderKind::Telegram
    );
    assert_eq!(AuthorizationStart::yandex().kind(), ProviderKind::Yandex);
    assert_eq!(
      AuthorizationStart::vkid(VkIdService::OkRu).kind(),
      ProviderKind::VkId
    );
    assert_eq!(AuthorizationStart::github().kind(), ProviderKind::Github);

    let callback = CallbackCode::VkId {
      code: "secret-code".into(),
      device_id: Some("secret-device".into()),
    };
    let rendered = format!("{callback:?}");
    assert!(rendered.contains("VkId"));
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("secret-code"));
    assert!(!rendered.contains("secret-device"));

    let ok = parse_callback(
      ProviderKind::VkId,
      [("code", "abc"), ("state", "st-1"), ("device_id", "dev-1")],
    )
    .expect("valid callback");
    let (cb, state) = ok.into_result().expect("code outcome");
    assert_eq!(state.as_str(), "st-1");
    assert_eq!(
      cb,
      CallbackCode::VkId {
        code: "abc".into(),
        device_id: Some("dev-1".into()),
      }
    );

    let denied = parse_callback(
      ProviderKind::Github,
      [
        ("error", "access_denied"),
        ("error_description", "User canceled"),
      ],
    )
    .expect("denied outcome");
    assert_eq!(
      denied,
      CallbackOutcome::Denied {
        description: Some("User canceled".into()),
      }
    );
    assert_eq!(
      denied.into_result(),
      Err(RathError::UserDenied {
        description: Some("User canceled".into()),
      })
    );

    let err = parse_callback(ProviderKind::Yandex, [("error", "invalid_scope")])
      .expect("provider error outcome");
    assert_eq!(
      err.into_result(),
      Err(RathError::ProviderRejected {
        code: Some(OAuthErrorCode::InvalidScope),
        status: None,
      })
    );

    assert_eq!(
      parse_callback(ProviderKind::Telegram, [("state", "only-state")]),
      Err(RathError::InvalidFlow)
    );
  }
}
