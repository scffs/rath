//! Typed configuration, protocol, and runtime errors returned by [`crate::Rath`].

use std::fmt;

use thiserror::Error;

/// Standard and provider-specific OAuth 2.0 / OIDC error codes.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OAuthErrorCode {
  /// The request is missing a required parameter or includes an invalid parameter value (`invalid_request`).
  InvalidRequest,
  /// Client authentication failed (`invalid_client`).
  InvalidClient,
  /// The authorization code or refresh token is invalid, expired, or revoked (`invalid_grant`).
  InvalidGrant,
  /// The client is not authorized to use this grant type (`unauthorized_client`).
  UnauthorizedClient,
  /// The grant type is not supported by the authorization server (`unsupported_grant_type`).
  UnsupportedGrantType,
  /// The requested scope is invalid, unknown, or malformed (`invalid_scope`).
  InvalidScope,
  /// The resource owner or authorization server denied the request (`access_denied`).
  AccessDenied,
  /// The authorization server encountered an unexpected condition (`server_error`).
  ServerError,
  /// The authorization server is temporarily unable to handle the request (`temporarily_unavailable`).
  TemporarilyUnavailable,
  /// The client is polling or calling the endpoint too frequently (`slow_down`).
  SlowDown,
  /// The access token is expired, revoked, or malformed (`invalid_token`).
  InvalidToken,
  /// The ID token is invalid or expired (`invalid_id_token`).
  InvalidIdToken,
  /// GitHub authorization code is expired or invalid (`bad_verification_code`).
  BadVerificationCode,
  /// GitHub refresh token is invalid or expired (`bad_refresh_token`).
  BadRefreshToken,
  /// GitHub client ID or client secret is incorrect (`incorrect_client_credentials`).
  IncorrectClientCredentials,
  /// Callback `redirect_uri` does not match the registered URI (`redirect_uri_mismatch`).
  RedirectUriMismatch,
  /// GitHub rejected the flow because the user's email is unverified (`unverified_user_email`).
  UnverifiedUserEmail,
  /// GitHub OAuth / GitHub App has been suspended (`application_suspended`).
  ApplicationSuspended,
  /// Yandex requires HTTP Basic authentication for this client (`basic_auth_required`).
  BasicAuthRequired,
  /// Yandex rejected a malformed `Authorization` header (`malformed_authorization`).
  MalformedAuthorization,
  /// An unrecognized provider-specific error code.
  Other(String),
}

impl OAuthErrorCode {
  /// Parses a wire OAuth error string into a typed [`OAuthErrorCode`].
  #[must_use]
  pub fn from_wire(code: &str) -> Self {
    match code {
      "invalid_request" => Self::InvalidRequest,
      "invalid_client" => Self::InvalidClient,
      "invalid_grant" => Self::InvalidGrant,
      "unauthorized_client" => Self::UnauthorizedClient,
      "unsupported_grant_type" => Self::UnsupportedGrantType,
      "invalid_scope" => Self::InvalidScope,
      "access_denied" => Self::AccessDenied,
      "server_error" => Self::ServerError,
      "temporarily_unavailable" => Self::TemporarilyUnavailable,
      "slow_down" => Self::SlowDown,
      "invalid_token" => Self::InvalidToken,
      "invalid_id_token" => Self::InvalidIdToken,
      "bad_verification_code" => Self::BadVerificationCode,
      "bad_refresh_token" => Self::BadRefreshToken,
      "incorrect_client_credentials" => Self::IncorrectClientCredentials,
      "redirect_uri_mismatch" => Self::RedirectUriMismatch,
      "unverified_user_email" => Self::UnverifiedUserEmail,
      "application_suspended" => Self::ApplicationSuspended,
      "basic_auth_required" | "Basic auth required" => Self::BasicAuthRequired,
      "malformed_authorization" | "Malformed Authorization header" => Self::MalformedAuthorization,
      other => Self::Other(other.to_owned()),
    }
  }

  /// Returns the canonical wire string for this error code.
  #[must_use]
  pub fn as_str(&self) -> &str {
    match self {
      Self::InvalidRequest => "invalid_request",
      Self::InvalidClient => "invalid_client",
      Self::InvalidGrant => "invalid_grant",
      Self::UnauthorizedClient => "unauthorized_client",
      Self::UnsupportedGrantType => "unsupported_grant_type",
      Self::InvalidScope => "invalid_scope",
      Self::AccessDenied => "access_denied",
      Self::ServerError => "server_error",
      Self::TemporarilyUnavailable => "temporarily_unavailable",
      Self::SlowDown => "slow_down",
      Self::InvalidToken => "invalid_token",
      Self::InvalidIdToken => "invalid_id_token",
      Self::BadVerificationCode => "bad_verification_code",
      Self::BadRefreshToken => "bad_refresh_token",
      Self::IncorrectClientCredentials => "incorrect_client_credentials",
      Self::RedirectUriMismatch => "redirect_uri_mismatch",
      Self::UnverifiedUserEmail => "unverified_user_email",
      Self::ApplicationSuspended => "application_suspended",
      Self::BasicAuthRequired => "basic_auth_required",
      Self::MalformedAuthorization => "malformed_authorization",
      Self::Other(code) => code.as_str(),
    }
  }
}

impl fmt::Display for OAuthErrorCode {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(self.as_str())
  }
}

/// Why a provider configuration or client setup is invalid.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
  /// At least one provider must be registered before calling `build`.
  #[error("at least one external provider is required")]
  NoProviders,
  /// The underlying HTTP client could not be initialized.
  #[error("provider HTTP client could not be built")]
  HttpClientBuildFailed,
  /// The same provider kind was registered more than once.
  #[error("provider configured more than once")]
  DuplicateProvider,
  /// The upstream provider rejected the configured OAuth client credentials or redirect URI.
  #[error("external provider rejected the configured OAuth client")]
  ClientRejected,
  /// A required client ID or client secret is empty.
  #[error("provider credentials must be configured")]
  MissingCredentials,
  /// An endpoint override could not be parsed as a URL.
  #[error("invalid URL: {0}")]
  InvalidUrl(#[source] url::ParseError),
  /// An endpoint override used plaintext non-loopback HTTP, credentials, query, or fragment.
  #[error("provider endpoints must use HTTPS or loopback HTTP")]
  InsecureProviderEndpoint,
  /// A proxy URL used an unsupported scheme, missing host, path, query, or fragment.
  #[error("provider proxy URL must use http, https, socks5, or socks5h with a host")]
  InvalidProxyUrl,
  /// A `socks5` or `socks5h` proxy was configured without the `socks` Cargo feature enabled.
  #[error("SOCKS proxy support requires enabling the `socks` crate feature")]
  UnsupportedProxyScheme,
  /// A configured `User-Agent` header value is not valid HTTP header syntax.
  #[error("provider User-Agent must be a valid HTTP header value")]
  InvalidUserAgent,
  /// Telegram signing algorithm allowlist was configured as empty.
  #[error("at least one allowed OIDC signing algorithm is required")]
  InvalidAllowedAlgorithms,
  /// Another provider configuration field violated its invariants.
  #[error("invalid configuration value: {0}")]
  InvalidValue(&'static str),
}

/// Errors returned while configuring providers, building authorization URLs, or exchanging callbacks.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RathError {
  /// Provider configuration failed validation or was rejected by the upstream provider.
  #[error("invalid OAuth configuration: {0}")]
  InvalidConfig(#[from] ConfigError),
  /// Requested provider kind is not registered in this [`crate::Rath`] client.
  #[error("OAuth provider is not enabled")]
  ProviderNotFound,
  /// Requested token lifecycle operation is not supported by this provider.
  #[error("operation is not supported by this OAuth provider")]
  UnsupportedOperation,
  /// Callback parameters or flow state did not match the expected provider contract.
  #[error("OAuth flow parameters are invalid")]
  InvalidFlow,
  /// Provider returned an identity payload or ID token that failed verification.
  #[error("external identity response is invalid")]
  InvalidIdentity,
  /// The end user declined consent or canceled authentication (`access_denied`).
  #[error("user denied the authorization request")]
  UserDenied {
    /// Optional human-readable error description supplied by the provider.
    description: Option<String>,
  },
  /// Provider rejected the authorization code, token, or authentication grant.
  #[error("external provider rejected the authentication request")]
  ProviderRejected {
    /// Typed OAuth error code parsed from the response, when present.
    code: Option<OAuthErrorCode>,
    /// Upstream HTTP status code, when applicable.
    status: Option<u16>,
  },
  /// Provider could not be reached, timed out, rate-limited, or returned a 5xx status.
  #[error("external provider is unavailable")]
  ProviderUnavailable,
  /// Login could not finish after the provider redeemed the code. Start a new authorization flow.
  #[error("identity service unavailable after code exchange, restart authorization")]
  AuthorizationRestartRequired,
  /// Provider returned an unparseable, oversized, or protocol-violating response.
  #[error("external provider response is invalid")]
  InvalidProviderResponse,
}

impl RathError {
  #[cfg(any(
    feature = "telegram",
    feature = "yandex",
    feature = "vkid",
    feature = "github"
  ))]
  pub(crate) fn after_code_exchange(self) -> Self {
    match self {
      Self::ProviderUnavailable => Self::AuthorizationRestartRequired,
      other => other,
    }
  }

  /// Reports whether the failure is transient. A timeout does not guarantee that
  /// a one-time code or rotating refresh token is still usable.
  #[must_use]
  pub const fn is_retryable(&self) -> bool {
    match self {
      Self::ProviderUnavailable => true,
      Self::InvalidConfig(_)
      | Self::ProviderNotFound
      | Self::UnsupportedOperation
      | Self::InvalidFlow
      | Self::InvalidIdentity
      | Self::AuthorizationRestartRequired
      | Self::UserDenied { .. }
      | Self::ProviderRejected { .. }
      | Self::InvalidProviderResponse => false,
    }
  }
}
