//! Typed configuration and runtime errors returned by [`crate::Rath`].

use thiserror::Error;

/// Why a provider configuration or client setup is invalid.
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
  /// A required client ID or client secret is empty or still set to a placeholder.
  #[error("provider credentials must be configured")]
  MissingCredentials,
  /// An endpoint override could not be parsed as a URL.
  #[error("invalid URL: {0}")]
  InvalidUrl(#[source] url::ParseError),
  /// An endpoint override used plaintext non-loopback HTTP, credentials, query, or fragment.
  #[error("provider endpoints must use HTTPS or loopback HTTP")]
  InsecureProviderEndpoint,
  /// A proxy URL used an unsupported scheme, placeholder credentials, path, query, or fragment.
  #[error("provider proxy URL must use http, https, socks5, or socks5h with a host")]
  InvalidProxyUrl,
}

/// Errors returned while configuring providers, building authorization URLs, or exchanging callbacks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RathError {
  /// Provider configuration failed validation or was rejected by the upstream provider.
  #[error("invalid OAuth configuration: {0}")]
  InvalidConfig(#[from] ConfigError),
  /// Requested provider kind is not registered in this [`crate::Rath`] client.
  #[error("OAuth provider is not enabled")]
  ProviderNotFound,
  /// Callback parameters or flow state did not match the expected provider contract.
  #[error("OAuth flow parameters are invalid")]
  InvalidFlow,
  /// Provider returned an identity payload or ID token that failed verification.
  #[error("external identity response is invalid")]
  InvalidIdentity,
  /// Provider rejected the authorization code or user grant.
  #[error("external provider rejected the authentication request")]
  ProviderRejected,
  /// Provider could not be reached, timed out, rate-limited, or returned a 5xx status.
  #[error("external provider is unavailable")]
  ProviderUnavailable,
  /// Provider returned an unparseable, oversized, or protocol-violating response.
  #[error("external provider response is invalid")]
  InvalidProviderResponse,
}
