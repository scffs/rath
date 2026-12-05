//! Typed OAuth 2.0 / OIDC protocol primitives (`CsrfState`, `Nonce`, `PkceVerifier`, `PkceChallenge`, `PkcePair`).

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngExt as _;
use secrecy::{ExposeSecret as _, SecretString};
use sha2::{Digest as _, Sha256};

use crate::error::RathError;

const TOKEN_BYTES: usize = 32;
const PKCE_VERIFIER_MIN_LEN: usize = 43;
const PKCE_VERIFIER_MAX_LEN: usize = 128;
const PKCE_CHALLENGE_LEN: usize = 43;

/// Generates a 256-bit cryptographically random URL-safe base64 token (43 characters).
pub(crate) fn random_token() -> String {
  let mut bytes = [0_u8; TOKEN_BYTES];
  rand::rng().fill(&mut bytes);
  URL_SAFE_NO_PAD.encode(bytes)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
  if left.len() != right.len() {
    return false;
  }
  let mut diff = 0_u8;
  for (&a, &b) in left.iter().zip(right.iter()) {
    diff |= a ^ b;
  }
  diff == 0
}

fn validate_protocol_token(value: &str) -> Result<(), RathError> {
  if value.is_empty() || value.chars().any(char::is_control) {
    return Err(RathError::InvalidFlow);
  }
  Ok(())
}

fn is_rfc7636_unreserved(byte: u8) -> bool {
  byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Server-generated CSRF `state` token bound to an OAuth 2.0 authorization flow.
///
/// Redacted in `Debug` output and zeroized on drop.
#[derive(Clone)]
pub struct CsrfState(SecretString);

impl CsrfState {
  /// Generates a fresh 256-bit cryptographically random URL-safe `state` token (43 characters).
  #[must_use]
  pub fn generate() -> Self {
    Self(SecretString::from(random_token()))
  }

  /// Wraps a caller-supplied `state` value after validating it is non-empty and contains no control characters.
  ///
  /// # Errors
  /// Returns [`RathError::InvalidFlow`] if `value` is empty or contains control characters.
  pub fn new(value: impl Into<String>) -> Result<Self, RathError> {
    let raw = value.into();
    validate_protocol_token(&raw)?;
    Ok(Self(SecretString::from(raw)))
  }

  /// Returns the underlying `state` string slice.
  #[must_use]
  pub fn as_str(&self) -> &str {
    self.0.expose_secret()
  }

  /// Consumes this state token and returns the underlying [`SecretString`].
  #[must_use]
  pub fn into_secret(self) -> SecretString {
    self.0
  }
}

impl PartialEq for CsrfState {
  fn eq(&self, other: &Self) -> bool {
    constant_time_eq(self.as_str().as_bytes(), other.as_str().as_bytes())
  }
}

impl Eq for CsrfState {}

impl fmt::Debug for CsrfState {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("CsrfState([REDACTED])")
  }
}

/// Server-generated OIDC `nonce` bound to an ID-token verification flow.
///
/// Redacted in `Debug` output and zeroized on drop.
#[derive(Clone)]
pub struct Nonce(SecretString);

impl Nonce {
  /// Generates a fresh 256-bit cryptographically random URL-safe `nonce` (43 characters).
  #[must_use]
  pub fn generate() -> Self {
    Self(SecretString::from(random_token()))
  }

  /// Wraps a caller-supplied `nonce` value after validating it is non-empty and contains no control characters.
  ///
  /// # Errors
  /// Returns [`RathError::InvalidFlow`] if `value` is empty or contains control characters.
  pub fn new(value: impl Into<String>) -> Result<Self, RathError> {
    let raw = value.into();
    validate_protocol_token(&raw)?;
    Ok(Self(SecretString::from(raw)))
  }

  /// Returns the underlying `nonce` string slice.
  #[must_use]
  pub fn as_str(&self) -> &str {
    self.0.expose_secret()
  }

  /// Consumes this nonce and returns the underlying [`SecretString`].
  #[must_use]
  pub fn into_secret(self) -> SecretString {
    self.0
  }
}

impl PartialEq for Nonce {
  fn eq(&self, other: &Self) -> bool {
    constant_time_eq(self.as_str().as_bytes(), other.as_str().as_bytes())
  }
}

impl Eq for Nonce {}

impl fmt::Debug for Nonce {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("Nonce([REDACTED])")
  }
}

/// Secret RFC 7636 PKCE `code_verifier` (`43..=128` unreserved ASCII characters `[A-Za-z0-9._~-]`).
///
/// Redacted in `Debug` output and zeroized on drop.
#[derive(Clone)]
pub struct PkceVerifier(SecretString);

impl PkceVerifier {
  /// Generates a fresh 256-bit cryptographically random RFC 7636 PKCE verifier (43 characters).
  #[must_use]
  pub fn generate() -> Self {
    Self(SecretString::from(random_token()))
  }

  /// Validates and wraps a caller-supplied RFC 7636 PKCE verifier.
  ///
  /// # Errors
  /// Returns [`RathError::InvalidFlow`] if `value` is shorter than 43 bytes, longer than 128 bytes,
  /// or contains characters outside `[A-Za-z0-9._~-]`.
  pub fn new(value: impl Into<String>) -> Result<Self, RathError> {
    let raw = value.into();
    let len = raw.len();
    if !(PKCE_VERIFIER_MIN_LEN..=PKCE_VERIFIER_MAX_LEN).contains(&len)
      || !raw.bytes().all(is_rfc7636_unreserved)
    {
      return Err(RathError::InvalidFlow);
    }
    Ok(Self(SecretString::from(raw)))
  }

  /// Returns the underlying secret verifier slice for persistence or token exchange.
  #[must_use]
  pub fn as_str(&self) -> &str {
    self.0.expose_secret()
  }

  /// Returns a reference to the underlying [`SecretString`].
  #[must_use]
  pub const fn secret(&self) -> &SecretString {
    &self.0
  }

  /// Consumes this verifier and returns the underlying [`SecretString`].
  #[must_use]
  pub fn into_secret(self) -> SecretString {
    self.0
  }

  /// Computes the RFC 7636 `S256` [`PkceChallenge`] on the stack without heap allocation.
  #[must_use]
  pub fn challenge(&self) -> PkceChallenge {
    PkceChallenge::from_verifier(self)
  }
}

impl PartialEq for PkceVerifier {
  fn eq(&self, other: &Self) -> bool {
    constant_time_eq(self.as_str().as_bytes(), other.as_str().as_bytes())
  }
}

impl Eq for PkceVerifier {}

impl fmt::Debug for PkceVerifier {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("PkceVerifier([REDACTED])")
  }
}

/// Public RFC 7636 `S256` PKCE `code_challenge` (`BASE64URL(SHA256(verifier))`), stored inline on the stack.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PkceChallenge {
  bytes: [u8; PKCE_CHALLENGE_LEN],
}

impl PkceChallenge {
  /// Derives the `S256` challenge from a validated [`PkceVerifier`] without heap allocation.
  #[must_use]
  pub fn from_verifier(verifier: &PkceVerifier) -> Self {
    let digest = Sha256::digest(verifier.as_str().as_bytes());
    let mut bytes = [0_u8; PKCE_CHALLENGE_LEN];
    let _ = URL_SAFE_NO_PAD.encode_slice(digest, &mut bytes);
    Self { bytes }
  }

  /// Returns the 43-character URL-safe base64 challenge string.
  #[must_use]
  pub fn as_str(&self) -> &str {
    std::str::from_utf8(&self.bytes).unwrap_or_default()
  }
}

impl AsRef<str> for PkceChallenge {
  fn as_ref(&self) -> &str {
    self.as_str()
  }
}

impl fmt::Display for PkceChallenge {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(self.as_str())
  }
}

impl fmt::Debug for PkceChallenge {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_tuple("PkceChallenge")
      .field(&self.as_str())
      .finish()
  }
}

/// An RFC 7636 `S256` PKCE verifier/challenge pair.
///
/// Persist [`Self::verifier`] with your pending login flow and pass [`Self::challenge`] into
/// [`crate::Rath::authorization_url`].
#[derive(Clone, PartialEq, Eq)]
pub struct PkcePair {
  verifier: PkceVerifier,
  challenge: PkceChallenge,
}

impl PkcePair {
  /// Generates a fresh 256-bit random [`PkceVerifier`] and its stack-encoded `S256` [`PkceChallenge`].
  #[must_use]
  pub fn generate() -> Self {
    Self::from_verifier(PkceVerifier::generate())
  }

  /// Derives the `S256` challenge for a validated [`PkceVerifier`].
  #[must_use]
  pub fn from_verifier(verifier: PkceVerifier) -> Self {
    let challenge = verifier.challenge();
    Self {
      verifier,
      challenge,
    }
  }

  /// Returns the secret PKCE code verifier to persist for the token exchange step.
  #[must_use]
  pub const fn verifier(&self) -> &PkceVerifier {
    &self.verifier
  }

  /// Returns the public `S256` code challenge sent during authorization.
  #[must_use]
  pub const fn challenge(&self) -> PkceChallenge {
    self.challenge
  }

  /// Splits this pair into its `(PkceChallenge, PkceVerifier)` components.
  #[must_use]
  pub fn into_parts(self) -> (PkceChallenge, PkceVerifier) {
    (self.challenge, self.verifier)
  }
}

impl fmt::Debug for PkcePair {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("PkcePair")
      .field("verifier", &"[REDACTED]")
      .field("challenge", &self.challenge.as_str())
      .finish()
  }
}

#[cfg(test)]
mod tests {
  use super::{CsrfState, Nonce, PkceChallenge, PkcePair, PkceVerifier};
  use crate::error::RathError;

  #[test]
  fn pkce_uses_the_rfc7636_s256_example_and_validates_bounds() {
    let verifier =
      PkceVerifier::new("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").expect("valid verifier");
    let challenge = PkceChallenge::from_verifier(&verifier);
    assert_eq!(
      challenge.as_str(),
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );

    let pair = PkcePair::from_verifier(verifier.clone());
    assert_eq!(pair.verifier(), &verifier);
    assert_eq!(pair.challenge(), challenge);
    let rendered = format!("{pair:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains(verifier.as_str()));

    assert_eq!(
      PkceVerifier::new("a".repeat(42)).err(),
      Some(RathError::InvalidFlow)
    );
    assert_eq!(
      PkceVerifier::new("a".repeat(129)).err(),
      Some(RathError::InvalidFlow)
    );
    assert_eq!(
      PkceVerifier::new(format!("{}!", "a".repeat(42))).err(),
      Some(RathError::InvalidFlow)
    );
    assert!(PkceVerifier::new("a".repeat(128)).is_ok());
  }

  #[test]
  fn generated_protocol_tokens_are_distinct_url_safe_and_redacted() {
    let s1 = CsrfState::generate();
    let s2 = CsrfState::generate();
    assert_eq!(s1.as_str().len(), 43);
    assert_ne!(s1, s2);
    assert!(!format!("{s1:?}").contains(s1.as_str()));
    assert_eq!(CsrfState::new("").err(), Some(RathError::InvalidFlow));
    assert_eq!(CsrfState::new("a\nb").err(), Some(RathError::InvalidFlow));

    let n1 = Nonce::generate();
    let n2 = Nonce::generate();
    assert_eq!(n1.as_str().len(), 43);
    assert_ne!(n1, n2);
    assert!(!format!("{n1:?}").contains(n1.as_str()));
    assert_eq!(Nonce::new("").err(), Some(RathError::InvalidFlow));

    let pair = PkcePair::generate();
    assert_eq!(pair.verifier().as_str().len(), 43);
    assert_eq!(pair.challenge(), pair.verifier().challenge());
  }
}
