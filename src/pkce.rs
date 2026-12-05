//! RFC 7636 S256 PKCE helpers and URL-safe random token generation.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngExt as _;
use sha2::{Digest as _, Sha256};

const TOKEN_BYTES: usize = 32;

/// Generates a 256-bit cryptographically random URL-safe base64 token (43 characters).
///
/// Use this to create per-flow OAuth `state`, OIDC `nonce`, or PKCE `verifier` values.
#[must_use]
pub fn random_token() -> String {
  let mut bytes = [0_u8; TOKEN_BYTES];
  rand::rng().fill(&mut bytes);
  URL_SAFE_NO_PAD.encode(bytes)
}

/// Computes the RFC 7636 `S256` code challenge (`BASE64URL(SHA256(verifier))`).
#[must_use]
pub fn pkce_challenge(verifier: &str) -> String {
  URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// An RFC 7636 S256 PKCE verifier/challenge pair.
///
/// Store `verifier()` alongside the OAuth flow state on your server and send `challenge()`
/// (computed automatically by [`crate::Rath::authorization_url`]) in the redirect request.
#[derive(Clone, PartialEq, Eq)]
pub struct PkcePair {
  verifier: String,
  challenge: String,
}

impl PkcePair {
  /// Generates a fresh 256-bit random verifier and its `S256` challenge.
  #[must_use]
  pub fn generate() -> Self {
    Self::from_verifier(random_token())
  }

  /// Derives the `S256` challenge for a caller-supplied verifier.
  #[must_use]
  pub fn from_verifier(verifier: impl Into<String>) -> Self {
    let verifier = verifier.into();
    let challenge = pkce_challenge(&verifier);
    Self {
      verifier,
      challenge,
    }
  }

  /// Returns the secret PKCE code verifier to persist for the token exchange step.
  #[must_use]
  pub fn verifier(&self) -> &str {
    &self.verifier
  }

  /// Returns the public `S256` code challenge sent during authorization.
  #[must_use]
  pub fn challenge(&self) -> &str {
    &self.challenge
  }
}

impl std::fmt::Debug for PkcePair {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("PkcePair")
      .field("verifier", &"[REDACTED]")
      .field("challenge", &self.challenge)
      .finish()
  }
}

#[cfg(test)]
mod tests {
  use super::{PkcePair, pkce_challenge, random_token};

  #[test]
  fn pkce_uses_the_rfc7636_s256_example() {
    assert_eq!(
      pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );

    let pair = PkcePair::from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    assert_eq!(
      pair.verifier(),
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    );
    assert_eq!(
      pair.challenge(),
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    let rendered = format!("{pair:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains(pair.verifier()));
  }

  #[test]
  fn generated_tokens_and_pkce_pairs_are_url_safe_and_distinct() {
    let first = random_token();
    let second = random_token();
    assert_eq!(first.len(), 43);
    assert_ne!(first, second);
    assert!(
      first
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    );

    let generated = PkcePair::generate();
    assert_eq!(generated.verifier().len(), 43);
    assert_eq!(generated.challenge(), pkce_challenge(generated.verifier()));
  }
}
