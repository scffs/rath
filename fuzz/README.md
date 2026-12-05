# rath fuzzing

This package holds libFuzzer targets that exercise `rath`'s untrusted-input
parsing and state-machine surfaces without performing any network I/O.

Run the same bounded AddressSanitizer check that CI uses from the repository root:

```sh
rustup toolchain install nightly --profile minimal --component rust-src
cargo +stable install cargo-fuzz --locked --version 0.13.2
cargo +nightly fetch --manifest-path fuzz/Cargo.toml --locked
mkdir -p fuzz/corpus/jwks_resolver
cargo +nightly fuzz run jwks_resolver fuzz/corpus/jwks_resolver fuzz/seeds/jwks_resolver -- -max_total_time=30 -max_len=4096 -verbosity=0 -print_final_stats=1
```

CI discovers every target with `cargo +nightly fuzz list` and requires a seed
directory with at least one file per target. Generated inputs go into ignored
corpus directories. Each target gets its own 30-second budget on pull requests
and 120 seconds on scheduled runs.

| Target | Seed input |
| --- | --- |
| `auth_url_generation` | One selector byte picking a provider (or VK ID sub-provider) followed by NUL-delimited `redirect_uri`, `state`, `pkce_verifier`, and `nonce` strings. Verifies query encoding round-trip (`response_type`, `redirect_uri`, `state`, `code_challenge_method=S256`, `code_challenge`) for valid typed inputs across all four providers. |
| `config_validation` | One selector byte choosing the provider followed by NUL-delimited credential, endpoint URL, proxy URL, and user-agent strings. Verifies build-time validation never panics and `Rath` `Debug` output never leaks client or proxy secrets. |
| `jwks_resolver` | A scripted sequence of fetch steps (outcome selector, `max_age`, `etag`, clock step, `kid`, and arbitrary JWKS JSON bytes) driven through `JwksResolver::with_clock` (`resolve` and `resolve_for_algorithm`) on a single-threaded Tokio runtime. Exercises JSON/JWK parsing, `RS256`/`ES256`/`EdDSA` key decoding, TTL clamping, ETag updates, backoff, and last-known-good state transitions. |
| `pkce_and_types` | Arbitrary UTF-8/bytes fed into `PkceVerifier::new` / `challenge`, `PkcePair`, `CsrfState::new`, `Nonce::new`, `OAuthErrorCode::from_wire`, `ProviderKind::from_str` + serde JSON, `VkIdService::from_str`, `parse_callback`, and `CallbackCode` `Debug` redaction. |
