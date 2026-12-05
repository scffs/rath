# rath

[![CI](https://github.com/scffs/rath/actions/workflows/ci.yml/badge.svg)](https://github.com/scffs/rath/actions/workflows/ci.yml)
[![Rust coverage](https://github.com/scffs/rath/actions/workflows/rust-coverage.yml/badge.svg)](https://github.com/scffs/rath/actions/workflows/rust-coverage.yml)
[![RustSec audit](https://github.com/scffs/rath/actions/workflows/rustsec.yml/badge.svg)](https://github.com/scffs/rath/actions/workflows/rustsec.yml)
[![Rust distribution](https://github.com/scffs/rath/actions/workflows/rust-distribution.yml/badge.svg)](https://github.com/scffs/rath/actions/workflows/rust-distribution.yml)

Async OAuth 2.0 and OIDC login client for Rust (`Rust + OAuth`).

`rath` handles the external OAuth 2.0 / OIDC login protocol layer — authorization URL generation with RFC 7636 PKCE (`S256`), hardened server-to-server token exchange, OIDC ID-token signature verification with single-flight JWKS caching, and normalized identity extraction — while leaving session persistence, CSRF/PKCE/nonce storage, cookies, and user models under your application's control.

## Supported providers

| Provider | Config / Variant | Protocol & Notes |
| --- | --- | --- |
| **Telegram Login** | `TelegramConfig` / `ProviderKind::Telegram` | OIDC (`openid profile`), PKCE `S256`, pinned `RS256` ID-token verification with single-flight JWKS caching, `ETag` revalidation, bounded last-known-good fallback, and optional HTTP/HTTPS/SOCKS5 proxy |
| **Yandex ID** | `YandexConfig` / `ProviderKind::Yandex` | OAuth 2.0 (`login:info login:avatar`), PKCE `S256`, `OAuth` profile lookup, validated Yandex avatar URL construction |
| **VK ID** | `VkIdConfig` / `ProviderKind::VkId` | Public-client PKCE OAuth 2.1 with branded sub-provider selection (`VkIdService::VkId`, `VkIdService::OkRu`, `VkIdService::MailRu`), `device_id` and `state` validation |
| **GitHub** | `GithubConfig` / `ProviderKind::Github` | OAuth 2.0 (`read:user`), PKCE `S256`, configurable `User-Agent`, HTTP 200 OAuth error classification |

## Security & transport highlights

- **PKCE `S256` everywhere** (`PkcePair`, `pkce_challenge`, `random_token`).
- **Hardened HTTP transport**: redirects disabled, explicit connect/read/total timeouts, bounded streaming response reads, no implicit environment proxy leakage (`no_proxy` unless configured per provider).
- **Config validation at build time**: rejects blank or `CHANGEME*` placeholder credentials, duplicate providers, malformed proxies, and non-HTTPS (non-loopback) endpoints.
- **Secret hygiene**: client secrets and proxy URLs use `secrecy::SecretString`; callback codes and PKCE verifiers are redacted in `Debug`; provider access/refresh tokens are discarded after `VerifiedIdentity` extraction.
- **Resilient JWKS resolver**: single-flight refresh, `Cache-Control: max-age` and `ETag`/`304 Not Modified` support, failure backoff, bounded last-known-good fallback, and injectable `JwksFetcher` / `MonotonicClock` traits for deterministic tests.

## Installation

Add `rath` as a git dependency in your `Cargo.toml`:

```toml
[dependencies]
rath = { git = "https://github.com/scffs/rath", branch = "main" }
```

## Quick start

### 1. Build the client and generate an authorization redirect

```rust
use rath::{
  AuthorizationRequest, AuthorizationStart, GithubConfig, PkcePair, ProviderKind, Rath,
  TelegramConfig, VkIdConfig, VkIdService, YandexConfig, random_token,
};

fn build_client() -> Result<Rath, rath::RathError> {
  Rath::builder()
    .telegram(TelegramConfig::new("tg-client-id", "tg-client-secret"))
    .yandex(YandexConfig::new("yandex-client-id", "yandex-client-secret"))
    .vkid(VkIdConfig::new("vkid-app-id"))
    .github(GithubConfig::new("gh-client-id", "gh-client-secret").with_user_agent("my-app"))
    .build()
}

fn start_login(auth: &Rath) -> Result<(), rath::RathError> {
  assert!(auth.is_enabled(ProviderKind::VkId));

  // Persist `state`, `pkce.verifier()`, and `nonce` with your pending login flow.
  let pkce = PkcePair::generate();
  let state = random_token();
  let nonce = random_token();

  let redirect_url = auth.authorization_url(AuthorizationRequest {
    start: AuthorizationStart::VkId {
      service: VkIdService::OkRu,
    },
    redirect_uri: "https://app.example/auth/vkid/callback",
    state: &state,
    pkce_verifier: pkce.verifier(),
    nonce: &nonce,
  })?;

  println!("Redirect user to: {redirect_url}");
  Ok(())
}
```

For config-file-driven registration, pass an iterator of `ProviderConfig` values to `Rath::from_configs(...)`.

### 2. Exchange the callback for a `VerifiedIdentity`

After validating the returned `state` against your stored login flow, exchange the callback code:

```rust
use rath::{CallbackCode, ExchangeRequest, Rath, VerifiedIdentity};

async fn finish_login(
  auth: &Rath,
  code: String,
  device_id: Option<String>,
  state: &str,
  pkce_verifier: &str,
  nonce: &str,
) -> Result<VerifiedIdentity, rath::RathError> {
  let callback = CallbackCode::VkId { code, device_id };
  auth
    .exchange(ExchangeRequest {
      callback: &callback,
      redirect_uri: "https://app.example/auth/vkid/callback",
      state,
      pkce_verifier,
      nonce,
    })
    .await
}
```

## Extending with more providers

`rath` keeps a compact typed surface (`ProviderConfig`, `ProviderKind`, `AuthorizationStart`, `CallbackCode`) so additional OAuth 2.0 and OIDC providers can be added cleanly behind the same `Rath` facade without coupling application code to upstream protocol quirks.

## Development

With [mise](https://mise.jdx.dev/) and [rustup](https://rustup.rs/) installed, run these commands from the checkout. On Windows, use Git Bash.

```sh
mise trust
mise install
mise exec -- just setup
mise exec -- just check
```

`just setup` installs the stable Rust components (`clippy`, `rustfmt`) and configures the repository's Git hooks via `prek` from `.pre-commit-config.yaml`. The `pre-commit` hook checks formatting for Rust changes across the main crate and `fuzz/`, and the `pre-push` hook runs the full local quality gate (`just check`).

Use `mise exec -- just` to list all available recipes:

- `just check` — runs formatting checks, strict Clippy (`-D warnings`), full unit/integration/doc test suites, and rustdoc (`-D warnings`)
- `just coverage` — writes an HTML coverage report to `target/llvm-cov/html/index.html` (requires `llvm-tools-preview` and `cargo-llvm-cov`)
- `just miri` — runs Miri under strict isolation on `tests/pure_contracts.rs`
- `just mutants` — runs `cargo-mutants` mutation testing (also sharded weekly and run on PR diffs in the Robustness workflow)
- `just audit` — audits `Cargo.lock` and `fuzz/Cargo.lock` with `cargo-audit`

See [`fuzz/README.md`](fuzz/README.md) for running the libFuzzer AddressSanitizer targets locally.

## License

Licensed under the [MIT License](LICENSE).
