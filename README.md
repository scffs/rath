# rath

[![CI](https://github.com/scffs/rath/actions/workflows/ci.yml/badge.svg)](https://github.com/scffs/rath/actions/workflows/ci.yml)
[![Rust coverage](https://github.com/scffs/rath/actions/workflows/rust-coverage.yml/badge.svg)](https://github.com/scffs/rath/actions/workflows/rust-coverage.yml)
[![RustSec audit](https://github.com/scffs/rath/actions/workflows/rustsec.yml/badge.svg)](https://github.com/scffs/rath/actions/workflows/rustsec.yml)
[![Rust distribution](https://github.com/scffs/rath/actions/workflows/rust-distribution.yml/badge.svg)](https://github.com/scffs/rath/actions/workflows/rust-distribution.yml)

Async OAuth 2.0 and OIDC login client for Rust (`Rust + OAuth`).

`rath` handles the external OAuth 2.0 / OIDC protocol layer — typed CSRF/PKCE/nonce primitives, authorization URL generation with RFC 7636 PKCE (`S256`), hardened server-to-server token exchange, OIDC ID-token signature verification with single-flight JWKS caching, token refresh/revocation, and normalized identity extraction — while leaving session persistence, cookies, and user models under your application's control.

## Supported providers

| Provider | Feature / Config | Protocol & Highlights |
| --- | --- | --- |
| **Telegram Login** | `telegram` (`oidc`) / `TelegramConfig` | OIDC (`RS256`, `ES256`, `EdDSA`), single-flight JWKS caching (`Arc<DecodingKey>`, `ETag`/`304`, LKG fallback), Bot API numeric `id`, `phone_number`, direct `verify_telegram_id_token` for integrations that return the server-issued nonce |
| **Yandex ID** | `yandex` / `YandexConfig` | OAuth 2.0 (`oauth.yandex.ru` / `oauth.yandex.com`), confidential & public PKCE-only modes, optional `Authorization: Basic`, configurable `scopes` & `optional_scopes`, `default_email`/`default_phone`, validated avatar URLs, `refresh_token`, `revoke_token` |
| **VK ID** | `vkid` / `VkIdConfig` | OAuth 2.1 PKCE (`id.vk.ru`) with branded sub-providers (`VkId`, `OkRu`, `MailRu`), strict form-body transport, confidential `service_token` + `client_ip`, `lang_id`/`scheme`/`prompt`, `email`/`phone`/`verified`, `refresh_token`, `revoke_token`, `logout_vkid` |
| **GitHub** | `github` / `GithubConfig` | OAuth Apps & GitHub Apps (`Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`), PKCE `S256` (optional opt-out for legacy GHES), `with_enterprise_base_url`, primary verified email resolution via `/user/emails`, `403` rate-limit detection, rotating `refresh_token` |

## Feature flags

The quick start uses the default features, which enable all four providers and `reqwest-rustls`. To build for GitHub alone, disable defaults and pick a TLS backend for HTTPS (`reqwest-rustls` or `reqwest-native-tls`). This example omits the OIDC dependency `jsonwebtoken`.

```toml
[dependencies]
rath = { git = "https://github.com/scffs/rath", tag = "v0.1.3", default-features = false, features = ["github", "reqwest-rustls"] }
```

| Feature | Enables |
| --- | --- |
| `default` | `telegram`, `yandex`, `vkid`, `github`, `reqwest-rustls` |
| `telegram` | Telegram Login OIDC provider (implies `oidc`) |
| `oidc` | `jwks` module (`jsonwebtoken`, `tokio`, `async-trait`, `serde_json/raw_value`) |
| `yandex` | Yandex ID provider |
| `vkid` | VK ID (VK / OK.ru / Mail.ru) provider |
| `github` | GitHub OAuth / GitHub Apps provider |
| `reqwest-rustls` | `reqwest` Rustls TLS backend |
| `reqwest-native-tls` | `reqwest` native TLS backend |
| `socks` | `socks5://` and `socks5h://` proxy support (HTTP/HTTPS proxies work without this feature) |

## Quick start

### 1. Build the client and start an authorization flow

```rust
use rath::{
  AuthorizationFlow, AuthorizationStart, GithubConfig, ProviderKind, Rath, TelegramConfig, VkIdConfig, VkIdService,
  YandexConfig,
};

fn build_client() -> Result<Rath, rath::RathError> {
  Rath::builder()
    .telegram(TelegramConfig::new("tg-client-id", "tg-client-secret"))
    .yandex(YandexConfig::new("yandex-client-id", "yandex-client-secret"))
    .vkid(VkIdConfig::new("vkid-app-id").with_service_token("vkid-service-token"))
    .github(
      GithubConfig::new("gh-client-id", "gh-client-secret")
        .with_scopes(["read:user", "user:email"])
        .with_fetch_primary_email(true)
        .with_user_agent("my-app"),
    )
    .build()
}

fn start_login(auth: &Rath) -> Result<AuthorizationFlow, rath::RathError> {
  assert!(auth.is_enabled(ProviderKind::VkId));

  // Generates CsrfState, PkceVerifier, and (for Telegram) Nonce in one call.
  // Persist flow.state, flow.pkce_verifier, and flow.nonce server-side.
  // Return an HTTP redirect to flow.url. Keep the query string out of logs.
  auth.start_authorization(
    &AuthorizationStart::vkid(VkIdService::OkRu),
    "https://app.example/auth/vkid/callback",
  )
}
```

Only put public options in `extra_params`. Pass each name once, except for `resource` indicators. Rath rejects duplicate names, reserved fields and token credentials before building the redirect.

Telegram redirects require `openid`. With only `EdDSA` enabled, set `.with_scopes(["openid"])`. The ID token must have an issuance time before its expiration. Rath allows up to 60 seconds of clock skew for future issuance times.

For GitHub OAuth Apps, include `user:email` or `user` when requesting the primary email. For GitHub Apps, grant the account permission and use `.without_scopes()` or `.with_scopes(["offline_access"])`. Rath skips `/user/emails` if the token or the profile's `X-OAuth-Scopes` header excludes email access. If an app has no explicit OAuth grant and GitHub denies access to the first email page, login succeeds without an email. Rate limits still require a new login. The lookup shares a 14-second timeout and a 128 KiB response limit across all pages.

Use `RathBuilder::http_client(reqwest::Client)` to reuse an application HTTP client pool across direct providers. Disable redirects and set a request timeout on the supplied client. Use `Rath::authorization_url(AuthorizationRequest { .. })` when managing `CsrfState`, `PkcePair`, and `Nonce` explicitly.

### 2. Parse the callback and exchange for an `ExchangeResult`

Pass the original decoded query pairs so duplicate fields remain detectable. `parse_callback_with_state` checks the stored state on success, user cancellation, and provider errors. The lower-level `parse_callback` leaves state comparison to the application.

```rust
use rath::{
  CsrfState, ExchangeRequest, ExchangeResult, Nonce, PkceVerifier, ProviderKind, Rath,
  parse_callback_with_state,
};

async fn finish_login(
  auth: &Rath,
  query_pairs: &[(&str, &str)],
  expected_state: &CsrfState,
  pkce_verifier: &PkceVerifier,
  nonce: Option<&Nonce>,
) -> Result<ExchangeResult, rath::RathError> {
  let callback =
    parse_callback_with_state(ProviderKind::VkId, query_pairs.iter().copied(), expected_state)?;

  let mut request = ExchangeRequest::new(
    &callback,
    "https://app.example/auth/vkid/callback",
    expected_state,
    pkce_verifier,
  );
  if let Some(n) = nonce {
    request = request.with_nonce(n);
  }

  // `result.identity` holds normalized profile fields; `result.tokens` holds SecretString tokens
  // (safely dropped and zeroized if you only need login identity).
  auth.exchange(request).await
}
```

If `exchange` returns `AuthorizationRestartRequired`, the provider issued tokens but an identity request failed. Start a new login. Never replay a redeemed code. A network timeout can also leave the exchange outcome unknown.

Only `email_verified == Some(true)` indicates explicit verification. Yandex ID returns a contact address without a verification flag, so Rath leaves `email_verified` as `None`.

### 3. Refresh tokens and end sessions

- **VK ID** requires the callback `device_id` for exchange and refresh. Save it with the latest refresh token. VK ID [rotates refresh tokens and sets their lifetime to 180 days](https://id.vk.ru/about/business/go/docs/ru/vkid/latest/vk-id/connection/tokens/refresh-token). Pass `client_ip` only with a configured `service_token`. For a custom PKCE verifier use letters, digits, `-` and `_`. Rath rejects other VK ID verifier characters and IP binding without a service token before sending the request. For refresh, Rath generates a fresh `state` unless you supply one and checks the returned value. Both `revoke_token` and `logout_vkid` require `{"response":1}`. VK ID account restrictions (`access_denied`) return `ProviderRejected`.
- **Yandex ID** reports the same lifetime for both tokens when it issues a refresh token. Required scopes take precedence over configured optional scopes. Revocation needs a confidential client and a token issued for a `device_id`.
- **GitHub** rotates refresh tokens. Store the new token and omit `RefreshTokenRequest::with_scopes`. Requesting a scope change returns `UnsupportedOperation` before the token is sent.

## JWKS caching

Reuse the same `Rath` client across logins. Its resolver accounts for `Age` and respects `no-store`, `no-cache`, and `must-revalidate`. During an outage, eligible cached keys remain usable for up to 24 hours after expiry. Time already spent stale upstream counts toward that limit.

A missing `kid` triggers a refresh. While the document stays fresh, the resolver remembers up to 16 missing IDs of at most 256 bytes each for five seconds. A key published under a recently missing ID may take that long to appear. A new ID can trigger an immediate lookup.

The HTTP resolver allows 14 seconds for waiting on another refresh, downloading the document and retrying an inconsistent `ETag`. When a queued caller times out, another waiting caller can finish the same download within its original deadline. A `no-store` response serves only one caller. Cancelling the last waiter drops the unfinished request. Custom `JwksFetcher` implementations can opt into this shared deadline with `refresh_timeout` or manage timeouts themselves.

## Security & performance highlights

- **Typed protocol primitives**: `CsrfState`, `Nonce`, `PkceVerifier` (RFC 7636 `43..=128` validated, `SecretString`-backed), and stack-allocated 43-byte `PkceChallenge` (`0` heap allocs) prevent parameter-swap bugs and secret leaks.
- **Zero-copy deserialization & low-allocation hot paths**: single-chunk `Bytes` response fast-path, direct query encoding on a copy of the parsed authorization endpoint, borrowed `#[derive(Deserialize)]` structs (no `serde_json::Value` DOM), `&RawValue` JWKS parsing, cached `Arc<DecodingKey>`, and pre-built `Validation` / `HeaderValue`s.
- **Hardened HTTP transport**: redirects disabled, explicit connect/read/total timeouts, bounded streaming response reads, `403` rate-limit detection, typed `OAuthErrorCode` & `RathError::is_retryable()`, and isolated per-provider proxies.

## Development

With [mise](https://mise.jdx.dev/) and [rustup](https://rustup.rs/) installed, run these commands from the checkout. On Windows, use Git Bash.

```sh
mise trust
mise install
mise exec -- just setup
mise exec -- just check
```

`just setup` installs the stable Rust components (`clippy`, `rustfmt`) and configures Git hooks via `prek` from `.pre-commit-config.yaml`.

- `just check` — formatting checks (main + `fuzz/`), strict Clippy (`-D warnings`), tests + doctests, and `rustdoc -D warnings`
- `just coverage` — HTML coverage report at `target/llvm-cov/html/index.html`
- `just miri` — strict-isolation Miri run on `tests/pure_contracts.rs`
- `just mutants` — `cargo-mutants` mutation testing
- `just audit` — RustSec audit on `Cargo.lock` and `fuzz/Cargo.lock`

See [`fuzz/README.md`](fuzz/README.md) for running the libFuzzer AddressSanitizer targets locally.

## License

Licensed under the [MIT License](LICENSE).
