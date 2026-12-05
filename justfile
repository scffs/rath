[private]
default:
    @just --list

# Install Rust components and Git hooks for this checkout.
setup:
    rustup toolchain install stable --profile minimal --no-self-update --no-update
    rustup component add --toolchain stable clippy rustfmt
    prek install

# Apply Rust formatting.
fmt:
    cargo +stable fmt --all
    cargo +stable fmt --manifest-path fuzz/Cargo.toml --all

# Check Rust formatting.
fmt-check:
    cargo +stable fmt --all -- --check
    cargo +stable fmt --manifest-path fuzz/Cargo.toml --all -- --check

# Run strict Clippy with the project's configured lints.
lint:
    cargo +stable clippy --locked --all-targets -- -D warnings

# Run the Rust tests, optionally passing selectors and flags to Cargo.
[positional-arguments]
test *args:
    cargo +stable test --locked "$@"

# Build library documentation with warnings denied.
doc:
    cargo +stable rustdoc --locked --lib -- -D warnings

# Run the local quality gate used by the pre-push hook.
check: fmt-check lint test doc

# Write line coverage to target/llvm-cov/html/index.html.
coverage:
    cargo +stable llvm-cov --locked --html

# Run Miri on the pure synchronous contract suite.
miri:
    RUSTFLAGS='--cfg sha2_backend="soft"' cargo +nightly miri test --locked --test pure_contracts

# Run cargo-mutants, optionally passing filters.
[positional-arguments]
mutants *args:
    cargo +stable mutants "$@"

# Audit Cargo.lock and fuzz/Cargo.lock against RustSec.
audit:
    cargo +stable audit --file Cargo.lock
    cargo +stable audit --file fuzz/Cargo.lock --no-fetch
