#!/usr/bin/env bash
# CI entry point: ./scripts/ci.sh changed|gate
set -euo pipefail

mode="${1:-changed}"
case "$mode" in changed | gate) ;; *)
  echo "usage: $0 changed|gate" >&2
  exit 2
  ;;
esac

echo "toolchain: $(rustc --version) / $(cargo --version)"
if ! cargo metadata --locked --format-version 1 >/dev/null 2>&1; then
  # Cargo.lock is missing or does not match Cargo.toml: let cargo repair it and print it
  # into this log (no artifact is uploaded), so it can be committed.
  cargo metadata --format-version 1 >/dev/null
  echo "::error::Cargo.lock is missing or out of date; the repaired file is printed below (base64, 200 columns); commit it"
  echo "-----BEGIN CARGO.LOCK BASE64-----"
  base64 -w0 Cargo.lock | fold -w 200
  echo
  echo "-----END CARGO.LOCK BASE64-----"
  exit 1
fi

# Run every check and report all failures at once (one CI round trip per fix batch).
fail=0
if ! cargo fmt --check >/dev/null 2>&1; then
  echo "::error::cargo fmt --check failed; patch that would fix it follows"
  cargo fmt
  git --no-pager diff
  fail=1
fi
cargo clippy --all-targets --locked -- -D warnings || fail=1
cargo test --locked --no-fail-fast || fail=1
if [ "$fail" -ne 0 ]; then
  echo "::error::one or more checks failed"
  exit 1
fi

if [ "$mode" = "gate" ]; then
  # Release readiness: the dependency tree has no openssl / native-tls (rustls only) and the
  # crate packages and verifies for crates.io.
  if cargo tree --locked --target all -e normal,build --prefix none | grep -E '^(openssl|openssl-sys|native-tls|hyper-tls) '; then
    echo "::error::openssl or native-tls is in the dependency tree"
    exit 1
  fi
  cargo publish --dry-run --locked
  docker run --rm -v "$PWD:/repo:ro" ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f \
    dir /repo --redact --exit-code 1 --verbose
  docker run --rm -v "$PWD:/repo:ro" ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f \
    git /repo --redact --exit-code 1 --verbose
fi
