#!/usr/bin/env bash
# CI entry point: ./scripts/ci.sh changed|gate
set -euo pipefail

mode="${1:-changed}"
case "$mode" in changed | gate) ;; *)
  echo "usage: $0 changed|gate" >&2
  exit 2
  ;;
esac

if [ ! -f Cargo.lock ]; then
  cargo generate-lockfile
  echo "::error::Cargo.lock is missing; generated one (see artifact) - commit it"
  exit 1
fi

if ! cargo fmt --check; then
  echo "::error::cargo fmt --check failed; patch that would fix it follows"
  cargo fmt
  git --no-pager diff
  exit 1
fi
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked

if [ "$mode" = "gate" ]; then
  docker run --rm -v "$PWD:/repo:ro" ghcr.io/gitleaks/gitleaks:latest \
    dir /repo --redact --exit-code 1 --verbose
  docker run --rm -v "$PWD:/repo:ro" ghcr.io/gitleaks/gitleaks:latest \
    git /repo --redact --exit-code 1 --verbose
fi
