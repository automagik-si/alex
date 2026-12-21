#!/usr/bin/env bash
set -euo pipefail

# Fast local hx470 verification gate for Alex (replaces 25-30m GitHub CI waits).
# Runs on local hardware (~60-90s with warm Cargo cache) and keeps all caches
# inside the repo target dir + /tmp so system partitions stay clean.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BASE_REF="${LOCAL_GATE_BASE_REF:-origin/dev}"
SKIP_WEB=0
SKIP_RUST=0
STRICT_CORE_BLOAT=0
INSTALL_BIN=0

usage() {
  cat <<'EOF'
Usage: scripts/local-gate.sh [OPTIONS]

Fast local verification gate for Alex (Rust + Web + PQ TLS + Core bloat).

Options:
  -h, --help                Show this help and exit
  --base <ref>              Base git ref for Core bloat diff check (default: origin/dev)
  --strict-core-bloat       Fail if crates/alex-harness/Cargo.toml or Cargo.lock changed vs --base
  --skip-rust               Skip Rust checks/tests
  --skip-web                Skip apps/web build, vendor, guards, and bun tests
  --install-bin             Build release `alex` binary and install atomically to ~/.local/bin/alex
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --base) BASE_REF="$2"; shift 2 ;;
    --strict-core-bloat) STRICT_CORE_BLOAT=1; shift ;;
    --skip-rust) SKIP_RUST=1; shift ;;
    --skip-web) SKIP_WEB=1; shift ;;
    --install-bin) INSTALL_BIN=1; shift ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

log() { printf '\n\033[1;36m==> [local-gate]\033[0m %s\n' "$*"; }

cd "$REPO_ROOT"
T0="$(date +%s)"

log "1/5 Shell & Core bloat check (base=${BASE_REF})"
bash -n install.sh
bash -n scripts/pitstop-build.sh
bash -n scripts/local-gate.sh
if git rev-parse --verify "$BASE_REF" >/dev/null 2>&1; then
  BLOAT_DIFF="$(git diff --stat "$BASE_REF" -- crates/alex-harness/Cargo.toml Cargo.toml Cargo.lock)"
  if [[ -n "$BLOAT_DIFF" ]]; then
    echo "$BLOAT_DIFF"
    if [[ "$STRICT_CORE_BLOAT" -eq 1 ]]; then
      echo "ERROR: Core Cargo manifest/lockfile changed under --strict-core-bloat" >&2
      exit 1
    fi
  else
    echo "0 B Core manifest/lockfile bloat vs ${BASE_REF}"
  fi
fi

if [[ "$SKIP_RUST" -eq 0 ]]; then
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
  export CARGO_BUILD_BUILD_DIR="${CARGO_BUILD_BUILD_DIR:-${CARGO_TARGET_DIR}}"
  CARGO_CFG_ARG="--config"
  CARGO_CFG_VAL="build.build-dir=\"${CARGO_TARGET_DIR}\""

  log "2/5 PQ TLS 1.3 gate (zero rustls -> ring edge)"
  if (cargo "$CARGO_CFG_ARG" "$CARGO_CFG_VAL" tree -e features -i ring 2>/dev/null || true) | grep -q 'rustls'; then
    echo "ERROR: rustls -> ring feature edge detected; rustls must use aws_lc_rs!" >&2
    exit 1
  fi
  echo "PQ TLS 1.3 gate: PASS"

  log "3/5 Rust tests (alex-tui, alex-harness, alex-serve + escape_velocity_e2e)"
  cargo "$CARGO_CFG_ARG" "$CARGO_CFG_VAL" test -p alex-tui --lib
  cargo "$CARGO_CFG_ARG" "$CARGO_CFG_VAL" test -p alex-harness --lib
  cargo "$CARGO_CFG_ARG" "$CARGO_CFG_VAL" test -p alex-harness --bin alex
  cargo "$CARGO_CFG_ARG" "$CARGO_CFG_VAL" test -p alex-serve --lib
  cargo "$CARGO_CFG_ARG" "$CARGO_CFG_VAL" check -p alex-serve --features mounts,live-tsx
  cargo "$CARGO_CFG_ARG" "$CARGO_CFG_VAL" test -p alex-serve --features mounts,live-tsx --test escape_velocity_e2e

  if [[ "$INSTALL_BIN" -eq 1 ]]; then
    log "3b/5 Building release alex binary -> ~/.local/bin/alex"
    cargo "$CARGO_CFG_ARG" "$CARGO_CFG_VAL" build --release -p alex-harness --bin alex
    mkdir -p "$HOME/.local/bin"
    install -m 0755 "${CARGO_TARGET_DIR}/release/alex" "$HOME/.local/bin/alex.new"
    mv -f "$HOME/.local/bin/alex.new" "$HOME/.local/bin/alex"
    "$HOME/.local/bin/alex" --version
  fi
fi

if [[ "$SKIP_WEB" -eq 0 ]]; then
  log "4/5 Web build, vendor ESM, RFC 0007 guards, and bun tests"
  (
    cd "${REPO_ROOT}/apps/web"
    export npm_config_cache="${npm_config_cache:-/tmp/npm-cache}"
    export BUN_INSTALL_CACHE_DIR="${BUN_INSTALL_CACHE_DIR:-/tmp/bun-cache}"
    npm run build
    npm run build:vendor
    node scripts/test-rfc0007-guards.mjs
    bun test scripts/
  )
fi

T1="$(date +%s)"
log "5/5 LOCAL GATE GREEN in $((T1 - T0))s"
