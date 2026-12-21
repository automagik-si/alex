#!/usr/bin/env bash
set -euo pipefail

# Fast local Firecracker pitstop build helper for `alex-hands` (and optional `alex-serve`).
# Produces:
#   1. Static `x86_64-unknown-linux-musl` `alex-hands` binary (LTO=off, fast profile)
#   2. Optional Debian 12 (glibc 2.36) `alex-serve --features mounts` via reusable Incus container
#   3. Optional digest-pinned local OCI image layout (layering binaries at `/usr/local/bin/`)
#   4. Optional signed `alex-organ` bundle (`alex-organ.toml`, `SHA256SUMS`, `mounts.json`, `policy.json`)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
CODEGEN_UNITS="${PITSTOP_CODEGEN_UNITS:-16}"
RUST_CHANNEL_DEFAULT="1.94.0"

RUST_CHANNEL="$RUST_CHANNEL_DEFAULT"
if [[ -f "${REPO_ROOT}/rust-toolchain.toml" ]]; then
  parsed_channel="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/{print $2; exit}' "${REPO_ROOT}/rust-toolchain.toml" || true)"
  if [[ -n "$parsed_channel" ]]; then
    RUST_CHANNEL="$parsed_channel"
  fi
fi

GIT_SHA="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)"
if [[ "$GIT_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  SUBSTRATE_REV="$GIT_SHA"
else
  SUBSTRATE_REV="0000000000000000000000000000000000000000"
fi

# Defaults
DRY_RUN=0
SKIP_BUILD=0
SKIP_HANDS_BUILD=0
HANDS_BIN=""

WITH_SERVE=0
SERVE_BIN=""
SERVE_OUT=""
INCUS_CONTAINER="alex-pitstop-bookworm"

BASE_OCI=""
OCI_OUT=""
OCI_TAG=""

BUNDLE_OUT=""
SIGN_KEY=""
PUB_KEY=""
PUBLISHER="automagik-si"
ORGAN_ID="alex-hands"
ORGAN_VERSION="0.1.0"
RELEASE_SEQ="1"
ORGAN_MANIFEST=""
ALEX_ORGAN_BIN=""
ALLOW_UNSIGNED=0

CLEANUP_DIRS=()
cleanup() {
  local d
  for d in "${CLEANUP_DIRS[@]}"; do
    if [[ -n "$d" && -d "$d" ]]; then
      rm -rf "$d"
    fi
  done
}
trap cleanup EXIT

log() {
  printf '[pitstop] %s\n' "$*" >&2
}

warn() {
  printf '[pitstop] WARNING: %s\n' "$*" >&2
}

die() {
  printf '[pitstop] ERROR: %s\n' "$*" >&2
  exit 1
}

fmt_cmd() {
  local out="" arg
  for arg in "$@"; do
    out+="$(printf '%q ' "$arg")"
  done
  printf '%s' "${out% }"
}

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$(fmt_cmd "$@")"
    return 0
  fi
  "$@"
}

require_cmd() {
  local cmd="$1" hint="${2:-}"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    if [[ -n "$hint" ]]; then
      die "missing required command '${cmd}' (${hint})"
    fi
    die "missing required command '${cmd}'"
  fi
}

abs_path() {
  python3 -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$1"
}

guard_output_dir() {
  local label="$1" dir="$2"
  local resolved repo_resolved
  resolved="$(abs_path "$dir")"
  repo_resolved="$(abs_path "$REPO_ROOT")"
  if [[ "$resolved" == "/" || "$resolved" == "$repo_resolved" ]]; then
    die "refusing to use '${resolved}' as ${label}"
  fi
  if [[ -n "${HOME:-}" && "$resolved" == "$(abs_path "$HOME")" ]]; then
    die "refusing to use HOME ('${resolved}') as ${label}"
  fi
}

usage() {
  cat <<'EOF'
Usage: scripts/pitstop-build.sh [OPTIONS]

Fast local Firecracker pitstop builder for `alex-hands`, optional Debian 12
`alex-serve`, local OCI layout repacking, and signed `alex-organ` bundles.

General:
  -h, --help                   Show this help message and exit
  --dry-run                    Print commands without executing cargo, incus, or mutating outputs

Build `alex-hands` (default ON unless skipped or --hands-bin provided):
  --skip-build                 Skip all cargo/incus builds (hands, serve, alex-organ)
  --skip-hands-build           Skip building `alex-hands`
  --hands-bin <path>           Use an existing `alex-hands` binary instead of building

Build `alex-serve` (optional, Debian 12 glibc 2.36 via reusable Incus container):
  --with-serve                 Build `alex-serve --features mounts` inside Incus
  --serve-bin <path>           Use an existing `alex-serve` binary instead of building
  --serve-out <path>           Destination for pulled `alex-serve` (default: <target>/pitstop/alex-serve)
  --incus-container <name>     Reusable Incus container name (default: alex-pitstop-bookworm)

Emit digest-pinned local OCI image layout (std host tools only: python3):
  --base-oci <dir>             Existing base OCI layout directory (must contain oci-layout, index.json, blobs/sha256)
  --oci-out <dir>              Output OCI layout directory (must not overwrite --base-oci in-place)
  --oci-tag <tag>              Optional org.opencontainers.image.ref.name annotation on index.json

Emit signed `alex-organ` bundle:
  --bundle-out <dir>           Output directory for staged/signed organ bundle
  --sign-key <sec.key>         Ed25519 signing key (PKCS#8 hex from `alex-organ keygen`)
  --pub-key <pub.json>         Optional public key descriptor to verify bundle after signing
  --publisher <slug>           Publisher slug (default: automagik-si)
  --organ-id <slug>            Organ ID (default: alex-hands)
  --organ-version <ver>        Organ SemVer version (default: 0.1.0)
  --release-sequence <n>       Monotonic release sequence >= 1 (default: 1)
  --organ-manifest <path>      Optional template `alex-organ.toml` (signature/digests stripped; missing assets pruned)
  --alex-organ-bin <path>      Prebuilt `alex-organ` CLI binary (otherwise built on host with LTO=off)
  --allow-unsigned             Allow emitting an unsigned dev bundle when --sign-key is omitted (warns)

Environment variables:
  CARGO_TARGET_DIR             Override Cargo target directory (default: <repo>/target)
  PITSTOP_CODEGEN_UNITS        Cargo release codegen units (default: 16)
  SOURCE_DATE_EPOCH            Optional Unix timestamp for deterministic OCI config `created` field

Examples:
  # 1. Fast static musl build of alex-hands only
  scripts/pitstop-build.sh

  # 2. Build alex-hands + alex-serve (Debian 12 Incus) and repack a local OCI image
  scripts/pitstop-build.sh --with-serve --base-oci /tmp/alex-base-oci --oci-out /tmp/alex-pitstop-oci --oci-tag pitstop

  # 3. Build alex-hands and emit a signed organ bundle for POST /v1/mounts/reload
  scripts/pitstop-build.sh --bundle-out /tmp/alex-hands-bundle --sign-key ~/.keys/hands.sec.key --pub-key ~/.keys/hands.pub.json --release-sequence 2

  # 4. Dry-run full pipeline without touching cargo or incus
  scripts/pitstop-build.sh --dry-run --with-serve --base-oci /tmp/base-oci --oci-out /tmp/out-oci --bundle-out /tmp/bundle --sign-key /tmp/sec.key
EOF
}

need_val() {
  if [[ "$#" -lt 2 || -z "$2" ]]; then
    die "option '$1' requires a non-empty value"
  fi
}

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --skip-hands-build)
      SKIP_HANDS_BUILD=1
      shift
      ;;
    --hands-bin)
      need_val "$@"
      HANDS_BIN="$2"
      shift 2
      ;;
    --with-serve)
      WITH_SERVE=1
      shift
      ;;
    --serve-bin)
      need_val "$@"
      SERVE_BIN="$2"
      shift 2
      ;;
    --serve-out)
      need_val "$@"
      SERVE_OUT="$2"
      shift 2
      ;;
    --incus-container)
      need_val "$@"
      INCUS_CONTAINER="$2"
      shift 2
      ;;
    --base-oci)
      need_val "$@"
      BASE_OCI="$2"
      shift 2
      ;;
    --oci-out)
      need_val "$@"
      OCI_OUT="$2"
      shift 2
      ;;
    --oci-tag)
      need_val "$@"
      OCI_TAG="$2"
      shift 2
      ;;
    --bundle-out)
      need_val "$@"
      BUNDLE_OUT="$2"
      shift 2
      ;;
    --sign-key)
      need_val "$@"
      SIGN_KEY="$2"
      shift 2
      ;;
    --pub-key)
      need_val "$@"
      PUB_KEY="$2"
      shift 2
      ;;
    --publisher)
      need_val "$@"
      PUBLISHER="$2"
      shift 2
      ;;
    --organ-id)
      need_val "$@"
      ORGAN_ID="$2"
      shift 2
      ;;
    --organ-version)
      need_val "$@"
      ORGAN_VERSION="$2"
      shift 2
      ;;
    --release-sequence)
      need_val "$@"
      RELEASE_SEQ="$2"
      shift 2
      ;;
    --organ-manifest)
      need_val "$@"
      ORGAN_MANIFEST="$2"
      shift 2
      ;;
    --alex-organ-bin)
      need_val "$@"
      ALEX_ORGAN_BIN="$2"
      shift 2
      ;;
    --allow-unsigned)
      ALLOW_UNSIGNED=1
      shift
      ;;
    --)
      shift
      if [[ $# -gt 0 ]]; then
        die "unexpected positional argument: $1 (run with --help)"
      fi
      break
      ;;
    -*)
      die "unknown option: $1 (run with --help)"
      ;;
    *)
      die "unexpected positional argument: $1 (run with --help)"
      ;;
  esac
done

# --- Upfront validation ---
if [[ ! "$CODEGEN_UNITS" =~ ^[1-9][0-9]*$ ]]; then
  die "PITSTOP_CODEGEN_UNITS must be a positive integer (got '${CODEGEN_UNITS}')"
fi

if [[ ! "$RELEASE_SEQ" =~ ^[1-9][0-9]*$ ]]; then
  die "--release-sequence must be an integer >= 1 (got '${RELEASE_SEQ}')"
fi

if [[ -n "$OCI_OUT" && -z "$BASE_OCI" ]]; then
  die "--oci-out requires --base-oci <dir>"
fi

if [[ -n "$BASE_OCI" && -z "$OCI_OUT" ]]; then
  die "--base-oci requires --oci-out <dir>"
fi

if [[ -n "$OCI_TAG" && -z "$OCI_OUT" ]]; then
  die "--oci-tag requires --oci-out <dir>"
fi

if [[ -n "$BUNDLE_OUT" && -z "$SIGN_KEY" && "$ALLOW_UNSIGNED" -eq 0 ]]; then
  die "--bundle-out requires --sign-key <sec.key> (fail-closed). Generate one with: alex-organ keygen --out-pub <pub.json> --out-sec <sec.key> (or pass --allow-unsigned for unsigned dev inspection only)"
fi

if [[ "$DRY_RUN" -eq 0 ]]; then
  require_cmd python3 "needed for path resolution, OCI repacking, and organ bundle staging"
fi

if [[ -n "$HANDS_BIN" && "$DRY_RUN" -eq 0 ]]; then
  [[ -f "$HANDS_BIN" ]] || die "--hands-bin not found: ${HANDS_BIN}"
  [[ -x "$HANDS_BIN" ]] || die "--hands-bin is not executable: ${HANDS_BIN}"
  HANDS_BIN="$(abs_path "$HANDS_BIN")"
fi

if [[ -n "$SERVE_BIN" && "$DRY_RUN" -eq 0 ]]; then
  [[ -f "$SERVE_BIN" ]] || die "--serve-bin not found: ${SERVE_BIN}"
  [[ -x "$SERVE_BIN" ]] || die "--serve-bin is not executable: ${SERVE_BIN}"
  SERVE_BIN="$(abs_path "$SERVE_BIN")"
fi

if [[ -n "$SIGN_KEY" && "$DRY_RUN" -eq 0 ]]; then
  [[ -f "$SIGN_KEY" ]] || die "--sign-key not found: ${SIGN_KEY}"
  SIGN_KEY="$(abs_path "$SIGN_KEY")"
fi

if [[ -n "$PUB_KEY" && "$DRY_RUN" -eq 0 ]]; then
  [[ -f "$PUB_KEY" ]] || die "--pub-key not found: ${PUB_KEY}"
  PUB_KEY="$(abs_path "$PUB_KEY")"
fi

if [[ -n "$ORGAN_MANIFEST" && "$DRY_RUN" -eq 0 ]]; then
  [[ -f "$ORGAN_MANIFEST" ]] || die "--organ-manifest not found: ${ORGAN_MANIFEST}"
  ORGAN_MANIFEST="$(abs_path "$ORGAN_MANIFEST")"
fi

if [[ -n "$ALEX_ORGAN_BIN" && "$DRY_RUN" -eq 0 ]]; then
  [[ -x "$ALEX_ORGAN_BIN" ]] || die "--alex-organ-bin is not executable: ${ALEX_ORGAN_BIN}"
  ALEX_ORGAN_BIN="$(abs_path "$ALEX_ORGAN_BIN")"
fi

if [[ -n "$OCI_OUT" && "$DRY_RUN" -eq 0 ]]; then
  guard_output_dir "--oci-out" "$OCI_OUT"
  [[ -d "$BASE_OCI" ]] || die "--base-oci directory not found: ${BASE_OCI}"
  [[ -f "${BASE_OCI}/oci-layout" ]] || die "--base-oci missing oci-layout: ${BASE_OCI}/oci-layout"
  [[ -f "${BASE_OCI}/index.json" ]] || die "--base-oci missing index.json: ${BASE_OCI}/index.json"
  [[ -d "${BASE_OCI}/blobs/sha256" ]] || die "--base-oci missing blobs/sha256/: ${BASE_OCI}/blobs/sha256"
  base_real="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$BASE_OCI")"
  out_real="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$OCI_OUT")"
  if [[ "$base_real" == "$out_real" || "$out_real" == "${base_real}/"* || "$base_real" == "${out_real}/"* ]]; then
    die "refusing to overwrite or overlap --base-oci (${base_real}) with --oci-out (${out_real})"
  fi
fi

if [[ -n "$BUNDLE_OUT" && "$DRY_RUN" -eq 0 ]]; then
  guard_output_dir "--bundle-out" "$BUNDLE_OUT"
fi

OUT_WORK_DIR="${TARGET_DIR}/pitstop"
DEFAULT_HANDS_BIN="${TARGET_DIR}/x86_64-unknown-linux-musl/release/alex-hands"
DEFAULT_ORGAN_BIN="${TARGET_DIR}/release/alex-organ"
if [[ -z "$SERVE_OUT" ]]; then
  SERVE_OUT="${OUT_WORK_DIR}/alex-serve"
fi

# Determine build actions
DO_BUILD_HANDS=0
if [[ -z "$HANDS_BIN" && "$SKIP_BUILD" -eq 0 && "$SKIP_HANDS_BUILD" -eq 0 ]]; then
  DO_BUILD_HANDS=1
fi

DO_BUILD_SERVE=0
if [[ "$WITH_SERVE" -eq 1 && -z "$SERVE_BIN" && "$SKIP_BUILD" -eq 0 ]]; then
  DO_BUILD_SERVE=1
fi

# Resolve binary paths when skipped
if [[ -z "$HANDS_BIN" ]]; then
  if [[ "$DO_BUILD_HANDS" -eq 1 ]]; then
    HANDS_BIN="$DEFAULT_HANDS_BIN"
  elif [[ -x "$DEFAULT_HANDS_BIN" ]]; then
    HANDS_BIN="$DEFAULT_HANDS_BIN"
  fi
fi

if [[ -z "$SERVE_BIN" && "$DO_BUILD_SERVE" -eq 1 ]]; then
  SERVE_BIN="$SERVE_OUT"
fi

if [[ -n "$BUNDLE_OUT" && -z "$HANDS_BIN" ]]; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    HANDS_BIN="$DEFAULT_HANDS_BIN"
  else
    die "--bundle-out requires an alex-hands binary; omit --skip-build/--skip-hands-build or pass --hands-bin <path>"
  fi
fi

if [[ -n "$OCI_OUT" && -z "$HANDS_BIN" && -z "$SERVE_BIN" ]]; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    HANDS_BIN="$DEFAULT_HANDS_BIN"
  else
    die "--oci-out requires at least one binary (alex-hands and/or alex-serve)"
  fi
fi

# ==============================================================================
# Step 1: Build `alex-hands` (static x86_64-unknown-linux-musl)
# ==============================================================================
if [[ "$DO_BUILD_HANDS" -eq 1 ]]; then
  log "Building alex-hands (x86_64-unknown-linux-musl, LTO=off, codegen-units=${CODEGEN_UNITS})..."
  if [[ "$DRY_RUN" -eq 0 ]]; then
    require_cmd rustup "install rustup from https://rustup.rs"
    require_cmd cargo "install Rust toolchain via rustup"
    if ! (cd "$REPO_ROOT" && rustup target list --installed) | grep -qx 'x86_64-unknown-linux-musl'; then
      die "Rust target 'x86_64-unknown-linux-musl' is not installed for toolchain '${RUST_CHANNEL}'. Run: rustup target add --toolchain ${RUST_CHANNEL} x86_64-unknown-linux-musl"
    fi
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    run_cmd env \
      "CARGO_TARGET_DIR=${TARGET_DIR}" \
      "CARGO_PROFILE_RELEASE_LTO=off" \
      "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CODEGEN_UNITS}" \
      "CARGO_PROFILE_RELEASE_STRIP=symbols" \
      cargo build \
        --manifest-path "${REPO_ROOT}/Cargo.toml" \
        --release \
        --target x86_64-unknown-linux-musl \
        -p alex-hands \
        --bin alex-hands
  else
    (
      cd "$REPO_ROOT"
      env \
        "CARGO_TARGET_DIR=${TARGET_DIR}" \
        "CARGO_PROFILE_RELEASE_LTO=off" \
        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CODEGEN_UNITS}" \
        "CARGO_PROFILE_RELEASE_STRIP=symbols" \
        cargo build \
          --release \
          --target x86_64-unknown-linux-musl \
          -p alex-hands \
          --bin alex-hands
    )
    [[ -x "$HANDS_BIN" ]] || die "expected built binary not found at ${HANDS_BIN}"
    log "Built alex-hands: ${HANDS_BIN}"
  fi
elif [[ -n "$HANDS_BIN" ]]; then
  log "Using prebuilt alex-hands: ${HANDS_BIN}"
else
  log "Skipping alex-hands build"
fi

# ==============================================================================
# Step 2: Optionally build `alex-serve` in reusable Debian 12 Incus container
# ==============================================================================
if [[ "$DO_BUILD_SERVE" -eq 1 ]]; then
  log "Building alex-serve (--features mounts) in Incus container '${INCUS_CONTAINER}' (Debian 12, Rust ${RUST_CHANNEL})..."
  # shellcheck disable=SC2016
  BOOTSTRAP_RUST_SCRIPT='
set -euo pipefail
mkdir -p /cache/cargo-home /cache/target /cache/rustup
if [ ! -x /cache/cargo-home/bin/rustup ]; then
  curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain "$RUST_CHANNEL" --no-modify-path
elif ! /cache/cargo-home/bin/rustup toolchain list | grep -q "^${RUST_CHANNEL}"; then
  /cache/cargo-home/bin/rustup toolchain install "$RUST_CHANNEL" --profile minimal
  /cache/cargo-home/bin/rustup default "$RUST_CHANNEL"
fi
'
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] # If container %q does not exist:\n' "$INCUS_CONTAINER"
    run_cmd incus launch images:debian/12 "$INCUS_CONTAINER"
    run_cmd incus exec "$INCUS_CONTAINER" -- env DEBIAN_FRONTEND=noninteractive bash -euo pipefail -c 'apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config cmake perl ca-certificates curl git && rm -rf /var/lib/apt/lists/*'
    run_cmd incus exec "$INCUS_CONTAINER" -- env CARGO_HOME=/cache/cargo-home RUSTUP_HOME=/cache/rustup "RUST_CHANNEL=${RUST_CHANNEL}" bash -euo pipefail -c "$BOOTSTRAP_RUST_SCRIPT"
    printf '[dry-run] # Else if container %q is stopped:\n' "$INCUS_CONTAINER"
    run_cmd incus start "$INCUS_CONTAINER"
    printf '[dry-run] # Ensure readonly disk device alex-src -> /src:\n'
    run_cmd incus config device add "$INCUS_CONTAINER" alex-src disk "source=${REPO_ROOT}" path=/src readonly=true
    run_cmd incus exec "$INCUS_CONTAINER" -- env \
      PATH=/cache/cargo-home/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
      CARGO_HOME=/cache/cargo-home \
      RUSTUP_HOME=/cache/rustup \
      CARGO_TARGET_DIR=/cache/target \
      CARGO_PROFILE_RELEASE_LTO=off \
      "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CODEGEN_UNITS}" \
      CARGO_PROFILE_RELEASE_STRIP=symbols \
      "ALEX_GIT_SHA=${GIT_SHA}" \
      bash -euo pipefail -c 'cd /src && cargo build --release -p alex-serve --features mounts --bin alex-serve'
    run_cmd mkdir -p "$(dirname "$SERVE_OUT")"
    run_cmd incus file pull "${INCUS_CONTAINER}/cache/target/release/alex-serve" "$SERVE_OUT"
    run_cmd chmod 0755 "$SERVE_OUT"
  else
    require_cmd incus "install Incus to build Debian 12 alex-serve"

    if ! incus info "$INCUS_CONTAINER" >/dev/null 2>&1; then
      log "Launching new Incus container '${INCUS_CONTAINER}' from images:debian/12..."
      incus launch images:debian/12 "$INCUS_CONTAINER"

      log "Waiting for container boot and network..."
      ready=0
      for _ in $(seq 1 60); do
        if incus exec "$INCUS_CONTAINER" -- sh -c 'getent hosts deb.debian.org >/dev/null 2>&1' 2>/dev/null; then
          ready=1
          break
        fi
        sleep 1
      done
      [[ "$ready" -eq 1 ]] || die "timed out waiting for network inside Incus container '${INCUS_CONTAINER}'"

      log "Installing build dependencies in '${INCUS_CONTAINER}'..."
      incus exec "$INCUS_CONTAINER" -- \
        env DEBIAN_FRONTEND=noninteractive \
        bash -euo pipefail -c 'apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config cmake perl ca-certificates curl git && rm -rf /var/lib/apt/lists/*'
    else
      status="$(incus info "$INCUS_CONTAINER" | awk -F': ' '/^Status:/{print $2; exit}')"
      if [[ "$status" != "RUNNING" && "$status" != "Running" ]]; then
        log "Starting stopped Incus container '${INCUS_CONTAINER}'..."
        incus start "$INCUS_CONTAINER"
        ready=0
        for _ in $(seq 1 30); do
          if incus exec "$INCUS_CONTAINER" -- true 2>/dev/null; then
            ready=1
            break
          fi
          sleep 1
        done
        [[ "$ready" -eq 1 ]] || die "timed out waiting for Incus container '${INCUS_CONTAINER}' to start"
      fi
    fi

    log "Ensuring Rust ${RUST_CHANNEL} toolchain is installed in '${INCUS_CONTAINER}'..."
    incus exec "$INCUS_CONTAINER" -- \
      env CARGO_HOME=/cache/cargo-home RUSTUP_HOME=/cache/rustup "RUST_CHANNEL=${RUST_CHANNEL}" \
      bash -euo pipefail -c "$BOOTSTRAP_RUST_SCRIPT"

    current_src="$(incus config device get "$INCUS_CONTAINER" alex-src source 2>/dev/null || true)"
    current_path="$(incus config device get "$INCUS_CONTAINER" alex-src path 2>/dev/null || true)"
    current_ro="$(incus config device get "$INCUS_CONTAINER" alex-src readonly 2>/dev/null || true)"
    if [[ -z "$current_src" ]]; then
      log "Adding readonly disk device alex-src (${REPO_ROOT} -> /src)..."
      incus config device add "$INCUS_CONTAINER" alex-src disk "source=${REPO_ROOT}" path=/src readonly=true
    else
      if [[ "$current_src" != "$REPO_ROOT" ]]; then
        log "Updating disk device alex-src source to ${REPO_ROOT}..."
        incus config device set "$INCUS_CONTAINER" alex-src "source=${REPO_ROOT}"
      fi
      if [[ "$current_path" != "/src" ]]; then
        incus config device set "$INCUS_CONTAINER" alex-src path=/src
      fi
      if [[ "$current_ro" != "true" ]]; then
        incus config device set "$INCUS_CONTAINER" alex-src readonly=true
      fi
    fi

    incus exec "$INCUS_CONTAINER" -- \
      env \
        PATH=/cache/cargo-home/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
        CARGO_HOME=/cache/cargo-home \
        RUSTUP_HOME=/cache/rustup \
        CARGO_TARGET_DIR=/cache/target \
        CARGO_PROFILE_RELEASE_LTO=off \
        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CODEGEN_UNITS}" \
        CARGO_PROFILE_RELEASE_STRIP=symbols \
        "ALEX_GIT_SHA=${GIT_SHA}" \
      bash -euo pipefail -c 'cd /src && cargo build --release -p alex-serve --features mounts --bin alex-serve'

    mkdir -p "$(dirname "$SERVE_OUT")"
    incus file pull "${INCUS_CONTAINER}/cache/target/release/alex-serve" "$SERVE_OUT"
    chmod 0755 "$SERVE_OUT"
    SERVE_BIN="$(abs_path "$SERVE_OUT")"
    log "Built and pulled alex-serve: ${SERVE_BIN}"
  fi
elif [[ -n "$SERVE_BIN" ]]; then
  log "Using prebuilt alex-serve: ${SERVE_BIN}"
fi

# ==============================================================================
# Step 3: Emit digest-pinned local OCI image layout
# ==============================================================================
if [[ -n "$OCI_OUT" ]]; then
  log "Repacking OCI image layout from '${BASE_OCI}' -> '${OCI_OUT}'..."
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] repack OCI layout: base=%q out=%q hands=%q serve=%q tag=%q\n' \
      "$BASE_OCI" "$OCI_OUT" "$HANDS_BIN" "$SERVE_BIN" "$OCI_TAG"
    echo "OCI_MANIFEST_DIGEST=sha256:<dry-run>"
    echo "OCI_LAYOUT_DIR=${OCI_OUT}"
  else
    abs_oci_out="$(abs_path "$OCI_OUT")"
    oci_parent="$(dirname "$abs_oci_out")"
    mkdir -p "$oci_parent"
    oci_stage="$(mktemp -d "${oci_parent}/.pitstop-oci.XXXXXX")"
    CLEANUP_DIRS+=("$oci_stage")

    python3 - "$BASE_OCI" "$oci_stage" "$HANDS_BIN" "$SERVE_BIN" "$OCI_TAG" <<'PYEOF'
import datetime
import gzip
import hashlib
import json
import os
import shutil
import sys
import tarfile

INDEX_MEDIA_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
DEFAULT_MANIFEST_MT = "application/vnd.oci.image.manifest.v1+json"
DEFAULT_CONFIG_MT = "application/vnd.oci.image.config.v1+json"
DEFAULT_LAYER_MT = "application/vnd.oci.image.layer.v1.tar+gzip"


class HashingWriter:
    def __init__(self, wrapped):
        self.wrapped = wrapped
        self.hasher = hashlib.sha256()
        self.size = 0

    def write(self, data):
        if not isinstance(data, (bytes, bytearray, memoryview)):
            data = bytes(data)
        self.hasher.update(data)
        n = self.wrapped.write(data)
        if n is None:
            n = len(data)
        self.size += n
        return n

    def flush(self):
        if hasattr(self.wrapped, "flush"):
            self.wrapped.flush()

    def tell(self):
        return self.size


def sha256_file(path):
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return "sha256:" + h.hexdigest(), total


def read_blob_json(blobs_dir, digest):
    if not digest.startswith("sha256:"):
        raise SystemExit(f"unsupported digest algorithm: {digest}")
    path = os.path.join(blobs_dir, digest.split(":", 1)[1])
    if not os.path.isfile(path):
        raise SystemExit(f"missing referenced blob: {path}")
    with open(path, "rb") as f:
        return json.load(f)


def write_blob_bytes(blobs_dir, data):
    hex_dig = hashlib.sha256(data).hexdigest()
    dst = os.path.join(blobs_dir, hex_dig)
    if not os.path.exists(dst):
        tmp = dst + ".tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, dst)
    return "sha256:" + hex_dig, len(data)


def is_attestation(desc):
    ann = desc.get("annotations") or {}
    if ann.get("vnd.docker.reference.type") == "attestation-manifest":
        return True
    plat = desc.get("platform") or {}
    if plat.get("os") == "unknown" or plat.get("architecture") == "unknown":
        return True
    return False


def select_manifest_descriptor(blobs_dir, index_obj):
    manifests = index_obj.get("manifests")
    if not isinstance(manifests, list) or not manifests:
        raise SystemExit("index.json has no manifests")

    candidates = []
    for desc in manifests:
        if not isinstance(desc, dict) or is_attestation(desc):
            continue
        mt = desc.get("mediaType", "")
        if mt in INDEX_MEDIA_TYPES:
            nested = read_blob_json(blobs_dir, desc["digest"])
            nested_desc = select_manifest_descriptor(blobs_dir, nested)
            candidates.append(nested_desc)
        else:
            candidates.append(desc)

    if not candidates:
        raise SystemExit("no runnable image manifest descriptors found (only attestations?)")
    if len(candidates) == 1:
        return candidates[0]

    for desc in candidates:
        plat = desc.get("platform") or {}
        if plat.get("os") == "linux" and plat.get("architecture") == "amd64" and not plat.get("variant"):
            return desc
    for desc in candidates:
        plat = desc.get("platform") or {}
        if plat.get("os") == "linux" and plat.get("architecture") == "amd64":
            return desc

    plats = [
        f"{(c.get('platform') or {}).get('os', '?')}/{(c.get('platform') or {}).get('architecture', '?')}"
        for c in candidates
    ]
    raise SystemExit(f"no linux/amd64 manifest found in image index; available: {', '.join(plats)}")


def main():
    base_dir, stage_dir, hands_bin, serve_bin, oci_tag = sys.argv[1:6]
    base_blobs = os.path.join(base_dir, "blobs", "sha256")
    stage_blobs = os.path.join(stage_dir, "blobs", "sha256")
    os.makedirs(stage_blobs, exist_ok=True)

    # Hardlink existing blobs with fallback to copy
    for entry in os.scandir(base_blobs):
        if entry.is_file(follow_symlinks=True):
            dst = os.path.join(stage_blobs, entry.name)
            try:
                os.link(entry.path, dst)
            except OSError:
                shutil.copyfile(entry.path, dst)

    # Parse base index.json and resolve linux/amd64 image manifest
    with open(os.path.join(base_dir, "index.json"), "rb") as f:
        base_index = json.load(f)
    selected_desc = select_manifest_descriptor(base_blobs, base_index)
    manifest = read_blob_json(base_blobs, selected_desc["digest"])
    manifest_mt = selected_desc.get("mediaType") or manifest.get("mediaType") or DEFAULT_MANIFEST_MT

    cfg_desc = manifest.get("config")
    if not isinstance(cfg_desc, dict) or "digest" not in cfg_desc:
        raise SystemExit("selected manifest missing config descriptor")
    config = read_blob_json(base_blobs, cfg_desc["digest"])

    cfg_os = config.get("os")
    cfg_arch = config.get("architecture")
    if (cfg_os and cfg_os != "linux") or (cfg_arch and cfg_arch != "amd64"):
        raise SystemExit(
            f"base OCI image platform {cfg_os or '?'}/{cfg_arch or '?'} is incompatible with x86_64/linux binaries"
        )

    # Build deterministic uncompressed tar -> gzip(mtime=0) layer
    entries = []
    if hands_bin:
        entries.append(("usr/local/bin/alex-hands", hands_bin))
    if serve_bin:
        entries.append(("usr/local/bin/alex-serve", serve_bin))
    entries.sort(key=lambda item: item[0])
    if not entries:
        raise SystemExit("no binaries specified for OCI layer")

    layer_tmp = os.path.join(stage_blobs, ".pitstop-layer.tmp")
    with open(layer_tmp, "wb") as raw_out:
        gz_hash_writer = HashingWriter(raw_out)
        with gzip.GzipFile(filename="", mode="wb", fileobj=gz_hash_writer, mtime=0) as gz_out:
            tar_hash_writer = HashingWriter(gz_out)
            with tarfile.open(fileobj=tar_hash_writer, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                for arcname, src_path in entries:
                    st = os.stat(src_path)
                    ti = tarfile.TarInfo(name=arcname)
                    ti.type = tarfile.REGTYPE
                    ti.size = st.st_size
                    ti.mode = 0o755
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = ""
                    ti.gname = ""
                    ti.mtime = 0
                    with open(src_path, "rb") as src_f:
                        tf.addfile(ti, src_f)

    diff_id = "sha256:" + tar_hash_writer.hasher.hexdigest()
    layer_hex = gz_hash_writer.hasher.hexdigest()
    layer_digest = "sha256:" + layer_hex
    layer_size = gz_hash_writer.size
    layer_dst = os.path.join(stage_blobs, layer_hex)
    os.replace(layer_tmp, layer_dst)

    # Update config
    sde = os.environ.get("SOURCE_DATE_EPOCH")
    if sde is not None and sde != "":
        created = datetime.datetime.fromtimestamp(int(sde), tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        created = datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    rootfs = config.setdefault("rootfs", {})
    rootfs.setdefault("type", "layers")
    diff_ids = rootfs.setdefault("diff_ids", [])
    if not isinstance(diff_ids, list):
        raise SystemExit("config.rootfs.diff_ids is not a list")
    diff_ids.append(diff_id)

    config["created"] = created
    history = config.get("history")
    if not isinstance(history, list):
        history = []
        config["history"] = history
    history.append({"created": created, "created_by": "pitstop-build.sh"})

    cfg_bytes = json.dumps(config, separators=(",", ":")).encode("utf-8")
    new_cfg_digest, new_cfg_size = write_blob_bytes(stage_blobs, cfg_bytes)

    # Update manifest
    layers = manifest.get("layers")
    if not isinstance(layers, list):
        raise SystemExit("manifest.layers is not a list")
    layer_mt = (
        "application/vnd.docker.image.rootfs.diff.tar.gzip"
        if manifest_mt == "application/vnd.docker.distribution.manifest.v2+json"
        else DEFAULT_LAYER_MT
    )
    if layers:
        last_mt = layers[-1].get("mediaType", "")
        if last_mt.endswith("+gzip") or last_mt.endswith(".gzip"):
            layer_mt = last_mt

    layers.append({
        "mediaType": layer_mt,
        "digest": layer_digest,
        "size": layer_size,
    })
    manifest["config"] = {
        "mediaType": cfg_desc.get("mediaType", DEFAULT_CONFIG_MT),
        "digest": new_cfg_digest,
        "size": new_cfg_size,
    }

    manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    new_manifest_digest, new_manifest_size = write_blob_bytes(stage_blobs, manifest_bytes)

    # Write oci-layout and index.json
    with open(os.path.join(stage_dir, "oci-layout"), "wb") as f:
        f.write(b'{"imageLayoutVersion":"1.0.0"}')

    index_desc = {
        "mediaType": manifest_mt,
        "digest": new_manifest_digest,
        "size": new_manifest_size,
        "platform": selected_desc.get("platform") or {"architecture": "amd64", "os": "linux"},
    }
    if oci_tag:
        index_desc["annotations"] = {"org.opencontainers.image.ref.name": oci_tag}

    new_index = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [index_desc],
    }
    with open(os.path.join(stage_dir, "index.json"), "wb") as f:
        f.write(json.dumps(new_index, separators=(",", ":")).encode("utf-8"))

    # Verify every referenced blob exists and matches digest + size
    to_verify = [
        ("manifest", new_manifest_digest, new_manifest_size),
        ("config", new_cfg_digest, new_cfg_size),
    ]
    for idx, layer in enumerate(layers):
        to_verify.append((f"layer[{idx}]", layer["digest"], layer["size"]))

    for label, expected_dig, expected_size in to_verify:
        if not expected_dig.startswith("sha256:"):
            raise SystemExit(f"unsupported digest in {label}: {expected_dig}")
        p = os.path.join(stage_blobs, expected_dig.split(":", 1)[1])
        if not os.path.isfile(p):
            raise SystemExit(f"verification failed: missing {label} blob {p}")
        actual_dig, actual_size = sha256_file(p)
        if actual_dig != expected_dig:
            raise SystemExit(f"verification failed: {label} digest mismatch ({actual_dig} != {expected_dig})")
        if actual_size != expected_size:
            raise SystemExit(f"verification failed: {label} size mismatch ({actual_size} != {expected_size})")

    print(f"OCI_MANIFEST_DIGEST={new_manifest_digest}")
    print(f"OCI_LAYER_DIGEST={layer_digest}")
    print(f"OCI_LAYER_DIFF_ID={diff_id}")


if __name__ == "__main__":
    main()
PYEOF

    chmod 0755 "$oci_stage"
    rm -rf "$abs_oci_out"
    mv "$oci_stage" "$abs_oci_out"
    echo "OCI_LAYOUT_DIR=${abs_oci_out}"
    log "OCI layout verified. Pin the manifest digest above with Arca localOciDir=\"${abs_oci_out}\" in service_update (e.g. image: \"<repo>@<OCI_MANIFEST_DIGEST>\")."
  fi
fi

# ==============================================================================
# Step 4: Emit signed `alex-organ` bundle
# ==============================================================================
if [[ -n "$BUNDLE_OUT" ]]; then
  # Resolve or build `alex-organ` CLI
  if [[ -z "$ALEX_ORGAN_BIN" ]]; then
    if [[ "$SKIP_BUILD" -eq 1 ]]; then
      if [[ -x "$DEFAULT_ORGAN_BIN" ]]; then
        ALEX_ORGAN_BIN="$DEFAULT_ORGAN_BIN"
      elif command -v alex-organ >/dev/null 2>&1; then
        ALEX_ORGAN_BIN="$(command -v alex-organ)"
      elif [[ "$DRY_RUN" -eq 1 ]]; then
        ALEX_ORGAN_BIN="$DEFAULT_ORGAN_BIN"
      else
        die "--bundle-out with --skip-build requires --alex-organ-bin <path> (or prebuilt ${DEFAULT_ORGAN_BIN})"
      fi
    else
      log "Building alex-organ CLI (LTO=off, codegen-units=${CODEGEN_UNITS})..."
      if [[ "$DRY_RUN" -eq 1 ]]; then
        run_cmd env \
          "CARGO_TARGET_DIR=${TARGET_DIR}" \
          "CARGO_PROFILE_RELEASE_LTO=off" \
          "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CODEGEN_UNITS}" \
          "CARGO_PROFILE_RELEASE_STRIP=symbols" \
          cargo build \
            --manifest-path "${REPO_ROOT}/Cargo.toml" \
            --release \
            -p alex-organ \
            --bin alex-organ
      else
        require_cmd cargo "install Rust toolchain via rustup"
        (
          cd "$REPO_ROOT"
          env \
            "CARGO_TARGET_DIR=${TARGET_DIR}" \
            "CARGO_PROFILE_RELEASE_LTO=off" \
            "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CODEGEN_UNITS}" \
            "CARGO_PROFILE_RELEASE_STRIP=symbols" \
            cargo build \
              --release \
              -p alex-organ \
              --bin alex-organ
        )
      fi
      ALEX_ORGAN_BIN="$DEFAULT_ORGAN_BIN"
    fi
  fi

  log "Staging organ bundle (${PUBLISHER}/${ORGAN_ID}@${ORGAN_VERSION}, seq=${RELEASE_SEQ}) -> '${BUNDLE_OUT}'..."
  if [[ "$DRY_RUN" -eq 1 ]]; then
    run_cmd install -Dm0755 "$HANDS_BIN" "${BUNDLE_OUT}/bin/alex-hands"
    printf '[dry-run] %s --print-policy > %q\n' "$(fmt_cmd "$HANDS_BIN")" "${BUNDLE_OUT}/policy.json"
    printf '[dry-run] write unsigned %q (template=%q, workflows_dir=workflows, assets_sha256=SHA256SUMS)\n' "${BUNDLE_OUT}/alex-organ.toml" "${ORGAN_MANIFEST:-<minimal>}"
    printf '[dry-run] write temporary %q and compute UNSIGNED_MANIFEST_SHA via:\n' "${BUNDLE_OUT}/SHA256SUMS"
    run_cmd env -u ALEX_PUBLIC_BILLING_MODE "$ALEX_ORGAN_BIN" verify --allow-unsigned-dev --json "$BUNDLE_OUT"
    printf '[dry-run] %s > %q\n' "$(fmt_cmd "$HANDS_BIN" --emit-mounts-json --organ-id "$ORGAN_ID" --publisher "$PUBLISHER" --release-sequence "$RELEASE_SEQ" --binary-path bin/alex-hands --artifact-sha256 "sha256:<binary>" --manifest-sha256 "sha256:<unsigned-manifest>" --policy-path policy.json)" "${BUNDLE_OUT}/mounts.json"
    printf '[dry-run] write final sorted %q (excluding alex-organ.toml and SHA256SUMS)\n' "${BUNDLE_OUT}/SHA256SUMS"
    if [[ -n "$SIGN_KEY" ]]; then
      run_cmd "$ALEX_ORGAN_BIN" sign --dir "$BUNDLE_OUT" --sign-key "$SIGN_KEY"
      if [[ -n "$PUB_KEY" ]]; then
        run_cmd "$ALEX_ORGAN_BIN" verify "$BUNDLE_OUT" --pubkey "$PUB_KEY" --json
      fi
    else
      warn "dry-run: --allow-unsigned set; skipping signature step"
    fi
  else
    [[ -x "$ALEX_ORGAN_BIN" ]] || die "alex-organ binary not executable: ${ALEX_ORGAN_BIN}"
    require_cmd sha256sum "coreutils sha256sum is required"

    abs_bundle_out="$(abs_path "$BUNDLE_OUT")"
    bundle_parent="$(dirname "$abs_bundle_out")"
    mkdir -p "$bundle_parent"
    bundle_stage="$(mktemp -d "${bundle_parent}/.pitstop-bundle.XXXXXX")"
    CLEANUP_DIRS+=("$bundle_stage")

    # Copy (never hardlink — `alex-organ` rejects nlink > 1 and symlinks!)
    mkdir -p "${bundle_stage}/bin"
    cp --remove-destination --no-preserve=links "$HANDS_BIN" "${bundle_stage}/bin/alex-hands"
    chmod 0755 "${bundle_stage}/bin/alex-hands"

    # Emit policy.json
    "$HANDS_BIN" --print-policy > "${bundle_stage}/policy.json"
    python3 -c 'import json, sys; d = json.load(open(sys.argv[1], "rb")); assert d is not None' "${bundle_stage}/policy.json" \
      || die "alex-hands --print-policy did not produce valid JSON"

    # Generate or sanitize unsigned `alex-organ.toml` (no [signature], no assets_sha256_digest)
    CAPS_JSON="$(python3 - "$bundle_stage" "$ORGAN_ID" "$ORGAN_VERSION" "$SUBSTRATE_REV" "$ORGAN_MANIFEST" <<'PYEOF'
import json
import os
import re
import shutil
import sys

VALID_DATA_TIERS = {"LocalPrivate", "EnterpriseDPA", "SyntheticOnly"}
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")


def q(val):
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, list):
        return "[" + ", ".join(q(v) for v in val) + "]"
    raise TypeError(f"unsupported TOML value type: {type(val)}")


def copy_tree_no_links(src_dir, dst_dir):
    os.makedirs(dst_dir, exist_ok=True)
    for root, dirs, files in os.walk(src_dir, followlinks=False):
        dirs.sort()
        files.sort()
        rel_root = os.path.relpath(root, src_dir)
        target_root = dst_dir if rel_root == "." else os.path.join(dst_dir, rel_root)
        os.makedirs(target_root, exist_ok=True)
        for d in dirs:
            if os.path.islink(os.path.join(root, d)):
                raise SystemExit(f"refusing symlink directory in organ template: {os.path.join(root, d)}")
        for fn in files:
            sp = os.path.join(root, fn)
            if os.path.islink(sp):
                raise SystemExit(f"refusing symlink file in organ template: {sp}")
            dp = os.path.join(target_root, fn)
            shutil.copyfile(sp, dp)


def main():
    stage_dir, organ_id, organ_version, substrate_rev, template_path = sys.argv[1:6]

    if template_path:
        try:
            import tomllib
        except ImportError as exc:
            raise SystemExit(f"Python 3.11+ (tomllib) is required for --organ-manifest: {exc}")
        with open(template_path, "rb") as f:
            data = tomllib.load(f)
        tpl_dir = os.path.dirname(os.path.abspath(template_path))
    else:
        data = {}
        tpl_dir = ""

    organ = dict(data.get("organ") or {})
    organ["id"] = organ_id
    organ["version"] = organ_version
    organ.setdefault("display_name", "Alex Hands" if organ_id == "alex-hands" else organ_id)
    organ.setdefault(
        "description",
        "Desktop-control specialist organ: hybrid CLI/MCP/CDP/AX/GUI workflows.",
    )
    organ.setdefault("license", "Apache-2.0")
    dt = organ.get("data_tier", "LocalPrivate")
    if dt not in VALID_DATA_TIERS:
        print(
            f"[pitstop] WARNING: coercing unsupported organ.data_tier={dt!r} to 'LocalPrivate' (allowed: {sorted(VALID_DATA_TIERS)})",
            file=sys.stderr,
        )
        dt = "LocalPrivate"
    organ["data_tier"] = dt
    organ.setdefault("substrate_model", "alex-swarm")
    sr = str(organ.get("substrate_revision", ""))
    if not HEX40_RE.match(sr):
        if sr:
            print(
                f"[pitstop] WARNING: replacing non-40-hex organ.substrate_revision={sr!r} with '{substrate_rev}'",
                file=sys.stderr,
            )
        organ["substrate_revision"] = substrate_rev

    requires = dict(data.get("requires") or {})
    caps = list(requires.get("capabilities") or [])
    opt_caps = list(requires.get("optional_capabilities") or [])

    def safe_rel_path(label, rel):
        if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel or "\x00" in rel:
            raise SystemExit(f"unsafe template {label}: {rel!r} (must be clean relative POSIX path)")
        parts = rel.split("/")
        if any(p in ("", ".", "..") for p in parts):
            raise SystemExit(f"unsafe template {label}: {rel!r} (contains traversal or empty segment)")
        return rel

    provides_in = dict(data.get("provides") or {})
    provides = {}
    wf_dir = safe_rel_path("provides.workflows_dir", provides_in.get("workflows_dir") or "workflows")
    if tpl_dir and os.path.isdir(os.path.join(tpl_dir, wf_dir)) and not os.path.islink(os.path.join(tpl_dir, wf_dir)):
        copy_tree_no_links(os.path.join(tpl_dir, wf_dir), os.path.join(stage_dir, wf_dir))
        provides["workflows_dir"] = wf_dir
    else:
        os.makedirs(os.path.join(stage_dir, "workflows"), exist_ok=True)
        provides["workflows_dir"] = "workflows"
        if template_path and provides_in.get("workflows_dir") and provides_in["workflows_dir"] != "workflows":
            print(
                f"[pitstop] WARNING: template provides.workflows_dir={provides_in['workflows_dir']!r} not found next to manifest; using empty 'workflows'",
                file=sys.stderr,
            )

    for opt_file in ("tools_manifest", "memory_schema"):
        rel = provides_in.get(opt_file)
        if not rel:
            continue
        rel = safe_rel_path(f"provides.{opt_file}", rel)
        src = os.path.join(tpl_dir, rel) if tpl_dir else ""
        if src and os.path.isfile(src) and not os.path.islink(src):
            dst = os.path.join(stage_dir, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(src, dst)
            provides[opt_file] = rel
        else:
            print(
                f"[pitstop] WARNING: omitting provides.{opt_file}={rel!r} (not found next to manifest)",
                file=sys.stderr,
            )

    prompts_rel = provides_in.get("prompts_dir")
    if prompts_rel:
        prompts_rel = safe_rel_path("provides.prompts_dir", prompts_rel)
        src = os.path.join(tpl_dir, prompts_rel) if tpl_dir else ""
        if src and os.path.isdir(src) and not os.path.islink(src):
            copy_tree_no_links(src, os.path.join(stage_dir, prompts_rel))
            provides["prompts_dir"] = prompts_rel
        else:
            print(
                f"[pitstop] WARNING: omitting provides.prompts_dir={prompts_rel!r} (not found next to manifest)",
                file=sys.stderr,
            )

    if provides_in.get("expert_slice"):
        print(
            "[pitstop] WARNING: omitting provides.expert_slice from pitstop bundle manifest",
            file=sys.stderr,
        )

    provides["assets_sha256"] = "SHA256SUMS"
    # Intentionally omit `assets_sha256_digest` and `[signature]` so canonical digest matches unsigned manifest.

    subscribes = list(data.get("subscribes") or [])
    teardown = dict(data.get("teardown") or {})
    teardown.setdefault("policy", "lifo_strict")
    teardown.setdefault("drain_timeout_ms", 5000)
    teardown.setdefault("rollback_expert_on_detach", True)

    lines = [
        f"schema = {q('alex.organ.manifest.v1')}",
        "",
        "[organ]",
    ]
    for k in ("id", "version", "display_name", "description", "license", "data_tier", "substrate_model", "substrate_revision"):
        lines.append(f"{k} = {q(organ[k])}")

    lines.extend(["", "[requires]", f"capabilities = {q(caps)}"])
    if opt_caps:
        lines.append(f"optional_capabilities = {q(opt_caps)}")

    lines.extend(["", "[provides]"])
    for k in ("workflows_dir", "tools_manifest", "prompts_dir", "memory_schema", "assets_sha256"):
        if k in provides:
            lines.append(f"{k} = {q(provides[k])}")

    for sub in subscribes:
        lines.extend(["", "[[subscribes]]"])
        for k in ("id", "topics", "priority", "route_mode", "workflow_id", "handler_id", "default_effort", "declared_workflows", "debounce_ms"):
            if k in sub and sub[k] is not None:
                lines.append(f"{k} = {q(sub[k])}")

    lines.extend([
        "",
        "[teardown]",
        f"policy = {q(teardown['policy'])}",
        f"drain_timeout_ms = {q(int(teardown['drain_timeout_ms']))}",
        f"rollback_expert_on_detach = {q(bool(teardown['rollback_expert_on_detach']))}",
        "",
    ])

    with open(os.path.join(stage_dir, "alex-organ.toml"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(json.dumps(caps))


if __name__ == "__main__":
    main()
PYEOF
)"

    write_sha256sums() {
      local dir="$1"
      python3 - "$dir" <<'PYEOF'
import hashlib
import os
import sys

root = sys.argv[1]
rel_files = []
for cur, dirs, files in os.walk(root, followlinks=False):
    dirs.sort()
    files.sort()
    for fn in files:
        full = os.path.join(cur, fn)
        if os.path.islink(full):
            raise SystemExit(f"refusing symlink in organ bundle: {full}")
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        if rel in ("alex-organ.toml", "SHA256SUMS"):
            continue
        rel_files.append((rel, full))

rel_files.sort(key=lambda item: item[0])
with open(os.path.join(root, "SHA256SUMS"), "w", encoding="utf-8") as out:
    for rel, full in rel_files:
        h = hashlib.sha256()
        with open(full, "rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
        out.write(f"{h.hexdigest()}  {rel}\n")
PYEOF
    }

    # Temporary SHA256SUMS so `alex-organ verify --allow-unsigned-dev` yields exact canonical unsigned manifest_sha256
    write_sha256sums "$bundle_stage"
    verify_json="$(env -u ALEX_PUBLIC_BILLING_MODE "$ALEX_ORGAN_BIN" verify --allow-unsigned-dev --json "$bundle_stage")"
    UNSIGNED_MANIFEST_SHA="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["manifest_sha256"])' "$verify_json")"
    [[ "$UNSIGNED_MANIFEST_SHA" =~ ^sha256:[0-9a-f]{64}$ ]] \
      || die "unexpected unsigned manifest_sha256 from alex-organ verify: ${UNSIGNED_MANIFEST_SHA}"

    artifact_sha256="sha256:$(sha256sum "${bundle_stage}/bin/alex-hands" | awk '{print $1}')"

    # Emit mounts.json bound to the canonical unsigned manifest_sha256
    "$HANDS_BIN" --emit-mounts-json \
      --organ-id "$ORGAN_ID" \
      --publisher "$PUBLISHER" \
      --release-sequence "$RELEASE_SEQ" \
      --binary-path "bin/alex-hands" \
      --artifact-sha256 "$artifact_sha256" \
      --manifest-sha256 "$UNSIGNED_MANIFEST_SHA" \
      --policy-path "policy.json" > "${bundle_stage}/mounts.json"

    python3 -c 'import json, sys; d = json.load(open(sys.argv[1], "rb")); assert isinstance(d, dict)' "${bundle_stage}/mounts.json" \
      || die "alex-hands --emit-mounts-json did not produce a valid JSON object"

    # Rewrite final deterministic sorted SHA256SUMS (now including mounts.json, never alex-organ.toml or SHA256SUMS)
    write_sha256sums "$bundle_stage"

    if [[ -n "$SIGN_KEY" ]]; then
      "$ALEX_ORGAN_BIN" sign --dir "$bundle_stage" --sign-key "$SIGN_KEY" >/dev/null
      if [[ -n "$PUB_KEY" ]]; then
        "$ALEX_ORGAN_BIN" verify "$bundle_stage" --pubkey "$PUB_KEY" --json >/dev/null
        log "Verified signed bundle against ${PUB_KEY}"
      fi
    elif [[ "$ALLOW_UNSIGNED" -eq 1 ]]; then
      warn "--allow-unsigned set: bundle is UNSIGNED and will be rejected by production alex-serve"
    else
      die "--bundle-out requires --sign-key <sec.key> (fail-closed)"
    fi

    chmod 0755 "$bundle_stage"
    rm -rf "$abs_bundle_out"
    mv "$bundle_stage" "$abs_bundle_out"

    echo "BUNDLE_DIR=${abs_bundle_out}"
    echo "BUNDLE_MANIFEST_SHA256=${UNSIGNED_MANIFEST_SHA}"
    echo "BUNDLE_ARTIFACT_SHA256=${artifact_sha256}"
    log "POST /v1/mounts/reload JSON body template (no live service mutated):"
    python3 - "$abs_bundle_out" "$ORGAN_ID" "$PUBLISHER" "$CAPS_JSON" <<'PYEOF'
import json
import sys

organ_dir, organ_id, publisher, caps_json = sys.argv[1:5]
payload = {
    "organ_dir": organ_dir,
    "organ_id": organ_id,
    "publisher": publisher,
    "tenant": "<tenant>",
    "service": "<service>",
    "capabilities": json.loads(caps_json),
    "attestations": {},
}
print(json.dumps(payload, indent=2))
PYEOF
  fi
fi

log "Done."
