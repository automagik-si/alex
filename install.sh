#!/usr/bin/env bash
set -euo pipefail

# Install alex Core (plus compatibility alias alex-harness) on Linux or macOS.
#
# Channels:
#   Default (stable):  curl -fsSL https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh | bash
#   Rolling edge:      curl -fsSL https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh | bash -s -- --edge
#   Commit/source:     curl -fsSL https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh | bash -s -- --from-source [--ref <sha|branch|tag>]

REPO_SLUG="${ALEX_GITHUB_REPO:-${ALEX_HARNESS_GITHUB_REPO:-automagik-si/alex}}"
REPO_URL="${ALEX_REPO:-${ALEX_HARNESS_REPO:-https://github.com/${REPO_SLUG}.git}}"
REPO_REF="${ALEX_REF:-${ALEX_HARNESS_REF:-dev}}"
RELEASE_VERSION="${ALEX_VERSION:-${ALEX_HARNESS_VERSION:-stable}}"
PREFIX="${ALEX_INSTALL_DIR:-$HOME/.local/bin}"
PLUGINS_DIR="${ALEX_PLUGINS_DIR:-${ALEX_HOME:-$HOME/.alex}/plugins}"
SYMLINK=0
SKIP_BUILD=0
FROM_SOURCE=0
CORE_ONLY=0
AUDIO_DEVICES=0

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Channels & Options:
  (default)              Install latest stable prebuilt binaries (Linux x86_64 + macOS arm64; no compiler needed)
  --edge, --latest       Install latest rolling prebuilt commit from the `edge` release (no compiler needed)
  --version TAG          Install a specific release tag (e.g. v0.2.0)
  --from-source          Compile from source with cargo (use with --ref <commit|branch|tag>)
  --ref REF              Git commit SHA, branch, or tag for --from-source installs (default: dev)
  --prefix DIR           Install Core binary into DIR (default: ~/.local/bin or $ALEX_INSTALL_DIR)
  --core-only            Compile and install only Core `alex` during --from-source builds (skip ~/.alex/plugins/)
  --symlink              Symlink target/release binaries instead of copying (local checkout only)
  --skip-build           Skip cargo build if release binaries already exist (local checkout only)
  --with-audio-devices   Enable optional host audio device capture feature (cpal/ALSA; implies --from-source)
  --repo URL             Git repository URL for --from-source installs
  -h, --help             Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix)
      PREFIX="$2"
      shift 2
      ;;
    --edge|--latest)
      RELEASE_VERSION="edge"
      shift
      ;;
    --version)
      RELEASE_VERSION="$2"
      shift 2
      ;;
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
    --core-only)
      CORE_ONLY=1
      shift
      ;;
    --symlink)
      SYMLINK=1
      FROM_SOURCE=1
      shift
      ;;
    --skip-build)
      SKIP_BUILD=1
      FROM_SOURCE=1
      shift
      ;;
    --with-audio-devices)
      AUDIO_DEVICES=1
      FROM_SOURCE=1
      shift
      ;;
    --repo)
      REPO_URL="$2"
      shift 2
      ;;
    --ref)
      REPO_REF="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

export PATH="$HOME/.cargo/bin:$PATH"

# Guard against a deleted/stale caller working directory (e.g. invoking curl|bash from a removed dir).
SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
fi
if ! pwd >/dev/null 2>&1; then
  cd "${TMPDIR:-/tmp}"
fi

CLEANUP_DIR=""
cleanup() {
  if [ -n "$CLEANUP_DIR" ] && [ -d "$CLEANUP_DIR" ]; then
    rm -rf "$CLEANUP_DIR"
  fi
}
trap cleanup EXIT

BINS=(alex)

detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}:${arch}" in
    Linux:x86_64) echo "x86_64-unknown-linux-gnu" ;;
    Linux:aarch64|Linux:arm64) echo "aarch64-unknown-linux-gnu" ;;
    Darwin:arm64) echo "aarch64-apple-darwin" ;;
    Darwin:x86_64) echo "x86_64-apple-darwin" ;;
    *) echo "" ;;
  esac
}

verify_sha256() {
  local file="$1"
  local sums="$2"
  local name expected actual
  name="$(basename "$file")"
  expected="$(awk -v f="$name" '$2 == f || $2 == ("*" f) { print $1; exit }' "$sums")"
  if [ -z "$expected" ]; then
    echo "error: checksum entry for $name not found in SHA256SUMS.txt" >&2
    return 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    echo "warning: sha256sum/shasum unavailable; skipping checksum verification" >&2
    return 0
  fi
  if [ "$expected" != "$actual" ]; then
    echo "error: SHA-256 mismatch for $name (expected $expected, got $actual)" >&2
    return 1
  fi
}

install_binary() {
  local src="$1"
  local dst="$2"
  # Remove any pre-existing file or symlink first so we never write through a symlink target.
  rm -f "$dst"
  if [ "$SYMLINK" -eq 1 ]; then
    ln -sf "$src" "$dst"
    echo "Linked $dst -> $src"
  else
    install -m 0755 "$src" "$dst"
    echo "Installed $dst"
  fi
}

install_compat_alias() {
  ln -sf "alex" "$PREFIX/alex-harness"
  echo "Linked $PREFIX/alex-harness -> alex"
}

not_ready() {
  echo "error: the macOS build of ${1} is not ready yet; nothing was installed. Try again in a few minutes," >&2
  echo "or build it yourself with --from-source." >&2
  exit 1
}

try_prebuilt_install() {
  local target tag base_url asset tarball sums tmp legacy_archive
  target="$(detect_target)"
  [ -n "$target" ] || return 1
  command -v curl >/dev/null 2>&1 || return 1
  command -v tar >/dev/null 2>&1 || return 1

  if [ "$RELEASE_VERSION" = "stable" ] || [ "$RELEASE_VERSION" = "latest" ]; then
    tag="$(curl -fsSL "https://api.github.com/repos/${REPO_SLUG}/releases/latest" \
      | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
    [ -n "$tag" ] || return 1
  else
    tag="$RELEASE_VERSION"
  fi

  base_url="https://github.com/${REPO_SLUG}/releases/download/${tag}"
  CLEANUP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/alex-install.XXXXXX")"
  sums="${CLEANUP_DIR}/SHA256SUMS.txt"

  asset="alex-${tag}-${target}.tar.gz"
  tarball="${CLEANUP_DIR}/${asset}"
  legacy_archive=0

  # On Linux x86_64, prefer the fully-static musl archive when published (works across every glibc/Alpine container).
  if [ "$target" = "x86_64-unknown-linux-gnu" ]; then
    local musl_asset="alex-${tag}-x86_64-unknown-linux-musl.tar.gz"
    local musl_tarball="${CLEANUP_DIR}/${musl_asset}"
    echo "Downloading prebuilt ${musl_asset} from ${REPO_SLUG} (${tag})..."
    if curl -fsSL "${base_url}/${musl_asset}" -o "$musl_tarball"; then
      asset="$musl_asset"
      tarball="$musl_tarball"
    else
      rm -f "$musl_tarball"
      echo "Static musl archive unavailable for ${tag}; falling back to ${asset}..."
      if ! curl -fsSL "${base_url}/${asset}" -o "$tarball"; then
        asset="alex-harness-${tag}-${target}.tar.gz"
        tarball="${CLEANUP_DIR}/${asset}"
        legacy_archive=1
        curl -fsSL "${base_url}/${asset}" -o "$tarball" || return 1
      fi
    fi
  else
    echo "Downloading prebuilt ${asset} from ${REPO_SLUG} (${tag})..."
    if ! curl -fsSL "${base_url}/${asset}" -o "$tarball"; then
      # Back-compat fallback for pre-rename v0.1.0 archives.
      asset="alex-harness-${tag}-${target}.tar.gz"
      tarball="${CLEANUP_DIR}/${asset}"
      legacy_archive=1
      if ! curl -fsSL "${base_url}/${asset}" -o "$tarball"; then
        # macOS builds are added to a release shortly after Linux is published.
        [ "$target" = "aarch64-apple-darwin" ] && not_ready "$tag"
        return 1
      fi
    fi
  fi

  if ! curl -fsSL "${base_url}/SHA256SUMS.txt" -o "$sums"; then
    echo "error: could not download SHA256SUMS.txt for ${tag}; refusing to install unverified binaries." >&2
    exit 1
  fi
  if ! verify_sha256 "$tarball" "$sums"; then
    [ "$target" = "aarch64-apple-darwin" ] && not_ready "$tag"
    exit 1
  fi
  echo "SHA-256 verified."

  tmp="${CLEANUP_DIR}/extract"
  mkdir -p "$tmp" "$PREFIX"
  tar -xzf "$tarball" -C "$tmp"

  if [ "$legacy_archive" -eq 1 ] && [ -x "$tmp/alex-harness" ] && [ ! -x "$tmp/alex" ]; then
    mv "$tmp/alex-harness" "$tmp/alex"
  fi

  if [ ! -x "$tmp/alex" ]; then
    echo "error: expected binary 'alex' missing in release archive" >&2
    return 1
  fi
  for b in "${BINS[@]}"; do
    if [ -x "$tmp/$b" ]; then
      install_binary "$tmp/$b" "$PREFIX/$b"
    fi
  done
  install_compat_alias
  return 0
}

IN_LOCAL_CHECKOUT=0
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/Cargo.toml" ] && [ -d "$SCRIPT_DIR/crates/alex-harness" ]; then
  IN_LOCAL_CHECKOUT=1
else
  cd "${TMPDIR:-/tmp}"
fi

if [ "$IN_LOCAL_CHECKOUT" -eq 0 ] && [ "$FROM_SOURCE" -eq 0 ]; then
  if try_prebuilt_install; then
    echo ""
    "$PREFIX/alex" --version
    case ":$PATH:" in
      *":$PREFIX:"*) ;;
      *)
        echo "note: $PREFIX is not in your PATH. Add it to your shell profile:"
        echo "  export PATH=\"$PREFIX:\$PATH\""
        ;;
    esac
    echo "Done. Run 'alex login' to sign in, then 'alex models' or 'alex \"hello\"'."
    exit 0
  fi
  echo "Prebuilt release not available for $(uname -s)/$(uname -m) (${RELEASE_VERSION}); falling back to building from source..."
fi

if [ "$IN_LOCAL_CHECKOUT" -eq 1 ]; then
  SRC_DIR="$SCRIPT_DIR"
else
  if [ "$SYMLINK" -eq 1 ]; then
    echo "error: --symlink requires running inside a local alex checkout" >&2
    exit 1
  fi
  command -v git >/dev/null 2>&1 || { echo "error: git is required for --from-source install" >&2; exit 1; }
  CLEANUP_DIR="${CLEANUP_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/alex-install.XXXXXX")}"
  SRC_DIR="$CLEANUP_DIR/src"
  echo "Fetching $REPO_URL ($REPO_REF)..."
  mkdir -p "$SRC_DIR"
  if ! (
    cd "$SRC_DIR" \
      && git init -q \
      && git remote add origin "$REPO_URL" \
      && git fetch --depth 1 origin "$REPO_REF" \
      && git checkout -q FETCH_HEAD
  ); then
    rm -rf "$SRC_DIR"
    git clone "$REPO_URL" "$SRC_DIR"
    (cd "$SRC_DIR" && git checkout -q "$REPO_REF")
  fi
fi

RELEASE_DIR="$SRC_DIR/target/release"
PLUGIN_BINS=()
PLUGIN_PKGS=()
if [ "$CORE_ONLY" -eq 0 ]; then
  for pair in "mcp:alex-mcp:alex-mcp" "sandbox:alex-sandbox:alex-sandbox" "serve:alex-serve:alex-serve" "bridges:alex-bridges:alex-bridges" "voice:alex-voice-plugin:alex-voice"; do
    IFS=: read -r pdir pkg bin <<< "$pair"
    if [ -f "$SRC_DIR/plugins/$pdir/Cargo.toml" ]; then
      PLUGIN_PKGS+=("$pkg:$bin")
      PLUGIN_BINS+=("$bin")
    fi
  done
fi

need_build=1
if [ "$SKIP_BUILD" -eq 1 ]; then
  all_present=1
  for b in "${BINS[@]}" "${PLUGIN_BINS[@]}"; do
    if [ ! -x "$RELEASE_DIR/$b" ]; then
      all_present=0
      break
    fi
  done
  if [ "$all_present" -eq 1 ]; then
    need_build=0
  fi
fi

if [ "$need_build" -eq 1 ]; then
  if ! command -v cargo >/dev/null 2>&1; then
    echo "error: Rust/cargo not found on PATH." >&2
    echo "Install rustup first: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
    exit 1
  fi
  CARGO_ARGS=(build --release -p alex-harness --bin alex)
  for pair in "${PLUGIN_PKGS[@]}"; do
    IFS=: read -r pkg bin <<< "$pair"
    CARGO_ARGS+=(-p "$pkg" --bin "$bin")
  done
  if [ "$AUDIO_DEVICES" -eq 1 ] && [ -f "$SRC_DIR/plugins/voice/Cargo.toml" ]; then
    CARGO_ARGS+=(--features alex-voice-plugin/audio-devices)
  fi
  echo "Building release binaries in $SRC_DIR..."
  (cd "$SRC_DIR" && cargo "${CARGO_ARGS[@]}")
fi

mkdir -p "$PREFIX"
for b in "${BINS[@]}"; do
  src="$RELEASE_DIR/$b"
  dst="$PREFIX/$b"
  if [ ! -x "$src" ]; then
    echo "error: expected built binary missing: $src" >&2
    exit 1
  fi
  install_binary "$src" "$dst"
done
install_compat_alias

if [ "${#PLUGIN_BINS[@]}" -gt 0 ]; then
  mkdir -p "$PLUGINS_DIR"
  for pb in "${PLUGIN_BINS[@]}"; do
    src="$RELEASE_DIR/$pb"
    dst="$PLUGINS_DIR/$pb"
    if [ ! -x "$src" ]; then
      echo "error: expected built plugin binary missing: $src" >&2
      exit 1
    fi
    install_binary "$src" "$dst"
  done
fi

echo ""
"$PREFIX/alex" --version
case ":$PATH:" in
  *":$PREFIX:"*) ;;
  *)
    echo "note: $PREFIX is not in your PATH. Add it to your shell profile:"
    echo "  export PATH=\"$PREFIX:\$PATH\""
    ;;
esac
echo "Done. Run 'alex login' to sign in, then 'alex models' or 'alex \"hello\"'."
