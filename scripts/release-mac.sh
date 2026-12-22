#!/usr/bin/env bash
# Build the macOS (Apple Silicon) assets of a published release on this Mac, upload them, and start
# release-macos.yml to sign them. Does nothing when the release is finished, and only restarts the
# signing when the assets are already uploaded.
#
#   scripts/release-mac.sh            # the latest release
#   scripts/release-mac.sh v0.6.12    # a specific one
#   SKIP_UPLOAD=1 scripts/release-mac.sh   # build and check only
#
# Needs rustup, Xcode and a signed-in `gh` with write access. Safe to run on a timer.
set -euo pipefail

repo="automagik-si/alex"
target="aarch64-apple-darwin"
plugins=(mcp sandbox serve bridges voice bench workflow dataguard simworld)
cache="${ALEX_RELEASE_CACHE:-$HOME/Library/Caches/alex-release}"
[ "$(uname -s)-$(uname -m)" = "Darwin-arm64" ] || { echo "release-mac.sh: needs an Apple Silicon Mac" >&2; exit 1; }
cd "$(git rev-parse --show-toplevel)"

sign() {
  local active
  active="$(gh run list --repo "$repo" --workflow release-macos.yml --limit 20 --json status,displayTitle \
    --jq "[.[] | select(.status != \"completed\" and .displayTitle == \"Release macOS $1\")] | length")"
  if [ "$active" -gt 0 ]; then
    echo "release-macos.yml is already running or queued for $1."
    return
  fi
  gh workflow run release-macos.yml --repo "$repo" -f tag="$1"
}

tag="${1:-$(gh release view --repo "$repo" --json tagName --jq .tagName)}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "release-mac.sh: not a release tag: '${tag}'" >&2; exit 1; }
archive="alex-${tag}-${target}.tar.gz"
# Missing sums mean an interrupted signing run: not finished, so carry on.
sums="$(gh release download "$tag" --repo "$repo" --pattern SHA256SUMS.txt --output - || true)"
if [ -z "${SKIP_UPLOAD:-}" ]; then
  # release-add-macos.sh replaces SHA256SUMS.txt last, so an entry there means everything is done.
  [[ "$sums" != *"$archive"* ]] || exit 0
  uploaded="$(gh release view "$tag" --repo "$repo" --json assets --jq "[.assets[] | select(.state == \"uploaded\") | .name | select(endswith(\"${target}\") or . == \"${archive}\")] | length")"
  if [ "$uploaded" -eq $((${#plugins[@]} + 1)) ]; then
    sign "$tag"
    exit 0
  fi
fi

mkdir -p "$cache"
lock="$cache/lock"
if ! mkdir "$lock" 2>/dev/null; then
  if kill -0 "$(cat "$lock/pid" 2>/dev/null)" 2>/dev/null; then
    echo "release-mac.sh: another build is running"
    exit 0
  fi
  rm -rf "$lock"
  mkdir "$lock"
fi
echo $$ > "$lock/pid"
src="$cache/src"
trap 'rm -rf "$lock"' EXIT

echo "$(date '+%F %T') building ${tag} for ${target}"
git fetch -q --force origin "refs/tags/${tag}:refs/tags/${tag}"
git worktree prune
if [ -d "$src" ]; then
  git -C "$src" checkout -q --force --detach "$tag"
else
  git worktree add -q --force --detach "$src" "$tag"
fi
cd "$src"
scripts/stamp-version.sh "${tag#v}"

export CARGO_TARGET_DIR="$cache/target"
unset RUSTFLAGS
args=(-p alex-harness --bin alex -p alex-agentd --bin alex-agentd)
for p in "${plugins[@]}"; do
  case "$p" in
    serve) ;;
    voice) args+=(-p alex-voice-plugin --bin alex-voice) ;;
    *) args+=(-p "alex-$p" --bin "alex-$p") ;;
  esac
done
cargo build --release "${args[@]}"
cargo build --release -p alex-serve --features mounts,live-tsx --bin alex-serve

bin="$CARGO_TARGET_DIR/release"
[ "$("$bin/alex" --version)" = "alex ${tag#v}" ] || { echo "release-mac.sh: wrong version: $("$bin/alex" --version)" >&2; exit 1; }
"$bin/alex" --help > /dev/null
dist="$cache/dist"
rm -rf "$dist"
mkdir "$dist"
COPYFILE_DISABLE=1 tar -czf "$dist/$archive" -C "$bin" alex alex-agentd
for p in "${plugins[@]}"; do
  "$bin/alex-$p" --alex-manifest > /dev/null
  cp "$bin/alex-$p" "$dist/alex-$p-$target"
done
ls -lh "$dist"

if [ -n "${SKIP_UPLOAD:-}" ]; then
  echo "SKIP_UPLOAD set: not uploading."
  exit 0
fi
gh release upload "$tag" "$dist"/* --repo "$repo" --clobber
sign "$tag"
echo "$(date '+%F %T') uploaded ${tag}; release-macos.yml will sign it."
