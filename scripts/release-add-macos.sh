#!/usr/bin/env bash
# Re-sum and re-sign a published release after its macOS assets were uploaded, then mirror them to
# `edge` when edge is the same commit. Runs in release-macos.yml.
#
#   GH_TOKEN=... SIGNING_KEY_PEM=... scripts/release-add-macos.sh v0.6.12
#
# DRY_RUN=1 does everything except uploading.
set -euo pipefail

tag="$1"
target="aarch64-apple-darwin"
repo="${GITHUB_REPOSITORY:-automagik-si/alex}"
root="$(git rev-parse --show-toplevel)"
if ! [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "release-add-macos.sh: not a release tag: '${tag}'" >&2
  exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
gh release download "$tag" --repo "$repo" --dir "$work/dist"
cd "$work/dist"

# Never re-sign a Linux file that changed since the release was published.
grep -v -- "$target" SHA256SUMS.txt > "$work/linux.sums"
sha256sum --quiet -c "$work/linux.sums"

for asset in "alex-${tag}-${target}.tar.gz" alex-{mcp,sandbox,serve,bridges,voice,bench,workflow,dataguard,simworld}-"$target"; do
  [ -s "$asset" ] || { echo "release-add-macos.sh: ${tag} has no ${asset}" >&2; exit 1; }
done

upload() { # RELEASE DIR FILE...
  local rel="$1" dir="$2"
  shift 2
  if [ -n "${DRY_RUN:-}" ]; then
    echo "dry run: would upload to ${rel}: $*"
  else
    (cd "$dir" && gh release upload "$rel" "$@" --repo "$repo" --clobber)
  fi
}
sums=(SHA256SUMS.txt plugins-manifest.json)
[ -z "${SIGNING_KEY_PEM:-}" ] || sums+=(SHA256SUMS.sig)

rm -f SHA256SUMS.txt SHA256SUMS.sig plugins-manifest.json
"$root/scripts/release-sums.sh" "$work/dist" "$tag"
upload "$tag" "$work/dist" "${sums[@]}"

# A newer release may already own `edge`; leave it alone then.
git -C "$root" fetch -q --force origin "refs/tags/edge:refs/tags/edge" "refs/tags/${tag}:refs/tags/${tag}"
if [ "$(git -C "$root" rev-parse 'edge^{commit}')" != "$(git -C "$root" rev-parse "${tag}^{commit}")" ]; then
  echo "edge is not ${tag}; not mirroring."
  exit 0
fi
mkdir "$work/edge"
for f in alex-*; do
  case "$f" in
    "alex-${tag}-"*.tar.gz) cp "$f" "$work/edge/alex-edge-${f#"alex-${tag}-"}" ;;
    *) cp "$f" "$work/edge/" ;;
  esac
done
"$root/scripts/release-sums.sh" "$work/edge" edge
cd "$work/edge"
upload edge "$work/edge" alex-*"$target"* "${sums[@]}"
