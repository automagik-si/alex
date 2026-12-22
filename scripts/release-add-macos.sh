#!/usr/bin/env bash
# Re-sum and re-sign a published release after its macOS assets were uploaded, and copy it to `edge`
# when edge is the same commit. Runs in release-macos.yml. Safe to run again after any failure.
#
#   GH_TOKEN=... SIGNING_KEY_PEM=... scripts/release-add-macos.sh v0.6.12
#
# DRY_RUN=1 does everything except signing and changing releases.
set -euo pipefail

tag="$1"
target="aarch64-apple-darwin"
repo="${GITHUB_REPOSITORY:-automagik-si/alex}"
root="$(git rev-parse --show-toplevel)"
if ! [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "release-add-macos.sh: not a release tag: '${tag}'" >&2
  exit 1
fi
if [ -z "${SIGNING_KEY_PEM:-}" ] && [ -z "${DRY_RUN:-}" ]; then
  echo "release-add-macos.sh: no signing key; refusing to publish unsigned sums" >&2
  exit 1
fi
# SHA256SUMS.txt last: scripts/release-mac.sh reads it to tell whether a release is finished.
lists=(plugins-manifest.json SHA256SUMS.sig SHA256SUMS.txt)

asset_id() { # RELEASE NAME
  gh api "repos/${repo}/releases/tags/$1" --jq ".assets[] | select(.name == \"$2\") | .id"
}
rename_asset() { # ID NAME
  local try
  for try in 1 2 3; do
    gh api -X PATCH "repos/${repo}/releases/assets/$1" -f name="$2" > /dev/null && return 0
    sleep "$try"
  done
  return 1
}
# `gh release upload --clobber` deletes the old file before it uploads the new one. Upload under
# another name first, so the live file is missing only for the moment between delete and rename.
replace_asset() { # RELEASE FILE
  local name old new
  name="$(basename "$2")"
  cp "$2" "$work/${name}.new"
  gh release upload "$1" "$work/${name}.new" --repo "$repo" --clobber
  new="$(asset_id "$1" "${name}.new")"
  old="$(asset_id "$1" "$name")"
  [ -z "$old" ] || gh api -X DELETE "repos/${repo}/releases/assets/${old}"
  rename_asset "$new" "$name"
}
# Clean up after an interrupted run: delete assets whose upload was cut off, then finish a
# replacement that stopped between delete and rename.
recover() { # RELEASE
  local name new broken id
  broken="$(gh api "repos/${repo}/releases/tags/$1" --jq '.assets[] | select(.state != "uploaded") | .id')"
  for id in $broken; do
    gh api -X DELETE "repos/${repo}/releases/assets/${id}"
  done
  for name in "${lists[@]}"; do
    new="$(asset_id "$1" "${name}.new")"
    if [ -n "$new" ] && [ -z "$(asset_id "$1" "$name")" ]; then
      rename_asset "$new" "$name"
    fi
  done
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
[ -n "${DRY_RUN:-}" ] || recover "$tag"
gh release download "$tag" --repo "$repo" --dir "$work/dist" --pattern "alex-*" --pattern SHA256SUMS.txt
cd "$work/dist"

# Never re-sign a Linux file that changed since the release was published.
grep -v -- "$target" SHA256SUMS.txt > "$work/linux.sums"
sha256sum --quiet -c "$work/linux.sums"

for asset in "alex-${tag}-${target}.tar.gz" alex-{mcp,sandbox,serve,bridges,voice,bench,workflow,dataguard,simworld}-"$target"; do
  [ -s "$asset" ] || { echo "release-add-macos.sh: ${tag} has no ${asset}" >&2; exit 1; }
done
rm -f SHA256SUMS.txt
"$root/scripts/release-sums.sh" "$work/dist" "$tag"

mkdir "$work/edge"
for f in alex-*; do
  case "$f" in
    "alex-${tag}-"*.tar.gz) cp "$f" "$work/edge/alex-edge-${f#"alex-${tag}-"}" ;;
    *) cp "$f" "$work/edge/" ;;
  esac
done
"$root/scripts/release-sums.sh" "$work/edge" edge > /dev/null

# `edge` goes first, so the release only counts as finished once both are. A newer release may
# already own `edge`; leave it alone then. If one takes it over during this step, its own macOS
# build repairs edge, because every file that differs is replaced.
edge_commit="$(gh api "repos/${repo}/commits/edge" --jq .sha)"
tag_commit="$(gh api "repos/${repo}/commits/${tag}" --jq .sha)"
if [ "$edge_commit" = "$tag_commit" ]; then
  [ -n "${DRY_RUN:-}" ] || recover edge
  gh api "repos/${repo}/releases/tags/edge" --jq '.assets[] | "\(.digest // "" | ltrimstr("sha256:"))  \(.name)"' > "$work/edge.now"
  changed=()
  for f in "$work"/edge/alex-*; do
    grep -qxF "$(sha256sum "$f" | cut -d' ' -f1)  $(basename "$f")" "$work/edge.now" || changed+=("$f")
  done
  if [ -n "${DRY_RUN:-}" ]; then
    echo "dry run: would upload ${#changed[@]} changed files and the lists to edge"
  else
    [ "${#changed[@]}" -eq 0 ] || gh release upload edge "${changed[@]}" --repo "$repo" --clobber
    for name in "${lists[@]}"; do replace_asset edge "$work/edge/$name"; done
  fi
else
  echo "edge is not ${tag}; not updating it."
fi

if [ -n "${DRY_RUN:-}" ]; then
  echo "dry run: would replace ${lists[*]} on ${tag}"
else
  for name in "${lists[@]}"; do replace_asset "$tag" "$work/dist/$name"; done
fi
