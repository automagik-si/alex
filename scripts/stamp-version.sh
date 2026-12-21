#!/usr/bin/env bash
# Write a version into `[workspace.package] version` in Cargo.toml, so every crate's
# CARGO_PKG_VERSION (alex --version, the updater, User-Agent, plugin manifests) reports it.
#
#   scripts/stamp-version.sh            # stamp the commit-based version (scripts/version.sh)
#   scripts/stamp-version.sh 0.6.42     # stamp an explicit version
#
# Release CI runs this before building. It edits the working tree: don't commit the result.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
version="${1:-$(scripts/version.sh)}"
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "stamp-version.sh: not a MAJOR.MINOR.PATCH version: '${version}'" >&2
  exit 1
fi

tmp="$(mktemp)"
awk -v v="$version" '
  /^\[workspace\.package\]/ { inpkg = 1; print; next }
  /^\[/                     { inpkg = 0 }
  inpkg && !done && /^version[ \t]*=/ { print "version = \"" v "\""; done = 1; next }
  { print }
  END { if (!done) exit 3 }' Cargo.toml > "$tmp" || {
  rm -f "$tmp"
  echo "stamp-version.sh: no [workspace.package] version in Cargo.toml" >&2
  exit 1
}
cat "$tmp" > Cargo.toml
rm -f "$tmp"
echo "$version"
