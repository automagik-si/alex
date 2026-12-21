#!/usr/bin/env bash
# Print the Alex version of a commit (default HEAD): MAJOR.MINOR.PATCH.
#
#   MAJOR.MINOR  comes from `[workspace.package] version` in Cargo.toml, which always ends in `.0`.
#   PATCH        is the number of first-parent commits since the commit that set that version.
#
# dev is squash-merged, so every merged PR adds one: 0.6.0 (the bump), 0.6.1, 0.6.2 ... 0.6.100.
# To start a new minor or major, change Cargo.toml to e.g. "0.7.0"; that commit is 0.7.0.
#
# Needs full history (actions/checkout `fetch-depth: 0`); fails loudly rather than guessing.
set -euo pipefail

ref="${1:-HEAD}"
cd "$(git rev-parse --show-toplevel)"

if [ "$(git rev-parse --is-shallow-repository)" = "true" ]; then
  echo "version.sh: shallow clone; fetch full history (fetch-depth: 0)" >&2
  exit 1
fi

base="$(git show "${ref}:Cargo.toml" | awk '
  /^\[workspace\.package\]/ { inpkg = 1; next }
  /^\[/                     { inpkg = 0 }
  inpkg && /^version[ \t]*=/ { gsub(/[" \t]/, ""); sub(/^version=/, ""); print; exit }')"

if ! [[ "$base" =~ ^([0-9]+)\.([0-9]+)\.0$ ]]; then
  echo "version.sh: [workspace.package] version must be MAJOR.MINOR.0 (got '${base}')" >&2
  exit 1
fi
major="${BASH_REMATCH[1]}"
minor="${BASH_REMATCH[2]}"

# The newest first-parent commit whose own diff wrote this exact version line.
anchor="$(git log "$ref" --first-parent --diff-merges=first-parent --no-patch -n 1 --format=%H \
  -G "^version = \"${major}\\.${minor}\\.0\"" -- Cargo.toml)"
if [ -z "$anchor" ]; then
  echo "version.sh: no commit on the first-parent history of ${ref} sets version ${base}" >&2
  exit 1
fi

patch="$(git rev-list --count --first-parent "${anchor}..${ref}")"
echo "${major}.${minor}.${patch}"
