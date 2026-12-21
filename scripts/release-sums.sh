#!/usr/bin/env bash
# Write SHA256SUMS.txt, plugins-manifest.json and (when SIGNING_KEY_PEM is set) the Ed25519
# SHA256SUMS.sig for the release assets in DIR.
#
#   SIGNING_KEY_PEM=... scripts/release-sums.sh dist v0.6.12
set -euo pipefail

dir="$1"
tag="$2"
cd "$dir"

sha256sum alex-*.tar.gz alex-mcp-* alex-sandbox-* alex-serve-* alex-bridges-* alex-voice-* alex-bench-* alex-workflow-* alex-dataguard-* alex-simworld-* | sort -k2 > SHA256SUMS.txt
cat SHA256SUMS.txt

python3 - "$tag" <<'PY'
import json, pathlib, sys
tag = sys.argv[1]
sums = {}
for line in pathlib.Path("SHA256SUMS.txt").read_text().splitlines():
    parts = line.split()
    if len(parts) >= 2:
        sums[parts[1].lstrip("*")] = parts[0]
plugins = []
for name in ("mcp", "sandbox", "serve", "bridges", "voice", "bench", "workflow", "dataguard", "simworld"):
    prefix = f"alex-{name}-"
    for asset, sha in sorted(sums.items()):
        if asset.startswith(prefix):
            target = asset.removeprefix(prefix)
            plugins.append({
                "name": name,
                "binary": f"alex-{name}",
                "target": target,
                "asset": asset,
                "sha256": sha,
            })
manifest = {
    "schema_version": "1.0",
    "release_tag": tag,
    "plugins": plugins,
}
pathlib.Path("plugins-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
PY

if [ -n "${SIGNING_KEY_PEM:-}" ]; then
  TMP_KEY="$(mktemp)"
  TMP_PUB="$(mktemp)"
  TMP_SIG="$(mktemp)"
  trap 'rm -f "$TMP_KEY" "$TMP_PUB" "$TMP_SIG"' EXIT
  chmod 600 "$TMP_KEY"
  printf '%s\n' "$SIGNING_KEY_PEM" > "$TMP_KEY"
  openssl pkey -in "$TMP_KEY" -pubout -out "$TMP_PUB"
  openssl pkeyutl -sign -inkey "$TMP_KEY" -rawin -in SHA256SUMS.txt -out "$TMP_SIG"
  openssl pkeyutl -verify -pubin -inkey "$TMP_PUB" -rawin -in SHA256SUMS.txt -sigfile "$TMP_SIG"
  python3 -c 'import pathlib, sys; b=pathlib.Path(sys.argv[1]).read_bytes(); assert len(b)==64; print(b.hex())' "$TMP_SIG" > SHA256SUMS.sig
  echo "Signed and verified SHA256SUMS.sig (64-byte Ed25519)."
else
  echo "note: ALEX_PLUGIN_SIGNING_KEY_PEM not set; skipping SHA256SUMS.sig generation."
fi
