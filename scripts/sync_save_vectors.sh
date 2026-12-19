#!/usr/bin/env bash
# Copies the `save` section of the Secret Keeper protocol vectors (saving to
# the vault, protocol § 4.8): packets the app accepts and refuses, and the
# envelopes of one exchange. packages/core/test/save.test.ts runs the packet
# check on them; the app runs the same vectors through its own parser, so
# the two cannot drift apart unnoticed. The vectors hold sample data in
# Russian: they are recorded for the app.
#
#   ./scripts/sync_save_vectors.sh [path to the secret_keeper repo]
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
sk="${1:-$here/../secret_keeper}"
src="$sk/tools/test_vectors/test_vectors.json"
[ -f "$src" ] || { echo "no $src" >&2; exit 1; }
node -e '
const fs = require("fs");
const vectors = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
if (!vectors.save) throw new Error("no save section in the vectors");
fs.writeFileSync(process.argv[2], JSON.stringify(vectors.save, null, 2) + "\n");
' "$src" "$here/packages/core/test/fixtures/save_vectors.json"
echo "save vectors synced from secret_keeper $(git -C "$sk" rev-parse --short HEAD)"
