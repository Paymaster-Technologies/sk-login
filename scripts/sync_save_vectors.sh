#!/usr/bin/env bash
# Copies the `save` section of the Secret Keeper protocol vectors (saving to
# the vault, protocol § 4.8): packets the app accepts and refuses, and the
# envelopes of one exchange. packages/core/test/save.test.ts runs the packet
# check on them; the app runs the same vectors through its own parser, so
# the two cannot drift apart unnoticed. The vectors hold sample data in
# Russian: they are recorded for the app.
#
# Also copies save_edge_packets.json: packets at the edges of the rules,
# where one rule reads differently in Dart (the app), JavaScript (this
# library) and .NET. `error` there is the answer of the app, `node` the
# refusal of this library where it is stricter than the app. The app and
# the .NET library run the same file.
#
#   ./scripts/sync_save_vectors.sh [path to the secret_keeper repo]
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
sk="${1:-$here/../secret_keeper}"
src="$sk/tools/test_vectors/test_vectors.json"
edge="$sk/tools/test_vectors/save_edge_packets.json"
[ -f "$src" ] || { echo "no $src" >&2; exit 1; }
[ -f "$edge" ] || { echo "no $edge" >&2; exit 1; }
node -e '
const fs = require("fs");
const vectors = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
if (!vectors.save) throw new Error("no save section in the vectors");
fs.writeFileSync(process.argv[2], JSON.stringify(vectors.save, null, 2) + "\n");
' "$src" "$here/packages/core/test/fixtures/save_vectors.json"
cp "$edge" "$here/packages/core/test/fixtures/save_edge_packets.json"
echo "save vectors synced from secret_keeper $(git -C "$sk" rev-parse --short HEAD)"
