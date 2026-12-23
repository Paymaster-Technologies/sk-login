#!/usr/bin/env bash
# Copies the `save` section of the Secret Keeper protocol vectors (saving to
# the vault, protocol § 4.8): packets the app accepts and refuses, and the
# envelopes of one exchange. packages/core/test/save.test.ts runs the packet
# check on them; the app runs the same vectors through its own parser, so
# the two cannot drift apart unnoticed. The vectors hold sample data in
# Russian: they are recorded for the app.
#
# Also copies the `sign` section (signing a document, protocol § 4.9):
# signatures, forged ones, documents the app shows and refuses.
# packages/core/test/sign.test.ts runs the signature check and the document
# check on them.
#
# Also copies the `request` section (a data request for the service's own
# record, protocol § 4.6): what the service gets from the text of the third
# envelope, accepted and refused. packages/core/test/request.test.ts runs
# the server check on them.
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
if (!vectors.sign) throw new Error("no sign section in the vectors");
if (!vectors.request) throw new Error("no request section in the vectors");
fs.writeFileSync(process.argv[2], JSON.stringify(vectors.save, null, 2) + "\n");
fs.writeFileSync(process.argv[3], JSON.stringify({ mnemonic: vectors.mnemonic, ...vectors.sign }, null, 2) + "\n");
fs.writeFileSync(process.argv[4], JSON.stringify(vectors.request, null, 2) + "\n");
' "$src" "$here/packages/core/test/fixtures/save_vectors.json" "$here/packages/core/test/fixtures/sign_vectors.json" "$here/packages/core/test/fixtures/request_vectors.json"
cp "$edge" "$here/packages/core/test/fixtures/save_edge_packets.json"
echo "save, sign and request vectors synced from secret_keeper $(git -C "$sk" rev-parse --short HEAD)"
