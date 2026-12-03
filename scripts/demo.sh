#!/usr/bin/env bash
# End-to-end walkthrough: two members, seal, share, open, verify, tamper.
# Usage: scripts/demo.sh [path-to-sealcraft-binary]
set -euo pipefail

SEALCRAFT="${1:-target/debug/sealcraft}"
SEALCRAFT="$(cd "$(dirname "$SEALCRAFT")" && pwd)/$(basename "$SEALCRAFT")"
WORK="$(mktemp -d)"
cd "$WORK"
step() { printf '\n== %s ==\n' "$1"; }

step "1. Two people create identities"
"$SEALCRAFT" keygen --no-passphrase --name ana --out ana.json
"$SEALCRAFT" keygen --no-passphrase --name beto --out beto.json

step "2. Ana creates a vault and seals a document"
export SEALCRAFT_VAULT="$WORK/vault"
"$SEALCRAFT" -i ana.json init
printf 'Contrato de servicios, firmado el 12 de noviembre de 2026.\n' > contrato.txt
"$SEALCRAFT" -i ana.json seal contrato.txt --note "original firmado"
ID="$("$SEALCRAFT" -i ana.json --json list | sed -E 's/.*"object_id":"([0-9a-f]+)".*/\1/')"

step "3. Ana records the log head somewhere outside the vault"
HEAD="$("$SEALCRAFT" head)"
echo "anchored head: $HEAD"

step "4. Ana adds Beto; he gets access after a rekey"
"$SEALCRAFT" -i ana.json member add beto.pub.json
"$SEALCRAFT" -i beto.json open "$ID" --out beto-copy.txt && exit 1 || echo "(expected: Beto cannot open it yet)"
"$SEALCRAFT" -i ana.json rekey
"$SEALCRAFT" -i beto.json open "$ID" --out beto-copy.txt
cmp contrato.txt beto-copy.txt && echo "decrypted copy is identical to the original"

step "5. The custody log"
"$SEALCRAFT" log

step "6. Verification passes, and the anchored head is still in the chain"
"$SEALCRAFT" verify --expect-head "$HEAD"

step "7. Someone flips one byte of the encrypted file"
python3 - "$SEALCRAFT_VAULT/objects/$ID.age" <<'PY'
import sys
path = sys.argv[1]
data = bytearray(open(path, "rb").read())
data[-1] ^= 1
open(path, "wb").write(data)
PY
"$SEALCRAFT" verify && exit 1 || echo "(expected: verification fails, exit code $?)"

step "8. Someone deletes the last log entry to hide Beto's access"
# Flip the byte back first so the object itself is intact again.
python3 - "$SEALCRAFT_VAULT/objects/$ID.age" <<'PY'
import sys
path = sys.argv[1]
data = bytearray(open(path, "rb").read())
data[-1] ^= 1
open(path, "wb").write(data)
PY
BEFORE="$("$SEALCRAFT" head)"
sed -i.bak '$ d' "$SEALCRAFT_VAULT/log.jsonl" && rm "$SEALCRAFT_VAULT/log.jsonl.bak"
"$SEALCRAFT" verify
"$SEALCRAFT" verify --expect-head "$BEFORE" && exit 1 || echo "(expected: the anchor exposes the missing entry, exit code $?)"

printf '\nDemo finished. Work directory: %s\n' "$WORK"
