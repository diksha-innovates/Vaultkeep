#!/usr/bin/env bash
# End-to-end demo of vaultkeep: init, put, get, list, audit log, rotate,
# and proof that the on-disk vault file is ciphertext, not plaintext.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/build/vaultkeep"
VAULT="/tmp/vaultkeep_demo.vk"

rm -f "$VAULT" "$VAULT.audit.log"

export VAULTKEEP_FILE="$VAULT"
export VAULTKEEP_PASS="D3mo-Master-Pass!"

echo "== 1. init vault =="
"$BIN" init

echo
echo "== 2. store secrets =="
"$BIN" put db_password <<< "s3cr3t-db-pw"
"$BIN" put aws_access_key <<< "AKIA-DEMO-KEY-0001"
"$BIN" put stripe_api_key <<< "sk_live_demo_0000000000"

echo
echo "== 3. list secrets =="
"$BIN" list

echo
echo "== 4. retrieve a secret =="
"$BIN" get db_password

echo
echo "== 5. raw vault file on disk (must be ciphertext, no plaintext secrets) =="
cat "$VAULT"
echo
echo "    (grep check: searching raw file for the plaintext value...)"
if grep -q "s3cr3t-db-pw" "$VAULT"; then
  echo "    FAIL: plaintext leaked into vault file!"
  exit 1
else
  echo "    OK: plaintext value not found in vault file."
fi

echo
echo "== 6. audit log (operations + key names, never values) =="
"$BIN" audit

echo
echo "== 7. file permissions check =="
ls -la "$VAULT"

echo
echo "== 8. rotate master password =="
export VAULTKEEP_NEW_PASS="N3w-Master-Pass!"
"$BIN" rotate-master-password
unset VAULTKEEP_PASS
export VAULTKEEP_PASS="N3w-Master-Pass!"
echo "   re-reading a secret with the NEW password:"
"$BIN" get aws_access_key

echo
echo "== 9. delete a secret =="
"$BIN" delete stripe_api_key
"$BIN" list

echo
echo "Demo complete."
