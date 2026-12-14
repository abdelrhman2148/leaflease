#!/usr/bin/env bash
# Firmware signing demo. Raw signatures. wolfBoot / MCUboot adapters are not in this build.
set -eu
cd "$(dirname "$0")"
ROOT="$(pwd)/.demo"
rm -rf "$ROOT"
mkdir -p "$ROOT"
if [ -z "${LEAFLEASE:-}" ]; then
  cargo build -q -p leaflease-cli --manifest-path ../../Cargo.toml
  LEAFLEASE="../../target/debug/leaflease"
fi
CFG="$ROOT/leaflease.toml"
BACKEND="file://$ROOT/ledger"

"$LEAFLEASE" --config "$CFG" init --backend "$BACKEND"
KEY_ID="$("$LEAFLEASE" --config "$CFG" keygen --scheme lms-sha256-m32-h5-w4 --out "$ROOT/key.ll" | sed -n 's/^key_id=//p')"
"$LEAFLEASE" --config "$CFG" lease acquire --key "$KEY_ID" --count 4 --holder demo \
  --key-file "$ROOT/key.ll" --out "$ROOT/cursor.json"
"$LEAFLEASE" --config "$CFG" sign --cursor "$ROOT/cursor.json" --in firmware.bin --out "$ROOT/firmware.bin.sig"
"$LEAFLEASE" --config "$CFG" verify --pub "$ROOT/key.ll.pub" --in firmware.bin --sig "$ROOT/firmware.bin.sig"
"$LEAFLEASE" --config "$CFG" status --key "$KEY_ID"
"$LEAFLEASE" --config "$CFG" audit verify

cp "$ROOT/cursor.json" "$ROOT/cursor.reuse.json"
printf 'firmware-v2' > "$ROOT/more.bin"
"$LEAFLEASE" --config "$CFG" sign --cursor "$ROOT/cursor.json" --in "$ROOT/more.bin" --out "$ROOT/more.bin.sig"
cp "$ROOT/cursor.reuse.json" "$ROOT/cursor.json"
set +e
"$LEAFLEASE" --config "$CFG" sign --cursor "$ROOT/cursor.json" --in "$ROOT/more.bin" --out "$ROOT/reuse.bin.sig"
code=$?
set -e
if [ "$code" -ne 11 ]; then
  echo "expected exit 11 for a rolled-back cursor, got $code" >&2
  exit 1
fi

"$LEAFLEASE" --config "$CFG" backup --out "$ROOT/backup.ll"
set +e
"$LEAFLEASE" --config "$CFG" restore --from "$ROOT/backup.ll" --backend "file://$ROOT/no-evidence"
code=$?
set -e
if [ "$code" -eq 0 ]; then
  echo "restore without evidence must fail" >&2
  exit 1
fi
"$LEAFLEASE" --config "$CFG" restore --from "$ROOT/backup.ll" \
  --backend "file://$ROOT/restored" --evidence "$ROOT"
set +e
"$LEAFLEASE" --config "$CFG" --backend "file://$ROOT/restored" sign \
  --cursor "$ROOT/cursor.reuse.json" --in firmware.bin --out "$ROOT/again.bin.sig"
code=$?
set -e
if [ "$code" -ne 13 ]; then
  echo "expected exit 13 for a cursor from before restore, got $code" >&2
  exit 1
fi
echo "demo ok"
