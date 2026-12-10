#!/bin/sh
# Smoke test for the Linux SG_IO layer using tests/fake_sgio.c (no hardware).
# Usage: tests/linux_smoke.sh   (run from the repo root after `make -f Makefile.linux`)
BIN=build/drivekit; FAKE=build/fake_sgio.so; DEV=/tmp/dk_fake_sr0
touch "$DEV"; fail=0
run() { DK_DEVICES="$DEV" LD_PRELOAD="./$FAKE" "$@" 2>&1; }
check() { # name, haystack, needle
  if printf '%s' "$2" | grep -q -- "$3"; then echo "  ok    $1"
  else echo "  FAIL  $1   (wanted: $3)"; fail=1; fi; }

echo "drivekit Linux SG_IO smoke test"
out=$(run $BIN info D </dev/null)
check "enumerates + opens D:"            "$out" "\[linux\] D: = $DEV"
check "INQUIRY CDB 12 00 00 00 60 00"    "$out" "CDB=120000006000 dir=IN len=96"
check "vendor decoded"                   "$out" "Vendor    : PIONEER"
check "firmware decoded"                 "$out" "Firmware  : 1.06"
out=$(run $BIN sendcdb D 3B 02 92 00 0D 3C 00 00 04 00 --data 00 11 22 33 </dev/null)
check "WRITE BUFFER maps to dir=OUT len=4" "$out" "CDB=3B0292000D3C00000400 dir=OUT len=4"
check "CHECK CONDITION sense reaches tool" "$out" "key=05 ASC=20"
out=$(run $BIN sendcdb D 12 00 00 00 24 00 </dev/null)
check "GOOD status + data returned"      "$out" "Status: GOOD"
out=$(run $BIN info F </dev/null)
check "unmapped letter fails cleanly"    "$out" "no optical drive mapped to F:"
out=$(FAKE_SGIO_MODE=timeout DK_DEVICES="$DEV" LD_PRELOAD="./$FAKE" timeout 20 $BIN info D </dev/null 2>&1); rc=$?
if [ $rc -ne 124 ]; then echo "  ok    transport timeout does not hang (exit $rc)"; else echo "  FAIL  hung on timeout"; fail=1; fi
out=$(FAKE_SGIO_MODE=eperm DK_DEVICES="$DEV" LD_PRELOAD="./$FAKE" timeout 20 $BIN info D </dev/null 2>&1)
check "kernel EPERM tells the user to use root" "$out" "Run DriveKit as root"
rm -f "$DEV"
[ $fail -eq 0 ] && echo "ALL PASSED" || { echo "FAILURES"; exit 1; }
