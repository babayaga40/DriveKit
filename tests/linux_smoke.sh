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
out=$(FAKE_SGIO_DRIVE=s12u run $BIN report D </dev/null)
check "report: platform + kernel ID"        "$out" "Kernel ID : ID43"
check "report: key from the table row"      "$out" "0xEE9A5CDB   (key table, platform 8F01 / kernel ID43)"
check "report: serial masked by default"     "$out" "SFDL\*\*\*\*\*\*\*\*"
case "$out" in *123456*) echo "  FAIL  report leaked the serial/seq"; fail=1;; *) echo "  ok    report does not leak the serial";; esac
check "report: internal model read live"      "$out" "Internal model identifier: PIONEER BDR-212T   (read live"
check "report: physical drive from INQUIRY"   "$out" "Physical drive: BDR-S12U"
check "report: UHD no on plain firmware"     "$out" "UHD (fw)  : NO"
out=$(FAKE_SGIO_DRIVE=s12u FAKE_SGIO_UHD=1 run $BIN report D </dev/null)
check "report: UHD yes when signature present" "$out" "UHD (fw)  : YES"
out=$(FAKE_SGIO_DRIVE=s12u FAKE_SGIO_UHD=1 run $BIN report D --no-uhd </dev/null)
check "report --no-uhd skips the scan"        "$out" "not scanned (--no-uhd)"
out=$(FAKE_SGIO_DRIVE=s12u FAKE_SGIO_DIAG=1 run $BIN diag D --out /tmp/dk_diag_t </dev/null)
check "diag: decodes 0xFC records"            "$out" "id=90D2F1 len=6  FF 15 00 00 00 0A"
check "diag: signed 32-bit payload"           "$out" "id=90F60E len=4  FF FF FF FE  = -2"
check "diag: record framing verified"         "$out" "framed correctly"
check "diag: reads 0xA0 words"                "$out" "\[000\] 1234 0000 ABCD"
if [ -s /tmp/dk_diag_t_fc.bin ] && [ -s /tmp/dk_diag_t_a0.bin ]; then echo "  ok    diag saves both files"; else echo "  FAIL  diag files missing"; fail=1; fi
rm -f /tmp/dk_diag_t_fc.bin /tmp/dk_diag_t_fc.txt /tmp/dk_diag_t_a0.bin
{ head -c 800 /dev/zero | tr '\0' '\377'; printf 'DSLD654321PJ'; } > /tmp/dk_a0_t.bin
out=$(FAKE_SGIO_A0FILE=/tmp/dk_a0_t.bin FAKE_SGIO_DRIVE=s12u FAKE_SGIO_DIAG=1 run $BIN diag D --out /tmp/dk_diag_t </dev/null)
check "diag: A0 serial shown masked"          "$out" "DSLDxxxxxxxx"
case "$out" in *654321*) echo "  FAIL  diag leaked the A0 serial"; fail=1;; *) echo "  ok    diag does not leak the A0 serial";; esac
out=$(FAKE_SGIO_A0FILE=/tmp/dk_a0_t.bin FAKE_SGIO_DRIVE=s12u FAKE_SGIO_DIAG=1 run $BIN diag D --serial --out /tmp/dk_diag_t </dev/null)
check "diag --serial shows the A0 serial"     "$out" "DSLD654321PJ"
rm -f /tmp/dk_a0_t.bin /tmp/dk_diag_t_*
out=$(FAKE_SGIO_DRIVE=s12u FAKE_SGIO_DIAG=1 run $BIN diag D --more --out /tmp/dk_diag_m </dev/null)
check "diag --more: answered surface saved"  "$out" "saved 32 bytes to /tmp/dk_diag_m_status_e0.bin"
check "diag --more: refusal reported"         "$out" "refused (key=05 ASC=20/00)"
rm -f /tmp/dk_diag_m_*
out=$(FAKE_SGIO_DRIVE=s12u FAKE_SGIO_F4=1 run $BIN f4scan D --out /tmp/dk_f4_t </dev/null)
check "f4scan: capacity from descriptor"      "$out" "capacity reported by the drive: 0x40000"
check "f4scan: dump saved"                    "$out" "dk_f4_t_f4.bin"
check "f4scan: map shows erased, zero, random"    "$out" "000000  F0RR"
check "f4scan: finds the 64 KiB repeat period" "$out" "period 0x10000"
check "f4scan: finds the plaintext header"    "$out" "plaintext header at 0x010000"
check "f4scan: serial masked in strings"      "$out" "SFDLxxxxxxxx"
case "$out" in *123456*) echo "  FAIL  f4scan leaked the serial"; fail=1;; *) echo "  ok    f4scan does not leak the serial";; esac
out=$(run $BIN f4scan --file /tmp/dk_f4_t_f4.bin </dev/null)
check "f4scan offline analysis"               "$out" "period 0x10000"
cp /tmp/dk_f4_t_f4.bin /tmp/dk_f4_t2.bin; printf 'Z' | dd of=/tmp/dk_f4_t2.bin bs=1 seek=70000 conv=notrunc 2>/dev/null
out=$(run $BIN f4scan --file /tmp/dk_f4_t_f4.bin --file2 /tmp/dk_f4_t2.bin </dev/null)
check "f4scan diff finds the changed block"   "$out" "1 of 64 blocks differ"
rm -f /tmp/dk_f4_t_f4.bin /tmp/dk_f4_t2.bin
out=$(FAKE_SGIO_DRIVE=s12u FAKE_SGIO_F4=wrap run $BIN f4scan D --out /tmp/dk_f4_w </dev/null)
check "f4scan: bogus capacity noticed"        "$out" "capacity equals bytes 1..3 of the data"
check "f4scan: offset test runs"              "$out" "offset test"
check "f4scan: trigger-region test runs"   "$out" "trigger-region test (0xA4 bytes at offsets around 0x8394B4"
check "f4scan: length test runs"             "$out" "length 0x100000: answered, 0 of 31 later"
check "f4scan: no advancing pointer"          "$out" "identical (no read pointer"
check "f4scan: repeating window stops sweep"  "$out" "first three 32 KiB reads are identical"
check "f4scan: only 32 KiB saved"             "$out" "saved 32768 bytes"
rm -f /tmp/dk_f4_w_f4.bin
out=$(FAKE_SGIO_DRIVE=s12u run $BIN diag D </dev/null)
check "diag: unsupported drive handled"       "$out" "Summary: 0xFC log unavailable"
rm -f diag_fc.bin diag_a0.bin
out=$(FAKE_SGIO_DRIVE=s12u run $BIN report D --serial </dev/null)
check "report --serial shows it"             "$out" "SFDL123456WL"
rm -f "$DEV"
[ $fail -eq 0 ] && echo "ALL PASSED" || { echo "FAILURES"; exit 1; }
