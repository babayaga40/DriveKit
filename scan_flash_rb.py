#!/usr/bin/env python3
"""
Scan XD06U flash ROM for READ BUFFER (0x3C) SCSI dispatch table.

Usage: python3 scan_flash_rb.py <flash.bin> [flash_base=0x000000]

H8S flash is identity-mapped: CPU addr == file offset.
Pioneer SCSI dispatch tables typically contain (opcode, handler_ptr) pairs
or arrays of pointers to command objects whose first byte is the opcode.

We search for:
  1. CMP.B #0x3C, Rn  (5n 3C) — mode dispatch on READ BUFFER opcode
  2. Any table containing 0x3C as an opcode field near function pointers
  3. The bytes 00 45 9F F5 (the flash handler ptr seen in live dump scan [3])
  4. SCSI dispatch arrays: sequential opcodes with handler pointers
"""
import struct, sys

FLASH_FILE = sys.argv[1]
FLASH_BASE = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x000000

with open(FLASH_FILE, 'rb') as f:
    flash = f.read()

print(f"Flash: {FLASH_FILE}  size=0x{len(flash):X}  base=0x{FLASH_BASE:06X}")
print()

def r32(data, off):
    if off + 4 > len(data): return None
    return struct.unpack_from('>I', data, off)[0]

FLASH_END = FLASH_BASE + len(flash)

# ---------------------------------------------------------------------------
# 1. Search for the known handler pointer 0x00459FF5 from scan [3]
# ---------------------------------------------------------------------------
print("=== [1] Search for handler ptr 0x00459FF5 ===")
TARGET = bytes([0x00, 0x45, 0x9F, 0xF5])
idx = 0
while True:
    i = flash.find(TARGET, idx)
    if i == -1: break
    cpu = FLASH_BASE + i
    ctx = flash[max(0,i-8):i+16]
    print(f"  @ offset 0x{i:06X}  CPU 0x{cpu:06X}: {ctx.hex(' ')}")
    idx = i + 1

# ---------------------------------------------------------------------------
# 2. CMP.B #0x3C, Rn  (5n 3C pattern in flash = H8S dispatch on RB opcode)
# ---------------------------------------------------------------------------
print()
print("=== [2] CMP.B #0x3C,Rn instructions in flash ===")
for i in range(len(flash) - 4):
    if 0x50 <= flash[i] <= 0x57 and flash[i+1] == 0x3C:
        # Confirm: followed by a branch (Bcc)
        if flash[i+2] in (0x46, 0x47, 0x40, 0x48):
            cpu = FLASH_BASE + i
            ctx = flash[i:i+24]
            print(f"  @ offset 0x{i:06X}  CPU 0x{cpu:06X}: {ctx.hex(' ')}")

# ---------------------------------------------------------------------------
# 3. SCSI opcode table scan: look for a region where byte[0] of consecutive
#    8-or-12-byte entries follows the SCSI opcode sequence around 0x3C.
#    Pioneer format: [opcode:1][flags/len:1][0x00:2][handler_ptr:4] or similar
# ---------------------------------------------------------------------------
print()
print("=== [3] SCSI dispatch table scan (opcode sequences near 0x3C) ===")
# Look for 0x3B, 0x3C, 0x3D as consecutive opcodes in a table
for stride in (6, 8, 10, 12):
    for i in range(0, len(flash) - stride*4, 2):
        # Check for opcode sequence 0x3A..0x3E at stride boundaries
        opcodes = [flash[i + j*stride] for j in range(5) if i + j*stride < len(flash)]
        if opcodes == [0x3A, 0x3B, 0x3C, 0x3D, 0x3E] or \
           opcodes == [0x38, 0x3A, 0x3C, 0x3E, 0x40] or \
           [0x3B, 0x3C, 0x3D] == opcodes[:3]:
            cpu = FLASH_BASE + i
            block = flash[i:i+stride*5]
            print(f"  stride={stride} @ offset 0x{i:06X}  CPU 0x{cpu:06X}")
            for j in range(5):
                entry = block[j*stride:(j+1)*stride]
                print(f"    [{j}] {entry.hex(' ')}")
            print()

# ---------------------------------------------------------------------------
# 4. Pioneer-specific: look for READ BUFFER handler by searching for
#    the SCSI READ BUFFER mode switch sequence:
#    After receiving opcode 0x3C, firmware reads CDB[1] (mode byte) and
#    switches. Look for a function that checks CDB[1] against 0x00,0x01,0x02,
#    0x03,0x0B,0x0E,0x0F as CMP.B chains.
# ---------------------------------------------------------------------------
print()
print("=== [4] READ BUFFER mode dispatch (CMP.B chains for modes 0x02,0x0B,0x0E) ===")
MODE_BYTES = {0x00, 0x01, 0x02, 0x03, 0x0B, 0x0E, 0x0F, 0x11}
for i in range(len(flash) - 16):
    if not (0x50 <= flash[i] <= 0x57): continue
    if flash[i+1] not in MODE_BYTES: continue
    if flash[i+2] not in (0x46, 0x47): continue
    # Count consecutive CMP.B/branch pairs
    count = 1
    j = i + 4
    while j + 4 <= len(flash) and count < 8:
        if 0x50 <= flash[j] <= 0x57 and flash[j+1] in MODE_BYTES and flash[j+2] in (0x46,0x47):
            count += 1
            j += 4
        else:
            break
    if count >= 3:
        cpu = FLASH_BASE + i
        block = flash[i:i+count*4+8]
        modes = [flash[i+k*4+1] for k in range(count)]
        print(f"  @ offset 0x{i:06X}  CPU 0x{cpu:06X}  modes={[hex(m) for m in modes]}")
        print(f"    {block.hex(' ')}")
        print()

# ---------------------------------------------------------------------------
# 5. Search for a jump table where entry for 0x3C leads to a function
#    that starts with standard H8S function prologue
# ---------------------------------------------------------------------------
print()
print("=== [5] Flash function at handler ptr 0x00459FF5 ===")
PTR_OFF = 0x459FF5 - FLASH_BASE
if 0 <= PTR_OFF < len(flash):
    block = flash[PTR_OFF:PTR_OFF+64]
    print(f"  @ flash offset 0x{PTR_OFF:06X}:")
    for j in range(0, 64, 16):
        chunk = block[j:j+16]
        print(f"    {chunk.hex(' ')}")
else:
    print(f"  0x459FF5 is outside flash range")
    # Try as a relative offset
    print(f"  (flash covers 0x{FLASH_BASE:06X}-0x{FLASH_END:06X})")
