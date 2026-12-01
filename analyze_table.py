#!/usr/bin/env python3
"""Analyze the SCSI command object table at CPU 0x5B3D06"""
import struct, sys

DUMP_FILE = sys.argv[1] if len(sys.argv) > 1 else "livedump_.bin"
BASE = 0x5B0000

with open(DUMP_FILE, 'rb') as f:
    data = f.read()

def off(cpu): return cpu - BASE
def cpu(o):   return BASE + o
def r32(o):   return struct.unpack_from('>I', data, o)[0]
def r16(o):   return struct.unpack_from('>H', data, o)[0]
def hexd(o, n=32):
    b = data[o:o+n]
    return ' '.join(f'{x:02X}' for x in b)

# The table starts at 0x5B3D06 — but let's back up and find the real start.
# Each entry appears to be 8 bytes: [opcode:1][flags:1][ptr:4][??:2] or similar.
# The stride from scan was 4, but entries showed 0x5B3D06, 0x5B3D0A, 0x5B3D0E — stride 4.
# Let's read backwards from 0x5B3D06 to find the table header/start.

TABLE_START_CPU = 0x5B3D06
TABLE_OFF = off(TABLE_START_CPU)

print("=== Backing up to find table start ===")
# Look at 128 bytes before the table
print(f"Bytes at CPU 0x{cpu(TABLE_OFF-64):06X} (64 bytes before table):")
for i in range(TABLE_OFF-64, TABLE_OFF+4, 16):
    print(f"  CPU 0x{cpu(i):06X}  {hexd(i, 16)}")

print()
print("=== Table entries starting at CPU 0x5B3D06 ===")
# Try stride 4 first (what scanner found), then 8
print("Reading as stride-4 entries (each entry = 4 bytes = pointer):")
for i in range(TABLE_OFF, TABLE_OFF + 128, 4):
    v = r32(i)
    in_ram   = BASE <= v < BASE + len(data)
    in_flash = 0x400000 <= v <= 0x4FFFFF
    tag = "RAM" if in_ram else ("FLASH" if in_flash else "---")
    b = data[i:i+4]
    print(f"  [{(i-TABLE_OFF)//4:3d}] CPU 0x{cpu(i):06X}  {' '.join(f'{x:02X}' for x in b)}  → 0x{v:08X}  {tag}")

print()
print("=== Examine candidate objects ===")
candidates = [0x5B3C50, 0x5B3C8C, 0x5B3CC8]
for obj_cpu in candidates:
    o = off(obj_cpu)
    print(f"Object @ CPU 0x{obj_cpu:06X}:")
    print(f"  {hexd(o, 32)}")
    opcode = data[o]
    flags  = data[o+1]
    ptr1   = r32(o+2)
    ptr2   = r32(o+6) if o+10 <= len(data) else None
    print(f"  opcode=0x{opcode:02X} flags=0x{flags:02X} ptr1=0x{ptr1:08X}" +
          (f" ptr2=0x{ptr2:08X}" if ptr2 else ""))
    print()

print("=== Search for 0x3C READ BUFFER in table region ===")
# Find all 0x3C bytes in the table region and see if they're opcode fields
TABLE_REGION = data[off(0x5B3900):off(0x5B4000)]
BASE_R = 0x5B3900
for i, b in enumerate(TABLE_REGION):
    if b == 0x3C:
        abs_cpu = BASE_R + i
        ctx = data[off(abs_cpu)-2:off(abs_cpu)+10]
        print(f"  0x3C @ CPU 0x{abs_cpu:06X}: {' '.join(f'{x:02X}' for x in ctx)}")

print()
print("=== Full context 0x5B3C00 - 0x5B3E00 ===")
for i in range(off(0x5B3C00), off(0x5B3E00), 16):
    b = data[i:i+16]
    hex_str = ' '.join(f'{x:02X}' for x in b)
    asc = ''.join(chr(x) if 0x20<=x<0x7F else '.' for x in b)
    print(f"  CPU 0x{cpu(i):06X}  {hex_str}  {asc}")
