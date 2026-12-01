#!/usr/bin/env python3
"""
Check what's actually in the live dump:
1. Find zlib streams (78 9C, 78 DA, 78 01) — if present, COMP wasn't decompressed yet
2. Find H8S instruction patterns (valid opcodes, not random bytes)
3. Find the actual decompressed region by looking for dense H8S code
4. Try to decompress any zlib streams found
"""
import struct, sys, zlib

DUMP_FILE = sys.argv[1] if len(sys.argv) > 1 else "livedump_.bin"
BASE = 0x5B0000

with open(DUMP_FILE, 'rb') as f:
    data = f.read()

def cpu(o): return BASE + o

print(f"=== Checking dump for zlib magic bytes ===")
ZLIB_HEADERS = [b'\x78\x9C', b'\x78\xDA', b'\x78\x01', b'\x78\x5E']
for magic in ZLIB_HEADERS:
    idx = 0
    while True:
        i = data.find(magic, idx)
        if i == -1: break
        print(f"  zlib {magic.hex()} @ offset 0x{i:05X}  CPU 0x{cpu(i):06X}")
        # Try to decompress from here
        try:
            dec = zlib.decompress(data[i:i+65536])
            print(f"    *** DECOMPRESSED OK: {len(dec)} bytes ***")
            print(f"    First 32 bytes: {dec[:32].hex(' ')}")
        except Exception as e:
            print(f"    (decompress failed: {e})")
        idx = i + 1

print()
print("=== H8S instruction density scan ===")
# H8S common opcodes:
#   6D (MOV.L @(disp,ERn)), 01 (prefix), 7A (MOV.L #imm,ERn)
#   79 (MOV.W #imm,Rn), 69 (MOV.W), 6F (MOV.W @(disp,ERn))
#   54 70 (RTS), 5E (JSR @ERn), 5A (JSR @addr)
# Count valid H8S instructions per 256-byte window
H8S_OPCODES = {0x01,0x04,0x05,0x06,0x07,0x0C,0x0D,0x0F,
               0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
               0x1A,0x1B,0x1C,0x1D,0x1E,0x1F,
               0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F,
               0x38,0x39,0x3A,0x3B,0x3C,0x3D,0x3E,0x3F,
               0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,
               0x4A,0x4B,0x4C,0x4D,0x4E,0x4F,
               0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,
               0x58,0x59,0x5A,0x5B,0x5C,0x5D,0x5E,0x5F,
               0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,
               0x68,0x69,0x6A,0x6B,0x6C,0x6D,0x6E,0x6F,
               0x78,0x79,0x7A,0x7B,0x7C,0x7D,0x7E,0x7F,
               0x80,0x88,0x89,0x8A,0x8B,0x8C,0x8D,0x8E,0x8F,
               0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,
               0xA0,0xA8,0xAA,0xAB}

WINDOW = 256
best_regions = []
for i in range(0, len(data) - WINDOW, WINDOW):
    window = data[i:i+WINDOW]
    score = sum(1 for b in window[::2] if b in H8S_OPCODES)
    if score > 80:  # >80/128 even-bytes look like H8S opcodes
        best_regions.append((score, i))

best_regions.sort(reverse=True)
print(f"Top 10 regions with H8S-like instruction density:")
for score, off in best_regions[:10]:
    print(f"  CPU 0x{cpu(off):06X}  score={score}/128  bytes: {data[off:off+16].hex(' ')}")

print()
print("=== Check specific known-good addresses from early cluster (0x5B0EF2) ===")
# The pointer clusters pointed to 0x5B0EF2, 0x5B0F1C etc (stride 0x2A)
# If these are real H8S functions they should start with valid opcodes
for addr in [0x5B0EF2, 0x5B0F1C, 0x5B0F46, 0x5B1042, 0x5B106C]:
    off = addr - BASE
    b = data[off:off+16]
    print(f"  CPU 0x{addr:06X}: {b.hex(' ')}")

print()
print("=== Entropy per 4KB block ===")
import math
for i in range(0, len(data), 0x1000):
    block = data[i:i+0x1000]
    counts = [0]*256
    for b in block: counts[b] += 1
    entropy = -sum((c/len(block))*math.log2(c/len(block)) for c in counts if c > 0)
    bar = '#' * int(entropy * 5)
    print(f"  CPU 0x{cpu(i):06X}  entropy={entropy:.2f}  {bar}")
