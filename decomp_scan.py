#!/usr/bin/env python3
"""
Decompress the main COMP zlib stream from live dump and scan it
for the READ BUFFER (0x3C) SCSI dispatch table.

The big stream at CPU 0x5C9A00 decompresses to 102,100 bytes of H8S code.
We need to find its load address to know CPU addresses, then find the
READ BUFFER command object and dispatch table.
"""
import struct, sys, zlib

DUMP_FILE = sys.argv[1] if len(sys.argv) > 1 else "livedump_.bin"
BASE = 0x5B0000

with open(DUMP_FILE, 'rb') as f:
    data = f.read()

def off(cpu): return cpu - BASE
def cpu_d(o): return BASE + o

# ---------------------------------------------------------------------------
# 1. Decompress the main stream at CPU 0x5C9A00
# ---------------------------------------------------------------------------
STREAM_CPU = 0x5C9A00
stream_off = off(STREAM_CPU)

print(f"Decompressing stream at CPU 0x{STREAM_CPU:06X} (offset 0x{stream_off:05X})...")
dec = zlib.decompress(data[stream_off:])
print(f"  Decompressed: {len(dec):,} bytes = 0x{len(dec):X}")
print(f"  First 64 bytes: {dec[:64].hex(' ')}")

# Save it
out_name = "comp_decomp.bin"
with open(out_name, 'wb') as f:
    f.write(dec)
print(f"  Saved to {out_name}")
print()

# ---------------------------------------------------------------------------
# 2. Find the load address: search for a known H8S pattern or string
# that we can cross-reference with flash analysis.
# The decompressed data starts with what looks like H8S instructions.
# Try to find the load base by looking for SCSI opcode tables.
#
# Also try the other successful stream at CPU 0x5BFBB8 (20410 bytes, strings)
# and CPU 0x5C264C (44752 bytes, Matsushita strings).
# ---------------------------------------------------------------------------

print("=== Decompress all successful streams ===")
streams = [
    (0x5BFBB8, "sony_strings"),
    (0x5C264C, "matsushita_strings"),
    (0x5C6D38, "addr_table"),
    (0x5C8FA8, "small_4k"),
    (0x5C98F8, "small_4k_2"),
    (0x5C9A00, "main_code_102k"),
]
decoded = {}
for scpu, name in streams:
    soff = off(scpu)
    try:
        d = zlib.decompress(data[soff:])
        decoded[name] = (scpu, d)
        print(f"  {name}: CPU 0x{scpu:06X} → {len(d):,} bytes")
        # Show first 48 as ASCII if printable
        asc = ''.join(chr(b) if 0x20<=b<0x7F else '.' for b in d[:48])
        print(f"    ASCII: {asc}")
    except Exception as e:
        print(f"  {name}: FAILED ({e})")
print()

# ---------------------------------------------------------------------------
# 3. Scan the main 102K decompressed block for READ BUFFER structures.
# We don't know its load address yet, so we scan for patterns:
#   a) SCSI opcode 0x3C as first byte of an 8-byte struct with a 4-byte ptr
#   b) CMP.B #0x3C, Rn  = 5n 3C  (H8S compare against READ BUFFER opcode)
#   c) String "READ" or mode dispatch sequences
# ---------------------------------------------------------------------------
print("=== Scanning main decompressed block for READ BUFFER ===")
main = dec  # 102,100 bytes

# (a) Find 0x3C as a potential opcode in a command object
print("[a] 0x3C bytes with adjacent 4-byte pointer-shaped values:")
for i in range(len(main) - 8):
    if main[i] != 0x3C: continue
    # Check bytes[2:6] for a pointer — either 0x004xxxxx or 0x005xxxxx
    for poff in (2, 4):
        if i + poff + 4 > len(main): continue
        v = struct.unpack_from('>I', main, i+poff)[0]
        if (0x00400000 <= v <= 0x004FFFFF) or (0x00500000 <= v <= 0x007FFFFF):
            print(f"  offset 0x{i:05X}: {main[i:i+12].hex(' ')}  ptr@+{poff}=0x{v:08X}")
            break

print()
# (b) CMP.B #0x3C, Rn  (H8S: 50..57 3C)
print("[b] CMP.B #0x3C,Rn instructions (dispatch on READ BUFFER opcode):")
for i in range(len(main) - 2):
    if 0x50 <= main[i] <= 0x57 and main[i+1] == 0x3C:
        ctx = main[max(0,i-4):i+16]
        print(f"  offset 0x{i:05X}: {ctx.hex(' ')}")

print()
# (c) Find the [00 00 07 20] table header pattern in decompressed data
print("[c] Table header pattern [00 00 07 20] in decompressed data:")
HDR = bytes([0x00,0x00,0x07,0x20])
idx = 0
while True:
    i = main.find(HDR, idx)
    if i == -1: break
    # Read entries after header
    opcodes = []
    j = i + 4
    while j + 4 <= len(main):
        v = struct.unpack_from('>I', main, j)[0]
        if v == 0: break
        # Can't check if it's a valid RAM addr without knowing load base
        # but we can check the byte at the pointed offset within the buffer
        # if the pointer looks like it might be offset-based (small value)
        opcodes.append(v)
        j += 4
        if len(opcodes) > 32: break
    print(f"  offset 0x{i:05X}: {len(opcodes)} entries, first values: {[hex(v) for v in opcodes[:6]]}")
    idx = i + 4

print()
# (d) Look for the load base by finding a pointer that, when interpreted as
# "load_base + decompressed_offset", points back into itself.
# If the decompressed block contains self-referential pointers, we can
# solve for load_base.
print("[d] Solve for load base using self-referential pointers:")
# Find all 4-byte big-endian values that look like RAM pointers
candidates = {}
for i in range(0, len(main)-3, 2):
    v = struct.unpack_from('>I', main, i)[0]
    if 0x00500000 <= v <= 0x007FFFFF:
        # If load_base = v - i, then this is self-referential
        lb = v - i
        if 0x00500000 <= lb <= 0x007F0000:
            candidates[lb] = candidates.get(lb, 0) + 1

# Sort by frequency — the real load base will appear many times
sorted_lb = sorted(candidates.items(), key=lambda x: -x[1])
print(f"  Top candidate load bases (by frequency of self-referential pointers):")
for lb, count in sorted_lb[:10]:
    print(f"    load_base=0x{lb:06X}  votes={count}")

if sorted_lb:
    best_lb = sorted_lb[0][0]
    print(f"\n  Best guess: load_base = 0x{best_lb:06X}")
    print(f"  Decompressed block would cover CPU 0x{best_lb:06X} - 0x{best_lb+len(main):06X}")

    # Now re-scan [a] with the real load base
    print(f"\n[a2] 0x3C objects with load_base=0x{best_lb:06X}:")
    lb_base = best_lb
    lb_end  = best_lb + len(main)
    for i in range(len(main) - 8):
        if main[i] != 0x3C: continue
        for poff in (2, 4):
            if i + poff + 4 > len(main): continue
            v = struct.unpack_from('>I', main, i+poff)[0]
            is_flash = 0x00400000 <= v <= 0x004FFFFF
            is_ram   = lb_base <= v < lb_end
            if is_flash or is_ram:
                obj_cpu = lb_base + i
                print(f"  CPU 0x{obj_cpu:06X} (offset 0x{i:05X}): {main[i:i+12].hex(' ')}  ptr@+{poff}=0x{v:08X}")
                break

    # Scan for pointers TO any 0x3C object we found
    print(f"\n[e] Dispatch table: search for pointers to 0x3C objects:")
    rb_objects = []
    for i in range(len(main)):
        if main[i] != 0x3C: continue
        if i + 6 > len(main): continue
        v = struct.unpack_from('>I', main, i+2)[0]
        is_flash = 0x00400000 <= v <= 0x004FFFFF
        is_ram   = lb_base <= v < lb_end
        if is_flash or is_ram:
            rb_objects.append(lb_base + i)

    for obj_cpu in rb_objects:
        target = struct.pack('>I', obj_cpu)
        si = 0
        while True:
            si = main.find(target, si)
            if si == -1: break
            ref_cpu = lb_base + si
            print(f"  ptr @ CPU 0x{ref_cpu:06X} → object @ CPU 0x{obj_cpu:06X}")
            ctx = main[max(0,si-8):si+8]
            print(f"    context: {ctx.hex(' ')}")
            si += 1
