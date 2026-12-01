#!/usr/bin/env python3
"""
Find the SCSI dispatch table entry for READ BUFFER (0x3C).

Structure observed in dump:
  Each "table block" = [header:4][ptr0:4][ptr1:4]...[ptrN:4][NULL:4]
  Each ptr points to a CDB descriptor whose first byte is the SCSI opcode.

We want the block containing a ptr → object[0] == 0x3C.
"""
import struct, sys

DUMP_FILE = sys.argv[1] if len(sys.argv) > 1 else "livedump_.bin"
BASE = 0x5B0000

with open(DUMP_FILE, 'rb') as f:
    data = f.read()

def off(cpu): return cpu - BASE
def cpu(o):   return BASE + o
def r32(o):
    if o + 4 > len(data): return None
    return struct.unpack_from('>I', data, o)[0]

end = BASE + len(data)

print(f"Dump: {DUMP_FILE}  base=0x{BASE:06X}  size=0x{len(data):X}")
print()

# Strategy 1: scan every 4-byte aligned COMP-RAM pointer, check if the
# pointed-to byte equals 0x3C (READ BUFFER opcode).
print("=== Strategy 1: Find pointers whose target starts with 0x3C ===")
hits = []
for i in range(0, len(data)-3, 4):
    v = r32(i)
    if v is None: continue
    if not (BASE <= v < end): continue          # must point into dump
    target_off = off(v)
    if data[target_off] == 0x3C:
        hits.append((i, v))

print(f"Found {len(hits)} pointer(s) to 0x3C-prefixed objects:")
for ptr_off, target in hits:
    ptr_cpu = cpu(ptr_off)
    tgt_bytes = data[off(target):off(target)+12]
    print(f"  ptr @ CPU 0x{ptr_cpu:06X} (offset 0x{ptr_off:05X}) → CPU 0x{target:06X}")
    print(f"    target: {' '.join(f'{b:02X}' for b in tgt_bytes)}")
    # Also show surrounding context (may be in a table block)
    ctx_start = max(0, ptr_off - 16)
    ctx = data[ctx_start:ptr_off+8]
    print(f"    context (ptr-16..+8): CPU 0x{cpu(ctx_start):06X}  {' '.join(f'{b:02X}' for b in ctx)}")
    print()

# Strategy 2: scan for the pattern [00 00 07 20 00 5B] which is the
# table-block header pattern we saw — look for all such blocks and
# decode their opcode lists.
print("=== Strategy 2: All table blocks (header=00 00 07 20) ===")
HEADER = bytes([0x00, 0x00, 0x07, 0x20])
idx = 0
while True:
    idx = data.find(HEADER, idx)
    if idx == -1: break
    tbl_cpu = cpu(idx)
    opcodes = []
    j = idx + 4
    while j + 4 <= len(data):
        v = r32(j)
        if v == 0: break                        # NULL terminator
        if not (BASE <= v < end): break         # not a COMP ptr
        opcode = data[off(v)]
        opcodes.append((v, opcode))
        j += 4
    if opcodes:
        opcode_list = ', '.join(f'0x{op:02X}' for _, op in opcodes)
        contains_3c = any(op == 0x3C for _, op in opcodes)
        marker = "  *** READ BUFFER HERE ***" if contains_3c else ""
        print(f"  Table @ CPU 0x{tbl_cpu:06X}  {len(opcodes)} entries: [{opcode_list}]{marker}")
        if contains_3c:
            print("  Full table:")
            for ptr, op in opcodes:
                print(f"    ptr → CPU 0x{ptr:06X}  opcode=0x{op:02X}")
            print(f"  TABLE ADDRESS (for patch) = CPU 0x{tbl_cpu:06X}")
    idx += 4

# Strategy 3: brute-force — search for 0x3C as first byte at any
# 4-byte-aligned COMP RAM address, then back-search for a pointer to it.
print()
print("=== Strategy 3: 0x3C-prefixed objects at any alignment ===")
for i in range(len(data)):
    if data[i] != 0x3C: continue
    obj_cpu = cpu(i)
    # Does it look like an object? Check byte[2:6] is a valid ptr
    if i + 6 > len(data): continue
    ptr_candidate = r32(i + 2)
    is_flash = 0x400000 <= ptr_candidate <= 0x4FFFFF
    is_ram   = BASE <= ptr_candidate < end
    if not (is_flash or is_ram): continue
    print(f"  0x3C-object @ CPU 0x{obj_cpu:06X}: {data[i:i+10].hex(' ')}  ptr→0x{ptr_candidate:08X} ({'flash' if is_flash else 'RAM'})")
    # Back-search for pointer to this object
    target_bytes = struct.pack('>I', obj_cpu)
    si = 0
    found_ref = False
    while True:
        si = data.find(target_bytes, si)
        if si == -1: break
        print(f"    ← pointed to from CPU 0x{cpu(si):06X}")
        found_ref = True
        si += 1
    if not found_ref:
        print(f"    (no pointer to this object in dump)")
