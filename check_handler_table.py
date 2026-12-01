#!/usr/bin/env python3
"""
Check the handler pointer table region at 0x5ACF50
and surrounding area for the READ BUFFER dispatch entry.

Also scan the new 0x5A0000-0x5B0000 region for flash-pointer arrays
(the boot-time initialized handler tables).
"""
import struct, sys

DUMP_FILE = sys.argv[1] if len(sys.argv) > 1 else "livedump_.bin"
BASE = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x5A0000

with open(DUMP_FILE, 'rb') as f:
    data = f.read()

END = BASE + len(data)

def off(cpu): return cpu - BASE
def cpu(o):   return BASE + o
def r32(o):
    if o < 0 or o + 4 > len(data): return None
    return struct.unpack_from('>I', data, o)[0]
def hexd(o, n=32):
    b = data[o:o+n]
    return ' '.join(f'{b:02X}' for b in b)

# ---------------------------------------------------------------------------
# 1. Direct look at 0x5ACF50 region (the boot-patched handler table)
# ---------------------------------------------------------------------------
print("=== Handler table at CPU 0x5ACF50 (256 bytes) ===")
TARGET = 0x5ACF50
o = off(TARGET)
if 0 <= o < len(data):
    for i in range(o - 32, o + 256, 16):
        if i < 0 or i + 16 > len(data): continue
        b = data[i:i+16]
        hex_str = ' '.join(f'{x:02X}' for x in b)
        asc = ''.join(chr(x) if 0x20<=x<0x7F else '.' for x in b)
        marker = " ← 0x5ACF50" if cpu(i) == TARGET else \
                 (" ← 0x5ACF50-16" if cpu(i) == TARGET-16 else "")
        print(f"  CPU 0x{cpu(i):06X}  {hex_str}  {asc}{marker}")
else:
    print(f"  CPU 0x{TARGET:06X} is offset 0x{o:X} — OUT OF DUMP RANGE")
    print(f"  Dump covers 0x{BASE:06X}-0x{END:06X}")

# ---------------------------------------------------------------------------
# 2. Scan the new 0x5A0000-0x5B0000 region for flash pointer arrays
#    (boot-initialized handler tables: dense 0x004Cxxxx pointer clusters)
# ---------------------------------------------------------------------------
print()
print("=== Flash pointer arrays in 0x5A0000-0x5B0000 ===")
SCAN_END = min(off(0x5B0000), len(data))
flash_ptr_runs = []
i = 0
while i < SCAN_END - 3:
    v = r32(i)
    if v is None: break
    if 0x00400000 <= v <= 0x004DFFFF:
        # Start of a run
        run_start = i
        run = [v]
        j = i + 4
        while j + 4 <= len(data):
            vv = r32(j)
            if vv is None or not (0x00400000 <= vv <= 0x004DFFFF): break
            run.append(vv)
            j += 4
        if len(run) >= 4:
            flash_ptr_runs.append((run_start, run))
        i = j
    else:
        i += 4

if not flash_ptr_runs:
    print("  (none found in 0x5A0000-0x5B0000)")
else:
    print(f"  Found {len(flash_ptr_runs)} flash-pointer run(s):")
    for start_off, ptrs in flash_ptr_runs:
        start_cpu = cpu(start_off)
        print(f"  Run @ CPU 0x{start_cpu:06X}  ({len(ptrs)} entries):")
        for idx, ptr in enumerate(ptrs[:32]):
            entry_cpu = cpu(start_off + idx*4)
            print(f"    [{idx:3d}] CPU 0x{entry_cpu:06X} → 0x{ptr:08X}")
        if len(ptrs) > 32:
            print(f"    ... ({len(ptrs)-32} more)")
        # Check if any entry matches 0x459FF5 or nearby (the RB handler)
        for idx, ptr in enumerate(ptrs):
            if 0x00459000 <= ptr <= 0x0045AFFF:
                entry_cpu = cpu(start_off + idx*4)
                print(f"    *** RB-range ptr [{idx}] @ CPU 0x{entry_cpu:06X} → 0x{ptr:08X} ***")
        print()

# ---------------------------------------------------------------------------
# 3. Search the entire dump for flash pointers near 0x459FF5
#    (the READ BUFFER handler in flash)
# ---------------------------------------------------------------------------
print("=== Search dump for pointers to READ BUFFER handler (0x004590xx-0x0045Afxx) ===")
found = []
for i in range(0, len(data) - 3, 4):
    v = r32(i)
    if v is None: continue
    if 0x00459000 <= v <= 0x0045AFFF:
        found.append((i, v))

if not found:
    print("  (none found)")
else:
    for o2, ptr in found:
        c = cpu(o2)
        ctx = data[max(0,o2-8):o2+12]
        print(f"  @ CPU 0x{c:06X} (offset 0x{o2:05X}) → 0x{ptr:08X}")
        print(f"    context: {ctx.hex(' ')}")

# ---------------------------------------------------------------------------
# 4. Search dump for ANY flash pointers in range 0x00400000-0x004DFFFF
#    that appear in a table-like context (multiple consecutive)
# ---------------------------------------------------------------------------
print()
print("=== All dense flash-pointer clusters in full dump ===")
clusters = []
i = 0
while i < len(data) - 3:
    v = r32(i)
    if v and 0x00400000 <= v <= 0x004DFFFF:
        run_start = i
        run = [v]
        j = i + 4
        while j + 4 <= len(data):
            vv = r32(j)
            if vv and 0x00400000 <= vv <= 0x004DFFFF:
                run.append(vv)
                j += 4
            else:
                break
        if len(run) >= 6:
            clusters.append((run_start, run))
        i = j
    else:
        i += 4

if not clusters:
    print("  (none found)")
else:
    print(f"  Found {len(clusters)} cluster(s) of 6+ flash pointers:")
    for start_off, ptrs in clusters:
        start_cpu = cpu(start_off)
        has_rb = any(0x00459000 <= p <= 0x0045AFFF for p in ptrs)
        marker = "  *** CONTAINS RB HANDLER RANGE ***" if has_rb else ""
        print(f"  Cluster @ CPU 0x{start_cpu:06X}  ({len(ptrs)} ptrs){marker}")
        for idx, ptr in enumerate(ptrs[:16]):
            rb = " ← RB?" if 0x00459000 <= ptr <= 0x0045AFFF else ""
            print(f"    [{idx:3d}] 0x{ptr:08X}{rb}")
        if len(ptrs) > 16:
            print(f"    ... ({len(ptrs)-16} more)")
        print()
