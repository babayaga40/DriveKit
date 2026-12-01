#!/usr/bin/env python3
"""
scan_livedump.py  --  Scan a live RAM dump for the READ BUFFER dispatch table.

Usage:
    python3 scan_livedump.py <dump_file> <dump_base_addr>

Where:
    dump_file       Binary file produced by drivekit livedump
    dump_base_addr  CPU address of the first byte in the dump
                    (default: 0x5B0000)

XD06U fw1.11 COMP region decompresses to CPU 0x5BFBB4 at boot.
The dump covers CPU 0x5B0000-0x5E0000 (192 KB).

Searches for:
 1. CMP.B dispatch chain (H8S mode switch on CDB[1])
 2. Function pointers within the dump range (COMP RAM self-references)
 3. SCSI opcode 0x3C (READ BUFFER) as first byte of a command object
 4. Known RTS instruction (54 70) clusters near potential callbacks
"""

import sys
import struct

DUMP_BASE_DEFAULT = 0x5B0000

def offset_to_cpu(off, base): return base + off
def cpu_to_offset(cpu, base): return cpu - base

def read_be32(data, off):
    if off + 4 > len(data): return None
    return struct.unpack_from('>I', data, off)[0]

def hexdump(data, offset, base, n=32):
    chunk = data[offset:offset+n]
    hex_str = ' '.join(f'{b:02X}' for b in chunk)
    asc = ''.join(chr(b) if 0x20<=b<0x7F else '.' for b in chunk)
    return f"  CPU 0x{offset_to_cpu(offset,base):06X}  {hex_str}  {asc}"

# ---------------------------------------------------------------------------
# Scan 1: CMP.B mode-dispatch chain
# H8S: CMP.B #imm8, Rn = 5n imm8   (n = 0..7, Rn = R0L..R7L)
# Branch: BEQ disp8 = 47 xx,  BNE disp8 = 46 xx
# We look for two or more consecutive CMP.B/branch pairs as a switch on CDB[1].
# ---------------------------------------------------------------------------
def scan_cmpb_chain(data, base):
    print("\n[1] CMP.B mode-dispatch chains (H8S switch on CDB[1]):")
    hits = []
    for i in range(len(data) - 6):
        b = data[i]
        if not (0x50 <= b <= 0x57):   # CMP.B #imm,Rn
            continue
        imm = data[i+1]
        if imm not in (0x00, 0x01, 0x02, 0x03, 0x05, 0x0B, 0x0E, 0x0F,
                       0xC0, 0xE0, 0xE1, 0xF0, 0xF1, 0xF2):
            continue
        nxt = data[i+2]
        if nxt not in (0x46, 0x47, 0x40, 0x48, 0x49):   # Bcc short
            continue
        # Confirm: another CMP.B follows within 6 bytes
        for j in (i+4, i+6):
            if j+2 > len(data): break
            b2 = data[j]
            if 0x50 <= b2 <= 0x57 and data[j+2] in (0x46, 0x47, 0x40, 0x48, 0x49):
                hits.append(i)
                cpu = offset_to_cpu(i, base)
                print(f"  offset 0x{i:06X}  CPU 0x{cpu:06X}")
                for k in range(i, min(i+48, len(data)-1)):
                    b3 = data[k]
                    if 0x50 <= b3 <= 0x57:
                        print(f"    +{k-i:02X}  CMP.B #0x{data[k+1]:02X},R{b3&7}L")
                    elif b3 in (0x46,0x47) and k>i:
                        disp = data[k+1]
                        if disp >= 0x80: disp -= 0x100
                        tgt = cpu + (k-i) + 2 + disp
                        print(f"    +{k-i:02X}  {'BEQ' if b3==0x47 else 'BNE'} → CPU 0x{tgt:06X}")
                break
    if not hits:
        print("  (none found)")
    return hits

# ---------------------------------------------------------------------------
# Scan 2: Self-referential 32-bit pointers (RAM → RAM)
# Any 32-bit big-endian value that falls within the dump's CPU range.
# A dense cluster of such pointers is likely a dispatch/vtable.
# ---------------------------------------------------------------------------
def scan_ram_pointers(data, base):
    end = base + len(data)
    print(f"\n[2] 32-bit pointers into dump range (CPU 0x{base:06X}-0x{end:06X}):")

    # Collect all offsets where data[i:i+4] is a pointer into our range
    ptr_offsets = []
    for i in range(0, len(data)-3, 4):
        v = read_be32(data, i)
        if v is not None and base <= v < end:
            ptr_offsets.append((i, v))

    # Find clusters (3+ pointers within 32 bytes of each other)
    clusters = []
    i = 0
    while i < len(ptr_offsets):
        cluster = [ptr_offsets[i]]
        j = i + 1
        while j < len(ptr_offsets) and ptr_offsets[j][0] - ptr_offsets[i][0] <= 32:
            cluster.append(ptr_offsets[j])
            j += 1
        if len(cluster) >= 3:
            clusters.append(cluster)
            i = j
        else:
            i += 1

    if not clusters:
        print("  (no dense pointer clusters found)")
    else:
        print(f"  Found {len(clusters)} cluster(s):")
        for c in clusters[:10]:
            start_off = c[0][0]
            cpu = offset_to_cpu(start_off, base)
            print(f"  Cluster @ offset 0x{start_off:05X}  CPU 0x{cpu:06X}  ({len(c)} pointers):")
            for off, val in c[:8]:
                print(f"    [+{off-start_off:02X}] → CPU 0x{val:06X}")
    return clusters

# ---------------------------------------------------------------------------
# Scan 3: Command objects with SCSI opcode 0x3C (READ BUFFER)
# freemkv object layout (H8S, big-endian):
#   byte[0]  = SCSI opcode
#   byte[1]  = flags / CDB length
#   byte[2:] = function pointers (prepare, check, execute — each 4 bytes)
# We look for 0x3C as first byte followed by pointer-shaped values.
# ---------------------------------------------------------------------------
def scan_command_objects(data, base):
    print("\n[3] SCSI command objects (opcode 0x3C = READ BUFFER):")
    hits = []
    for i in range(len(data) - 12):
        if data[i] != 0x3C:
            continue
        # Next 4 bytes: either a flash pointer or a COMP-RAM pointer
        for ptr_off in (4, 8, 2):
            if i + ptr_off + 4 > len(data): continue
            v = read_be32(data, i + ptr_off)
            if v is None: continue
            is_flash = 0x00400000 <= v <= 0x0048FFFF
            is_ram   = (base <= v < base + len(data))
            if is_flash or is_ram:
                cpu = offset_to_cpu(i, base)
                hits.append(i)
                print(f"  offset 0x{i:05X}  CPU 0x{cpu:06X}  ptr@+{ptr_off}=0x{v:08X}"
                      f"  ({'flash' if is_flash else 'COMP-RAM'})")
                print(hexdump(data, i, base, 24))
                break
    if not hits:
        print("  (none found)")
    return hits

# ---------------------------------------------------------------------------
# Scan 4: RTS (54 70) followed by or near a function pointer
# Every callback ends in RTS. A table of [ptr→RTS fn] is our target.
# ---------------------------------------------------------------------------
def scan_rts_tables(data, base):
    end = base + len(data)
    print("\n[4] RTS (54 70) clusters — potential callback functions:")
    rts_offsets = []
    for i in range(len(data)-1):
        if data[i] == 0x54 and data[i+1] == 0x70:
            rts_offsets.append(i)

    print(f"  Total RTS occurrences: {len(rts_offsets)}")

    # Find RTS addresses that are pointed to by other locations in dump
    rts_cpu = {offset_to_cpu(r, base) for r in rts_offsets}
    pointed = []
    for i in range(0, len(data)-3, 2):
        v = read_be32(data, i)
        if v in rts_cpu:
            pointed.append((i, v))

    if pointed:
        print(f"  RTS functions pointed to by entries in dump ({len(pointed)} refs):")
        for off, target in pointed[:20]:
            cpu = offset_to_cpu(off, base)
            print(f"    ptr @ offset 0x{off:05X} (CPU 0x{cpu:06X}) → RTS @ CPU 0x{target:06X}")
    else:
        print("  No RTS functions are pointed to from within the dump.")

    return rts_offsets

# ---------------------------------------------------------------------------
# Scan 5: Look specifically at expected COMP offsets from cold-dump analysis
# COMP+0x0C70 → CPU 0x5C0824  (prepare callback area in cold COMP data)
# COMP+0x76F4 → CPU 0x5C72A8  (CMP.B #0x0E mode dispatch)
# COMP+0x12378 → CPU 0x5D1F2C (CMP.B #0x0B)
# COMP+0x100CC → CPU 0x5CF080  (LOG SELECT dispatch)
# ---------------------------------------------------------------------------
def scan_known_offsets(data, base):
    print("\n[5] Known COMP offsets from cold-dump analysis:")
    known = [
        (0x5C0824, "prepare-callback area (COMP+0x0C70)"),
        (0x5C72A8, "CMP.B #0x0E mode dispatch (COMP+0x76F4)"),
        (0x5D1F2C, "CMP.B #0x0B (COMP+0x12378)"),
        (0x5CF080, "LOG SELECT dispatch (COMP+0x100CC)"),
        (0x5BFBB4, "COMP load base"),
    ]
    for cpu, desc in known:
        off = cpu_to_offset(cpu, base)
        if 0 <= off < len(data):
            chunk = data[off:off+32]
            hex_str = ' '.join(f'{b:02X}' for b in chunk)
            print(f"  CPU 0x{cpu:06X} (offset 0x{off:05X}) — {desc}:")
            print(f"    {hex_str}")
        else:
            print(f"  CPU 0x{cpu:06X} — {desc}: OUT OF DUMP RANGE")

# ---------------------------------------------------------------------------
def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    fname = sys.argv[1]
    base  = int(sys.argv[2], 16) if len(sys.argv) >= 3 else DUMP_BASE_DEFAULT

    print(f"scan_livedump.py")
    print(f"  file : {fname}")
    print(f"  base : 0x{base:06X}")

    with open(fname, 'rb') as f:
        data = f.read()

    print(f"  size : 0x{len(data):X} ({len(data):,} bytes)")
    print(f"  covers CPU 0x{base:06X} - 0x{base+len(data):06X}")
    print("-" * 70)

    scan_known_offsets(data, base)
    scan_cmpb_chain(data, base)
    scan_ram_pointers(data, base)
    scan_command_objects(data, base)
    scan_rts_tables(data, base)

# ---------------------------------------------------------------------------
# Scan 6: Find pointers to the READ BUFFER command object (0x5CD8A3)
# and show its full context, plus the SCSI dispatch table clusters.
# ---------------------------------------------------------------------------
def scan_object_refs(data, base):
    end = base + len(data)

    # The candidate object from scan [3]
    OBJECT_CPU = 0x5CD8A3

    print(f"\n[6] READ BUFFER object deep-dive (CPU 0x{OBJECT_CPU:06X}):")

    # Show 48 bytes of context, aligned back to nearest 4
    obj_off = cpu_to_offset(OBJECT_CPU, base)
    aligned = max(0, obj_off - (obj_off % 4))
    print(f"  Context @ CPU 0x{offset_to_cpu(aligned, base):06X} (aligned):")
    for i in range(aligned, min(aligned+64, len(data)), 16):
        chunk = data[i:i+16]
        hex_str = ' '.join(f'{b:02X}' for b in chunk)
        asc = ''.join(chr(b) if 0x20<=b<0x7F else '.' for b in chunk)
        marker = " ← object start" if i == obj_off else \
                 (" ← -1 byte"     if i == obj_off-1 else "")
        print(f"    CPU 0x{offset_to_cpu(i,base):06X}  {hex_str}  {asc}{marker}")

    # Search for 0x005CD8A3 as a 32-bit big-endian value in the dump
    target_bytes = struct.pack('>I', OBJECT_CPU)
    print(f"\n  Searching for pointer 0x{OBJECT_CPU:08X} in dump:")
    off = 0
    refs = []
    while True:
        idx = data.find(target_bytes, off)
        if idx == -1: break
        cpu = offset_to_cpu(idx, base)
        refs.append((idx, cpu))
        ctx = data[max(0,idx-8):idx+16]
        print(f"    @ offset 0x{idx:05X}  CPU 0x{cpu:06X}: {ctx.hex(' ')}")
        off = idx + 1

    # Also search for nearby aligned addresses (object may start at ±1-3 bytes)
    for nearby in (OBJECT_CPU-1, OBJECT_CPU+1, OBJECT_CPU-2, OBJECT_CPU+2,
                   OBJECT_CPU & ~3, (OBJECT_CPU & ~3)+4):
        if nearby == OBJECT_CPU: continue
        nb = struct.pack('>I', nearby)
        idx = data.find(nb)
        if idx != -1:
            cpu = offset_to_cpu(idx, base)
            print(f"    nearby 0x{nearby:08X} @ offset 0x{idx:05X}  CPU 0x{cpu:06X}: "
                  f"{data[max(0,idx-4):idx+8].hex(' ')}")

    if not refs:
        print("    (no pointer found in dump — table may be in flash)")

    # Show the SCSI pointer clusters fully
    print(f"\n  SCSI dispatch clusters from scan [2]:")
    clusters = [
        (0x5B12B8, 9),
        (0x5B12DC, 9),
        (0x5B1300, 5),
    ]
    for tbl_cpu, n in clusters:
        tbl_off = cpu_to_offset(tbl_cpu, base)
        print(f"    Table @ CPU 0x{tbl_cpu:06X}  ({n} entries):")
        for j in range(n):
            entry_off = tbl_off + j*4
            if entry_off + 4 > len(data): break
            ptr = read_be32(data, entry_off)
            entry_cpu = offset_to_cpu(entry_off, base)
            in_range = "COMP-RAM" if (base <= ptr < end) else \
                       "flash"    if (0x400000 <= ptr <= 0x4FFFFF) else "?"
            print(f"      [{j:2d}] CPU 0x{entry_cpu:06X} → 0x{ptr:08X}  ({in_range})")

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    fname = sys.argv[1]
    base  = int(sys.argv[2], 16) if len(sys.argv) >= 3 else DUMP_BASE_DEFAULT

    print(f"scan_livedump.py")
    print(f"  file : {fname}")
    print(f"  base : 0x{base:06X}")

    with open(fname, 'rb') as f:
        data = f.read()

    print(f"  size : 0x{len(data):X} ({len(data):,} bytes)")
    print(f"  covers CPU 0x{base:06X} - 0x{base+len(data):06X}")
    print("-" * 70)

    scan_known_offsets(data, base)
    scan_cmpb_chain(data, base)
    scan_ram_pointers(data, base)
    scan_command_objects(data, base)
    scan_rts_tables(data, base)
    scan_object_refs(data, base)

if __name__ == '__main__':
    main()
