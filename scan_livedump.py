#!/usr/bin/env python3
"""
scan_livedump.py  --  Scan a live RAM dump for the READ BUFFER dispatch table.

Usage:
    python3 scan_livedump.py <dump_file> <dump_base_addr>

Where:
    dump_file       Binary file produced by drivekit livedump
    dump_base_addr  CPU address of the first byte in the dump
                    (default: 0x5B0000)

The script searches for the READ BUFFER 'prepare callback' signature:
    18 88 54 70   (MOV.L @(0x20,ER0),ER0 + RTS)
which the cold firmware analysis found at 6 locations in the COMP region.

For each hit it also checks the nearby 'check callback' pattern:
    54 70         (bare RTS)

Output is a table of object_address / table_address values suitable for
direct use in a freemkv-style WRITE BUFFER trampoline.
"""

import sys
import struct

PREPARE_SIG  = bytes([0x18, 0x88, 0x54, 0x70])  # prepare callback
CHECK_SIG    = bytes([0x54, 0x70])               # check callback (bare RTS)

# H8S RB mode 0x0B CMP.B #0x0B immediate from cold firmware
# (confirms we're near the right handler)
MODE0B_SIG   = bytes([0x0B])                     # too short to be unique alone

def cpu_to_offset(cpu_addr, base):
    return cpu_addr - base

def offset_to_cpu(offset, base):
    return base + offset

def read_be32(data, offset):
    if offset + 4 > len(data):
        return None
    return struct.unpack_from('>I', data, offset)[0]

def scan(data, base):
    hits = []
    offset = 0
    while True:
        idx = data.find(PREPARE_SIG, offset)
        if idx == -1:
            break
        cpu = offset_to_cpu(idx, base)
        hits.append((idx, cpu))
        offset = idx + 1

    print(f"Found {len(hits)} 'prepare callback' hit(s) [18 88 54 70]:\n")

    results = []
    for i, (off, cpu) in enumerate(hits):
        print(f"  [{i}]  offset=0x{off:08X}  cpu=0x{cpu:06X}")

        # Look backwards up to 0x40 bytes for a pointer table entry
        # H8S dispatch tables are typically arrays of 3 pointers:
        #   [prepare_ptr, check_ptr, execute_ptr]
        # find the pointer that equals this cpu address
        for back in range(4, 0x80, 4):
            ptr_off = off - back
            if ptr_off < 0:
                break
            val = read_be32(data, ptr_off)
            if val is None:
                continue
            if val == cpu:
                print(f"       *** pointer to this fn at offset=0x{ptr_off:08X}  cpu=0x{offset_to_cpu(ptr_off,base):06X}")
                # The object (table entry) starts at this pointer
                obj_off = ptr_off
                obj_cpu = offset_to_cpu(ptr_off, base)
                # table_address would be a pointer-to-pointer; look one more level back
                for back2 in range(4, 0x40, 4):
                    tbl_off = obj_off - back2
                    if tbl_off < 0:
                        break
                    tbl_val = read_be32(data, tbl_off)
                    if tbl_val == obj_cpu:
                        tbl_cpu = offset_to_cpu(tbl_off, base)
                        print(f"       *** table pointer at  offset=0x{tbl_off:08X}  cpu=0x{tbl_cpu:06X}")
                        results.append({
                            'prepare_cpu':     cpu,
                            'object_cpu':      obj_cpu,
                            'table_ptr_cpu':   tbl_cpu,
                        })
                        break
                break

        # Also check for check-callback (54 70) immediately following
        if off + 4 < len(data) and data[off+4:off+6] == CHECK_SIG:
            print(f"       check-callback RTS follows at cpu=0x{cpu+4:06X}")

        print()

    if results:
        print("=" * 60)
        print("PATCHING TARGETS (freemkv-style):")
        print("=" * 60)
        for r in results:
            print(f"  object_address  = 0x{r['object_cpu']:06X}")
            print(f"  table_address   = 0x{r['table_ptr_cpu']:06X}")
            print(f"  prepare_fn      = 0x{r['prepare_cpu']:06X}")
            print()
    else:
        print("No pointer tables resolved automatically.")
        print("Review the raw hits above and inspect surrounding bytes.")

    return results

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    fname = sys.argv[1]
    base  = int(sys.argv[2], 16) if len(sys.argv) >= 3 else 0x5B0000

    print(f"scan_livedump.py")
    print(f"  file : {fname}")
    print(f"  base : 0x{base:06X}\n")

    with open(fname, 'rb') as f:
        data = f.read()

    print(f"  size : 0x{len(data):X} bytes  ({len(data)} bytes)\n")
    print("-" * 60)

    scan(data, base)

if __name__ == '__main__':
    main()
