#!/usr/bin/env python3
"""
parse_dktrace_log.py - offline viewer/extractor for drivekit traceprogram's
dktrace_capture.log output (see win/dktrace.c).

The log is appended to across every injected process in a session, so one
file can hold many IOCTL blocks across multiple PIDs/runs. This script
parses that plain-text format and lets you:

  - see a summary of which opcodes showed up and how often
  - list/filter blocks by CDB opcode
  - show full detail for one block
  - extract a block's CDB, OUT payload (request) or IN payload (response)
    to a clean .bin file - this is the part that matters for turning a
    capture into something you can drop into drivekit_libredrive_blobs.h /
    compatibility.json, since doing that by hand from a hex dump is slow
    and easy to get wrong.

Usage:
  parse_dktrace_log.py <log_file>                      summary + block list
  parse_dktrace_log.py <log_file> --opcode 55           filter to one opcode
  parse_dktrace_log.py <log_file> --detail N            full detail for block N
  parse_dktrace_log.py <log_file> --extract N --out blob.bin [--which out|in|cdb]
  parse_dktrace_log.py <log_file> --watch                keep tailing the file

No third-party dependencies - stdlib only.
"""

import argparse
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path


HEADER_RE = re.compile(
    r"^==== IOCTL (0x[0-9a-fA-F]+) at (\d\d:\d\d:\d\d\.\d+) \(handle=([0-9A-Fa-fXx]+)\) ====\s*$"
)
MODE_RE = re.compile(r"^  Mode: (.+)$")
RESULT_RE = re.compile(r"^  Result: (.+)$")
HEXBLOCK_HEADER_RE = re.compile(r"^  (CDB|TASKFILE|OUT payload \(request\)|IN payload \(response\)|Raw input buffer) \((\d+) bytes\):\s*$")
HEXLINE_RE = re.compile(r"^    [0-9a-fA-F]+:\s+([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)\s*$")


@dataclass
class HexBlock:
    label: str
    length: int
    data: bytes


@dataclass
class IoctlBlock:
    index: int
    ioctl_code: str
    timestamp: str
    handle: str
    mode_line: str
    result_line: str
    hexblocks: list = field(default_factory=list)  # list[HexBlock]
    raw_text: str = ""

    @property
    def opcode(self):
        """First byte of the CDB/TASKFILE/raw-input block, if any."""
        for hb in self.hexblocks:
            if hb.label in ("CDB", "TASKFILE", "Raw input buffer") and hb.data:
                return hb.data[0]
        return None

    def find(self, label):
        for hb in self.hexblocks:
            if hb.label == label:
                return hb
        return None


def parse_log(path: Path):
    """Parses the whole log file into a list of IoctlBlock. Tolerant of
    partial/truncated trailing blocks (e.g. if the file is read while still
    being written to) - a block missing its closing '====' is simply
    dropped rather than raising."""
    blocks = []
    current_lines = None
    current_header = None
    index = 0

    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            stripped = line.rstrip("\n")

            m = HEADER_RE.match(stripped)
            if m:
                # starting a new block abandons any unterminated previous one
                current_header = m
                current_lines = [stripped]
                continue

            if current_lines is None:
                continue  # not inside a block (e.g. "dktrace attached..." lines)

            current_lines.append(stripped)

            if stripped.strip() == "====" and len(current_lines) > 1:
                block = _build_block(index, current_header, current_lines)
                if block:
                    blocks.append(block)
                    index += 1
                current_lines = None
                current_header = None

    return blocks


def _build_block(index, header_match, lines):
    ioctl_code, timestamp, handle = header_match.groups()
    mode_line = ""
    result_line = ""
    hexblocks = []

    i = 1  # skip header line (already parsed)
    n = len(lines)
    while i < n:
        line = lines[i]
        m = MODE_RE.match(line)
        if m:
            mode_line = m.group(1)
            i += 1
            continue
        m = RESULT_RE.match(line)
        if m:
            result_line = m.group(1)
            i += 1
            continue
        m = HEXBLOCK_HEADER_RE.match(line)
        if m:
            label, length_str = m.group(1), int(m.group(2))
            i += 1
            data = bytearray()
            while i < n:
                hx = HEXLINE_RE.match(lines[i])
                if not hx:
                    break
                for byte_str in hx.group(1).split():
                    data.append(int(byte_str, 16))
                i += 1
            if length_str == 0 and not data:
                hexblocks.append(HexBlock(label, 0, b""))
            else:
                hexblocks.append(HexBlock(label, length_str, bytes(data[:length_str])))
            continue
        i += 1

    return IoctlBlock(
        index=index,
        ioctl_code=ioctl_code,
        timestamp=timestamp,
        handle=handle,
        mode_line=mode_line,
        result_line=result_line,
        hexblocks=hexblocks,
        raw_text="\n".join(lines),
    )


OPCODE_NAMES = {
    0x12: "INQUIRY",
    0x25: "READ CAPACITY",
    0x28: "READ(10)",
    0x2A: "WRITE(10)",
    0x35: "SYNCHRONIZE CACHE",
    0x3B: "WRITE BUFFER",
    0x3C: "READ BUFFER",
    0x42: "READ SUB-CHANNEL",
    0x46: "GET CONFIGURATION",
    0x4A: "GET EVENT STATUS",
    0x55: "MODE SELECT(10)",
    0x5A: "MODE SENSE(10)",
    0xA8: "READ(12)",
    0xAD: "READ DVD STRUCTURE",
    0xBB: "SET CD SPEED",
}


def opcode_name(op):
    if op is None:
        return "?"
    return OPCODE_NAMES.get(op, "(unknown)")


def print_summary(blocks):
    counts = {}
    for b in blocks:
        counts[b.opcode] = counts.get(b.opcode, 0) + 1

    print(f"{len(blocks)} IOCTL block(s) total\n")
    print("Opcode  Name                  Count")
    print("------  --------------------  -----")
    for op in sorted(counts, key=lambda x: (x is None, x)):
        label = f"0x{op:02X}" if op is not None else "  ? "
        print(f"{label:<7} {opcode_name(op):<21} {counts[op]}")
    print()


def print_list(blocks, opcode_filter=None):
    for b in blocks:
        if opcode_filter is not None and b.opcode != opcode_filter:
            continue
        cdb = b.find("CDB") or b.find("TASKFILE") or b.find("Raw input buffer")
        cdb_hex = cdb.data.hex(" ") if cdb else "(none)"
        outp = b.find("OUT payload (request)")
        inp = b.find("IN payload (response)")
        sizes = []
        if outp:
            sizes.append(f"OUT={outp.length}B")
        if inp:
            sizes.append(f"IN={inp.length}B")
        sizes_str = (" [" + ", ".join(sizes) + "]") if sizes else ""
        op_label = opcode_name(b.opcode)
        print(f"[{b.index:4d}] {b.timestamp}  {op_label:<18} CDB: {cdb_hex}{sizes_str}  -> {b.result_line}")


def print_detail(block):
    print(block.raw_text)


def extract(block, which, out_path):
    label_map = {
        "cdb": ("CDB", "TASKFILE", "Raw input buffer"),
        "out": ("OUT payload (request)",),
        "in": ("IN payload (response)",),
    }
    labels = label_map[which]
    hb = None
    for lbl in labels:
        hb = block.find(lbl)
        if hb:
            break
    if not hb:
        print(f"error: block {block.index} has no '{which}' data to extract "
              f"(looked for: {', '.join(labels)})", file=sys.stderr)
        return 1
    if not hb.data:
        print(f"error: block {block.index}'s '{hb.label}' is empty (0 bytes)", file=sys.stderr)
        return 1

    out_path.write_bytes(hb.data)
    print(f"wrote {len(hb.data)} bytes from block {block.index} ({hb.label}) to {out_path}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("log_file", type=Path)
    ap.add_argument("--opcode", type=lambda s: int(s, 16), help="filter to this CDB opcode (hex, e.g. 55 or 0x55)")
    ap.add_argument("--detail", type=int, metavar="N", help="show full raw block N")
    ap.add_argument("--extract", type=int, metavar="N", help="extract data from block N")
    ap.add_argument("--which", choices=["cdb", "out", "in"], default="out",
                     help="which part of block N to extract (default: out)")
    ap.add_argument("--out", type=Path, help="output .bin path for --extract")
    ap.add_argument("--watch", action="store_true", help="keep re-reading the file every 2s (Ctrl+C to stop)")
    args = ap.parse_args()

    if not args.log_file.exists():
        print(f"error: {args.log_file} not found", file=sys.stderr)
        return 1

    if args.watch:
        try:
            last_count = -1
            while True:
                blocks = parse_log(args.log_file)
                if len(blocks) != last_count:
                    print(f"\n--- {args.log_file} ({len(blocks)} blocks) ---")
                    print_summary(blocks)
                    print_list(blocks, args.opcode)
                    last_count = len(blocks)
                time.sleep(2)
        except KeyboardInterrupt:
            return 0

    blocks = parse_log(args.log_file)

    if args.extract is not None:
        if args.extract >= len(blocks) or args.extract < 0:
            print(f"error: block index {args.extract} out of range (0..{len(blocks)-1})", file=sys.stderr)
            return 1
        if not args.out:
            print("error: --extract requires --out <file.bin>", file=sys.stderr)
            return 1
        return extract(blocks[args.extract], args.which, args.out)

    if args.detail is not None:
        if args.detail >= len(blocks) or args.detail < 0:
            print(f"error: block index {args.detail} out of range (0..{len(blocks)-1})", file=sys.stderr)
            return 1
        print_detail(blocks[args.detail])
        return 0

    print_summary(blocks)
    print_list(blocks, args.opcode)
    return 0


if __name__ == "__main__":
    sys.exit(main())
