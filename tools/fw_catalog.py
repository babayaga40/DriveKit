#!/usr/bin/env python3
"""
fw_catalog.py — catalog a Pioneer firmware collection for DriveBrowser.

Walks a directory tree of firmware files, identifies each one as a
KernelFront file or a Normal-firmware envelope (or "unknown"), extracts
whatever identifying fields it can (platform ID, kernel ID, hardware
platform string, version/date strings, UHD capability), and cross-
references the result against:

  - g_mdl_map, the platform-ID -> model-name table already compiled
    into drivekit.c
  - the source-platform -> target-platform flashing table (the
    "Pioneer Flashing Guide" community post)

Every parsing rule here is a direct Python port of logic already in
drivekit.c (normal_fw_probe_layout, ror32, kf_decrypt_body, the kernel
header string scan in cmd_crossflash, scan_normal_fw_uhd) — nothing
here is new reverse engineering, it's re-using what the C tool already
knows how to do, just pointed at a whole folder instead of one file at
a time.

This script only reads files. It never writes, patches or flashes
anything.

Usage:
    python3 fw_catalog.py /path/to/firmware/collection [--json out.json] [--csv out.csv]

Output:
    - A human-readable summary to stdout (one line per file).
    - Optionally --json / --csv for DriveBrowser to load directly.

Self-test (no real firmware required):
    python3 fw_catalog.py --selftest
"""

import argparse
import csv
import hashlib
import json
import os
import sqlite3
import struct
import sys
import tempfile

# ----------------------------------------------------------------------
# Known platform ID -> model name (ported from g_mdl_map in drivekit.c)
# ----------------------------------------------------------------------
MDL_MAP = {
    0x8000: "PIONEER  BDR-207",
    0x8130: "PIONEER BDR-XD04",
    0x8211: "PIONEER BDR-TD05",
    0x8221: "PIONEER BDR-XS05",
    0x8231: "PIONEER BDR-XD05",
    0x8232: "PIONEER BDR-XD05",
    0x8291: "PIONEER BDR-TD05",
    0x8301: "PIONEER  BDR-208",
    0x8410: "PIONEER BDR-US02",
    0x8420: "PIONEER BDR-US02",
    0x8490: "PIONEER BDR-US02",
    0x8510: "PIONEER BDR-US03",
    0x8511: "PIONEER BDR-US03",
    0x8520: "PIONEER BDR-US03",
    0x8600: "PIONEER  BDR-209",
    0x8601: "PIONEER  BDR-209",
    0x8721: "PIONEER BDR-XS06 ",
    0x8722: "PIONEER BDR-XS06 ",
    0x8800: "PIONEER  BDR-211",
    0x8801: "PIONEER  BDR-211",
    0x8A10: "PIONEER BDR-US04",
    0x8B30: "PIONEER BDR-XS06",
    0x8D30: "PIONEER BDR-BDS7",
    0x8D31: "PIONEER BDR-BDS7",
    0x8E20: "PIONEER BDR-BDS7",
    0x8E21: "PIONEER BDR-BDS7",
    0x8F00: "PIONEER BDR-212T",
    0x8F01: "PIONEER BDR-212T",
    0x9000: "PIONEER BDR-X12T",
    0x9001: "PIONEER BDR-X12T",
    0x9330: "PIONEER BDR-BDS8",
    0x9331: "PIONEER BDR-BDS8",
    0x9200: "PIONEER BDR-213T",
    0x9201: "PIONEER BDR-213T",
    0x9400: "PIONEER BDR-213T",
    0x9401: "PIONEER BDR-213T",
    0x9620: "PIONEER BDR-XS08U",
    0x9621: "PIONEER BDR-XS08U",
}

# ----------------------------------------------------------------------
# Source -> recommended target platform (from the community flashing
# guide you pasted). Keys/values are the drive family names as written
# in that post, kept verbatim so they're traceable back to the source.
# ----------------------------------------------------------------------
FLASH_GUIDE = [
    # (source family, source platform id hex, target family, target platform id hex)
    ("208/s08",  "8301", "s11jx",        "8800"),
    ("209/s09",  "8600", "s11jx",        "8800"),
    ("209/s09",  "8601", "s11jx",        "8801"),
    ("211/s11",  "8800", "s11jx",        "8800"),
    ("211/s11",  "8801", "s11jx",        "8801"),
    ("212/s12",  "8F00", "s12jx 1.01",   "8F01"),
    ("213",      "9200", "S13UBK/UX",    "9201"),
    ("XD05",     "8231/8232", "XD06U",   "8B30"),
    ("XD07",     "8D30", "XD07U",        "8D31"),
    ("XD08",     "9330", "XD08UMBS",     "9331"),
    ("XS07",     "RS8E20", "XS07U",      "8E21"),
    ("X12",      "9000", "X12U",         "9001"),
    ("X13",      "9400", "X13U",         "9401"),
    ("UD03",     "8510/8511", "UD04",    "8A10"),
]

NATIVE_UHD_MODELS = [
    "BDR-XD08UMB-S", "BDR-XD07UHD", "BDR-XD06JUHD", "BDR-S12UHT",
    "BDR-XS07UHD", "BDR-XS08UHD", "BDR-212UBK", "S12JX",
    "BDR-211UBK", "S11JX", "BDR-UD04", "BDR-S13U-X", "BDR-S13UBK",
    "BDR-X12UBK", "BDR-X13U-S", "BDR-X13U-X",
]

NEEDS_FLASH_MODELS = [
    "BDR-208", "s08", "BDR-209", "s09", "BDR-211", "s11", "BDR-212", "s12",
    "BDR-213", "BDR-XD05", "BDR-XD07", "BDR-XD08", "BDR-XS07", "BDR-UD03",
    "SBW-06D2X-U", "SBW-06D5H-U", "BW-16D1X-U", "BDR-X13UBK",
]


def ror32(v, shift):
    shift &= 31
    v &= 0xFFFFFFFF
    return ((v >> shift) | (v << (32 - shift))) & 0xFFFFFFFF


def rd_dword_le(data, off):
    return struct.unpack_from("<I", data, off)[0]


def sha256_of(path, limit=None):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        read = 0
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            read += len(chunk)
            if limit and read >= limit:
                break
    return h.hexdigest()


# ----------------------------------------------------------------------
# Kernel file detection (port of the header scan in cmd_crossflash())
# ----------------------------------------------------------------------
KERNEL_HEADER_TAGS = (b"ID :", b"Revi", b"Hard", b"Kern", b"File", b"Gene")


def scan_kernel_header(data):
    """Returns dict of extracted header lines + kernel_id + file_type, or
    None if this doesn't look like a Pioneer plaintext-header firmware file
    (the format used by the "SAT xxxx" generation: both the kernel half and
    the main/Normal half share this same ASCII header, distinguished only
    by the "File Type : Kernel" / "File Type : Normal" line)."""
    scan_len = min(len(data), 0x200)
    lines = []
    kernel_id = None
    file_type = None  # "Kernel" or "Normal", read from the header itself
    revision = None   # the "Revision Level :" line, e.g. "1.53"
    product_id = None  # the "ID :" line, e.g. "PIONEER BD-RW  BDR-S11JX" -- the exact
                       # retail/OEM model string, which is what NATIVE_UHD_MODELS and
                       # NEEDS_FLASH_MODELS below are keyed on (platform_id alone isn't
                       # enough: several retail SKUs on the very same SAT platform differ
                       # in UHD support -- e.g. plain BDR-211 vs. the S11JX tool variant,
                       # both platform 0x8800).
    for i in range(scan_len - 4):
        tag = data[i:i + 4]
        if tag in KERNEL_HEADER_TAGS:
            j = i
            buf = bytearray()
            while j < scan_len and len(buf) < 48:
                c = data[j]
                if c < 0x20 or c > 0x7E:
                    break
                buf.append(c)
                j += 1
            if buf:
                line = buf.decode("ascii", "replace")
                lines.append(line)
                if line.startswith("ID") and product_id is None:
                    col = line.find(":")
                    if col >= 0:
                        pidname = line[col + 1:].strip()
                        if pidname:
                            product_id = pidname
                if line.startswith("Kernel Version") and not line.startswith("Kernel Version2") and kernel_id is None:
                    col = line.find(":")
                    if col >= 0:
                        rest = line[col + 2:]
                        kid = ""
                        for c in rest:
                            if c == " " or not (0x20 <= ord(c) <= 0x7E):
                                break
                            kid += c
                        if kid:
                            kernel_id = kid
                if line.startswith("File Type") and file_type is None:
                    col = line.find(":")
                    if col >= 0:
                        ft = line[col + 1:].strip()
                        if ft:
                            file_type = ft
                if line.startswith("Revision Level") and revision is None:
                    col = line.find(":")
                    if col >= 0:
                        rv = line[col + 1:].strip()
                        if rv:
                            revision = rv
    if not lines:
        return None
    # hardware platform string "SAT xxxx" also sometimes appears in the header
    idx = data[:scan_len].find(b"SAT ")
    hw_platform = data[idx:idx + 8].decode("ascii", "replace") if idx >= 0 else None
    is_kernelfront = len(data) >= 0x11200
    return {
        "lines": lines,
        "kernel_id": kernel_id,
        "hw_platform": hw_platform,
        "file_type": file_type,
        "revision": revision,
        "product_id": product_id,
        "kernelfront_layout": is_kernelfront,
    }


# ----------------------------------------------------------------------
# Normal-firmware envelope detection (port of normal_fw_probe_layout())
# ----------------------------------------------------------------------
PIONEER_MAGIC = b"PIONEER "


def probe_normal_layout(data):
    """Returns (key_start, ct_start, layout_name) or None."""
    size = len(data)
    candidates = [(0x200, 0x10200, "standard (v1.04-)"),
                  (0x10200, 0x20200, "extended (v1.06+)")]
    for ks, cs, name in candidates:
        if cs + 8 > size or ks + 8 > size:
            continue
        probe = bytearray(8)
        for i in range(2):
            ki = i % 16384
            k = rd_dword_le(data, ks + ki * 4)
            ct = rd_dword_le(data, cs + i * 4)
            pt = ror32(ct ^ k, k & 31)
            probe[i * 4:i * 4 + 4] = struct.pack("<I", pt)
        if bytes(probe) == PIONEER_MAGIC:
            return ks, cs, name
    return None


def decrypt_normal_prefix(data, key_start, ct_start, n_dwords):
    """Decrypt just the first n_dwords of the ciphertext region (cheap —
    used to read small header fields without decrypting the whole body)."""
    out = bytearray(n_dwords * 4)
    avail = (len(data) - ct_start) // 4
    n = min(n_dwords, avail)
    for di in range(n):
        ki = di % 16384
        k = rd_dword_le(data, key_start + ki * 4)
        ct = rd_dword_le(data, ct_start + di * 4)
        pt = ror32(ct ^ k, k & 31)
        out[di * 4:di * 4 + 4] = struct.pack("<I", pt)
    return bytes(out)


KF_UHD_SIG = bytes([
    0x5E, 0x40, 0x83, 0xB8, 0x7A, 0x00, 0x41, 0x00, 0x03, 0x89, 0x01, 0x00,
    0x6F, 0xE0, 0x00, 0xC4, 0x01, 0x00, 0x69, 0xE3, 0x5E, 0x40, 0x87, 0xD0,
])


def scan_normal_firmware(data, full_decrypt_for_uhd=True):
    probed = probe_normal_layout(data)
    if not probed:
        return None
    key_start, ct_start, layout = probed
    head = decrypt_normal_prefix(data, key_start, ct_start, 48)  # 0x30 bytes
    layout_byte = head[0x28] if len(head) > 0x28 else None
    hw_platform = None
    if len(head) >= 0xB8:
        pass  # offset 0xB0 is beyond our cheap 0x30-byte prefix; see below
    # offset 0xB0 ("hardware/platform, e.g. SAT 8800") needs a longer prefix
    head_full = decrypt_normal_prefix(data, key_start, ct_start, 64)  # 0x100 bytes
    if len(head_full) >= 0xB8:
        raw = head_full[0xB0:0xB8]
        if all(0x20 <= c <= 0x7E for c in raw):
            hw_platform = raw.decode("ascii", "replace")

    uhd = False
    if full_decrypt_for_uhd:
        ct_dwords = (len(data) - ct_start) // 4
        # Cap how much we decrypt for very large files; UHD sig is found
        # well within the first few hundred KB in every sample seen so far.
        cap_dwords = min(ct_dwords, 0x80000)  # 2 MiB of plaintext max
        plain = bytearray(cap_dwords * 4)
        key_bytes_cache = data[key_start:key_start + 16384 * 4]
        for di in range(cap_dwords):
            ki = (di % 16384) * 4
            k = struct.unpack_from("<I", key_bytes_cache, ki)[0]
            ct = rd_dword_le(data, ct_start + di * 4)
            pt = ror32(ct ^ k, k & 31)
            plain[di * 4:di * 4 + 4] = struct.pack("<I", pt)
        uhd = bytes(plain).find(KF_UHD_SIG) >= 0

    return {
        "layout": layout,
        "key_start": key_start,
        "ct_start": ct_start,
        "layout_byte": layout_byte,
        "hw_platform": hw_platform,
        "uhd_signature_found": uhd,
    }


def platform_id_from_string(s):
    """'SAT 8D31' / 'SAT 8800ID60' -> 0x8D31 / 0x8800"""
    if not s:
        return None
    s = s.strip()
    if s.upper().startswith("SAT "):
        s = s[4:]
    hexpart = s[:4]
    try:
        return int(hexpart, 16)
    except ValueError:
        return None


def classify_file(path):
    try:
        size = os.path.getsize(path)
    except OSError as e:
        return {"path": path, "error": str(e)}

    result = {
        "path": path,
        "size": size,
        "kind": "unknown",
    }

    # scan_kernel_header() only ever looks at the first 0x200 bytes, so a
    # short bounded read is enough for that. The UHD *signature* scan is a
    # different story: on a real Normal-firmware file (not the self-test's
    # deliberately tiny synthetic one), KF_UHD_SIG can sit well over a
    # megabyte into the decrypted body -- e.g. offset 0x1738FC in the real
    # S8D31051.104 (BDR-XD07U). A capped ~0x21000-byte read (the previous
    # code here) never reaches that, so scan_normal_firmware() always came
    # back with uhd_signature_found=False on real files, silently
    # overriding every correct heuristic True with a wrong False. Firmware
    # files top out around a couple MB, so just read the whole thing.
    with open(path, "rb") as f:
        full_data = f.read()
    head = full_data[:0x21000]

    kf = scan_kernel_header(head)
    nf = None
    if size >= 0x10208:
        nf = scan_normal_firmware(full_data)

    if kf and kf.get("file_type"):
        # The "File Type :" line in the plaintext header is authoritative:
        # kernel and main/Normal halves share the identical header format
        # in this firmware generation, so size/layout heuristics must not
        # override what the file itself says it is.
        ft = kf["file_type"].lower()
        if ft.startswith("kernel"):
            result["kind"] = "kernel"
        elif ft.startswith("normal"):
            result["kind"] = "normal"
        else:
            result["kind"] = "kernel_header_only"
        result["file_type"] = kf["file_type"]
        result["kernel_id"] = kf["kernel_id"]
        result["hw_platform"] = kf["hw_platform"]
        result["revision"] = kf["revision"]
        result["product_id"] = kf["product_id"]
        result["header_lines"] = kf["lines"]
        # The plaintext "File Type :" header decides kind/metadata, but it
        # says nothing about UHD support -- that's drivekit.c's own ground
        # truth (scan_normal_fw_uhd / KF_UHD_SIG): decrypt the body with the
        # real ROR32/key-table cipher and look for the 24-byte signature
        # drivekit.c found "in the decoded normal firmware plaintext of
        # UHD-capable drives". This generation's files satisfy BOTH the
        # plaintext-header check above AND the encrypted-envelope layout
        # probe_normal_layout() detects -- the earlier code never actually
        # ran this scan here, because this branch returned before nf's
        # fields were ever looked at, so every file in this generation was
        # silently left on the (much rougher) platform/model-name guess.
        if result["kind"] == "normal" and nf and nf.get("uhd_signature_found") is not None:
            result["layout"] = nf["layout"]
            result["layout_byte"] = ("0x%02X" % nf["layout_byte"]) if nf["layout_byte"] is not None else None
            result["uhd_signature_found"] = nf["uhd_signature_found"]
    elif kf and kf.get("kernelfront_layout"):
        result["kind"] = "kernel"
        result["kernel_id"] = kf["kernel_id"]
        result["hw_platform"] = kf["hw_platform"]
        result["revision"] = kf["revision"]
        result["product_id"] = kf["product_id"]
        result["header_lines"] = kf["lines"]
    elif nf:
        result["kind"] = "normal"
        result["layout"] = nf["layout"]
        result["hw_platform"] = nf["hw_platform"]
        result["layout_byte"] = ("0x%02X" % nf["layout_byte"]) if nf["layout_byte"] is not None else None
        result["uhd_signature_found"] = nf["uhd_signature_found"]
    elif kf:
        # header strings found but file too small to be a full KernelFront
        # payload — still useful (e.g. a header-only extract)
        result["kind"] = "kernel_header_only"
        result["kernel_id"] = kf["kernel_id"]
        result["hw_platform"] = kf["hw_platform"]
        result["revision"] = kf["revision"]
        result["product_id"] = kf["product_id"]
        result["header_lines"] = kf["lines"]

    hw = result.get("hw_platform")
    pid = platform_id_from_string(hw)
    if pid is not None:
        result["platform_id"] = "0x%04X" % pid
        result["model"] = MDL_MAP.get(pid)

    result["sha256"] = sha256_of(path)
    return result


def uhd_native_from_product_id(product_id):
    """True/False/None: does this exact retail/OEM model string (the "ID :"
    line baked into the header -- NOT just the platform id) ship with UHD
    support already, per the community guide's native-vs-needs-flash model
    lists? Platform id alone isn't enough to answer this: several retail
    SKUs share the very same SAT platform but differ in UHD support (e.g.
    the plain BDR-211 vs. the "S11JX" tool variant, both platform 0x8800) --
    that's exactly the distinction crossflashing to the right target is for."""
    if not product_id:
        return None
    up = product_id.upper()
    if any(tag.upper() in up for tag in NATIVE_UHD_MODELS):
        return True
    if any(tag.upper() in up for tag in NEEDS_FLASH_MODELS):
        return False
    return None


def cross_reference(entries):
    """Attach flashing-guide context: for a known source platform id, note
    the recommended target; for a known target platform id, note which
    source(s) map to it."""
    by_target = {}
    by_source = {}
    for src_family, src_id, tgt_family, tgt_id in FLASH_GUIDE:
        for sid in src_id.split("/"):
            by_source.setdefault(sid.upper(), []).append((src_family, tgt_family, tgt_id))
        by_target.setdefault(tgt_id.upper(), []).append((tgt_family, src_family, src_id))

    for e in entries:
        pid = e.get("platform_id")
        hexid = pid[2:].upper() if pid else None  # strip "0x"
        in_source = hexid is not None and hexid in by_source
        in_target = hexid is not None and hexid in by_target
        notes = []
        if in_source:
            for src_family, tgt_family, tgt_id in by_source[hexid]:
                notes.append("flash target for %s -> %s platform %s" % (src_family, tgt_family, tgt_id))
        if in_target:
            for tgt_family, src_family, src_id in by_target[hexid]:
                notes.append("recommended flash target for %s platform %s" % (src_family, src_id))
        if notes:
            e["flash_guide_notes"] = notes

        # Does this file's drive/firmware already ship with UHD support?
        # A platform id that's ONLY ever a flash-guide target (never also
        # a source) is unambiguously post-upgrade/native; one that's ONLY
        # ever a source is unambiguously pre-upgrade. A handful of
        # platforms (e.g. 0x8800/0x8801) appear on *both* sides -- that's
        # the "flash this retail drive to a different firmware variant on
        # the very same hardware platform" case (BDR-211 -> BDR-S11JX) --
        # and a platform fw_catalog.py has never cross-referenced isn't
        # in either set at all. Both fall back to matching the exact
        # retail/OEM model string baked into the header.
        if in_target and not in_source:
            e["uhd_native"] = True
        elif in_source and not in_target:
            e["uhd_native"] = False
        else:
            e["uhd_native"] = uhd_native_from_product_id(e.get("product_id"))

        # scan_normal_fw_uhd()'s SIG0 signature (see classify_file()) is
        # drivekit.c's own ground truth -- a real byte found in THIS file's
        # decrypted body, not a guess from its model name or platform id.
        # Prefer it outright over the heuristic above whenever it's present.
        if e.get("uhd_signature_found") is not None:
            e["uhd_native"] = bool(e["uhd_signature_found"])
    return entries


# Filenames/paths containing any of these (case-insensitive) are pre-decoded,
# already-patched "downgrade enabled" files from the old workflow. They're
# not source firmware any more now that --patch does this on the fly, so
# fw_catalog skips them rather than cataloging them as if they were new.
SKIP_NAME_SUBSTRINGS = ("downgrade enabled", "downgrade_enabled", "downgradeenabled")


NON_FIRMWARE_EXTENSIONS = (".py", ".pyc", ".txt", ".md", ".json", ".csv", ".log", ".ini",
                            ".db", ".sql", ".zip")


def should_skip(rel_path):
    """rel_path must be relative to the scan root, not absolute/full --
    otherwise the root folder's own name (e.g. people keep the whole
    collection inside a folder literally called
    "Downgrade_Enabled_BDR_firmware_pack_..." because that's what the
    .zip was named) would match SKIP_NAME_SUBSTRINGS and skip every
    single file in the entire collection. Matching only the part of
    the path *under* root means the skip filter still catches an
    actual "downgrade enabled" subfolder anywhere inside the
    collection, without being tripped up by the container folder's
    own name."""
    low = rel_path.lower()
    if any(tag in low for tag in SKIP_NAME_SUBSTRINGS):
        return True
    if low.endswith(NON_FIRMWARE_EXTENSIONS):
        return True
    return False


def walk_collection(root):
    for dirpath, _, filenames in os.walk(root):
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if should_skip(rel):
                continue
            yield full


def build_catalog(root, verbose=True):
    entries = []
    skipped = 0
    for path in walk_collection(root):
        try:
            e = classify_file(path)
        except Exception as ex:  # keep going on a single bad file
            e = {"path": path, "error": "%s: %s" % (type(ex).__name__, ex)}
        entries.append(e)
        if verbose:
            print(format_entry(e))
    cross_reference(entries)
    return entries


def count_skipped(root):
    n = 0
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), root)
            if should_skip(rel):
                n += 1
    return n


def format_entry(e):
    if "error" in e and e.get("kind") is None:
        return "  %-60s ERROR: %s" % (os.path.basename(e["path"]), e["error"])
    kind = e.get("kind", "unknown")
    bits = ["%-60s" % os.path.basename(e["path"]), "%-20s" % kind,
            "%8d bytes" % e.get("size", 0)]
    if e.get("platform_id"):
        bits.append("platform=%s" % e["platform_id"])
    if e.get("model"):
        bits.append("model=%s" % e["model"].strip())
    if e.get("kernel_id"):
        bits.append("kernel_id=%s" % e["kernel_id"])
    if e.get("hw_platform"):
        bits.append("hw=%r" % e["hw_platform"])
    if e.get("uhd_signature_found"):
        bits.append("UHD-sig")
    return "  " + "  ".join(bits)


def write_json(entries, path):
    with open(path, "w") as f:
        json.dump(entries, f, indent=2)


def write_csv(entries, path):
    fields = ["path", "size", "kind", "file_type", "revision", "product_id", "platform_id", "model",
              "kernel_id", "hw_platform", "layout", "uhd_signature_found", "uhd_native", "sha256",
              "flash_guide_notes", "error"]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for e in entries:
            row = dict(e)
            if isinstance(row.get("flash_guide_notes"), list):
                row["flash_guide_notes"] = "; ".join(row["flash_guide_notes"])
            w.writerow(row)


def _hexish(s):
    """'8301' -> '0x8301' (matches classify_file()'s platform_id format);
    a non-hex code like 'RS8E20' is kept verbatim since it isn't a SAT id
    any scanned file's platform_id will ever actually equal."""
    s = s.strip()
    try:
        int(s, 16)
        return "0x%s" % s.upper()
    except ValueError:
        return s


def write_sqlite(entries, path):
    """Build a single self-contained SQLite file DriveBrowser can query
    offline — no drive enumeration, no network. This is meant to be the
    *only* "database" DriveBrowser talks to: re-run fw_catalog.py whenever
    the firmware collection changes, ship/copy the resulting .db, and
    DriveBrowser just opens it read-only and runs plain SQL against it.

    Always a full rebuild (the file is replaced, not merged into) — this
    is a derived cache of the collection on disk, never hand-edited.
    """
    if os.path.exists(path):
        os.remove(path)
    conn = sqlite3.connect(path)
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE platforms (
            platform_id TEXT PRIMARY KEY,      -- e.g. "0x8301"
            model       TEXT
        );
        CREATE TABLE files (
            id           INTEGER PRIMARY KEY,
            path         TEXT NOT NULL,
            size         INTEGER,
            kind         TEXT,                 -- kernel / normal / kernel_header_only / unknown
            file_type    TEXT,                 -- the header's own "File Type :" string
            kernel_id    TEXT,
            revision     TEXT,                 -- the header's own "Revision Level :" string
            product_id   TEXT,                 -- the header's own "ID :" string (exact model name)
            uhd_native   INTEGER,              -- 1 true / 0 false / NULL unknown -- does THIS file's
                                                -- drive/firmware already ship UHD, or does it need
                                                -- crossflashing (see flash_guide) to get it?
            hw_platform  TEXT,                 -- raw "SAT xxxx" string
            platform_id  TEXT REFERENCES platforms(platform_id),
            sha256       TEXT
        );
        CREATE TABLE flash_guide (
            id                  INTEGER PRIMARY KEY,
            source_family       TEXT,
            source_platform_id  TEXT,
            target_family       TEXT,
            target_platform_id  TEXT
        );
        CREATE INDEX idx_files_platform  ON files(platform_id);
        CREATE INDEX idx_flash_source    ON flash_guide(source_platform_id);
        CREATE INDEX idx_flash_target    ON flash_guide(target_platform_id);
    """)

    # seed every known platform/model, not just ones a file happened to hit
    for pid_int, model in MDL_MAP.items():
        cur.execute("INSERT OR IGNORE INTO platforms (platform_id, model) VALUES (?, ?)",
                    ("0x%04X" % pid_int, model))

    for src_family, src_id, tgt_family, tgt_id in FLASH_GUIDE:
        for sid in src_id.split("/"):
            cur.execute(
                "INSERT INTO flash_guide (source_family, source_platform_id, target_family, target_platform_id) "
                "VALUES (?, ?, ?, ?)",
                (src_family, _hexish(sid), tgt_family, _hexish(tgt_id)))

    for e in entries:
        if "error" in e and e.get("kind") is None:
            continue
        pid = e.get("platform_id")
        if pid:
            cur.execute("INSERT OR IGNORE INTO platforms (platform_id, model) VALUES (?, ?)",
                        (pid, e.get("model")))
        uhd_native = e.get("uhd_native")
        uhd_native_int = None if uhd_native is None else (1 if uhd_native else 0)
        cur.execute(
            "INSERT INTO files (path, size, kind, file_type, kernel_id, revision, product_id, "
            "uhd_native, hw_platform, platform_id, sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (e.get("path"), e.get("size"), e.get("kind"), e.get("file_type"),
             e.get("kernel_id"), e.get("revision"), e.get("product_id"),
             uhd_native_int, e.get("hw_platform"), pid, e.get("sha256")))

    # convenience view: both ends of every flash-guide row resolved to model names
    cur.executescript("""
        CREATE VIEW flash_targets AS
        SELECT
            fg.source_family, fg.source_platform_id, sp.model AS source_model,
            fg.target_family, fg.target_platform_id, tp.model AS target_model
        FROM flash_guide fg
        LEFT JOIN platforms sp ON sp.platform_id = fg.source_platform_id
        LEFT JOIN platforms tp ON tp.platform_id = fg.target_platform_id;
    """)

    conn.commit()
    conn.close()


# ----------------------------------------------------------------------
# Self-test: builds synthetic kernel + Normal-firmware files in a temp
# dir (correct structure, fake data) and runs the catalog over them, so
# the parsing logic can be exercised without any real firmware on hand.
# ----------------------------------------------------------------------
def build_fake_normal(platform="SAT 8D31", layout_byte=0x01, uhd=True, extended=False):
    """Build a synthetic Normal-firmware envelope the prober will accept."""
    import os as _os
    key_start = 0x10200 if extended else 0x200
    ct_start = 0x20200 if extended else 0x10200
    total = ct_start + 0x20000  # 128 KiB of ciphertext — plenty for the probe + UHD scan
    data = bytearray(_os.urandom(total))

    # Build plaintext we want to appear at the ciphertext region, then
    # encrypt it with a key table so decryption recovers it.
    plain_len = 0x20000
    plain = bytearray(_os.urandom(plain_len))
    plain[0:8] = PIONEER_MAGIC
    plain[0x28] = layout_byte
    plat8 = (platform + " " * 8)[:8].encode("ascii")
    plain[0xB0:0xB8] = plat8
    if uhd:
        plain[0x4000:0x4000 + 24] = KF_UHD_SIG

    # key table: 16384 dwords, pick simple keys (k & 31 == 0 so ror32 is a no-op)
    key_table = bytearray(16384 * 4)
    for ki in range(16384):
        k = (ki * 97 + 1) & 0xFFFFFFE0  # low 5 bits zero -> ror32 shift 0
        struct.pack_into("<I", key_table, ki * 4, k)
    data[key_start:key_start + len(key_table)] = key_table

    # encrypt: ct = rol32(pt, k&31) ^ k  (inverse of pt = ror32(ct^k, k&31))
    n_dwords = plain_len // 4
    for di in range(n_dwords):
        ki = di % 16384
        k = struct.unpack_from("<I", key_table, ki * 4)[0]
        pt = struct.unpack_from("<I", plain, di * 4)[0]
        shift = k & 31
        rol = ((pt << shift) | (pt >> (32 - shift))) & 0xFFFFFFFF if shift else pt
        ct = rol ^ k
        struct.pack_into("<I", data, ct_start + di * 4, ct)

    return bytes(data)


def build_fake_kernel(kernel_id="ID69", hw="SAT 8D31", size=0x11300):
    import os as _os
    data = bytearray(_os.urandom(size))
    header = ("Hardware       : %s\x00"
              "Revision       : 1.06\x00"
              "Kernel Version : %s\x00"
              "Generated      : 24/10/09\x00"
              "File Name      : kernel.bin\x00"
              "ID : PIONEER BD/DVD\x00") % (hw, kernel_id)
    hb = header.encode("ascii")
    data[0:len(hb)] = hb
    for i in range(len(hb), 0x200):
        data[i] = 0  # keep header region otherwise non-printable so it doesn't confuse the Normal probe
    return bytes(data)


def selftest():
    tmpdir = tempfile.mkdtemp(prefix="fw_catalog_selftest_")
    print("selftest workspace: %s" % tmpdir)

    k_path = os.path.join(tmpdir, "131_kernel_XD07U.bin")
    with open(k_path, "wb") as f:
        f.write(build_fake_kernel(kernel_id="ID69", hw="SAT 8D31"))

    n_path = os.path.join(tmpdir, "132_normal_XD07U_std.bin")
    with open(n_path, "wb") as f:
        f.write(build_fake_normal(platform="SAT 8D31", layout_byte=0x01, uhd=True, extended=False))

    n2_path = os.path.join(tmpdir, "132_normal_s11_ext.bin")
    with open(n2_path, "wb") as f:
        f.write(build_fake_normal(platform="SAT 8800", layout_byte=0xFF, uhd=False, extended=True))

    junk_path = os.path.join(tmpdir, "readme.dat")
    with open(junk_path, "wb") as f:
        f.write(b"not a firmware file\n")

    print()
    entries = build_catalog(tmpdir)
    cross_reference(entries)

    by_name = {os.path.basename(e["path"]): e for e in entries}

    checks = [
        (by_name[os.path.basename(k_path)]["kind"] == "kernel", "kernel file classified as kernel"),
        (by_name[os.path.basename(k_path)].get("kernel_id") == "ID69", "kernel_id extracted (ID69)"),
        (by_name[os.path.basename(n_path)]["kind"] == "normal", "standard-layout normal fw classified"),
        (by_name[os.path.basename(n_path)].get("platform_id") == "0x8D31", "platform id 0x8D31 extracted"),
        (by_name[os.path.basename(n_path)].get("model", "").strip() == "PIONEER BDR-BDS7", "model resolved via g_mdl_map"),
        (by_name[os.path.basename(n_path)].get("uhd_signature_found") is True, "UHD signature found in std layout"),
        (by_name[os.path.basename(n2_path)]["kind"] == "normal", "extended-layout normal fw classified"),
        (by_name[os.path.basename(n2_path)].get("layout") == "extended (v1.06+)", "extended layout detected"),
        (by_name[os.path.basename(n2_path)].get("uhd_signature_found") is False, "no UHD signature in non-UHD sample"),
        ("flash_guide_notes" in by_name[os.path.basename(n2_path)], "flash guide cross-reference attached (SAT 8800)"),
        (by_name[os.path.basename(junk_path)]["kind"] == "unknown", "plain text file classified as unknown"),
    ]

    db_path = os.path.join(tmpdir, "catalog.db")
    write_sqlite(entries, db_path)
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute("SELECT model FROM platforms WHERE platform_id = '0x8D31'")
    row = c.fetchone()
    checks.append((row is not None and row[0].strip() == "PIONEER BDR-BDS7", "sqlite: platforms row for 0x8D31"))
    c.execute("SELECT kind FROM files WHERE path LIKE '%131_kernel_XD07U.bin'")
    row = c.fetchone()
    checks.append((row is not None and row[0] == "kernel", "sqlite: files row for kernel sample"))
    c.execute("SELECT target_model FROM flash_targets WHERE source_platform_id = '0x8D30'")
    row = c.fetchone()
    checks.append((row is not None and row[0].strip() == "PIONEER BDR-BDS7", "sqlite: flash_targets view resolves XD07->XD07U"))
    conn.close()

    print("\n--- selftest results ---")
    ok = True
    for passed, desc in checks:
        print("  [%s] %s" % ("PASS" if passed else "FAIL", desc))
        ok = ok and passed
    print()
    print("ALL PASSED" if ok else "SOME FAILED")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root", nargs="?", help="directory to scan (your firmware collection)")
    ap.add_argument("--json", help="write the catalog as JSON to this path")
    ap.add_argument("--csv", help="write the catalog as CSV to this path")
    ap.add_argument("--sqlite", help="write the catalog as a SQLite .db to this path (for DriveBrowser)")
    ap.add_argument("--quiet", action="store_true", help="suppress per-file lines, print summary only")
    ap.add_argument("--selftest", action="store_true", help="run the built-in self-test on synthetic data and exit")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    if not args.root:
        ap.print_help()
        return 1
    if not os.path.isdir(args.root):
        print("not a directory: %s" % args.root, file=sys.stderr)
        return 1

    entries = build_catalog(args.root, verbose=not args.quiet)
    skipped = count_skipped(args.root)
    if skipped:
        print("\n(skipped %d pre-decoded \"downgrade enabled\" file(s))" % skipped)

    kinds = {}
    for e in entries:
        kinds[e.get("kind", "unknown")] = kinds.get(e.get("kind", "unknown"), 0) + 1
    print("\n--- summary ---")
    for k, v in sorted(kinds.items()):
        print("  %-20s %d" % (k, v))
    print("  %-20s %d" % ("TOTAL", len(entries)))

    if args.json:
        write_json(entries, args.json)
        print("\nwrote %s" % args.json)
    if args.csv:
        write_csv(entries, args.csv)
        print("wrote %s" % args.csv)
    if args.sqlite:
        write_sqlite(entries, args.sqlite)
        print("wrote %s" % args.sqlite)

    return 0


if __name__ == "__main__":
    sys.exit(main())
