#!/usr/bin/env python3
"""
push_catalog_to_supabase.py — the missing "automatic" half of the
DriveBrowser crossflash-guide change.

fw_catalog.py reads your local firmware collection and the community
flashing-guide table and builds a local catalog (JSON/CSV/SQLite).
DriveBrowser never reads your local firmware collection or that
catalog directly — it only ever talks to Supabase (that's the one
network/SQL dependency it's meant to have; see flash_guide_schema.sql).

This script is the bridge between the two: it takes fw_catalog.py's
in-memory results and pushes them into Supabase as:

  - flash_guide   -- the community source->target platform table
                     (full replace: delete-all then insert, since it's
                     small reference data, not per-file results)
  - compat_files  -- one row per kernel/normal file fw_catalog.py found
                     (upsert on checksum, same pattern already used for
                     the firmwares table in both drivebrowser_*.c)

It never touches the firmwares table itself (that one still holds your
hand-entered notes/recommended/libredrive flags) and it never scans or
enumerates a physical drive -- same as fw_catalog.py, this only reads
files on disk plus the community-guide data already in fw_catalog.py.

Usage:
    python3 push_catalog_to_supabase.py /path/to/firmware/collection \\
        --url https://YOURPROJECT.supabase.co \\
        --key <service_role_or_anon_key>

    (or set SUPABASE_URL / SUPABASE_KEY env vars instead of --url/--key)

The URL and key are NOT hardcoded here on purpose, even though the
anon key is already embedded in drivebrowser_win32.c / _linux.c (copy
it from the SB_KEY / SB_URL #defines there) -- a push script is a
write path, so it's worth pasting the key deliberately each time
rather than trusting a fourth copy of it to stay in sync.

This script only ever prints what it's about to send; nothing is sent
without you running it.
"""
import argparse
import json
import os
import sys
import urllib.request
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fw_catalog as fc


def _req(url, key, method, path, body=None, extra_headers=None):
    headers = {
        "apikey": key,
        "Authorization": "Bearer %s" % key,
        "Content-Type": "application/json",
    }
    if extra_headers:
        headers.update(extra_headers)
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url.rstrip("/") + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def push_flash_guide(url, key, dry_run):
    rows = []
    for src_family, src_id, tgt_family, tgt_id in fc.FLASH_GUIDE:
        for sid in src_id.split("/"):
            rows.append({
                "source_family": src_family,
                "source_platform_id": fc._hexish(sid),
                "target_family": tgt_family,
                "target_platform_id": fc._hexish(tgt_id),
            })

    print("flash_guide: %d row(s) to push" % len(rows))
    if dry_run:
        print(json.dumps(rows[:3], indent=2), "...")
        return

    status, body = _req(url, key, "DELETE", "/rest/v1/flash_guide?id=gt.0")
    print("  delete existing rows: HTTP %d" % status)

    status, body = _req(url, key, "POST", "/rest/v1/flash_guide", rows)
    if 200 <= status < 300:
        print("  inserted OK (HTTP %d)" % status)
    else:
        print("  FAILED (HTTP %d): %s" % (status, body[:300]), file=sys.stderr)


def entry_to_compat_row(e):
    # Only push rows fw_catalog.py actually identified as firmware --
    # never "unknown" (a .db/.sql/.zip that landed in the collection
    # folder, say) or a bare "kernel_header_only" fragment.
    if e.get("kind") not in ("kernel", "normal"):
        return None
    return {
        "filename": os.path.basename(e.get("path", "")),
        "model": (e.get("model") or "").strip(),
        "version": e.get("revision") or "",
        "file_type": e.get("file_type") or "",
        "platform": e.get("hw_platform") or "",
        "platform_id": e.get("platform_id") or "",
        "platform_name": (e.get("model") or "").strip(),
        "kernel": e.get("kernel_id") or "",
        "checksum": e.get("sha256") or "",
        # True/False/None -> Postgres true/false/NULL. Requires the
        # uhd_capable column to exist on compat_files first -- run
        # add_uhd_capable_column.sql once in the Supabase SQL editor,
        # otherwise this upsert fails with PGRST204 for every row.
        "uhd_capable": e.get("uhd_native"),
    }


def push_compat_files(url, key, entries, dry_run):
    rows = [r for r in (entry_to_compat_row(e) for e in entries) if r and r["checksum"]]
    print("compat_files: %d row(s) to push" % len(rows))
    if dry_run:
        print(json.dumps(rows[:3], indent=2), "...")
        return

    status, body = _req(url, key, "POST", "/rest/v1/compat_files?on_conflict=checksum", rows,
                         extra_headers={"Prefer": "resolution=merge-duplicates"})
    if 200 <= status < 300:
        print("  upserted OK (HTTP %d)" % status)
    else:
        print("  FAILED (HTTP %d): %s" % (status, body[:300]), file=sys.stderr)


def push_uhd_only(url, key, entries, dry_run):
    """Update ONLY the uhd_capable column on rows that already exist in
    compat_files (matched by checksum) -- a PATCH per row, not an upsert,
    so nothing else in an existing row (model, version, anything the
    community already entered) gets touched. Note: firmwares is a
    separate, much smaller table of individually-saved physical drives
    (keyed by drive, not by firmware file) -- it happens to have its own
    unrelated uhd_capable field used by DriveBrowser's per-drive detail
    view, but pushing a bulk file catalog there matches nothing, since
    none of these checksums correspond to a drive someone has saved.
    compat_files is the actual browsable catalog, which is what this
    targets. Requires add_uhd_capable_column.sql to have been run once.
    Rows with no checksum, or that aren't kernel/normal firmware, are
    skipped the same as the full push. A row whose checksum isn't found
    in compat_files at all is reported, not silently inserted -- this
    command never creates rows."""
    todo = [(e.get("sha256"), e.get("uhd_native"))
            for e in entries if e.get("kind") in ("kernel", "normal") and e.get("sha256")]
    print("uhd_capable: %d row(s) to update" % len(todo))
    if dry_run:
        for checksum, uhd in todo[:5]:
            print("  %s -> uhd_capable=%s" % (checksum, uhd))
        if len(todo) > 5:
            print("  ...")
        return

    updated, not_found, failed = 0, 0, 0
    for checksum, uhd in todo:
        status, body = _req(url, key, "PATCH",
                             "/rest/v1/compat_files?checksum=eq.%s" % checksum,
                             {"uhd_capable": uhd},
                             extra_headers={"Prefer": "return=representation"})
        if status == 200 and body.strip() in (b"[]", b""):
            not_found += 1
        elif 200 <= status < 300:
            updated += 1
        else:
            failed += 1
            print("  FAILED (HTTP %d) for %s: %s" % (status, checksum, body[:200]), file=sys.stderr)
    print("  updated: %d, no matching row: %d, failed: %d" % (updated, not_found, failed))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root", help="directory to scan (your firmware collection)")
    ap.add_argument("--url", default=os.environ.get("SUPABASE_URL"), help="https://YOURPROJECT.supabase.co")
    ap.add_argument("--key", default=os.environ.get("SUPABASE_KEY"), help="Supabase API key (service role, for writes)")
    ap.add_argument("--flash-guide-only", action="store_true", help="only push flash_guide, skip compat_files")
    ap.add_argument("--uhd-only", action="store_true",
                     help="only PATCH the uhd_capable column on existing compat_files rows "
                          "(matched by checksum) -- leaves every other field untouched, "
                          "never inserts new rows, never touches flash_guide")
    ap.add_argument("--dry-run", action="store_true", help="print what would be sent, make no network calls")
    args = ap.parse_args()

    if not args.dry_run and (not args.url or not args.key):
        print("need --url and --key (or SUPABASE_URL / SUPABASE_KEY env vars), "
              "or pass --dry-run to just preview", file=sys.stderr)
        return 1

    if args.uhd_only:
        entries = fc.build_catalog(args.root, verbose=False)
        push_uhd_only(args.url or "https://dry-run.invalid", args.key or "dry-run", entries, args.dry_run)
        return 0

    entries = fc.build_catalog(args.root, verbose=False) if not args.flash_guide_only else []

    push_flash_guide(args.url or "https://dry-run.invalid", args.key or "dry-run", args.dry_run)
    if not args.flash_guide_only:
        push_compat_files(args.url or "https://dry-run.invalid", args.key or "dry-run", entries, args.dry_run)
    return 0


if __name__ == "__main__":
    sys.exit(main())
