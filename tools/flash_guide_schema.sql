-- flash_guide: the community "Pioneer Flashing Guide" source->target
-- platform table, as structured rows instead of a hand-maintained C
-- array (g_groups[][6], now removed from drivebrowser_win32.c /
-- drivebrowser_linux.c) or a manually-typed crossflash_to/
-- crossflash_notes string on each firmware row.
--
-- Run this once in the Supabase SQL editor for the DriveBrowser
-- project, then use tools/push_catalog_to_supabase.py to (re-)populate
-- it from fw_catalog.py's output whenever the firmware collection or
-- the flashing-guide data changes.

create table if not exists flash_guide (
    id                  bigint generated always as identity primary key,
    source_family       text not null,
    source_platform_id  text not null,   -- "0x8301" (or a non-hex code name, kept verbatim)
    target_family       text not null,
    target_platform_id  text not null,
    created_at          timestamptz not null default now()
);

create index if not exists idx_flash_guide_source on flash_guide (source_platform_id);
create index if not exists idx_flash_guide_target on flash_guide (target_platform_id);

-- Row Level Security: this table is reference data served to anyone
-- holding the anon key (same as firmwares/compat_files already are).
-- Adjust to match whatever policy those two tables use today.
alter table flash_guide enable row level security;
create policy "flash_guide readable by anon" on flash_guide
    for select using (true);
