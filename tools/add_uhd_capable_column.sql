-- compat_files is missing a uhd_capable column entirely -- that's why
-- fw_catalog.py's computed UHD-capability data had nowhere to go, and
-- why DriveBrowser's own "UHD capable" line only ever shows for
-- firmwares (a different, much smaller table of individually-saved
-- physical drives, not the bulk community catalog people browse).
--
-- Run this once in the Supabase SQL editor, then push_catalog_to_supabase.py
-- (no special flag needed -- just the normal run) will populate it.

alter table compat_files add column if not exists uhd_capable boolean;
