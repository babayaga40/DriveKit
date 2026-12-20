/* drivekit_powerstats.h - "powerstats" command (read-only).
 *
 * Reports the drive's own power/life counters: powered-on time, tray
 * open/close count, per-media read/write time, per-media calibration
 * time, and per-media "initialized" count.
 *
 * Confirmed 2026-12-20 from a real USB capture (drive-power.pcapng) of a
 * third-party tool reading these stats off a real BDR-XD07U
 * (platform 0x8D31, kernel ID69, firmware 1.04) -- decoded with
 * drivekit's own `--pcapanalyze --opcode 3C --detail`.  Everything below
 * is READ BUFFER (0x3C) mode=0x02 buffer=0xB0, same opcode/buffer ID
 * drivekit already uses elsewhere for firmware dumps -- this is just a
 * different, much higher address range (0x5Exxxx-0x5Fxxxx) than the
 * low firmware-image addresses seen before.
 *
 * ---- Unlock knock ----
 * 0xB0 isn't readable until the same WRITE BUFFER 0x41 knock cmd_hwdump()
 * already uses is sent first -- confirmed in THIS capture too:
 *   CDB: 3B 02 41 00 AA AA 00 00 00 00 00 00   (pre-cutoff offset 0x00AAAA)
 * followed, ~60ms later, by one GET EVENT STATUS (mask 0x5A, matching
 * cmd_hwdump()'s own first poll mask) before the first 0xB0 read, and,
 * after all 0xB0 reads are done, a closing/"unknock" WRITE BUFFER:
 *   CDB: 3B 02 41 00 00 00 00 00 00 00 00 00   (offset 0x000000)
 * Same pre/post-cutoff dispatch as cmd_hwdump() (INQUIRY byte 0x25 date
 * vs "22/12/01"): pre-cutoff knocks at 0x00AAAA (confirmed here), post-
 * cutoff would knock at 0xA5AAAA (not yet captured for powerstats
 * specifically, but that's the same offset already confirmed for 0xB0
 * access generally on post-cutoff drives in cmd_hwdump() and
 * libredrive_activate()). The 0xB0 table addresses themselves
 * (0x5Exxxx/0x5Fxxxx) are assumed unchanged between generations, same
 * as cmd_hwdump()'s own b0_start being identical pre/post-cutoff -- only
 * the unlock offset differs.
 *
 * ---- Redundant-copy footer ----
 * Two 8-byte footers, 0x10000 apart:
 *   RB 0xB0 @ 0x5EFFF8, len 8:  87 65 FE DC 43 21 00 0F
 *   RB 0xB0 @ 0x5FFFF8, len 8:  87 65 FE DC 43 21 00 10
 * First 6 bytes are a fixed magic; the last byte is a generation counter.
 * Comparison here is a plain greater-than on the generation byte; no
 * wraparound case has been observed yet, so that edge case isn't handled.
 *
 * ---- Stats table & field encoding: CONFIRMED from the reference tool's
 * own compiled code (bdrflashapp.exe), not just from captures ----
 *
 * The whole mechanism below was reverse-engineered end to end by reading
 * bdrflashapp.exe in IDA: its display formatter (sub_140065F20) reads a
 * small packed result struct; that struct is built by a dedicated stats
 * function (sub_140078BD0) which is driven entirely by a data table in
 * the binary's .rdata (unk_1400A6700) -- one 48-byte descriptor per
 * field: { output_offset, name_string_ptr, size_hint, absolute_table_
 * offset, field_width_bytes, divisor }. That table is the ground truth
 * for every byte range and scale factor below -- nothing here is
 * estimated or curve-fit anymore.
 *
 * Every field is still a flash-wear-friendly "clear one more bit per
 * increment" counter, but it is NOT a plain popcount of the whole field.
 * Each field's *first 16-bit word* (big-endian) is itself a coarse/
 * cycle counter -- it also only ever gets bits cleared, same as the
 * rest of the field -- and the remaining words hold the fine-grained
 * live count. The exact formula (reproduced from sub_140078BD0):
 *
 *   word_count   = field_width_bytes / 2
 *   coarse_word  = big-endian uint16 at the field's first 2 bytes
 *   coarse_mult  = (word_count - 1) * 16
 *   coarse       = (0xFFFF - coarse_word) * coarse_mult
 *   fine         = popcount of cleared bits in the field's bytes [2..width)
 *                  (counting by word in the original code, but popcount
 *                  is order-independent, so a plain byte popcount over
 *                  the same range gives an identical total)
 *   raw          = coarse + fine
 *   final_value  = raw * divisor
 *
 * This explains everything that was confusing about "Powered on" all
 * night: the field is 512 bytes (256 words), so the fine part alone
 * only covers (256-1)*16 = 4080 raw units before the *first word*
 * has to advance one more notch and the fine counting starts over --
 * which is why the live count looked like it was moving far too fast
 * to represent total lifetime hours (it was only ever showing progress
 * within the CURRENT coarse tick, not the grand total).
 *
 * Field table (name, absolute RB 0xB0 offset = sectorBase+..., width in
 * bytes, divisor). divisor=1 means `raw` is already in the field's
 * natural display unit (minutes for the time fields, a plain count for
 * tray/initialized); divisor=30 means `raw` is in SECONDS (confirmed by
 * the real tool's own h/m/s display for calibration times, vs. plain
 * h/m for read/write and powered-on time):
 *
 *   DVD read/write time    sectorBase+0x8384  512  bytes  divisor 1
 *   DVD laser calibration  sectorBase+0x8584  1024 bytes  divisor 30
 *   CD  read/write time    sectorBase+0x8984  512  bytes  divisor 1
 *   CD  laser calibration  sectorBase+0x8B84  1024 bytes  divisor 30
 *   BD  read/write time    sectorBase+0x8F84  512  bytes  divisor 1
 *   BD  laser calibration  sectorBase+0x9184  1024 bytes  divisor 30
 *   Powered on             sectorBase+0x9584  512  bytes  divisor 1
 *   Tray open/close        sectorBase+0x9784  128  bytes  divisor 1
 *   Initialized CDs        sectorBase+0x9804  128  bytes  divisor 1
 *   Initialized DVDs       sectorBase+0x9884  128  bytes  divisor 1
 *   Initialized BDs        sectorBase+0x9904  128  bytes  divisor 1
 *
 * All 11 fields pack end-to-end with no gaps: 0x8384 + 512+1024+512+
 * 1024+512+1024+512+128+128+128+128 = 0x8384+0x1600 = 0x9984+0x80 =
 * 0x9A04 -- i.e. the whole table is exactly 5632 (0x1600) bytes, same
 * as the 3-chunk read below. The earlier hand-found byte ranges for
 * every field (from popcounting wherever non-0xFF bytes happened to be
 * at capture time) all turned out to start exactly 2 bytes into these
 * true field boundaries -- i.e. right after each field's own coarse
 * word -- which is a clean confirmation that this model is correct,
 * not just a reinterpretation.
 *
 * Gating: confirmed against two different drives/platforms -- 0x8D31/
 * ID69 (BDR-XD07U), the original reference capture, and 0x8801/ID58,
 * cross-checked field-for-field against the same reference tool and
 * matching exactly. No per-platform gating needed.
 *
 * Included by drivekit.c just before main(); uses its static helpers
 * (rb_data(), g_hDrive).
 */
#ifndef DRIVEKIT_POWERSTATS_H
#define DRIVEKIT_POWERSTATS_H

/* Popcount of cleared bits (bits that are 0) across a byte range. Used
   both standalone (cluster scan below) and as the "fine" half of
   dkps_field_value()'s coarse+fine formula. */
static unsigned dkps_cleared_bits(const UCHAR *buf, size_t len)
{
    unsigned count = 0;
    size_t   i;
    for (i = 0; i < len; i++) {
        UCHAR v = (UCHAR)~buf[i];
        while (v) { count += (unsigned)(v & 1u); v = (UCHAR)(v >> 1); }
    }
    return count;
}

/* The confirmed field formula (see big comment above): the field's own
   first 16-bit big-endian word is a coarse/cycle counter, scaled by the
   field's remaining bit capacity; the rest of the field is a plain
   cleared-bit count. `width` must be even and >= 2. */
static unsigned dkps_field_value(const UCHAR *table, unsigned rel_offset,
                                  unsigned width, unsigned divisor)
{
    const UCHAR *field       = table + rel_offset;
    unsigned     word_count  = width / 2u;
    unsigned     coarse_word = ((unsigned)field[0] << 8) | field[1];
    unsigned     coarse_mult = (word_count - 1u) * 16u;
    unsigned     coarse      = (0xFFFFu - coarse_word) * coarse_mult;
    unsigned     fine        = dkps_cleared_bits(field + 2, width - 2);
    unsigned     raw         = coarse + fine;
    return raw * divisor;
}

/* Group non-0xFF bytes into clusters (gaps of up to 32 bytes of pure
   0xFF don't split a cluster) and print each cluster's byte range and
   cleared-bit count. Used to scan previously-unread territory for
   anything that looks like real data. */
static void dkps_scan_clusters(const UCHAR *buf, size_t len, DWORD base_abs)
{
    size_t i = 0, found = 0;
    while (i < len) {
        if (buf[i] == 0xFF) { i++; continue; }
        size_t start = i, last = i;
        while (i < len) {
            if (buf[i] != 0xFF) last = i;
            else if (i - last > 32) break;
            i++;
        }
        {
            size_t   clen = last - start + 1;
            unsigned cleared = dkps_cleared_bits(buf + start, clen);
            size_t   hexlen = clen > 32 ? 32 : clen;
            size_t   hi;
            printf("    rel 0x%04zX-0x%04zX  abs 0x%06lX  len=%-5zu cleared_bits=%-5u hex:",
                   start, last, (unsigned long)(base_abs + start), clen, cleared);
            for (hi = 0; hi < hexlen; hi++)
                printf(" %02X", buf[start + hi]);
            if (clen > hexlen)
                printf(" ...");
            printf("\n");
        }
        found++;
        i = last + 1;
    }
    if (!found)
        printf("    (nothing but 0xFF in this range -- no data found here)\n");
}

/* "Xm" under an hour, "XhYYm" at/above an hour -- matches the reference
   tool's own display exactly (its 5m/48m vs. 46h39m are not padded or
   prefixed with a zero hour). */
static void dkps_fmt_hm(unsigned minutes, char *out, size_t outsz)
{
    unsigned h = minutes / 60u, m = minutes % 60u;
    if (h)
        snprintf(out, outsz, "%uh %02um", h, m);
    else
        snprintf(out, outsz, "%um", m);
}

/* Same idea for seconds: "MmSSs" under an hour, "HhMMmSSs" at/above. */
static void dkps_fmt_hms(unsigned seconds, char *out, size_t outsz)
{
    unsigned h = seconds / 3600u, m = (seconds / 60u) % 60u, s = seconds % 60u;
    if (h)
        snprintf(out, outsz, "%uh %02um %02us", h, m, s);
    else
        snprintf(out, outsz, "%um %02us", m, s);
}

static int cmd_powerstats(void)
{
    UCHAR  f1[0x30] = {0}, f1sense[SENSE_SIZE] = {0};
    UCHAR  footerE[8] = {0}, footerF[8] = {0}, fsense[SENSE_SIZE] = {0};
    UCHAR  table[5632];
    DWORD  sectorBase;
    char   platform[16] = {0};
    char   buf1[32], buf2[32], buf3[32];

    printf("=== DRIVE POWER / LIFE STATISTICS ===\n\n");

    /* Identity probe -- same RB 0xF1 read used throughout the rest of
       drivekit.c for platform/kernel detection. Read-only, harmless. */
    if (rb_data(0xF1, 0, f1, 0x30, f1sense) == 0 &&
        f1[16] == 'S' && f1[17] == 'A' && f1[18] == 'T') {
        int pi;
        for (pi = 0; pi < 12 && f1[0x10 + pi] >= 0x20 && f1[0x10 + pi] < 0x7F; pi++)
            platform[pi] = (char)f1[0x10 + pi];
    }

    printf("  Platform ......... %s\n", platform[0] ? platform : "(unknown -- RB 0xF1 probe failed)");
    printf("\n");

    /* ---- Unlock knock: 0xB0 isn't readable until this is sent ----
       Same pre/post-cutoff dispatch as cmd_hwdump() (INQUIRY byte 0x25
       date vs "22/12/01"); pre-cutoff offset 0x00AAAA is the one actually
       confirmed in the reference capture, post-cutoff 0xA5AAAA is the
       offset already confirmed for 0xB0 access generally (cmd_hwdump(),
       libredrive_activate()) but not yet captured for powerstats
       specifically. */
    {
        UCHAR inq[64] = {0}, inqs[SENSE_SIZE] = {0};
        UCHAR inqcdb[6] = {0x12, 0, 0, 0, 64, 0};
        UCHAR knockcdb[12] = {0}, knockpayload[1] = {0}, knocksense[SENSE_SIZE] = {0};
        UCHAR escdb[10] = {0x4A, 0x01, 0, 0, 0x5A, 0, 0, 0, 0x08, 0};
        UCHAR esbuf[8] = {0}, essense[SENSE_SIZE] = {0};
        int   inqst = 0, knockst = 0, esst = 0;
        int   is_pre_cutoff = 1;

        send_scsi(g_hDrive, inqcdb, 6, inq, 64, SCSI_IOCTL_DATA_IN, inqs, &inqst);
        if (inqst == 0 && inq[0x25] >= 0x20) {
            char date[9] = {0};
            int  di;
            for (di = 0; di < 8 && inq[0x25+di] >= 0x20 && inq[0x25+di] <= 0x7E; di++)
                date[di] = (char)inq[0x25+di];
            is_pre_cutoff = (strcmp(date, "22/12/01") < 0);
        }

        knockcdb[0] = 0x3B; knockcdb[1] = 0x02; knockcdb[2] = 0x41;
        knockcdb[3] = (UCHAR)(is_pre_cutoff ? 0x00 : 0xA5);
        knockcdb[4] = 0xAA; knockcdb[5] = 0xAA;
        send_scsi(g_hDrive, knockcdb, 12, knockpayload, 0,
                  SCSI_IOCTL_DATA_OUT, knocksense, &knockst);
        if (knockst != 0) {
            fprintf(stderr, "powerstats: unlock knock (WB 0x41 @ 0x%s) failed.\n",
                    is_pre_cutoff ? "00AAAA" : "A5AAAA");
            return 1;
        }
        /* Matches the reference capture exactly: one GET EVENT STATUS,
           mask 0x5A, between the knock and the first 0xB0 read. */
        send_scsi(g_hDrive, escdb, 10, esbuf, 8, SCSI_IOCTL_DATA_IN, essense, &esst);
    }

    /* Redundant dual-copy footer: pick whichever sector has the higher
       generation byte (last byte of the 8-byte footer). */
    if (rb_data(0xB0, 0x5EFFF8, footerE, 8, fsense) != 0 ||
        rb_data(0xB0, 0x5FFFF8, footerF, 8, fsense) != 0) {
        fprintf(stderr, "powerstats: failed to read sector footers (RB 0xB0 @ 0x5EFFF8/0x5FFFF8).\n");
        return 1;
    }
    sectorBase = (footerF[7] > footerE[7]) ? 0x5F0000u : 0x5E0000u;
    printf("  (using %s sector, generation 0x%02X vs 0x%02X)\n\n",
           sectorBase == 0x5F0000u ? "0x5F" : "0x5E",
           sectorBase == 0x5F0000u ? footerF[7] : footerE[7],
           sectorBase == 0x5F0000u ? footerE[7] : footerF[7]);

    /* Stats table: same 2048+2048+1536 split the reference capture used.
       table[0] == sectorBase+0x8384, matching the field offsets above. */
    if (rb_data(0xB0, sectorBase + 0x8384, table,          2048, fsense) != 0 ||
        rb_data(0xB0, sectorBase + 0x8B84, table + 2048,   2048, fsense) != 0 ||
        rb_data(0xB0, sectorBase + 0x9384, table + 4096,   1536, fsense) != 0) {
        fprintf(stderr, "powerstats: failed to read stats table (RB 0xB0 @ sector+0x8384).\n");
        return 1;
    }

    /* --scangap: the reference capture never reads sectorBase+0x99E4
       through sectorBase+0xFFF7 (26132 bytes) -- it's real, unread
       territory between the known table and the sector footer. Scan it
       for anything that isn't 0xFF, in case something else lives out
       here too. Read in 2048-byte chunks, matching the only chunk size
       actually confirmed safe over USB. */
    if (g_ps_scangap) {
        const DWORD  gapStart = sectorBase + 0x99E4;
        const DWORD  gapEnd   = sectorBase + 0xFFF8; /* exclusive; footer starts here */
        const DWORD  gapLen   = gapEnd - gapStart;
        UCHAR       *gapbuf   = (UCHAR *)malloc(gapLen);
        DWORD        off      = 0;
        int          gap_ok   = 1;

        printf("  --scangap: reading 0x%06lX bytes at 0x%06lX-0x%06lX (unread in the reference capture)...\n",
               (unsigned long)gapLen, (unsigned long)gapStart, (unsigned long)(gapEnd - 1));
        if (!gapbuf) {
            fprintf(stderr, "  --scangap: out of memory.\n");
        } else {
            while (off < gapLen && gap_ok) {
                DWORD chunk = (gapLen - off > 2048) ? 2048 : (gapLen - off);
                if (rb_data(0xB0, gapStart + off, gapbuf + off, chunk, fsense) != 0) {
                    fprintf(stderr, "  --scangap: read failed at 0x%06lX, stopping scan.\n",
                            (unsigned long)(gapStart + off));
                    gap_ok = 0;
                }
                off += chunk;
            }
            printf("  --scangap: clusters found (non-0xFF byte ranges):\n");
            dkps_scan_clusters(gapbuf, gap_ok ? gapLen : off, gapStart);
            printf("\n");

            /* Dump the whole gap to disk too -- the on-screen cluster list
               only prints each cluster's first 32 bytes. Read-only: this
               only writes out bytes already read from the drive, no new
               drive access. */
            {
                char  fname[64];
                FILE *fp;
                snprintf(fname, sizeof(fname), "powerstats_gap_0x%02X.bin",
                         sectorBase == 0x5F0000u ? 0x5F : 0x5E);
                fp = fopen(fname, "wb");
                if (fp) {
                    fwrite(gapbuf, 1, gap_ok ? gapLen : off, fp);
                    fclose(fp);
                    printf("  --scangap: full gap region also saved to %s (%lu bytes)\n\n",
                           fname, (unsigned long)(gap_ok ? gapLen : off));
                } else {
                    fprintf(stderr, "  --scangap: could not write %s for full dump.\n", fname);
                }
            }

            free(gapbuf);
        }
    }

    /* Closing "unknock": same WRITE BUFFER 0x41, offset 0x000000, seen
       at the end of the reference capture after all 0xB0 reads. Best
       effort -- the stats are already read, so don't fail the command
       over this, just note it if it doesn't come back GOOD. */
    {
        UCHAR unknockcdb[12] = {0x3B, 0x02, 0x41, 0,0,0, 0,0,0,0,0,0};
        UCHAR unknockpayload[1] = {0}, unknocksense[SENSE_SIZE] = {0};
        int   unknockst = 0;
        send_scsi(g_hDrive, unknockcdb, 12, unknockpayload, 0,
                  SCSI_IOCTL_DATA_OUT, unknocksense, &unknockst);
        if (unknockst != 0)
            fprintf(stderr, "  (note: closing WB 0x41 @ 0x000000 did not return GOOD)\n");
    }

    /* Field offsets/widths/divisors below are the confirmed values from
       the reference tool's own field-descriptor table (unk_1400A6700),
       relative to table[0] == sectorBase+0x8384 -- see the big comment
       at the top of this file. */
    {
        unsigned poweron  = dkps_field_value(table, 0x1200, 512,  1);
        unsigned tray     = dkps_field_value(table, 0x1400, 128,  1);
        unsigned cd_rw    = dkps_field_value(table, 0x0600, 512,  1);
        unsigned dvd_rw   = dkps_field_value(table, 0x0000, 512,  1);
        unsigned bd_rw    = dkps_field_value(table, 0x0C00, 512,  1);
        unsigned cd_cal   = dkps_field_value(table, 0x0800, 1024, 30);
        unsigned dvd_cal  = dkps_field_value(table, 0x0200, 1024, 30);
        unsigned bd_cal   = dkps_field_value(table, 0x0E00, 1024, 30);
        unsigned cd_init  = dkps_field_value(table, 0x1480, 128,  1);
        unsigned dvd_init = dkps_field_value(table, 0x1500, 128,  1);
        unsigned bd_init  = dkps_field_value(table, 0x1580, 128,  1);

        dkps_fmt_hm(poweron, buf1, sizeof(buf1));
        printf("  Powered on ....... %s\n", buf1);
        printf("  Tray open/close .. %u\n", tray);

        dkps_fmt_hm(cd_rw, buf1, sizeof(buf1));
        dkps_fmt_hm(dvd_rw, buf2, sizeof(buf2));
        dkps_fmt_hm(bd_rw, buf3, sizeof(buf3));
        printf("  Read/write time .. CD %-9s / DVD %-9s / BD %s\n", buf1, buf2, buf3);

        dkps_fmt_hms(cd_cal, buf1, sizeof(buf1));
        dkps_fmt_hms(dvd_cal, buf2, sizeof(buf2));
        dkps_fmt_hms(bd_cal, buf3, sizeof(buf3));
        printf("  Calibration time . CD %-9s / DVD %-9s / BD %s\n", buf1, buf2, buf3);

        printf("  Initialized ...... CD %-9u / DVD %-9u / BD %u\n", cd_init, dvd_init, bd_init);
    }

    printf("\n");
    return 0;
}

#endif /* DRIVEKIT_POWERSTATS_H */
