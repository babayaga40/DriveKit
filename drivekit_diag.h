/* drivekit_diag.h - "diag" command.
 *
 * Read-only diagnostic snapshot of the connected drive:
 *   - READ BUFFER 0xFC : the 16 KiB diagnostic circular buffer (H8 firmware)
 *   - READ BUFFER 0xA0 : the 0x400-word parameter surface (read only)
 *
 * --more adds the small fixed status/record surfaces (see dg_surfaces).
 * Nothing is written.  The A0 record writer and the 0xE1 diagnostic control
 * envelope are deliberately NOT used here.  A drive whose Normal firmware does
 * not implement a selector just rejects the read; that is reported, not fatal.
 * Needs root on Linux (the kernel filters vendor READ BUFFER for other users).
 *
 * Included by drivekit.c just after drivekit_report.h; uses its static helpers.
 * --out <base> saves <base>_fc.bin, <base>_fc.txt (decoded records) and <base>_a0.bin
 * (default base: diag).
 */
#ifndef DRIVEKIT_DIAG_H
#define DRIVEKIT_DIAG_H

static int g_diag_more = 0;           /* --more: also read the fixed status surfaces */

#define DG_LOG_ID    0xFC
#define DG_LOG_LEN   0x4000UL
#define DG_A0_WORDS  0x400UL

static int dg_read(UCHAR id, DWORD off, UCHAR *buf, DWORD len, UCHAR *key, UCHAR *asc, UCHAR *ascq)
{
    UCHAR sense[SENSE_SIZE];
    int   rc;
    memset(sense, 0, sizeof(sense));
    rc = rb_data(id, off, buf, len, sense);
    *key = (UCHAR)(sense[2] & 0x0F);
    *asc = sense[12];
    *ascq = sense[13];
    return rc;
}

static void dg_hexdump(const UCHAR *b, DWORD n)
{
    DWORD i, j;
    for (i = 0; i < n; i += 16) {
        printf("  %04lX  ", (unsigned long)i);
        for (j = 0; j < 16; j++) {
            if (i + j < n) printf("%02X ", b[i + j]);
            else printf("   ");
        }
        printf(" ");
        for (j = 0; j < 16 && i + j < n; j++)
            putchar((b[i + j] >= 0x20 && b[i + j] < 0x7F) ? b[i + j] : '.');
        printf("\n");
    }
}

static int dg_save(const char *name, const UCHAR *b, DWORD n)
{
    FILE *f = fopen(name, "wb");
    if (!f) { printf("  could not write %s\n", name); return 0; }
    fwrite(b, 1, n, f);
    fclose(f);
    printf("  saved %lu bytes to %s\n", (unsigned long)n, name);
    return 1;
}


/* ---- 0xFC record decoder --------------------------------------------------
 * Framing, verified on a full 16 KiB log (1301 consecutive records, no gaps
 * except at the very end):
 *     55 AA <ts:3, big-endian> <id:3> <len:1> <len payload bytes>
 * ts rises monotonically with time (unit unknown).  id is a 24-bit event id;
 * the same id always carries the same payload length.  Records follow each
 * other back to back, so a record is "framed" only if the next 55 AA starts
 * exactly where its length byte says.  The first bytes of a dump can be the
 * tail of a record that started before offset 0 (the buffer is circular).
 *
 * DriveKit does not know what the ids mean.  What it does recognise:
 *   - runs of consecutive records with the same id, len 2 and payload 00 xx
 *     (xx printable) are text, one character per record: firmware revision
 *     and date, the serial number, factory strings.  These are assembled and
 *     printed; a serial-shaped string is masked unless --serial.
 *   - the same text appearing again later means the identity block was
 *     logged again, which happens at power-up.
 */
#define DG_MAXIDS   512
#define DG_MAXTEXT  32
typedef struct { unsigned long id; unsigned long n; unsigned minlen, maxlen; } DG_ID;

static void dg_payload_text(const UCHAR *p, unsigned len, char *out, size_t outsz)
{
    unsigned i;
    size_t   o = 0;
    out[0] = 0;
    for (i = 0; i < len && o + 4 < outsz; i++)
        o += (size_t)sprintf(out + o, "%02X ", p[i]);
    if (len == 2) {
        o += (size_t)sprintf(out + o, " = %d", (int)(short)(((unsigned)p[0] << 8) | p[1]));
    } else if (len == 4) {
        unsigned long u = ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16)
                        | ((unsigned long)p[2] << 8) | p[3];
        long v = (u & 0x80000000UL) ? -(long)((~u + 1UL) & 0xFFFFFFFFUL) : (long)u;
        o += (size_t)sprintf(out + o, " = %ld", v);
    }
}

/* AAAA999999AA-shaped (4 letters, 6 digits, 2 letters): looks like a serial number */
static int dg_serial_shaped(const char *t)
{
    int i;
    if (strlen(t) != 12) return 0;
    for (i = 0; i < 12; i++) {
        int letter = (t[i] >= 'A' && t[i] <= 'Z');
        int digit  = (t[i] >= '0' && t[i] <= '9');
        if ((i < 4 || i >= 10) ? !letter : !digit) return 0;
    }
    return 1;
}

static void dg_decode_log(const UCHAR *b, DWORD n, const char *txtname)
{
    DWORD   i = 0, end, prev_end = 0;
    unsigned long total = 0, framed = 0, shown = 0;
    DG_ID   ids[DG_MAXIDS];
    int     nids = 0, c, d, gaps = 0;
    unsigned long nsync = 0;
    unsigned long ts_first = 0, ts_last = 0, ts_prev = 0, ts_back_at = 0;
    int     ts_back = 0;
    FILE   *tf = txtname ? fopen(txtname, "w") : NULL;
    char    ptxt[96];
    /* text assembly */
    char    cur[DG_MAXTEXT + 1];
    int     curlen = 0;
    unsigned long cur_id = 0, cur_ts = 0, last_text_id = 0xFFFFFFFFUL;
    struct { unsigned long ts, id; char text[DG_MAXTEXT + 1]; } texts[48];
    int     ntexts = 0;

    memset(cur, 0, sizeof(cur));
    printf("  decoded records (55 AA <ts> <id> <len> <payload>):\n");
    while (i + 9 <= n) {
        unsigned long ts, id;
        unsigned len;
        int is_char;
        if (!(b[i] == 0x55 && b[i + 1] == 0xAA && b[i + 2] == 0x00)) { i++; continue; }
        ts  = ((unsigned long)b[i + 2] << 16) | ((unsigned long)b[i + 3] << 8) | b[i + 4];
        id  = ((unsigned long)b[i + 5] << 16) | ((unsigned long)b[i + 6] << 8) | b[i + 7];
        len = b[i + 8];
        end = i + 9 + len;
        total++;
        if (end > n) { prev_end = i; break; }             /* record cut off at the end */
        if (end + 2 <= n && !(b[end] == 0x55 && (b[end + 1] == 0xAA || b[end + 1] == 0xBB))) {
            /* not framed: payload length does not lead to the next record */
            if (prev_end && i > prev_end && gaps < 6) {
                DWORD g = i - prev_end, gl = g < 24 ? g : 24, q;
                printf("    -- %lu unframed byte(s) @%04lX:", (unsigned long)g, (unsigned long)prev_end);
                for (q = 0; q < gl; q++) printf(" %02X", b[prev_end + q]);
                printf("\n");
                gaps++;
            }
            if (tf) fprintf(tf, "@%04lX (not framed) ts=%06lX id=%06lX len=%u\n",
                            (unsigned long)i, ts, id, len);
            i++;
            continue;
        }
        framed++;
        if (prev_end && i > prev_end && gaps < 6) {
            DWORD g = i - prev_end, gl = g < 24 ? g : 24, q;
            printf("    -- %lu unframed byte(s) @%04lX:", (unsigned long)g, (unsigned long)prev_end);
            for (q = 0; q < gl; q++) printf(" %02X", b[prev_end + q]);
            printf("\n");
            gaps++;
        }
        if (framed == 1) ts_first = ts;
        if (framed > 1 && ts < ts_prev && !ts_back) { ts_back = 1; ts_back_at = i; }
        ts_prev = ts_last = ts;

        dg_payload_text(b + i + 9, len, ptxt, sizeof(ptxt));
        if (shown < 40) {
            printf("    @%04lX ts=%06lX id=%06lX len=%u  %s\n", (unsigned long)i, ts, id, len, ptxt);
            shown++;
        }
        if (tf)
            fprintf(tf, "@%04lX ts=%06lX id=%06lX len=%u  %s\n", (unsigned long)i, ts, id, len, ptxt);

        /* per-id statistics */
        for (c = 0; c < nids && ids[c].id != id; c++) ;
        if (c == nids && nids < DG_MAXIDS) {
            ids[c].id = id; ids[c].n = 0; ids[c].minlen = ids[c].maxlen = len; nids++;
        }
        if (c < nids) {
            ids[c].n++;
            if (len < ids[c].minlen) ids[c].minlen = len;
            if (len > ids[c].maxlen) ids[c].maxlen = len;
        }

        /* text assembly */
        is_char = (len == 2 && b[i + 9] == 0 && b[i + 10] >= 0x20 && b[i + 10] < 0x7F);
        if (is_char && curlen > 0 && id == cur_id && curlen < DG_MAXTEXT) {
            cur[curlen++] = (char)b[i + 10];
        } else {
            if (curlen >= 3 && ntexts < 48) {
                texts[ntexts].ts = cur_ts; texts[ntexts].id = cur_id;
                cur[curlen] = 0; strcpy(texts[ntexts].text, cur); ntexts++;
            }
            curlen = 0;
            if (is_char) { cur_id = id; cur_ts = ts; cur[0] = (char)b[i + 10]; curlen = 1; }
        }
        (void)last_text_id;
        prev_end = end;
        i = end;
        /* periodic 14-byte block: 55 BB, 8 ASCII characters (platform), 4 bytes */
        if (i + 14 <= n && b[i] == 0x55 && b[i + 1] == 0xBB) {
            int k;
            nsync++;
            if (nsync <= 3) {
                char pl[9];
                for (k = 0; k < 8; k++) pl[k] = (char)((b[i + 2 + k] >= 0x20 && b[i + 2 + k] < 0x7F) ? b[i + 2 + k] : '.');
                pl[8] = 0;
                printf("    @%04lX 55 BB block \"%s\" %02X %02X %02X %02X  (after ts=%06lX)\n",
                       (unsigned long)i, pl, b[i + 10], b[i + 11], b[i + 12], b[i + 13], ts_last);
            }
            if (tf) fprintf(tf, "@%04lX 55BB block %02X%02X%02X%02X%02X%02X%02X%02X %02X%02X%02X%02X\n", (unsigned long)i,
                            b[i+2],b[i+3],b[i+4],b[i+5],b[i+6],b[i+7],b[i+8],b[i+9],b[i+10],b[i+11],b[i+12],b[i+13]);
            prev_end = i + 14;
            i += 14;
        }
    }
    if (curlen >= 3 && ntexts < 48) {
        texts[ntexts].ts = cur_ts; texts[ntexts].id = cur_id;
        cur[curlen] = 0; strcpy(texts[ntexts].text, cur); ntexts++;
    }
    if (tf) { fclose(tf); printf("  full decoded list saved to %s\n", txtname); }
    if (total > shown)
        printf("    ... %lu more records (see the .txt)\n", total - shown);
    printf("  records: %lu framed correctly of %lu markers; ts %06lX .. %06lX\n",
           framed, total, ts_first, ts_last);
    if (nsync)
        printf("  %lu periodic 55 BB blocks (platform string + 4 constant bytes), between records\n", nsync);
    if (ts_back)
        printf("  ts goes backwards at @%04lX: the log wrapped there, older records start at that offset\n",
               ts_back_at);
    else
        printf("  ts rises all the way: records are in time order from the first marker to the end\n");

    /* assembled text */
    if (ntexts) {
        printf("  text assembled from one-character records (ts, id):\n");
        for (c = 0; c < ntexts; c++) {
            char shown_text[DG_MAXTEXT + 1];
            int  k;
            strcpy(shown_text, texts[c].text);
            if (!g_report_serial && dg_serial_shaped(shown_text))
                for (k = 4; k < 12; k++) shown_text[k] = 'x';
            printf("    ts=%06lX id=%06lX  \"%s\"\n", texts[c].ts, texts[c].id, shown_text);
        }
        /* the first identity string logged again later = identity block logged again (power-up) */
        {
            int times = 0;
            for (c = 0; c < ntexts; c++)
                if (texts[c].id == texts[0].id && !strcmp(texts[c].text, texts[0].text)) times++;
            if (times > 1)
                printf("  the first identity string was logged %d times (ts %06lX ...): consistent with %d power-ups in this log\n",
                       times, texts[0].ts, times);
        }
    }

    /* id frequency table, most common first */
    for (c = 0; c < nids; c++)
        for (d = c + 1; d < nids; d++)
            if (ids[d].n > ids[c].n) { DG_ID t = ids[c]; ids[c] = ids[d]; ids[d] = t; }
    if (nids) {
        printf("  %d distinct ids; most frequent (count, payload length):\n", nids);
        for (c = 0; c < nids && c < 20; c++)
            printf("    %06lX  x%-5lu len %u%s\n", ids[c].id, ids[c].n, ids[c].minlen,
                   ids[c].maxlen != ids[c].minlen ? "+" : "");
    }
}

/* Words 0x190..0x195 hold what looks like the drive's serial number
 * (4 letters, 6 digits, 2 letters).  Printed output masks all but the first
 * 4 characters unless --serial is given; the saved .bin is always raw. */
#define DG_A0_SERIAL_FIRST  0x190UL
#define DG_A0_SERIAL_LAST   0x195UL

static void dg_print_a0(const UCHAR *a0)
{
    DWORD w, k, rowstart, blank = 0, used = 0, zero;
    int   in_run = 0;
    DWORD run_from = 0;
    UCHAR run_hi = 0, run_lo = 0;

    for (w = 0; w < DG_A0_WORDS; w++) {
        if (a0[w * 2] == 0xFF && a0[w * 2 + 1] == 0xFF) blank++;
        else if (a0[w * 2] || a0[w * 2 + 1]) used++;
    }
    zero = DG_A0_WORDS - used - blank;
    printf("  %lu words in use, %lu erased (FFFF), %lu zero (0000)\n",
           (unsigned long)used, (unsigned long)blank, (unsigned long)zero);
    for (rowstart = 0; rowstart <= DG_A0_WORDS; rowstart += 8) {
        int uniform = 0;
        if (rowstart < DG_A0_WORDS) {
            UCHAR hi = a0[rowstart * 2], lo = a0[rowstart * 2 + 1];
            uniform = 1;
            for (k = 1; k < 8 && uniform; k++)
                if (a0[(rowstart + k) * 2] != hi || a0[(rowstart + k) * 2 + 1] != lo) uniform = 0;
            if (uniform && in_run && (hi != run_hi || lo != run_lo)) {
                printf("    [%03lX-%03lX] all %02X%02X\n", (unsigned long)run_from,
                       (unsigned long)(rowstart - 1), run_hi, run_lo);
                in_run = 0;
            }
            if (uniform && !in_run) { in_run = 1; run_from = rowstart; run_hi = hi; run_lo = lo; }
        }
        if (!uniform && in_run) {
            printf("    [%03lX-%03lX] all %02X%02X\n", (unsigned long)run_from,
                   (unsigned long)(rowstart - 1), run_hi, run_lo);
            in_run = 0;
        }
        if (rowstart >= DG_A0_WORDS) break;
        if (!uniform) {
            char asc[20];
            int  printable = 0;
            printf("    [%03lX]", (unsigned long)rowstart);
            for (k = 0; k < 8; k++) {
                DWORD wi = rowstart + k;
                int hide = (!g_report_serial && wi >= DG_A0_SERIAL_FIRST + 2 && wi <= DG_A0_SERIAL_LAST);
                UCHAR h = a0[wi * 2], l = a0[wi * 2 + 1];
                if (hide) { h = 'x'; l = 'x'; }
                printf(" %02X%02X", h, l);
                asc[k * 2]     = (char)((h >= 0x20 && h < 0x7F) ? h : '.');
                asc[k * 2 + 1] = (char)((l >= 0x20 && l < 0x7F) ? l : '.');
                if ((h >= 0x20 && h < 0x7F) && (l >= 0x20 && l < 0x7F)) printable++;
            }
            asc[16] = 0;
            if (printable >= 4) printf("  %s", asc);     /* only rows that look like text */
            printf("\n");
        }
    }
}

/* ---- Further fixed read surfaces (diag --more) ----------------------------
 * Small fixed READ BUFFER responses.  Support varies by firmware: a refusal is
 * reported as a refusal, and an all-zero / all-FF answer is flagged because a
 * drive can return fill for a selector it does not really implement.
 * Not included on purpose: 0xFE (the bank window needs the firmware's read gate
 * overridden, which is a write), the 0x92 register window (reading hardware
 * registers can have side effects) and the large CPU/controller memory
 * surfaces (use livedump for CPU memory).
 */
typedef struct { const char *name; UCHAR sel; DWORD off; DWORD len; } DG_SURFACE;
static const DG_SURFACE dg_surfaces[] = {
    { "peripheral_d0", 0xD0, 0, 0x100 },
    { "status_e0",     0xE0, 0, 0x20  },
    { "status_e1",     0xE1, 0, 0x20  },
    { "status_e5",     0xE5, 0, 2     },
    { "status_e7",     0xE7, 0, 0x50  },
    { "status_e6_03",  0xE6, 3, 4     },
    { "record_a4",     0xA4, 0, 0x114 },
    { "record_a8",     0xA8, 0, 0x164 },
    { "status_50",     0x50, 0, 16    }
};

static int dg_more(const char *base)
{
    UCHAR  buf[0x200];
    UCHAR  key, asc, ascq;
    size_t k;
    DWORD  j, nz, nff;
    int    ok = 0;
    char   name[300];

    printf("\n[3/3] further fixed read surfaces (--more)\n");
    for (k = 0; k < sizeof(dg_surfaces) / sizeof(dg_surfaces[0]); k++) {
        const DG_SURFACE *sf = &dg_surfaces[k];
        memset(buf, 0, sizeof(buf));
        printf("  %-14s sel %02X off %lX len %lX: ", sf->name, sf->sel,
               (unsigned long)sf->off, (unsigned long)sf->len);
        if (dg_read(sf->sel, sf->off, buf, sf->len, &key, &asc, &ascq) != 0) {
            printf("refused (key=%02X ASC=%02X/%02X)\n", key, asc, ascq);
            continue;
        }
        ok++;
        nz = 0; nff = 0;
        for (j = 0; j < sf->len; j++) { if (buf[j]) nz++; if (buf[j] == 0xFF) nff++; }
        if (nz == 0)
            printf("answered, all zero (may be fill, not real data)\n");
        else if (nff == sf->len)
            printf("answered, all FF (may be fill, not real data)\n");
        else {
            printf("answered\n");
            dg_hexdump(buf, sf->len < 64 ? sf->len : 64);
            if (sf->len > 64) printf("  ... %lu more bytes in the saved file\n", (unsigned long)(sf->len - 64));
        }
        sprintf(name, "%s_%s.bin", base, sf->name);
        dg_save(name, buf, sf->len);
    }
    return ok;
}


/* ---- diag --file BEFORE --file2 AFTER : compare two saved snapshots (offline, no drive) ----
 * BEFORE and AFTER are the --out base names of two earlier runs ("diag --out before",
 * "diag --out after", optionally with --more, and "f4scan --out before"). Every file
 * that exists for both is compared: 16-bit big-endian words for the fixed surfaces
 * (a counter shows up as a word that went up by a small amount), records by id for the
 * 0xFC log. */
static UCHAR *dg_load(const char *base, const char *suffix, DWORD *n)
{
    char   name[400];
    FILE  *f;
    long   sz;
    UCHAR *b;
    snprintf(name, sizeof(name), "%s_%s.bin", base, suffix);
    f = fopen(name, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
    b = (UCHAR *)malloc((size_t)sz);
    if (!b || fread(b, 1, (size_t)sz, f) != (size_t)sz) { free(b); fclose(f); return NULL; }
    fclose(f);
    *n = (DWORD)sz;
    return b;
}

static void dg_diff_words(const char *label, const UCHAR *a, DWORD na, const UCHAR *b, DWORD nb)
{
    DWORD n = na < nb ? na : nb, i, changed = 0, shown = 0;
    printf("\n--- %s (%lu vs %lu bytes) ---\n", label, (unsigned long)na, (unsigned long)nb);
    for (i = 0; i + 1 < n; i += 2) {
        unsigned wa = (unsigned)(a[i] << 8 | a[i + 1]), wb = (unsigned)(b[i] << 8 | b[i + 1]);
        if (wa == wb) continue;
        changed++;
        if (shown < 120) {
            int d = (int)wb - (int)wa;
            printf("  0x%05lX: %04X -> %04X  (%+d)%s\n", (unsigned long)i, wa, wb, d,
                   (d > 0 && d <= 16) ? "   <- small increase, counter?" : "");
            shown++;
        }
    }
    if (changed == 0) printf("  identical\n");
    else printf("  %lu of %lu words changed%s\n", (unsigned long)changed, (unsigned long)(n / 2),
                changed > shown ? " (first 120 shown)" : "");
}

typedef struct { DWORD id; DWORD ts; unsigned len; UCHAR p[32]; DWORD count; int used; } DG_REC;
#define DG_MAXREC 4096
static void dg_collect(const UCHAR *b, DWORD n, DG_REC *t, DWORD *total, DWORD *last_ts)
{
    DWORD i = 0;
    *total = 0; *last_ts = 0;
    while (i + 9 <= n) {
        if (b[i] == 0x55 && b[i + 1] == 0xAA) {
            DWORD ts = ((DWORD)b[i + 2] << 16) | ((DWORD)b[i + 3] << 8) | b[i + 4];
            DWORD id = ((DWORD)b[i + 5] << 16) | ((DWORD)b[i + 6] << 8) | b[i + 7];
            unsigned len = b[i + 8], k;
            DWORD h = (id * 2654435761UL) % DG_MAXREC, tries = 0;
            if (i + 9 + len > n) break;
            while (t[h].used && t[h].id != id && tries++ < DG_MAXREC) h = (h + 1) % DG_MAXREC;
            if (!t[h].used) { memset(&t[h], 0, sizeof(t[h])); t[h].used = 1; t[h].id = id; }
            t[h].count++;
            if (ts >= t[h].ts) {
                t[h].ts = ts; t[h].len = len;
                for (k = 0; k < len && k < sizeof(t[h].p); k++) t[h].p[k] = b[i + 9 + k];
            }
            (*total)++;
            if (ts > *last_ts) *last_ts = ts;
            i += 9 + len;
        } else if (b[i] == 0x55 && b[i + 1] == 0xBB) i += 14;
        else i++;
    }
}

static void dg_diff_fc(const UCHAR *a, DWORD na, const UCHAR *b, DWORD nb)
{
    DG_REC *ta = (DG_REC *)calloc(DG_MAXREC, sizeof(DG_REC)), *tb = (DG_REC *)calloc(DG_MAXREC, sizeof(DG_REC));
    DWORD tota, totb, lta, ltb, h, shown = 0, only_b = 0, differ = 0;
    printf("\n--- 0xFC diagnostic log (record by id: newest payload before vs after) ---\n");
    if (!ta || !tb) { free(ta); free(tb); return; }
    dg_collect(a, na, ta, &tota, &lta);
    dg_collect(b, nb, tb, &totb, &ltb);
    printf("  records: %lu -> %lu, newest timestamp 0x%lX -> 0x%lX\n", (unsigned long)tota, (unsigned long)totb,
           (unsigned long)lta, (unsigned long)ltb);
    for (h = 0; h < DG_MAXREC; h++) {
        DWORD g, tries = 0;
        unsigned k;
        const DG_REC *ra = NULL;
        if (!tb[h].used) continue;
        g = (tb[h].id * 2654435761UL) % DG_MAXREC;
        while (ta[g].used && ta[g].id != tb[h].id && tries++ < DG_MAXREC) g = (g + 1) % DG_MAXREC;
        if (ta[g].used && ta[g].id == tb[h].id) ra = &ta[g];
        if (!ra) { only_b++; continue; }
        if (ra->len == tb[h].len && memcmp(ra->p, tb[h].p, ra->len < sizeof(ra->p) ? ra->len : sizeof(ra->p)) == 0)
            continue;
        differ++;
        if (shown < 80 && !(tb[h].id == 0x903DFA || (tb[h].id >= 0x903E10 && tb[h].id < 0x903E20))) {
            printf("  id %06lX (%lu rec -> %lu): ", (unsigned long)tb[h].id, (unsigned long)ra->count, (unsigned long)tb[h].count);
            for (k = 0; k < ra->len && k < 16; k++) printf("%02X", ra->p[k]);
            printf(" -> ");
            for (k = 0; k < tb[h].len && k < 16; k++) printf("%02X", tb[h].p[k]);
            printf("\n");
            shown++;
        }
    }
    printf("  %lu id(s) with a different newest payload, %lu id(s) only in the second log\n",
           (unsigned long)differ, (unsigned long)only_b);
    printf("  (the log is a ring: ids that only changed because old records were overwritten show up here too)\n");
    free(ta); free(tb);
}

static int cmd_diag_diff(void)
{
    static const char *words[] = { "a0", "peripheral_d0", "status_e0", "status_e1", "status_e5", "status_e7",
                                   "status_e6_03", "record_a4", "record_a8", "status_50", "f4" };
    const char *A = g_outFile, *B = g_outFile2;
    DWORD na, nb;
    UCHAR *a, *b;
    size_t k;
    int compared = 0;

    printf("=== DIAG --file/--file2 : compare snapshots '%s' and '%s' ===\n", A, B);
    a = dg_load(A, "fc", &na); b = dg_load(B, "fc", &nb);
    if (a && b) { dg_diff_fc(a, na, b, nb); compared++; }
    free(a); free(b);
    for (k = 0; k < sizeof(words) / sizeof(words[0]); k++) {
        a = dg_load(A, words[k], &na); b = dg_load(B, words[k], &nb);
        if (a && b) { dg_diff_words(words[k], a, na, b, nb); compared++; }
        free(a); free(b);
    }
    if (!compared) {
        printf("no matching <name>_*.bin pairs found for '%s' and '%s'.\n"
               "Take two snapshots first: drivekit diag D --more --out before ... diag D --more --out after\n", A, B);
        return 1;
    }
    return 0;
}

static int cmd_diag(void)
{
    UCHAR *log, *a0;
    UCHAR  key, asc, ascq;
    DWORD  got = 0, nz = 0, i, w;
    char   base[240], name[272];
    int    log_ok = 0, a0_ok = 0;

    printf("=== DIAG - read-only drive diagnostics ===\n\n");
    strcpy(base, g_report_out[0] ? g_report_out : "diag");

    log = (UCHAR *)calloc(1, DG_LOG_LEN);
    a0  = (UCHAR *)calloc(1, DG_A0_WORDS * 2);
    if (!log || !a0) { free(log); free(a0); printf("out of memory\n"); return 1; }

    /* ---- 0xFC diagnostic circular buffer ---- */
    printf("[1/2] READ BUFFER 0xFC (diagnostic log, up to 0x%lX bytes)\n", DG_LOG_LEN);
    if (dg_read(DG_LOG_ID, 0, log, (DWORD)DG_LOG_LEN, &key, &asc, &ascq) == 0) {
        got = (DWORD)DG_LOG_LEN;
        log_ok = 1;
    } else {
        printf("  full read rejected (key=%02X ASC=%02X/%02X); trying 0x1000-byte pieces\n", key, asc, ascq);
        for (i = 0; i < DG_LOG_LEN; i += 0x1000) {
            if (dg_read(DG_LOG_ID, i, log + i, 0x1000, &key, &asc, &ascq) != 0)
                break;
            got = i + 0x1000;
        }
        log_ok = (got > 0);
        if (!log_ok)
            printf("  not available on this drive/firmware (key=%02X ASC=%02X/%02X)\n", key, asc, ascq);
    }
    if (log_ok) {
        for (i = 0; i < got; i++) if (log[i]) nz++;
        printf("  got 0x%lX bytes, %lu non-zero\n", (unsigned long)got, (unsigned long)nz);
        if (nz == 0) {
            printf("  buffer is empty (all zero)\n");
        } else {
            printf("  first 128 bytes:\n");
            dg_hexdump(log, got < 128 ? got : 128);
            sprintf(name, "%s_fc.txt", base);
            dg_decode_log(log, got, name);
        }
        sprintf(name, "%s_fc.bin", base);
        dg_save(name, log, got);
    }

    /* ---- 0xA0 parameter surface ---- */
    printf("\n[2/2] READ BUFFER 0xA0 (parameter words, read only)\n");
    if (dg_read(0xA0, 0, a0, (DWORD)(DG_A0_WORDS * 2), &key, &asc, &ascq) == 0) {
        a0_ok = 1;
    } else {
        printf("  bulk read rejected (key=%02X ASC=%02X/%02X); trying word by word\n", key, asc, ascq);
        for (w = 0; w < DG_A0_WORDS; w++) {
            if (dg_read(0xA0, (DWORD)(w * 2), a0 + w * 2, 2, &key, &asc, &ascq) != 0) {
                if (w == 0) break;
                continue;
            }
            a0_ok = 1;
        }
        if (!a0_ok)
            printf("  not available on this drive/firmware (key=%02X ASC=%02X/%02X)\n", key, asc, ascq);
    }
    if (a0_ok) {
        dg_print_a0(a0);
        sprintf(name, "%s_a0.bin", base);
        dg_save(name, a0, (DWORD)(DG_A0_WORDS * 2));
    }

    if (g_diag_more)
        dg_more(base);

    printf("\nSummary: 0xFC log %s, 0xA0 parameters %s.\n",
           log_ok ? "read" : "unavailable", a0_ok ? "read" : "unavailable");
    free(log);
    free(a0);
    return (log_ok || a0_ok) ? 0 : 1;
}

#endif /* DRIVEKIT_DIAG_H */
