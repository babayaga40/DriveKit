/* drivekit_f4.h - "f4scan" command.
 *
 * Read-only survey of READ BUFFER 0xF4 (the large NAND-flash buffer, up to 16 MiB).
 *
 *   drivekit f4scan D [--out base]      read the drive's 0xF4 buffer, save <base>_f4.bin, analyse it
 *   drivekit f4scan --file dump.bin     analyse a saved dump offline (no drive needed)
 *   drivekit f4scan --file a.bin --file2 b.bin   also compare two dumps block by block
 *
 * Only READ BUFFER (descriptor + data) is sent; nothing is written.  Note that the
 * unlock sequence itself reads 0xF4 at offset 0x8394B4, so a full sweep passes over that
 * offset; the read has no effect beyond returning data on drives where 0xF4 is readable.
 * A refused range is recorded and skipped (zero-filled in the saved file, listed in the
 * report); 16 refusals in a row stop the sweep.
 *
 * The analysis does not claim to know what the data is.  It reports facts:
 *   - a map of the buffer (one character per 64 KiB: erased / zero / text / random-looking /
 *     structured / unreadable),
 *   - identical (duplicated) 4 KiB blocks,
 *   - whether the data repeats with a fixed period (a keystream that repeats shows up as
 *     matching 32-bit words at a fixed lag; a lag of 0x10000 would match the firmware's
 *     64 KiB key table),
 *   - plaintext Pioneer headers ("ID : PIONEER") and whether the firmware cipher
 *     (ror32(ct ^ k, k & 31) with the key table that precedes the data) decrypts what follows,
 *   - printable strings (serial-shaped strings are masked unless --serial).
 *
 * Included by drivekit.c just after drivekit_diag.h.
 */
#ifndef DRIVEKIT_F4_H
#define DRIVEKIT_F4_H

/* defined later in drivekit.c */
static int  normal_fw_probe_layout(const UCHAR *data, DWORD size, DWORD *key_start, DWORD *ct_start);
static int  scan_normal_fw_uhd(const UCHAR *normal_data, DWORD normal_size);
static int  kf_decrypt_body(const UCHAR *key_bytes, const UCHAR *enc_bytes, UCHAR *plain_out);

#define F4_CHUNK   0x8000UL
#define F4_BLK     0x1000UL
#define F4_MAXSIZE 0x1000000UL    /* 16 MiB: 24-bit READ BUFFER offset */

static DWORD f4_load32(const UCHAR *p)
{
    return (DWORD)p[0] | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24);
}

/* one class character for a 4 KiB block */
static char f4_class(const UCHAR *b, DWORD n)
{
    DWORD i, ff = 0, zero = 0, text = 0, distinct = 0;
    DWORD seen[8];
    memset(seen, 0, sizeof(seen));
    for (i = 0; i < n; i++) {
        UCHAR c = b[i];
        if (c == 0xFF) ff++;
        if (c == 0x00) zero++;
        if ((c >= 0x20 && c < 0x7F) || c == '\r' || c == '\n' || c == '\t') text++;
        if (!(seen[c >> 5] & (1UL << (c & 31)))) { seen[c >> 5] |= (1UL << (c & 31)); distinct++; }
    }
    if (ff * 100 >= n * 99)   return 'F';
    if (zero * 100 >= n * 99) return '0';
    if (text * 100 >= n * 70) return 'T';
    if (distinct >= 245)      return 'R';
    return 'C';
}

static unsigned long f4_hash(const UCHAR *b, DWORD n)
{
    unsigned long h = 2166136261UL;
    DWORD i;
    for (i = 0; i < n; i++) { h ^= b[i]; h *= 16777619UL; }
    return h;
}

typedef struct { unsigned long h; DWORD blk; } F4_HB;

static int f4_cmp_hb(const void *a, const void *b)
{
    const F4_HB *x = (const F4_HB *)a, *y = (const F4_HB *)b;
    if (x->h != y->h) return x->h < y->h ? -1 : 1;
    return x->blk < y->blk ? -1 : (x->blk > y->blk);
}

/* mask a serial-shaped token (4 letters, 6 digits, 2 letters) inside a printable string */
static void f4_mask_serials(char *s)
{
    size_t len = strlen(s), i;
    char   t[13];
    if (g_report_serial) return;
    for (i = 0; i + 12 <= len; i++) {
        memcpy(t, s + i, 12);
        t[12] = 0;
        if (dg_serial_shaped(t)) {
            int k;
            for (k = 4; k < 12; k++) s[i + k] = 'x';
        }
    }
}

static void f4_analyse(const UCHAR *buf, DWORD n, const unsigned char *bad)
{
    DWORD  nblk = (n + F4_BLK - 1) / F4_BLK;
    DWORD  b, i, k;
    char  *cls;
    DWORD  counts[256];
    F4_HB *hb;
    DWORD  nh = 0;

    cls = (char *)malloc(nblk + 1);
    hb  = (F4_HB *)malloc(nblk * sizeof(F4_HB) + 1);
    if (!cls || !hb) { free(cls); free(hb); printf("out of memory\n"); return; }
    memset(counts, 0, sizeof(counts));

    for (b = 0; b < nblk; b++) {
        DWORD off = b * F4_BLK, len = (n - off < F4_BLK) ? n - off : F4_BLK;
        cls[b] = (bad && bad[b]) ? '?' : f4_class(buf + off, len);
        counts[(UCHAR)cls[b]]++;
        if (cls[b] != 'F' && cls[b] != '0' && cls[b] != '?' && len == F4_BLK) {
            hb[nh].h = f4_hash(buf + off, len);
            hb[nh].blk = b;
            nh++;
        }
    }
    cls[nblk] = 0;

    printf("\n--- Block classes (4 KiB blocks) ---\n");
    printf("  erased FF: %lu   zero: %lu   text: %lu   random-looking: %lu   structured: %lu   unreadable: %lu   (of %lu)\n",
           (unsigned long)counts['F'], (unsigned long)counts['0'], (unsigned long)counts['T'],
           (unsigned long)counts['R'], (unsigned long)counts['C'], (unsigned long)counts['?'],
           (unsigned long)nblk);

    printf("\n--- Map (1 character = 64 KiB; F erased, 0 zero, T text, R random-looking, C structured, m mixed, ? unreadable) ---\n");
    {
        DWORD nseg = (nblk + 15) / 16, s;
        for (s = 0; s < nseg; s++) {
            DWORD cnt[256], j, best = 0;
            char  bc = 'm';
            memset(cnt, 0, sizeof(cnt));
            for (j = 0; j < 16 && s * 16 + j < nblk; j++) cnt[(UCHAR)cls[s * 16 + j]]++;
            for (j = 0; j < 256; j++) if (cnt[j] > best) { best = cnt[j]; bc = (char)j; }
            if (best < 12) bc = 'm';
            if ((s % 64) == 0) printf("  %06lX  ", (unsigned long)(s * 0x10000UL));
            putchar(bc);
            if ((s % 64) == 63 || s + 1 == nseg) printf("\n");
        }
    }

    /* duplicate blocks */
    qsort(hb, nh, sizeof(F4_HB), f4_cmp_hb);
    {
        DWORD dup = 0, shown = 0;
        for (i = 1; i < nh; i++) {
            if (hb[i].h == hb[i - 1].h &&
                memcmp(buf + hb[i].blk * F4_BLK, buf + hb[i - 1].blk * F4_BLK, F4_BLK) == 0) {
                dup++;
            }
        }
        printf("\n--- Duplicated 4 KiB blocks (excluding erased/zero) ---\n");
        printf("  %lu of %lu non-trivial blocks are identical to another block\n",
               (unsigned long)dup, (unsigned long)nh);
        for (i = 1; i < nh && shown < 8; i++) {
            if (hb[i].h == hb[i - 1].h &&
                memcmp(buf + hb[i].blk * F4_BLK, buf + hb[i - 1].blk * F4_BLK, F4_BLK) == 0) {
                printf("    0x%06lX == 0x%06lX\n", (unsigned long)(hb[i - 1].blk * F4_BLK),
                       (unsigned long)(hb[i].blk * F4_BLK));
                shown++;
            }
        }
    }

    /* periodicity of 32-bit words */
    printf("\n--- Repeat period (matching 32-bit words at a fixed lag) ---\n");
    {
        DWORD  lag, nw = n / 4;
        double bestf[3] = { 0, 0, 0 };
        DWORD  bestl[3] = { 0, 0, 0 };
        int    q, z;
        for (lag = F4_BLK; lag <= 0x40000UL && lag < n; lag += F4_BLK) {
            unsigned long eq = 0, tot = 0;
            double f;
            for (i = 0; i + lag / 4 < nw; i++) {
                DWORD w = f4_load32(buf + i * 4);
                if (w != 0 && w != 0xFFFFFFFFUL) {
                    tot++;
                    if (w == f4_load32(buf + i * 4 + lag)) eq++;
                }
            }
            if (tot < 1000) continue;
            f = (double)eq / (double)tot;
            for (q = 0; q < 3; q++) {
                if (f > bestf[q]) {
                    for (z = 2; z > q; z--) { bestf[z] = bestf[z - 1]; bestl[z] = bestl[z - 1]; }
                    bestf[q] = f; bestl[q] = lag;
                    break;
                }
            }
        }
        if (bestl[0] == 0) {
            printf("  not enough non-trivial data to test\n");
        } else {
            for (q = 0; q < 3 && bestl[q]; q++)
                printf("  lag 0x%05lX: %.2f%% of the non-trivial words match\n",
                       (unsigned long)bestl[q], bestf[q] * 100.0);
            if (bestf[0] > 0.05)
                printf("  -> the data repeats with period 0x%lX: not independent random data%s\n",
                       (unsigned long)bestl[0],
                       bestl[0] == 0x10000UL ? " (0x10000 = the firmware's 64 KiB key table length)" : "");
            else
                printf("  -> no fixed repeat period found (what random-looking data should give)\n");
        }
    }

    /* firmware headers and cipher trials */
    printf("\n--- Pioneer firmware headers and cipher trials ---\n");
    {
        int found = 0, envs = 0;
        static const char hdr[] = "ID : PIONEER";
        for (i = 0; i + 12 <= n; i++) {
            if (buf[i] == 'I' && memcmp(buf + i, hdr, 12) == 0) {
                char line[97];
                int  l;
                found++;
                if (found > 8) continue;
                for (l = 0; l < 96 && i + l < n; l++)
                    line[l] = (char)((buf[i + l] >= 0x20 && buf[i + l] < 0x7F) ? buf[i + l] : ' ');
                line[l] = 0;
                while (l > 0 && line[l - 1] == ' ') line[--l] = 0;
                f4_mask_serials(line);
                printf("  plaintext header at 0x%06lX: %s\n", (unsigned long)i, line);
                if (i + 0x11200UL <= n) {
                    UCHAR *plain = (UCHAR *)malloc(0x10000);
                    if (plain) {
                        int has;
                        kf_decrypt_body(buf + i + 0x200, buf + i + 0x1200, plain);
                        has = 0;
                        for (k = 0; k + 7 < 0x10000 && k < 64; k++)
                            if (memcmp(plain + k, "PIONEER", 7) == 0) has = 1;
                        printf("    kernel-layout trial: first plaintext bytes %02X %02X %02X %02X %02X %02X %02X %02X  %s\n",
                               plain[0], plain[1], plain[2], plain[3], plain[4], plain[5], plain[6], plain[7],
                               has ? "(contains PIONEER: decrypts)" : "(no PIONEER marker)");
                        free(plain);
                    }
                }
            }
        }
        if (!found) printf("  no plaintext \"ID : PIONEER\" headers found\n");
        for (i = 0; i + 0x10204UL <= n; i += 0x200) {
            DWORD ks, cs;
            if (normal_fw_probe_layout(buf + i, n - i, &ks, &cs)) {
                envs++;
                if (envs <= 8)
                    printf("  Normal-firmware envelope decrypts at 0x%06lX (UHD signature: %s)\n",
                           (unsigned long)i, scan_normal_fw_uhd(buf + i, n - i) ? "yes" : "no");
            }
        }
        if (!envs) printf("  no Normal-firmware envelope found at 0x200-aligned offsets\n");
    }

    /* strings */
    printf("\n--- Printable strings (>= 8 chars, first 40) ---\n");
    {
        DWORD shown = 0, total = 0;
        i = 0;
        while (i < n) {
            DWORD s = i;
            while (i < n && buf[i] >= 0x20 && buf[i] < 0x7F) i++;
            if (i - s >= 8) {
                char t[61];
                DWORD l = i - s > 60 ? 60 : i - s;
                memcpy(t, buf + s, l);
                t[l] = 0;
                total++;
                if (shown < 40) {
                    f4_mask_serials(t);
                    printf("  0x%06lX  %s\n", (unsigned long)s, t);
                    shown++;
                }
            }
            i++;
        }
        printf("  %lu strings in total\n", (unsigned long)total);
    }
    free(cls);
    free(hb);
}

static void f4_diff(const UCHAR *a, DWORD na, const UCHAR *b, DWORD nb)
{
    DWORD n = na < nb ? na : nb, blk, nblk = (n + F4_BLK - 1) / F4_BLK;
    DWORD ndiff = 0, shown = 0, start = 0, run = 0, bytes = 0;
    int   in_run = 0;
    printf("\n--- Comparison with the second file ---\n");
    if (na != nb) printf("  sizes differ: 0x%lX vs 0x%lX, comparing the first 0x%lX bytes\n",
                         (unsigned long)na, (unsigned long)nb, (unsigned long)n);
    for (blk = 0; blk <= nblk; blk++) {
        int d = 0;
        DWORD off = blk * F4_BLK, len = 0, j, nd = 0;
        if (blk < nblk) {
            len = (n - off < F4_BLK) ? n - off : F4_BLK;
            for (j = 0; j < len; j++) if (a[off + j] != b[off + j]) nd++;
            d = (nd != 0);
        }
        if (d) {
            ndiff++;
            if (!in_run) { in_run = 1; start = off; run = 0; bytes = 0; }
            run++;
            bytes += nd;
        } else if (in_run) {
            if (shown < 40)
                printf("  0x%06lX .. 0x%06lX  %lu block(s), %lu byte(s) differ\n",
                       (unsigned long)start, (unsigned long)(start + run * F4_BLK - 1),
                       (unsigned long)run, (unsigned long)bytes);
            shown++;
            in_run = 0;
        }
    }
    if (shown > 40) printf("  ... %lu more ranges\n", (unsigned long)(shown - 40));
    printf("  %lu of %lu blocks differ\n", (unsigned long)ndiff, (unsigned long)nblk);
}

static UCHAR *f4_load_file(const char *path, DWORD *size)
{
    FILE  *f = fopen(path, "rb");
    long   sz;
    UCHAR *b;
    *size = 0;
    if (!f) { printf("  cannot open %s\n", path); return NULL; }
    fseek(f, 0, SEEK_END);
    sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || (unsigned long)sz > F4_MAXSIZE) {
        fclose(f);
        printf("  %s: size 0x%lX is outside 1..16 MiB\n", path, (unsigned long)sz);
        return NULL;
    }
    b = (UCHAR *)malloc((size_t)sz);
    if (!b || fread(b, 1, (size_t)sz, f) != (size_t)sz) {
        printf("  cannot read %s\n", path);
        free(b);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *size = (DWORD)sz;
    return b;
}

static int cmd_f4scan(void)
{
    UCHAR         *buf = NULL, *buf2 = NULL;
    unsigned char *bad = NULL;
    DWORD          n = 0, n2 = 0;
    int            live = (g_outFile[0] == 0);

    printf("=== F4SCAN - read-only survey of the 0xF4 buffer ===\n\n");

    if (!live) {
        printf("analysing %s\n", g_outFile);
        buf = f4_load_file(g_outFile, &n);
        if (!buf) return 1;
        if (g_outFile2[0]) {
            buf2 = f4_load_file(g_outFile2, &n2);
            if (!buf2) { free(buf); return 1; }
        }
    } else {
        DWORD cap = 0, off, nblk;
        UCHAR sense[SENSE_SIZE];
        int   fails = 0, aborted = 0, repeat_stop = 0, cap_from_drive = 0;
        DWORD got = 0, nbad = 0;
        char  name[300];

        if (rb_descriptor(0xF4, &cap) == 0 && cap > 0 && cap <= F4_MAXSIZE) {
            printf("0xF4 capacity reported by the drive: 0x%lX bytes (%lu KiB)\n",
                   (unsigned long)cap, (unsigned long)(cap / 1024));
            cap_from_drive = 1;
        } else {
            printf("0xF4 capacity not reported (or refused); trying 16 MiB, refused ranges will be skipped\n");
            cap = (DWORD)F4_MAXSIZE;
        }
        buf = (UCHAR *)calloc(1, cap);
        nblk = (cap + F4_BLK - 1) / F4_BLK;
        bad = (unsigned char *)calloc(1, nblk + 1);
        if (!buf || !bad) { free(buf); free(bad); printf("out of memory\n"); return 1; }
        n = cap;
        for (off = 0; off < cap; off += (DWORD)F4_CHUNK) {
            DWORD len = (cap - off < F4_CHUNK) ? cap - off : (DWORD)F4_CHUNK, j;
            memset(sense, 0, sizeof(sense));
            if (rb_data(0xF4, off, buf + off, len, sense) == 0) {
                fails = 0;
                got += len;
                if (off == 0 && len >= 4) {
                    static const DWORD probe_off[] = { 0x100, 0x1000, 0x8000, 0x8100, 0x10000, 0x100000, 0x800000, 0xFF0000 };
                    size_t pi;
                    UCHAR  pb[0x100];
                    /* the descriptor read may just have returned the first data bytes */
                    if (cap_from_drive && cap == (((DWORD)buf[1] << 16) | ((DWORD)buf[2] << 8) | buf[3]))
                        printf("\n  note: the reported capacity equals bytes 1..3 of the data (%02X %02X %02X):\n"
                               "        the drive probably answered the descriptor request with data, so the capacity is not reliable\n",
                               buf[1], buf[2], buf[3]);
                    printf("\n  offset test (0x100 bytes at several offsets, compared with the first 32 KiB window):\n");
                    for (pi = 0; pi < sizeof(probe_off) / sizeof(probe_off[0]); pi++) {
                        DWORD po = probe_off[pi];
                        const char *verdict;
                        if (len < 0x8000UL || po >= cap) continue;
                        memset(pb, 0, sizeof(pb));
                        if (rb_data(0xF4, po, pb, 0x100, sense) != 0) {
                            printf("    offset 0x%06lX: refused\n", (unsigned long)po);
                            continue;
                        }
                        if (memcmp(pb, buf, 0x100) == 0 && po != 0)
                            verdict = "same as offset 0: the offset is ignored, or the data wraps at the start";
                        else if ((po & 0x7FFF) + 0x100 <= 0x8000 && memcmp(pb, buf + (po & 0x7FFF), 0x100) == 0)
                            verdict = "equals the window at (offset mod 0x8000): addressed inside a repeating 32 KiB window";
                        else
                            verdict = "different data";
                        printf("    offset 0x%06lX: %s\n", (unsigned long)po, verdict);
                    }
                    /* the b0 enable trigger reads 0xF4 at offset 0x8394B4, length 0xA4: probe around it (reads only) */
                    printf("\n  trigger-region test (0xA4 bytes at offsets around 0x8394B4, compared with offset 0):\n");
                    {
                        static const long deltas[] = { -0x1000L, -0x100L, -0x10L, -1L, 0L, 1L, 0x10L, 0x100L, 0x1000L };
                        static const DWORD fixed[] = { 0x839000UL, 0x83A000UL, 0x830000UL, 0x840000UL };
                        size_t di, nd = sizeof(deltas) / sizeof(deltas[0]), nf = sizeof(fixed) / sizeof(fixed[0]);
                        for (di = 0; di < nd + nf; di++) {
                            DWORD po = (di < nd) ? (DWORD)(0x8394B4L + deltas[di]) : fixed[di - nd];
                            UCHAR tb[0xA4];
                            memset(tb, 0, sizeof(tb));
                            if (rb_data(0xF4, po, tb, 0xA4, sense) != 0)
                                printf("    offset 0x%06lX: refused (key=%02X ASC=%02X/%02X)\n", (unsigned long)po,
                                       (unsigned)(sense[2] & 0x0F), sense[12], sense[13]);
                            else
                                printf("    offset 0x%06lX: %s\n", (unsigned long)po,
                                       memcmp(tb, buf, 0xA4) == 0 ? "same as offset 0" : "DIFFERENT from offset 0");
                        }
                    }
                    /* does a longer single transfer return more distinct data? */
                    printf("\n  length test (one read of N bytes at offset 0; do later 32 KiB windows differ from the first?):\n");
                    {
                        static const DWORD lens[] = { 0x10000UL, 0x20000UL, 0x80000UL, 0x100000UL };
                        size_t li;
                        for (li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
                            UCHAR *tmp = (UCHAR *)malloc(lens[li]);
                            DWORD  w, nw = lens[li] / 0x8000UL, differ = 0;
                            if (!tmp) continue;
                            memset(tmp, 0, lens[li]);
                            if (rb_data(0xF4, 0, tmp, lens[li], sense) != 0) {
                                printf("    length 0x%06lX: refused (key=%02X ASC=%02X/%02X)\n", (unsigned long)lens[li],
                                       (unsigned)(sense[2] & 0x0F), sense[12], sense[13]);
                            } else {
                                for (w = 1; w < nw; w++)
                                    if (memcmp(tmp + w * 0x8000UL, tmp, 0x8000UL) != 0) differ++;
                                printf("    length 0x%06lX: answered, %lu of %lu later 32 KiB window(s) differ from the first\n",
                                       (unsigned long)lens[li], (unsigned long)differ, (unsigned long)(nw - 1));
                            }
                            free(tmp);
                        }
                    }
                    /* is there a read pointer? three small reads in a row at offset 0 */
                    {
                        UCHAR r1[0xA4], r2[0xA4], r3[0xA4];
                        if (rb_data(0xF4, 0, r1, 0xA4, sense) == 0 && rb_data(0xF4, 0, r2, 0xA4, sense) == 0
                            && rb_data(0xF4, 0, r3, 0xA4, sense) == 0)
                            printf("\n  three consecutive 0xA4-byte reads at offset 0: %s\n",
                                   (memcmp(r1, r2, 0xA4) == 0 && memcmp(r2, r3, 0xA4) == 0)
                                   ? "identical (no read pointer that advances per read)"
                                   : "DIFFERENT (the buffer advances between reads)");
                        else
                            printf("\n  small-read test: refused\n");
                    }
                    printf("\n");
                }
                if (off == 2 * F4_CHUNK && memcmp(buf + F4_CHUNK, buf, F4_CHUNK) == 0
                                        && memcmp(buf + 2 * F4_CHUNK, buf, F4_CHUNK) == 0) {
                    printf("\n  the first three 32 KiB reads are identical: the buffer shows one 32 KiB window that repeats.\n"
                           "  Stopping the sweep here; only the first 32 KiB is real data.\n");
                    n = (DWORD)F4_CHUNK;
                    repeat_stop = 1;
                    break;
                }
            } else {
                for (j = off / F4_BLK; j < (off + len + F4_BLK - 1) / F4_BLK && j < nblk; j++)
                    if (!bad[j]) { bad[j] = 1; nbad++; }
                if (++fails >= 16) { aborted = 1; break; }
            }
            if ((off & 0xFFFFFUL) == 0) { printf("\r  read up to 0x%06lX ...", (unsigned long)off); fflush(stdout); }
        }
        if (aborted) {
            DWORD j;
            printf("\n  16 refusals in a row: stopping at 0x%06lX (key=%02X ASC=%02X/%02X). Rest marked unreadable.\n",
                   (unsigned long)off, (unsigned)(sense[2] & 0x0F), sense[12], sense[13]);
            for (j = off / F4_BLK; j < nblk; j++) if (!bad[j]) { bad[j] = 1; nbad++; }
        }
        if (repeat_stop) got = (DWORD)F4_CHUNK;
        printf("\r  read 0x%lX of 0x%lX bytes, %lu unreadable 4 KiB block(s)\n",
               (unsigned long)got, (unsigned long)cap, (unsigned long)nbad);
        sprintf(name, "%s_f4.bin", g_report_out[0] ? g_report_out : "f4");
        if (got == 0) {
            printf("  nothing could be read: 0xF4 is not readable on this drive/firmware in its current state.\n");
            free(buf); free(bad);
            return 1;
        }
        dg_save(name, buf, repeat_stop ? (DWORD)F4_CHUNK : cap);
        printf("  (the dump may contain the drive's serial number: do not post it)\n");
    }

    f4_analyse(buf, n, bad);
    if (buf2) f4_diff(buf, n, buf2, n2);
    free(buf); free(buf2); free(bad);
    return 0;
}

#endif /* DRIVEKIT_F4_H */
