/* drivekit_report.h - "report" command.
 *
 * Paste-ready summary of the connected drive for forum posts and the
 * compatibility table.  The basic report sends only INQUIRY, GET CONFIGURATION
 * and READ BUFFER 0xF1 (the same reads "info" does).
 *
 * UHD line: for platforms with a key-table row (or with --uhd) it also reads
 * the live Normal firmware through the same 0xB0 route b0scankey/b0dumpfw use
 * (enable via WRITE BUFFER 0x41, then READ BUFFER 0xB0) and looks for the UHD
 * capability signature.  Nothing is written to flash and the kernel-mode
 * commands are never used.  --no-uhd skips this step.
 *
 * Included by drivekit.c just before main(); uses its static helpers.
 */
#ifndef DRIVEKIT_REPORT_H
#define DRIVEKIT_REPORT_H

#include <stdarg.h>

static int  g_report_serial = 0;     /* --serial: include the full serial number */
static char g_report_out[260];       /* --out <file>: also save the report */
static int  g_report_uhd = 0;         /* 0 = auto (known platforms only), 1 = --uhd, -1 = --no-uhd */

typedef struct {
    char   buf[8192];
    size_t len;
} DK_REPORT;

static void rp_add(DK_REPORT *r, const char *fmt, ...)
{
    va_list ap;
    int     n;

    if (r->len >= sizeof(r->buf) - 1)
        return;
    va_start(ap, fmt);
    n = vsnprintf(r->buf + r->len, sizeof(r->buf) - r->len, fmt, ap);
    va_end(ap);
    if (n > 0) {
        r->len += (size_t)n;
        if (r->len > sizeof(r->buf) - 1)
            r->len = sizeof(r->buf) - 1;
    }
}

/* Trim trailing spaces in place. */
static void rp_trim(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && s[n - 1] == ' ')
        s[--n] = '\0';
}

/* ---- Live UHD capability scan --------------------------------------------
 * UHD-capable firmware carries a fixed 24-byte signature (RP_UHD_SIG) in the
 * Normal firmware body.  The live Normal image is readable through READ BUFFER
 * 0xB0 (live address 0x410000, 0x1C9E00 bytes) using the same enable sequence
 * as b0scankey/b0dumpfw; the image is already decrypted, so it is scanned as is.
 */
/* Same 24-byte signature as KF_UHD_SIG in drivekit.c (defined later in that file). */
static const UCHAR RP_UHD_SIG[24] = {
    0x5E, 0x40, 0x83, 0xB8, 0x7A, 0x00, 0x41, 0x00,
    0x03, 0x89, 0x01, 0x00, 0x6F, 0xE0, 0x00, 0xC4,
    0x01, 0x00, 0x69, 0xE3, 0x5E, 0x40, 0x87, 0xD0
};

#define RP_B0_CHUNK     0x8000UL
#define RP_NORMAL_ADDR  0x410000UL
#define RP_NORMAL_SIZE  0x1C9E00UL
#define RP_B0_STREAM    0x100000UL   /* start of the sequential 0xB0 stream */

static int rp_b0_read(DWORD addr, UCHAR *buf, DWORD len)
{
    UCHAR cdb[10];
    UCHAR sense[SENSE_SIZE];
    int   st = 0;

    memset(sense, 0, sizeof(sense));
    cdb[0] = 0x3C; cdb[1] = 0x02; cdb[2] = 0xB0;
    cdb[3] = (UCHAR)(addr >> 16);
    cdb[4] = (UCHAR)(addr >> 8);
    cdb[5] = (UCHAR)(addr);
    cdb[6] = 0;
    cdb[7] = (UCHAR)(len >> 8);
    cdb[8] = (UCHAR)(len);
    cdb[9] = 0;
    send_scsi(g_hDrive, cdb, 10, buf, len, SCSI_IOCTL_DATA_IN, sense, &st);
    return st;
}

/* Same enable sequence cmd_b0scankey uses.  Returns 1 when 0xB0 became readable. */
static int rp_b0_enable(int pre_cutoff)
{
    UCHAR sense[SENSE_SIZE];
    UCHAR payload[1] = { 0 };
    UCHAR cdb[12];
    UCHAR masks[4];
    UCHAR f4buf[0xA4];
    UCHAR f4cdb[10] = { 0x3C, 0x02, 0xF4, 0x83, 0x94, 0xB4, 0, 0, 0xA4, 0 };
    int   st = 0, m;

    masks[0] = 0x5A; masks[1] = 0x58; masks[2] = 0x50; masks[3] = 0x40;
    for (m = 0; m < 4; m++) {
        UCHAR esbuf[8];
        UCHAR escdb[10];
        int   esst = 0;
        memset(esbuf, 0, sizeof(esbuf));
        memset(sense, 0, sizeof(sense));
        memset(escdb, 0, sizeof(escdb));
        escdb[0] = 0x4A; escdb[1] = 0x01; escdb[4] = masks[m]; escdb[8] = 0x08;
        send_scsi(g_hDrive, escdb, 10, esbuf, 8, SCSI_IOCTL_DATA_IN, sense, &esst);
    }

    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x3B; cdb[1] = 0x02; cdb[2] = 0x41;
    cdb[3] = (UCHAR)(pre_cutoff ? 0x00 : 0xA5);
    cdb[4] = 0xAA; cdb[5] = 0xAA;
    memset(sense, 0, sizeof(sense));
    send_scsi(g_hDrive, cdb, 12, payload, 0, SCSI_IOCTL_DATA_OUT, sense, &st);
    if (st != 0)
        return 0;

    memset(f4buf, 0, sizeof(f4buf));
    memset(sense, 0, sizeof(sense));
    st = 0;
    send_scsi(g_hDrive, f4cdb, 10, f4buf, 0xA4, SCSI_IOCTL_DATA_IN, sense, &st);
    return 1;
}

/* Returns 1 = UHD signature found (offset in *at), 0 = not found,
 * -1 = live firmware could not be read.  *how describes the read path. */
static int rp_scan_uhd(int pre_cutoff, DWORD *at, const char **how, char *internal16)
{
    UCHAR *img;
    UCHAR *tmp;
    DWORD  off, a, n;
    int    ok, result = -1;

    *at = 0;
    *how = "";
    internal16[0] = 0;
    img = (UCHAR *)malloc(RP_NORMAL_SIZE);
    tmp = (UCHAR *)malloc(RP_B0_CHUNK);
    if (!img || !tmp) {
        free(img);
        free(tmp);
        return -1;
    }
    memset(img, 0, RP_NORMAL_SIZE);

    if (!rp_b0_enable(pre_cutoff)) {
        free(img);
        free(tmp);
        *how = "0xB0 not accessible";
        return -1;
    }

    /* 1) direct reads at the live Normal address */
    ok = 1;
    *how = "direct read";
    for (off = 0; off < RP_NORMAL_SIZE; off += (DWORD)RP_B0_CHUNK) {
        if (rp_b0_read((DWORD)RP_NORMAL_ADDR + off, tmp, (DWORD)RP_B0_CHUNK) != 0) {
            ok = 0;
            break;
        }
        n = (DWORD)RP_NORMAL_SIZE - off;
        if (n > RP_B0_CHUNK) n = (DWORD)RP_B0_CHUNK;
        memcpy(img + off, tmp, n);
        if (off == 0 && memcmp(img, "PIONEER", 7) != 0) {
            ok = 0;
            break;
        }
    }

    /* 2) fall back to the sequential stream from the start of 0xB0 */
    if (!ok) {
        ok = 1;
        *how = "sequential stream";
        memset(img, 0, RP_NORMAL_SIZE);
        for (a = (DWORD)RP_B0_STREAM; a < (DWORD)(RP_NORMAL_ADDR + RP_NORMAL_SIZE);
             a += (DWORD)RP_B0_CHUNK) {
            if (rp_b0_read(a, tmp, (DWORD)RP_B0_CHUNK) != 0) {
                ok = 0;
                break;
            }
            if (a >= (DWORD)RP_NORMAL_ADDR) {
                n = (DWORD)(RP_NORMAL_ADDR + RP_NORMAL_SIZE) - a;
                if (n > RP_B0_CHUNK) n = (DWORD)RP_B0_CHUNK;
                memcpy(img + (a - (DWORD)RP_NORMAL_ADDR), tmp, n);
            }
        }
        if (ok && memcmp(img, "PIONEER", 7) != 0)
            ok = 0;
    }

    if (ok) {
        int q;
        /* first 16 bytes of the live Normal body = the drive's internal model identifier
           (the same source b0scankey uses: Normal +0x000000) */
        for (q = 0; q < 16; q++)
            internal16[q] = (char)((img[q] >= 0x20 && img[q] <= 0x7E) ? img[q] : '.');
        internal16[16] = 0;
        result = 0;
        for (off = 0; off + 24 <= (DWORD)RP_NORMAL_SIZE; off++) {
            if (img[off] == RP_UHD_SIG[0] && memcmp(img + off, RP_UHD_SIG, 24) == 0) {
                *at = off;
                result = 1;
                break;
            }
        }
    } else {
        *how = "live firmware not readable";
    }

    free(img);
    free(tmp);
    return result;
}

static int cmd_report(void)
{
    DK_REPORT *r;
    UCHAR  inq[96];
    UCHAR  rb[64];
    UCHAR  gc[0x20];
    UCHAR  sense[SENSE_SIZE];
    UCHAR  icdb[6]   = { 0x12, 0, 0, 0, 96, 0 };
    UCHAR  rbcdb[10] = { 0x3C, 0x02, 0xF1, 0, 0, 0, 0, 0, 0x30, 0 };
    UCHAR  gccdb[10] = { 0x46, 0x00, 0x01, 0x0C, 0, 0, 0, 0, 0x1C, 0 };
    char   vendor[9], product[17], rev[5], fwdate[10];
    char   serial[16], platform[16], kernel[8], internal_id[17];
    char   serial_shown[16];
    char   month[16], year[32], country[48];
    char   era[128], keysrc[128];
    char   aacs[16];
    int    st, j, have_f1 = 0, have_aacs = 0;
    WORD   did = 0;
    DWORD  key = 0;
    int    key_row = 0;
    int    uhd_state = -2;      /* -2 skipped, -1 unreadable, 0 no, 1 yes */
    DWORD  uhd_at = 0;
    const char *uhd_how = "";
    char   uhd_text[160];
    char   live_internal[17];
    char   phys_model[17];

    memset(inq, 0, sizeof(inq));
    live_internal[0] = 0;
    phys_model[0] = 0;
    memset(rb, 0, sizeof(rb));
    memset(gc, 0, sizeof(gc));
    memset(vendor, 0, sizeof(vendor));
    memset(product, 0, sizeof(product));
    memset(rev, 0, sizeof(rev));
    memset(fwdate, 0, sizeof(fwdate));
    memset(serial, 0, sizeof(serial));
    memset(serial_shown, 0, sizeof(serial_shown));
    memset(platform, 0, sizeof(platform));
    memset(kernel, 0, sizeof(kernel));
    memset(internal_id, 0, sizeof(internal_id));
    memset(month, 0, sizeof(month));
    memset(year, 0, sizeof(year));
    memset(country, 0, sizeof(country));
    memset(aacs, 0, sizeof(aacs));

    /* ---- INQUIRY ---- */
    st = 0;
    if (send_scsi(g_hDrive, icdb, 6, inq, 96, SCSI_IOCTL_DATA_IN, sense, &st) != 0
        || st != 0) {
        printf("report: INQUIRY failed - cannot read this drive.\n");
        return 1;
    }
    memcpy(vendor,  &inq[8],  8);
    memcpy(product, &inq[16], 16);
    memcpy(rev,     &inq[32], 4);
    rp_trim(vendor);
    rp_trim(product);
    rp_trim(rev);
    for (j = 0; j < 8 && inq[0x25 + j] >= 0x20 && inq[0x25 + j] <= 0x7E; j++)
        fwdate[j] = (char)inq[0x25 + j];
    rp_trim(fwdate);
    {
        const char *lw = product;
        const char *sp;
        for (sp = product; *sp; sp++)
            if (*sp == ' ') lw = sp + 1;
        strncpy(phys_model, lw, sizeof(phys_model) - 1);
        phys_model[sizeof(phys_model) - 1] = 0;
    }

    /* ---- GET CONFIGURATION feature 0x010D: AACS version ---- */
    st = 0;
    if (send_scsi(g_hDrive, gccdb, 10, gc, 0x1C, SCSI_IOCTL_DATA_IN, sense, &st) == 0
        && st == 0 && gc[8] == 0x01 && gc[9] == 0x0D) {
        sprintf(aacs, "%u", (unsigned)gc[0x0C]);
        have_aacs = 1;
    }

    /* ---- READ BUFFER 0xF1: serial / platform / kernel ID ---- */
    st = 0;
    if (send_scsi(g_hDrive, rbcdb, 10, rb, 0x30, SCSI_IOCTL_DATA_IN, sense, &st) == 0
        && st == 0) {
        for (j = 0; j < 12 && rb[j] >= 0x20 && rb[j] < 0x7F; j++)
            serial[j] = (char)rb[j];
        for (j = 0; j < 12 && rb[0x10 + j] >= 0x20 && rb[0x10 + j] < 0x7F; j++)
            platform[j] = (char)rb[0x10 + j];
        for (j = 0; j < 4 && rb[0x18 + j] >= 0x20 && rb[0x18 + j] < 0x7F; j++)
            kernel[j] = (char)rb[0x18 + j];
        have_f1 = (serial[0] || platform[0] || kernel[0]);
    }

    /* Platform ID, e.g. "SAT 8F01ID43" -> 0x8F01 (first decimal digit onward). */
    {
        const char *p = platform;
        while (*p && (*p < '0' || *p > '9'))
            p++;
        if (*p)
            did = (WORD)strtol(p, NULL, 16);
    }

    /* Fallback internal model identifier from the platform table (used only when the live
       Normal read is not done). */
    if (did) {
        int mi;
        for (mi = 0; g_mdl_map[mi].did; mi++) {
            if (g_mdl_map[mi].did == did) {
                strncpy(internal_id, g_mdl_map[mi].str, 16);
                internal_id[16] = '\0';
                rp_trim(internal_id);
                break;
            }
        }
    }

    /* Key: exact (platform, kernel ID) row if there is one. */
    if (did) {
        size_t ki;
        for (ki = 0; ki < sizeof(pioneer_keys) / sizeof(pioneer_keys[0]); ki++) {
            if (pioneer_keys[ki].platform_id == did &&
                pioneer_keys[ki].kernel_id != NULL && kernel[0] &&
                strncmp(pioneer_keys[ki].kernel_id, kernel, 4) == 0) {
                key = pioneer_keys[ki].key;
                key_row = 1;
                break;
            }
        }
        if (!key_row)
            key = pioneer_key(did, 0);
    }
    if (key_row)
        snprintf(keysrc, sizeof(keysrc), "key table, platform %04X / kernel %s", (unsigned)did, kernel);
    else if (did)
        snprintf(keysrc, sizeof(keysrc), "NO table row for %04X / %s - platform default only",
                (unsigned)did, kernel[0] ? kernel : "?");
    else
        strcpy(keysrc, "unknown platform");

    /* Era from the firmware date (same 22/12/01 cutoff flash uses). */
    if (fwdate[0] && fwdate[2] == '/')
        snprintf(era, sizeof(era), "%s (by FW date %s, cutoff 22/12/01)",
                strcmp(fwdate, "22/12/01") < 0 ? "PRE-CUTOFF" : "POST-CUTOFF", fwdate);
    else
        strcpy(era, "unknown (no FW date)");

    /* UHD capability: scan the live Normal firmware (read-only 0xB0 access, the same
       route b0scankey uses).  Automatic only for platforms with a key-table row;
       --uhd forces it, --no-uhd skips it. */
    strcpy(uhd_text, "not scanned");
    if (g_report_uhd != -1 && (key_row || g_report_uhd == 1)) {
        int pre = !(fwdate[0] && fwdate[2] == '/' && strcmp(fwdate, "22/12/01") >= 0);
        printf("Scanning live firmware for the UHD signature (0xB0, read-only)...\n");
        fflush(stdout);
        uhd_state = rp_scan_uhd(pre, &uhd_at, &uhd_how, live_internal);
    } else if (g_report_uhd != -1) {
        strcpy(uhd_text, "not scanned (platform not in the key table; use --uhd to force)");
    } else {
        strcpy(uhd_text, "not scanned (--no-uhd)");
    }
    if (uhd_state == 1)
        snprintf(uhd_text, sizeof(uhd_text), "YES - UHD capability signature found in the live Normal firmware (offset 0x%06X, %s)",
                (unsigned)uhd_at, uhd_how);
    else if (uhd_state == 0)
        snprintf(uhd_text, sizeof(uhd_text), "NO - signature not found in the live Normal firmware (%s)", uhd_how);
    else if (uhd_state == -1)
        snprintf(uhd_text, sizeof(uhd_text), "unknown - could not read the live firmware (%s)", uhd_how);

    /* Serial: masked unless --serial, to keep posts free of the drive's serial. */
    if (serial[0]) {
        pioneer_serial_decode(serial, month, year, country);
        if (!g_report_serial) {
            /* the "(seq:NNNN)" part is taken from the serial number */
            char *sq = strstr(year, " (seq");
            if (sq) *sq = '\0';
        }
        sprintf(serial_shown, "%.12s", serial);
        if (!g_report_serial) {
            size_t sn = strlen(serial_shown), si;
            for (si = 4; si < sn; si++)
                serial_shown[si] = '*';
        }
    }

    /* ---- Build the report ---- */
    r = (DK_REPORT *)malloc(sizeof(DK_REPORT));
    if (!r) {
        printf("report: out of memory.\n");
        return 1;
    }
    r->len = 0;
    r->buf[0] = '\0';

    rp_add(r, "=== DRIVEKIT REPORT ===\n");
#ifdef _WIN32
    rp_add(r, "DriveKit  : v2.0 (Windows)\n");
#else
    rp_add(r, "DriveKit  : v2.0 (Linux)\n");
#endif
    rp_add(r, "\n--- Drive ---\n");
    rp_add(r, "Vendor    : %s\n", vendor);
    rp_add(r, "Model     : %s\n", product);
    rp_add(r, "Firmware  : %s\n", rev);
    rp_add(r, "FW date   : %s\n", fwdate[0] ? fwdate : "(not reported)");
    if (have_aacs)
        rp_add(r, "AACS ver  : %s\n", aacs);
    if (have_f1) {
        if (serial[0]) {
            rp_add(r, "Serial    : %s%s\n", serial_shown,
                   g_report_serial ? "" : "  (masked; use --serial to show)");
            if (month[0] || year[0])
                rp_add(r, "Mfg date  : %s %s\n", month, year);
            if (country[0])
                rp_add(r, "Country   : %s\n", country);
        }
        rp_add(r, "Platform  : %s\n", platform[0] ? platform : "(not reported)");
        rp_add(r, "Kernel ID : %s\n", kernel[0] ? kernel : "(not reported)");
    } else {
        rp_add(r, "READ BUFFER 0xF1: not available (platform and kernel ID unknown)\n");
    }
    if (phys_model[0])
        rp_add(r, "Physical drive: %s\n", phys_model);
    if (live_internal[0]) {
        rp_trim(live_internal);
        rp_add(r, "Internal model identifier: %s   (read live from Normal +0x0)\n", live_internal);
    } else if (internal_id[0]) {
        rp_add(r, "Internal model identifier: %s   (platform table; live read not done)\n", internal_id);
    }

    rp_add(r, "\n--- DriveKit view ---\n");
    rp_add(r, "Era       : %s\n", era);
    if (did)
        rp_add(r, "Unlock key: 0x%08X   (%s)\n", (unsigned)key, keysrc);
    else
        rp_add(r, "Unlock key: unknown   (%s)\n", keysrc);
    rp_add(r, "UHD (fw)  : %s\n", uhd_text);

    rp_add(r, "\n--- Table row (model | platform | kernel | FW | FW date | era | key | UHD fw) ---\n");
    {
        char keytxt[32];
        if (!did)
            strcpy(keytxt, "?");
        else
            sprintf(keytxt, "%s0x%08X", key_row ? "" : "default ", (unsigned)key);
        rp_add(r, "%s | %s | %s | %s | %s | %s | %s | %s\n",
               product,
               platform[0] ? platform : "?",
               kernel[0] ? kernel : "?",
               rev,
               fwdate[0] ? fwdate : "?",
               strncmp(era, "PRE", 3) == 0 ? "PRE" : (strncmp(era, "POST", 4) == 0 ? "POST" : "?"),
               keytxt,
               uhd_state == 1 ? "UHD yes" : (uhd_state == 0 ? "UHD no" : "UHD ?"));
    }
    rp_add(r, "=== END OF REPORT ===\n");

    fputs(r->buf, stdout);

    /* --out <file> also saves the report. */
    if (g_report_out[0]) {
        FILE *f = fopen(g_report_out, "w");
        if (f) {
            fputs(r->buf, f);
            fclose(f);
            printf("\nSaved to %s\n", g_report_out);
        } else {
            printf("\nreport: could not write %s\n", g_report_out);
        }
    }

    free(r);
    return 0;
}

#endif /* DRIVEKIT_REPORT_H */
