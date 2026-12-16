/*
 * tests/fake_sgio.c -- LD_PRELOAD stand-in for the kernel's SG_IO handler.
 *
 * Lets the real drivekit binary exercise its whole Linux path (device
 * enumeration, open, SG_IO struct construction, status/sense mapping) with no
 * hardware.  Point DK_DEVICES at any regular file, e.g.
 *
 *   touch /tmp/fakesr0
 *   DK_DEVICES=/tmp/fakesr0 LD_PRELOAD=./build/fake_sgio.so ./build/drivekit info D
 *
 * Behaviour:  INQUIRY (0x12) -> PIONEER BD-RW BDR-XD07U 1.06, GOOD
 *             anything else  -> CHECK CONDITION, ILLEGAL REQUEST / 20h
 * Every request is logged to stderr as: [fake] CDB=.. dir=.. len=.. timeout=..
 * FAKE_SGIO_MODE=timeout  -> report host_status=DID_TIME_OUT for every command
 * FAKE_SGIO_MODE=eperm    -> fail the ioctl with EPERM (kernel command filter, no root)
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdarg.h>
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <scsi/sg.h>
#include <sys/ioctl.h>

int ioctl(int fd, unsigned long req, ...)
{
    static int (*real)(int, unsigned long, ...);
    va_list ap;
    void *arg;
    va_start(ap, req); arg = va_arg(ap, void *); va_end(ap);

    if (req != SG_IO) {
        if (!real) real = dlsym(RTLD_NEXT, "ioctl");
        return real(fd, req, arg);
    }

    {
        struct sg_io_hdr *h = (struct sg_io_hdr *)arg;
        const unsigned char *c = h->cmdp;
        int i;
        const char *dir = h->dxfer_direction == SG_DXFER_FROM_DEV ? "IN"
                        : h->dxfer_direction == SG_DXFER_TO_DEV   ? "OUT" : "NONE";
        fprintf(stderr, "[fake] CDB=");
        for (i = 0; i < h->cmd_len; i++) fprintf(stderr, "%02X", c[i]);
        fprintf(stderr, " dir=%s len=%u timeout=%ums mx_sb=%u\n",
                dir, h->dxfer_len, h->timeout, h->mx_sb_len);

        h->resid = 0; h->sb_len_wr = 0; h->status = 0;
        h->host_status = 0; h->driver_status = 0;

        if (getenv("FAKE_SGIO_MODE") && !strcmp(getenv("FAKE_SGIO_MODE"), "eperm")) {
            errno = EPERM;
            return -1;
        }
        if (getenv("FAKE_SGIO_MODE") && !strcmp(getenv("FAKE_SGIO_MODE"), "timeout")) {
            h->host_status = 0x03;           /* DID_TIME_OUT */
            return 0;
        }
        {   /* FAKE_SGIO_DRIVE=s12u: act like a pre-cutoff BDR-S12U (SAT 8F01 / ID43) */
            const char *dv = getenv("FAKE_SGIO_DRIVE");
            int s12u = (dv && !strcmp(dv, "s12u"));

            if (c[0] == 0x12 && h->dxferp) {
                unsigned char *b = (unsigned char *)h->dxferp;
                memset(b, 0, h->dxfer_len);
                if (h->dxfer_len > 4)  { b[0] = 0x05; b[3] = 0x32; b[4] = 91; }
                if (h->dxfer_len >= 36) {
                    memcpy(b + 8,  "PIONEER ", 8);
                    memcpy(b + 16, s12u ? "BD-RW  BDR-S12U " : "BD-RW  BDR-XD07U", 16);
                    memcpy(b + 32, s12u ? "1.02" : "1.06", 4);
                }
                if (s12u && h->dxfer_len >= 0x2D)
                    memcpy(b + 0x25, "22/03/07", 8);
                return 0;
            }
            if (s12u && c[0] == 0x3C && c[2] == 0xF1 && h->dxferp) {
                unsigned char *b = (unsigned char *)h->dxferp;
                memset(b, 0, h->dxfer_len);
                if (h->dxfer_len >= 0x20) {
                    memcpy(b,        "SFDL123456WL", 12);
                    memcpy(b + 0x10, getenv("FAKE_SGIO_PLATFORM") ? getenv("FAKE_SGIO_PLATFORM") : "SAT 8F01ID43", 12);
                    memcpy(b + 0x18, getenv("FAKE_SGIO_PLATFORM") ? getenv("FAKE_SGIO_PLATFORM") + 8 : "ID43", 4);
                }
                return 0;
            }
            if (s12u && c[0] == 0x3C && (c[2] == 0xFC || c[2] == 0xA0) && h->dxferp
                && getenv("FAKE_SGIO_DIAG")) {
                unsigned char *b = (unsigned char *)h->dxferp;
                memset(b, 0, h->dxfer_len);
                if (c[2] == 0xFC && c[3] == 0 && c[4] == 0 && c[5] == 0 && h->dxfer_len >= 256) {
                    /* first 256 bytes of a real BDR (SAT 8D31) 0xFC log */
                    static const unsigned char fc[256] = {0x02,0x00,0x3B,0x55,0xAA,0x00,0x04,0x90,0x90,0xF5,0xD7,0x00,0x55,0xAA,0x00,0x04,0x91,0x90,0xD2,0xF1,0x06,0x00,0x00,0x00,0x00,0x01,0x29,0x55,0xAA,0x00,0x04,0x91,0x90,0xC0,0xB6,0x00,0x55,0xAA,0x00,0x04,0x92,0x90,0xD2,0xF1,0x06,0xFF,0x15,0x00,0x00,0x00,0x0A,0x55,0xAA,0x00,0x04,0x93,0x90,0xD2,0xF1,0x06,0xFF,0x06,0xFF,0xFF,0xFF,0xF8,0x55,0xAA,0x00,0x04,0x93,0x90,0xC0,0xB6,0x00,0x55,0xAA,0x00,0x04,0x93,0x90,0xF3,0xA8,0x02,0xFF,0x06,0x55,0xAA,0x00,0x04,0x95,0x90,0xF5,0xE4,0x06,0x05,0xF7,0x00,0x00,0x02,0xE7,0x55,0xAA,0x00,0x04,0x95,0x90,0xF6,0x01,0x00,0x55,0xAA,0x00,0x04,0x97,0x90,0xF6,0x0E,0x04,0xFF,0xFF,0xFF,0xFE,0x55,0xAA,0x00,0x04,0x98,0x90,0xEC,0x14,0x04,0x00,0x00,0x00,0x1F,0x55,0xAA,0x00,0x04,0x98,0x90,0xEC,0x23,0x04,0xFF,0xFF,0xFF,0xE1,0x55,0xAA,0x00,0x04,0x98,0x90,0xFB,0xC1,0x02,0x02,0x8F,0x55,0xAA,0x00,0x04,0x98,0x90,0xFB,0xD6,0x02,0x03,0xB6,0x55,0xAA,0x00,0x04,0x98,0x90,0xFB,0xDD,0x02,0x00,0x24,0x55,0xAA,0x00,0x04,0x98,0x90,0xFB,0xF0,0x02,0x00,0x2C,0x55,0xAA,0x00,0x04,0xFA,0x90,0xFB,0xB4,0x04,0x00,0x03,0x00,0x00,0x55,0xAA,0x00,0x04,0xFB,0x90,0xEB,0x84,0x08,0x00,0x2B,0x00,0x6F,0x00,0x4C,0x00,0x00,0x55,0xAA,0x00,0x04,0xFB,0x90,0xEB,0xA6,0x08,0xFF,0xD8,0xFF,0xAA,0xFF,0x92,0x00,0x00,0x55,0xAA,0x00,0x04,0xFB,0x90,0xEB,0xC8,0x08,0x00,0x13,0x00,0x13,0x00,0x16,0xFF};
                    memcpy(b, fc, 256);
                }
                if (c[2] == 0xFC && getenv("FAKE_SGIO_FCFILE")) {      /* replay a saved 0xFC dump */
                    FILE *ff = fopen(getenv("FAKE_SGIO_FCFILE"), "rb");
                    if (ff) { size_t rd = fread(b, 1, h->dxfer_len, ff); (void)rd; fclose(ff); }
                }
                if (c[2] == 0xA0 && h->dxfer_len >= 6) { b[0] = 0x12; b[1] = 0x34; b[4] = 0xAB; b[5] = 0xCD; }
                if (c[2] == 0xA0 && getenv("FAKE_SGIO_A0FILE")) {      /* replay a saved A0 dump */
                    FILE *af = fopen(getenv("FAKE_SGIO_A0FILE"), "rb");
                    if (af) { size_t rd = fread(b, 1, h->dxfer_len, af); (void)rd; fclose(af); }
                }
                return 0;
            }
            if (s12u && c[0] == 0x3C && getenv("FAKE_SGIO_DIAG") && h->dxferp
                && (c[2] == 0xD0 || c[2] == 0xE0 || c[2] == 0xE1 || c[2] == 0xE7 || c[2] == 0xA4)) {
                unsigned char *b = (unsigned char *)h->dxferp;
                unsigned i;
                for (i = 0; i < h->dxfer_len; i++) b[i] = (unsigned char)(c[2] ^ i);
                return 0;
            }
            if (s12u && c[0] == 0x3C && c[2] == 0xF4 && h->dxferp && getenv("FAKE_SGIO_F4")) {
                unsigned char *b = (unsigned char *)h->dxferp;
                unsigned long a = ((unsigned long)c[3] << 16) | ((unsigned long)c[4] << 8) | c[5];
                unsigned long i, ab;
                if (!strcmp(getenv("FAKE_SGIO_F4"), "wrap")) {      /* real-drive behaviour: 32 KiB window repeats */
                    if ((c[1] & 0x1F) == 0x03) {                    /* answers the descriptor with data */
                        memset(b, 0, h->dxfer_len);
                        if (h->dxfer_len >= 4) { b[0] = 0xFF; b[1] = 0xFF; b[2] = 0x02; b[3] = 0x02; }
                        return 0;
                    }
                    for (i = 0; i < h->dxfer_len; i++) {
                        unsigned long w = (a + i) & 0x7FFFUL;
                        b[i] = (unsigned char)((w * 131UL + (w >> 8) * 17UL) ^ (w >> 3));
                    }
                    if ((a & 0x7FFFUL) == 0 && h->dxfer_len >= 4) { b[0] = 0xFF; b[1] = 0xFF; b[2] = 0x02; b[3] = 0x02; }
                    return 0;
                }
                if ((c[1] & 0x1F) == 0x03) {                    /* buffer descriptor: 256 KiB */
                    memset(b, 0, h->dxfer_len);
                    if (h->dxfer_len >= 4) { b[1] = 0x04; b[2] = 0x00; b[3] = 0x00; }
                    return 0;
                }
                for (i = 0; i < h->dxfer_len; i++) {
                    ab = a + i;
                    if (ab < 0x10000UL) b[i] = 0xFF;                               /* erased */
                    else if (ab < 0x20000UL) {                                      /* text then zero */
                        static const char t[] = "ID : PIONEER BD-RW  BDR-TEST  serial SFDL123456WL end";
                        unsigned long o = ab - 0x10000UL;
                        b[i] = (o < sizeof(t) - 1) ? (unsigned char)t[o] : 0;
                    } else {                                                        /* random, period 64 KiB */
                        unsigned long x = ((ab & 0xFFFFUL) * 2654435761UL) >> 7;
                        b[i] = (unsigned char)(x ^ (x >> 8) ^ (x >> 16));
                    }
                }
                return 0;
            }
            if (s12u && c[0] == 0x3B) {          /* WRITE BUFFER (0xB0 enable): accept */
                return 0;
            }
            if (s12u && c[0] == 0x3C && c[2] == 0xB0 && h->dxferp) {
                /* live Normal image at 0x410000; FAKE_SGIO_UHD=1 embeds the UHD signature */
                static const unsigned char sig[24] = {
                    0x5E,0x40,0x83,0xB8,0x7A,0x00,0x41,0x00,0x03,0x89,0x01,0x00,
                    0x6F,0xE0,0x00,0xC4,0x01,0x00,0x69,0xE3,0x5E,0x40,0x87,0xD0 };
                unsigned char *b = (unsigned char *)h->dxferp;
                unsigned long a = ((unsigned long)c[3] << 16) | ((unsigned long)c[4] << 8) | c[5];
                unsigned long i, ab;
                memset(b, 0, h->dxfer_len);
                for (i = 0; i < h->dxfer_len; i++) {
                    ab = a + i;
                    if (ab >= 0x410000UL && ab < 0x410000UL + 16)
                        b[i] = (unsigned char)"PIONEER BDR-212T"[ab - 0x410000UL];
                    if (getenv("FAKE_SGIO_UHD") && ab >= 0x500000UL && ab < 0x500000UL + 24)
                        b[i] = sig[ab - 0x500000UL];
                }
                return 0;
            }
            if (s12u && c[0] == 0x46 && h->dxferp && h->dxfer_len >= 0x1C) {
                unsigned char *b = (unsigned char *)h->dxferp;
                memset(b, 0, h->dxfer_len);
                b[8] = 0x01; b[9] = 0x0D; b[0x0C] = 27;
                return 0;
            }
        }
        /* CHECK CONDITION, fixed-format sense: ILLEGAL REQUEST, ASC 20h */
        h->status = 0x02;
        h->driver_status = 0x08;             /* DRIVER_SENSE */
        if (h->sbp && h->mx_sb_len >= 18) {
            memset(h->sbp, 0, 18);
            h->sbp[0] = 0x70; h->sbp[2] = 0x05; h->sbp[7] = 10;
            h->sbp[12] = 0x20; h->sbp[13] = 0x00;
            h->sb_len_wr = 18;
        }
        return 0;
    }
}
