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
        if (c[0] == 0x12 && h->dxferp) {
            unsigned char *b = (unsigned char *)h->dxferp;
            memset(b, 0, h->dxfer_len);
            if (h->dxfer_len > 4)  { b[0] = 0x05; b[3] = 0x32; b[4] = 91; }
            if (h->dxfer_len >= 36) {
                memcpy(b + 8,  "PIONEER ", 8);
                memcpy(b + 16, "BD-RW  BDR-XD07U", 16);
                memcpy(b + 32, "1.06", 4);
            }
            return 0;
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
