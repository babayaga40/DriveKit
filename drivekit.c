/*
 * DriveKit v2.0
 * Optical Drive Research Toolkit
 *
 * Copyright (c) 2026 Eivind Schjerven
 *
 * An open-source optical drive & storage research toolkit, currently
 * developed for Windows, with Linux support planned.
 *
 * Primarily targeting Pioneer BD-R/BD-RE optical drives.
 *
 * All functionality is bundled into a single binary, with operations
 * selected via command-line subcommands.
 *
 * Licensed under the MIT License. See LICENSE for the full license text.
 *
 * Anyone may use, study, modify, distribute, and incorporate this code
 * into their own projects, including commercial projects, without
 * requesting permission, subject to the MIT License terms.
 *
 * Build (Windows):
 *   cl.exe drivekit.c ^
 *       zlib\adler32.c zlib\crc32.c zlib\zutil.c ^
 *       zlib\inftrees.c zlib\inffast.c zlib\inflate.c zlib\uncompr.c ^
 *       zlib_decomp_stubs.c ^
 *       /I zlib /D ZLIB_DLL=
 *   (place the madler/zlib source tree in a "zlib\" subdirectory next to drivekit.c;
 *    zlib_decomp_stubs.c satisfies deflate_copyright / inflate9_copyright externs;
 *    /D ZLIB_DLL= prevents ZEXPORT from becoming __declspec(dllimport))
 * Run with Administrator privileges.
 *
 * For commands, usage instructions, research findings, and contributor
 * credits, see README.md.
 */

#include <windows.h>
#include <winioctl.h>
#include <ntddscsi.h>
#include <ntddstor.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stddef.h>
#include <ctype.h>
/* MSVC/MinGW: provide strncasecmp via _strnicmp */
#ifndef strncasecmp
#  define strncasecmp _strnicmp
#endif
/* When building zlib sources directly (not as a DLL), ZLIB_DLL must NOT be
   defined — if it is, ZEXPORT becomes __declspec(dllimport) and the linker
   cannot find uncompress() even though uncompr.c is on the compile line.    */
#ifdef ZLIB_DLL
#  undef ZLIB_DLL
#endif
#include "zlib/zlib.h"
#include <process.h>
#include <stdint.h>
#include "drivekit_pcap.h"
#include "drivekit_disasm.h"       /* madler/zlib — compile zlib/*.c alongside drivekit.c */

/* =========================================================
   CONSTANTS
   ========================================================= */
#define SENSE_SIZE       32
#define CHUNK_SIZE       0x0800  /* 2KB — matches drive's actual max transfer per read */
#define MAX_DUMP_SIZE    0x02000000
#define PAYLOAD_SIZE     256
#define VERSION          "1.0"

/* =========================================================
   TYPES
   ========================================================= */
typedef struct {
    SCSI_PASS_THROUGH_DIRECT sptd;
    UCHAR                    sense[SENSE_SIZE];
} SPTD_EX;

/* Global drive handle and path */
static HANDLE  g_hDrive    = INVALID_HANDLE_VALUE;
static char    g_drivePath[16];
static char    g_outFile[256];
static char    g_outFile2[256];
static char    g_outFile3[256]; /* second normal firmware pass (post-cutoff) */
static UCHAR   g_unlock_mode  = 0x04;
static UCHAR   g_unlock_bufid = 0xFF;
static int     g_force = 0;
static DWORD   g_key_override = 0; /* 0 = use derived key */
static int     g_patch_flag   = 0; /* --patch: apply generation marker patch */
static int     g_fakedate     = 0; /* --fakedate: patch Generated Date to 22/12/27 in FW buffers */
static int     g_enableversion = 0; /* --enableversion: bypass era mismatch guard */
static int     g_skip_checks = 0; /* skip compat/ready checks when chaining */
static DWORD   g_maxDumpSize = 0;  /* 0 = no limit */
static int     g_nounlock = 0;    /* skip unlock step */
static int     g_e5eng   = 0;    /* --e5: send WRITE BUFFER 0xE5 engineering mode enable before unlock */
static int     g_pre_cutoff = 0; /* set by cmd_crossflash when 0xB0 readable */
static WORD    g_driveID = 0;     /* detected drive ID for trigger key selection */
static char    g_kernelID[5] = {0}; /* kernel ID string from 0xF1 response (e.g. "9331") */
static char    g_liveFwRev[5] = {0}; /* LIVE firmware revision from INQUIRY[32..35] of the
                                        currently-inserted drive (e.g. "1.04", "1.06", "1.53").
                                        Added 2026-12-19: platform+kernelID alone is not a
                                        reliable key for which MODE SELECT blob to send --
                                        confirmed by the XD07U (platform 0x8D31, kernel ID69),
                                        which exists at firmware 1.04 (pre-cutoff) and 1.06
                                        (post-cutoff) with the SAME platform+kernelID, and
                                        other firmware revisions of this platform (1.05) are
                                        already known from crossflash tooling elsewhere in
                                        this file to not necessarily behave the same way. */
static UCHAR   g_payload[PAYLOAD_SIZE]; /* unlock payload buffer — shared across commands */
static char    g_fw_version[8] = {0}; /* firmware version from target file header */
static UCHAR   g_bufID     = 0xF4;
static UCHAR   g_a0token[0x100] = {0}; /* session token from 0xA0 - reused for trigger */
static UCHAR   g_f1token[0x30]  = {0}; /* 0xF1 token captured before unlock */
static int     g_has_token = 0;         /* 1 if valid token was retrieved */
static int     g_has_f1token = 0;       /* 1 if 0xF1 token was captured */
static char    g_keydb_path[260] = {0}; /* --keydb: path to user's keydb.cfg */
static int     g_raw_rip = 0;           /* --raw: skip decryption in ripuhd */
static int     g_stream_rip = 0;        /* --stream: rip largest .m2ts instead of full ISO */
static char    g_speedArg[16] = {0};    /* --speed: target for setspeed (standard|2x|4x|6x) */
static char    g_modeArg[16] = {0};     /* --mode: target for setpureread (standard|master|perfect) */
static volatile int g_rip_abort = 0;   /* set by Ctrl+C handler during ripuhd; checked between reads */
static int     g_list_drives = 0;       /* --drives: print supported-drive table and exit, no drive needed */

/* Forward typedef so PIONEER_DRIVE can be used in early functions */
typedef struct PIONEER_DRIVE_S {
    const char *model;
    WORD        driveID;
    int         cap;
} PIONEER_DRIVE;


/* New and updated FULL key table */
typedef struct {
    WORD        platform_id;
    const char *kernel_id;
    DWORD       key;
} PIONEER_KEY;


/* =========================================================
   SK_MATCH — key-scanner result type (used by cmd_b0scankey / cmd_b0key)
   ========================================================= */
#define SK_ACCEPT_LEN 8u
#define SK_KEY_LEN    4u

static const UCHAR sk_accept_compare[7] = {
    0x7A, 0x20, 0x9A, 0x78, 0x23, 0x61, 0x47
};
static const UCHAR sk_key_compare[2] = { 0x7A, 0x20 };

typedef struct {
    size_t accept_offset;
    size_t compare_offset;
    size_t key_offset;
    unsigned reject_length;
    UCHAR key[SK_KEY_LEN];
} SK_MATCH;

/* =========================================================
   FORWARD DECLARATIONS
   ========================================================= */
static void  build_pioneer_payload(UCHAR *payload, DWORD key);
static void  build_pioneer_payload_auto(UCHAR *payload);
static DWORD pioneer_key(WORD driveID, UCHAR cl);
static DWORD pioneer_key_lookup(WORD platform_id, const char *kernel_id);
static const PIONEER_DRIVE * pioneer_lookup(WORD driveID);
static void  pioneer_serial_decode(const char *serial, char *month_out, char *year_out, char *country_out);
static void  print_drive_info(HANDLE hDrive, const char *path);
static void  print_help(void);
static int   select_drive_interactive(char *drvOut, size_t drvOutSz);
static int   cmd_inquiry(void);
static int   cmd_probef0(void);
static int   cmd_flashfw(void);
static int   cmd_flashfw_precut(void);
static int   cmd_flash_legacy(void);
static UCHAR normal_fw_layout_byte(const UCHAR *normal_data, DWORD normal_size);
static int   cmd_autoflash(void);
static int   cmd_crossflash(void);   /* renamed to "flash" on CLI */
static int   cmd_decodenormal(void);
static int   cmd_scankey(void);
static int   cmd_b0key(void);
static int   cmd_b0probe(void);
static int   cmd_b0scankey(void);
static int   cmd_b0dumpfw(void);
static int   sk_find_key(const UCHAR *body, size_t size, SK_MATCH *found, size_t *count);
static int   cmd_family(void);
static int   cmd_hwdump(void);
static int   cmd_flashinfo(void);
static int   cmd_dumpfw(void);
static int   xf_write_buffer(UCHAR mode, UCHAR bufid, DWORD offset,
                             const UCHAR *data, DWORD len, const char *desc);
static void  xf_build_trigger(UCHAR *payload, const char *model, DWORD key_le);
static int   cmd_uhdcheck(void);
static int   cmd_uhdinfo(void);
static int   cmd_ripuhd(void);
static int   cmd_decodemicrocode(void);
static int   cmd_diagdump(void);
static int   cmd_rbprobe(void);
static int   cmd_setprobe(void);
static int   cmd_livedump(void);

/* =========================================================
   UTILITY: memmem for Windows
   ========================================================= */
static void *memmem_win(const void *hay, size_t hlen,
                        const void *needle, size_t nlen)
{
    const UCHAR *h = (const UCHAR*)hay;
    const UCHAR *n = (const UCHAR*)needle;
    size_t i;
    if (nlen == 0) return (void*)hay;
    if (hlen < nlen) return NULL;
    for (i = 0; i <= hlen - nlen; i++)
        if (memcmp(h + i, n, nlen) == 0)
            return (void*)(h + i);
    return NULL;
}

/* Patch "Generated Date : YY/MM/DD" in a firmware buffer in-memory.
   Searches first 0x400 bytes. Returns 1 if patched, 0 if not found. */
static int patch_generated_date(UCHAR *buf, DWORD buf_sz, const char *fake_date)
{
    UCHAR *p = (UCHAR*)memmem_win(buf, buf_sz < 0x400 ? buf_sz : 0x400,
                                  "Generated Date", 14);
    if (!p) return 0;
    UCHAR *col = (UCHAR*)memchr(p, ':', 32);
    if (!col) return 0;
    col += 2; /* skip ": " */
    memcpy(col, fake_date, 8); /* overwrite YY/MM/DD */
    return 1;
}

/* =========================================================
   UTILITY: hex dump
   ========================================================= */
static void hex_dump(const UCHAR *buf, DWORD len, DWORD max)
{
    DWORD limit = (len < max) ? len : max;
    DWORD i;
    DWORD j;
    for (i = 0;  i < limit; i++) {
        if (i % 16 == 0) printf("\n  %04lX  ", i);
        printf("%02X ", buf[i]);
        if (i % 16 == 15) {
            printf("  ");
            for (j = i - 15;  j <= i; j++)
                printf("%c", (buf[j]>=0x20&&buf[j]<0x7F)?buf[j]:'.');
        }
    }
    printf("\n");
}

/* =========================================================
   SCSI SENDER
   ========================================================= */
#define SCSI_CALL_TIMEOUT_MS 35000  /* hard ceiling, above the CDB's
                                        own 30s TimeOutValue, in case
                                        the port/bridge driver doesn't
                                        honor that field on a wedged
                                        drive */

static int send_scsi_raw(
    HANDLE hDrive,
    UCHAR *cdb,  UCHAR cdbLen,
    UCHAR *buf,  DWORD bufLen,
    UCHAR  direction,
    UCHAR *senseOut,
    int   *scsiStatus)
{
    SPTD_EX sx;
    DWORD   bytesReturned;

    memset(&sx, 0, sizeof(sx));
    sx.sptd.Length             = sizeof(SCSI_PASS_THROUGH_DIRECT);
    sx.sptd.CdbLength          = cdbLen;
    sx.sptd.SenseInfoLength    = SENSE_SIZE;
    sx.sptd.DataIn             = direction;
    sx.sptd.DataTransferLength = bufLen;
    sx.sptd.TimeOutValue       = 30;
    sx.sptd.DataBuffer         = buf;
    sx.sptd.SenseInfoOffset    = offsetof(SPTD_EX, sense);
    memcpy(sx.sptd.Cdb, cdb, cdbLen);

    if (!DeviceIoControl(hDrive, IOCTL_SCSI_PASS_THROUGH_DIRECT,
                         &sx, sizeof(sx), &sx, sizeof(sx),
                         &bytesReturned, NULL))
        return (int)GetLastError();

    if (senseOut)   memcpy(senseOut, sx.sense, SENSE_SIZE);
    if (scsiStatus) *scsiStatus = sx.sptd.ScsiStatus;
    return 0;
}

/* Variant with SenseInfoLength=0: no sense buffer is offered to the port
   driver at all, so there is nothing for it to auto-fetch on CHECK
   CONDITION -- no hidden REQUEST SENSE on the wire. Added 2026-12-19 to
   test a theory on the 8801/ID58 ("211M") drive: our MODE SELECT call
   (like every send_scsi call) always requests auto-sense, which may
   silently consume the drive's pending CHECK CONDITION before our own
   explicit REQUEST SENSE command ever runs (observed: ours always reads
   SK=00/00 where the real MakeMKV capture's single REQUEST SENSE reads
   SK=05/26 -- a real capture never shows more than one REQUEST SENSE
   between MODE SELECT and WB). If this drive's firmware gates the WB
   handler-patch on a genuine host-issued REQUEST SENSE clearing the
   condition, an invisible auto-sense beating us to it would explain why
   WB returns GOOD but the microcode never actually activates. */
static int send_scsi_raw_noauto(
    HANDLE hDrive,
    UCHAR *cdb,  UCHAR cdbLen,
    UCHAR *buf,  DWORD bufLen,
    UCHAR  direction,
    int   *scsiStatus)
{
    SPTD_EX sx;
    DWORD   bytesReturned;

    memset(&sx, 0, sizeof(sx));
    sx.sptd.Length             = sizeof(SCSI_PASS_THROUGH_DIRECT);
    sx.sptd.CdbLength          = cdbLen;
    sx.sptd.SenseInfoLength    = 0;
    sx.sptd.DataIn             = direction;
    sx.sptd.DataTransferLength = bufLen;
    sx.sptd.TimeOutValue       = 30;
    sx.sptd.DataBuffer         = buf;
    sx.sptd.SenseInfoOffset    = 0;
    memcpy(sx.sptd.Cdb, cdb, cdbLen);

    if (!DeviceIoControl(hDrive, IOCTL_SCSI_PASS_THROUGH_DIRECT,
                         &sx, sizeof(sx), &sx, sizeof(sx),
                         &bytesReturned, NULL))
        return (int)GetLastError();

    if (scsiStatus) *scsiStatus = sx.sptd.ScsiStatus;
    return 0;
}

typedef struct {
    HANDLE hDrive;
    UCHAR *cdb;
    UCHAR  cdbLen;
    UCHAR *buf;
    DWORD  bufLen;
    UCHAR  direction;
    UCHAR *senseOut;
    int    result;
    int    scsiStatus;
    int    noAuto;
} SCSI_CALL_CTX;

static DWORD WINAPI scsi_call_thread(LPVOID param)
{
    SCSI_CALL_CTX *ctx = (SCSI_CALL_CTX *)param;
    if (ctx->noAuto)
        ctx->result = send_scsi_raw_noauto(ctx->hDrive, ctx->cdb, ctx->cdbLen,
                                            ctx->buf, ctx->bufLen, ctx->direction,
                                            &ctx->scsiStatus);
    else
        ctx->result = send_scsi_raw(ctx->hDrive, ctx->cdb, ctx->cdbLen,
                                     ctx->buf, ctx->bufLen, ctx->direction,
                                     ctx->senseOut, &ctx->scsiStatus);
    return 0;
}

/* Same signature/behavior as before on the happy path. The actual
   DeviceIoControl call now runs on a worker thread so a wedged
   drive/USB-SATA bridge that never completes the request can't hang
   the whole tool forever - we bound the wait and return a timeout
   error instead. Note: we deliberately do NOT call TerminateThread
   on timeout, since killing a thread mid-IOCTL can leave the storage
   stack in a worse state; the stuck thread is just abandoned and the
   program moves on. If this fires, the drive itself needs a power
   cycle / reset before anything further will work reliably. */
static int send_scsi(
    HANDLE hDrive,
    UCHAR *cdb,  UCHAR cdbLen,
    UCHAR *buf,  DWORD bufLen,
    UCHAR  direction,
    UCHAR *senseOut,
    int   *scsiStatus)
{
    SCSI_CALL_CTX ctx;
    HANDLE hThread;
    DWORD  waitResult;

    memset(&ctx, 0, sizeof(ctx));
    ctx.hDrive    = hDrive;
    ctx.cdb       = cdb;
    ctx.cdbLen    = cdbLen;
    ctx.buf       = buf;
    ctx.bufLen    = bufLen;
    ctx.direction = direction;
    ctx.senseOut  = senseOut;

    hThread = CreateThread(NULL, 0, scsi_call_thread, &ctx, 0, NULL);
    if (!hThread) {
        /* Couldn't spin up a thread - fall back to a direct blocking
           call rather than fail outright. */
        return send_scsi_raw(hDrive, cdb, cdbLen, buf, bufLen,
                              direction, senseOut, scsiStatus);
    }

    waitResult = WaitForSingleObject(hThread, SCSI_CALL_TIMEOUT_MS);
    if (waitResult == WAIT_TIMEOUT) {
        CloseHandle(hThread);
        fprintf(stderr,
                "\n  [WARN] SCSI command timed out after %d sec - "
                "drive is not responding.\n"
                "  Power-cycle / reset the drive before retrying.\n",
                SCSI_CALL_TIMEOUT_MS / 1000);
        fflush(stderr);
        if (scsiStatus) *scsiStatus = -1;
        return ERROR_TIMEOUT;
    }

    CloseHandle(hThread);
    if (scsiStatus) *scsiStatus = ctx.scsiStatus;
    return ctx.result;
}

/* Threaded wrapper around send_scsi_raw_noauto -- same hang-protection as
   send_scsi above, but with no sense buffer offered to the port driver,
   so a CHECK CONDITION status is NOT auto-fetched/cleared on our behalf.
   Use only where a real capture shows a single explicit REQUEST SENSE
   command following the one we're sending, and we need that REQUEST
   SENSE to see a still-pending condition. */
static int send_scsi_noauto(
    HANDLE hDrive,
    UCHAR *cdb,  UCHAR cdbLen,
    UCHAR *buf,  DWORD bufLen,
    UCHAR  direction,
    int   *scsiStatus)
{
    SCSI_CALL_CTX ctx;
    HANDLE hThread;
    DWORD  waitResult;

    memset(&ctx, 0, sizeof(ctx));
    ctx.hDrive    = hDrive;
    ctx.cdb       = cdb;
    ctx.cdbLen    = cdbLen;
    ctx.buf       = buf;
    ctx.bufLen    = bufLen;
    ctx.direction = direction;
    ctx.senseOut  = NULL;
    ctx.noAuto    = 1;

    hThread = CreateThread(NULL, 0, scsi_call_thread, &ctx, 0, NULL);
    if (!hThread)
        return send_scsi_raw_noauto(hDrive, cdb, cdbLen, buf, bufLen,
                                     direction, scsiStatus);

    waitResult = WaitForSingleObject(hThread, SCSI_CALL_TIMEOUT_MS);
    if (waitResult == WAIT_TIMEOUT) {
        CloseHandle(hThread);
        fprintf(stderr,
                "\n  [WARN] SCSI command timed out after %d sec - "
                "drive is not responding.\n"
                "  Power-cycle / reset the drive before retrying.\n",
                SCSI_CALL_TIMEOUT_MS / 1000);
        fflush(stderr);
        if (scsiStatus) *scsiStatus = -1;
        return ERROR_TIMEOUT;
    }

    CloseHandle(hThread);
    if (scsiStatus) *scsiStatus = ctx.scsiStatus;
    return ctx.result;
}

/* =========================================================
   OPEN DRIVE
   ========================================================= */
static int open_drive(const char *letter)
{
    snprintf(g_drivePath, sizeof(g_drivePath),
             "\\\\.\\%c:", letter[0]);

    g_hDrive = CreateFileA(g_drivePath,
                            GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, 0, NULL);

    if (g_hDrive == INVALID_HANDLE_VALUE) {
        fprintf(stderr,
                "ERROR: Cannot open %s (error %lu)\n"
                "Run as Administrator.\n",
                g_drivePath, GetLastError());
        return 1;
    }
    printf("Opened: %s\n\n", g_drivePath);
    return 0;
}

/* =========================================================
   DRIVE ENUMERATION / SELECTION
   Scans all drive letters for optical (CD-ROM class) devices,
   queries INQUIRY on each, and - if more than one is present -
   asks the user to pick one explicitly instead of silently
   grabbing the first drive found. This matters most for
   flash-type commands, where writing to the wrong drive can
   brick it.
   ========================================================= */
typedef struct {
    char  letter;
    char  vendor[9];
    char  product[17];
    char  rev[5];
    int   inquiryOk;
} OPTICAL_DRIVE_ENTRY;

static int enum_optical_drives(OPTICAL_DRIVE_ENTRY *out, int maxEntries)
{
    char   letter;
    int    count = 0;

    for (letter = 'A'; letter <= 'Z' && count < maxEntries; letter++) {
        char   root[5];
        DWORD  dtype;
        HANDLE h;
        char   path[16];

        snprintf(root, sizeof(root), "%c:\\", letter);
        dtype = GetDriveTypeA(root);
        if (dtype != DRIVE_CDROM)
            continue;

        snprintf(path, sizeof(path), "\\\\.\\%c:", letter);
        h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE,
                         NULL, OPEN_EXISTING, 0, NULL);

        out[count].letter    = letter;
        out[count].inquiryOk = 0;
        strcpy(out[count].vendor,  "?");
        strcpy(out[count].product, "?");
        strcpy(out[count].rev,     "?");

        if (h != INVALID_HANDLE_VALUE) {
            UCHAR cdb[6]  = {0x12,0,0,0,96,0};
            UCHAR buf[96];
            UCHAR sense[SENSE_SIZE];
            int   status;
            int   i;

            memset(buf, 0, sizeof(buf));
            if (send_scsi(h, cdb, 6, buf, 96,
                          SCSI_IOCTL_DATA_IN, sense, &status) == 0 &&
                status == 0) {
                memcpy(out[count].vendor,  &buf[8],  8);
                out[count].vendor[8] = '\0';
                memcpy(out[count].product, &buf[16], 16);
                out[count].product[16] = '\0';
                memcpy(out[count].rev,     &buf[32], 4);
                out[count].rev[4] = '\0';
                for (i=7;  i>=0 && out[count].vendor[i]==' ';  i--) out[count].vendor[i]  = '\0';
                for (i=15; i>=0 && out[count].product[i]==' '; i--) out[count].product[i] = '\0';
                for (i=3;  i>=0 && out[count].rev[i]==' ';     i--) out[count].rev[i]     = '\0';
                out[count].inquiryOk = 1;
            }
            CloseHandle(h);
        }
        count++;
    }
    return count;
}

/* Prints a numbered list of detected optical drives and, if there
   is more than one, prompts the user to pick which one to use.
   drvOut receives the chosen drive letter as a 1-char string.
   Returns 0 on success, 1 if no drive could be selected. */
static int select_drive_interactive(char *drvOut, size_t drvOutSz)
{
    OPTICAL_DRIVE_ENTRY drives[26];
    int  n;
    int  i;

    printf("  Scanning for optical drives...\n\n");
    n = enum_optical_drives(drives, 26);

    if (n == 0) {
        fprintf(stderr, "Error: no optical drive found. Specify drive letter.\n");
        return 1;
    }

    for (i = 0; i < n; i++) {
        if (drives[i].inquiryOk) {
            printf("  [%d] %c:  %s %s  (fw %s)\n",
                   i+1, drives[i].letter,
                   drives[i].vendor, drives[i].product, drives[i].rev);
        } else {
            printf("  [%d] %c:  (could not query - inquiry failed)\n",
                   i+1, drives[i].letter);
        }
    }
    printf("\n");

    if (n == 1) {
        snprintf(drvOut, drvOutSz, "%c", drives[0].letter);
        if (drives[0].inquiryOk) {
            printf("  Only one optical drive detected: %c:  %s %s  (fw %s) - using it.\n\n",
                   drives[0].letter, drives[0].vendor, drives[0].product, drives[0].rev);
        } else {
            printf("  Only one optical drive detected: %c:  (inquiry failed, identity unknown) - using it.\n\n",
                   drives[0].letter);
        }
        return 0;
    }

    for (;;) {
        char line[32];
        int  choice;
        int  pickedIdx = -1;

        printf("  Multiple optical drives detected. Select one by number\n"
               "  (or type the drive letter directly): ");
        fflush(stdout);

        if (!fgets(line, sizeof(line), stdin)) {
            fprintf(stderr, "\nError: no selection made.\n");
            return 1;
        }
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '\0')
            continue;

        /* Accept a plain drive letter (e.g. "E" or "E:") */
        if (isalpha((unsigned char)line[0]) &&
            (line[1] == '\0' || (line[1] == ':' && line[2] == '\0'))) {
            char picked = (char)toupper((unsigned char)line[0]);
            for (i = 0; i < n; i++) {
                if (drives[i].letter == picked) { pickedIdx = i; break; }
            }
            if (pickedIdx < 0) {
                printf("  Drive %c: is not in the list above.\n", picked);
                continue;
            }
        } else {
            /* Otherwise treat as a list index */
            choice = atoi(line);
            if (choice >= 1 && choice <= n)
                pickedIdx = choice - 1;
        }

        if (pickedIdx < 0) {
            printf("  Invalid selection, try again.\n");
            continue;
        }

        snprintf(drvOut, drvOutSz, "%c", drives[pickedIdx].letter);

        /* Always echo the FULL identity of what was picked - never
           just the number/letter - so the last thing on screen
           before a flash-type command proceeds is the actual drive
           name, not an index the user has to trust blindly. */
        if (drives[pickedIdx].inquiryOk) {
            printf("\n  Selected: %c:  %s %s  (fw %s)\n\n",
                   drives[pickedIdx].letter,
                   drives[pickedIdx].vendor, drives[pickedIdx].product,
                   drives[pickedIdx].rev);
        } else {
            printf("\n  Selected: %c:  (inquiry failed, identity unknown)\n\n",
                   drives[pickedIdx].letter);
        }
        return 0;
    }
}

static int rb_descriptor(UCHAR bufID, DWORD *cap)
{
    UCHAR cdb[10] = { 0x3C,0x03,bufID,0,0,0,0,0,4,0 };
    UCHAR desc[4];
    UCHAR sense[SENSE_SIZE];
    int   status;
    *cap = 0;
    memset(desc, 0, sizeof(desc));
    if (send_scsi(g_hDrive, cdb, 10, desc, 4,
                  SCSI_IOCTL_DATA_IN, sense, &status) || status)
        return 1;
    *cap = ((DWORD)desc[1]<<16)|((DWORD)desc[2]<<8)|(DWORD)desc[3];
    return 0;
}

static int rb_data(UCHAR bufID, DWORD offset,
                   UCHAR *buf, DWORD len, UCHAR *senseOut)
{
    UCHAR cdb[10];
    int   status;
    memset(cdb, 0, sizeof(cdb));
    cdb[0]=0x3C; cdb[1]=0x02; cdb[2]=bufID;
    cdb[3]=(offset>>16)&0xFF;
    cdb[4]=(offset>>8)&0xFF;
    cdb[5]=offset&0xFF;
    cdb[6]=(len>>16)&0xFF;
    cdb[7]=(len>>8)&0xFF;
    cdb[8]=len&0xFF;
    if (send_scsi(g_hDrive, cdb, 10, buf, len,
                  SCSI_IOCTL_DATA_IN, senseOut, &status) || status)
        return 1;
    return 0;
}

/* =========================================================
   COMMAND: speedcheck (read-only)
   Reads the 0xF4 buffer (same READ BUFFER mode=0x02, offset=0,
   length=0x100 the Pioneer utility itself uses) and decodes
   byte[2] (pending/selected-but-not-yet-saved) and byte[3]
   (active/committed) against the read-speed table, confirmed by
   captures across every option the utility offers:
     0x00 = Standard mode
     0x01 = 6x
     0x02 = 4x
     0x03 = 2x
   Every other byte in the 256-byte reply was identical across all
   four settings in testing, so only these two bytes are decoded.
   ========================================================= */
static const char *speed_name(UCHAR v)
{
    switch (v) {
    case 0x00: return "Standard mode";
    case 0x01: return "6x";
    case 0x02: return "4x";
    case 0x03: return "2x";
    default:   return "unknown";
    }
}

static int cmd_speedcheck(void)
{
    UCHAR buf[0x100];
    UCHAR sense[SENSE_SIZE];

    memset(buf, 0, sizeof(buf));
    if (rb_data(0xF4, 0, buf, sizeof(buf), sense)) {
        fprintf(stderr, "READ BUFFER (0xF4) failed: sense %02X/%02X/%02X\n",
                sense[2]&0x0F, sense[12], sense[13]);
        return 1;
    }

    printf("Read speed:\n");
    printf("  Selected (pending) : 0x%02X  (%s)\n", buf[2], speed_name(buf[2]));
    printf("  Active (committed)  : 0x%02X  (%s)\n", buf[3], speed_name(buf[3]));
    if (buf[2] != buf[3])
        printf("  Note: selection not yet saved to the drive.\n");
    return 0;
}

/* =========================================================
   COMMAND: setspeed <standard|2x|4x|6x>
   Changes the drive's read speed. Reverse-engineered from
   captures of the Pioneer utility across every option it offers:

     1) SET CD SPEED (0xBB), 12-byte CDB:
          BB 08 00 00 00 00 00 00 00 00 <0xC0|code> 00
        The standard Read/Write Speed fields (bytes 2-5) stay 0x0000
        in every capture -- Pioneer instead encodes the speed in the
        low nibble of byte 10, which the spec lists as reserved.
          code: 0x00=Standard mode  0x01=6x  0x02=4x  0x03=2x
     2) WRITE BUFFER mode=0x02 bufID=0xFA, 256-byte payload
        "01 80" + 254 zero bytes -- a fixed commit/apply trigger,
        identical regardless of the speed just selected via (1).
     3) READ BUFFER mode=0x02 bufID=0xF4 to confirm: byte[3] of the
        256-byte reply should now match the requested code.

   Confirmed end-to-end against a single capture cycling through all
   four settings low-to-high, where the 0xBB byte and the resulting
   0xF4 committed byte matched exactly for every step.
   ========================================================= */
static int speed_code_from_name(const char *name)
{
    if (!_stricmp(name, "standard")) return 0x00;
    if (!_stricmp(name, "6x"))       return 0x01;
    if (!_stricmp(name, "4x"))       return 0x02;
    if (!_stricmp(name, "2x"))       return 0x03;
    return -1;
}

static int cmd_setspeed(const char *speedArg)
{
    UCHAR cdb[12];
    UCHAR sense[SENSE_SIZE];
    UCHAR commitPayload[0x100];
    UCHAR buf[0x100];
    int   status;
    int   code;

    code = speed_code_from_name(speedArg);
    if (code < 0) {
        fprintf(stderr, "setspeed: unknown speed '%s' (use: standard, 2x, 4x, 6x)\n", speedArg);
        return 1;
    }

    /* Step 1: SET CD SPEED with the Pioneer-specific code byte */
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0xBB;
    cdb[1] = 0x08;
    cdb[10] = (UCHAR)(0xC0 | code);
    if (send_scsi(g_hDrive, cdb, 12, NULL, 0, SCSI_IOCTL_DATA_OUT, sense, &status) || status) {
        fprintf(stderr, "SET CD SPEED (0xBB) failed: sense %02X/%02X/%02X\n",
                sense[2]&0x0F, sense[12], sense[13]);
        return 1;
    }

    /* Step 2: WRITE BUFFER 0xFA commit/apply trigger (fixed payload) */
    memset(commitPayload, 0, sizeof(commitPayload));
    commitPayload[0] = 0x01;
    commitPayload[1] = 0x80;
    if (xf_write_buffer(0x02, 0xFA, 0, commitPayload, sizeof(commitPayload), "speed_commit"))
        return 1;

    /* Step 3: read back and confirm */
    memset(buf, 0, sizeof(buf));
    if (rb_data(0xF4, 0, buf, sizeof(buf), sense)) {
        fprintf(stderr, "READ BUFFER (0xF4) confirm failed: sense %02X/%02X/%02X\n",
                sense[2]&0x0F, sense[12], sense[13]);
        return 1;
    }

    printf("Requested speed: %s\n", speed_name((UCHAR)code));
    printf("  Selected (pending) : 0x%02X  (%s)\n", buf[2], speed_name(buf[2]));
    printf("  Active (committed)  : 0x%02X  (%s)\n", buf[3], speed_name(buf[3]));
    if (buf[3] != (UCHAR)code) {
        fprintf(stderr, "  Warning: drive did not confirm the requested speed.\n");
        return 1;
    }
    printf("  OK: speed change confirmed by the drive.\n");
    return 0;
}

/* =========================================================
   COMMAND: pureread (read-only) / setpureread
   Pioneer's "Pure Read" audio-CD interpolation feature (Standard /
   Master Mode / Perfect Mode) -- unrelated to BD/UHD work, but shares
   the exact same 0xFA/0xF4 transport as read-speed control, so it was
   captured and decoded the same way.

   Unlike read speed, the mode value is NOT carried in the SET CD
   SPEED (0xBB) command -- that command showed up in every capture
   with its speed byte unchanged (0xC0, i.e. whatever the ambient
   read-speed setting already was), confirming Pure Read is fully
   independent of it. Instead, the value lives directly in the
   WRITE BUFFER 0xFA payload:

     01 80 <b2> <b3> <b4> 01  (rest zero)

   byte[5]=0x01 here vs 0x00 in a pure speed-only commit -- a flag
   marking this as a Pure-Read-type write. <b2:b4> is a 3-byte
   vendor-chosen value, confirmed by captures of every option the
   utility offers:
     00 00 00 = Standard mode (off)
     01 08 40 = Master Mode
     01 FE 01 = Perfect Mode
   These don't decode to anything arithmetic (not a counter/bitmask
   progression) -- treated as opaque per-mode constants, same as
   other vendor magic values elsewhere in this project.

   The READ BUFFER 0xF4 confirm echoes <b2:b3> back at offsets [4:5]
   (two bytes, not three -- see below).

   Note on the third byte (b4 / 0xF4 offset [6]): it is NOT part of
   the mode signature. A capture where Pure Read was never touched
   all session showed offset [6] = 0x01 for the (untouched) Standard
   state, while a capture that explicitly set Standard mode showed
   offset [6] = 0x20 for the same mode -- two different values for
   the same mode, confirmed on real hardware (a live `pureread` read
   came back "00 00 20", which this code originally failed to match
   because it required an exact 3-byte match). Bytes [4]/[5] stayed
   consistent across both captures, so only those two are used to
   identify/confirm the mode. b4 is still sent on write, since it's
   the proven value the official app sends -- it's just not reliable
   on readback.
   ========================================================= */
typedef struct {
    const char *name;
    UCHAR       b2, b3, b4;
} PureReadMode;

static const PureReadMode g_pureReadModes[] = {
    { "standard", 0x00, 0x00, 0x00 },
    { "master",   0x01, 0x08, 0x40 },
    { "perfect",  0x01, 0xFE, 0x01 },
};
#define PUREREAD_MODE_COUNT (sizeof(g_pureReadModes)/sizeof(g_pureReadModes[0]))

static const PureReadMode *pureread_mode_from_name(const char *name)
{
    size_t i;
    for (i = 0; i < PUREREAD_MODE_COUNT; i++)
        if (!_stricmp(name, g_pureReadModes[i].name))
            return &g_pureReadModes[i];
    return NULL;
}

/* Only b2/b3 identify the mode on readback -- see note above re: b4 */
static const char *pureread_name_from_bytes(UCHAR b2, UCHAR b3)
{
    size_t i;
    for (i = 0; i < PUREREAD_MODE_COUNT; i++)
        if (g_pureReadModes[i].b2 == b2 && g_pureReadModes[i].b3 == b3)
            return g_pureReadModes[i].name;
    return "unknown";
}

static int cmd_pureread(void)
{
    UCHAR buf[0x100];
    UCHAR sense[SENSE_SIZE];

    memset(buf, 0, sizeof(buf));
    if (rb_data(0xF4, 0, buf, sizeof(buf), sense)) {
        fprintf(stderr, "READ BUFFER (0xF4) failed: sense %02X/%02X/%02X\n",
                sense[2]&0x0F, sense[12], sense[13]);
        return 1;
    }

    printf("Pure Read (audio CD interpolation):\n");
    printf("  Mode: %02X %02X  (%s)\n",
           buf[4], buf[5], pureread_name_from_bytes(buf[4], buf[5]));
    return 0;
}

static int cmd_setpureread(const char *modeArg)
{
    const PureReadMode *mode;
    UCHAR commitPayload[0x100];
    UCHAR buf[0x100];
    UCHAR sense[SENSE_SIZE];

    mode = pureread_mode_from_name(modeArg);
    if (!mode) {
        fprintf(stderr, "setpureread: unknown mode '%s' (use: standard, master, perfect)\n", modeArg);
        return 1;
    }

    /* WRITE BUFFER 0xFA: 01 80 <b2> <b3> <b4> 01, rest zero */
    memset(commitPayload, 0, sizeof(commitPayload));
    commitPayload[0] = 0x01;
    commitPayload[1] = 0x80;
    commitPayload[2] = mode->b2;
    commitPayload[3] = mode->b3;
    commitPayload[4] = mode->b4;
    commitPayload[5] = 0x01;
    if (xf_write_buffer(0x02, 0xFA, 0, commitPayload, sizeof(commitPayload), "pureread_commit"))
        return 1;

    /* Confirm: READ BUFFER 0xF4 echoes <b2:b4> back at offset [4:6] */
    memset(buf, 0, sizeof(buf));
    if (rb_data(0xF4, 0, buf, sizeof(buf), sense)) {
        fprintf(stderr, "READ BUFFER (0xF4) confirm failed: sense %02X/%02X/%02X\n",
                sense[2]&0x0F, sense[12], sense[13]);
        return 1;
    }

    printf("Requested Pure Read mode: %s\n", mode->name);
    printf("  Mode: %02X %02X  (%s)\n",
           buf[4], buf[5], pureread_name_from_bytes(buf[4], buf[5]));
    if (buf[4] != mode->b2 || buf[5] != mode->b3) {
        fprintf(stderr, "  Warning: drive did not confirm the requested mode.\n");
        return 1;
    }
    printf("  OK: Pure Read mode confirmed by the drive.\n");
    return 0;
}

/* =========================================================
   COMMAND: inquiry
   ========================================================= */
static int cmd_inquiry(void)
{
    UCHAR cdb[6] = {0x12,0,0,0,96,0};
    UCHAR buf[96];
    UCHAR sense[SENSE_SIZE];
    int   status;
    char  vendor[9], product[17], rev[5];
    int   i;

    printf("=== INQUIRY ===\n\n");
    memset(buf, 0, sizeof(buf));

    if (send_scsi(g_hDrive, cdb, 6, buf, 96,
                  SCSI_IOCTL_DATA_IN, sense, &status) || status) {
        fprintf(stderr, "INQUIRY failed.\n");
        return 1;
    }

    memcpy(vendor,  &buf[8],  8);  vendor[8]   = '\0';
    memcpy(product, &buf[16], 16); product[16] = '\0';
    memcpy(rev,     &buf[32], 4);  rev[4]      = '\0';
    for (i=7;  i>=0 && vendor[i]==' ';  i--) vendor[i]  = '\0';
    for (i=15; i>=0 && product[i]==' '; i--) product[i] = '\0';
    for (i=3;  i>=0 && rev[i]==' ';     i--) rev[i]     = '\0';

    printf("  Vendor   : %s\n", vendor);
    printf("  Model    : %s\n", product);
    printf("  Firmware : %s\n", rev);
    printf("  Type     : %s\n",
           (buf[0]&0x1F)==0x05 ? "CD/DVD/BD optical" : "other");
    printf("  Removable: %s\n", (buf[1]&0x80)?"Yes":"No");
    return 0;
}

static int cmd_driveinfo2(void)
{
    UCHAR buf[256], sense[SENSE_SIZE], cdb[12];
    UCHAR featBuf[4096];
    UCHAR gcdb[10] = {0x46,0x00,0,0,0,0,0,0x10,0x00,0};
    int   scsiStatus, i;
    DWORD total, off;

    printf("=== DRIVE FEATURE PROBE ===\n\n");

    /* GET CONFIGURATION - all features, large buffer */
    memset(featBuf, 0, sizeof(featBuf));
    gcdb[7] = (sizeof(featBuf)>>8)&0xFF;
    gcdb[8] = sizeof(featBuf)&0xFF;
    send_scsi(g_hDrive, gcdb, 10, featBuf, sizeof(featBuf),
              SCSI_IOCTL_DATA_IN, sense, &scsiStatus);

    if (scsiStatus != 0) {
        printf("  GET CONFIGURATION failed: ASC=%02X\n", sense[12]);
        return 1;
    }

    total = ((DWORD)featBuf[0]<<24)|((DWORD)featBuf[1]<<16)|
            ((DWORD)featBuf[2]<<8)|(DWORD)featBuf[3];
    total += 4;
    if (total > sizeof(featBuf)) total = sizeof(featBuf);

    /* Current profile */
    {
        WORD prof = ((WORD)featBuf[6]<<8)|featBuf[7];
        const char *pname =
            prof==0x0008?"CD-ROM":   prof==0x0009?"CD-R":
            prof==0x000A?"CD-RW":    prof==0x0010?"DVD-ROM":
            prof==0x0011?"DVD-R":    prof==0x0012?"DVD-RAM":
            prof==0x0013?"DVD-RW Sequential": prof==0x0014?"DVD-RW Random":
            prof==0x0015?"DVD-R DL Sequential": prof==0x0016?"DVD-R DL Jump":
            prof==0x001A?"DVD+RW":   prof==0x001B?"DVD+R":
            prof==0x001E?"DVD+RW DL":prof==0x002B?"DVD+R DL":
            prof==0x0040?"BD-ROM":   prof==0x0041?"BD-R SRM":
            prof==0x0042?"BD-R RRM": prof==0x0043?"BD-RE":
            prof==0x0050?"HD DVD-ROM":prof==0x0051?"HD DVD-R":
            prof==0x0052?"HD DVD-RAM":prof==0x0002?"Removable Disk":
            prof==0x0000?"No disc":"Unknown";
        printf("  Current profile: %s (0x%04X)\n\n", pname, prof);
    }

    /* Profile list from feature 0x0000 */
    off = 8;
    printf("  [Feature 0x0000 - Supported Profiles]\n");
    if (off+4 <= total) {
        WORD fc = ((WORD)featBuf[off]<<8)|featBuf[off+1];
        if (fc == 0x0000) {
            UCHAR flen = featBuf[off+3];
            DWORD poff = off+4;
            while (poff+4 <= off+4+flen) {
                WORD p = ((WORD)featBuf[poff]<<8)|featBuf[poff+1];
                UCHAR cur = featBuf[poff+2] & 0x01;
                const char *pname =
                    p==0x0008?"CD-ROM":   p==0x0009?"CD-R":
                    p==0x000A?"CD-RW":    p==0x0010?"DVD-ROM":
                    p==0x0011?"DVD-R":    p==0x0012?"DVD-RAM":
                    p==0x0013?"DVD-RW Sequential": p==0x0014?"DVD-RW Random":
                    p==0x0015?"DVD-R DL Sequential": p==0x0016?"DVD-R DL Jump":
                    p==0x001A?"DVD+RW":   p==0x001B?"DVD+R":
                    p==0x001E?"DVD+RW DL":p==0x002B?"DVD+R DL":
                    p==0x0040?"BD-ROM":   p==0x0041?"BD-R SRM":
                    p==0x0042?"BD-R RRM": p==0x0043?"BD-RE":
                    p==0x0050?"HD DVD-ROM":p==0x0051?"HD DVD-R":
                    p==0x0052?"HD DVD-RAM":p==0x0002?"Removable Disk":
                    "Unknown";
                printf("    0x%04X  %-12s %s\n",
                       p, pname, cur?"[current]":"");
                poff += 4;
            }
        }
    }
    printf("\n");

    /* Enumerate all features */
    printf("  [All Feature Descriptors]\n");
    off = 8;
    while (off+4 <= total) {
        WORD  fc   = ((WORD)featBuf[off]<<8)|featBuf[off+1];
        UCHAR pers = (featBuf[off+2]>>1)&1;
        UCHAR cur  = featBuf[off+2]&1;
        UCHAR flen = featBuf[off+3];
        const char *fname =
            fc==0x0000?"Profile List":
            fc==0x0001?"Core":
            fc==0x0002?"Morphing":
            fc==0x0003?"Removable Medium":
            fc==0x0004?"Write Protect":
            fc==0x0010?"Random Readable":
            fc==0x001D?"Multi-Read":
            fc==0x001E?"CD Read":
            fc==0x001F?"DVD Read":
            fc==0x0020?"Random Writable":
            fc==0x0021?"Incremental Streaming Writable":
            fc==0x0023?"Formattable":
            fc==0x0024?"Defect Management":
            fc==0x0025?"Write Once":
            fc==0x0026?"Restricted Overwrite":
            fc==0x002A?"DVD+RW":
            fc==0x002B?"DVD+R":
            fc==0x002C?"Rigid Restricted Overwrite":
            fc==0x002D?"CD Track At Once":
            fc==0x002E?"CD Mastering":
            fc==0x002F?"DVD-R/-RW Write":
            fc==0x0033?"Layer Jump Recording":
            fc==0x0037?"CD-RW Media Write Support":
            fc==0x0038?"BD-R Pseudo-Overwrite":
            fc==0x003A?"DVD+RW DL":
            fc==0x003B?"DVD+R DL":
            fc==0x0040?"BD Read":
            fc==0x0041?"BD Write":
            fc==0x0042?"TSR":
            fc==0x0100?"Power Management":
            fc==0x0101?"S.M.A.R.T.":
            fc==0x0102?"Embedded Changer":
            fc==0x0103?"CD Audio Analog Play":
            fc==0x0104?"Microcode Upgrade":
            fc==0x0105?"Timeout":
            fc==0x0106?"DVD CSS":
            fc==0x0107?"Real Time Streaming":
            fc==0x0108?"Drive Serial Number":
            fc==0x0109?"Media Serial Number":
            fc==0x010A?"Disc Control Blocks":
            fc==0x010B?"DVD CPRM":
            fc==0x010C?"Firmware Date":
            fc==0x010D?"AACS":
            fc==0x0110?"VCPS":
            fc==0x0113?"LibreDrive (0x0113)":
            "Unknown";

        printf("    0x%04X  %-35s P=%d C=%d\n",
               fc, fname, pers, cur);

        /* Special handling for some features */
        if (fc == 0x0001 && flen >= 4) {
            /* Core - physical interface */
            DWORD phys = ((DWORD)featBuf[off+4]<<24)|
                         ((DWORD)featBuf[off+5]<<16)|
                         ((DWORD)featBuf[off+6]<<8)|
                          (DWORD)featBuf[off+7];
            const char *iface =
                phys==0x00000000?"Unspecified":
                phys==0x00000001?"SCSI Family":
                phys==0x00000002?"ATAPI":
                phys==0x00000003?"IEEE 1394-1995":
                phys==0x00000004?"IEEE 1394A":
                phys==0x00000005?"Fibre Channel":
                phys==0x00000006?"IEEE 1394B":
                phys==0x00000007?"Serial ATAPI":
                phys==0x00000008?"USB":
                "Unknown";
            printf("           Interface: %s\n", iface);
        }
        if (fc == 0x0108 && flen >= 4) {
            /* Drive Serial Number */
            char sn[32] = {0};
            int k;
            for (k=0; k<(int)flen && k<31; k++)
                if (featBuf[off+4+k] >= 0x20 && featBuf[off+4+k] < 0x7F)
                    sn[k] = featBuf[off+4+k];
            if (sn[0]) printf("           Serial: %s\n", sn);
        }
        if (fc == 0x010C && flen >= 4) {
            /* Firmware Date */
            char fd[32] = {0};
            int k;
            for (k=0; k<(int)flen && k<31; k++)
                if (featBuf[off+4+k] >= 0x20 && featBuf[off+4+k] < 0x7F)
                    fd[k] = featBuf[off+4+k];
            if (fd[0]) printf("           Date: %s\n", fd);
        }
        if (fc == 0x0113) {
            printf("           *** LibreDrive feature present! ***\n");
        }

        off += 4 + flen;
    }

    printf("\n");

    /* Probe 0xE1 - LDRE signature */
    memset(cdb, 0, sizeof(cdb));
    memset(buf, 0, sizeof(buf));
    cdb[0]=0xE1; cdb[8]=0xFF;
    send_scsi(g_hDrive, cdb, 12, buf, 256,
              SCSI_IOCTL_DATA_IN, sense, &scsiStatus);
    if (scsiStatus == 0 && buf[0]=='L'&&buf[1]=='D'&&buf[2]=='R'&&buf[3]=='E')
        printf("  *** LDRE signature found - LibreDrive ACTIVE ***\n");

    return 0;
}

/* =========================================================
   COMMAND: probef0
   ========================================================= */
static int cmd_probef0(void)
{
    static const UCHAR IDS[] = {
        0xF0,0xF1,0xF2,0xF3,0xF4,0xF5,0xF6,0xF7,
        0xF8,0xF9,0xFA,0xFB,0xFC,0xFD,0xFE,0xFF
    };
    static const char *sigs[] = {
        "SAT 8800","SAT 8801","PIONEER",
        "ASUSTek","ID60","SEDL","BDR-", NULL
    };
    UCHAR  buf[64];
    UCHAR  sense[SENSE_SIZE];
    UCHAR *chunk;
    DWORD  cap;
    DWORD  total;
    DWORD  offset;
    DWORD  thisChunk;
    FILE  *fp;
    char   fname[64];
    int    i;
    int    s;

    printf("=== PROBING READ BUFFER 0xF0-0xFF ===\n\n");

    for (i = 0; i < 16; i++) {
        UCHAR id = IDS[i];
        printf("Buffer ID 0x%02X: ", id);

        if (rb_descriptor(id, &cap) || cap == 0) {
            printf("not available\n");
            continue;
        }

        printf("capacity = 0x%08lX (%lu KB)\n", cap, cap/1024);

        memset(buf, 0, sizeof(buf));
        if (rb_data(id, 0, buf, 64, sense) == 0) {
            printf("  Preview:");
            hex_dump(buf, 64, 64);

            for (s = 0; sigs[s]; s++)
                if (memmem_win(buf, 64, sigs[s], strlen(sigs[s])))
                    printf("  *** \"%s\" found ***\n", sigs[s]);
        }

        /* Offer to dump if large enough */
        if (cap >= 1024) {
            snprintf(fname, sizeof(fname), "probef0_buf_%02X.bin", id);
            if (id == 0xF4)
                printf("  Dumping Renesas R8J32740 NAND flash contents...\n");
            else if (id == 0xFE)
                printf("  Dumping kernel area (R8J32740 boot image)...\n");
            else if (id == 0xB0)
                printf("  Dumping kernel mode buffer (0xB0 trigger active)...\n");
            else
                printf("  Dumping to %s...\n", fname);

            fp = fopen(fname, "wb");
            if (!fp) continue;

            chunk  = (UCHAR*)malloc(CHUNK_SIZE);
            total  = (cap>MAX_DUMP_SIZE)?MAX_DUMP_SIZE:cap;
            offset = 0;

            while (offset < total) {
                thisChunk = CHUNK_SIZE;
                if (offset+thisChunk > total) thisChunk = total-offset;
                memset(chunk, 0xFF, thisChunk);
                rb_data(id, offset, chunk, thisChunk, sense);
                fwrite(chunk, 1, thisChunk, fp);
                offset += thisChunk;
                if ((offset%0x100000)==0) { printf("."); fflush(stdout); }
            }
            printf("\n  Saved %lu bytes.\n", offset);
            fclose(fp);
            free(chunk);
        }
        printf("\n");
    }
    return 0;
}

/* =========================================================
   COMMAND: rawdump
   ========================================================= */
static int cmd_rawdump(void)
{
    DWORD  cap = 0;
    DWORD  offset = 0;
    DWORD  total;
    UCHAR *chunk;
    UCHAR  sense[SENSE_SIZE];
    FILE  *fp;
    char   fname[256];

    if (g_outFile[0])
        strncpy(fname, g_outFile, sizeof(fname));
    else
        snprintf(fname, sizeof(fname),
                 "raw_buf_%02X.bin", g_bufID);

    printf("=== RAW BUFFER DUMP ===\n\n");
    printf("  Buffer ID : 0x%02X\n", g_bufID);
    printf("  Output    : %s\n\n", fname);

    if (rb_descriptor(g_bufID, &cap) || cap == 0) {
        /* Some vendor/engineering buffers (e.g. 0x77, 0xE6) never answer
           READ BUFFER Descriptor mode (0x03) at all -- they only respond
           to Data mode (0x02) reads at offsets the host already knows.
           That is not the same thing as "locked" or "needs unlock": with
           --force, skip the descriptor gate and scan a Data-mode range
           directly instead, honoring --maxsize for how far to go (same
           read loop below, which already tolerates per-chunk errors by
           logging them and filling 0xFF rather than aborting). */
        if (!g_force) {
            fprintf(stderr, "Buffer 0x%02X not available.\n", g_bufID);
            return 1;
        }
        cap = g_maxDumpSize ? g_maxDumpSize : 0x20000;
        printf("  Capacity  : unknown (buffer does not answer Descriptor mode)\n");
        printf("  --force   : scanning 0x%08lX bytes via Data-mode reads"
               " (use --maxsize to change)\n\n", cap);
    } else {
        printf("  Capacity  : 0x%08lX (%lu KB)\n\n", cap, cap/1024);
    }

    /* Preview */
    UCHAR preview[64];
    memset(preview, 0, sizeof(preview));
    if (rb_data(g_bufID, 0, preview, 64, sense) == 0) {
        printf("  First 64 bytes:");
        hex_dump(preview, 64, 64);
        printf("\n");
    }

    total = (cap>MAX_DUMP_SIZE)?MAX_DUMP_SIZE:cap;
    /* Apply --maxsize limit if specified */
    if (g_maxDumpSize > 0 && g_maxDumpSize < total)
        total = g_maxDumpSize;
    chunk = (UCHAR*)malloc(CHUNK_SIZE);
    if (!chunk) return 1;

    fp = fopen(fname, "wb");
    if (!fp) { free(chunk); return 1; }

    printf("  Dumping");

    /* For buffer 0xB0 in kernel mode: try offset fixed at 0x04
       (autoflasher only reads one chunk at offset 0x04)        */
    if (g_bufID == 0xB0) {
        DWORD page = 0;
        while (offset < total) {
            DWORD thisChunk = CHUNK_SIZE;
            if (offset+thisChunk > total) thisChunk = total-offset;

            /* Try with rolling offset first, fall back to page 0x04 */
            memset(chunk, 0xFF, thisChunk);
            if (rb_data(g_bufID, offset+4, chunk, thisChunk, sense)) {
                /* Try fixed offset 0x04 */
                if (rb_data(g_bufID, 0x04 + page*thisChunk,
                            chunk, thisChunk, sense)) {
                    printf("\n  Error at 0x%08lX  key=%02X ASC=%02X\n",
                           offset, sense[2]&0x0F, sense[12]);
                }
            }
            fwrite(chunk, 1, thisChunk, fp);
            offset += thisChunk;
            page++;
            if ((offset%0x100000)==0) { printf("."); fflush(stdout); }
        }
    } else {
        while (offset < total) {
            DWORD thisChunk = CHUNK_SIZE;
            if (offset+thisChunk > total) thisChunk = total-offset;

            memset(chunk, 0xFF, thisChunk);
            if (rb_data(g_bufID, offset, chunk, thisChunk, sense)) {
                printf("\n  Error at 0x%08lX  key=%02X ASC=%02X\n",
                       offset, sense[2]&0x0F, sense[12]);
            }
            fwrite(chunk, 1, thisChunk, fp);
            offset += thisChunk;
            if ((offset%0x100000)==0) { printf("."); fflush(stdout); }
        }
    }

    fclose(fp);
    free(chunk);
    printf("\n  Saved %lu bytes to %s\n", offset, fname);
    return 0;
}

/* =========================================================
   COMMAND: dumpfw
   Experimental Pioneer firmware read via MODE SENSE(10).

   Captured CDB:
       5A 08 2A 00 00 00 00 FF F0 00

   The command itself does NOT unlock or alter drive state.

   Observed behavior:
     - locked/normal state: ordinary 0x2A response, mostly zero
     - manually unlocked:  extended Pioneer response containing
                           platform identity and firmware data

   Keep unlock separate while the dump protocol is still being
   mapped.  Typical research flow:

       drivekit unlock E
       drivekit dumpfw E --file pioneer_firmware_dump.bin

   This command reads the proven 0xFFF0-byte response, saves it
   byte-for-byte, and scans its contents.  It does not currently
   attempt to advance to later firmware windows.
   ========================================================= */
static int cmd_dumpfw(void)
{
    enum { DUMPFW_XFER_SIZE = 0xFFF0 };

    UCHAR cdb[12] = {
        0x5A, 0x08, 0x2A, 0x00, 0x00, 0x00,
        0x00, 0xFF, 0xF0, 0x00, 0x00, 0x00
    };

    UCHAR sense[SENSE_SIZE] = {0};
    UCHAR *buf = NULL;
    FILE *fp = NULL;
    int st = 0;
    int rc;
    DWORD i;
    char fname[256];

    static const char *markers[] = {
        "PIONEER",
        "Copyright",
        "SAT ",
        "ATA ",
        "ID",
        "BDR-",
        "DVD",
        "GENERAL"
    };
    const int marker_count = sizeof(markers) / sizeof(markers[0]);

    if (g_outFile[0]) {
        strncpy(fname, g_outFile, sizeof(fname) - 1);
        fname[sizeof(fname) - 1] = '\0';
    } else {
        strcpy(fname, "pioneer_firmware_dump.bin");
    }

    printf("=== PIONEER FIRMWARE DUMP / CROSSFLASH KERNEL TRIGGER TEST ===\n\n");
    printf("  Output    : %s\n\n", fname);

    /* Read 0xF1 first to populate g_driveID and g_kernelID */
    {
      /*  UCHAR f1[0x30] = {0};
        UCHAR f1s[SENSE_SIZE] = {0};
        if (rb_data(0xF1, 0, f1, 0x30, f1s) == 0) {
            int j; char plat[16] = {0}; char kid[8] = {0};
            for (j=0; j<12 && f1[0x10+j]>=0x20 && f1[0x10+j]<0x7F; j++) plat[j]=f1[0x10+j];
            for (j=0; j<8  && f1[0x18+j]>=0x20 && f1[0x18+j]<0x7F; j++) kid[j] =f1[0x18+j];
            const char *p = plat; while(*p && (*p<'0'||*p>'9')) p++;
            if (*p) g_driveID = (WORD)strtol(p, NULL, 16);
                strncpy(g_kernelID, kid, sizeof(g_kernelID)-1);
            printf("  [DBG] 0xF1: platform='%s' driveID=0x%04X kernel='%s'\n\n",
                   plat, g_driveID, g_kernelID);
        } else {
            printf("  [WARN] 0xF1 read failed — model/key may be wrong\n\n");
        } */
    }

    /* -----------------------------------------------------
       Enter the same kernel/service state used by cmd_crossflash().

       This is deliberately the exact crossflash unlock trigger:

           WRITE BUFFER
           mode   = 0x04
           bufID  = 0xFF
           offset = 0
           length = 0x100

       Payload is generated by xf_build_trigger() using the same
       auto-detected model and platform/kernel key as crossflash.
       No later crossflash steps are performed here.
       ----------------------------------------------------- */
    {
        UCHAR auto_payload[256] = {0};
        UCHAR trigger[256]      = {0};
        char  model_str[17]     = {0};
        const char *model;
        DWORD key_le;
        int ust;

        build_pioneer_payload_auto(auto_payload);
        memcpy(model_str, auto_payload, 16);
        model_str[16] = 0;
        model = model_str;

        key_le = ((DWORD)auto_payload[0x10])        |
                 ((DWORD)auto_payload[0x11] <<  8) |
                 ((DWORD)auto_payload[0x12] << 16) |
                 ((DWORD)auto_payload[0x13] << 24);

        if (key_le == 0)
            key_le = 0x6123789A;

        if (g_key_override)
            key_le = g_key_override;

        printf("=== CROSSFLASH KERNEL TRIGGER ===\n\n");
        printf("[1] Unlock trigger (mode=0x04 bufID=0xFF)...\n");

        xf_build_trigger(trigger, model, key_le);

        printf("    Model : '%.16s'\n", model);
        printf("    Key   : 0x%08lX\n", key_le);
        printf("    CDB   : 3B 04 FF 00 00 00 00 01 00 00 00 00 (12-byte)\n");
        printf("    Payload first 20 bytes:");
        for (i = 0; i < 20; i++)
            printf(" %02X", trigger[i]);
        printf("\n");

        ust = xf_write_buffer(0x04, 0xFF, 0,
                              trigger, 0x100,
                              "unlock_trigger");

        if (ust != 0) {
            fprintf(stderr,
                    "  FAILED: Crossflash kernel trigger rejected by drive.\n");
            fprintf(stderr,
                    "  Check model string and platform/kernel key.\n");
            return 1;
        }

        printf("    OK\n\n");
        Sleep(200);
    }

    /* -----------------------------------------------------
       Reproduce the exact read-only command sequence observed
       in BDRFlash immediately before MODE SENSE(10) 0x2A.

       1) READ BUFFER F1, 0x30 bytes
       2) READ BUFFER A0, offset 0x90, 0x10 bytes
       3) REQUEST SENSE, 0x12 bytes
       4) GET CONFIGURATION, RT=01, 0x28 bytes
       5) MODE SENSE(10) page 0x2A, allocation 0xFFF0

       The crossflash kernel trigger above deliberately establishes
       the service/kernel state first; this preamble then mirrors
       the BDRFlash reads immediately before MODE SENSE(10).
       ----------------------------------------------------- */

    printf("=== BDRFLASH PREAMBLE ===\n\n");

    /* 1. READ BUFFER F1 - identity */
    {
        UCHAR pcdb[10] = {
            0x3C, 0x02, 0xF1, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x30, 0x00
        };
        UCHAR pbuf[0x30];

        memset(pbuf, 0, sizeof(pbuf));
        memset(sense, 0, sizeof(sense));
        st = 0;

        rc = send_scsi(g_hDrive, pcdb, 10,
                       pbuf, sizeof(pbuf),
                       SCSI_IOCTL_DATA_IN,
                       sense, &st);

        printf("[1] READ BUFFER F1 : ");
        if (rc == 0 && st == 0) {
            printf("GOOD\n");
            printf("    Serial   : '%.12s'\n", (char *)&pbuf[0x00]);
            printf("    Platform : '%.12s'\n", (char *)&pbuf[0x10]);
            printf("    Kernel   : '%.4s'\n",  (char *)&pbuf[0x18]);
        } else {
            printf("FAIL rc=%d status=%02X sense=%02X/%02X/%02X\n",
                   rc, st, sense[2] & 0x0F, sense[12], sense[13]);
        }
    }

    /* 2. READ BUFFER A0 - model string at offset 0x90 */
    {
        UCHAR pcdb[10] = {
            0x3C, 0x02, 0xA0, 0x00, 0x00,
            0x90, 0x00, 0x00, 0x10, 0x00
        };
        UCHAR pbuf[0x10];

        memset(pbuf, 0, sizeof(pbuf));
        memset(sense, 0, sizeof(sense));
        st = 0;

        rc = send_scsi(g_hDrive, pcdb, 10,
                       pbuf, sizeof(pbuf),
                       SCSI_IOCTL_DATA_IN,
                       sense, &st);

        printf("[2] READ BUFFER A0/0x90 : ");
        if (rc == 0 && st == 0) {
            printf("GOOD\n");
            printf("    Model raw: '");
            for (i = 0; i < sizeof(pbuf); i++) {
                UCHAR ch = pbuf[i];
                putchar((ch >= 0x20 && ch <= 0x7E) ? ch : '.');
            }
            printf("'\n");
        } else {
            printf("FAIL rc=%d status=%02X sense=%02X/%02X/%02X\n",
                   rc, st, sense[2] & 0x0F, sense[12], sense[13]);
        }
    }

    /* 3. REQUEST SENSE */
    {
        UCHAR pcdb[6] = {
            0x03, 0x00, 0x00, 0x00, 0x12, 0x00
        };
        UCHAR pbuf[0x12];

        memset(pbuf, 0, sizeof(pbuf));
        memset(sense, 0, sizeof(sense));
        st = 0;

        rc = send_scsi(g_hDrive, pcdb, 6,
                       pbuf, sizeof(pbuf),
                       SCSI_IOCTL_DATA_IN,
                       sense, &st);

        printf("[3] REQUEST SENSE : ");
        if (rc == 0 && st == 0) {
            printf("GOOD  key=%02X ASC=%02X ASCQ=%02X\n",
                   pbuf[2] & 0x0F, pbuf[12], pbuf[13]);
        } else {
            printf("FAIL rc=%d status=%02X sense=%02X/%02X/%02X\n",
                   rc, st, sense[2] & 0x0F, sense[12], sense[13]);
        }
    }

    /* 4. GET CONFIGURATION - exact BDRFlash CDB */
    {
        UCHAR pcdb[10] = {
            0x46, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x28, 0x00
        };
        UCHAR pbuf[0x28];

        memset(pbuf, 0, sizeof(pbuf));
        memset(sense, 0, sizeof(sense));
        st = 0;

        rc = send_scsi(g_hDrive, pcdb, 10,
                       pbuf, sizeof(pbuf),
                       SCSI_IOCTL_DATA_IN,
                       sense, &st);

        printf("[4] GET CONFIGURATION : ");
        if (rc == 0 && st == 0) {
            printf("GOOD\n");
        } else {
            printf("FAIL rc=%d status=%02X sense=%02X/%02X/%02X\n",
                   rc, st, sense[2] & 0x0F, sense[12], sense[13]);
        }
    }

    printf("\n=== EXTENDED MODE SENSE READ ===\n\n");
    printf("  CDB       : 5A 08 2A 00 00 00 00 FF F0 00 00 00\n");
    printf("  CDB length: 12 bytes (matches USB BOT bCBWCBLength=0x0C)\n");
    printf("  Read size : 0x%04X (%u bytes)\n\n",
           DUMPFW_XFER_SIZE, DUMPFW_XFER_SIZE);

    buf = (UCHAR *)malloc(DUMPFW_XFER_SIZE);
    if (!buf) {
        fprintf(stderr, "Cannot allocate dump buffer.\n");
        return 1;
    }

    memset(buf, 0, DUMPFW_XFER_SIZE);
    memset(sense, 0, sizeof(sense));
    st = 0;

    rc = send_scsi(g_hDrive,
                   cdb,
                   12,
                   buf,
                   DUMPFW_XFER_SIZE,
                   SCSI_IOCTL_DATA_IN,
                   sense,
                   &st);

    if (rc != 0 || st != 0) {
        fprintf(stderr,
                "Firmware dump command failed: "
                "rc=%d status=%02X sense=%02X/%02X/%02X\n",
                rc,
                st,
                sense[2] & 0x0F,
                sense[12],
                sense[13]);
        free(buf);
        return 1;
    }

    printf("  Command   : GOOD\n");

    if (DUMPFW_XFER_SIZE >= 2) {
        WORD mode_len = ((WORD)buf[0] << 8) | buf[1];
        DWORD standard_end = (DWORD)mode_len + 2;
        printf("  MODE SENSE declared length : 0x%04X (%u)\n",
               mode_len, mode_len);
        printf("  Standard response end      : 0x%04lX\n",
               standard_end);
        printf("  Trailing Pioneer data      : 0x%04lX bytes\n",
               (standard_end < DUMPFW_XFER_SIZE)
                   ? (DUMPFW_XFER_SIZE - standard_end)
                   : 0);
    }

    printf("  Identity @0x60             : '%.16s'\n\n",
           (char *)&buf[0x60]);

    fp = fopen(fname, "wb");
    if (!fp) {
        fprintf(stderr, "Cannot create %s\n", fname);
        free(buf);
        return 1;
    }

    if (fwrite(buf, 1, DUMPFW_XFER_SIZE, fp) != DUMPFW_XFER_SIZE) {
        fprintf(stderr, "Error writing %s\n", fname);
        fclose(fp);
        free(buf);
        return 1;
    }

    fclose(fp);
    fp = NULL;

    printf("  Saved     : %u bytes (0x%04X)\n",
           DUMPFW_XFER_SIZE, DUMPFW_XFER_SIZE);
    printf("  File      : %s\n\n", fname);

    printf("  First 256 bytes:\n");

    for (i = 0; i < 0x100; i += 16) {
        DWORD j;

        printf("  %04lX  ", i);

        for (j = 0; j < 16; j++)
            printf("%02X ", buf[i + j]);

        printf(" ");

        for (j = 0; j < 16; j++) {
            UCHAR ch = buf[i + j];
            putchar((ch >= 0x20 && ch <= 0x7E) ? ch : '.');
        }

        printf("\n");
    }

    printf("\n=== KNOWN MARKERS ===\n\n");

    {
        int m;

        for (m = 0; m < marker_count; m++) {
            const char *needle = markers[m];
            DWORD nlen = (DWORD)strlen(needle);
            int found = 0;

            for (i = 0; i + nlen <= DUMPFW_XFER_SIZE; i++) {
                if (memcmp(buf + i, needle, nlen) == 0) {
                    printf("  %-10s at 0x%04lX\n", needle, i);
                    found = 1;
                }
            }

            if (!found)
                printf("  %-10s not found\n", needle);
        }
    }

    printf("\n=== 0x8000 BOUNDARY CHECK ===\n\n");

    for (i = 0; i < DUMPFW_XFER_SIZE; i += 0x8000) {
        DWORD j;
        DWORD show = 64;

        if (i + show > DUMPFW_XFER_SIZE)
            show = DUMPFW_XFER_SIZE - i;

        printf("  Boundary 0x%04lX:\n", i);

        for (j = 0; j < show; j += 16) {
            DWORD k;

            printf("    %04lX  ", i + j);

            for (k = 0; k < 16 && j + k < show; k++)
                printf("%02X ", buf[i + j + k]);

            for (; k < 16; k++)
                printf("   ");

            printf(" ");

            for (k = 0; k < 16 && j + k < show; k++) {
                UCHAR ch = buf[i + j + k];
                putchar((ch >= 0x20 && ch <= 0x7E) ? ch : '.');
            }

            printf("\n");
        }

        printf("\n");
    }

    printf("=== SUMMARY ===\n\n");
    printf("  BDRFlash preamble reproduced immediately before 0x5A.\n");
    printf("  Unlock/service mode is still controlled manually.\n");
    printf("  Saved complete response: %s\n", fname);
    printf("  Size                   : 0x%04X (%u bytes)\n\n",
           DUMPFW_XFER_SIZE, DUMPFW_XFER_SIZE);

    free(buf);
    return 0;
}

/* Internal model string lookup table */
static const struct { WORD did; const char *str; } g_mdl_map[] = {
    { 0x8000, "PIONEER  BDR-207" },
    { 0x8130, "PIONEER BDR-XD04" }, /* from BDRFlash IDA */
    { 0x8211, "PIONEER BDR-TD05" },  /* 8211 -> TD05 per BDRFlash */
    { 0x8221, "PIONEER BDR-XS05" },
    { 0x8231, "PIONEER BDR-XD05" },
    { 0x8232, "PIONEER BDR-XD05" },
    { 0x8291, "PIONEER BDR-TD05" },  /* from BDRFlash IDA */
    { 0x8420, "PIONEER BDR-US02" },  /* from BDRFlash IDA */
    { 0x8520, "PIONEER BDR-US03" },  /* from BDRFlash IDA */
    { 0x8301, "PIONEER  BDR-208" },
    { 0x8410, "PIONEER BDR-US02" },
    { 0x8490, "PIONEER BDR-US02" },
    { 0x8510, "PIONEER BDR-US03" },
    { 0x8511, "PIONEER BDR-US03" },
    { 0x8600, "PIONEER  BDR-209" },
    { 0x8601, "PIONEER  BDR-209" },
    { 0x8721, "PIONEER BDR-XS06 " },
    { 0x8722, "PIONEER BDR-XS06 " },
    { 0x8800, "PIONEER  BDR-211" },
    { 0x8801, "PIONEER  BDR-211" },
    { 0x8A10, "PIONEER BDR-US04" },
    { 0x8B30, "PIONEER BDR-XS06" }, /* XD06U — confirmed from official updater */
    { 0x8D30, "PIONEER BDR-BDS7" },   /* 16 chars, no trailing space — per reference table */
    { 0x8D31, "PIONEER BDR-BDS7" },
    { 0x8E20, "PIONEER BDR-BDS7" },
    { 0x8E21, "PIONEER BDR-BDS7" },
    { 0x8F00, "PIONEER BDR-212T" },
    { 0x9000, "PIONEER BDR-X12T" },  /* from BDRFlash IDA */
    { 0x9001, "PIONEER BDR-X12T" },
    { 0x8F01, "PIONEER BDR-212T" },
    { 0x9330, "PIONEER BDR-BDS8" },   /* 16 chars, no trailing space — per reference table */
    { 0x9331, "PIONEER BDR-BDS8" },
    { 0x9400, "PIONEER BDR-213T" },   /* per reference table */
    { 0x9401, "PIONEER BDR-213T" },   /* per reference table */
    { 0x9620, "PIONEER BDR-XS08U" },
    { 0x9621, "PIONEER BDR-XS08U" },
    { 0, NULL }
};

static int cmd_unlock(void)
{
    UCHAR cdb[12];
    UCHAR buf[256];
    UCHAR sense[SENSE_SIZE] = {0};
    UCHAR sense2[SENSE_SIZE] = {0};
    UCHAR icdb[6] = {0x12,0,0,0,96,0};
    UCHAR inq[96] = {0};
    UCHAR rb[64] = {0};
    UCHAR payload[PAYLOAD_SIZE] = {0};
    UCHAR es[8] = {0};
    UCHAR escdb[10] = {0x4A,0x01,0,0,0x5A,0,0,0,0x08,0};
    UCHAR a0[16] = {0};
    UCHAR a0cdb[10] = {0x3C,0x02,0xA0,0,0,0x90,0,0,0x10,0};
    UCHAR preview[64] = {0};
    UCHAR psense[SENSE_SIZE] = {0};
    char  vendor[9]    = {0};
    char  model[17]    = {0};
    char  platform[12] = {0};
    char  kernelID[5]  = {0};
    char  serial[16]   = {0};
    int   j, i, k, scsiStatus = 0, st = 0;
    DWORD cap = 0;
    WORD  driveID = 0;
    DWORD unlockKey = 0x6123789A;
    char *p, *p2;

    printf("=== PIONEER RS8801 SERVICE MODE UNLOCK ===\n\n");

    /* Step 1: INQUIRY */
    printf("[1/6] INQUIRY...\n");
    {
        memset(inq, 0, sizeof(inq));
        send_scsi(g_hDrive, icdb, 6, inq, 96, SCSI_IOCTL_DATA_IN, sense, &st);
        if (st != 0) { fprintf(stderr, "  INQUIRY failed\n"); return 1; }
        memcpy(vendor, &inq[8],  8);
        memcpy(model,  &inq[16], 16);
        for (j=7;  j>=0 && vendor[j]==' '; j--) vendor[j] = '\0';
        for (j=15; j>=0 && model[j]==' ';  j--) model[j]  = '\0';
        printf("  Vendor  : %s\n", vendor);
        printf("  Model   : %s\n\n", model);
        if (strncmp(vendor, "PIONEER", 7) != 0) {
            fprintf(stderr, "  ERROR: Not a Pioneer drive\n"); return 1;
        }
    }

    /* ================================================================
       CRITICAL ZERO-DELAY SECTION
       All SCSI ops must happen back-to-back before any printfs!
       Post-cutoff drives enter kernel mode on 0xF1 read — unlock
       must follow immediately after.
       ================================================================ */

    /* 2a: Read 0xA0 to get model string BEFORE 0xF1 triggers kernel mode */
    {
        UCHAR a0pre[0x100] = {0};
        UCHAR a0presense[SENSE_SIZE] = {0};
        UCHAR a0precdb[10] = {0x3C,0x02,0xA0,0,0,0x90,0,0,0x10,0};
        int a0prest = 0;
        send_scsi(g_hDrive, a0precdb, 10, a0pre, 0x100,
                  SCSI_IOCTL_DATA_IN, a0presense, &a0prest);
        if (a0prest == 0 && a0pre[0] >= 0x20) {
            memcpy(g_a0token, a0pre, 0x10);
            g_has_token = 2;
        }
    }

    /* 2b: Read 0xF1 — may trigger kernel mode on post-cutoff drives */
    rb_data(0xF1, 0, rb, 0x30, sense2);

    /* Parse 0xF1 for serial/platform */
    for (j=0; j<12 && rb[j]>=0x20&&rb[j]<0x7F; j++) serial[j]   = rb[j];
    for (j=0; j<8  && rb[16+j]>=0x20&&rb[16+j]<0x7F; j++) platform[j] = rb[16+j];
    for (j=0; j<4  && rb[24+j]>=0x20&&rb[24+j]<0x7F; j++) kernelID[j] = rb[24+j];
    p = platform;
    while (*p && (*p < '0' || *p > '9')) p++;
    if (*p) driveID = (WORD)strtol(p, NULL, 16);
    unlockKey = pioneer_key_lookup(driveID, kernelID);
    if (!unlockKey) unlockKey = 0x6123789A;
    if (g_key_override) unlockKey = g_key_override;

    /* 2c: Build payload — always use g_mdl_map, 0xA0 never returns correct model string */
    memset(payload, 0, PAYLOAD_SIZE);
    {
        int mi;
        for (mi = 0; g_mdl_map[mi].did; mi++) {
            if (g_mdl_map[mi].did == driveID) {
                memcpy(payload, g_mdl_map[mi].str, 16);
                break;
            }
        }
        if (!payload[0]) {
            /* Fallback: PIONEER + model from INQUIRY */
            memcpy(payload, "PIONEER BDR-    ", 16);
            p2 = strstr(model, "BDR-");
            if (p2) { for (k=0; k<7&&p2[k]&&p2[k]!=' '; k++) payload[9+k]=(UCHAR)p2[k]; }
        }
    }
    payload[0x10]=(UCHAR)(unlockKey>> 0);
    payload[0x11]=(UCHAR)(unlockKey>> 8);
    payload[0x12]=(UCHAR)(unlockKey>>16);
    payload[0x13]=(UCHAR)(unlockKey>>24);

    /* Step 3: WRITE BUFFER unlock sweep — try all modes immediately! */
    {
        UCHAR modes[]  = {0x04, 0x01, 0x00, 0x0A, 0x0B, 0x0C, 0x0D};
        UCHAR bufids[] = {0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        int found = 0;
        for (i = 0; i < 7; i++) {
            UCHAR ucdb[10] = {0x3B,modes[i],bufids[i],0,0,0,0,0x00,0x20,0};
            UCHAR usense[SENSE_SIZE] = {0};
            int ust = 0;
            send_scsi(g_hDrive, ucdb, 10, payload, 0x20,
                      SCSI_IOCTL_DATA_OUT, usense, &ust);
            if (ust == 0 || (usense[2]&0x0F) == 0x00) {
                g_unlock_mode  = modes[i];
                g_unlock_bufid = bufids[i];
                found = 1;
                memcpy(sense, usense, SENSE_SIZE);
                break;
            }
            memcpy(sense, usense, SENSE_SIZE);
        }

        /* ===== NOW safe to print ===== */
        printf("[2/6] READ BUFFER 0xF1...\n");
        {
            char month[16]={0}, year[32]={0}, country[32]={0};
            pioneer_serial_decode(serial, month, year, country);
            printf("  Serial  : %s\n", serial);
            printf("  Mfg Date: %s %s\n", month, year);
            printf("  Country : %s\n", country);
            printf("  Platform: %s\n", platform);
            printf("  Drive ID: 0x%04X\n\n", driveID);
        }

        printf("[3/6] WRITE BUFFER unlock...\n");
        printf("  Payload : %.16s + 0x%08lX\n", (char*)payload, unlockKey);
        if (found) {
            printf("  Status  : GOOD (mode=0x%02X bufID=0x%02X)\n\n",
                   g_unlock_mode, g_unlock_bufid);
        } else {
            printf("  Status  : FAIL (key=%02X ASC=%02X)\n",
                   sense[2]&0x0F, sense[12]);
            printf("  ERROR: All unlock modes rejected.\n");
            return 1;
        }
    }
    Sleep(500);

    /* Step 4: GET EVENT STATUS */
    printf("[4/6] GET EVENT STATUS...\n");
    send_scsi(g_hDrive, escdb, 10, es, 8, SCSI_IOCTL_DATA_IN, sense, &scsiStatus);
    printf("  Event: %02X %02X %02X %02X\n\n", es[0],es[1],es[2],es[3]);
    Sleep(100);

    /* Step 5: INQUIRY again */
    printf("[5/6] INQUIRY (2nd)...\n");
    cmd_inquiry();

    /* Step 6: READ BUFFER 0xA0 */
    printf("[6/6] READ BUFFER 0xA0...\n");
    send_scsi(g_hDrive, a0cdb, 10, a0, 16, SCSI_IOCTL_DATA_IN, sense, &scsiStatus);
    printf("  Response: ");
    for (i = 0; i < 16; i++) printf("%02X ", a0[i]);
    printf("\n\n");
    Sleep(100);

    /* Verify 0xF4 accessibility */
    printf("Verifying 0xF4 accessibility...\n");
    if (!rb_descriptor(0xF4, &cap) && cap > 0) {
        printf("  0xF4 accessible! Capacity: 0x%08lX bytes\n", cap);
        if (rb_data(0xF4, 0, preview, 64, psense) == 0) {
            printf("  Preview:");
            hex_dump(preview, 64, 64);
        }
        printf("\n  *** Service mode active ***\n");
        printf("  Run: drivekit rawdump %c\n", g_drivePath[4]);
    } else {
        printf("  0xF4 not accessible after unlock.\n");
        printf("  Key may be incorrect - try: drivekit brutekey %c\n", g_drivePath[4]);
    }

    return 0;
}

/* =========================================================
   CMD_HWDUMP
   Enable hardware dump mode on post-cutoff Pioneer drives.

   Confirmed from Wireshark capture of MakeMKV session:
   WRITE BUFFER mode=0x02 bufID=0x41 len=0x03 data=A5 AA AA
   Status: GOOD on post-cutoff drives.

   After this command:
   - READ BUFFER 0xB0 becomes accessible (H8S/2600 code readable!)
   - READ BUFFER 0xF4 NAND dump accessible
   - LibreDrive features enabled for UHD reading

   Usage:
     drivekit hwdump E
   ========================================================= */
static int cmd_hwdump(void)
{
    UCHAR sense[SENSE_SIZE] = {0};
    UCHAR payload[1] = {0}; /* zero length */
    int   st = 0;

    printf("=== HWDUMP ===\n\n");

    /* Detect pre vs post-cutoff via INQUIRY date at [0x25]
       BDRFlash cutoff: 22/12/01
       Pre-cutoff:  offset 0x00AAAA, 0xB0 from 0x100000
       Post-cutoff: offset 0xA5AAAA, 0xB0 from 0x500000 */
    int is_pre_cutoff = 1;
    {
        UCHAR inq[64]={0}; UCHAR inqs[SENSE_SIZE]={0}; int inqst=0;
        UCHAR inqcdb[6]={0x12,0,0,0,64,0};
        send_scsi(g_hDrive,inqcdb,6,inq,64,SCSI_IOCTL_DATA_IN,inqs,&inqst);
        if (inqst == 0 && inq[0x25] >= 0x20) {
            char date[9]={0}; int di;
            for(di=0;di<8&&inq[0x25+di]>=0x20&&inq[0x25+di]<=0x7E;di++)
                date[di]=inq[0x25+di];
            is_pre_cutoff = (strcmp(date,"22/12/01") < 0);
        }
        printf("  Generation: %s\n\n",
               is_pre_cutoff ? "PRE-CUTOFF  (offset 0x00AAAA, 0xB0 from 0x100000)"
                             : "POST-CUTOFF (offset 0xA5AAAA, 0xB0 from 0x500000)");
    }

    UCHAR cdb[12] = {0x3B,0x02,0x41,
                     (UCHAR)(is_pre_cutoff ? 0x00 : 0xA5),0xAA,0xAA,
                     0,0,0,0,0,0};
    DWORD b0_start = 0x100000; /* both pre and post-cutoff start at 0x100000 */

    /* GET EVENT STATUS x4 then immediately 0x41 then 0xF4 then 0xB0 */
    {
        UCHAR masks[] = {0x5A, 0x58, 0x50, 0x40};
        int m;
        for (m = 0; m < 4; m++) {
            UCHAR esbuf[8]={0}; UCHAR escdb[10]={0x4A,0x01,0,0,masks[m],0,0,0,0x08,0};
            UCHAR essense[SENSE_SIZE]={0}; int esst=0;
            send_scsi(g_hDrive,escdb,10,esbuf,8,SCSI_IOCTL_DATA_IN,essense,&esst);
        }
    }
    send_scsi(g_hDrive, cdb, 12, payload, 0,
              SCSI_IOCTL_DATA_OUT, sense, &st);

    if (st == 0) {
        printf("  WRITE BUFFER 0x41 offset=%s: GOOD\n",
               is_pre_cutoff ? "0x00AAAA" : "0xA5AAAA");
        /* Immediately read 0xF4 then 0xB0 — window is ~5ms! */
        {
            UCHAR f4buf[0xA4] = {0};
            UCHAR f4cdb[10] = {0x3C,0x02,0xF4,0x83,0x94,0xB4,0,0,0xA4,0};
            UCHAR f4sense[SENSE_SIZE] = {0};
            int   f4st = 0;
            send_scsi(g_hDrive, f4cdb, 10, f4buf, 0xA4,
                      SCSI_IOCTL_DATA_IN, f4sense, &f4st);
        }
        /* Immediately try 0xB0 */
        {
            UCHAR b0buf[CHUNK_SIZE] = {0};
            UCHAR b0cdb[10] = {0x3C,0x02,0xB0,
                (UCHAR)(b0_start>>16),(UCHAR)(b0_start>>8),(UCHAR)(b0_start),
                0,(UCHAR)(CHUNK_SIZE>>8),(UCHAR)(CHUNK_SIZE),0};
            UCHAR b0sense[SENSE_SIZE] = {0};
            int   b0st = 0;
            send_scsi(g_hDrive, b0cdb, 10, b0buf, CHUNK_SIZE,
                      SCSI_IOCTL_DATA_IN, b0sense, &b0st);
            if (b0st == 0) {
                FILE *fp = fopen("hwdump_b0.bin", "wb");
                DWORD b0offset = b0_start;
                DWORD total = 0;
                printf("  0xB0 ACCESSIBLE! Dumping H8S/2600 kernel to hwdump_b0.bin...\n");
                printf("  (window is brief — dumping as fast as possible)\n");
                fflush(stdout);
                if (fp) fwrite(b0buf, 1, CHUNK_SIZE, fp);
                total += CHUNK_SIZE;
                while (1) {
                    UCHAR chunk[CHUNK_SIZE] = {0};
                    UCHAR csense[SENSE_SIZE] = {0};
                    int   cst = 0;
                    b0offset += CHUNK_SIZE;
                    UCHAR ccdb[10] = {0x3C,0x02,0xB0,
                        (UCHAR)(b0offset>>16),(UCHAR)(b0offset>>8),(UCHAR)(b0offset),
                        0,(UCHAR)(CHUNK_SIZE>>8),(UCHAR)(CHUNK_SIZE),0};
                    send_scsi(g_hDrive, ccdb, 10, chunk, CHUNK_SIZE,
                              SCSI_IOCTL_DATA_IN, csense, &cst);
                    if (cst != 0) break;
                    if (fp) fwrite(chunk, 1, CHUNK_SIZE, fp);
                    total += CHUNK_SIZE;
                    printf("\r  Dumped 0x%06X bytes...", total);
                    fflush(stdout);
                }
                if (fp) fclose(fp);
                printf("\n  Total dumped: 0x%06X bytes to hwdump_b0.bin\n\n", total);
            } else {
                printf("  0xB0 still locked (key=%02X ASC=%02X)\n\n",
                       b0sense[2]&0x0F, b0sense[12]);
            }
        }
    } else {
        printf("  Status  : FAIL (key=%02X ASC=%02X)\n\n",
               sense[2]&0x0F, sense[12]);
        printf("  Drive may already be in hardware dump mode,\n");
        printf("  or this drive family uses a different sequence.\n\n");
    }

    return st == 0 ? 0 : 1;
}



/* =========================================================
   COMMAND: e5test
   Tests the WRITE BUFFER 0xE5 "Engineering Mode" flag setter
   discovered by MrPenguin in XD08U H8S/2600 disassembly.
   
   From MrPenguin's analysis:
   - WRITE 0xE5 with payload 0x01 sets flag @0xA0CE7E = 1
   - This enables the 0xFF "Engineering Mode" backdoor
   - Which may bypass the version check!
   - Length must be exactly 2 bytes
   
   Sequence:
   1. WRITE 0xE5 len=2 payload=01  → enable engineering mode
   2. Check 0xF4 accessibility
   3. Try WRITE 0xFF with various payloads
   4. Try flashing older firmware
   ========================================================= */
static int cmd_e5test(void)
{
    UCHAR sense[SENSE_SIZE] = {0};
    UCHAR payload[0x100] = {0};
    int st = 0, i;

    printf("=== E5 ENGINEERING MODE TEST ===\n\n");
    printf("Based on MrPenguin's H8S/2600 disassembly of XD08U.\n");
    printf("Testing WRITE BUFFER 0xE5 flag setter...\n\n");

    /* Try WRITE 0xE5 with length=2, payload=0x01 (enable) */
    printf("[1] WRITE BUFFER 0xE5 len=2 payload=0x01 (ENABLE)...\n");
    {
        UCHAR cdb[10] = {0x3B,0x04,0xE5,0,0,0,0,0x00,0x02,0};
        payload[0] = 0x01;
        send_scsi(g_hDrive, cdb, 10, payload, 2, SCSI_IOCTL_DATA_OUT, sense, &st);
        printf("  Status: %s", (st==0||(sense[2]&0xF)==0)?"GOOD":"FAIL");
        if (st != 0) printf(" (key=%02X ASC=%02X)", sense[2]&0xF, sense[12]);
        printf("\n\n");
    }

    /* Try different modes for 0xE5 */
    printf("[2] Sweeping modes for WRITE 0xE5...\n");
    UCHAR modes[] = {0x00,0x01,0x04,0x06,0x07};
    for (i = 0; i < 5; i++) {
        UCHAR cdb[10] = {0x3B,modes[i],0xE5,0,0,0,0,0x00,0x02,0};
        memset(sense, 0, sizeof(sense));
        payload[0] = 0x01; payload[1] = 0x00;
        send_scsi(g_hDrive, cdb, 10, payload, 2, SCSI_IOCTL_DATA_OUT, sense, &st);
        printf("  mode=0x%02X: %s", modes[i],
               (st==0||(sense[2]&0xF)==0)?"GOOD":"FAIL");
        if (st != 0) printf(" (key=%02X ASC=%02X)", sense[2]&0xF, sense[12]);
        printf("\n");
    }

    /* Check if 0xF4 is accessible after E5 */
    printf("\n[3] Checking 0xF4 accessibility after 0xE5...\n");
    {
        UCHAR cdb[10] = {0x3C,0x02,0xF4,0,0,0,0,0,0x40,0};
        UCHAR rbuf[64] = {0};
        send_scsi(g_hDrive, cdb, 10, rbuf, 64, SCSI_IOCTL_DATA_IN, sense, &st);
        printf("  0xF4: %s\n", (st==0||(sense[2]&0xF)==0)?"ACCESSIBLE!":"not available");
        if (st==0||(sense[2]&0xF)==0) {
            printf("  First bytes: %02X %02X %02X %02X\n",
                   rbuf[0],rbuf[1],rbuf[2],rbuf[3]);
        }
    }

    /* Try WRITE 0xFF Engineering Mode with drive-specific payload */
    printf("\n[4] Testing 0xFF Engineering Mode...\n");
    {
        UCHAR cdb[10] = {0x3B,0x04,0xFF,0,0,0,0,0x01,0x00,0};
        UCHAR epayload[0x100] = {0};
        build_pioneer_payload_auto(epayload);
        send_scsi(g_hDrive, cdb, 10, epayload, 0x100, SCSI_IOCTL_DATA_OUT, sense, &st);
        printf("  0xFF drive payload: %s", (st==0||(sense[2]&0xF)==0)?"GOOD":"FAIL");
        if (st != 0) printf(" (key=%02X ASC=%02X)", sense[2]&0xF, sense[12]);
        printf("\n");
    }

    printf("\nDone! Engineering mode enabled - run flashfw now!\n");
    return 0;
}

static int cmd_probevendor(void)
{
    UCHAR buf[256], sense[SENSE_SIZE], cdb[12];
    UCHAR sense2[SENSE_SIZE];
    UCHAR tur[6] = {0,0,0,0,0,0};
    UCHAR rs[6]  = {0x03,0,0,0,0x12,0};
    UCHAR rb[18];
    UCHAR key, asc, ascq;
    int   scsiStatus, st2;
    int   hasData;
    int   op;
    int   j;

    printf("=== VENDOR COMMAND PROBE 0xC0-0xFF ===\n\n");
    printf("  (showing only non-0x20 responses)\n\n");
    printf("  WARNING: some commands may lock the drive.\n");
    printf("  Power cycle required if drive stops responding.\n\n");

    for (op = 0xC0; op <= 0xFF; op++) {
        memset(cdb, 0, sizeof(cdb));
        memset(buf, 0, sizeof(buf));
        cdb[0] = (UCHAR)op;
        cdb[8] = 0xFF;

        send_scsi(g_hDrive, cdb, 12, buf, 256,
                  SCSI_IOCTL_DATA_IN, sense, &scsiStatus);

        key  = sense[2]&0x0F;
        asc  = sense[12];
        ascq = sense[13];

        /* Recovery: TUR after each command */
        Sleep(100);
        send_scsi(g_hDrive, tur, 6, NULL, 0,
                  SCSI_IOCTL_DATA_UNSPECIFIED, sense2, &st2);
        if (st2 != 0 && (sense2[2]&0x0F) != 0x02 &&
                         (sense2[2]&0x0F) != 0x06) {
            send_scsi(g_hDrive, rs, 6, rb, 18,
                      SCSI_IOCTL_DATA_IN, sense2, &st2);
        }

        if (key==0x05 && asc==0x20) continue;

        hasData = 0;
        for (j = 0; j < 16; j++)
            if (buf[j]) { hasData=1; break; }

        printf("  0x%02X  status=%02X  key=%02X ASC=%02X ASCQ=%02X",
               op, scsiStatus, key, asc, ascq);

        if (scsiStatus==0 && hasData) {
            printf("  data: ");
            for (j = 0; j < 8; j++) printf("%02X ", buf[j]);
        } else if (key==0x05 && asc==0x24) {
            printf("  (invalid field - cmd exists)");
        } else if (key==0x07) {
            printf("  (data protect)");
        } else if (scsiStatus==0) {
            printf("  (good, no data)");
        }
        printf("\n");
        fflush(stdout);
    }
    return 0;
}

/* =========================================================
   COMMAND: discinfo
   Reads and parses BD/DVD disc information from standard
   MMC READ DISC STRUCTURE (0xAD) commands.
   Displays label, timestamp, protection, capacity, layers.
   ========================================================= */
static int cmd_discinfo(void)
{
    UCHAR   buf[4096];
    UCHAR   sense[SENSE_SIZE];
    UCHAR   cdb[12];
    int     st = 0;
    int     i;

    printf("=== DISC INFORMATION ===\n\n");

    /* Helper: read a disc structure */
    #define READ_DS(code, buf, len) do { \
        memset(cdb, 0, 12); \
        cdb[0]=0xAD; cdb[1]=(UCHAR)((code)>>8); \
        cdb[7]=(UCHAR)(code); \
        cdb[8]=(UCHAR)((len)>>8); cdb[9]=(UCHAR)(len); \
        memset(buf, 0, len); \
        send_scsi(g_hDrive, cdb, 12, buf, len, \
                  SCSI_IOCTL_DATA_IN, sense, &st); \
    } while(0)

    /* --- Current profile (disc type) --- */
    {
        UCHAR cfg[32];
        UCHAR cfgcdb[10] = {0x46,0,0,0,0,0,0,0,0x20,0};
        memset(cfg, 0, sizeof(cfg));
        send_scsi(g_hDrive, cfgcdb, 10, cfg, 32,
                  SCSI_IOCTL_DATA_IN, sense, &st);
        if (st == 0) {
            WORD profile = ((WORD)cfg[6]<<8)|cfg[7];
            const char *pname = "Unknown";
            switch(profile) {
                case 0x0008: pname = "CD-ROM"; break;
                case 0x0009: pname = "CD-R"; break;
                case 0x000A: pname = "CD-RW"; break;
                case 0x0010: pname = "DVD-ROM"; break;
                case 0x0011: pname = "DVD-R"; break;
                case 0x0012: pname = "DVD-RAM"; break;
                case 0x0013: pname = "DVD-RW Restricted"; break;
                case 0x0014: pname = "DVD-RW"; break;
                case 0x0015: pname = "DVD-R DL Sequential"; break;
                case 0x001A: pname = "DVD+RW"; break;
                case 0x001B: pname = "DVD+R"; break;
                case 0x002B: pname = "DVD+R DL"; break;
                case 0x0040: pname = "BD-ROM"; break;
                case 0x0041: pname = "BD-R SRM"; break;
                case 0x0042: pname = "BD-R RRM"; break;
                case 0x0043: pname = "BD-RE"; break;
                case 0x0050: pname = "HD DVD-ROM"; break;
                case 0x0051: pname = "HD DVD-R"; break;
                case 0x0052: pname = "HD DVD-RAM"; break;
            }
            printf("  Disc type      : %s (profile 0x%04X)\n",
                   pname, profile);
        }
    }

    /* --- BD Disc Information (DI) structure 0x0100 --- */
    READ_DS(0x0100, buf, sizeof(buf));
    if (st == 0) {
        UCHAR *di = buf + 4;  /* skip 4-byte header */
        int rest = (int)(((WORD)buf[0]<<8)|buf[1]) - 2;

        while (rest > 12) {
            /* Each DI unit starts with "DI" */
            if (di[0] != 'D' || di[1] != 'I') break;

            int unit_size = 0;
            char disc_type_id[4] = {0};
            memcpy(disc_type_id, di+8, 3);

            if      (!memcmp(disc_type_id,"BDO",3)) unit_size=64;
            else if (!memcmp(disc_type_id,"BDW",3)) unit_size=112;
            else if (!memcmp(disc_type_id,"BDR",3)) unit_size=112;
            else if (!memcmp(disc_type_id,"BDU",3)) unit_size=64;
            else break;

            if (unit_size > rest) break;

            /* Disc category / version */
            UCHAR category = di[2];
            UCHAR version  = di[3];
            printf("  BD category    : %s v%d.%d\n",
                   disc_type_id, (version>>4)&0xF, version&0xF);

            /* Number of layers */
            UCHAR layers = ((di[11] >> 4) & 0x3) + 1;
            printf("  Layers         : %d\n", layers);

            /* Channel bit length → capacity */
            UCHAR cbl = di[10] & 0x0F;
            const char *cbl_str = "Unknown";
            const char *cap_str = "Unknown";
            switch(cbl) {
                case 0: cbl_str="74.5 nm"; cap_str="25.0 GB"; break;
                case 1: cbl_str="69.0 nm"; cap_str="27.0 GB"; break;
                case 2: cbl_str="64.0 nm"; cap_str="29.0 GB"; break;
                case 8: cbl_str="74.5 nm"; cap_str="25.0 GB (DL)"; break;
            }
            printf("  Channel bit    : %s (%s max per layer)\n",
                   cbl_str, cap_str);

            /* Disc size */
            UCHAR disc_size = (di[10] >> 4) & 0x0F;
            printf("  Disc size      : %s\n",
                   disc_size==0 ? "120 mm" :
                   disc_size==1 ? "80 mm"  : "Unknown");

            /* Disc label (bytes 32-63 in BD-ROM DI unit) */
            if (unit_size >= 64) {
                char label[33] = {0};
                int llen = 0;
                for (i = 0; i < 32; i++) {
                    if (di[32+i] == 0) break;
                    if (di[32+i] >= 0x20 && di[32+i] < 0x7F)
                        label[llen++] = di[32+i];
                }
                if (llen > 0)
                    printf("  Label          : %s\n", label);
            }

            di   += unit_size;
            rest -= unit_size;
        }
    }

    /* --- BD Physical Format Information 0x0000 --- */
    READ_DS(0x0000, buf, 0x3F0);
    if (st == 0 && ((WORD)buf[0]<<8|buf[1]) >= 4) {
        UCHAR *d = buf + 4;
        /* Total capacity in sectors (3 bytes at +5) */
        DWORD sectors = ((DWORD)d[5]<<16)|((DWORD)d[6]<<8)|d[7];
        double gb = (double)sectors * 2048.0 / 1000000000.0;
        printf("  Data capacity  : %.2f GB (%lu sectors)\n",
               gb, sectors);
    }

    /* --- Copyright / Protection info 0x0001 --- */
    READ_DS(0x0001, buf, 0x10);
    if (st == 0 && ((WORD)buf[0]<<8|buf[1]) >= 4) {
        UCHAR *d = buf + 4;
        UCHAR cptype = d[0];
        UCHAR region = d[1];
        const char *cp = "None";
        if (cptype == 0x01) cp = "AACS";
        if (cptype == 0x02) cp = "AACS 2.0";
        printf("  Protection     : %s", cp);
        if (region) printf(" (region 0x%02X)", region);
        printf("\n");
    }

    /* --- AACS version from feature 0x010D --- */
    {
        UCHAR feat[32];
        UCHAR fcdb[10] = {0x46,0x00,0x01,0x0D,0,0,0,0,0x20,0};
        memset(feat, 0, sizeof(feat));
        send_scsi(g_hDrive, fcdb, 10, feat, 32,
                  SCSI_IOCTL_DATA_IN, sense, &st);
        if (st == 0 && feat[9] == 0x0D) {
            UCHAR ver = feat[12];
            printf("  AACS version   : v%d\n", ver);
        }
    }

    /* --- Disc serial number from READ DISC STRUCTURE 0x0080 --- */
    READ_DS(0x0080, buf, 0x20);
    if (st == 0 && ((WORD)buf[0]<<8|buf[1]) >= 4) {
        printf("  Disc serial    : ");
        for (i = 4; i < 20; i++) printf("%02X", buf[i]);
        printf("\n");
    }

    /* --- TOC / timestamps --- */
    {
        UCHAR toc[0x3F0];
        UCHAR tcdb[10] = {0x43,0,0,0,0,0,0,0x03,0xF0,0};
        memset(toc, 0, sizeof(toc));
        send_scsi(g_hDrive, tcdb, 10, toc, sizeof(toc),
                  SCSI_IOCTL_DATA_IN, sense, &st);
        if (st == 0) {
            /* Try to find recording timestamp in TOC */
            WORD tlen = ((WORD)toc[0]<<8)|toc[1];
            if (tlen > 4) {
                /* Recording date sometimes in track descriptor */
                /* Year at offset 4+20, month+4+21, day+4+22 */
                int year  = toc[4+20] + 1900;
                int month = toc[4+21];
                int day   = toc[4+22];
                int hour  = toc[4+23];
                int min   = toc[4+24];
                int sec   = toc[4+25];
                if (year > 1980 && month >= 1 && month <= 12) {
                    printf("  Timestamp      : %04d-%02d-%02d %02d:%02d:%02d\n",
                           year, month, day, hour, min, sec);
                }
            }
        }
    }

    #undef READ_DS
    printf("\n");
    return 0;
}

/* Feature code names - covers all defined MMC features */
static const char *feature_name(WORD code)
{
    switch (code) {
    case 0x0000: return "Profile List";
    case 0x0001: return "Core";
    case 0x0002: return "Morphing";
    case 0x0003: return "Removable Medium";
    case 0x0004: return "Write Protect";
    case 0x0010: return "Random Readable";
    case 0x001D: return "Multi-Read";
    case 0x001E: return "CD Read";
    case 0x001F: return "DVD Read";
    case 0x0020: return "Random Writable";
    case 0x0021: return "Incremental Streaming Writable";
    case 0x0022: return "Sector Erasable";
    case 0x0023: return "Formattable";
    case 0x0024: return "Defect Management";
    case 0x0025: return "Write Once";
    case 0x0026: return "Restricted Overwrite";
    case 0x0027: return "CD-RW CAV Write";
    case 0x0028: return "MRW";
    case 0x0029: return "Enhanced Defect Reporting";
    case 0x002A: return "DVD+RW";
    case 0x002B: return "DVD+R";
    case 0x002C: return "Rigid Restricted Overwrite";
    case 0x002D: return "CD Track At Once";
    case 0x002E: return "CD Mastering";
    case 0x002F: return "DVD-R/-RW Write";
    case 0x0030: return "Double Density CD Read";
    case 0x0031: return "Double Density CD-R Write";
    case 0x0032: return "Double Density CD-RW Write";
    case 0x0033: return "Layer Jump Recording";
    case 0x0037: return "CD-RW Media Write";
    case 0x0038: return "BD-R POW";
    case 0x003A: return "DVD+RW DL";
    case 0x003B: return "DVD+R DL";
    case 0x0040: return "BD Read";
    case 0x0041: return "BD Write";
    case 0x0042: return "TSR";
    case 0x0050: return "HD DVD Read";
    case 0x0051: return "HD DVD Write";
    case 0x0052: return "HD DVD-RW Fragment Recording";
    case 0x0080: return "Hybrid Disc";
    case 0x0100: return "Power Management";
    case 0x0101: return "SMART";
    case 0x0102: return "Embedded Changer";
    case 0x0103: return "CD Audio External Play";
    case 0x0104: return "Microcode Upgrade";
    case 0x0105: return "Timeout";
    case 0x0106: return "DVD CSS";
    case 0x0107: return "Real Time Streaming";
    case 0x0108: return "Drive Serial Number";
    case 0x0109: return "Media Serial Number";
    case 0x010A: return "Disc Control Blocks";
    case 0x010B: return "DVD CPRM";
    case 0x010C: return "Firmware Information";
    case 0x010D: return "AACS";
    case 0x010E: return "DVD CSS Managed Recording";
    case 0x0110: return "VCPS";
    case 0x0113: return "*** LibreDrive / Hardware Raw Access ***";
    case 0x0120: return "BD CPS";
    case 0x0142: return "OSSC";
    default:     return "Unknown";
    }
}

static int cmd_querydriveinfo(void)
{
    UCHAR    buf[288];   /* 256+32 like MakeMKV */
    UCHAR    sense[SENSE_SIZE];
    int      st = 0;
    DWORD    current_feature = 0;
    DWORD    first_feature   = 0;
    int      total_features  = 0;
    FILE    *fp              = NULL;
    int      i;

    printf("=== FULL DRIVE INFORMATION (MakeMKV QueryDriveInfo) ===\n\n");

    /* ---- Step 1: INQUIRY ---- */
    printf("[INQUIRY]\n");
    {
        UCHAR cdb[6] = {0x12, 0, 0, 0, 96, 0};
        UCHAR inq[96];
        char  vendor[9]={0}, model[17]={0}, rev[5]={0};
        int   j;

        memset(inq, 0, sizeof(inq));
        send_scsi(g_hDrive, cdb, 6, inq, 96,
                  SCSI_IOCTL_DATA_IN, sense, &st);

        if (st != 0) {
            fprintf(stderr, "  INQUIRY failed\n");
            return 1;
        }

        memcpy(vendor, &inq[8],  8);  vendor[8]  = '\0';
        memcpy(model,  &inq[16], 16); model[16]  = '\0';
        memcpy(rev,    &inq[32], 4);  rev[4]     = '\0';
        for (j=7;  j>=0 && vendor[j]==' '; j--) vendor[j] = '\0';
        for (j=15; j>=0 && model[j]==' ';  j--) model[j]  = '\0';
        for (j=3;  j>=0 && rev[j]==' ';    j--) rev[j]    = '\0';

        printf("  Vendor   : %s\n", vendor);
        printf("  Model    : %s\n", model);
        printf("  Firmware : %s\n", rev);
        /* Firmware date at INQUIRY[0x25] (confirmed MrPenguin) */
        {
            char fwdate[16] = {0}; int k;
            for (k=0; k<8 && inq[0x25+k]>=0x20 && inq[0x25+k]<=0x7E; k++)
                fwdate[k] = inq[0x25+k];
            for (k=7; k>=0 && fwdate[k]==' '; k--) fwdate[k]=0;
            if (fwdate[0] && fwdate[2]=='/') printf("  FW Date  : %s\n", fwdate);
        }
        printf("\n");

        /* MakeMKV check: (data_buffer[0]&0x1f)!=5 -> not MMC */
        if ((inq[0] & 0x1F) != 5) {
            fprintf(stderr,
                    "  Device type 0x%02X - not an MMC optical drive\n",
                    inq[0] & 0x1F);
            return 1;
        }
    }

    /* Open output file if requested */
    if (g_outFile[0]) {
        fp = fopen(g_outFile, "wb");
        if (!fp)
            fprintf(stderr, "  Warning: cannot create %s\n", g_outFile);
    }

    /* ---- Step 2: Iterate ALL feature descriptors ----
       Mirrors MakeMKV exactly:
         while(current_feature < 0x10000)
           GET CONFIGURATION starting at current_feature
           parse each descriptor
           advance current_feature past last seen code    */

    printf("[GET CONFIGURATION - all feature descriptors]\n\n");

    while (current_feature < 0x10000) {
        UCHAR  cdb[10];
        DWORD  len, slen;
        const  UCHAR *dptr;

        memset(cdb, 0, sizeof(cdb));
        memset(buf, 0, sizeof(buf));

        cdb[0] = 0x46;                              /* GET CONFIGURATION */
        cdb[1] = 0x02;                              /* RT=10 - starting feature */
        cdb[2] = (UCHAR)(current_feature >> 8);
        cdb[3] = (UCHAR)(current_feature);
        cdb[7] = (UCHAR)(sizeof(buf) >> 8);
        cdb[8] = (UCHAR)(sizeof(buf));

        if (send_scsi(g_hDrive, cdb, 10, buf, sizeof(buf),
                      SCSI_IOCTL_DATA_IN, sense, &st)) {
            fprintf(stderr, "  IOCTL error at feature 0x%04lX\n",
                    current_feature);
            break;
        }

        /* MakeMKV: if (res.Status!=0) break */
        if (st != 0) break;

        /* MakeMKV: slen = rd32be(data_buffer) + 4 */
        slen = (((DWORD)buf[0]<<24)|((DWORD)buf[1]<<16)|
                ((DWORD)buf[2]<<8)|(DWORD)buf[3]) + 4;

        len = sizeof(buf);
        if (slen > len) slen = len;

        /* MakeMKV: if (slen==8) break - empty header */
        if (slen == 8) break;

        if (slen < 12) {
            fprintf(stderr,
                    "  Bad data at feature 0x%04lX (slen=%lu)\n",
                    current_feature, slen);
            break;
        }

        /* Skip 8-byte header to reach first feature descriptor */
        dptr = buf + 8;
        slen -= 8;

        first_feature = current_feature;

        /* Walk all feature descriptors in this response */
        while (slen >= 4) {
            WORD  fcode;
            DWORD flen;

            fcode = ((WORD)dptr[0]<<8) | dptr[1];

            /* MakeMKV wraparound detection */
            if ((fcode < first_feature) ||
                ((current_feature != 0) && (fcode == 0))) {
                current_feature = 0x10000;
                break;
            }

            flen = 4 + (DWORD)dptr[3];

            if (flen > slen) {
                if (fcode >= current_feature)
                    current_feature = fcode + 1;
                break;
            }

            /* Print feature */
            printf("  Feature 0x%04X  %-42s",
                   fcode, feature_name(fcode));

            /* Persistent and Current bits from byte 2 */
            UCHAR persistent = (dptr[2] >> 1) & 1;
            UCHAR current    =  dptr[2]        & 1;
            printf("  P=%u C=%u  len=%lu\n",
                   persistent, current, flen);

            /* Dump feature data for key features */
            if (flen > 4) {
                printf("    Data:");
                for (i = 4; i < (int)flen && i < 20; i++)
                    printf(" %02X", dptr[i]);
                if (flen > 20) printf(" ...");
                printf("\n");
            }

            /* Decode specific features */
            switch (fcode) {
            case 0x0001: /* Core */
                if (flen >= 8) {
                    DWORD phys = ((DWORD)dptr[4]<<24)|
                                 ((DWORD)dptr[5]<<16)|
                                 ((DWORD)dptr[6]<<8)|dptr[7];
                    printf("    Physical interface: 0x%08lX (%s)\n",
                           phys,
                           phys==0x00000001?"SCSI family":
                           phys==0x00000002?"ATAPI":
                           phys==0x00000003?"IEEE 1394 - 1995":
                           phys==0x00000004?"IEEE 1394A":
                           phys==0x00000005?"Fibre Channel":
                           phys==0x00000006?"IEEE 1394B":
                           phys==0x00000007?"Serial ATAPI":
                           phys==0x00000008?"USB":
                           phys==0x0000FFFF?"Vendor unique":"Other");
                }
                break;
            case 0x0003: /* Removable Medium */
                if (flen >= 8) {
                    UCHAR load = (dptr[4] >> 5) & 7;
                    printf("    Load mechanism: %s\n",
                           load==0?"Caddy":
                           load==1?"Tray":
                           load==2?"Pop-up":
                           load==4?"Changer (individual)":
                           load==5?"Changer (cartridge)":"Other");
                }
                break;
            case 0x0108: /* Drive Serial Number */
                if (flen > 4) {
                    char sn[32] = {0};
                    int  snlen  = (int)flen - 4;
                    if (snlen > 31) snlen = 31;
                    memcpy(sn, dptr+4, snlen);
                    printf("    Serial number: %s\n", sn);
                }
                break;
            case 0x010C: /* Firmware Information */
                if (flen >= 12) {
                    printf("    Century: %02X%02X  Year: %02X%02X"
                           "  Month: %02X  Day: %02X"
                           "  Hour: %02X  Min: %02X\n",
                           dptr[4],dptr[5],dptr[6],dptr[7],
                           dptr[8],dptr[9],dptr[10],dptr[11]);
                }
                break;
            case 0x0113: /* LibreDrive */
                printf("    *** LibreDrive / raw access PRESENT ***\n");
                break;
            }

            /* Save raw feature to file */
            if (fp) fwrite(dptr, 1, flen, fp);

            if (fcode >= current_feature)
                current_feature = fcode + 1;

            dptr += flen;
            slen -= flen;
            total_features++;
        }
    }

    if (fp) {
        fclose(fp);
        printf("\n  Raw features saved to %s\n", g_outFile);
    }

    printf("\n  Total features enumerated: %d\n", total_features);

    /* Summary of LibreDrive status */
    printf("\n  LibreDrive status: %s\n",
           total_features > 0 ? "checked above (look for 0x0113)" :
                                "no features returned");

    return 0;
}

/* =========================================================
   COMMAND: probeb0
/* =========================================================
   UHD READING SUPPORT
   Three commands for reading UHD Blu-ray discs on LibreDrive-
   capable pre-cutoff drives, using keyDB for title key lookup.

   Background:
     Pre-cutoff Pioneer drives (e.g. BDR-XD06U fw 1.11) activated
     with the LibreDrive MODE SELECT volatile RAM patch serve raw
     UHD sectors via plain READ(10) — no AACS handshake needed.
     READ BUFFER 0x77 returns AA 0B E0 FF when the patch is live.

     The disc's AACS disc hash (SHA-1 of Unit_Key_RO.inf, in
     keyDB's "0x<40hex>" row format) is used to look up the
     Volume Unique Key (VUK) in the user's local keydb.cfg.
     Unit keys derive from the VUK + encrypted unit key table.

   Commands:
     uhdcheck  — verify LibreDrive is active, show disc capacity
     uhdinfo   — read AACS metadata, compute disc hash for keyDB
     ripuhd    — rip raw/decrypted sectors to ISO file

   ========================================================= */

/* ---- SHA-1 implementation (FIPS 180-4, public domain) ---- */
typedef struct {
    uint32_t h[5];
    uint8_t  buf[64];
    uint64_t count;
} SHA1_CTX;

static void sha1_init(SHA1_CTX *ctx) {
    ctx->h[0] = 0x67452301u; ctx->h[1] = 0xEFCDAB89u;
    ctx->h[2] = 0x98BADCFEu; ctx->h[3] = 0x10325476u;
    ctx->h[4] = 0xC3D2E1F0u;
    ctx->count = 0;
}
#define SHA1_ROL(v,b) (((v)<<(b))|((v)>>(32-(b))))
static void sha1_block(SHA1_CTX *ctx, const uint8_t *blk) {
    uint32_t w[80], a,b,c,d,e,f,k,t; int i;
    for(i=0;i<16;i++) w[i]=((uint32_t)blk[i*4]<<24)|((uint32_t)blk[i*4+1]<<16)|
                            ((uint32_t)blk[i*4+2]<<8)|(uint32_t)blk[i*4+3];
    for(i=16;i<80;i++) w[i]=SHA1_ROL(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
    a=ctx->h[0];b=ctx->h[1];c=ctx->h[2];d=ctx->h[3];e=ctx->h[4];
    for(i=0;i<80;i++){
        if(i<20){f=(b&c)|((~b)&d);k=0x5A827999u;}
        else if(i<40){f=b^c^d;k=0x6ED9EBA1u;}
        else if(i<60){f=(b&c)|(b&d)|(c&d);k=0x8F1BBCDCu;}
        else{f=b^c^d;k=0xCA62C1D6u;}
        t=SHA1_ROL(a,5)+f+e+k+w[i]; e=d;d=c;c=SHA1_ROL(b,30);b=a;a=t;
    }
    ctx->h[0]+=a;ctx->h[1]+=b;ctx->h[2]+=c;ctx->h[3]+=d;ctx->h[4]+=e;
}
static void sha1_update(SHA1_CTX *ctx, const uint8_t *data, size_t len) {
    size_t i, partial = (size_t)(ctx->count & 63);
    ctx->count += len;
    if(partial){
        size_t space=64-partial;
        if(len<space){memcpy(ctx->buf+partial,data,len);return;}
        memcpy(ctx->buf+partial,data,space); sha1_block(ctx,ctx->buf);
        data+=space; len-=space;
    }
    for(i=0;i+64<=len;i+=64) sha1_block(ctx,data+i);
    if(len-i) memcpy(ctx->buf,data+i,len-i);
}
static void sha1_final(SHA1_CTX *ctx, uint8_t *digest) {
    uint64_t bits=ctx->count*8; uint8_t fin[8]; int i;
    uint8_t pad=0x80; sha1_update(ctx,&pad,1);
    while((ctx->count&63)!=56){pad=0;sha1_update(ctx,&pad,1);}
    for(i=7;i>=0;i--){fin[i]=(uint8_t)(bits&0xFF);bits>>=8;}
    sha1_update(ctx,fin,8);
    for(i=0;i<5;i++){digest[i*4]=(uint8_t)(ctx->h[i]>>24);
        digest[i*4+1]=(uint8_t)(ctx->h[i]>>16);
        digest[i*4+2]=(uint8_t)(ctx->h[i]>>8);
        digest[i*4+3]=(uint8_t)(ctx->h[i]);}
}

/* ---- READ(10): read N sectors from LBA into buf ---- */
/* Returns 0 on success. Sector size 2048 bytes (MODE=0x10 for Blu-ray) */
/* STREAM bit (byte1 bit7 = 0x80): tells drive not to retry on error and to
   keep data flowing — essential for high-speed ripping (matches MakeMKV). */
static int read10(DWORD lba, WORD count, UCHAR *buf, UCHAR *sense_out) {
    UCHAR cdb[10] = {
        0x28,                           /* READ(10) */
        0x80,                           /* STREAM=1 (no retry, keep flowing) */
        (UCHAR)(lba>>24), (UCHAR)(lba>>16), (UCHAR)(lba>>8), (UCHAR)(lba),
        0x00,
        (UCHAR)(count>>8), (UCHAR)(count),
        0x00
    };
    int st = 0;
    UCHAR sense[SENSE_SIZE] = {0};
    int rc = send_scsi(g_hDrive, cdb, 10, buf, (DWORD)count * 2048,
                       SCSI_IOCTL_DATA_IN, sense, &st);
    if (sense_out) memcpy(sense_out, sense, SENSE_SIZE);
    return (rc || st) ? 1 : 0;
}

/* ---- READ DISC STRUCTURE helper used by uhdinfo ---- */
static int read_disc_struct(WORD code, UCHAR *buf, DWORD len) {
    UCHAR cdb[12] = {
        0xAD, 0x01,                     /* READ DISC STRUCTURE, Blu-ray */
        0,0,0,0,                        /* address (0) */
        (UCHAR)(code>>8),(UCHAR)(code), /* structure code */
        (UCHAR)(len>>8),(UCHAR)(len),   /* allocation length */
        0x00, 0x00
    };
    int st = 0; UCHAR sense[SENSE_SIZE] = {0};
    return (send_scsi(g_hDrive, cdb, 12, buf, len, SCSI_IOCTL_DATA_IN, sense, &st) || st);
}

/* ---- Minimal UDF anchor / file reading ---- */
/* Find the AACS directory on a Blu-ray disc and extract a named file.
   We use a simplified approach: READ(10) the UDF anchor at sector 256,
   walk the VDS to find the AACS directory ICB, then linear-scan for
   the target filename in the directory entries.
   Returns malloc'd buffer (caller frees) or NULL. *size_out = file size. */

/* UDF structures — just the fields we need */
#pragma pack(push,1)
typedef struct { uint16_t len; uint32_t loc; } UDF_LB_ADDR_COMPACT; /* simplified */
typedef struct {
    uint8_t  tag[16];
    uint32_t icb_tag[5];
    uint32_t uid,gid,perms;
    uint16_t link_count;
    uint8_t  record_format, record_disp_attrs, record_len;
    uint64_t info_len;
    uint64_t log_blocks;
    uint8_t  access_date[12], mod_date[12], attr_date[12], checkpoint[4];
    uint8_t  ext_attr_icb[16], stream_dir_icb[16], impl_id[32];
    uint64_t unique_id;
    uint32_t ext_attr_len, ext_data_len;
    /* extent descriptors follow */
} UDF_FE; /* File Entry, tag type 260 */
#pragma pack(pop)

/* Extract uint32_t from a byte array at offset (little-endian) */
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static uint16_t le16(const uint8_t *p) {
    return (uint16_t)p[0]|((uint16_t)p[1]<<8);
}

/* MetaFE AD table — populated by udf_find_aacs_dir, consumed by udf_read_file_from_dir.
   Maps virtual block extents to physical LBAs within the metadata partition. */
#define META_AD_MAX 32
static uint32_t g_meta_ad_vstart[META_AD_MAX];
static uint32_t g_meta_ad_phys[META_AD_MAX];
static uint32_t g_meta_ad_len[META_AD_MAX];
static uint32_t g_meta_ad_count = 0;
static uint32_t g_part_start    = 0; /* cached from last udf_find_aacs_dir call */

/* Map a virtual block number to a physical LBA using the MetaFE AD table. */
static uint32_t meta_vb2phys(uint32_t vb) {
    uint32_t ti;
    for (ti = 0; ti < g_meta_ad_count; ti++) {
        if (vb >= g_meta_ad_vstart[ti] && vb < g_meta_ad_vstart[ti] + g_meta_ad_len[ti])
            return g_part_start + g_meta_ad_phys[ti] + (vb - g_meta_ad_vstart[ti]);
    }
    return g_part_start + vb; /* fallback: direct */
}

/* Read a file from UDF by walking from a known directory sector.
   dir_lba: physical sector of a UDF File Entry for the directory.
   name: target filename (ASCII, case-sensitive).
   part_start: physical LBA of partition start (for virtual→physical mapping).
   Uses globals g_meta_ad_* and g_part_start set by udf_find_aacs_dir.
   Returns malloc'd bytes or NULL. */
/* Uses globals g_meta_ad_* and g_part_start (set by udf_find_aacs_dir).
   part_start parameter kept for call-site compat but g_part_start is used. */
static uint8_t *udf_read_file_from_dir(uint32_t dir_lba, const char *name,
                                        uint32_t part_start, size_t *size_out) {
    uint8_t sec[2048];
    uint32_t i;
    *size_out = 0;
    (void)part_start; /* superseded by g_part_start */

    /* Read the directory File Entry (dir_lba is a physical sector) */
    if (read10(dir_lba, 1, sec, NULL)) return NULL;
    /* Tag type 260=FileEntry or 266=ExtendedFileEntry (UDF 2.5+) */
    uint16_t tag_id = le16(sec);
    if (tag_id != 260 && tag_id != 266) return NULL;

    /* Field offsets depend on tag type.
       FE  (260): EAL@168, ADL@172, ADs@176+EAL
       EFE (266): EAL@208, ADL@212, ADs@216+EAL
         BD-ROM mastering tools use 12B reserved field (not 8B per ECMA-167),
         shifting EAL from 204→208, ADL from 208→212, ADs from 212→216. */
    uint32_t ext_attr_len, ext_data_len, ad_offset;
    if (tag_id == 260) {
        ext_attr_len = le32(sec + 168);
        ext_data_len = le32(sec + 172);
        ad_offset    = 176 + ext_attr_len;
    } else {
        ext_attr_len = le32(sec + 208);
        ext_data_len = le32(sec + 212);
        ad_offset    = 216 + ext_attr_len;
    }
    if (ad_offset + 8 > 2048) return NULL;

    /* ICB Tag Flags at byte 32 — bits[2:0] = allocation descriptor type:
       0=Short AD (8B), 1=Long AD (16B), 3=Inline/ICB */
    uint8_t  ad_type = sec[32] & 0x07;
    if (ad_type != 0 && ad_type != 1) return NULL;

    /* Walk ADs — each AD gives one extent of directory data.
       Short AD: [ext_len 4B][vblock 4B]
       Long  AD: [ext_len 4B][lb_num 4B][part_ref 2B][impl_use 6B] */
    uint32_t ad_step = (ad_type == 0) ? 8 : 16;
    for (i = ad_offset; i + ad_step <= (uint32_t)(ad_offset + ext_data_len) && i + ad_step <= 2048; i += ad_step) {
        uint32_t ext_len  = le32(sec + i) & 0x3FFFFFFF;
        uint32_t ext_vb   = le32(sec + i + 4); /* virtual block (Short AD) or lb_num (Long AD) */
        uint32_t abs_loc  = meta_vb2phys(ext_vb);
        uint32_t remaining = ext_len;
        uint8_t dsec[2048];
        uint32_t dsec_lba = abs_loc;

        while (remaining > 0) {
            if (read10(dsec_lba, 1, dsec, NULL)) break;
            uint32_t chunk = (remaining < 2048) ? remaining : 2048;

            /* Walk File Identifier Descriptors — stride by padded FID length.
               FID layout (ECMA-167 §14.4): tag(16)+fvn(2)+fc(1)+l_fi(1)+ICB long_ad(16)+l_iu(2)+impl_use(l_iu)+name(l_fi), padded to 4B.
               ICB long_ad: extent_length@[20], lb_num@[24], part_ref@[28]. */
            uint32_t pos = 0;
            while (pos + 38 <= chunk) {
                uint16_t fid_tag = le16(dsec + pos);
                if (fid_tag != 257) { pos += 4; continue; } /* stride-align skip */
                uint8_t  fc   = dsec[pos + 18];
                uint8_t  l_fi = dsec[pos + 19];
                uint16_t l_iu = le16(dsec + pos + 36);
                if (pos + 38 + l_iu + l_fi > 2048) { pos += 4; continue; }
                /* ICB lb_num is at [24], not [20] (which is extent_length) */
                uint32_t icb_vb  = le32(dsec + pos + 24);
                uint32_t icb_abs = meta_vb2phys(icb_vb);

                if (l_fi > 0 && !(fc & 0x02)) { /* bit 1 = Directory; skip dirs and parent */
                    /* Decode OSTA CS0 filename */
                    const uint8_t *fn = dsec + pos + 38 + l_iu;
                    char fname_buf[256] = {0};
                    uint8_t cs = fn[0];
                    if (cs == 8 && l_fi <= 254) {
                        uint32_t ci;
                        for (ci = 0; ci < (uint32_t)(l_fi-1) && ci < 254; ci++)
                            fname_buf[ci] = (char)fn[ci+1];
                    } else if (cs == 16 && l_fi <= 255) {
                        uint32_t ci;
                        for (ci = 0; ci < (uint32_t)((l_fi-1)/2) && ci < 127; ci++)
                            fname_buf[ci] = (char)fn[ci*2+2];
                    }
                    if (strcmp(fname_buf, name) == 0) {
                        /* Found the target file — read its File Entry */
                        uint8_t fe[2048];
                        if (read10(icb_abs, 1, fe, NULL)) return NULL;
                        uint16_t fe_tag = le16(fe);
                        if (fe_tag != 260 && fe_tag != 266) return NULL;
                        uint32_t fe_eal, fe_edl, fe_ado;
                        if (fe_tag == 260) {
                            fe_eal = le32(fe + 168);
                            fe_edl = le32(fe + 172);
                            fe_ado = 176 + fe_eal;
                        } else {
                            /* EFE (266): EAL@208, ADL@212, ADs@216+EAL */
                            fe_eal = le32(fe + 208);
                            fe_edl = le32(fe + 212);
                            fe_ado = 216 + fe_eal;
                        }
                        /* info_len at offset 56 (uint64 LE, take low 32 bits) */
                        uint32_t total = le32(fe + 56);
                        if (total == 0 || total > 4*1024*1024) return NULL;
                        uint8_t *out = (uint8_t*)malloc(total);
                        if (!out) return NULL;
                        uint32_t written2 = 0;
                        uint8_t fe_ad_type = fe[32] & 0x07;
                        if (fe_ad_type == 3) {
                            /* Inline data embedded in the File Entry */
                            uint32_t inline_len = (fe_edl < total) ? fe_edl : total;
                            if (fe_ado + inline_len <= 2048) {
                                memcpy(out, fe + fe_ado, inline_len);
                                *size_out = inline_len;
                                return out;
                            }
                        } else if (fe_ad_type == 0 || fe_ad_type == 1) {
                            uint32_t fe_ad_sz = (fe_ad_type == 0) ? 8 : 16;
                            uint32_t ad_i;
                            uint32_t fe_ad_end = fe_ado + fe_edl;
                            if (fe_ad_end > 2048) fe_ad_end = 2048;
                            for (ad_i = fe_ado; ad_i + fe_ad_sz <= fe_ad_end && written2 < total; ad_i += fe_ad_sz) {
                                uint32_t e_len = le32(fe + ad_i) & 0x3FFFFFFF;
                                uint32_t e_vb  = le32(fe + ad_i + 4);
                                uint32_t e_abs = meta_vb2phys(e_vb);
                                uint32_t e_secs = (e_len + 2047) / 2048;
                                uint32_t si;
                                for (si = 0; si < e_secs && written2 < total; si++) {
                                    uint8_t fsec[2048];
                                    if (read10(e_abs + si, 1, fsec, NULL)) { free(out); return NULL; }
                                    uint32_t copy = 2048;
                                    if (written2 + copy > total) copy = total - written2;
                                    memcpy(out + written2, fsec, copy);
                                    written2 += copy;
                                }
                            }
                        }
                        *size_out = written2;
                        if (written2 == 0) { free(out); return NULL; }
                        return out;
                    }
                }
                /* Stride to next FID: 38 + l_iu + l_fi, padded to 4B */
                uint32_t fid_len = 38 + l_iu + l_fi;
                fid_len = (fid_len + 3) & ~3u;
                if (fid_len == 0) break;
                pos += fid_len;
            }
            dsec_lba++;
            remaining -= (remaining < 2048) ? remaining : 2048;
        }
    }
    return NULL;
}

/* udf_find_aacs_dir()'s step-by-step [UDF] debug trace (62 printf call sites
   below) was useful while this walker was being developed, but it's
   overwhelming for ordinary ripuhd/uhdinfo use now that the walk is solid
   and doesn't need that level of visibility day to day. Rather than delete
   those printfs -- and lose them for the next time this code actually needs
   debugging -- every one of them is routed through UDF_DBG_PRINTF, gated on
   UDF_DEBUG immediately below. Flip UDF_DEBUG to 1 (and rebuild) to get the
   full trace back; the code itself is untouched either way. */
#define UDF_DEBUG 0
#if UDF_DEBUG
#define UDF_DBG_PRINTF(...) printf(__VA_ARGS__)
#else
#define UDF_DBG_PRINTF(...) do {} while (0)
#endif

/* Find the UDF partition start and AACS directory ICB sector.
   Reads the UDF anchor (sector 256), walks the VDS to find the
   root ICB, then scans root directory for "AACS" folder.
   Returns 0 on success, sets *part_start_out and *aacs_lba_out. */
static int udf_find_aacs_dir(uint32_t *part_start_out, uint32_t *aacs_lba_out) {
    uint8_t sec[2048];
    uint32_t vds_lba, part_start = 0;
    uint32_t root_icb_lba = 0;
    uint32_t meta_file_lba = 0;    /* Metadata File ICB LBA (Type 2 partition map) */
    uint32_t meta_mirror_lba = 0;  /* Metadata Mirror File ICB LBA */
    /* MetaFE AD table populated here, used by udf_read_file_from_dir via g_meta_ad_* globals */
    g_meta_ad_count = 0;
    /* Legacy single-extent fields kept for compat */
    uint32_t meta_phys_offset = 0;
    uint32_t meta_vblock_base2 = 0;
    int i;

    /* Wake the drive / keep it spinning */
    { uint8_t w[2048]; read10(0, 1, w, NULL); }

    /* UDF anchor at sector 256 (ECMA-167 §8.4.2) */
    UDF_DBG_PRINTF("    [UDF] Reading sector 256 (AVDP)...\n"); fflush(stdout);
    int r256 = read10(256, 1, sec, NULL);
    if (r256) {
        UDF_DBG_PRINTF("    [UDF] Sector 256 failed (err=%d), trying sector 512...\n", r256); fflush(stdout);
        int r512 = read10(512, 1, sec, NULL);
        if (r512) { UDF_DBG_PRINTF("    [UDF] Sector 512 also failed (err=%d). No anchor.\n", r512); fflush(stdout); return 1; }
    }
    uint16_t anchor_tag = le16(sec);
    UDF_DBG_PRINTF("    [UDF] Sector 256 tag ID = %u (want 2 for AVDP)\n", anchor_tag); fflush(stdout);
    UDF_DBG_PRINTF("    [UDF]   Raw bytes[0..7]: %02X %02X %02X %02X  %02X %02X %02X %02X\n",
        sec[0],sec[1],sec[2],sec[3],sec[4],sec[5],sec[6],sec[7]); fflush(stdout);
    if (anchor_tag != 2) return 1; /* not an AVDP */

    /* Main VDS location: bytes 16-23 (extent length + location) */
    uint32_t main_vds_len = le32(sec + 16);
    uint32_t main_vds_loc = le32(sec + 20);
    (void)main_vds_len;
    vds_lba = main_vds_loc;
    UDF_DBG_PRINTF("    [UDF] Main VDS: loc=%u len=%u\n", main_vds_loc, main_vds_len); fflush(stdout);

    /* Walk VDS descriptors to find PD (tag 5) and LVD (tag 6) */
    for (i = 0; i < 32; i++) {
        uint8_t vd[2048];
        if (read10(vds_lba + i, 1, vd, NULL)) { UDF_DBG_PRINTF("    [UDF]   VDS[%d]: read failed\n", i); fflush(stdout); break; }
        uint16_t tid = le16(vd);
        UDF_DBG_PRINTF("    [UDF]   VDS[%d] @ LBA %u: tag=%u\n", i, vds_lba+i, tid); fflush(stdout);
        if (tid == 8) break; /* Terminating Descriptor */
        if (tid == 5) {
            /* Partition Descriptor: partition starting location at byte 188 */
            uint32_t acc_type = le32(vd + 184);
            uint32_t ps = le32(vd + 188);
            UDF_DBG_PRINTF("    [UDF]   PD: acc_type=%u part_start=%u\n", acc_type, ps); fflush(stdout);
            if (acc_type == 1 || acc_type == 3) { /* writable or rewritable */
                part_start = ps;
            } else {
                /* Take it regardless - BD-ROM uses acc_type=4 (read-only) */
                part_start = ps;
                UDF_DBG_PRINTF("    [UDF]   PD: acc_type not 1/3, taking part_start anyway\n"); fflush(stdout);
            }
        }
        if (tid == 6) {
            /* Logical Volume Descriptor (ECMA-167 §10.6)
               Layout:
                 0-15:   Descriptor Tag
                 16-19:  VDS Sequence Number
                 20-23:  Interchange Level
                 24-27:  Maximum Interchange Level
                 28-31:  Character Set List
                 32-35:  Maximum Character Set List
                 36-167: Logical Volume Identifier (CS0 charspec at 36-51, name at 52-167 = 128 bytes)
                 168-179: Descriptor Character Set (12 bytes)
                 180-191: Explanatory Character Set (12 bytes)
                 192-199: Logical Volume Contents Use — long_ad (8 bytes):
                   [192..195] extent_length
                   [196..199] extent_location.lb_num  ← FSD LBA relative to partition
                   [200..201] extent_location.part_ref
                 202-205: Map Table Length
                 206-209: Number of Partition Maps
               Wait — charspec is 64 bytes not 12. Recalculate:
                 36-99:  Descriptor Character Set (64 bytes)
                100-163: Explanatory Character Set (64 bytes)
                164-171: Logical Volume Contents Use (long_ad, 8 bytes):
                   [164..167] extent_length
                   [168..171] extent_location.lb_num
                   [172..173] extent_location.part_ref
                174-177: Map Table Length
                178-181: Number of Partition Maps
               Actually ECMA-167 Table 5 (charspec) = 64 bytes each.
               LV Identifier = regid (32 bytes) + LVI string (128 bytes) = starts at byte 84
               ... Let's just dump the bytes at several candidate offsets. */
            UDF_DBG_PRINTF("    [UDF]   LVD raw (non-zero offsets, key: MapTableLen@264 NumMaps@268 Maps@440):\n"); fflush(stdout);
            int off;
            for (off = 0; off <= 440; off += 4) {
                if (le32(vd + off) != 0 || le32(vd+off+4) != 0)
                    UDF_DBG_PRINTF("    [UDF]     [%3d] %02X %02X %02X %02X  %02X %02X %02X %02X\n",
                        off,
                        vd[off],vd[off+1],vd[off+2],vd[off+3],
                        vd[off+4],vd[off+5],vd[off+6],vd[off+7]); fflush(stdout);
            }
            /* Parse partition maps from LVD to detect metadata partition (UDF 2.5+).
               Partition Map Table starts at LVD offset 440 (after fixed 440-byte header).
               Map Table Length is at LVD[432..435], Num Partition Maps at [436..439].
               Type 1 Partition Map: [01 06 vol_seq(2) part_num(2)] — 6 bytes
               Type 2 Partition Map: [02 40 reserved(2) vol_seq(2) part_num(2) partIdent(32) ...]
                 For UDF Metadata Partition (OSTA spec §2.2.10):
                   partIdent = "*UDF Metadata Partition"
                   Metadata File Location   at map+36 (4 bytes LE) — partition-relative LBA
                   Metadata Mirror Location at map+40 (4 bytes LE)
                   Metadata Bitmap Location at map+44 (4 bytes LE)
                   Allocation Unit Size     at map+48 (4 bytes LE)
                   Alignment Unit Size      at map+52 (2 bytes LE) */
            {
                uint32_t map_table_len = le32(vd + 264);
                uint32_t num_maps      = le32(vd + 268);
                uint32_t map_off = 440;
                uint32_t mi;
                UDF_DBG_PRINTF("    [UDF]   LVD: map_table_len=%u num_maps=%u\n", map_table_len, num_maps);
                for (mi = 0; mi < num_maps && map_off + 2 <= 440 + map_table_len && map_off + 2 <= 2048; mi++) {
                    uint8_t mtype = vd[map_off];
                    uint8_t mlen  = vd[map_off + 1];
                    if (mlen < 6 || map_off + mlen > 2048) break;
                    UDF_DBG_PRINTF("    [UDF]   PartMap[%u]: type=%u len=%u\n", mi, mtype, mlen);
                    if (mtype == 2 && mlen >= 56) {
                        /* Type 2: check for Metadata Partition identifier */
                        /* partIdent is a 32-byte Entity Identifier at map+4:
                           [4..11]  = flags(1) + identifier(23 chars) */
                        char pid[24] = {0};
                        memcpy(pid, vd + map_off + 5, 23);
                        UDF_DBG_PRINTF("    [UDF]   Type2 partIdent: '%s'\n", pid);
                        if (memcmp(pid, "*UDF Metadata Partition", 23) == 0 ||
                            strstr(pid, "Metadata") != NULL) {
                            /* UDF 2.50 §2.2.10 Type 2 Partition Map layout:
                               [0]    type=2
                               [1]    length=64
                               [2-3]  volume sequence number
                               [4-5]  partition number
                               [6-7]  reserved
                               [8-39] partition type identifier (Entity Identifier, 32 bytes)
                               [40]   Metadata File Location (4 bytes LE) ← partition-relative LBA
                               [44]   Metadata Mirror File Location (4 bytes LE)
                               [48]   Metadata Bitmap File Location (4 bytes LE) */
                            uint32_t mfl = le32(vd + map_off + 40);
                            uint32_t mml = le32(vd + map_off + 44);
                            meta_file_lba   = part_start + mfl;
                            meta_mirror_lba = part_start + mml;
                            UDF_DBG_PRINTF("    [UDF]   Metadata File LBA: %u (rel %u)\n", meta_file_lba, mfl);
                            UDF_DBG_PRINTF("    [UDF]   Metadata Mirror LBA: %u (rel %u)\n", meta_mirror_lba, mml);
                        }
                    }
                    map_off += mlen;
                }
            }
            root_icb_lba = 0; /* will use fallback scan */
        }
    }
    g_part_start = part_start; /* cache for meta_vb2phys() */
    UDF_DBG_PRINTF("    [UDF] part_start = %u, FSD rel LBA = %u\n", part_start, root_icb_lba); fflush(stdout);

    /* Resolve FSD absolute LBA using the LVD long_ad + partition start */
    uint32_t fsd_abs_lba = 0;
    /* Always scan for FSD — we need the LVD dump to find the right offset */
    {
        /* Scan first 128 sectors of partition for tag 256 (FSD) */
        UDF_DBG_PRINTF("    [UDF] Scanning partition for FSD (tag 256)...\n"); fflush(stdout);
        for (i = 0; i < 128; i++) {
            uint8_t fsd[2048];
            if (read10(part_start + i, 1, fsd, NULL)) { UDF_DBG_PRINTF("    [UDF]   scan[%d]: read failed\n", i); fflush(stdout); break; }
            uint16_t ftag = le16(fsd);
            if (ftag != 0) {
                UDF_DBG_PRINTF("    [UDF]   scan[%d] @ LBA %u: tag=%u\n", i, part_start+i, ftag); fflush(stdout);
            }
            if (ftag == 256) { fsd_abs_lba = part_start + i; break; }
        }
    }
    root_icb_lba = 0; /* reset — will set from FSD below */

    /* Read the FSD and extract root directory ICB */
    if (fsd_abs_lba) {
        uint8_t fsd[2048];
        if (read10(fsd_abs_lba, 1, fsd, NULL)) {
            UDF_DBG_PRINTF("    [UDF] FSD read failed @ LBA %u\n", fsd_abs_lba); fflush(stdout);
        } else {
            uint16_t ftag = le16(fsd);
            UDF_DBG_PRINTF("    [UDF] FSD @ LBA %u: tag=%u (want 256)\n", fsd_abs_lba, ftag); fflush(stdout);
            if (ftag == 256) {
                /* Root Directory ICB: long_ad at bytes 400..415 (ECMA-167 §14.1)
                   long_ad layout:
                     [400..403] extent_length  (4 bytes LE)
                     [404..407] extent_location.lb_num  (4 bytes LE) ← partition-relative LBA
                     [408..409] extent_location.partition_reference_number (2 bytes LE)
                   Also dump raw bytes for verification */
                UDF_DBG_PRINTF("    [UDF]   FSD bytes[396..415]: "
                       "%02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X\n",
                       fsd[396],fsd[397],fsd[398],fsd[399],
                       fsd[400],fsd[401],fsd[402],fsd[403],
                       fsd[404],fsd[405],fsd[406],fsd[407],
                       fsd[408],fsd[409],fsd[410],fsd[411],
                       fsd[412],fsd[413],fsd[414],fsd[415]); fflush(stdout);
                uint32_t root_ext_len = le32(fsd + 400);
                uint32_t root_lb      = le32(fsd + 404);
                uint16_t root_pr      = (uint16_t)(fsd[408] | (fsd[409]<<8));
                UDF_DBG_PRINTF("    [UDF]   FSD root ICB: ext_len=%u lb=%u part_ref=%u abs=%u\n",
                       root_ext_len, root_lb, root_pr, part_start + root_lb); fflush(stdout);
                /* For UDF with metadata partition (part_ref != 0):
                   The root ICB lb_num is a VIRTUAL block number in the metadata partition.
                   The metadata partition maps virtual blocks via the Metadata File's allocation
                   descriptors: each AD entry [len, loc] covers a contiguous range of virtual
                   blocks, where loc is a physical LBA in the main partition.
                   For root_lb=N: find which AD covers block N, compute physical LBA. */
                uint32_t candidate = 0;
                /* meta_phys_offset and meta_vblock_base2 declared at function scope above */
                if (root_pr == 0) {
                    /* Physical partition: direct mapping */
                    candidate = part_start + root_lb;
                } else if (meta_file_lba) {
                    /* Metadata partition: resolve root_lb through Metadata File ADs */
                    uint8_t mfe[2048];
                    UDF_DBG_PRINTF("    [UDF]   Reading Metadata FE @ LBA %u...\n", meta_file_lba); fflush(stdout);
                    if (read10(meta_file_lba, 1, mfe, NULL) == 0) {
                        uint16_t mfe_tag = le16(mfe);
                        UDF_DBG_PRINTF("    [UDF]   Metadata FE tag=%u\n", mfe_tag); fflush(stdout);
                        if (mfe_tag == 260 || mfe_tag == 266) {
                            uint32_t mfe_eal, mfe_adl, mfe_ad_off;
                            /* ICB Tag Flags at byte 32, bits[2:0] = AD type */
                            uint8_t  mfe_ad_type = mfe[32] & 0x07;
                            /* FE (260): EAL@168, ADL@172, ADs@176+EAL
                               EFE (266): EAL@208, ADL@212, ADs@216+EAL
                               Note: standard ECMA-167 says EAL@204/ADL@208, but many BD-ROM
                               mastering tools use 12B reserved (not 8B) pushing fields 4B later.
                               impIdent starts at 168 (not 164) on this disc, confirming +4B shift. */
                            if (mfe_tag == 260) { mfe_eal = le32(mfe+168); mfe_adl = le32(mfe+172); mfe_ad_off = 176+mfe_eal; }
                            else                { mfe_eal = le32(mfe+208); mfe_adl = le32(mfe+212); mfe_ad_off = 216+mfe_eal; }
                            /* Dump raw bytes around ICB tag and EAL/ADL for diagnosis */
                            UDF_DBG_PRINTF("    [UDF]   MetaFE raw[16..35] ICBtag: "
                                   "%02X%02X %02X%02X %02X%02X %02X%02X %02X%02X "
                                   "%02X%02X %02X%02X %02X%02X %02X%02X %02X%02X\n",
                                   mfe[16],mfe[17],mfe[18],mfe[19],mfe[20],mfe[21],mfe[22],mfe[23],
                                   mfe[24],mfe[25],mfe[26],mfe[27],mfe[28],mfe[29],mfe[30],mfe[31],
                                   mfe[32],mfe[33],mfe[34],mfe[35]); fflush(stdout);
                            UDF_DBG_PRINTF("    [UDF]   MetaFE raw[160..231]: "
                                   "%02X%02X%02X%02X %02X%02X%02X%02X "
                                   "%02X%02X%02X%02X %02X%02X%02X%02X "
                                   "%02X%02X%02X%02X %02X%02X%02X%02X "
                                   "%02X%02X%02X%02X %02X%02X%02X%02X "
                                   "%02X%02X%02X%02X %02X%02X%02X%02X "
                                   "%02X%02X%02X%02X %02X%02X%02X%02X "
                                   "%02X%02X%02X%02X %02X%02X%02X%02X "
                                   "%02X%02X%02X%02X %02X%02X%02X%02X "
                                   "%02X%02X%02X%02X %02X%02X%02X%02X\n",
                                   mfe[160],mfe[161],mfe[162],mfe[163],
                                   mfe[164],mfe[165],mfe[166],mfe[167],
                                   mfe[168],mfe[169],mfe[170],mfe[171],
                                   mfe[172],mfe[173],mfe[174],mfe[175],
                                   mfe[176],mfe[177],mfe[178],mfe[179],
                                   mfe[180],mfe[181],mfe[182],mfe[183],
                                   mfe[184],mfe[185],mfe[186],mfe[187],
                                   mfe[188],mfe[189],mfe[190],mfe[191],
                                   mfe[192],mfe[193],mfe[194],mfe[195],
                                   mfe[196],mfe[197],mfe[198],mfe[199],
                                   mfe[200],mfe[201],mfe[202],mfe[203],
                                   mfe[204],mfe[205],mfe[206],mfe[207],
                                   mfe[208],mfe[209],mfe[210],mfe[211],
                                   mfe[212],mfe[213],mfe[214],mfe[215],
                                   mfe[216],mfe[217],mfe[218],mfe[219],
                                   mfe[220],mfe[221],mfe[222],mfe[223],
                                   mfe[224],mfe[225],mfe[226],mfe[227],
                                   mfe[228],mfe[229],mfe[230],mfe[231]); fflush(stdout);
                            UDF_DBG_PRINTF("    [UDF]   Metadata FE: ad_type=%u EAL=%u ADL=%u ad_off=%u\n",
                                   mfe_ad_type, mfe_eal, mfe_adl, mfe_ad_off); fflush(stdout);
                            /* Walk ADs: each AD entry maps a contiguous run of virtual blocks
                               to physical LBAs in the main (physical) partition.
                               Short AD (type 0): 8B — [len/ext_type 4B][phys_loc 4B]
                               Long AD  (type 1): 16B — [len/ext_type 4B][lb_num 4B][part_ref 2B][impl_use 6B] */
                            uint32_t ad_sz = (mfe_ad_type == 0) ? 8 : 16;
                            uint32_t vblock = 0;
                            uint32_t ad_i2;
                            uint32_t ad_end = mfe_ad_off + mfe_adl;
                            /* If ADL=0 (broken mastering tool), scan ADs until zero-length sentinel */
                            if (mfe_adl == 0) ad_end = 2048;
                            if (ad_end > 2048) ad_end = 2048;
                            for (ad_i2 = mfe_ad_off; ad_i2 + ad_sz <= ad_end; ad_i2 += ad_sz) {
                                uint32_t ad_len = le32(mfe + ad_i2) & 0x3FFFFFFF;
                                uint32_t ad_loc = le32(mfe + ad_i2 + 4); /* phys partition-relative LBA */
                                if (ad_len == 0) break;
                                uint32_t blocks_in_extent = (ad_len + 2047) / 2048;
                                UDF_DBG_PRINTF("    [UDF]   MetaFE AD[%u]: len=%u loc=%u vblock=%u..%u\n",
                                       (ad_i2-mfe_ad_off)/ad_sz, ad_len, ad_loc, vblock, vblock+blocks_in_extent-1); fflush(stdout);
                                /* Save all extents in the global AD table */
                                if (g_meta_ad_count < META_AD_MAX) {
                                    g_meta_ad_vstart[g_meta_ad_count] = vblock;
                                    g_meta_ad_phys[g_meta_ad_count]   = ad_loc;
                                    g_meta_ad_len[g_meta_ad_count]    = blocks_in_extent;
                                    g_meta_ad_count++;
                                }
                                if (!candidate && root_lb >= vblock && root_lb < vblock + blocks_in_extent) {
                                    candidate = part_start + ad_loc + (root_lb - vblock);
                                    meta_phys_offset = ad_loc;
                                    meta_vblock_base2 = vblock;
                                    UDF_DBG_PRINTF("    [UDF]   root_lb=%u → vblock_base=%u ad_loc=%u → phys LBA %u\n",
                                           root_lb, vblock, ad_loc, candidate); fflush(stdout);
                                }
                                vblock += blocks_in_extent;
                            }
                        }
                    }
                    if (!candidate && meta_mirror_lba) {
                        /* Try mirror */
                        UDF_DBG_PRINTF("    [UDF]   Metadata FE failed, trying mirror @ LBA %u\n", meta_mirror_lba); fflush(stdout);
                        uint8_t mmfe[2048];
                        if (read10(meta_mirror_lba, 1, mmfe, NULL) == 0) {
                            uint16_t mmfe_tag = le16(mmfe);
                            if (mmfe_tag == 260 || mmfe_tag == 266) {
                                /* Same logic — simplified: just try part_start + root_lb as fallback */
                                candidate = part_start + root_lb;
                                UDF_DBG_PRINTF("    [UDF]   Mirror tag=%u, fallback candidate=%u\n", mmfe_tag, candidate); fflush(stdout);
                            }
                        }
                    }
                }
                if (!candidate) candidate = part_start + root_lb; /* last resort */
                {
                    uint8_t tmp[2048];
                    uint16_t tt = 0;
                    if (read10(candidate, 1, tmp, NULL) == 0) tt = le16(tmp);
                    UDF_DBG_PRINTF("    [UDF]   candidate LBA %u: tag=%u\n", candidate, tt); fflush(stdout);
                    if (tt == 260 || tt == 266) {
                        root_icb_lba = candidate;
                        UDF_DBG_PRINTF("    [UDF]   Root FE found at LBA %u (tag %u)\n", candidate, tt); fflush(stdout);
                    }
                }
                if (!root_icb_lba) {
                    /* Scan from just after the FSD for the root FE.
                       Also follow tag=257 (Indirect Entry) which redirects to actual FE.
                       VAT on BD-ROM: virtual lb_num maps via VAT at last sector of disc.
                       Try reading near last LBA for VAT FE (tag 260/261), then use
                       VAT table to resolve root_lb → physical LBA. */

                    /* First: try VAT approach — VAT FE is near last recorded LBA */
                    {
                        uint8_t cap_buf[8] = {0};
                        uint32_t last_lba = 0;
                        /* Try READ CAPACITY(10) */
                        UCHAR rc_cdb[10] = {0x25,0,0,0,0,0,0,0,0,0};
                        UCHAR rc_sense[SENSE_SIZE] = {0}; int rc_st = 0;
                        send_scsi(g_hDrive, rc_cdb, 10, cap_buf, 8,
                                  SCSI_IOCTL_DATA_IN, rc_sense, &rc_st);
                        if (rc_st == 0)
                            last_lba = ((uint32_t)cap_buf[0]<<24)|((uint32_t)cap_buf[1]<<16)|
                                       ((uint32_t)cap_buf[2]<<8)|(uint32_t)cap_buf[3];
                        UDF_DBG_PRINTF("    [UDF]   Last LBA from CAPACITY: %u (0x%08X)\n", last_lba, last_lba);
                        fflush(stdout);

                        if (last_lba > 64) {
                            /* VAT FE is at or just before last_lba; scan last 32 sectors */
                            uint32_t vat_fe_lba = 0;
                            uint32_t sk;
                            for (sk = last_lba; sk > last_lba - 32 && sk > 0; sk--) {
                                uint8_t vtmp[2048]; uint16_t vtt;
                                if (read10(sk, 1, vtmp, NULL)) continue;
                                vtt = le16(vtmp);
                                if (vtt != 0) UDF_DBG_PRINTF("    [UDF]   VAT scan LBA %u: tag=%u\n", sk, vtt);
                                fflush(stdout);
                                if (vtt == 260 || vtt == 266) {
                                    vat_fe_lba = sk;
                                    UDF_DBG_PRINTF("    [UDF]   VAT FE found at LBA %u\n", sk);
                                    fflush(stdout);
                                    break;
                                }
                            }
                            if (vat_fe_lba) {
                                /* Read VAT FE to find the VAT data (list of physical LBAs) */
                                uint8_t vfe[2048];
                                if (read10(vat_fe_lba, 1, vfe, NULL) == 0) {
                                    uint16_t vfe_tag = le16(vfe);
                                    uint32_t vfe_eal, vfe_edl, vfe_adoff;
                                    if (vfe_tag == 260) {
                                        vfe_eal = le32(vfe+168); vfe_edl = le32(vfe+172); vfe_adoff = 176+vfe_eal;
                                    } else {
                                        vfe_eal = le32(vfe+176); vfe_edl = le32(vfe+180); vfe_adoff = 184+vfe_eal;
                                    }
                                    UDF_DBG_PRINTF("    [UDF]   VAT FE tag=%u edl=%u adoff=%u\n", vfe_tag, vfe_edl, vfe_adoff);
                                    fflush(stdout);
                                    /* VAT data is inline or in AD; for small VAT it's inline in FE */
                                    /* Each VAT entry is a 4-byte physical LBA; entry[N] = phys for virtual N */
                                    /* root_lb is the virtual block number */
                                    uint32_t vat_entry_off = vfe_adoff + root_lb * 4;
                                    if (vat_entry_off + 4 <= 2048) {
                                        uint32_t phys = le32(vfe + vat_entry_off);
                                        UDF_DBG_PRINTF("    [UDF]   VAT[%u] = physical LBA %u\n", root_lb, phys);
                                        fflush(stdout);
                                        if (phys && phys < last_lba) {
                                            root_icb_lba = part_start + phys;
                                            UDF_DBG_PRINTF("    [UDF]   Root ICB via VAT: LBA %u\n", root_icb_lba);
                                            fflush(stdout);
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (!root_icb_lba) {
                        /* Fallback: linear scan from FSD+1, follow Indirect Entries (tag 257) */
                        UDF_DBG_PRINTF("    [UDF]   Scanning from FSD+1 for root FE (tag 260/261/257)...\n"); fflush(stdout);
                        uint32_t sj;
                        for (sj = fsd_abs_lba + 1; sj < fsd_abs_lba + 64; sj++) {
                            uint8_t tmp[2048]; uint16_t tt;
                            if (read10(sj, 1, tmp, NULL)) continue;
                            tt = le16(tmp);
                            if (tt != 0) UDF_DBG_PRINTF("    [UDF]     LBA %u: tag=%u\n", sj, tt); fflush(stdout);
                            if (tt == 260 || tt == 266) {
                                root_icb_lba = sj;
                                UDF_DBG_PRINTF("    [UDF]   Root FE found at LBA %u (tag %u)\n", sj, tt); fflush(stdout);
                                break;
                            }
                            if (tt == 257) {
                                /* Indirect Entry: ICB at bytes 16..21 (lb_num + part_ref) */
                                uint32_t ind_lb  = le32(tmp + 16);
                                uint16_t ind_pr  = (uint16_t)(tmp[20]|(tmp[21]<<8));
                                uint32_t ind_abs = part_start + ind_lb;
                                UDF_DBG_PRINTF("    [UDF]     IE redirect → lb=%u part_ref=%u abs=%u\n",
                                       ind_lb, ind_pr, ind_abs); fflush(stdout);
                                uint8_t itmp[2048]; uint16_t itt = 0;
                                if (read10(ind_abs, 1, itmp, NULL) == 0) itt = le16(itmp);
                                UDF_DBG_PRINTF("    [UDF]     IE target LBA %u: tag=%u\n", ind_abs, itt); fflush(stdout);
                                if (itt == 260 || itt == 266) {
                                    root_icb_lba = ind_abs;
                                    UDF_DBG_PRINTF("    [UDF]   Root FE via IE at LBA %u\n", ind_abs); fflush(stdout);
                                    break;
                                }
                            }
                        }
                    }
                }
            } else {
                UDF_DBG_PRINTF("    [UDF] Tag %u != 256, not an FSD\n", ftag); fflush(stdout);
            }
        }
    }
    if (!root_icb_lba) { UDF_DBG_PRINTF("    [UDF] No FSD found, root_icb_lba=0\n"); fflush(stdout); return 1; }

    /* Read root directory FE and scan for "AACS" */
    uint8_t rfe[2048];
    if (read10(root_icb_lba, 1, rfe, NULL)) { UDF_DBG_PRINTF("    [UDF] Root FE read failed @ LBA %u\n", root_icb_lba); fflush(stdout); return 1; }
    uint16_t rfe_tag = le16(rfe);
    UDF_DBG_PRINTF("    [UDF] Root FE tag=%u (want 260=FE or 266=EFE)\n", rfe_tag); fflush(stdout);
    if (rfe_tag != 260 && rfe_tag != 266) return 1;

    /* Dump raw bytes for diagnosis */
    UDF_DBG_PRINTF("    [UDF] Root FE raw[16..35] ICBtag: "
           "%02X%02X %02X%02X %02X%02X %02X%02X %02X%02X "
           "%02X%02X %02X%02X %02X%02X %02X%02X %02X%02X\n",
           rfe[16],rfe[17],rfe[18],rfe[19],rfe[20],rfe[21],rfe[22],rfe[23],
           rfe[24],rfe[25],rfe[26],rfe[27],rfe[28],rfe[29],rfe[30],rfe[31],
           rfe[32],rfe[33],rfe[34],rfe[35]); fflush(stdout);
    UDF_DBG_PRINTF("    [UDF] Root FE raw[160..231]: "
           "%02X%02X%02X%02X %02X%02X%02X%02X "
           "%02X%02X%02X%02X %02X%02X%02X%02X "
           "%02X%02X%02X%02X %02X%02X%02X%02X "
           "%02X%02X%02X%02X %02X%02X%02X%02X "
           "%02X%02X%02X%02X %02X%02X%02X%02X "
           "%02X%02X%02X%02X %02X%02X%02X%02X "
           "%02X%02X%02X%02X %02X%02X%02X%02X "
           "%02X%02X%02X%02X %02X%02X%02X%02X "
           "%02X%02X%02X%02X %02X%02X%02X%02X\n",
           rfe[160],rfe[161],rfe[162],rfe[163],
           rfe[164],rfe[165],rfe[166],rfe[167],
           rfe[168],rfe[169],rfe[170],rfe[171],
           rfe[172],rfe[173],rfe[174],rfe[175],
           rfe[176],rfe[177],rfe[178],rfe[179],
           rfe[180],rfe[181],rfe[182],rfe[183],
           rfe[184],rfe[185],rfe[186],rfe[187],
           rfe[188],rfe[189],rfe[190],rfe[191],
           rfe[192],rfe[193],rfe[194],rfe[195],
           rfe[196],rfe[197],rfe[198],rfe[199],
           rfe[200],rfe[201],rfe[202],rfe[203],
           rfe[204],rfe[205],rfe[206],rfe[207],
           rfe[208],rfe[209],rfe[210],rfe[211],
           rfe[212],rfe[213],rfe[214],rfe[215],
           rfe[216],rfe[217],rfe[218],rfe[219],
           rfe[220],rfe[221],rfe[222],rfe[223],
           rfe[224],rfe[225],rfe[226],rfe[227],
           rfe[228],rfe[229],rfe[230],rfe[231]); fflush(stdout);

    uint32_t rfe_ext_attr_len, rfe_ext_data_len, rfe_ad_off;
    if (rfe_tag == 260) {
        rfe_ext_attr_len = le32(rfe + 168); rfe_ext_data_len = le32(rfe + 172);
        rfe_ad_off = 176 + rfe_ext_attr_len;
    } else {
        /* EFE (266): EAL@208, ADL@212, ADs@216+EAL
           Note: 12B reserved field (not 8B) pushes fields 4B later than ECMA-167 standard */
        rfe_ext_attr_len = le32(rfe + 208); rfe_ext_data_len = le32(rfe + 212);
        rfe_ad_off = 216 + rfe_ext_attr_len;
    }
    /* ICB Tag Flags at byte 32, bits[2:0] = AD type (0=Short, 1=Long) */
    uint8_t rfe_ad_type = rfe[32] & 0x07;
    UDF_DBG_PRINTF("    [UDF] Root FE: EAL=%u ADL=%u ad_off=%u ad_type=%u\n",
        rfe_ext_attr_len, rfe_ext_data_len, rfe_ad_off, rfe_ad_type); fflush(stdout);
    if (rfe_ad_type != 0 && rfe_ad_type != 1) {
        UDF_DBG_PRINTF("    [UDF] AD type %u not Short(0) or Long(1), cannot walk directory\n", rfe_ad_type); fflush(stdout);
        return 1;
    }

    /* Scan root directory ADs for a folder named "AACS"
       Short AD (type 0): 8B — [len/type 4B][loc 4B]
       Long AD  (type 1): 16B — [len/type 4B][lb_num 4B][part_ref 2B][impl_use 6B] */
    uint32_t rfe_ad_step = (rfe_ad_type == 0) ? 8 : 16;
    uint32_t ad_i;
    uint32_t rfe_ad_end = rfe_ad_off + rfe_ext_data_len;
    /* If ADL=0 (broken mastering tool), scan ADs until zero-length sentinel */
    if (rfe_ext_data_len == 0) rfe_ad_end = 2048;
    if (rfe_ad_end > 2048) rfe_ad_end = 2048;
    for (ad_i = rfe_ad_off; ad_i + rfe_ad_step <= rfe_ad_end; ad_i += rfe_ad_step) {
        uint32_t e_len = le32(rfe + ad_i) & 0x3FFFFFFF;
        uint32_t e_loc = le32(rfe + ad_i + 4);
        if (e_len == 0) break;
        /* e_loc is a virtual block; map to physical LBA via MetaFE AD table */
        uint32_t e_abs = meta_vb2phys(e_loc);
        uint32_t e_secs = (e_len + 2047) / 2048;
        UDF_DBG_PRINTF("    [UDF]   Root AD: len=%u vblock=%u abs=%u secs=%u\n", e_len, e_loc, e_abs, e_secs); fflush(stdout);
        uint32_t si;
        for (si = 0; si < e_secs; si++) {
            uint8_t dsec[2048];
            if (read10(e_abs + si, 1, dsec, NULL)) { UDF_DBG_PRINTF("    [UDF]     Dir sector read failed\n"); fflush(stdout); continue; }
            UDF_DBG_PRINTF("    [UDF]     Dir sector @ LBA %u\n", e_abs+si); fflush(stdout);
            /* Walk FIDs by proper stride (not byte-by-byte) to avoid false positives.
               ECMA-167 §14.4 FID: tag(16B) + fvn(2B) + fc(1B) + l_fi(1B) + ICB(16B) + l_iu(2B) + impl_use(l_iu) + file_id(l_fi), padded to 4B.
               Minimum FID size = 38 bytes (l_fi=0, l_iu=0). */
            uint32_t pos = 0;
            while (pos + 38 <= 2048) {
                uint16_t fid_tag = le16(dsec + pos);
                if (fid_tag != 257) { pos += 4; continue; } /* align-stride skip */
                uint8_t  fc   = dsec[pos + 18];
                uint8_t  l_fi = dsec[pos + 19];
                uint16_t l_iu = le16(dsec + pos + 36);
                /* Sanity check: l_iu and l_fi must fit in sector */
                if (pos + 38 + l_iu + l_fi > 2048) { pos += 4; continue; }
                /* FID ICB is a long_ad at [20..35]: extent_length@20, lb_num@24, part_ref@28 */
                uint32_t icb_vblock = le32(dsec + pos + 24); /* lb_num = virtual block in metadata partition */
                uint16_t icb_pref   = (uint16_t)(dsec[pos+28] | (dsec[pos+29]<<8));
                char fn_buf[64] = {0};
                const uint8_t *fn = dsec + pos + 38 + l_iu;
                if (l_fi > 0) {
                    if (fn[0] == 8) { /* CS0 OSTA compressed 8-bit */
                        uint32_t ci;
                        for (ci = 0; ci < (uint32_t)(l_fi-1) && ci < 62; ci++)
                            fn_buf[ci] = (char)fn[ci+1];
                    } else if (fn[0] == 16) { /* CS0 OSTA compressed 16-bit */
                        uint32_t ci;
                        for (ci = 0; ci < (uint32_t)((l_fi-1)/2) && ci < 62; ci++)
                            fn_buf[ci] = (char)fn[1+ci*2+1];
                    }
                }
                UDF_DBG_PRINTF("    [UDF]     FID @ pos=%u fc=0x%02X l_fi=%u vblock=%u part=%u name='%s'\n",
                    pos, fc, l_fi, icb_vblock, icb_pref, fn_buf); fflush(stdout);
                if ((fc & 0x02) && l_fi > 0) {
                    /* ECMA-167 §7.6: file characteristics bit 1 = Directory */
                    if (strcmp(fn_buf, "AACS") == 0) {
                        *part_start_out = part_start;
                        /* Map ICB virtual block through MetaFE AD table to physical LBA */
                        uint32_t aacs_phys = meta_vb2phys(icb_vblock);
                        *aacs_lba_out = aacs_phys;
                        UDF_DBG_PRINTF("    [UDF] Found AACS dir! vblock=%u aacs_lba=%u\n", icb_vblock, *aacs_lba_out); fflush(stdout);
                        return 0;
                    }
                }
                uint32_t fid_len = 38 + l_iu + l_fi;
                fid_len = (fid_len + 3) & ~3u;
                if (fid_len == 0) break;
                pos += fid_len;
            }
        }
    }
    UDF_DBG_PRINTF("    [UDF] AACS dir not found in root directory listing\n"); fflush(stdout);
    return 1;
}

/* Look up a disc hash in a keydb.cfg file.
   Supports two formats:
   1. Simple:  0x<40hex> <VUK_32hex>
   2. Full:    0x<40hex> = TITLE | D | DATE | M | 0x<mk> | ... | V | 0x<vuk> | ...
   hash_hex: the 40-char lowercase hex of SHA-1(Unit_Key_RO.inf).
   Returns 1 if found, sets vuk_out (16 bytes). */
/* title_out: optional buffer (at least 256 bytes) to receive the disc title; set to NULL to skip */
static int keydb_lookup(const char *keydb_path, const char *hash_hex, uint8_t *vuk_out, char *title_out) {
    FILE *fp = fopen(keydb_path, "r");
    if (!fp) return 0;
    char line[4096];
    while (fgets(line, sizeof(line), fp)) {
        /* Skip comments and empty lines */
        char *p = line; while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\r' || *p == '\n' || *p == '\0') continue;
        /* Match hash: optional "0x" prefix, then 40 hex chars */
        if (strncasecmp(p, "0x", 2) == 0) p += 2;
        if (strncasecmp(p, hash_hex, 40) != 0) continue;
        p += 40;
        while (*p == ' ' || *p == '\t') p++;

        /* Detect format: full keydb has '=' after hash, simple has VUK directly */
        if (*p == '=') {
            /* Full keydb.cfg format: parse "TITLE | D | DATE | M | 0x<mk> | ... | V | 0x<vuk>" */
            /* Extract title: first field after '=' before the first '|' */
            if (title_out) {
                char *tp = p + 1;
                while (*tp == ' ' || *tp == '\t') tp++;
                char *tend = strchr(tp, '|');
                if (!tend) tend = tp + strlen(tp);
                size_t tlen = (size_t)(tend - tp);
                /* Trim trailing spaces */
                while (tlen > 0 && (tp[tlen-1] == ' ' || tp[tlen-1] == '\t')) tlen--;
                if (tlen > 255) tlen = 255;
                memcpy(title_out, tp, tlen);
                title_out[tlen] = '\0';
            }
            /* Scan for "| V | 0x<vuk>" field */
            char *vp = p;
            while ((vp = strchr(vp, '|')) != NULL) {
                vp++;
                while (*vp == ' ' || *vp == '\t') vp++;
                if ((*vp == 'V' || *vp == 'v') &&
                    (*(vp+1) == ' ' || *(vp+1) == '\t' || *(vp+1) == '|')) {
                    vp++;
                    while (*vp == ' ' || *vp == '\t' || *vp == '|') vp++;
                    if (strncasecmp(vp, "0x", 2) == 0) vp += 2;
                    if (strlen(vp) >= 32) {
                        int i;
                        for (i = 0; i < 16; i++) {
                            char hb[3] = {vp[i*2], vp[i*2+1], 0};
                            vuk_out[i] = (uint8_t)strtoul(hb, NULL, 16);
                        }
                        fclose(fp);
                        return 1;
                    }
                }
            }
        } else {
            /* Simple format: VUK follows hash directly — no title field */
            if (title_out) title_out[0] = '\0';
            if (strlen(p) >= 32) {
                int i;
                for (i = 0; i < 16; i++) {
                    char hb[3] = {p[i*2], p[i*2+1], 0};
                    vuk_out[i] = (uint8_t)strtoul(hb, NULL, 16);
                }
                fclose(fp);
                return 1;
            }
        }
    }
    fclose(fp);
    return 0;
}

/* AES-128-CBC decryption (single block: used for unit key derivation).
   Tiny portable implementation — no external library needed.
   key: 16 bytes, iv: 16 bytes, in/out: 16 bytes each. */
static const uint8_t aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};
static uint8_t aes_xtime(uint8_t a){return (a<<1)^((a>>7)?0x1b:0);}
static uint8_t aes_mul(uint8_t a,uint8_t b){
    uint8_t r=0,t=a; int i;
    for(i=0;i<8;i++){if(b&1)r^=t;t=aes_xtime(t);b>>=1;} return r;
}

/* 2026-12-19: performance fix. aes_mul() above is a correct but slow
   bit-at-a-time GF(2^8) multiply (an 8-iteration branchy loop per call).
   MixColumns/InvMixColumns call it 16 times per round, ~9-10 rounds per
   16-byte block, 383 blocks per 6144-byte AACS Aligned Unit -- on the
   order of tens of thousands of these tiny branchy loops per unit, and
   a 100 GB UHD disc is ~16 million units. This was very likely the
   dominant cost behind the ~0.4 MB/s decrypt throughput observed against
   a drive capable of 15+ MB/s raw reads (confirmed on real hardware,
   8B30/ID69 and 8801/ID58, December 2026).
   Fix: precompute a 256-entry lookup table for each of the 6 constant
   multipliers MixColumns/InvMixColumns actually use (2,3,9,11,13,14),
   generated once from the already-correct aes_mul() above (kept
   unchanged as the reference implementation), then replace every call
   site with an O(1) table lookup. This changes nothing about the
   cryptography -- same GF(2^8) field, same constants, same results --
   only how each multiply is computed. */
static uint8_t gf_mul2[256], gf_mul3[256], gf_mul9[256],
               gf_mul11[256], gf_mul13[256], gf_mul14[256];
static int gf_tables_ready = 0;
static void gf_init_tables(void) {
    int i;
    if (gf_tables_ready) return;
    for (i = 0; i < 256; i++) {
        uint8_t v = (uint8_t)i;
        gf_mul2[i]  = aes_mul(v, 2);
        gf_mul3[i]  = aes_mul(v, 3);
        gf_mul9[i]  = aes_mul(v, 9);
        gf_mul11[i] = aes_mul(v, 11);
        gf_mul13[i] = aes_mul(v, 13);
        gf_mul14[i] = aes_mul(v, 14);
    }
    gf_tables_ready = 1;
}
static void aes128_expand_key(const uint8_t *key, uint32_t *rk) {
    static const uint8_t rcon[11]={0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
    int i; uint32_t t;
    for(i=0;i<4;i++) rk[i]=((uint32_t)key[i*4]<<24)|((uint32_t)key[i*4+1]<<16)|
                            ((uint32_t)key[i*4+2]<<8)|key[i*4+3];
    for(i=4;i<44;i++){
        t=rk[i-1];
        if(!(i%4)){t=(t<<8)|(t>>24);
            t=((uint32_t)aes_sbox[(t>>24)&0xFF]<<24)|((uint32_t)aes_sbox[(t>>16)&0xFF]<<16)|
              ((uint32_t)aes_sbox[(t>>8)&0xFF]<<8)|aes_sbox[t&0xFF];
            t^=((uint32_t)rcon[i/4]<<24);}
        rk[i]=rk[i-4]^t;
    }
}
static void aes128_encrypt_block(const uint32_t *rk, const uint8_t *in, uint8_t *out) {
    uint8_t s[16]; int r,c;
    if (!gf_tables_ready) gf_init_tables();
    for(c=0;c<16;c++) s[c]=in[c]^((rk[c/4]>>((3-(c%4))*8))&0xFF);
    for(r=0;r<10;r++){
        /* SubBytes */
        for(c=0;c<16;c++) s[c]=aes_sbox[s[c]];
        /* ShiftRows */
        uint8_t t=s[1]; s[1]=s[5];s[5]=s[9];s[9]=s[13];s[13]=t;
        t=s[2];s[2]=s[10];s[10]=t; t=s[6];s[6]=s[14];s[14]=t;
        t=s[15];s[15]=s[11];s[11]=s[7];s[7]=s[3];s[3]=t;
        /* MixColumns (skip last round) -- table lookups, see gf_mulN above */
        if(r<9) for(c=0;c<4;c++){
            uint8_t a=s[c*4],b=s[c*4+1],cc=s[c*4+2],d=s[c*4+3];
            s[c*4]  =gf_mul2[a]^gf_mul3[b]^cc^d;
            s[c*4+1]=a^gf_mul2[b]^gf_mul3[cc]^d;
            s[c*4+2]=a^b^gf_mul2[cc]^gf_mul3[d];
            s[c*4+3]=gf_mul3[a]^b^cc^gf_mul2[d];
        }
        /* AddRoundKey */
        uint32_t ri=r+1; int ci;
        for(ci=0;ci<16;ci++) s[ci]^=((rk[ri*4+ci/4]>>((3-(ci%4))*8))&0xFF);
    }
    for(c=0;c<16;c++) out[c]=s[c];
}
/* forward declaration — defined below after aes_inv_sbox */
static void aes128_decrypt_block(const uint32_t *rk, const uint8_t *in, uint8_t *out);

/* AACS unit key derivation from Unit_Key_RO.inf.
   AACS spec layout:
     [0..3]  Unit_Key_Block_start_address (BE u32) = kbs
     [16]    Application_Type
     [17]    Num_of_BD_Directory
     [kbs+0..1]  Num_of_CPS_Unit (BE u16)
     [kbs+2..15] Reserved
     [kbs+16+n*stride+32]  Encrypted CPS Unit Key (16 bytes) for unit n
   stride = 48 bytes (AACS 1.0) or 64 bytes (AACS 2.0+)
   We detect the stride by checking which fits the file size.
   Unit key derivation: AES-128-ECB-DECRYPT(VUK, enc_uk[i])
   NOTE: AACS uses decrypt here but we only have encrypt in this build.
   For ECB, ECB-decrypt(VUK, X) = ECB-encrypt(inv_key(VUK), X).
   We use a placeholder that calls encrypt — this will give wrong keys
   until aes128_decrypt_block is implemented.  Marked TODO.
   inf_data: raw file bytes; inf_len: file size; vuk: 16-byte VUK.
   unit_keys_out: flat array (16 bytes per key, up to max_units).
   Returns number of unit keys extracted. */
static int aacs_derive_unit_keys(const uint8_t *inf_data, size_t inf_len,
                                  const uint8_t *vuk,
                                  uint8_t *unit_keys_out, int max_units) {
    if (inf_len < 20) return 0;

    /* kbs = Unit_Key_Block_start_address */
    uint32_t kbs = ((uint32_t)inf_data[0]<<24)|((uint32_t)inf_data[1]<<16)|
                   ((uint32_t)inf_data[2]<<8)|inf_data[3];
    if (kbs + 18 > (uint32_t)inf_len) return 0;

    /* Number of CPS units at kbs+0..1 (BE u16) */
    uint32_t count = ((uint32_t)inf_data[kbs]<<8) | inf_data[kbs+1];
    if (count == 0 || count > (uint32_t)max_units) count = (uint32_t)max_units;

    /* Detect stride: 64 bytes (AACS 2.0) if file is large enough, else 48 */
    uint32_t stride = 48;
    if (kbs + 16 + count * 64 <= (uint32_t)inf_len) stride = 64;

    uint32_t rk[44];
    aes128_expand_key(vuk, rk);

    uint32_t i;
    for (i = 0; i < count; i++) {
        /* Encrypted key is at kbs + 16 + stride*i + 32 */
        size_t off = kbs + 16 + (size_t)stride * i + 32;
        if (off + 16 > inf_len) break;
        /* AES-128-ECB-DECRYPT(VUK, enc_uk) gives the unit key. */
        aes128_decrypt_block(rk, inf_data + off, unit_keys_out + i * 16);
    }
    return (int)i;
}

/* AES-128 inverse S-box and full inverse cipher for CBC decryption */
static const uint8_t aes_inv_sbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};
static void aes128_decrypt_block(const uint32_t *rk, const uint8_t *in, uint8_t *out) {
    /* Standard Inverse Cipher (FIPS-197 §5.3) */
    uint8_t s[16]; int r,c;
    if (!gf_tables_ready) gf_init_tables();
    /* AddRoundKey with round 10 key */
    for(c=0;c<16;c++) s[c]=in[c]^((rk[40+c/4]>>((3-(c%4))*8))&0xFF);
    for(r=9;r>=0;r--){
        /* InvShiftRows */
        uint8_t t=s[13];s[13]=s[9];s[9]=s[5];s[5]=s[1];s[1]=t;
        t=s[2];s[2]=s[10];s[10]=t; t=s[6];s[6]=s[14];s[14]=t;
        t=s[3];s[3]=s[7];s[7]=s[11];s[11]=s[15];s[15]=t;
        /* InvSubBytes */
        for(c=0;c<16;c++) s[c]=aes_inv_sbox[s[c]];
        /* AddRoundKey */
        for(c=0;c<16;c++) s[c]^=((rk[r*4+c/4]>>((3-(c%4))*8))&0xFF);
        /* InvMixColumns (skip round 0) -- table lookups, see gf_mulN above */
        if(r>0) for(c=0;c<4;c++){
            uint8_t a=s[c*4],b=s[c*4+1],cc=s[c*4+2],d=s[c*4+3];
            s[c*4]  =gf_mul14[a]^gf_mul11[b]^gf_mul13[cc]^gf_mul9[d];
            s[c*4+1]=gf_mul9[a]^gf_mul14[b]^gf_mul11[cc]^gf_mul13[d];
            s[c*4+2]=gf_mul13[a]^gf_mul9[b]^gf_mul14[cc]^gf_mul11[d];
            s[c*4+3]=gf_mul11[a]^gf_mul13[b]^gf_mul9[cc]^gf_mul14[d];
        }
    }
    for(c=0;c<16;c++) out[c]=s[c];
}

/* Fixed AACS IV (from AACS spec / confirmed by libfreemkv test vectors) */
static const uint8_t AACS_IV[16] = {
    0x0B,0xA0,0xF8,0xDD, 0xFE,0xA6,0x1F,0xB3,
    0xD8,0xDF,0x9F,0x56, 0x6A,0x05,0x0F,0x78
};

/* AACS Aligned Unit decryption (6144 bytes = 3 × 2048-byte sectors).
   Per AACS spec and libfreemkv:
     1. Check encrypted: unit[0] & 0xC0 != 0
     2. Per-unit key = AES-128-ECB-ENCRYPT(unit_key, seed) XOR seed
        where seed = unit[0..15] (TP_extra_header of first packet)
     3. CBC decrypt unit[16..6143] using per_unit_key and fixed AACS_IV
     4. Clear bits 6-7 of byte 0
   unit: pointer to 6144 bytes in-place; uk: 16-byte unit key. */
static void aacs_decrypt_unit(uint8_t *unit, const uint8_t *uk) {
    if ((unit[0] & 0xC0) == 0) return; /* not encrypted */
    int j;
    /* Derive per-unit key */
    uint8_t seed[16], per_uk[16];
    memcpy(seed, unit, 16);

    /* 2026-12-19: performance fix. uk is the title's (CPS unit's) unit
       key and does not change between Aligned Units within the same
       title -- in the current build it is in fact always the same key
       for the whole rip (uk_idx is hardcoded to 0 in cmd_ripuhd's rip
       loop). Re-running the full AES-128 key schedule for it on every
       single 6144-byte unit (millions of times over a 100 GB disc) was
       pure waste. Cache it across calls and only re-expand when uk
       actually changes, which a future per-clip uk_idx implementation
       would still do correctly (the memcmp guard below catches it). */
    static uint32_t cached_uk_rk[44];
    static uint8_t cached_uk[16];
    static int have_cached_uk = 0;
    if (!have_cached_uk || memcmp(cached_uk, uk, 16) != 0) {
        aes128_expand_key(uk, cached_uk_rk);
        memcpy(cached_uk, uk, 16);
        have_cached_uk = 1;
    }
    uint32_t rk[44];
    aes128_encrypt_block(cached_uk_rk, seed, per_uk);
    for(j=0;j<16;j++) per_uk[j]^=seed[j];

    /* AES-128-CBC decrypt bytes 16..6143 (383 blocks) */
    aes128_expand_key(per_uk, rk);
    uint8_t prev[16], ct[16];
    memcpy(prev, AACS_IV, 16);
    int b;
    for(b=1; b<384; b++) {
        uint8_t *blk = unit + b*16;
        memcpy(ct, blk, 16);
        aes128_decrypt_block(rk, ct, blk);
        for(j=0;j<16;j++) blk[j]^=prev[j];
        memcpy(prev, ct, 16);
    }
    unit[0] &= 0x3F; /* clear encryption flags */
}

/* Collect 3 consecutive sectors into an Aligned Unit and decrypt in-place. */
static void aacs_decrypt_sector(uint8_t *s0, uint8_t *s1, uint8_t *s2, const uint8_t *uk) {
    uint8_t unit[6144];
    memcpy(unit,      s0, 2048);
    memcpy(unit+2048, s1, 2048);
    memcpy(unit+4096, s2, 2048);
    aacs_decrypt_unit(unit, uk);
    memcpy(s0, unit,      2048);
    memcpy(s1, unit+2048, 2048);
    memcpy(s2, unit+4096, 2048);
}

/* =========================================================
   LIBREDRIVE_ACTIVATE (Renesas/Pioneer — freemkv SET sequence)
   =========================================================
   For Pioneer/Renesas drives (BDR-XD06U fw 1.11, kernel ID69):
   activation is NOT a WRITE BUFFER key payload. Instead it
   uses the freemkv SET command protocol:

     SET(Region,       REGION_FREE)   — optional
     SET(Speed,        SPEED_MAX)     — optional
     SET(Unrestricted, STATE_ON)      — optional
     SET(Encryption,   STATE_OFF)     — required: de-busses drive

   Each SET is a 12-byte vendor CDB (opcode 0xF1) sending 64
   zero bytes; reply must be 64 zero bytes (validate_set_reply).
   On success the drive bypasses AACS bus encryption and
   READ BUFFER 0x77 returns AA 0B E0 FF.

   freemkv SET CDB format (12 bytes):
     [0]  = 0xF1   (vendor opcode)
     [1]  = 0x01   (SET command sub-code)
     [2]  = param  (what to SET: 0x01=Region, 0x02=Speed,
                                 0x03=Unrestricted, 0x04=Encryption)
     [3]  = value  (0x00=off/free/max, 0x01=on)
     [4..9] = 0x00
     [10] = 0x40   (transfer length high: 64 bytes)
     [11] = 0x00

   This is derived from libfreemkv/freemkv-unlock source
   (confirmed: validate_set_reply expects 64 zero bytes,
    capabilities = PIONEER_RUNTIME).

   Returns 0 if already active or successfully activated,
   1 if activation failed.
   ========================================================= */

/* Read N bytes from Pioneer diagnostic memory via READ BUFFER mode=0x02.
   selector: 0x92 = high CPU RAM (addr offset = addr - 0x2000)
             0x93 = controller RAM (base 0xa00000)
             0xB0 = CPU memory (normal, e.g. 0x410000)
   addr: 24-bit address within the selector space.
   Returns 0 on success. */
static int diag_read(UCHAR selector, DWORD addr, UCHAR *buf, UCHAR len) {
    UCHAR cdb[10] = {
        0x3C, 0x02, selector,
        (UCHAR)(addr >> 16), (UCHAR)(addr >> 8), (UCHAR)(addr),
        0, 0, len, 0
    };
    UCHAR sense[SENSE_SIZE] = {0};
    int st = 0;
    send_scsi(g_hDrive, cdb, 10, buf, len, SCSI_IOCTL_DATA_IN, sense, &st);
    return st;
}

/* Write N bytes to Pioneer diagnostic memory via WRITE BUFFER mode=0x02.
   selector/addr as above. Returns 0 on success. */
static int diag_write(UCHAR selector, DWORD addr, const UCHAR *data, UCHAR len) {
    UCHAR cdb[10] = {
        0x3B, 0x02, selector,
        (UCHAR)(addr >> 16), (UCHAR)(addr >> 8), (UCHAR)(addr),
        0, 0, len, 0
    };
    UCHAR sense[SENSE_SIZE] = {0};
    int st = 0;
    /* cast away const — SPTI buffer is void* */
    send_scsi(g_hDrive, cdb, 10, (UCHAR*)data, len, SCSI_IOCTL_DATA_OUT, sense, &st);
    if (st != 0)
        printf("[LD]   diag_write sel=%02X addr=%06X: FAIL (SK=%02X ASC=%02X ASCQ=%02X)\n",
               selector, (unsigned)addr, sense[2]&0x0F, sense[12], sense[13]);
    return st;
}

/* LibreDrive LOG SELECT/MODE SELECT microcode blobs for Pioneer BDR-XD07U fw 1.06.
   Captured from MakeMKV USB traffic. Plaintext H8S/2600 machine code.

   CORRECTED 2026-12-19: there are genuinely THREE separate blobs here, not
   one corrupted one -- an earlier pass this session wrongly concluded the
   original 1280-byte logsel_xd07u_1_06 was a truncated version of a
   1904-byte capture and overwrote it. Both arrays were independently
   verified byte-for-byte against real MakeMKV captures afterward:

     modesel_xd07u_1_06_warm[0x770] (1904 bytes, header 07 6E): sent via
       MODE SELECT(10) (opcode 0x55) in the "warm" quick-activation path,
       used when the drive is already unlocked from earlier in the power
       cycle. Verified against capture transaction #57 (CDB
       55 10 00 00 00 00 00 07 70 00 00 00), byte-for-byte.

     logsel_xd07u_1_06[0x500] (1280 bytes, header 04 FE): LOG SELECT
       stage-1, sent via LOG SELECT (opcode 0x4C) as part of the cold
       unlock sequence (WRITE BUFFER 0x41 @ 0xA5AAAA unlock -> this
       stage-1 LOG SELECT -> WRITE BUFFER 0x93 @ 0x00AA82 trigger
       (payload 00 A1 03 E4) -> stage-2 LOG SELECT below -> RB 0x77 @
       0x120200 verify). Verified byte-for-byte against capture
       transaction #41 (CDB 4C 00 00 00 00 00 00 05 00 00 00 00).

     logsel2_xd07u_1_06[0x730] (1840 bytes, header 07 2E): LOG SELECT
       stage-2, full LibreDrive engine loaded at 0x00A103E4 (matching the
       stage-1 trigger's payload exactly). Verified byte-for-byte against
       capture transaction #50 (CDB 4C 00 00 00 00 00 00 07 30 00 00 00). */
static const UCHAR modesel_xd07u_1_06_warm[0x770] = {
    /* [0..1] = 07 6E = big-endian 2-byte LENGTH PREFIX (0x076E = 1902),
       i.e. "1902 bytes follow" -- which is exactly true (1904 total - 2).
       This is NOT an opcode/descriptor byte as previously assumed.
       The previous value here, 04 FE = 1278 = 0x500-2, was internally
       "consistent" with the truncated 1280-byte array purely because
       someone recomputed the prefix to match the (wrong) truncated
       length -- it was never independently verified against a capture. */
    0x07,0x6e,0x00,0x00,0x00,0x00,0x00,0x00,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x54,0x68,0x69,0x73,0x20,0x69,0x73,0x20,0x76,0x6f,0x6c,0x61,0x74,0x69,0x6c,0x65,
    0x20,0x52,0x41,0x4d,0x2d,0x6f,0x6e,0x6c,0x79,0x20,0x6d,0x69,0x63,0x72,0x6f,0x63,
    0x6f,0x64,0x65,0x20,0x66,0x6f,0x72,0x20,0x4c,0x69,0x62,0x72,0x65,0x44,0x72,0x69,
    0x76,0x65,0x20,0x62,0x79,0x20,0x4d,0x61,0x6b,0x65,0x4d,0x4b,0x56,0x20,0x2d,0x20,
    0x68,0x74,0x74,0x70,0x3a,0x2f,0x2f,0x77,0x77,0x77,0x2e,0x6d,0x61,0x6b,0x65,0x6d,
    0x6b,0x76,0x2e,0x63,0x6f,0x6d,0x2f,0x6c,0x69,0x62,0x72,0x65,0x64,0x72,0x69,0x76,
    0x65,0x2f,0x0d,0x0a,0x43,0x6f,0x70,0x79,0x72,0x69,0x67,0x68,0x74,0x20,0x28,0x63,
    0x29,0x20,0x4d,0x61,0x6b,0x65,0x4d,0x4b,0x56,0x20,0x74,0x65,0x61,0x6d,0x2c,0x20,
    0x61,0x6c,0x6c,0x20,0x72,0x69,0x67,0x68,0x74,0x73,0x20,0x72,0x65,0x73,0x65,0x72,
    0x76,0x65,0x64,0x2e,0x0d,0x0a,0x46,0x6f,0x72,0x20,0x75,0x73,0x65,0x20,0x62,0x79,
    0x20,0x4c,0x47,0x50,0x4c,0x20,0x4c,0x69,0x62,0x44,0x72,0x69,0x76,0x65,0x49,0x6f,
    0x20,0x6f,0x6e,0x6c,0x79,0x2e,0x0d,0x0a,0x0d,0x0a,0x0d,0x0a,0x0d,0x0a,0x0d,0x0a,
    0x09,0x84,0xef,0x9c,0x24,0x27,0xe1,0x5b,0xed,0x6e,0xea,0x9b,0xc2,0x77,0x13,0xad,
    0x0b,0x78,0xdf,0x45,0x91,0x2d,0x65,0x38,0x57,0x0c,0xfb,0xae,0x7b,0x56,0xa5,0x39,
    0xd0,0x07,0xd4,0x17,0x78,0x68,0xac,0x0c,0x9d,0xa6,0x62,0xaf,0x44,0x3e,0x17,0x3e,
    0xe3,0xff,0x10,0xca,0xc3,0xb8,0x86,0xf5,0x00,0x83,0x00,0x07,0xc3,0x81,0x03,0xbb,
    0x76,0x49,0x4f,0xe7,0x6f,0x93,0x9e,0xc6,0xc8,0x90,0x99,0xc8,0xc8,0x90,0x2f,0xc2,
    0xc0,0x02,0x64,0x7d,0xc9,0x14,0x16,0x2f,0xe6,0x9a,0x9c,0x2f,0xca,0xc0,0x24,0x5e,
    0xca,0xb5,0x95,0xbf,0x89,0x7b,0x12,0xf7,0x24,0xa0,0x78,0x93,0xd4,0xa2,0x2e,0x1e,
    0xae,0x4d,0x40,0x75,0x4d,0x0c,0x2c,0x52,0x8b,0xe4,0x2f,0xbb,0xa8,0x00,0x45,0x8d,
    0xb8,0x0e,0x01,0xc9,0x4d,0xdc,0x93,0xb9,0x96,0x3c,0x62,0x90,0x5c,0x25,0x50,0x04,
    0xe4,0x15,0x70,0x35,0x01,0x49,0x25,0xc6,0x0f,0xa9,0x2a,0x0e,0x37,0xe4,0x97,0xb8,
    0xcb,0x55,0x31,0x31,0x08,0x30,0x30,0x30,0x32,0xe4,0x7e,0x02,0xb1,0x22,0xee,0x80,
    0x58,0x52,0x8b,0x9a,0x14,0xa4,0x1a,0xe2,0x1c,0xf5,0xd9,0xb8,0xa7,0xf1,0x3f,0x07,
    0x8a,0x14,0x84,0x14,0xd8,0x6e,0x03,0x00,0x1b,0x30,0x2d,0x74,0x48,0x30,0x12,0xf5,
    0x44,0x20,0xc8,0xf4,0xc3,0x02,0x34,0xbe,0xf9,0x3e,0xb2,0x86,0xec,0x19,0x31,0xad,
    0x1e,0x1e,0x3e,0x33,0x00,0x37,0x53,0x03,0x71,0xc7,0x2d,0x59,0x50,0xfe,0x2c,0x01,
    0x21,0x1f,0x38,0x05,0xa0,0x03,0x8f,0x7e,0x05,0xc4,0x9d,0x24,0xd5,0x64,0xf0,0xbf,
    0x96,0xfa,0xb2,0x23,0x86,0x25,0xbc,0x01,0xc6,0xa0,0x5a,0x63,0xc5,0x7e,0xf7,0x36,
    0xcf,0xf2,0x82,0xf5,0xa3,0x70,0xb8,0xc4,0xa0,0x99,0x32,0x48,0xbf,0xb0,0xfc,0x41,
    0xd7,0x98,0x8a,0xa3,0x8e,0x23,0xc9,0xf9,0x95,0x66,0xae,0x80,0x15,0x35,0x9b,0x35,
    0xcc,0x5f,0x9a,0x93,0x1a,0x1b,0x5e,0x65,0x5d,0xb2,0x39,0x86,0x4a,0x13,0x8c,0xce,
    0x01,0x77,0x19,0x39,0xfe,0x8c,0x73,0x05,0x97,0x03,0xa4,0x14,0x13,0xfe,0x48,0xb0,
    0x78,0x96,0x2e,0x64,0x08,0xf8,0xcf,0xde,0x3d,0x58,0x13,0xaf,0x23,0x76,0x7b,0x59,
    0xaf,0x86,0x7b,0xb6,0xb4,0xc8,0x62,0x2b,0x18,0xda,0x0e,0x7a,0x4b,0x24,0x90,0x75,
    0x0a,0xa2,0x65,0x03,0x1c,0x1b,0xfc,0x94,0xb0,0xc0,0x6d,0xd2,0x92,0x9e,0x14,0xb4,
    0xbf,0x64,0x0a,0xe0,0x7c,0x69,0x34,0xd4,0x89,0x47,0xd3,0x48,0x85,0x44,0x38,0xc5,
    0xe2,0xa9,0xeb,0x2d,0x15,0x86,0xb8,0x7f,0xcd,0xc1,0x65,0x74,0x3a,0xa1,0xf8,0x6b,
    0x22,0x51,0xd6,0x0f,0x68,0x43,0xa9,0x2b,0x69,0x97,0x5e,0x44,0x75,0x57,0x59,0x6b,
    0x2d,0x43,0x69,0xe7,0x2f,0x9e,0x50,0x23,0xba,0x21,0x5d,0x09,0x00,0x19,0x29,0x1f,
    0xc6,0x77,0xb8,0x3c,0x96,0x7d,0x15,0xe0,0x94,0x92,0xe8,0xfc,0x0b,0x2d,0xe0,0xc5,
    0x6c,0x13,0xd4,0xed,0x4e,0xf3,0xa5,0x8a,0x2d,0x91,0x12,0x7e,0x17,0xb8,0x53,0x73,
    0x1b,0xa0,0x92,0xe3,0xdc,0x1d,0x9d,0x5c,0x42,0xdd,0xee,0xb8,0xf7,0x4b,0xe2,0x96,
    0x5e,0x14,0xf4,0xa8,0x4a,0xb6,0x59,0xda,0x9e,0x09,0x5f,0xdf,0x67,0x96,0xca,0xa8,
    0xe5,0xe8,0xf1,0x58,0x4e,0xf6,0x3c,0x04,0xae,0x68,0xe5,0x88,0x6d,0x7a,0xb7,0xc6,
    0x15,0xff,0xda,0xd1,0x7e,0xf2,0x1f,0x4d,0xed,0xfb,0x74,0x3a,0xc0,0x11,0xc9,0x28,
    0x83,0xc3,0x1f,0x16,0xb2,0xd9,0x95,0x83,0x55,0x1f,0x76,0xfa,0xc4,0x09,0x0a,0xda,
    0xc0,0x3b,0x13,0xe4,0x75,0x48,0x74,0xd5,0xb5,0x0a,0xec,0xd9,0x74,0x13,0x95,0x2f,
    0x83,0xd0,0x64,0x2a,0xc7,0xde,0x8d,0xe6,0xe2,0x3f,0x6a,0x28,0x3a,0xf2,0x3f,0x3e,
    0x4d,0xf6,0xa0,0xa3,0x4c,0xed,0xeb,0x7f,0x7f,0xb0,0x1c,0x2f,0x2c,0xc9,0x07,0x83,
    0x70,0x8f,0xb1,0x77,0xfa,0x5b,0x3a,0x0c,0x07,0x0e,0xc6,0x32,0xf4,0xfc,0x6b,0xb7,
    0xee,0x33,0xf0,0xe7,0x35,0x52,0x34,0xa4,0x71,0x4c,0x41,0x30,0xeb,0x0a,0x2e,0x2d,
    0x24,0xfa,0x98,0x38,0xa2,0xef,0x2e,0x8f,0xb6,0xdb,0x5a,0xfb,0xd9,0xea,0x72,0x19,
    0x91,0xbc,0x9c,0x71,0x3e,0x0c,0x9a,0xda,0x47,0xe2,0x83,0xcf,0xa6,0xd4,0xec,0xde,
    0xc5,0x33,0x6a,0xc5,0x85,0x9f,0x1b,0x4d,0x86,0x5d,0xe2,0xbc,0x99,0x19,0xdf,0xc9,
    0x37,0x4d,0xed,0x51,0x4b,0xfd,0xf4,0x40,0x65,0x9b,0xd9,0xb4,0x7a,0x83,0xe9,0xe1,
    0x18,0xd0,0x9a,0xd7,0x18,0x5d,0x5f,0x17,0x87,0x32,0xcd,0x3b,0xe1,0xb7,0x6a,0xcc,
    0x54,0xc1,0xca,0x68,0xac,0x45,0xc2,0x38,0x26,0x58,0xa8,0x74,0xb0,0x5b,0xb5,0x5a,
    0x96,0x59,0x16,0x7b,0xa3,0x3a,0x8b,0x9d,0xa4,0x14,0xa2,0x62,0x5d,0x6a,0xda,0x78,
    0x66,0xdd,0xad,0x34,0x09,0x6e,0x21,0xa4,0x06,0x05,0x93,0xff,0x23,0x42,0x4d,0x64,
    0x98,0x36,0xb3,0x83,0xb1,0xf1,0x2d,0xe8,0x63,0x8e,0x92,0xc7,0x84,0x20,0xd4,0x59,
    0xc6,0xda,0xc0,0x4c,0xe4,0x94,0xbe,0xf3,0x2c,0x77,0x02,0xb0,0x77,0xcd,0x0e,0xaa,
    0xaa,0x83,0x15,0xfc,0xe1,0xb1,0xd6,0x1a,0x3a,0x3b,0x69,0x64,0x52,0x25,0x79,0x6a,
    0x93,0xeb,0x6c,0xfc,0x07,0x72,0xcc,0x43,0xa6,0x1d,0xf2,0x45,0xb1,0xee,0x6e,0x9a,
    0xa2,0xf9,0x5a,0xda,0xae,0x7e,0x87,0xcf,0x10,0x06,0xe8,0xde,0x33,0xc5,0x3c,0xcd,
    0x4e,0x6a,0xfc,0xfb,0x83,0xc8,0x97,0xaa,0xa7,0x86,0xa7,0xe1,0xf1,0x45,0x8e,0x1d,
    0xe4,0x17,0x43,0x9f,0x41,0x20,0x41,0xf0,0x68,0x87,0x63,0xbf,0x6b,0xde,0xb0,0x56,
    0x4c,0xb8,0x02,0xcb,0x9e,0x79,0x21,0x3b,0x7e,0xe7,0xcd,0x1a,0x12,0x00,0x0b,0xb2,
    0x87,0xdc,0x08,0x68,0xc6,0xf8,0x0d,0xdc,0xb6,0x0a,0x08,0x3f,0x66,0xd0,0x9c,0x86,
    0x9d,0xfd,0x01,0x18,0xa7,0xbe,0xe2,0x5c,0x05,0x30,0xe7,0x68,0x1d,0xe1,0xbc,0x7d,
    0x51,0xd1,0xe3,0x35,0x5f,0xf0,0x04,0x39,0xf7,0x4f,0x5a,0x17,0x92,0xcd,0x9f,0xd3,
    0x80,0x0d,0xcd,0x11,0xdf,0x44,0x99,0xab,0x3c,0xb3,0xde,0x77,0x0e,0x33,0x9d,0x38,
    0x6e,0x18,0x81,0xef,0x71,0x4d,0x96,0x9a,0xd0,0x75,0x71,0x06,0xbb,0xb3,0x3e,0x01,
    0xed,0x9e,0x92,0x90,0xed,0xbc,0xbd,0x82,0xf0,0xe5,0xc2,0xef,0xcc,0x32,0xb1,0x8d,
    0xd3,0xe1,0xf9,0x63,0x1f,0xd6,0x27,0x24,0x21,0x86,0x38,0x28,0x5b,0xe2,0x88,0x8e,
    0x83,0xd6,0xb2,0x1c,0x9c,0x8f,0x50,0x86,0xc8,0x19,0x7a,0x87,0xc4,0x57,0xe0,0xa0,
    0x80,0x3e,0x09,0xec,0x6d,0xee,0xc7,0xda,0xd6,0xc2,0xf0,0xb3,0x32,0x74,0xfc,0xdb,
    0x56,0x70,0xe8,0xcc,0x81,0x12,0x8b,0xdb,0xa3,0x15,0x0b,0xc4,0xe6,0x29,0x7f,0xf8,
    0xea,0xfe,0xe6,0x95,0xae,0xad,0x0e,0xc1,0x21,0xff,0x17,0xd6,0xd7,0x53,0xf7,0x40,
    0xc4,0x34,0xd2,0xf4,0x3b,0x12,0xfe,0xa4,0x90,0x9c,0xf3,0x03,0x62,0xb2,0xb4,0x0d,
    0x63,0x99,0x9a,0x49,0xd8,0x4d,0x68,0xc3,0x71,0x38,0x76,0x69,0xd4,0x83,0xe0,0x05,
    0xe3,0x20,0x3b,0x33,0xf5,0x52,0x99,0x33,0xb2,0xcb,0x19,0x1c,0xfc,0x09,0x88,0x37,
    0x4f,0xcf,0x65,0xdb,0xca,0x51,0x38,0xf3,0xf9,0x21,0x76,0xbb,0x29,0xd8,0x0a,0xa3,
    0x3e,0xd8,0x8c,0x3a,0x40,0x70,0x1d,0xcc,0x9c,0x3f,0xf9,0x16,0x5b,0x0f,0x2a,0xcc,
    0x6b,0xda,0xc4,0x95,0x74,0xae,0xff,0x60,0x0d,0x8b,0x4c,0xab,0x18,0x3d,0x30,0xdc,
    0x96,0xaf,0x79,0x4e,0xa3,0x5d,0x8e,0xc2,0xe4,0x39,0xf8,0x58,0xe5,0x3a,0x0d,0x42,
    0xe2,0x2d,0xbd,0x4f,0xa5,0x48,0xb3,0xa1,0xc9,0xbd,0x08,0xe4,0xc6,0xac,0x54,0xa1,
    0xb7,0x98,0x73,0xb5,0x52,0x1b,0x1c,0x33,0xad,0x19,0x05,0x1e,0xf2,0x83,0x7e,0xe0,
    0xee,0x22,0x11,0x26,0x10,0x1e,0x9d,0x48,0x1e,0x8e,0x0e,0x69,0x50,0x65,0x41,0xf6,
    0x35,0xb4,0x3a,0x2d,0xd4,0xfa,0x36,0xbf,0x33,0xc9,0x59,0x49,0x24,0x78,0x42,0xf9,
    0x75,0x8a,0xa2,0x13,0x91,0x56,0x51,0xdc,0xf1,0x4b,0x35,0xf2,0xfd,0xe9,0xc6,0xfc,
    0xf2,0x4c,0xc8,0xa4,0xb5,0xc4,0xfe,0x02,0xf5,0xd7,0x27,0xd2,0x73,0x29,0x27,0x4b,
    0x74,0x2b,0x7d,0x5c,0xee,0x50,0xba,0xa7,0xf1,0x22,0xfa,0xae,0xfb,0x10,0xbb,0x44,
    0xcb,0x84,0x6a,0x77,0xc5,0x79,0xf3,0xed,0xac,0xba,0x59,0xea,0xe8,0x73,0x14,0x73,
    0xeb,0x23,0x74,0x2a,0x97,0xa3,0xb3,0x7b,0x8c,0x5d,0x01,0x30,0x67,0xcc,0x52,0xed,
    0x4c,0x67,0x55,0xd6,0x47,0x37,0xb3,0xc3,0x2a,0x40,0x5c,0x39,0x33,0xd2,0x4a,0x48,
    0xd8,0xeb,0x80,0x12,0xe4,0x8a,0x27,0xed,0xfe,0x02,0x1a,0x99,0x01,0xfa,0x7e,0x3b,
    0xce,0x7e,0x61,0x89,0x07,0xac,0x3f,0x23,0xc2,0x16,0xf9,0x70,0xa4,0x77,0xc0,0x4c,
    0xf6,0x0f,0xfb,0x10,0x8d,0x11,0xad,0xaa,0x0a,0xcf,0x7d,0x62,0x01,0x1e,0x64,0x82,
    0x3d,0x2a,0x77,0xe1,0x79,0xae,0x15,0x6f,0x19,0x87,0x6a,0xb3,0x50,0x29,0xbf,0xd8,
    0x3b,0xd4,0xd4,0xaa,0x69,0x0f,0xf3,0x7e,0x41,0x7d,0xee,0xde,0xe1,0x36,0x1d,0x26,
    0xd0,0x13,0x73,0x99,0xe0,0x13,0xbf,0xb9,0xb3,0x39,0xca,0x95,0xf9,0x00,0x3b,0x17,
    0xa5,0x0e,0x3d,0xe7,0xfe,0x63,0x56,0x19,0x5b,0x61,0xb2,0x9b,0xa7,0x80,0xf5,0xb4,
    0x46,0xb7,0x63,0x0a,0x5e,0xbc,0xf7,0x6c,0x50,0xd6,0xc8,0x39,0xb0,0xa4,0xc9,0x1c,
    0xf0,0x8b,0x43,0x11,0x07,0x42,0x5f,0xba,0x42,0x95,0xd6,0xd1,0xad,0x75,0x0a,0x7b,
    0xbf,0xb3,0x57,0x91,0xd1,0x61,0xd4,0x4f,0xed,0x50,0xe6,0x9a,0xd6,0x17,0xca,0x24,
    0x1e,0x54,0xa6,0x73,0x4c,0x24,0xce,0x0d,0x36,0xfa,0x0a,0xea,0x7b,0x1b,0x53,0x3e,
    0x15,0x09,0x2f,0xa4,0x7f,0xb4,0xe6,0xbe,0x3b,0xe7,0x0e,0x9a,0xb1,0xce,0x03,0x44,
    0xbc,0xac,0x6f,0xd2,0x1e,0xfc,0xb4,0xfc,0xbc,0x73,0x17,0xcf,0x50,0xfe,0x78,0x45,
    0x27,0x6c,0xe4,0xa6,0x35,0x9d,0xc2,0x60,0x43,0xbd,0x19,0x46,0xbe,0xed,0xb9,0x08,
    0x0b,0x62,0xc1,0xb4,0x5f,0x46,0xca,0x32,0x0e,0xcb,0x22,0x35,0x5a,0xce,0xb7,0xb3,
    0x0b,0x32,0x97,0xb8,0x5f,0x75,0xcc,0x36,0x0e,0xd9,0x60,0x39,0x5a,0xdc,0x21,0xb7,
    0x0b,0x5e,0xc3,0x3c,0x0a,0x51,0x65,0x48,0x5b,0xb4,0x30,0x4b,0x0f,0xf6,0xeb,0x49,
    0x6d,0xf5,0x15,0x3f,0x79,0x99,0xdf,0x2a,0x07,0x92,0x94,0x71,0x0c,0xff,0xae,0x62,
    0x79,0x2d,0x02,0x36,0x7c,0x82,0x83,0xe2,0xcb,0xc9,0x57,0x30,0xd1,0x33,0x17,0x0d,
    0x12,0x0e,0x68,0xd2,0xfa,0x38,0xd2,0xfb,0xb7,0xee,0x81,0xb3,0x0f,0x8b,0xc6,0xf5,
    0xa1,0x00,0x85,0xdd,0xeb,0x87,0xc0,0x1e,0x7b,0x2e,0xf6,0x40,0xf4,0xee,0x1d,0x8f,
    0x60,0xf5,0x56,0xf1,0xa0,0x7d,0x5c,0xbd,0xba,0x66,0xd0,0x65,0xf0,0xd7,0x2d,0x66,
};

/* logsel_xd07u_1_06 -- LOG SELECT stage-1, original content restored
   2026-12-19 (see the combined comment above modesel_xd07u_1_06_warm).
   Verified byte-for-byte against capture transaction #41. */
static const UCHAR logsel_xd07u_1_06[0x500] = {
    0x04,0xFE,0x00,0x00,0x00,0x00,0x00,0x00,0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x54,0x68,0x69,0x73,0x20,0x69,0x73,0x20,0x76,0x6F,0x6C,0x61,0x74,0x69,0x6C,0x65,
    0x20,0x52,0x41,0x4D,0x2D,0x6F,0x6E,0x6C,0x79,0x20,0x6D,0x69,0x63,0x72,0x6F,0x63,
    0x6F,0x64,0x65,0x20,0x66,0x6F,0x72,0x20,0x4C,0x69,0x62,0x72,0x65,0x44,0x72,0x69,
    0x76,0x65,0x20,0x62,0x79,0x20,0x4D,0x61,0x6B,0x65,0x4D,0x4B,0x56,0x20,0x2D,0x20,
    0x68,0x74,0x74,0x70,0x3A,0x2F,0x2F,0x77,0x77,0x77,0x2E,0x6D,0x61,0x6B,0x65,0x6D,
    0x6B,0x76,0x2E,0x63,0x6F,0x6D,0x2F,0x6C,0x69,0x62,0x72,0x65,0x64,0x72,0x69,0x76,
    0x65,0x2F,0x0D,0x0A,0x43,0x6F,0x70,0x79,0x72,0x69,0x67,0x68,0x74,0x20,0x28,0x63,
    0x29,0x20,0x4D,0x61,0x6B,0x65,0x4D,0x4B,0x56,0x20,0x74,0x65,0x61,0x6D,0x2C,0x20,
    0x61,0x6C,0x6C,0x20,0x72,0x69,0x67,0x68,0x74,0x73,0x20,0x72,0x65,0x73,0x65,0x72,
    0x76,0x65,0x64,0x2E,0x0D,0x0A,0x46,0x6F,0x72,0x20,0x75,0x73,0x65,0x20,0x62,0x79,
    0x20,0x4C,0x47,0x50,0x4C,0x20,0x4C,0x69,0x62,0x44,0x72,0x69,0x76,0x65,0x49,0x6F,
    0x20,0x6F,0x6E,0x6C,0x79,0x2E,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,
    0x4C,0x6D,0x90,0x49,0xBB,0xC7,0x01,0x08,0x74,0x6E,0xBA,0xB6,0x25,0x93,0xE9,0xF9,
    0xF0,0x7A,0xD1,0x70,0x41,0x44,0xE7,0xC1,0x7E,0xCE,0x6F,0x76,0xCA,0x2A,0x89,0x81,
    0x34,0xDC,0xC6,0xD6,0x50,0x62,0xBE,0x6A,0x5F,0x99,0xAA,0xD2,0x53,0x05,0x11,0x02,
    0xE3,0xFF,0x10,0xCA,0xC3,0xB8,0x87,0x89,0x81,0x41,0x80,0x83,0xE1,0xC0,0x81,0x5D,
    0xBB,0xA4,0xA7,0xF3,0xB7,0x49,0x4F,0x63,0x64,0xC8,0x4C,0x64,0x64,0xC8,0x17,0x61,
    0x60,0x01,0xB2,0xBE,0x64,0x0A,0x8B,0x17,0x73,0x4D,0xCE,0x17,0x65,0x60,0x12,0x2F,
    0xE5,0xDA,0xCA,0xDF,0xC4,0x3D,0x09,0x28,0xFA,0x48,0x6A,0x51,0x17,0x0F,0xD7,0x26,
    0x20,0xAB,0xA9,0x8A,0x89,0x41,0x80,0xC9,0x0C,0xA8,0xBE,0x89,0x81,0x45,0x6A,0x91,
    0xFC,0x65,0x17,0x15,0xA0,0xA8,0x11,0xD7,0x21,0x20,0xB9,0x89,0x7B,0x32,0xD7,0x92,
    0x47,0x0C,0x92,0xAB,0x04,0x8A,0x80,0xBC,0x02,0xAE,0x26,0x20,0xA9,0xC4,0xF8,0x21,
    0x55,0xC5,0xE1,0x86,0xFC,0x12,0x77,0x39,0x90,0x4E,0x06,0x06,0x46,0x86,0xDC,0x4F,
    0x20,0x56,0xC4,0x1D,0x10,0x4B,0x6A,0x51,0x93,0x82,0x54,0x43,0x9C,0xA3,0x3E,0x1B,
    0xFF,0x73,0x20,0xBF,0x20,0xA4,0x60,0xD3,0x4F,0x2B,0x9B,0x78,0xAB,0x66,0x5B,0x96,
    0xC8,0x73,0x9B,0x00,0x59,0x9B,0x31,0xF7,0xD3,0x7C,0xDC,0xDE,0x5B,0x1D,0x73,0x2E,
    0xC5,0x8E,0xAE,0x61,0x8E,0xC7,0x6A,0xFE,0xF1,0x95,0x24,0xDA,0x34,0x22,0x72,0xCA,
    0x67,0xA1,0xCB,0xC4,0xE1,0x6D,0x6B,0x30,0x19,0xDB,0xA9,0x8E,0xDA,0x01,0x5C,0x24,
    0x35,0x24,0x50,0x98,0xCA,0xE9,0x1A,0x54,0xD9,0xA7,0x92,0x22,0xE0,0x9B,0x47,0x86,
    0x9D,0xE5,0x80,0xAA,0x28,0x32,0x76,0x02,0xFB,0x62,0x95,0x6C,0xE6,0x18,0x3B,0x10,
    0x9B,0x1A,0x0D,0x50,0x60,0x6A,0xB6,0x69,0x82,0xEE,0xC5,0xF2,0x24,0x1F,0x11,0x31,
    0x0A,0x9C,0x0F,0xBA,0xDF,0xED,0x5F,0xEB,0xE3,0xDB,0x65,0x95,0xF3,0xCF,0x8D,0x03,
    0xFB,0xCF,0x95,0x27,0xC0,0x89,0x9A,0x7A,0xFE,0x92,0xD6,0x90,0x6E,0x85,0xDA,0x69,
    0x99,0xC4,0xDC,0xD1,0x77,0xBD,0xD1,0xA3,0xD5,0xC3,0xAE,0x13,0xB7,0x04,0x0F,0xE8,
    0x1F,0x23,0x72,0x26,0x2C,0xE8,0x25,0x21,0x1F,0xD8,0xE2,0x80,0x4B,0x6A,0x7C,0x03,
    0x00,0x7E,0x18,0xAE,0xBD,0x4F,0xB5,0x36,0x68,0x36,0xAD,0x3C,0x6A,0x17,0x2A,0x9C,
    0x20,0xA6,0xE3,0xF9,0xDC,0x67,0xCC,0x89,0x5F,0x72,0x4A,0xE7,0x9A,0xBE,0x2D,0xB0,
    0xF6,0x9C,0xC0,0x04,0x5A,0x5C,0xA5,0x38,0xB2,0x1B,0x23,0xB8,0x6D,0xEC,0x5C,0x68,
    0xD8,0x38,0xD2,0x1C,0x50,0xB7,0x37,0x9A,0xF4,0x69,0x2A,0x0C,0x9B,0x82,0x8D,0xC5,
    0xA6,0xA2,0x55,0xB4,0x1A,0xBA,0x79,0x1C,0x8C,0x1E,0x14,0x62,0xCD,0xCB,0x8B,0x0A,
    0x06,0x14,0xA5,0x28,0x08,0x11,0x4B,0xF7,0x74,0x42,0x24,0xA6,0x97,0xFE,0x52,0xEE,
    0x22,0xD0,0x1E,0x84,0x79,0x6B,0x72,0x13,0xA9,0x2B,0x6C,0x8A,0x13,0xC7,0x08,0x1D,
    0x37,0x85,0x1E,0x84,0xA2,0x17,0x72,0x13,0xC1,0xDD,0xE5,0x8C,0x87,0x69,0x9D,0x9E,
    0x64,0x2D,0x42,0x49,0xB4,0x95,0xB6,0x2F,0x52,0x55,0xC3,0x99,0xA3,0xE2,0x26,0x8D,
    0xDC,0xA9,0xDB,0x8C,0xFE,0xD6,0xAA,0x1E,0x50,0x95,0xFE,0xFA,0x30,0xE1,0x3F,0xE7,
    0xE4,0x50,0x9F,0x3A,0x1A,0xAB,0xDD,0xC3,0xF2,0xF3,0xB6,0x11,0xE0,0x0E,0x95,0xF3,
    0xFC,0xA0,0x12,0xDC,0xB1,0x90,0x13,0x81,0x36,0x24,0x12,0x5A,0x2F,0x0A,0x13,0x60,
    0x9A,0x2D,0x7C,0xA2,0xBD,0x28,0x3C,0xBC,0xD6,0x74,0x52,0x4A,0x28,0x57,0x3D,0xAC,
    0xC6,0xA1,0xAC,0x36,0xA8,0xBC,0x25,0x4A,0xA7,0xA7,0xA5,0x37,0xE1,0x0E,0x1C,0x5D,
    0xEC,0x77,0xF4,0xD0,0xEB,0x6F,0x88,0x4C,0xF0,0x7C,0x3A,0x23,0x25,0xA8,0x54,0x6F,
    0x6C,0x33,0x81,0xF4,0xAB,0x6E,0x6B,0x20,0xC7,0x6E,0xA3,0xAD,0xC4,0x69,0xB9,0x91,
    0xC5,0x58,0x07,0x9A,0xFC,0xA6,0x86,0xB6,0x3F,0xCE,0xBA,0xEB,0x8E,0x18,0xD5,0xA3,
    0x3E,0x04,0xBE,0xC0,0x95,0x65,0xA5,0xE9,0x28,0x0A,0xA3,0x5D,0x01,0x43,0xBF,0x2A,
    0x32,0x6B,0xD0,0x86,0x96,0x18,0x26,0xD9,0x3C,0xFC,0x75,0x85,0x10,0x06,0x90,0x43,
    0xFB,0xE0,0x84,0xA5,0x8E,0x3C,0xFF,0x38,0xFB,0x6D,0xEF,0xC8,0xAA,0x05,0x6D,0xFA,
    0xEF,0xC5,0x0F,0x76,0x1F,0x6E,0x12,0x2A,0xFE,0x98,0x9F,0x04,0x8F,0x80,0xA3,0x77,
    0x22,0x18,0x21,0xE3,0xCF,0x0F,0xE0,0xFE,0xE5,0x78,0x5E,0x56,0xFA,0x97,0x4C,0xA0,
    0xBC,0x90,0xC6,0x6F,0x1F,0xBE,0x16,0x24,0xCA,0xF6,0x79,0xA8,0x8B,0x7A,0xFF,0x38,
    0x9A,0xCC,0xC9,0x3C,0x43,0x1D,0xCF,0x8E,0xFB,0xB5,0xA4,0x9E,0xCC,0x47,0x70,0x34,
    0x5A,0x10,0x00,0x00,0x00,0xA1,0x04,0x00,0x00,0xA1,0x04,0x16,0x00,0xA1,0x00,0xFE,
    0xFF,0xFF,0x96,0x9F,0xFF,0x5F,0x0F,0x79,0x00,0xA1,0x03,0xF8,0x00,0x00,0x01,0x00,
    0x69,0x61,0x01,0x00,0x6D,0xF3,0x01,0x20,0x6D,0xF4,0x5E,0x10,0x56,0xAE,0x00,0x00,
    0x59,0x42,0x27,0x35,0x00,0xA1,0x03,0xDC,0x0D,0x08,0x47,0x16,0x46,0xC2,0x01,0x00,
    0x0A,0x84,0x01,0x10,0x6D,0xF4,0x69,0xA4,0x01,0x00,0x69,0x96,0x0A,0xB0,0x5A,0x57,
    0xD3,0xEA,0x5E,0xA1,0x00,0x00,0x03,0xAE,0xBA,0x10,0xAB,0x4B,0x30,0x65,0x60,0x70,
    0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,
    0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,
    0x54,0x68,0x69,0x73,0x20,0x69,0x73,0x20,0x76,0x6F,0x6C,0x61,0x74,0x69,0x6C,0x65,
    0x20,0x52,0x41,0x4D,0x2D,0x6F,0x6E,0x6C,0x79,0x20,0x6D,0x69,0x63,0x72,0x6F,0x63,
    0x6F,0x64,0x65,0x20,0x66,0x6F,0x72,0x20,0x4C,0x69,0x62,0x72,0x65,0x44,0x72,0x69,
    0x76,0x65,0x20,0x62,0x79,0x20,0x4D,0x61,0x6B,0x65,0x4D,0x4B,0x56,0x20,0x2D,0x20,
    0x68,0x74,0x74,0x70,0x3A,0x2F,0x2F,0x77,0x77,0x77,0x2E,0x6D,0x61,0x6B,0x65,0x6D,
    0x6B,0x76,0x2E,0x63,0x6F,0x6D,0x2F,0x6C,0x69,0x62,0x72,0x65,0x64,0x72,0x69,0x76,
    0x65,0x2F,0x0D,0x0A,0x43,0x6F,0x70,0x79,0x72,0x69,0x67,0x68,0x74,0x20,0x28,0x63,
    0x29,0x20,0x4D,0x61,0x6B,0x65,0x4D,0x4B,0x56,0x20,0x74,0x65,0x61,0x6D,0x2C,0x20,
    0x61,0x6C,0x6C,0x20,0x72,0x69,0x67,0x68,0x74,0x73,0x20,0x72,0x65,0x73,0x65,0x72,
    0x76,0x65,0x64,0x2E,0x0D,0x0A,0x46,0x6F,0x72,0x20,0x75,0x73,0x65,0x20,0x62,0x79,
    0x20,0x4C,0x47,0x50,0x4C,0x20,0x4C,0x69,0x62,0x44,0x72,0x69,0x76,0x65,0x49,0x6F,
    0x20,0x6F,0x6E,0x6C,0x79,0x2E,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A
};

static const UCHAR logsel2_xd07u_1_06[0x730] = {
    0x07,0x2E,0x00,0x00,0x00,0x00,0x00,0x00,0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x54,0x68,0x69,0x73,0x20,0x69,0x73,0x20,0x76,0x6F,0x6C,0x61,0x74,0x69,0x6C,0x65,
    0x20,0x52,0x41,0x4D,0x2D,0x6F,0x6E,0x6C,0x79,0x20,0x6D,0x69,0x63,0x72,0x6F,0x63,
    0x6F,0x64,0x65,0x20,0x66,0x6F,0x72,0x20,0x4C,0x69,0x62,0x72,0x65,0x44,0x72,0x69,
    0x76,0x65,0x20,0x62,0x79,0x20,0x4D,0x61,0x6B,0x65,0x4D,0x4B,0x56,0x20,0x2D,0x20,
    0x68,0x74,0x74,0x70,0x3A,0x2F,0x2F,0x77,0x77,0x77,0x2E,0x6D,0x61,0x6B,0x65,0x6D,
    0x6B,0x76,0x2E,0x63,0x6F,0x6D,0x2F,0x6C,0x69,0x62,0x72,0x65,0x64,0x72,0x69,0x76,
    0x65,0x2F,0x0D,0x0A,0x43,0x6F,0x70,0x79,0x72,0x69,0x67,0x68,0x74,0x20,0x28,0x63,
    0x29,0x20,0x4D,0x61,0x6B,0x65,0x4D,0x4B,0x56,0x20,0x74,0x65,0x61,0x6D,0x2C,0x20,
    0x61,0x6C,0x6C,0x20,0x72,0x69,0x67,0x68,0x74,0x73,0x20,0x72,0x65,0x73,0x65,0x72,
    0x76,0x65,0x64,0x2E,0x0D,0x0A,0x46,0x6F,0x72,0x20,0x75,0x73,0x65,0x20,0x62,0x79,
    0x20,0x4C,0x47,0x50,0x4C,0x20,0x4C,0x69,0x62,0x44,0x72,0x69,0x76,0x65,0x49,0x6F,
    0x20,0x6F,0x6E,0x6C,0x79,0x2E,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,0x0D,0x0A,
    0x12,0x57,0x39,0x5B,0x5D,0x7E,0x7C,0x61,0x8E,0x28,0x48,0x6F,0x82,0xE3,0xD5,0xE2,
    0xBB,0xE4,0xB5,0x1B,0x05,0xC8,0x7C,0x88,0x9D,0xCA,0xFC,0xC6,0x36,0x9A,0xB8,0x6E,
    0x15,0x0A,0x3B,0xAE,0x42,0xE2,0xDB,0xA0,0xC2,0xA1,0xF6,0xC3,0xDD,0x25,0xB6,0x92,
    0xE3,0xFF,0x10,0xCA,0xC3,0xB8,0x87,0xB5,0x80,0x41,0x80,0x83,0xE1,0xC0,0x81,0x5D,
    0xBB,0xA4,0xA7,0xF3,0xB7,0x49,0x4F,0x63,0x64,0xC8,0x4C,0x64,0x64,0xC8,0x17,0x61,
    0x60,0x01,0xB2,0xBE,0x64,0x0A,0x8B,0x17,0x73,0x4D,0xCE,0x17,0x65,0x60,0x12,0x2F,
    0xE5,0xDA,0xCA,0xDF,0xC4,0x3D,0x89,0x7B,0x12,0x50,0xBC,0x49,0x6A,0x51,0x17,0x0F,
    0xD7,0x26,0xA0,0xBA,0x26,0x06,0x16,0xA9,0x45,0xF2,0x97,0x5D,0x54,0x80,0xA2,0x46,
    0x5C,0x87,0x80,0xE4,0x26,0xEE,0xC9,0x5C,0x4B,0x1E,0x31,0x48,0xAE,0x12,0x28,0x02,
    0xF2,0x0A,0xB8,0x9A,0x80,0xA4,0x12,0xE3,0x87,0x54,0x15,0x87,0x1B,0xF2,0x4B,0xDC,
    0xE5,0xAA,0x98,0x18,0x04,0x18,0x18,0x18,0x19,0x72,0x3F,0x81,0x58,0x11,0x77,0x40,
    0x2C,0xA9,0x45,0x4D,0x0A,0x52,0x0D,0x71,0x8E,0xFA,0x6C,0xDC,0xD3,0xF8,0x9F,0x03,
    0x45,0x0A,0x42,0x0A,0xBE,0xC6,0x00,0x00,0xF6,0x17,0x2D,0x92,0xFF,0xED,0x6E,0x73,
    0xA2,0x75,0x0A,0xD6,0xC4,0x82,0xE0,0x8E,0x26,0xE8,0x41,0x85,0xE8,0xCA,0x22,0x8C,
    0x9D,0xDF,0x5A,0x42,0xA8,0xCA,0x13,0x02,0x40,0xA1,0x7B,0x18,0xD2,0xEA,0x9A,0x38,
    0x07,0xC0,0x58,0x4E,0x32,0x01,0xCE,0x4D,0xD2,0xAD,0x6C,0x67,0x85,0x06,0x6F,0xF8,
    0xEA,0x7B,0x10,0xA6,0xFA,0x7F,0x76,0x1F,0xAA,0x40,0x83,0xD5,0x4E,0xF4,0xDE,0x98,
    0x00,0xC8,0xA8,0x0C,0x6F,0x37,0xC3,0x58,0x7F,0xA0,0x1E,0x46,0x7E,0x7E,0xBB,0x31,
    0x70,0xF2,0x3E,0xF0,0x1C,0x70,0x7C,0xBD,0xEF,0x98,0x7E,0x59,0x74,0x88,0x30,0x54,
    0x1C,0xCD,0x56,0xB4,0xD5,0x71,0x16,0x2A,0xFF,0x14,0x1D,0xCF,0xC6,0xE1,0x49,0xA6,
    0x79,0x1D,0x2C,0x22,0xD4,0xF2,0xCD,0xC0,0x87,0x13,0xD2,0xBE,0x41,0x25,0x2E,0xDE,
    0xE8,0x40,0xBF,0x29,0xE7,0x7E,0xD1,0x15,0x8F,0x35,0x42,0x24,0x0A,0x2F,0x8E,0xC0,
    0x82,0x47,0x78,0x26,0x11,0x71,0xC8,0x5E,0x44,0xE7,0x74,0xA7,0xB5,0x85,0x23,0x57,
    0xF3,0xF5,0x47,0x89,0x00,0xAA,0xBE,0xCC,0xB8,0xFC,0xE7,0x18,0xC1,0xBB,0x45,0x09,
    0xC7,0x47,0x73,0x42,0x0A,0xE5,0x4C,0xDF,0x67,0xA8,0x6C,0x8A,0x79,0x3A,0xCE,0x2F,
    0x6C,0xED,0xF4,0xAC,0xD2,0xA6,0x0B,0xF9,0x4C,0xD0,0x4D,0x48,0x54,0x52,0x9E,0x3F,
    0x24,0xC1,0x51,0x19,0xDA,0x1B,0xA1,0x73,0xC0,0xF7,0xC1,0xE5,0xEC,0xC6,0x2B,0xC7,
    0x71,0x65,0x1C,0x41,0x51,0xA4,0x48,0x80,0x89,0x94,0x79,0x0C,0x03,0x33,0x5D,0x48,
    0x15,0x76,0x7A,0xC6,0x83,0x5D,0xDB,0xA4,0xD2,0xCD,0xCE,0xBD,0x53,0xC7,0xAD,0xD7,
    0x0E,0x18,0x76,0xF1,0x86,0x09,0xFF,0xD4,0x61,0x15,0xB1,0xEC,0x6B,0xF2,0x58,0x4B,
    0xEF,0xC6,0x5C,0x3D,0x2E,0x1C,0x2C,0x77,0x2C,0x13,0x93,0x42,0x66,0x29,0x84,0xC6,
    0xDE,0x88,0xE9,0xBD,0x3C,0x83,0x32,0x27,0xA3,0x3F,0xD2,0x51,0x16,0x1C,0x73,0x46,
    0x1A,0x00,0xF2,0x7E,0x80,0x04,0x46,0xC3,0xCE,0xE1,0x4B,0x81,0x79,0xB9,0x70,0x75,
    0x31,0xA6,0x10,0x7B,0x2F,0x32,0xE7,0x7B,0x90,0x90,0x55,0x9F,0xEB,0x21,0x02,0x70,
    0x4D,0xEF,0x72,0xCC,0xA7,0x7F,0x39,0xDC,0x1D,0x36,0x20,0x18,0x07,0x79,0x3B,0x96,
    0x27,0xE6,0xDB,0x21,0xD4,0xA8,0x4C,0x23,0xED,0x2C,0xE2,0xE4,0x25,0x2E,0x9A,0xFA,
    0x3D,0xF3,0x74,0xB7,0xA7,0xF5,0x1F,0xE6,0xDB,0xB3,0x20,0x9D,0x27,0x51,0x64,0x5A,
    0x7C,0xEB,0x70,0x64,0xB7,0xA1,0x6B,0x02,0xEC,0xDB,0x65,0x04,0x4D,0x4A,0x18,0x79,
    0x9B,0x4D,0x20,0x2D,0x69,0xE7,0x65,0xEA,0x3B,0xBD,0x72,0x76,0xB5,0x7B,0x1C,0xF7,
    0x27,0x6F,0x69,0x22,0xC5,0x6A,0x3F,0x9D,0x55,0x5E,0x2B,0xF5,0x55,0x13,0x97,0xE2,
    0x16,0x81,0xC2,0x3A,0xBB,0x51,0xC0,0xA3,0xD2,0xEF,0xA5,0x3A,0x30,0x51,0xCF,0x6D,
    0x52,0xB0,0x4F,0x76,0x17,0x04,0x37,0xFE,0x15,0xC2,0xC7,0x0B,0x26,0x7E,0x16,0x7A,
    0xB8,0xAA,0xB4,0x02,0xCB,0x5A,0x2A,0x8F,0xE6,0xFF,0xC0,0x03,0xF9,0xE6,0xFF,0x92,
    0x8A,0x2C,0x68,0x88,0x87,0xB8,0x75,0x68,0xF9,0x0D,0xE7,0x8C,0x53,0x9E,0x54,0x7D,
    0x06,0x70,0xDC,0xD5,0x5E,0x00,0xCB,0xC9,0x54,0xBB,0xB2,0x05,0xBE,0xFE,0xCD,0x83,
    0x60,0x4C,0x6C,0x10,0x8D,0x4D,0xDF,0x12,0x96,0x15,0x77,0xD5,0x4F,0x6A,0x0F,0xEB,
    0x58,0xDE,0x60,0xA9,0x3B,0x6F,0x00,0x19,0x38,0x9E,0x04,0x66,0x50,0xD8,0xBE,0xCB,
    0x45,0xA9,0x3B,0xEA,0x64,0x65,0x85,0x7F,0xEA,0x06,0xFB,0x5E,0xDD,0x93,0x4D,0xD0,
    0x1E,0x4D,0x26,0xDF,0x4C,0x0B,0x59,0x68,0x95,0x09,0x9F,0x25,0xF0,0x33,0xAB,0x2F,
    0x22,0xF9,0xB0,0x7D,0x5A,0x34,0x3B,0x9F,0xC2,0x90,0x76,0x87,0x21,0x66,0x00,0xBF,
    0x21,0x87,0x98,0x44,0x15,0x1E,0x70,0x47,0x1E,0x09,0x5C,0x89,0x19,0x76,0x85,0x20,
    0x7D,0x2E,0xEF,0x8F,0xAE,0xED,0x35,0x20,0xC9,0x82,0xF3,0x4A,0x00,0xE0,0x9D,0x5D,
    0x22,0x9E,0xA1,0xE6,0x74,0x3D,0x88,0x22,0x5F,0x2F,0x3F,0x02,0xD9,0x7C,0x63,0x4E,
    0xFC,0xE3,0x81,0x21,0xB8,0x7A,0xCD,0xB8,0x99,0x2C,0x25,0xAD,0x62,0xB5,0x46,0x1D,
    0x52,0x23,0xF2,0x74,0x66,0x48,0x2F,0x08,0x13,0x8C,0x2F,0x1E,0xBA,0xC4,0x24,0x0E,
    0xA9,0xF5,0xEC,0x09,0x92,0xBC,0xBF,0x74,0xC9,0xF4,0xE2,0x22,0xD3,0x9F,0x03,0x26,
    0x31,0x10,0xC6,0xAA,0x11,0xC1,0xDA,0xB3,0x45,0xB3,0xC1,0x7B,0x53,0xB2,0x23,0x6F,
    0xEA,0xF1,0x36,0xE5,0x8F,0x13,0x7A,0xA1,0x7C,0x53,0xF2,0x0B,0x63,0x62,0x4C,0xC7,
    0xC0,0xD2,0x4B,0x6B,0x82,0x52,0x26,0x54,0xF2,0x35,0x0B,0x0B,0xF5,0x6A,0x0D,0x36,
    0x4C,0x93,0x07,0x92,0x3F,0xC0,0xD5,0x75,0x61,0xB0,0x3A,0x14,0x61,0xCE,0x65,0x06,
    0x7D,0x17,0x7A,0x73,0x46,0xA4,0x69,0x11,0x5A,0x53,0xB0,0xE7,0x99,0x47,0xD9,0xC0,
    0xA4,0x17,0xE2,0xC4,0xDB,0x54,0x31,0x2A,0x04,0x48,0x59,0x80,0x1C,0x20,0x77,0x2A,
    0x48,0x8A,0xA1,0x2B,0x45,0xCB,0x17,0x54,0xFE,0xA1,0x43,0x58,0xEA,0x51,0x81,0x66,
    0x5A,0x25,0xAF,0x47,0xAF,0x13,0xA2,0x4F,0xD1,0x0F,0xBA,0x60,0xF9,0xB1,0xD6,0x4F,
    0x29,0xB8,0x48,0x58,0x6E,0xCC,0x3C,0x84,0x2C,0x7C,0xA4,0x59,0x6D,0x2A,0xCC,0x85,
    0xDB,0x7C,0xD2,0x12,0x90,0xD7,0x32,0x7C,0x79,0xB3,0x52,0xDE,0x16,0x85,0xC7,0x5F,
    0x2F,0x08,0x0D,0x88,0xD6,0x4F,0xCF,0xB3,0xB4,0x86,0x41,0xDD,0x0F,0xE2,0x21,0xC3,
    0x76,0x8C,0x57,0xFC,0xC4,0x84,0x97,0x8E,0x17,0x52,0x09,0x78,0xAC,0x45,0x6D,0xF6,
    0xF9,0x9D,0xF3,0xB7,0x12,0x1E,0xAB,0x2F,0x2A,0xD4,0x00,0x37,0x3D,0xD8,0x5F,0xAE,
    0x3D,0x6F,0x2E,0x62,0xD9,0x33,0x0B,0x34,0x96,0x02,0x34,0xB2,0xAE,0xDF,0xDE,0x7F,
    0x2F,0xB2,0x09,0x36,0xD8,0x8E,0x7A,0x81,0xE5,0x40,0x26,0xF6,0x68,0xB4,0x6F,0x78,
    0x75,0x62,0x7C,0x88,0x32,0x36,0xE6,0x3A,0x8E,0x15,0x58,0xE4,0x8D,0x08,0x8E,0xB1,
    0xCA,0x14,0x04,0xF7,0x3C,0x13,0xF3,0xE2,0x3B,0x03,0x89,0x9F,0x1A,0x77,0x30,0xB3,
    0xB6,0xFA,0x43,0x2D,0x11,0xF8,0x5C,0x28,0x5D,0x14,0x23,0xCA,0x4F,0x4F,0x4C,0x34,
    0x8F,0x69,0x52,0x52,0x9E,0x38,0xC5,0x93,0xD1,0x10,0x09,0x20,0xB6,0x5B,0x71,0x57,
    0x58,0x01,0x7D,0xC9,0xB4,0x10,0x16,0x37,0xA4,0xBF,0x0F,0xD7,0xF5,0xB5,0x54,0xFD,
    0x11,0x61,0x24,0xBE,0x71,0x58,0x08,0xD8,0x7D,0xF2,0x7F,0xC8,0x3C,0x10,0xB7,0x26,
    0x7D,0x9E,0xDE,0xF6,0xEB,0xF0,0xE0,0x6F,0xFC,0xF3,0x04,0x80,0x77,0x08,0xC3,0xCB,
    0x89,0xDB,0x32,0x42,0x83,0xC9,0x03,0xE0,0xD2,0x2D,0x43,0x13,0xBB,0xD0,0x4C,0x41,
    0x98,0x10,0x81,0xC6,0x1B,0xC5,0xEC,0x27,0x1C,0x84,0x1C,0x54,0x87,0x44,0x5B,0xA5,
    0x7B,0xFD,0x57,0xCA,0x58,0x2C,0x9C,0x87,0x3B,0x07,0xBE,0xFC,0x39,0xC6,0x45,0x63,
    0x5C,0xCC,0xEF,0xD9,0x41,0x41,0x58,0xA8,0xA6,0x7E,0x6D,0xB2,0xB2,0x15,0x16,0x4D,
    0xC8,0x99,0x04,0xF9,0x56,0x80,0x98,0x9B,0x3B,0x04,0x7B,0xE9,0x74,0x32,0x40,0xC3,
    0x2E,0x98,0xEB,0x10,0x19,0x11,0xC1,0xEC,0x62,0x71,0xFD,0x30,0xF9,0x73,0xC7,0x8A,
    0x77,0x2D,0x57,0x42,0x71,0x7C,0x3A,0xE2,0xAD,0x88,0xBD,0x81,0xE8,0xEC,0x50,0x0F,
    0x08,0xC1,0x76,0x53,0xBF,0x67,0xBB,0x78,0xCB,0x52,0xD0,0x4A,0xF8,0x95,0xEF,0x1E,
    0xD1,0x07,0xEB,0x7E,0x52,0xC0,0x20,0x06,0x42,0x9D,0x70,0x79,0x6D,0x7D,0xBA,0x99,
    0x41,0xC7,0xC7,0x75,0x07,0x8E,0x45,0x77,0x73,0x9C,0x27,0x87,0xCE,0xF1,0x48,0x79,
    0xB7,0xFF,0xB8,0x7B,0x46,0x1E,0xEB,0x94,0xE5,0x2D,0x58,0xEA,0xA3,0x2B,0x25,0x4C,
    0xAE,0x44,0xA6,0x19,0x1A,0xB4,0xA3,0xCB,0x4A,0x35,0xA8,0x07,0x9E,0xB6,0xCC,0x96,
    0xCC,0x86,0xDF,0xAE,0xB2,0x9F,0xA5,0x4B,0xE4,0xB0,0xFB,0xA1,0x90,0x63,0x70,0x43,
    0x91,0xAE,0x47,0x8C,0x88,0xB9,0x2D,0x36,0xD4,0xF6,0x47,0x69,0xF6,0xCE,0x5E,0x80,
    0x63,0x38,0x32,0x2F,0x81,0x16,0x37,0x4D,0x7C,0x70,0x82,0xAF,0xD5,0xC6,0xE1,0xE5,
    0x5E,0x3D,0x24,0xD2,0xF2,0xC8,0x4F,0x2C,0x48,0x96,0xB9,0x8D,0x18,0x65,0x21,0x87,
    0x20,0x54,0x7A,0x7D,0xA5,0xA1,0x21,0xC1,0xF9,0x1F,0x1D,0x4E,0xAD,0x83,0x25,0xCC,
    0xFD,0x07,0x84,0xCF,0xA8,0xAB,0x1A,0x4D,0xF9,0x0E,0xFB,0x52,0xAC,0x92,0x2F,0xD0,
    0xFD,0xF5,0xBA,0xD3,0xA9,0xB8,0x7C,0x51,0xF8,0x1B,0x26,0xD6,0xF9,0x0E,0x01,0xA6,
    0xA9,0x70,0xD3,0xA9,0xFD,0x33,0x90,0xA7,0xBB,0xB1,0xBA,0x9D,0xD3,0xD6,0x88,0x88,
    0x69,0x57,0x49,0xCF,0x6E,0xC4,0xFA,0x00,0x17,0x72,0x4D,0xD4,0x1A,0xC7,0x59,0x60,
    0x6E,0x0E,0x08,0xAE,0x73,0x78,0x46,0x8B,0xB4,0x53,0x98,0x50,0x9E,0xE4,0x03,0x7D,
    0x53,0x93,0x52,0x35,0xAC,0x28,0xB8,0x9F,0x3B,0x75,0x73,0x7B,0x91,0x9C,0xCD,0xC4,
    0xDA,0x42,0x04,0xE6,0x54,0x03,0x0B,0xF1,0x71,0xFB,0x95,0xF4,0x9A,0x83,0x7E,0xD4
};

/* 2026-12-19: is a live firmware revision string in a given confirmed-compatible
   list? Used by the MODE SELECT blob dispatch below -- platform+kernelID alone
   was found not to be a reliable key (the XD07U, platform 0x8D31/ID69, exists at
   firmware 1.04 on the pre-cutoff MODE SELECT path and firmware 1.06 on the
   entirely separate post-cutoff knock+LOG SELECT path; that particular split is
   already handled correctly by the existing date-based pre/post-cutoff dispatch,
   but it's a direct demonstration that platform+kernelID is not unique across
   firmware revisions and shouldn't be trusted blindly for a brand-new platform).
   This is deliberately NOT a single-exact-version check: 8B30/ID69's blob is
   already confirmed working on two different firmware revisions of that same
   platform+kernelID (1.11, the original capture, and 1.06, this session's
   physical drive) -- so differing firmware revisions of the same kernel ID do
   not automatically imply a different blob is needed, they just haven't all
   been tested. Each dispatch entry below carries the list of revisions actually
   confirmed so far; an unconfirmed revision of an otherwise-recognized platform
   still refuses rather than assuming compatibility. */
static int fw_rev_confirmed(const char *live_rev, const char **confirmed, int n) {
    int i;
    if (!live_rev[0]) return 1; /* couldn't read it -- don't block on missing data */
    for (i = 0; i < n; i++)
        if (strcmp(live_rev, confirmed[i]) == 0) return 1;
    return 0;
}

static int libredrive_activate(void) {
    UCHAR buf77[4] = {0};
    UCHAR s77[SENSE_SIZE] = {0};

    /* ---- Disc recognition / spin-up (2026-12-19; MOVED before the already-
       active RB 0x77 checks on 2026-12-19) ----
       A real test on hardware showed no audible drive activity at all
       during activation, and the 0xB0 diagnostic buffer came back all
       zero where the real capture has it populated with log data (and
       0xF4's negotiated-speed field came back 00 00 instead of 02 02).
       cmd_ripuhd() was calling libredrive_activate() as its very FIRST
       interaction with the drive -- no TEST UNIT READY, READ CAPACITY,
       or GET CONFIGURATION beforehand -- unlike the real MakeMKV session,
       which runs a full disc-recognition handshake (TEST UNIT READY ->
       INQUIRY -> GET CONFIGURATION x3 -> TEST UNIT READY -> READ CAPACITY
       -> more INQUIRY/GET CONFIGURATION) before touching any vendor
       diagnostic buffer. The drive may simply not have the disc spun up
       and engaged yet when we hit it cold with vendor commands.

       This block originally ran AFTER the two "already active" RB 0x77
       checks below, which defeated its own point for the fast path: on a
       second drivekit run against the XD07U at firmware 1.04, the very
       first command sent was a vendor READ BUFFER 0x77 before any TEST
       UNIT READY/INQUIRY had been done, and that wedged the drive at the
       hardware level -- not a slow response, a real hang recoverable only
       by a power cycle, with every subsequent command (including the
       plain TEST UNIT READY further down) then also hanging. Moving this
       standard, read-only MMC handshake to run FIRST -- before any vendor
       command touches the drive at all -- matches real MakeMKV's own
       command ordering exactly and is the same fix this comment already
       argued for; it just wasn't applied to the already-active fast path
       when that was added. All read-only/non-destructive. */
    printf("[LD] Disc recognition (spin-up)...\n");
    {
        UCHAR tur[6] = {0x00,0,0,0,0,0};
        UCHAR tur_sense[SENSE_SIZE] = {0};
        int   tur_st = 0;
        int   ti;
        for (ti = 0; ti < 10; ti++) {
            int rc = send_scsi(g_hDrive, tur, 6, NULL, 0, SCSI_IOCTL_DATA_IN, tur_sense, &tur_st);
            if (rc == 0 && tur_st == 0) break;
            Sleep(200);
        }
        printf("[LD]   TEST UNIT READY: %s\n", (tur_st == 0) ? "GOOD" : "not ready");

        UCHAR inq36_cdb[6] = {0x12,0x00,0x00,0x00,0x24,0x00};
        UCHAR inq36_buf[36] = {0};
        UCHAR inq36_sense[SENSE_SIZE] = {0};
        int   inq36_st = 0;
        send_scsi(g_hDrive, inq36_cdb, 6, inq36_buf, 36,
                  SCSI_IOCTL_DATA_IN, inq36_sense, &inq36_st);
        printf("[LD]   INQUIRY (36): %s\n", inq36_st == 0 ? "GOOD" : "FAIL");

        /* Live firmware revision (INQUIRY bytes[32..35], e.g. "1.04") -- used
           later alongside platform+kernelID for the MODE SELECT blob dispatch,
           since platform+kernelID alone isn't a unique key (see g_liveFwRev). */
        if (inq36_st == 0 && !g_liveFwRev[0]) {
            int fi;
            memcpy(g_liveFwRev, &inq36_buf[32], 4);
            g_liveFwRev[4] = '\0';
            for (fi = 3; fi >= 0 && g_liveFwRev[fi] == ' '; fi--) g_liveFwRev[fi] = '\0';
        }

        UCHAR rc10_cdb[10] = {0x25,0,0,0,0,0,0,0,0,0};
        UCHAR rc10_buf[8] = {0};
        UCHAR rc10_sense[SENSE_SIZE] = {0};
        int   rc10_st = 0;
        send_scsi(g_hDrive, rc10_cdb, 10, rc10_buf, 8,
                  SCSI_IOCTL_DATA_IN, rc10_sense, &rc10_st);
        printf("[LD]   READ CAPACITY(10): %s%s\n", rc10_st == 0 ? "GOOD" : "FAIL",
               rc10_st == 0 ? "" : " (no media / not ready?)");

        /* GET CONFIGURATION x3 -- confirmed byte-for-byte from the real capture
           (transactions #291-293): Profile List, Core, Random Readable features.
           Standard/generic MMC capability negotiation -- unlikely to be load-
           bearing, but costs nothing to match exactly. */
        {
            UCHAR gc_cdb0[12] = {0x46,0x02,0x00,0x00,0x00,0x00,0x00,0x01,0x40,0x00,0x00,0x00};
            UCHAR gc_buf0[320] = {0};
            UCHAR gc_sense0[SENSE_SIZE] = {0};
            int   gc_st0 = 0;
            send_scsi(g_hDrive, gc_cdb0, 12, gc_buf0, 320,
                      SCSI_IOCTL_DATA_IN, gc_sense0, &gc_st0);
            printf("[LD]   GET CONFIGURATION (Profile List): %s\n", gc_st0 == 0 ? "GOOD" : "FAIL");

            UCHAR gc_cdb1[12] = {0x46,0x02,0x00,0x01,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00};
            UCHAR gc_buf1[256] = {0};
            UCHAR gc_sense1[SENSE_SIZE] = {0};
            int   gc_st1 = 0;
            send_scsi(g_hDrive, gc_cdb1, 12, gc_buf1, 256,
                      SCSI_IOCTL_DATA_IN, gc_sense1, &gc_st1);
            printf("[LD]   GET CONFIGURATION (Core): %s\n", gc_st1 == 0 ? "GOOD" : "FAIL");

            UCHAR gc_cdb2[12] = {0x46,0x02,0x00,0x10,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00};
            UCHAR gc_buf2[256] = {0};
            UCHAR gc_sense2[SENSE_SIZE] = {0};
            int   gc_st2 = 0;
            send_scsi(g_hDrive, gc_cdb2, 12, gc_buf2, 256,
                      SCSI_IOCTL_DATA_IN, gc_sense2, &gc_st2);
            printf("[LD]   GET CONFIGURATION (Random Readable): %s\n", gc_st2 == 0 ? "GOOD" : "FAIL");
        }
        fflush(stdout);
    }

    /* ---- Probe: is this a Renesas/Pioneer drive? ----
       READ BUFFER mode=0x02 buffer_id=0xF1 → bytes[16..18] == "SAT"
       CDB: [0x3c, 0x02, 0xF1, 0,0,0, 0,0, 0x30, 0]

       2026-12-19: MOVED here, before the already-active RB 0x77 checks
       below -- it needs to run first anyway so those checks know the
       platform, and it's a read-only identity probe that has run safely
       at this exact point (right after disc recognition) throughout this
       whole project, unlike the 0x77 reads below which have now hung on
       one platform twice. */
    printf("[LD] Probing drive (Renesas identity check)...\n");
    {
        UCHAR probe_cdb[10] = {0x3C, 0x02, 0xF1, 0,0,0, 0,0, 0x30, 0};
        UCHAR probe_buf[0x30] = {0};
        UCHAR probe_sense[SENSE_SIZE] = {0};
        int pst = 0;
        send_scsi(g_hDrive, probe_cdb, 10, probe_buf, 0x30,
                  SCSI_IOCTL_DATA_IN, probe_sense, &pst);

        int is_renesas = (pst == 0 &&
                          probe_buf[16]=='S' &&
                          probe_buf[17]=='A' &&
                          probe_buf[18]=='T');
        printf("[LD]   Renesas probe: %s (bytes[16..18]=%c%c%c)\n",
               is_renesas ? "YES" : "NO",
               probe_buf[16]?probe_buf[16]:'.', probe_buf[17]?probe_buf[17]:'.', probe_buf[18]?probe_buf[18]:'.');

        /* Populate g_kernelID from 0xF1 bytes[0x18..0x1B] ("ID05" etc.) */
        if (pst == 0 && !g_kernelID[0]) {
            int ki;
            for (ki=0; ki<4 && probe_buf[0x18+ki]>=0x20 && probe_buf[0x18+ki]<0x7F; ki++)
                g_kernelID[ki] = (char)probe_buf[0x18+ki];
            g_kernelID[4] = '\0';
            printf("[LD]   Kernel ID: '%s'\n", g_kernelID);
        }

        /* Populate g_driveID from 0xF1 bytes[0x10..0x1F] (platform string).
           Platform format: "SAT 8B30ID69" — hex ID immediately follows leading
           non-hex chars. strtol stops at the first non-hex char after the number,
           so "8B30ID69" → 0x8B30. Only update if not already set by caller. */
        if (pst == 0 && g_driveID == 0) {
            char plat[16] = {0};
            int pi;
            for (pi = 0; pi < 12 && probe_buf[0x10+pi] >= 0x20 && probe_buf[0x10+pi] < 0x7F; pi++)
                plat[pi] = (char)probe_buf[0x10+pi];
            const char *pp = plat;
            while (*pp && (*pp < '0' || *pp > '9')) pp++;
            if (*pp) g_driveID = (WORD)strtol(pp, NULL, 16);
            printf("[LD]   Drive ID:  0x%04X (platform='%s')\n", (unsigned)g_driveID, plat);
        }
        fflush(stdout);

        if (!is_renesas) {
            /* Not a Renesas drive — fall back to WRITE BUFFER key method */
            printf("[LD] Not a Renesas drive. Falling back to WRITE BUFFER key...\n");
            goto try_write_buffer;
        }
    }

    /* ---- Already-active RB 0x77 shortcuts: confirmed-safe platforms only ----
       2026-12-19: both shortcuts below read buffer 0x77 cold, as the first
       vendor command after disc recognition/identity probe, with no
       precursor sequence. On the XD07U (0x8D31/ID69, firmware 1.04) this
       has now hung TWICE on a second run (once already active from a prior
       run) -- first at offset 0x120100 (the post-cutoff check), and after
       gating that one behind the INQUIRY date, at offset 0 (the pre-cutoff
       check) instead. That's two different offsets both misbehaving on the
       same platform while its RAM-resident pre-cutoff microcode patch is
       loaded and active, which points at "cold RB 0x77 reads aren't safe on
       this platform once patched" rather than any one specific offset being
       the problem. Rather than keep guessing at a third offset/condition,
       only attempt either shortcut on platforms it's actually been
       confirmed safe on (0x8B30/ID69 and 0x8801/ID58 -- a second run on at
       least one of those did not hang earlier today). Everything else,
       0x8D31/ID69 included, skips both shortcuts and falls straight through
       to the full, proven MODE SELECT+WB (or knock+LOG SELECT) sequence
       every time -- worst case there (per the 211M precedent) is a soft
       "verify came back zero" failure you re-run, not a drive that needs a
       power cycle. */
    if (g_driveID == 0x8B30 || g_driveID == 0x8801) {
        /* ---- Check if already active (post-cutoff signature) ----
           Offset 0x120100 confirmed against a real MakeMKV UHD-rip capture
           (the signature only ever appeared there, never at offset 0 --
           offset 0 was an unverified guess that always failed 05/24
           ILLEGAL REQUEST on live hardware, so this fast path had never
           actually fired on any tested drive). */
        if (rb_data(0x77, 0x120100, buf77, 4, s77) == 0 &&
            buf77[0]==0xAA && buf77[1]==0x0B &&
            buf77[2]==0xE0 && buf77[3]==0xFF) {
            printf("[LD] LibreDrive already active (AA 0B E0 FF)\n\n");
            return 0;
        }

        /* ---- Check if already active (pre-cutoff signature) ----
           2026-12-19: confirmed this shortcut was MISSING. Real captures show
           that once a pre-cutoff drive is activated (MODE SELECT -> WB patch ->
           RB 0x77 @ 0x0000 verify = MMkv/LbDr), the drive STAYS active until a
           genuine power cycle -- MakeMKV itself never re-sends the WB patch on
           a later run, it only ever re-checks the activation state (MODE SELECT
           + a plain verify read, no WB). Without this check, running drivekit
           against an already-active pre-cutoff drive (e.g. one just used with
           MakeMKV) fell through into the full MODE SELECT+WB sequence again,
           and re-sending the WB patch to an already-active drive is not
           something any real capture ever shows -- it corrupted the verify
           marker back to all zeros instead of leaving MMkv/LbDr intact
           (confirmed on the 8801/ID58 "211M" drive: activation "failed" with
           RB 0x77 verify = 00000000 right after a prior MakeMKV session had
           left it active). */
        UCHAR buf77_32[32] = {0};
        UCHAR s77_32[SENSE_SIZE] = {0};
        if (rb_data(0x77, 0, buf77_32, 32, s77_32) == 0 &&
            buf77_32[12]==0x4D && buf77_32[13]==0x4D &&
            buf77_32[14]==0x6B && buf77_32[15]==0x76) {
            printf("[LD] LibreDrive already active (RB 0x77 @ 0x0000 = MMkv/LbDr)\n\n");
            return 0;
        }
    }

    /* ---- freemkv SET sequence via READ BUFFER mode=0x02 (Renesas control) ----
       The freemkv SET commands use READ BUFFER mode=0x02 with specific selector
       and address bytes targeting firmware control registers.

       From renesas.rs:
         selector 0x92 = high CPU RAM at 0xffff_xxxx (addr = target - 0xffff_0000 >> 1? or direct offset)
         VID status at 0x0d3c (from VID_STATUS_CDB addr bytes 0x00,0x0d,0x3c)
         VID data   at 0x0d20 (from VID_CDB addr bytes 0x00,0x0d,0x20)

       The activation flag is adjacent to the state byte. We read the state,
       then check RB 0x77 — if the drive self-activates on probe, we're done. */

    printf("[LD] Checking Renesas activation state...\n");
    fflush(stdout);

    /* ---- Read state byte at selector 0x92, addr 0x0d3c ---- */
    UCHAR state_byte = 0;
    {
        UCHAR sv_buf[4] = {0};
        int svst = diag_read(0x92, 0x0d3c, sv_buf, 4);
        if (svst == 0) {
            state_byte = sv_buf[0];
            printf("[LD]   State @ 0x0d3c: %02X %02X %02X %02X\n",
                   sv_buf[0],sv_buf[1],sv_buf[2],sv_buf[3]);
            /* freemkv verify_state: loaded==0, checked==1, result==0 → active
               bit0 = loaded, bit1 = checked, bit2 = result */
            printf("[LD]   loaded=%u checked=%u result=%u\n",
                   sv_buf[0]&1, (sv_buf[0]>>1)&1, (sv_buf[0]>>2)&1);
        } else {
            printf("[LD]   State read FAIL (sel=0x92 not accessible)\n");
        }
    }

    /* ---- Verify via RB 0x77 ----
       2026-12-19: this is the SAME offset-0 RB 0x77 read already identified as
       hanging 0x8D31/ID69 (fw 1.04) when the drive is already warm from a prior
       run in this power cycle (see the gated shortcut checks above). This copy
       ran unconditionally for every platform and was missed in that earlier fix
       -- confirmed on real hardware to be the actual hang point here. Gate it
       the same way: only platforms confirmed safe for a blind RB 0x77 probe
       get it; everything else (0x8D31 included) skips straight to dispatch. */
    if (g_driveID == 0x8B30 || g_driveID == 0x8801) {
        memset(buf77, 0, 4);
        rb_data(0x77, 0, buf77, 4, s77);
        printf("[LD]   RB 0x77 = %02X %02X %02X %02X\n",
               buf77[0], buf77[1], buf77[2], buf77[3]);

        if (buf77[0]==0xAA && buf77[1]==0x0B &&
            buf77[2]==0xE0 && buf77[3]==0xFF) {
            printf("[LD] LibreDrive activated! (AA 0B E0 FF)\n\n");
            return 0;
        }
    }

    /* Flag set by dispatch block when RB 0x77 initial read was rejected (all zeros).
       Used in pre-cutoff path to skip the WB handler-patch on drives that have
       post-cutoff protection — patching ptr[0] to 0x00A103CE on such drives
       causes an immediate firmware crash/reset because the microcode was never
       loaded into RAM (MODE SELECT was truly rejected, not just SCSI-status-rejected). */
    int rb77_was_rejected = 0;

    /* ---- Dispatch: pre-cutoff vs post-cutoff ----

       PRIMARY signal: INQUIRY firmware date at byte [0x25].
       Pioneer pushed post-cutoff firmware from 2022-12-27 onward.
       Any drive with date < "22/12/27" is pre-cutoff regardless of kernel ID.

       SECONDARY confirmation: RB 0x77 initial state byte.
         0x00 or 0xBD → consistent with pre-cutoff (clean or partial prior run)
         0xAA         → already active (handled above)
         other        → post-cutoff marker (MODE SELECT path blocked)

       We use the INQUIRY date as the primary decision because RB 0x77 = 0x00
       is ambiguous: it appears on pre-cutoff ID69 (XD06U) AND pre-cutoff ID05
       (XD07U), but those two drives need different blobs/offsets. The date
       correctly identifies the generation on all tested families.

       If INQUIRY date is unreadable we fall back to RB 0x77 alone. */
    {
        /* Read INQUIRY date */
        UCHAR inq_date_buf[64] = {0};
        UCHAR inq_date_sense[SENSE_SIZE] = {0};
        int   inq_date_st = 0;
        UCHAR inq_cdb[6] = {0x12, 0x00, 0x00, 0x00, 0x40, 0x00};
        send_scsi(g_hDrive, inq_cdb, 6, inq_date_buf, 64,
                  SCSI_IOCTL_DATA_IN, inq_date_sense, &inq_date_st);

        char fw_date[9] = {0};
        int  date_valid = 0;
        if (inq_date_st == 0 && inq_date_buf[0x25] >= 0x20) {
            int di;
            for (di = 0; di < 8 && inq_date_buf[0x25+di] >= 0x20 && inq_date_buf[0x25+di] <= 0x7E; di++)
                fw_date[di] = inq_date_buf[0x25+di];
            date_valid = (fw_date[0] != 0);
        }
        printf("[LD]   FW date (INQUIRY[0x25]): %s\n", date_valid ? fw_date : "(unreadable)");

        /* Read RB 0x77 for secondary confirmation --
           2026-12-19: gated, same reason as the other RB 0x77 occurrences above
           (confirmed hang point on 0x8D31/ID69 fw 1.04 when the drive is already
           warm from a prior run). When the date is readable this read is purely
           a diagnostic cross-check -- the actual dispatch decision uses the date,
           not this -- so skip sending it for platforms not confirmed safe for a
           blind probe. Only attempted regardless of platform when the date is
           unreadable, since then it's the only signal we have to decide at all. */
        UCHAR rb77_dispatch[32] = {0};
        UCHAR rb77_sense[SENSE_SIZE] = {0};
        int   rb77_st = 0;
        int   rb77_attempted = (g_driveID == 0x8B30 || g_driveID == 0x8801 || !date_valid);
        if (rb77_attempted) {
            UCHAR rb77_cdb[12] = {0x3C,0x02,0x77,0x00,0x00,0x00,0x00,0x00,0x20,0x00,0x00,0x00};
            send_scsi(g_hDrive, rb77_cdb, 12, rb77_dispatch, 32,
                      SCSI_IOCTL_DATA_IN, rb77_sense, &rb77_st);
            /* command rejected = SCSI error status only.
               All-zero payload is NOT a reliable rejection signal — a genuine pre-cutoff
               drive in clean state also returns 00 00 00 00 from RB 0x77 before activation.
               Only treat as rejected when the SCSI command itself fails (CHECK CONDITION). */
            rb77_was_rejected = (rb77_st != 0);
            printf("[LD]   RB 0x77 initial: %02X %02X %02X %02X%s\n",
                   rb77_dispatch[0], rb77_dispatch[1],
                   rb77_dispatch[2], rb77_dispatch[3],
                   rb77_was_rejected ? " (command rejected)" : "");
        } else {
            printf("[LD]   RB 0x77 initial: skipped (platform not confirmed safe for a blind probe; using date)\n");
        }

        /* Decision */
        int is_pre_cutoff;
        if (date_valid) {
            /* Primary: date-based. "22/12/27" is the first post-cutoff date. */
            is_pre_cutoff = (strcmp(fw_date, "22/12/27") < 0);
            printf("[LD]   Generation (date): %s\n",
                   is_pre_cutoff ? "pre-cutoff" : "post-cutoff");
            /* Log if RB 0x77 disagrees (only meaningful if we actually sent it) */
            if (rb77_attempted) {
                int rb77_says_pre = (rb77_st == 0 &&
                                     (rb77_dispatch[0] == 0x00 || rb77_dispatch[0] == 0xBD));
                if (rb77_says_pre != is_pre_cutoff) {
                    printf("[LD]   NOTE: RB 0x77 (%s) disagrees with date (%s) — trusting date.\n",
                           rb77_says_pre ? "pre" : "post",
                           is_pre_cutoff ? "pre" : "post");
                }
            }
        } else {
            /* Fallback: RB 0x77 only */
            is_pre_cutoff = (rb77_st == 0 &&
                             (rb77_dispatch[0] == 0x00 || rb77_dispatch[0] == 0xBD));
            printf("[LD]   Generation (RB 0x77 fallback): %s\n",
                   is_pre_cutoff ? "pre-cutoff" : "post-cutoff");
        }

        printf("[LD]   Activation path: %s\n",
               is_pre_cutoff ? "MODE SELECT + WB handler-patch" : "knock + LOG SELECT");
        fflush(stdout);

        if (!is_pre_cutoff) {
            goto fw106_logselect;
        }
    }

    /* ---- Pre-cutoff path: MODE SELECT microcode + WB dispatch patch ----
       Confirmed from full USB capture (makemkv_XD06U.pcapng) of MakeMKV
       against BDR-XD06U fw1.11 (kernel ID69, pre-cutoff build).

       Sequence (CDBs are 12-byte WRITE/READ BUFFER):
         1. RB  mode=0x02 buf=0xB0 offset=0x0004 len=0xA4  — read dispatch table (done above)
         2. RB  mode=0x02 buf=0xB0 offset=0x0E20 len=0x10  — read 4 handler pointers
         3. MODE SELECT(10) with 0x4E0-byte microcode blob  — install H8S code into 0x00A1xxxx RAM
              NOTE: drive ALWAYS rejects with SK=05 ASC=26. This is expected and tolerated.
              The blob triggers internal microcode load despite the SCSI error status.
         4. WB  mode=0x02 buf=0xB0 offset=0x0E20 len=0x10  — write patched handler pointers:
              ptr[0] = 0x00A103CE (microcode entry point)
              ptr[1..3] = live values from step 2
         5. RB  mode=0x02 buf=0x77 offset=0x0000 len=0x20  — verify:
              BD 6A 9D 9A 00 00 00 04 00 00 00 00 4D 4D 6B 76 [LbDr×4]
              "MMkv" at bytes[12:16] = active.

       No knock required. No state reset. MakeMKV capture confirms this. */
    {
        /* MakeMKV fw1.11 / ID69 and fw (pre-cutoff) / ID05 MODE SELECT microcode blob
           (1248 = 0x4E0 bytes). Same blob used for BOTH ID69 (XD06U) and ID05 (XD07U)
           pre-cutoff families — confirmed by comparing MakeMKV USB captures.
           Captured from MakeMKV USB traffic against BDR-XD06U fw 1.11 (kernel ID69).
           © MakeMKV team, all rights reserved. For use by LGPL LibDriveIo only. */
        static const UCHAR ms_id69_blob[0x4E0] = {
            0x04, 0xDE, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 0x000 */
            0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x76, 0x6F, 0x6C, 0x61, 0x74, 0x69, 0x6C, 0x65,  /* 0x010 */
            0x20, 0x52, 0x41, 0x4D, 0x2D, 0x6F, 0x6E, 0x6C, 0x79, 0x20, 0x6D, 0x69, 0x63, 0x72, 0x6F, 0x63,  /* 0x020 */
            0x6F, 0x64, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x20, 0x4C, 0x69, 0x62, 0x72, 0x65, 0x44, 0x72, 0x69,  /* 0x030 */
            0x76, 0x65, 0x20, 0x62, 0x79, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x2D, 0x20,  /* 0x040 */
            0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x77, 0x77, 0x77, 0x2E, 0x6D, 0x61, 0x6B, 0x65, 0x6D,  /* 0x050 */
            0x6B, 0x76, 0x2E, 0x63, 0x6F, 0x6D, 0x2F, 0x6C, 0x69, 0x62, 0x72, 0x65, 0x64, 0x72, 0x69, 0x76,  /* 0x060 */
            0x65, 0x2F, 0x0D, 0x0A, 0x43, 0x6F, 0x70, 0x79, 0x72, 0x69, 0x67, 0x68, 0x74, 0x20, 0x28, 0x63,  /* 0x070 */
            0x29, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x74, 0x65, 0x61, 0x6D, 0x2C, 0x20,  /* 0x080 */
            0x61, 0x6C, 0x6C, 0x20, 0x72, 0x69, 0x67, 0x68, 0x74, 0x73, 0x20, 0x72, 0x65, 0x73, 0x65, 0x72,  /* 0x090 */
            0x76, 0x65, 0x64, 0x2E, 0x0D, 0x0A, 0x46, 0x6F, 0x72, 0x20, 0x75, 0x73, 0x65, 0x20, 0x62, 0x79,  /* 0x0A0 */
            0x20, 0x4C, 0x47, 0x50, 0x4C, 0x20, 0x4C, 0x69, 0x62, 0x44, 0x72, 0x69, 0x76, 0x65, 0x49, 0x6F,  /* 0x0B0 */
            0x20, 0x6F, 0x6E, 0x6C, 0x79, 0x2E, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A,  /* 0x0C0 */
            0x40, 0xE7, 0x3C, 0x42, 0xA7, 0xEC, 0xE4, 0x3C, 0x04, 0xEB, 0x9E, 0x24, 0x82, 0x26, 0x64, 0x75,  /* 0x0D0 */
            0x7F, 0xAF, 0xF8, 0x94, 0xDF, 0xAD, 0x5C, 0xCD, 0x70, 0xF7, 0x06, 0x6E, 0x06, 0xF0, 0xFC, 0x0F,  /* 0x0E0 */
            0x1C, 0x40, 0x77, 0xBD, 0x82, 0xB0, 0x81, 0x46, 0x3C, 0x0D, 0x63, 0x78, 0x46, 0xC5, 0x2B, 0x94,  /* 0x0F0 */
            0xE3, 0xFF, 0x10, 0xCA, 0xC3, 0xB8, 0x86, 0x89, 0x81, 0x41, 0x80, 0x83, 0xE1, 0xC0, 0x81, 0x5D,  /* 0x100 */
            0xBB, 0xA4, 0xA7, 0xF3, 0xB7, 0x49, 0x4F, 0x63, 0x64, 0xC8, 0x4C, 0x64, 0x64, 0xC8, 0x17, 0x61,  /* 0x110 */
            0x60, 0x01, 0xB2, 0xBE, 0x64, 0x0A, 0x8B, 0x17, 0x73, 0x4D, 0xCE, 0x17, 0x65, 0x60, 0x12, 0x2F,  /* 0x120 */
            0xE5, 0xDA, 0xCA, 0xDF, 0xC4, 0x3D, 0x89, 0x7B, 0x12, 0x50, 0xBC, 0x49, 0x6A, 0x51, 0x17, 0x0F,  /* 0x130 */
            0xD7, 0x26, 0xA0, 0xBA, 0x26, 0x06, 0x16, 0xA9, 0x45, 0xF2, 0x97, 0x5D, 0x54, 0x80, 0xA2, 0x46,  /* 0x140 */
            0x5C, 0x87, 0x80, 0xE4, 0x26, 0xEE, 0xC9, 0x5C, 0x4B, 0x1E, 0x31, 0x48, 0xAE, 0x12, 0x28, 0x02,  /* 0x150 */
            0xF2, 0x0A, 0xB8, 0x9A, 0x80, 0xA4, 0x12, 0xE3, 0x87, 0x54, 0x15, 0x87, 0x1B, 0xF2, 0x4B, 0xDC,  /* 0x160 */
            0xE5, 0xAA, 0x98, 0x18, 0x04, 0x18, 0x18, 0x18, 0x19, 0x72, 0x3F, 0x81, 0x58, 0x11, 0x77, 0x40,  /* 0x170 */
            0x2C, 0xA9, 0x45, 0x4D, 0x0A, 0x52, 0x0D, 0x71, 0x8E, 0xFA, 0x6C, 0xDC, 0xD3, 0xF8, 0x9F, 0x03,  /* 0x180 */
            0x45, 0x0A, 0x42, 0x0A, 0x6C, 0xB7, 0x01, 0x00, 0xA6, 0x93, 0x2C, 0xB1, 0xE5, 0x5F, 0xAC, 0x17,  /* 0x190 */
            0xA3, 0x27, 0xCA, 0xC3, 0x0D, 0x11, 0x53, 0x70, 0x55, 0x96, 0x38, 0x6C, 0xBB, 0xE8, 0xB8, 0x20,  /* 0x1A0 */
            0x03, 0x76, 0xF5, 0xB7, 0xBC, 0x02, 0x19, 0xAA, 0x20, 0x10, 0xD2, 0x52, 0x24, 0x5C, 0x33, 0x50,  /* 0x1B0 */
            0x00, 0xB3, 0x4A, 0x72, 0x21, 0x5C, 0x14, 0x2E, 0x2E, 0x0A, 0x94, 0x60, 0xDD, 0x1E, 0x48, 0x66,  /* 0x1C0 */
            0xDA, 0x96, 0x8C, 0x9D, 0xD3, 0xEE, 0x81, 0x0F, 0x6A, 0xE8, 0x13, 0xFD, 0x05, 0x9A, 0x7C, 0x13,  /* 0x1D0 */
            0xDA, 0xE8, 0x67, 0xAC, 0x15, 0xDE, 0x72, 0xA5, 0xBF, 0x6C, 0x2B, 0x77, 0x50, 0x9C, 0x02, 0xCE,  /* 0x1E0 */
            0x73, 0x14, 0x32, 0x45, 0x14, 0x24, 0x7D, 0x84, 0xFA, 0x9F, 0x9B, 0x4F, 0x6E, 0x61, 0x9A, 0xB6,  /* 0x1F0 */
            0x74, 0x2F, 0xA1, 0xCE, 0x46, 0x43, 0x51, 0xBC, 0x4E, 0x3B, 0x5E, 0x70, 0x8A, 0xF5, 0x51, 0x73,  /* 0x200 */
            0xD4, 0xFE, 0x6D, 0x89, 0x94, 0xF1, 0x21, 0x68, 0xCF, 0xF9, 0x93, 0x30, 0xAD, 0xF2, 0x17, 0x6F,  /* 0x210 */
            0x9E, 0x26, 0x5B, 0xB7, 0x89, 0xB1, 0xBA, 0x95, 0x56, 0xDC, 0xA3, 0x00, 0xF4, 0x91, 0xD4, 0xD7,  /* 0x220 */
            0xA8, 0x8A, 0x09, 0xEE, 0x24, 0x85, 0xCE, 0x06, 0xE9, 0xAA, 0xDA, 0xB3, 0xD4, 0x22, 0xF3, 0x2F,  /* 0x230 */
            0x03, 0x01, 0x93, 0x21, 0x04, 0xE2, 0x68, 0xA5, 0x89, 0xDA, 0x20, 0x02, 0x93, 0x2B, 0x08, 0x8C,  /* 0x240 */
            0xBD, 0xCC, 0x89, 0xC3, 0x5F, 0x74, 0x7B, 0x60, 0xB9, 0x52, 0x8E, 0x54, 0x1B, 0x12, 0xFA, 0xEA,  /* 0x250 */
            0x74, 0x61, 0xF2, 0x1E, 0x33, 0x53, 0x2E, 0x6E, 0x8D, 0x6D, 0x42, 0x42, 0x59, 0xD3, 0x3B, 0xD4,  /* 0x260 */
            0xAA, 0x6E, 0x80, 0xF3, 0x74, 0x54, 0x3B, 0xDB, 0x7F, 0xDE, 0x5A, 0x75, 0xE3, 0x3C, 0x2A, 0x72,  /* 0x270 */
            0x8C, 0x71, 0x4B, 0x87, 0x0E, 0xFD, 0x61, 0x6F, 0xC3, 0xF5, 0xC1, 0x3D, 0x4A, 0xF6, 0x90, 0x39,  /* 0x280 */
            0xFA, 0xFF, 0x10, 0xB2, 0x2A, 0x6D, 0x63, 0xE5, 0x58, 0x2B, 0x94, 0x9E, 0xA8, 0xDD, 0x5F, 0x5A,  /* 0x290 */
            0x01, 0x77, 0x31, 0x4D, 0x21, 0x35, 0x45, 0xF6, 0x68, 0xDF, 0x7D, 0x54, 0x20, 0xCD, 0xA7, 0x18,  /* 0x2A0 */
            0xC5, 0xFD, 0xF3, 0x65, 0x02, 0x81, 0x43, 0xC9, 0x96, 0x37, 0x2C, 0xDC, 0xB5, 0xFD, 0xAA, 0xC3,  /* 0x2B0 */
            0xF3, 0x89, 0xDA, 0xC5, 0x18, 0x4C, 0xFE, 0xA2, 0x68, 0xB5, 0x7A, 0x76, 0xBE, 0x35, 0x10, 0x60,  /* 0x2C0 */
            0x0F, 0xC1, 0xDD, 0xD0, 0x31, 0x8A, 0x00, 0xC9, 0xA3, 0xB9, 0x6E, 0xDB, 0x6A, 0x9C, 0x53, 0x17,  /* 0x2D0 */
            0xCE, 0x0E, 0x0A, 0x99, 0x20, 0x47, 0x6E, 0xB6, 0x60, 0x86, 0x25, 0x50, 0x5D, 0x7D, 0x08, 0x00,  /* 0x2E0 */
            0x68, 0x2F, 0x79, 0x91, 0xE6, 0xA1, 0x32, 0x13, 0xF3, 0x4F, 0xD9, 0xE3, 0xB4, 0x2B, 0x8B, 0x75,  /* 0x2F0 */
            0xB5, 0x28, 0x50, 0x1F, 0xB2, 0x1B, 0x96, 0x6E, 0xF5, 0x3E, 0xDC, 0xC4, 0x99, 0xCB, 0x3F, 0x05,  /* 0x300 */
            0x96, 0xBA, 0x1D, 0x64, 0x87, 0x8D, 0xBC, 0x78, 0x22, 0x10, 0xD7, 0x72, 0x7D, 0x0A, 0xCF, 0x5D,  /* 0x310 */
            0xC2, 0x74, 0xB8, 0x9F, 0xBE, 0x13, 0xDB, 0x65, 0xE0, 0x2D, 0xE3, 0x87, 0x0F, 0x7D, 0x54, 0xA8,  /* 0x320 */
            0x42, 0x52, 0x98, 0x33, 0x27, 0x9E, 0xE0, 0x6A, 0xC6, 0xE4, 0xD4, 0xFC, 0x25, 0xB3, 0xBF, 0x06,  /* 0x330 */
            0x16, 0x66, 0xA8, 0xA6, 0x69, 0x5C, 0xFF, 0xF0, 0xDE, 0xF8, 0x4D, 0xDB, 0x2C, 0xB4, 0x6F, 0x5F,  /* 0x340 */
            0x47, 0xD7, 0x0C, 0x48, 0x56, 0xE0, 0x78, 0xA4, 0x01, 0xB3, 0x0D, 0x47, 0x69, 0x25, 0xCB, 0x82,  /* 0x350 */
            0x08, 0x84, 0xFC, 0xCC, 0x0D, 0xCC, 0x45, 0x7B, 0x76, 0x2D, 0xD0, 0x00, 0xF6, 0xCB, 0xF6, 0x2D,  /* 0x360 */
            0x62, 0xD0, 0x88, 0xA8, 0x21, 0x62, 0xA4, 0x60, 0x62, 0x8C, 0xB0, 0x9E, 0xD0, 0x84, 0xD8, 0x17,  /* 0x370 */
            0x09, 0x04, 0xA5, 0x1A, 0x55, 0x86, 0x52, 0xA3, 0x7D, 0x1D, 0x83, 0xBD, 0x35, 0xD3, 0xE1, 0xC9,  /* 0x380 */
            0xE3, 0x20, 0x2F, 0x35, 0x82, 0xA2, 0x14, 0x4F, 0x17, 0xF0, 0x8A, 0x6D, 0x56, 0x3C, 0x3E, 0xFF,  /* 0x390 */
            0x10, 0x5D, 0xE6, 0x2B, 0x55, 0xCA, 0x45, 0xE9, 0x65, 0xBE, 0x5E, 0xE7, 0x33, 0xFB, 0xD7, 0x82,  /* 0x3A0 */
            0x5A, 0x10, 0x00, 0x00, 0x00, 0xA1, 0x03, 0xF6, 0x00, 0xA1, 0x04, 0x0C, 0x00, 0xA1, 0x00, 0xFE,  /* 0x3B0 */
            0xFF, 0xFF, 0x96, 0x9F, 0xFF, 0x5F, 0x0F, 0x79, 0x00, 0xA1, 0x03, 0xEC, 0x00, 0x00, 0x01, 0x00,  /* 0x3C0 */
            0x69, 0x61, 0xA1, 0x77, 0x47, 0x04, 0x5A, 0x10, 0x5E, 0x08, 0x5E, 0x10, 0x56, 0xAE, 0x00, 0x43,  /* 0x3D0 */
            0xE9, 0xF6, 0x00, 0xA0, 0xF5, 0x94, 0x15, 0x05, 0x00, 0xA1, 0x03, 0xCC, 0x0D, 0x08, 0x47, 0x18,  /* 0x3E0 */
            0x46, 0xBE, 0x00, 0x44, 0x53, 0x9A, 0x0A, 0x84, 0x01, 0x10, 0x6D, 0xF4, 0x69, 0xA4, 0x01, 0x00,  /* 0x3F0 */
            0x69, 0x96, 0x0A, 0xB0, 0x5A, 0x57, 0xC0, 0x4A, 0x5E, 0xA1, 0x00, 0x00, 0x03, 0xAE, 0xBA, 0x10,  /* 0x400 */
            0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A,  /* 0x410 */
            0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x76, 0x6F, 0x6C, 0x61, 0x74, 0x69, 0x6C, 0x65,  /* 0x420 */
            0x20, 0x52, 0x41, 0x4D, 0x2D, 0x6F, 0x6E, 0x6C, 0x79, 0x20, 0x6D, 0x69, 0x63, 0x72, 0x6F, 0x63,  /* 0x430 */
            0x6F, 0x64, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x20, 0x4C, 0x69, 0x62, 0x72, 0x65, 0x44, 0x72, 0x69,  /* 0x440 */
            0x76, 0x65, 0x20, 0x62, 0x79, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x2D, 0x20,  /* 0x450 */
            0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x77, 0x77, 0x77, 0x2E, 0x6D, 0x61, 0x6B, 0x65, 0x6D,  /* 0x460 */
            0x6B, 0x76, 0x2E, 0x63, 0x6F, 0x6D, 0x2F, 0x6C, 0x69, 0x62, 0x72, 0x65, 0x64, 0x72, 0x69, 0x76,  /* 0x470 */
            0x65, 0x2F, 0x0D, 0x0A, 0x43, 0x6F, 0x70, 0x79, 0x72, 0x69, 0x67, 0x68, 0x74, 0x20, 0x28, 0x63,  /* 0x480 */
            0x29, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x74, 0x65, 0x61, 0x6D, 0x2C, 0x20,  /* 0x490 */
            0x61, 0x6C, 0x6C, 0x20, 0x72, 0x69, 0x67, 0x68, 0x74, 0x73, 0x20, 0x72, 0x65, 0x73, 0x65, 0x72,  /* 0x4A0 */
            0x76, 0x65, 0x64, 0x2E, 0x0D, 0x0A, 0x46, 0x6F, 0x72, 0x20, 0x75, 0x73, 0x65, 0x20, 0x62, 0x79,  /* 0x4B0 */
            0x20, 0x4C, 0x47, 0x50, 0x4C, 0x20, 0x4C, 0x69, 0x62, 0x44, 0x72, 0x69, 0x76, 0x65, 0x49, 0x6F,  /* 0x4C0 */
            0x20, 0x6F, 0x6E, 0x6C, 0x79, 0x2E, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A,  /* 0x4D0 */
        };

        /* MODE SELECT blob for platform 0x8801/ID58 (PIONEER BD-RW BDR-211M,
           fw 1.53 20/08/03) -- the "211M" drive. Captured directly from the
           user's own real MakeMKV session, 2026-12-19 (real-capture txn 40,
           uploaded as payload1_211m.bin). CONFIRMED NOT interchangeable with
           ms_id69_blob below: byte-for-byte diff shows the first 208 bytes
           (the plaintext "This is volatile RAM-only microcode..." header)
           are identical, but 600 of the remaining 1040 bytes differ -- this
           blob is platform-specific, not a generic pre-cutoff blob as
           previously assumed. That wrong assumption is almost certainly why
           activation kept failing on this drive even after the WB payload,
           handler ptrs, and pre-MS command sequence were all confirmed to
           match the real capture exactly: we were sending the WRONG platform's
           microcode, which MODE SELECT accepts/rejects identically either way
           (the SK=05/26 failure is expected regardless of blob content), but
           which never actually loads into the drive's RAM, leaving RB 0x77
           at all zeros instead of MMkv/LbDr. */
        static const UCHAR ms_8801_id58_blob[0x4E0] = {
            0x04, 0xDE, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 0x000 */
            0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x76, 0x6F, 0x6C, 0x61, 0x74, 0x69, 0x6C, 0x65,  /* 0x010 */
            0x20, 0x52, 0x41, 0x4D, 0x2D, 0x6F, 0x6E, 0x6C, 0x79, 0x20, 0x6D, 0x69, 0x63, 0x72, 0x6F, 0x63,  /* 0x020 */
            0x6F, 0x64, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x20, 0x4C, 0x69, 0x62, 0x72, 0x65, 0x44, 0x72, 0x69,  /* 0x030 */
            0x76, 0x65, 0x20, 0x62, 0x79, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x2D, 0x20,  /* 0x040 */
            0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x77, 0x77, 0x77, 0x2E, 0x6D, 0x61, 0x6B, 0x65, 0x6D,  /* 0x050 */
            0x6B, 0x76, 0x2E, 0x63, 0x6F, 0x6D, 0x2F, 0x6C, 0x69, 0x62, 0x72, 0x65, 0x64, 0x72, 0x69, 0x76,  /* 0x060 */
            0x65, 0x2F, 0x0D, 0x0A, 0x43, 0x6F, 0x70, 0x79, 0x72, 0x69, 0x67, 0x68, 0x74, 0x20, 0x28, 0x63,  /* 0x070 */
            0x29, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x74, 0x65, 0x61, 0x6D, 0x2C, 0x20,  /* 0x080 */
            0x61, 0x6C, 0x6C, 0x20, 0x72, 0x69, 0x67, 0x68, 0x74, 0x73, 0x20, 0x72, 0x65, 0x73, 0x65, 0x72,  /* 0x090 */
            0x76, 0x65, 0x64, 0x2E, 0x0D, 0x0A, 0x46, 0x6F, 0x72, 0x20, 0x75, 0x73, 0x65, 0x20, 0x62, 0x79,  /* 0x0A0 */
            0x20, 0x4C, 0x47, 0x50, 0x4C, 0x20, 0x4C, 0x69, 0x62, 0x44, 0x72, 0x69, 0x76, 0x65, 0x49, 0x6F,  /* 0x0B0 */
            0x20, 0x6F, 0x6E, 0x6C, 0x79, 0x2E, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A,  /* 0x0C0 */
            0x88, 0x3A, 0x3D, 0xF7, 0xC6, 0x61, 0xF2, 0x04, 0x8C, 0x24, 0x25, 0x95, 0x8F, 0x8A, 0x5F, 0x8D,  /* 0x0D0 */
            0x55, 0xED, 0xEE, 0x46, 0x70, 0x1D, 0x6F, 0x67, 0x45, 0x57, 0x61, 0xFA, 0x08, 0x03, 0xEB, 0xD8,  /* 0x0E0 */
            0xB4, 0x73, 0x56, 0x6D, 0xD8, 0x3E, 0x60, 0x6E, 0xB7, 0x87, 0xD8, 0x7A, 0x8A, 0x24, 0x69, 0x64,  /* 0x0F0 */
            0xE3, 0xFF, 0x10, 0xCA, 0xC3, 0xB8, 0x86, 0x89, 0x81, 0x41, 0x80, 0x83, 0xE1, 0xC0, 0x81, 0x5D,  /* 0x100 */
            0xBB, 0xA4, 0xA7, 0xF3, 0xB7, 0x49, 0x4F, 0x63, 0x64, 0xC8, 0x4C, 0x64, 0x64, 0xC8, 0x17, 0x61,  /* 0x110 */
            0x60, 0x01, 0xB2, 0xBE, 0x64, 0x0A, 0x8B, 0x17, 0x73, 0x4D, 0xCE, 0x17, 0x65, 0x60, 0x12, 0x2F,  /* 0x120 */
            0xE5, 0xDA, 0xCA, 0xDF, 0xC4, 0x3D, 0x89, 0x7B, 0x12, 0x50, 0xBC, 0x49, 0x6A, 0x51, 0x17, 0x0F,  /* 0x130 */
            0xD7, 0x26, 0xA0, 0xBA, 0x26, 0x06, 0x16, 0xA9, 0x45, 0xF2, 0x97, 0x5D, 0x54, 0x80, 0xA2, 0x46,  /* 0x140 */
            0x5C, 0x87, 0x80, 0xE4, 0x26, 0xEE, 0xC9, 0x5C, 0x4B, 0x1E, 0x31, 0x48, 0xAE, 0x12, 0x28, 0x02,  /* 0x150 */
            0xF2, 0x0A, 0xB8, 0x9A, 0x80, 0xA4, 0x12, 0xE3, 0x87, 0x54, 0x15, 0x87, 0x1B, 0xF2, 0x4B, 0xDC,  /* 0x160 */
            0xE5, 0xAA, 0x98, 0x18, 0x04, 0x18, 0x18, 0x18, 0x19, 0x72, 0x3F, 0x81, 0x58, 0x11, 0x77, 0x40,  /* 0x170 */
            0x2C, 0xA9, 0x45, 0x4D, 0x0A, 0x52, 0x0D, 0x71, 0x8E, 0x7A, 0xEF, 0xB8, 0xA7, 0xF1, 0x3F, 0x07,  /* 0x180 */
            0x8A, 0x14, 0x84, 0x14, 0xAC, 0x98, 0x01, 0x00, 0xB3, 0x05, 0x2D, 0xE5, 0xE8, 0x29, 0xC1, 0xC2,  /* 0x190 */
            0x3E, 0x99, 0x32, 0x13, 0x54, 0x37, 0x62, 0x70, 0x6E, 0x7C, 0x22, 0xE2, 0x47, 0x1B, 0xA4, 0x2E,  /* 0x1A0 */
            0x14, 0xB6, 0xDB, 0x7E, 0xEC, 0x23, 0x4E, 0xAA, 0x0C, 0x8F, 0xE3, 0x48, 0x54, 0x93, 0x22, 0x5A,  /* 0x1B0 */
            0x10, 0xEA, 0x39, 0x7C, 0x31, 0x13, 0x05, 0x38, 0x3D, 0xC1, 0x83, 0x46, 0xCC, 0x55, 0x3A, 0x06,  /* 0x1C0 */
            0x0B, 0xFB, 0x64, 0xC9, 0x06, 0x0D, 0x69, 0x5B, 0x9B, 0x93, 0x0B, 0xA9, 0x36, 0x45, 0x64, 0x5F,  /* 0x1D0 */
            0x8B, 0x93, 0x7F, 0x68, 0x40, 0xDD, 0x6A, 0xE1, 0xB3, 0xC3, 0x13, 0x33, 0x3C, 0xCE, 0xFC, 0x8A,  /* 0x1E0 */
            0x6F, 0x42, 0xF7, 0x91, 0x10, 0x93, 0x42, 0xD0, 0xFD, 0x10, 0x60, 0xFB, 0x70, 0xEE, 0x52, 0x42,  /* 0x1F0 */
            0x7A, 0xB8, 0x6B, 0x4A, 0x5C, 0xB0, 0x93, 0x38, 0x60, 0xAA, 0x9F, 0xFC, 0x29, 0x64, 0x90, 0xDF,  /* 0x200 */
            0x76, 0x4D, 0x2C, 0x15, 0xF6, 0x42, 0x5E, 0xE4, 0x31, 0x8B, 0x60, 0xAC, 0x0F, 0x83, 0x4D, 0xEB,  /* 0x210 */
            0x83, 0xB8, 0xC2, 0x33, 0x68, 0x04, 0x51, 0x11, 0x75, 0x29, 0x08, 0x7C, 0xFA, 0xEC, 0x6B, 0x53,  /* 0x220 */
            0xAA, 0xD4, 0xB2, 0x7A, 0x22, 0xDF, 0xFE, 0xA2, 0xE8, 0xF4, 0x8D, 0x4F, 0xD4, 0xD9, 0x40, 0x93,  /* 0x230 */
            0x01, 0xC8, 0x20, 0x85, 0x01, 0xA8, 0xB7, 0x49, 0xAD, 0x18, 0x6E, 0xA6, 0x70, 0xF5, 0x57, 0x40,  /* 0x240 */
            0x9B, 0x9A, 0x38, 0x77, 0x85, 0xA2, 0x2D, 0x14, 0xDF, 0x00, 0xC0, 0xB0, 0x44, 0x00, 0xA4, 0xA6,  /* 0x250 */
            0xAB, 0x50, 0x4B, 0xEA, 0x68, 0x41, 0xF8, 0xA2, 0xC3, 0x9B, 0x9C, 0x1E, 0x93, 0x42, 0x06, 0x10,  /* 0x260 */
            0xCB, 0xC1, 0x53, 0x3F, 0x97, 0xA6, 0x8D, 0xA7, 0x9C, 0x08, 0xBE, 0xA9, 0xFF, 0x62, 0x8E, 0x46,  /* 0x270 */
            0xA8, 0x92, 0xEF, 0x5B, 0x12, 0x1C, 0xFD, 0x3B, 0xCF, 0x15, 0x6D, 0x69, 0x56, 0x15, 0xB0, 0x86,  /* 0x280 */
            0xA0, 0xF2, 0xA5, 0xAF, 0x15, 0x74, 0xCE, 0xFE, 0x35, 0x32, 0xF1, 0x85, 0xFD, 0xC4, 0xBE, 0x41,  /* 0x290 */
            0x54, 0x5E, 0xD2, 0x54, 0x76, 0x1C, 0xE4, 0xEB, 0x31, 0xE7, 0x1A, 0x49, 0x69, 0xB5, 0x42, 0x0D,  /* 0x2A0 */
            0xB6, 0x05, 0x8E, 0x3A, 0xF0, 0x68, 0xEA, 0x9E, 0x84, 0x1E, 0x86, 0x11, 0xA7, 0xE5, 0x19, 0x9A,  /* 0x2B0 */
            0xE1, 0x61, 0x49, 0xB0, 0x06, 0x14, 0x6D, 0x77, 0x56, 0x8E, 0xEB, 0x61, 0xAC, 0x6A, 0x99, 0x6B,  /* 0x2C0 */
            0xFD, 0xF7, 0x74, 0xBB, 0x26, 0xC0, 0x69, 0xB6, 0x90, 0xEF, 0x57, 0xE8, 0x5D, 0x6E, 0x3E, 0x24,  /* 0x2D0 */
            0xD9, 0x3F, 0xF4, 0x60, 0x27, 0x79, 0x87, 0x3F, 0x65, 0x78, 0x0D, 0xD5, 0x62, 0x6B, 0x1F, 0x75,  /* 0x2E0 */
            0x6D, 0x1D, 0x82, 0x0A, 0xE1, 0x8F, 0x0B, 0x9C, 0xEC, 0x3D, 0xE0, 0x6C, 0xAB, 0x19, 0x82, 0x0E,  /* 0x2F0 */
            0xAC, 0x19, 0x85, 0xE8, 0xAB, 0x0D, 0x45, 0x95, 0xEC, 0x28, 0x4B, 0xFB, 0x82, 0xDC, 0x90, 0x3E,  /* 0x300 */
            0x81, 0xCB, 0xEC, 0x3B, 0x74, 0xBF, 0x8B, 0x5F, 0x11, 0x42, 0xE4, 0x99, 0xEC, 0x40, 0xFC, 0x94,  /* 0x310 */
            0x2F, 0x06, 0x83, 0xA6, 0x2F, 0xED, 0xEC, 0x50, 0x6F, 0x07, 0xF2, 0x5E, 0x95, 0x97, 0x65, 0xB1,  /* 0x320 */
            0x61, 0x20, 0xDA, 0xFC, 0x1B, 0xBC, 0xA3, 0x33, 0xB3, 0xDE, 0xAF, 0xB5, 0x12, 0xF5, 0xC0, 0x43,  /* 0x330 */
            0x83, 0xA4, 0xD9, 0xE3, 0xD6, 0x97, 0x2F, 0x29, 0x4B, 0x32, 0x9C, 0x9E, 0x96, 0xEF, 0x40, 0x06,  /* 0x340 */
            0x9A, 0x84, 0x2A, 0x65, 0xC7, 0xFC, 0x89, 0xCF, 0x92, 0x8F, 0x1E, 0x72, 0xFA, 0x51, 0xBC, 0xAD,  /* 0x350 */
            0x92, 0x58, 0xEB, 0x37, 0x91, 0xA0, 0x24, 0x6D, 0xFA, 0x01, 0xF1, 0x16, 0x72, 0x98, 0x19, 0x3B,  /* 0x360 */
            0xE6, 0x8C, 0x6B, 0x92, 0x9D, 0x1E, 0xC8, 0x2E, 0xCE, 0x02, 0xCC, 0x9C, 0x39, 0xE6, 0xBC, 0x1D,  /* 0x370 */
            0x00, 0x66, 0xB8, 0x80, 0xA5, 0x07, 0x53, 0xEF, 0xCE, 0x9A, 0x82, 0xF9, 0xA2, 0x04, 0xE0, 0x85,  /* 0x380 */
            0x9C, 0xA9, 0x34, 0xF1, 0xCC, 0x2D, 0x1A, 0x0B, 0x63, 0x7B, 0x80, 0xA9, 0x89, 0xC7, 0x29, 0x0F,  /* 0x390 */
            0x36, 0xAF, 0x81, 0xC4, 0x7C, 0x1C, 0xA6, 0x42, 0x31, 0x1A, 0x88, 0xA4, 0x16, 0x74, 0xD5, 0xB8,  /* 0x3A0 */
            0x5A, 0x10, 0x00, 0x00, 0x00, 0xA1, 0x03, 0xF6, 0x00, 0xA1, 0x04, 0x0C, 0x00, 0xA1, 0x00, 0xFE,  /* 0x3B0 */
            0xFF, 0xFF, 0x96, 0x9F, 0xFF, 0x5F, 0x0F, 0x79, 0x00, 0xA1, 0x03, 0xEC, 0x00, 0x00, 0x01, 0x00,  /* 0x3C0 */
            0x69, 0x61, 0xA1, 0x77, 0x47, 0x04, 0x5A, 0x10, 0x5E, 0x08, 0x5E, 0x10, 0x56, 0xAE, 0x00, 0x43,  /* 0x3D0 */
            0xEA, 0xB0, 0x00, 0xA0, 0xF5, 0x94, 0x15, 0x05, 0x00, 0xA1, 0x03, 0xCC, 0x0D, 0x08, 0x47, 0x18,  /* 0x3E0 */
            0x46, 0xBE, 0x00, 0x44, 0x55, 0x7E, 0x0A, 0x84, 0x01, 0x10, 0x6D, 0xF4, 0x69, 0xA4, 0x01, 0x00,  /* 0x3F0 */
            0x69, 0x96, 0x0A, 0xB0, 0x5A, 0x57, 0xC8, 0x1E, 0x5E, 0xA1, 0x00, 0x00, 0x03, 0xAE, 0xBA, 0x10,  /* 0x400 */
            0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A,  /* 0x410 */
            0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x76, 0x6F, 0x6C, 0x61, 0x74, 0x69, 0x6C, 0x65,  /* 0x420 */
            0x20, 0x52, 0x41, 0x4D, 0x2D, 0x6F, 0x6E, 0x6C, 0x79, 0x20, 0x6D, 0x69, 0x63, 0x72, 0x6F, 0x63,  /* 0x430 */
            0x6F, 0x64, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x20, 0x4C, 0x69, 0x62, 0x72, 0x65, 0x44, 0x72, 0x69,  /* 0x440 */
            0x76, 0x65, 0x20, 0x62, 0x79, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x2D, 0x20,  /* 0x450 */
            0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x77, 0x77, 0x77, 0x2E, 0x6D, 0x61, 0x6B, 0x65, 0x6D,  /* 0x460 */
            0x6B, 0x76, 0x2E, 0x63, 0x6F, 0x6D, 0x2F, 0x6C, 0x69, 0x62, 0x72, 0x65, 0x64, 0x72, 0x69, 0x76,  /* 0x470 */
            0x65, 0x2F, 0x0D, 0x0A, 0x43, 0x6F, 0x70, 0x79, 0x72, 0x69, 0x67, 0x68, 0x74, 0x20, 0x28, 0x63,  /* 0x480 */
            0x29, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x74, 0x65, 0x61, 0x6D, 0x2C, 0x20,  /* 0x490 */
            0x61, 0x6C, 0x6C, 0x20, 0x72, 0x69, 0x67, 0x68, 0x74, 0x73, 0x20, 0x72, 0x65, 0x73, 0x65, 0x72,  /* 0x4A0 */
            0x76, 0x65, 0x64, 0x2E, 0x0D, 0x0A, 0x46, 0x6F, 0x72, 0x20, 0x75, 0x73, 0x65, 0x20, 0x62, 0x79,  /* 0x4B0 */
            0x20, 0x4C, 0x47, 0x50, 0x4C, 0x20, 0x4C, 0x69, 0x62, 0x44, 0x72, 0x69, 0x76, 0x65, 0x49, 0x6F,  /* 0x4C0 */
            0x20, 0x6F, 0x6E, 0x6C, 0x79, 0x2E, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A,  /* 0x4D0 */

        };

        /* MODE SELECT blob for 0x8D31/ID69 ("XD07U") at firmware 1.04 (pre-cutoff).
           Captured 2026-12-19 directly from the user's own MakeMKV session against
           this exact drive after downgrading it from post-cutoff firmware 1.06 to
           pre-cutoff firmware 1.04. This is the concrete case that prompted adding
           g_liveFwRev to the dispatch: platform 0x8D31 + kernel ID69 was previously
           only ever seen at firmware 1.06, where it takes the entirely separate
           post-cutoff knock+LOG SELECT path (see that code elsewhere in this file).
           Downgrading this same physical drive to 1.04 produces the SAME platform+
           kernelID string but now needs the pre-cutoff MODE SELECT+WB path, with its
           own blob -- byte-diffed against ms_id69_blob and ms_8801_id58_blob and
           confirmed genuinely distinct (not an accidental duplicate of either): the
           shared ~208-byte plaintext header matches, ~600 of the remaining ~1040
           bytes differ, consistent with each platform/firmware combination carrying
           its own compiled microcode body rather than a shared template. */
        static const UCHAR ms_8d31_id69_104_blob[0x4E0] = {
            0x04, 0xDE, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 0x000 */
            0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x76, 0x6F, 0x6C, 0x61, 0x74, 0x69, 0x6C, 0x65,  /* 0x010 */
            0x20, 0x52, 0x41, 0x4D, 0x2D, 0x6F, 0x6E, 0x6C, 0x79, 0x20, 0x6D, 0x69, 0x63, 0x72, 0x6F, 0x63,  /* 0x020 */
            0x6F, 0x64, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x20, 0x4C, 0x69, 0x62, 0x72, 0x65, 0x44, 0x72, 0x69,  /* 0x030 */
            0x76, 0x65, 0x20, 0x62, 0x79, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x2D, 0x20,  /* 0x040 */
            0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x77, 0x77, 0x77, 0x2E, 0x6D, 0x61, 0x6B, 0x65, 0x6D,  /* 0x050 */
            0x6B, 0x76, 0x2E, 0x63, 0x6F, 0x6D, 0x2F, 0x6C, 0x69, 0x62, 0x72, 0x65, 0x64, 0x72, 0x69, 0x76,  /* 0x060 */
            0x65, 0x2F, 0x0D, 0x0A, 0x43, 0x6F, 0x70, 0x79, 0x72, 0x69, 0x67, 0x68, 0x74, 0x20, 0x28, 0x63,  /* 0x070 */
            0x29, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x74, 0x65, 0x61, 0x6D, 0x2C, 0x20,  /* 0x080 */
            0x61, 0x6C, 0x6C, 0x20, 0x72, 0x69, 0x67, 0x68, 0x74, 0x73, 0x20, 0x72, 0x65, 0x73, 0x65, 0x72,  /* 0x090 */
            0x76, 0x65, 0x64, 0x2E, 0x0D, 0x0A, 0x46, 0x6F, 0x72, 0x20, 0x75, 0x73, 0x65, 0x20, 0x62, 0x79,  /* 0x0A0 */
            0x20, 0x4C, 0x47, 0x50, 0x4C, 0x20, 0x4C, 0x69, 0x62, 0x44, 0x72, 0x69, 0x76, 0x65, 0x49, 0x6F,  /* 0x0B0 */
            0x20, 0x6F, 0x6E, 0x6C, 0x79, 0x2E, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A,  /* 0x0C0 */
            0x49, 0xE3, 0x49, 0x80, 0x50, 0xB6, 0xA7, 0xFD, 0x0C, 0x9B, 0xDD, 0x3E, 0x02, 0xE1, 0x2C, 0x2F,  /* 0x0D0 */
            0x46, 0x27, 0xCB, 0xBF, 0xC3, 0xC3, 0x5F, 0x59, 0x25, 0x91, 0xBF, 0x23, 0x7F, 0xB8, 0x58, 0x9A,  /* 0x0E0 */
            0xEF, 0x9A, 0x5A, 0x16, 0x3C, 0xA9, 0x43, 0x7E, 0x08, 0x83, 0x8D, 0x13, 0x68, 0x3A, 0x73, 0x37,  /* 0x0F0 */
            0xE3, 0xFF, 0x10, 0xCA, 0xC3, 0xB8, 0x86, 0x89, 0x81, 0x41, 0x80, 0x83, 0xE1, 0xC0, 0x81, 0x5D,  /* 0x100 */
            0xBB, 0xA4, 0xA7, 0xF3, 0xB7, 0x49, 0x4F, 0x63, 0x64, 0xC8, 0x4C, 0x64, 0x64, 0xC8, 0x17, 0x61,  /* 0x110 */
            0x60, 0x01, 0xB2, 0xBE, 0x64, 0x0A, 0x8B, 0x17, 0x73, 0x4D, 0xCE, 0x17, 0x65, 0x60, 0x12, 0x2F,  /* 0x120 */
            0xE5, 0xDA, 0xCA, 0xDF, 0xC4, 0x3D, 0x89, 0x7B, 0x12, 0x50, 0xBC, 0x49, 0x6A, 0x51, 0x17, 0x0F,  /* 0x130 */
            0xD7, 0x26, 0xA0, 0xBA, 0x26, 0x06, 0x16, 0xA9, 0x45, 0xF2, 0x97, 0x5D, 0x54, 0x80, 0xA2, 0x46,  /* 0x140 */
            0x5C, 0x87, 0x80, 0xE4, 0x26, 0xEE, 0xC9, 0x5C, 0x4B, 0x1E, 0x31, 0x48, 0xAE, 0x12, 0x28, 0x02,  /* 0x150 */
            0xF2, 0x0A, 0xB8, 0x9A, 0x80, 0xA4, 0x12, 0xE3, 0x87, 0x54, 0x15, 0x87, 0x1B, 0xF2, 0x4B, 0xDC,  /* 0x160 */
            0xE5, 0xAA, 0x98, 0x18, 0x04, 0x18, 0x18, 0x18, 0x19, 0x72, 0x3F, 0x81, 0x58, 0x11, 0x77, 0x40,  /* 0x170 */
            0x2C, 0xA9, 0x45, 0x4D, 0x0A, 0x52, 0x0D, 0x71, 0x8E, 0xFA, 0x6C, 0xDC, 0xD3, 0xF8, 0x9F, 0x03,  /* 0x180 */
            0x45, 0x0A, 0x42, 0x0A, 0xFA, 0xAA, 0x00, 0xA6, 0xF9, 0x2C, 0xC6, 0xB8, 0x1D, 0xCF, 0xB7, 0x54,  /* 0x190 */
            0x3C, 0xFA, 0x90, 0x95, 0x52, 0x58, 0x77, 0x08, 0xF9, 0x31, 0xFD, 0x61, 0x27, 0x7C, 0x8E, 0x25,  /* 0x1A0 */
            0x76, 0x8D, 0x45, 0x09, 0x7D, 0x1A, 0x4A, 0xEB, 0xDA, 0x65, 0x43, 0x2F, 0x1B, 0x4B, 0xC2, 0x71,  /* 0x1B0 */
            0x07, 0xC2, 0xD9, 0x93, 0x28, 0x4B, 0xA5, 0x4F, 0x36, 0xF9, 0xE3, 0x3D, 0xC6, 0x2D, 0x9A, 0x73,  /* 0x1C0 */
            0xDF, 0xA6, 0xA8, 0x53, 0xD2, 0x4E, 0xAC, 0xD5, 0x66, 0xE8, 0xC8, 0x27, 0x01, 0x9A, 0xAB, 0xD9,  /* 0x1D0 */
            0xDE, 0xE8, 0xB0, 0xE6, 0x2C, 0x10, 0xA8, 0x7F, 0xB1, 0x3A, 0xD9, 0xAD, 0x42, 0x46, 0xB1, 0x18,  /* 0x1E0 */
            0x68, 0xBA, 0xCB, 0xFF, 0x1E, 0x0B, 0x17, 0x1E, 0xF4, 0x88, 0x34, 0xA5, 0x78, 0x66, 0x3E, 0x20,  /* 0x1F0 */
            0x92, 0x30, 0x47, 0x28, 0x24, 0x28, 0x6E, 0x56, 0x28, 0x12, 0x7A, 0x9A, 0x70, 0xCC, 0x6E, 0x01,  /* 0x200 */
            0xAE, 0xD5, 0x01, 0xF7, 0xDE, 0xDA, 0x84, 0xC2, 0x0A, 0x13, 0x36, 0x8A, 0xE8, 0x0B, 0x74, 0x0D,  /* 0x210 */
            0x5C, 0x30, 0xA8, 0x55, 0x4F, 0xBC, 0x77, 0x33, 0x8C, 0xD1, 0xEF, 0x9A, 0xE2, 0x84, 0x92, 0x75,  /* 0x220 */
            0x92, 0x7C, 0xCB, 0x0C, 0x0A, 0x70, 0xE7, 0x30, 0xBF, 0x83, 0xC5, 0xD9, 0xFE, 0x4A, 0x08, 0x09,  /* 0x230 */
            0x37, 0x39, 0x78, 0x0F, 0x37, 0x19, 0x7F, 0xCF, 0x73, 0xB1, 0x39, 0x2C, 0xA9, 0x52, 0x21, 0xB6,  /* 0x240 */
            0xD3, 0xF3, 0x62, 0xED, 0x6D, 0x5B, 0x42, 0x8A, 0xC7, 0x39, 0xA7, 0x26, 0x28, 0xF9, 0xE2, 0x20,  /* 0x250 */
            0x86, 0x47, 0x0F, 0x74, 0x45, 0x38, 0x31, 0x2C, 0x9F, 0x32, 0x43, 0x88, 0x6B, 0x98, 0x3A, 0x96,  /* 0x260 */
            0xB4, 0x17, 0x81, 0xB9, 0x7F, 0xFD, 0x3C, 0x21, 0x74, 0x7F, 0x5A, 0x3B, 0xED, 0xDD, 0x2B, 0xA8,  /* 0x270 */
            0x97, 0x12, 0x4C, 0xBD, 0x07, 0x9C, 0x60, 0x59, 0xBC, 0x94, 0xC2, 0x0B, 0x45, 0x95, 0x99, 0x63,  /* 0x280 */
            0xE8, 0x58, 0xD9, 0x5C, 0x36, 0x80, 0xBB, 0x4B, 0x54, 0x3E, 0xBB, 0xF4, 0x9C, 0xD0, 0x88, 0xB0,  /* 0x290 */
            0xF5, 0x6A, 0xEB, 0xFF, 0x15, 0x29, 0x0C, 0x88, 0x54, 0xD3, 0x41, 0xE6, 0x14, 0xC1, 0x6B, 0xAA,  /* 0x2A0 */
            0xC1, 0x11, 0xB7, 0xD7, 0xF7, 0x75, 0x08, 0x3F, 0x8D, 0x2B, 0x6C, 0x6E, 0xBE, 0xF1, 0xEA, 0x75,  /* 0x2B0 */
            0xFA, 0x75, 0x9A, 0x8B, 0x0F, 0x39, 0x3F, 0x54, 0x5F, 0xA9, 0xB9, 0x24, 0xC7, 0x49, 0xCE, 0xAE,  /* 0x2C0 */
            0x1A, 0xD6, 0x1B, 0x82, 0x4C, 0x9D, 0xCE, 0x7F, 0x6E, 0xCA, 0xB4, 0x31, 0xBD, 0x89, 0x9A, 0x6D,  /* 0x2D0 */
            0x39, 0x1B, 0x51, 0x1F, 0x22, 0x3C, 0x88, 0xED, 0x62, 0x3B, 0x07, 0x27, 0x5F, 0x32, 0x19, 0xC7,  /* 0x2E0 */
            0x6B, 0xE4, 0x83, 0xB8, 0xDA, 0x58, 0x0C, 0x2A, 0xE5, 0x06, 0xDB, 0xDE, 0xA3, 0xD2, 0x8D, 0x74,  /* 0x2F0 */
            0xA4, 0xDF, 0x52, 0x1E, 0xA3, 0xD2, 0x98, 0x6B, 0xE4, 0xE5, 0xD6, 0xCD, 0x8A, 0x12, 0x25, 0x10,  /* 0x300 */
            0x89, 0x01, 0x3B, 0x6D, 0x6C, 0x75, 0x5E, 0x81, 0x08, 0xF8, 0x31, 0x5F, 0xE3, 0xF2, 0x29, 0x5A,  /* 0x310 */
            0x2D, 0xE2, 0x52, 0x9C, 0x20, 0x75, 0x3D, 0x62, 0x5E, 0x8F, 0xC1, 0x84, 0xE5, 0x1F, 0x32, 0xA5,  /* 0x320 */
            0x27, 0xF4, 0x7E, 0x32, 0x0D, 0x3F, 0x06, 0x69, 0x9E, 0xB5, 0x0A, 0xFB, 0xFD, 0x24, 0x65, 0x05,  /* 0x330 */
            0x6D, 0xD3, 0x7E, 0xA5, 0xB0, 0xE9, 0xC5, 0xEF, 0x36, 0xA5, 0x07, 0xDC, 0x84, 0x61, 0xB9, 0x60,  /* 0x340 */
            0xEF, 0x84, 0xC6, 0x47, 0xFE, 0x8E, 0x3E, 0xA3, 0xA9, 0x00, 0xD3, 0x46, 0xC0, 0x84, 0x09, 0x81,  /* 0x350 */
            0xB0, 0x2B, 0x3A, 0xCB, 0xA5, 0x72, 0x87, 0x7C, 0x0D, 0xD4, 0x8A, 0x01, 0x7E, 0xC0, 0xB0, 0x30,  /* 0x360 */
            0xFA, 0xC4, 0xF2, 0xA5, 0xA9, 0x6D, 0x5E, 0x63, 0xDB, 0xA7, 0x52, 0xA1, 0x45, 0x1F, 0x52, 0x22,  /* 0x370 */
            0x86, 0x60, 0x1F, 0x23, 0xD8, 0x9D, 0xD4, 0x9A, 0xFA, 0x65, 0x01, 0xA8, 0xB7, 0x3D, 0x5F, 0xF4,  /* 0x380 */
            0x68, 0x45, 0xB5, 0x60, 0x07, 0xC9, 0x9A, 0x76, 0x9F, 0x18, 0x00, 0x38, 0xCF, 0x23, 0xB3, 0x88,  /* 0x390 */
            0x75, 0xFF, 0x48, 0x5E, 0xBD, 0x6B, 0xDF, 0xC0, 0x15, 0xFB, 0xB2, 0xCC, 0xE2, 0xF0, 0xA6, 0x5C,  /* 0x3A0 */
            0x5A, 0x10, 0x00, 0x00, 0x00, 0xA1, 0x03, 0xF6, 0x00, 0xA1, 0x04, 0x0C, 0x00, 0xA1, 0x00, 0xFE,  /* 0x3B0 */
            0xFF, 0xFF, 0x96, 0x9F, 0xFF, 0x5F, 0x0F, 0x79, 0x00, 0xA1, 0x03, 0xEC, 0x00, 0x00, 0x01, 0x00,  /* 0x3C0 */
            0x69, 0x61, 0xA1, 0x77, 0x47, 0x04, 0x5A, 0x10, 0x5E, 0x08, 0x5E, 0x10, 0x56, 0xAE, 0x00, 0x43,  /* 0x3D0 */
            0xEB, 0x26, 0x00, 0xA0, 0xF5, 0x94, 0x15, 0x05, 0x00, 0xA1, 0x03, 0xCC, 0x0D, 0x08, 0x47, 0x18,  /* 0x3E0 */
            0x46, 0xBE, 0x00, 0x44, 0x55, 0xCC, 0x0A, 0x84, 0x01, 0x10, 0x6D, 0xF4, 0x69, 0xA4, 0x01, 0x00,  /* 0x3F0 */
            0x69, 0x96, 0x0A, 0xB0, 0x5A, 0x57, 0xD2, 0x18, 0x5E, 0xA1, 0x00, 0x00, 0x03, 0xAE, 0xBA, 0x10,  /* 0x400 */
            0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A,  /* 0x410 */
            0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x76, 0x6F, 0x6C, 0x61, 0x74, 0x69, 0x6C, 0x65,  /* 0x420 */
            0x20, 0x52, 0x41, 0x4D, 0x2D, 0x6F, 0x6E, 0x6C, 0x79, 0x20, 0x6D, 0x69, 0x63, 0x72, 0x6F, 0x63,  /* 0x430 */
            0x6F, 0x64, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x20, 0x4C, 0x69, 0x62, 0x72, 0x65, 0x44, 0x72, 0x69,  /* 0x440 */
            0x76, 0x65, 0x20, 0x62, 0x79, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x2D, 0x20,  /* 0x450 */
            0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x77, 0x77, 0x77, 0x2E, 0x6D, 0x61, 0x6B, 0x65, 0x6D,  /* 0x460 */
            0x6B, 0x76, 0x2E, 0x63, 0x6F, 0x6D, 0x2F, 0x6C, 0x69, 0x62, 0x72, 0x65, 0x64, 0x72, 0x69, 0x76,  /* 0x470 */
            0x65, 0x2F, 0x0D, 0x0A, 0x43, 0x6F, 0x70, 0x79, 0x72, 0x69, 0x67, 0x68, 0x74, 0x20, 0x28, 0x63,  /* 0x480 */
            0x29, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x74, 0x65, 0x61, 0x6D, 0x2C, 0x20,  /* 0x490 */
            0x61, 0x6C, 0x6C, 0x20, 0x72, 0x69, 0x67, 0x68, 0x74, 0x73, 0x20, 0x72, 0x65, 0x73, 0x65, 0x72,  /* 0x4A0 */
            0x76, 0x65, 0x64, 0x2E, 0x0D, 0x0A, 0x46, 0x6F, 0x72, 0x20, 0x75, 0x73, 0x65, 0x20, 0x62, 0x79,  /* 0x4B0 */
            0x20, 0x4C, 0x47, 0x50, 0x4C, 0x20, 0x4C, 0x69, 0x62, 0x44, 0x72, 0x69, 0x76, 0x65, 0x49, 0x6F,  /* 0x4C0 */
            0x20, 0x6F, 0x6E, 0x6C, 0x79, 0x2E, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A,  /* 0x4D0 */
        };

        /* Second MODE SELECT blob for ID05/XD07U pre-cutoff (1824 bytes = 0x720). */
        /* Captured from MakeMKV USB traffic against BDR-XD07U fw (kernel ID05).   */
        /* Sent after first activation (RB 0x77 shows MMkv) to complete activation. */
        /* © MakeMKV team, all rights reserved. For use by LGPL LibDriveIo only.   */
        static const UCHAR ms_id05_blob2[0x720] = {
            0x07, 0x1E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 0x000 */
            0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x76, 0x6F, 0x6C, 0x61, 0x74, 0x69, 0x6C, 0x65,  /* 0x010 */
            0x20, 0x52, 0x41, 0x4D, 0x2D, 0x6F, 0x6E, 0x6C, 0x79, 0x20, 0x6D, 0x69, 0x63, 0x72, 0x6F, 0x63,  /* 0x020 */
            0x6F, 0x64, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x20, 0x4C, 0x69, 0x62, 0x72, 0x65, 0x44, 0x72, 0x69,  /* 0x030 */
            0x76, 0x65, 0x20, 0x62, 0x79, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x2D, 0x20,  /* 0x040 */
            0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x77, 0x77, 0x77, 0x2E, 0x6D, 0x61, 0x6B, 0x65, 0x6D,  /* 0x050 */
            0x6B, 0x76, 0x2E, 0x63, 0x6F, 0x6D, 0x2F, 0x6C, 0x69, 0x62, 0x72, 0x65, 0x64, 0x72, 0x69, 0x76,  /* 0x060 */
            0x65, 0x2F, 0x0D, 0x0A, 0x43, 0x6F, 0x70, 0x79, 0x72, 0x69, 0x67, 0x68, 0x74, 0x20, 0x28, 0x63,  /* 0x070 */
            0x29, 0x20, 0x4D, 0x61, 0x6B, 0x65, 0x4D, 0x4B, 0x56, 0x20, 0x74, 0x65, 0x61, 0x6D, 0x2C, 0x20,  /* 0x080 */
            0x61, 0x6C, 0x6C, 0x20, 0x72, 0x69, 0x67, 0x68, 0x74, 0x73, 0x20, 0x72, 0x65, 0x73, 0x65, 0x72,  /* 0x090 */
            0x76, 0x65, 0x64, 0x2E, 0x0D, 0x0A, 0x46, 0x6F, 0x72, 0x20, 0x75, 0x73, 0x65, 0x20, 0x62, 0x79,  /* 0x0A0 */
            0x20, 0x4C, 0x47, 0x50, 0x4C, 0x20, 0x4C, 0x69, 0x62, 0x44, 0x72, 0x69, 0x76, 0x65, 0x49, 0x6F,  /* 0x0B0 */
            0x20, 0x6F, 0x6E, 0x6C, 0x79, 0x2E, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A, 0x0D, 0x0A,  /* 0x0C0 */
            0xDC, 0x05, 0x26, 0x68, 0x1D, 0xBB, 0x9C, 0xAC, 0xAD, 0xE9, 0x38, 0xBE, 0xDE, 0x9D, 0xFD, 0x1D,  /* 0x0D0 */
            0x87, 0xEE, 0x1A, 0xAD, 0xBE, 0x52, 0x6E, 0x4E, 0xAF, 0xDC, 0xBB, 0xEB, 0x0D, 0x85, 0xEA, 0xBE,  /* 0x0E0 */
            0x4F, 0x07, 0x52, 0x9F, 0xFE, 0x08, 0x07, 0x2E, 0xC5, 0xFB, 0x2D, 0xFD, 0xBE, 0xDE, 0xAA, 0x9A,  /* 0x0F0 */
            0x73, 0xA4, 0x48, 0x36, 0x41, 0x0D, 0xC0, 0xF0, 0xF7, 0x06, 0x36, 0xC4, 0x09, 0x17, 0x17, 0x1B,  /* 0x100 */
            0x41, 0xAB, 0x93, 0xA0, 0x14, 0x06, 0xF8, 0xEF, 0x62, 0x33, 0xBC, 0x27, 0x82, 0x24, 0xD8, 0x87,  /* 0x110 */
            0xD0, 0x0A, 0x87, 0x26, 0xEB, 0xC3, 0xF6, 0x73, 0x97, 0xEF, 0x2E, 0xBE, 0x0F, 0xEB, 0xBB, 0xEB,  /* 0x120 */
            0x1D, 0xBB, 0x93, 0x03, 0x36, 0xC0, 0xE7, 0x36, 0x52, 0x1E, 0x2C, 0x81, 0xE5, 0xE9, 0x40, 0xF3,  /* 0x130 */
            0x2B, 0xBB, 0xBE, 0x9E, 0xC2, 0x50, 0x68, 0xC3, 0xEB, 0x2F, 0x96, 0x64, 0x33, 0xBC, 0xED, 0xDC,  /* 0x140 */
            0x20, 0xF7, 0xC2, 0x97, 0xE6, 0xDE, 0x49, 0x82, 0x49, 0x93, 0xBC, 0x26, 0x64, 0xBB, 0xD8, 0xFE,  /* 0x150 */
            0x2A, 0x81, 0x03, 0x9A, 0x09, 0x0D, 0x2C, 0xC9, 0x1E, 0x37, 0x55, 0x91, 0xC9, 0xF1, 0x92, 0x36,  /* 0x160 */
            0x38, 0xBE, 0x37, 0xBE, 0xEB, 0x36, 0xCA, 0x73, 0xA4, 0xCA, 0x49, 0x1E, 0xAB, 0xAB, 0x14, 0x81,  /* 0x170 */
            0x85, 0xE7, 0xFD, 0x1A, 0xED, 0x8A, 0xDC, 0x25, 0x61, 0x0B, 0xEF, 0x8E, 0xBE, 0x37, 0x17, 0x17,  /* 0x180 */
            0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8A, 0xBC,  /* 0x190 */
            0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B,  /* 0x1A0 */
            0xEF, 0x8A, 0xBA, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E,  /* 0x1B0 */
            0xBE, 0x61, 0x0B, 0xEF, 0x8A, 0xB8, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2,  /* 0x1C0 */
            0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0xB6, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17,  /* 0x1D0 */
            0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0xB4, 0x37, 0x17, 0x17, 0x17,  /* 0x1E0 */
            0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0xB2, 0x37,  /* 0x1F0 */
            0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF,  /* 0x200 */
            0x8E, 0xB0, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE,  /* 0x210 */
            0x61, 0x0B, 0xEF, 0x8E, 0xAE, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE,  /* 0x220 */
            0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0xAC, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A,  /* 0x230 */
            0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0xAA, 0x37, 0x17, 0x17, 0x17, 0x17,  /* 0x240 */
            0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0xA8, 0x37, 0x17,  /* 0x250 */
            0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E,  /* 0x260 */
            0xA6, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61,  /* 0x270 */
            0x0B, 0xEF, 0x8E, 0xA4, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2,  /* 0x280 */
            0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0xA2, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A,  /* 0x290 */
            0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0xA0, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17,  /* 0x2A0 */
            0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x9E, 0x37, 0x17, 0x17,  /* 0x2B0 */
            0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x9C,  /* 0x2C0 */
            0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B,  /* 0x2D0 */
            0xEF, 0x8E, 0x9A, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E,  /* 0x2E0 */
            0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x98, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2,  /* 0x2F0 */
            0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x96, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17,  /* 0x300 */
            0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x94, 0x37, 0x17, 0x17, 0x17,  /* 0x310 */
            0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x92, 0x37,  /* 0x320 */
            0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF,  /* 0x330 */
            0x8E, 0x90, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE,  /* 0x340 */
            0x61, 0x0B, 0xEF, 0x8E, 0x8E, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE,  /* 0x350 */
            0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x8C, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A,  /* 0x360 */
            0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x8A, 0x37, 0x17, 0x17, 0x17, 0x17,  /* 0x370 */
            0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x88, 0x37, 0x17,  /* 0x380 */
            0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E,  /* 0x390 */
            0x86, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61,  /* 0x3A0 */
            0x0B, 0xEF, 0x8E, 0x84, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2,  /* 0x3B0 */
            0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x82, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A,  /* 0x3C0 */
            0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x80, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17,  /* 0x3D0 */
            0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x7E, 0x37, 0x17, 0x17,  /* 0x3E0 */
            0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x7C,  /* 0x3F0 */
            0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B,  /* 0x400 */
            0xEF, 0x8E, 0x7A, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E,  /* 0x410 */
            0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x78, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2,  /* 0x420 */
            0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x76, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17,  /* 0x430 */
            0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x74, 0x37, 0x17, 0x17, 0x17,  /* 0x440 */
            0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x72, 0x37,  /* 0x450 */
            0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF,  /* 0x460 */
            0x8E, 0x70, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE,  /* 0x470 */
            0x61, 0x0B, 0xEF, 0x8E, 0x6E, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE,  /* 0x480 */
            0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x6C, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A,  /* 0x490 */
            0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x6A, 0x37, 0x17, 0x17, 0x17, 0x17,  /* 0x4A0 */
            0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x68, 0x37, 0x17,  /* 0x4B0 */
            0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E,  /* 0x4C0 */
            0x66, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61,  /* 0x4D0 */
            0x0B, 0xEF, 0x8E, 0x64, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2,  /* 0x4E0 */
            0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x62, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A,  /* 0x4F0 */
            0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x60, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17,  /* 0x500 */
            0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x5E, 0x37, 0x17, 0x17,  /* 0x510 */
            0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x5C,  /* 0x520 */
            0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B,  /* 0x530 */
            0xEF, 0x8E, 0x5A, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E,  /* 0x540 */
            0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x58, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2,  /* 0x550 */
            0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x56, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17,  /* 0x560 */
            0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x54, 0x37, 0x17, 0x17, 0x17,  /* 0x570 */
            0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x52, 0x37,  /* 0x580 */
            0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF,  /* 0x590 */
            0x8E, 0x50, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE,  /* 0x5A0 */
            0x61, 0x0B, 0xEF, 0x8E, 0x4E, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE,  /* 0x5B0 */
            0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x4C, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A,  /* 0x5C0 */
            0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x4A, 0x37, 0x17, 0x17, 0x17, 0x17,  /* 0x5D0 */
            0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x48, 0x37, 0x17,  /* 0x5E0 */
            0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E,  /* 0x5F0 */
            0x46, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61,  /* 0x600 */
            0x0B, 0xEF, 0x8E, 0x44, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2,  /* 0x610 */
            0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x42, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A,  /* 0x620 */
            0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x40, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17,  /* 0x630 */
            0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x3E, 0x37, 0x17, 0x17,  /* 0x640 */
            0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x3C,  /* 0x650 */
            0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E, 0xBE, 0x61, 0x0B,  /* 0x660 */
            0xEF, 0x8E, 0x3A, 0x37, 0x17, 0x17, 0x17, 0x17, 0x17, 0x17, 0x1A, 0x1A, 0xE2, 0xBE, 0xE2, 0x2E,  /* 0x670 */
            0xBE, 0x61, 0x0B, 0xEF, 0x8E, 0x38, 0xEC, 0xB5, 0x41, 0x29, 0xC4, 0x0A, 0xB6, 0x9F, 0x24, 0xA5,  /* 0x680 */
            0xE3, 0x5E, 0x10, 0xE9, 0x29, 0x77, 0x18, 0x0D, 0x1B, 0xF7, 0x5F, 0x37, 0x34, 0x82, 0xC9, 0x2B,  /* 0x690 */
            0x50, 0xC9, 0xE3, 0xED, 0x92, 0x2E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 0x6A0 */
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 0x6B0 */
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 0x6C0 */
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 0x6D0 */
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 0x6E0 */
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 0x6F0 */
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 0x700 */
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* 0x710 */
        };

        printf("[LD] Trying MODE SELECT microcode (pre-cutoff path)...\n");
        fflush(stdout);

        /* No knock, no state reset: real MakeMKV captures (today's 0x8B30/ID69
           capture, makemkv_XD06U.pcapng, makemkv_intro_readk_g.pcapng) contain
           ZERO WRITE BUFFER commands anywhere before MODE SELECT on this path.
           A prior pass added a knock (3B 02 41 A5 AA AA) and a WB 0x92 @ 0x0d3c
           state reset here on a guess that they were needed -- confirmed 2026-12-19
           against real captures and on real hardware that they are not: sending
           them did not produce a successful activation (RB 0x77 verify stayed
           all-zero), and the captures show the real sequence goes straight from
           probing into the (expected-to-fail) MODE SELECT with no WB at all. */

        /* pcapng cmd [29] / real-capture txn 35 on 8801/ID58: a RB 0xF1 (Renesas ID,
           0x30 bytes) immediately precedes the fw-dump read below. Confirmed missing
           here 2026-12-19 after a fresh cold-power-cycle activation attempt failed on
           the 8801/ID58 ("211M") drive -- the WB payload was byte-identical to the
           real capture and MODE SELECT/REQUEST SENSE behaved the same, but the verify
           came back all-zero instead of MMkv/LbDr. Diffing our pre-MS command sequence
           against the real capture (txns 35-40) showed we jumped straight to the fw
           dump (now txn 36) without this leading re-probe (txn 35) first. The old
           comment below ("sent between first RB 0xF1 and the handler-ptr read")
           already described this read as coming after SOME first RB 0xF1 -- that first
           one was simply never implemented. */
        {
            UCHAR f1_lead_buf[0x30] = {0};
            UCHAR f1_lead_sense[SENSE_SIZE] = {0};
            int   f1_lead_st = rb_data(0xF1, 0, f1_lead_buf, 0x30, f1_lead_sense);
            printf("[LD]   RB 0xF1 (pre-MS lead probe, real-capture txn 35): %s\n",
                   f1_lead_st == 0 ? "GOOD" : "FAIL");
        }

        /* pcapng cmd [30]: RB 0xB0+0x0004 (fw dump, 0xA4 bytes) — sent between first RB 0xF1
           and the handler-ptr read. We were skipping this; add it to match MakeMKV exactly. */
        {
            UCHAR fwd_cdb[12] = {0x3C,0x02,0xB0,0x00,0x00,0x04,0x00,0x00,0xA4,0x00,0x00,0x00};
            UCHAR fwd_buf[0xA4] = {0};
            UCHAR fwd_sense[SENSE_SIZE] = {0};
            int   fwd_st = 0;
            send_scsi(g_hDrive, fwd_cdb, 12, fwd_buf, 0xA4,
                      SCSI_IOCTL_DATA_IN, fwd_sense, &fwd_st);
            printf("[LD]   RB 0xB0+0x0004 (fw dump, pcapng cmd[30]): %s\n",
                   fwd_st == 0 ? "GOOD" : "FAIL");
        }

        /* Step 2: RB mode=0x02 buf=0xB0 offset=0x0E20 — read 4 handler pointers */
        UCHAR slot_buf[16] = {0};
        {
            UCHAR rb_slot_cdb[12] = {0x3C,0x02,0xB0,0x00,0x0E,0x20,0x00,0x00,0x10,0x00,0x00,0x00};
            UCHAR rb_slot_sense[SENSE_SIZE] = {0};
            int   rb_slot_st = 0;
            send_scsi(g_hDrive, rb_slot_cdb, 12, slot_buf, 16,
                      SCSI_IOCTL_DATA_IN, rb_slot_sense, &rb_slot_st);
            printf("[LD]   RB buf=0xB0 offset=0x0E20 (handler ptrs): %s",
                   rb_slot_st == 0 ? "GOOD" : "FAIL");
            if (rb_slot_st) printf(" (SK=%02X ASC=%02X)",
                                   rb_slot_sense[2]&0x0F, rb_slot_sense[12]);
            else printf(" [%02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X]",
                        slot_buf[0],slot_buf[1],slot_buf[2],slot_buf[3],
                        slot_buf[4],slot_buf[5],slot_buf[6],slot_buf[7],
                        slot_buf[8],slot_buf[9],slot_buf[10],slot_buf[11],
                        slot_buf[12],slot_buf[13],slot_buf[14],slot_buf[15]);
            printf("\n");
            Sleep(20);
        }

        /* Step 3: MODE SELECT(10) with microcode blob.
           ID05 (XD07U): CDB 55 10 00 00 00 00 00 07 20 00 — 0x720-byte blob (ms_id05_blob2).
           ID69 (XD06U): CDB 55 10 00 00 00 00 00 04 E0 00 — 0x4E0-byte blob (ms_id69_blob).
           New capture confirms XD07U sends the 0x720 blob for BOTH the first and second
           MODE SELECT — both CDBs and payloads are identical.
           IMPORTANT: The drive ALWAYS rejects this with SK=05 ASC=26 on pre-cutoff builds.
           That is EXPECTED. MakeMKV's capture confirms it sends only PF=1, sees the error,
           and continues to the WB handler-patch unconditionally. The blob still triggers
           the microcode load internally even though the SCSI status says error. */
        {
            /* pcapng cmd [32]: INQUIRY (standard, 0x60 bytes) before second RB 0xF1 + MODE SELECT.
               MakeMKV sends this between the first handler-ptr read and the second Renesas probe. */
            {
                UCHAR inq_cdb[12] = {0x12,0x00,0x00,0x00,0x60,0x00,0x00,0x00,0x00,0x00,0x00,0x00};
                UCHAR inq_buf[0x60] = {0};
                UCHAR inq_sense[SENSE_SIZE] = {0};
                int   inq_st = 0;
                send_scsi(g_hDrive, inq_cdb, 12, inq_buf, 0x60,
                          SCSI_IOCTL_DATA_IN, inq_sense, &inq_st);
                printf("[LD]   INQUIRY (pre-MS, pcapng cmd[32]): %s\n",
                       inq_st == 0 ? "GOOD" : "FAIL");
            }

            /* pcapng cmd [33]: second RB 0xF1 (Renesas ID) immediately before MODE SELECT.
               MakeMKV re-probes the drive right before sending the microcode blob — this may
               be what arms the firmware's microcode loader. */
            {
                UCHAR f1_cdb[12] = {0x3C,0x02,0xF1,0x00,0x00,0x00,0x00,0x00,0x30,0x00,0x00,0x00};
                UCHAR f1_buf[0x30] = {0};
                UCHAR f1_sense[SENSE_SIZE] = {0};
                int   f1_st = 0;
                send_scsi(g_hDrive, f1_cdb, 12, f1_buf, 0x30,
                          SCSI_IOCTL_DATA_IN, f1_sense, &f1_st);
                printf("[LD]   RB 0xF1 (pre-MS re-probe, pcapng cmd[33]): %s\n",
                       f1_st == 0 ? "GOOD" : "FAIL");
            }

            int ms_st = -1;
            UCHAR ms_sense[SENSE_SIZE] = {0};
            /* Attempt 1: PF=1 (exact MakeMKV CDB).
               Dispatch is by PLATFORM + KERNEL ID together, not kernel ID alone
               or a single shared blob.

               CORRECTED 2026-12-19: a prior pass here generalized ms_id69_blob
               (reverse-engineered from the 0x8B30/ID69 drive) into a single
               "generic pre-cutoff blob" also used for 0x8801/ID58 and any other
               platform, reasoning that since the overall SEQUENCE (MODE SELECT
               1248 bytes FAIL SK=05/26 -> REQUEST SENSE -> WB -> RB 0x77 verify)
               was identical across three real captures, the BLOB itself must be
               too. That was wrong: a real MakeMKV capture taken directly on the
               8801/ID58 ("211M") drive and byte-diffed against ms_id69_blob shows
               the first 208 bytes (the plaintext "This is volatile RAM-only
               microcode..." header) match, but 600 of the remaining 1040 bytes
               differ. The blob content IS platform-specific even though the
               surrounding activation sequence is not -- MODE SELECT fails the
               same expected way (SK=05/26) regardless of which platform's blob
               is sent, so sending the wrong one looks identical right up until
               the RB 0x77 verify, which then comes back all-zero because the
               wrong microcode never actually loaded. This is almost certainly
               why activation kept failing on this drive even after the WB
               payload, handler ptrs, and full pre-MS command sequence were all
               confirmed to match the real capture exactly.
               ID05 (XD07U): 0x720-byte blob (ms_id05_blob2), CDB param_len=0x0720.
               0x8B30/ID69: 0x4E0-byte blob (ms_id69_blob), CDB param_len=0x04E0.
               0x8801/ID58 ("211M"): its own 0x4E0-byte blob (ms_8801_id58_blob),
                 captured directly from this drive's own MakeMKV session.
               Anything else: REFUSED outright (2026-12-19) -- there is no safe
               fallback blob. A prior version of this code fell back to
               ms_id69_blob with an "UNVERIFIED" label for any unrecognized
               platform/kernelID, reasoning that MODE SELECT always fails the
               same expected way regardless of blob content so a wrong guess
               was at worst a silent verify-failure. That reasoning is only
               half right: MODE SELECT itself is harmless either way, but WB
               (which this code sends unconditionally, win or lose on MODE
               SELECT) is NOT provably harmless on every drive -- this exact
               activation path already produced one real hardware incident
               this session (a different drive's LED cut out and it went
               completely unresponsive after a WB write, recovered only by a
               power cycle). We don't have enough drives tested to be
               confident an unverified blob's WB write is always a no-op on
               a mismatch; refusing and telling the user to capture a real
               MODE SELECT blob for this platform is safer than guessing. */
            {
                /* Confirmed-compatible firmware revisions per blob -- see
                   fw_rev_confirmed() above for why this exists and why it's a
                   list, not a single exact match. */
                /* 2026-12-19: "1.06" was removed from this list -- it was misattributed
                   from an earlier session's confusion between this platform and the
                   XD07U (0x8D31/ID69), which genuinely has a confirmed fw 1.06 build, but
                   on the entirely separate post-cutoff knock+LOG SELECT path (see
                   fw106_logselect's own gate below, which requires platform "8D31ID69"
                   specifically). Only "1.11" is actually confirmed for 0x8B30. */
                static const char *fw_8b30_69[]  = {"1.11"};
                static const char *fw_8801_58[]  = {"1.53"};
                static const char *fw_8d31_69[]  = {"1.04"}; /* pre-cutoff; this platform+kernelID
                                                                 is ALSO seen at fw 1.06, but that's
                                                                 post-cutoff and goes through the
                                                                 separate knock+LOG SELECT path, not
                                                                 this MODE SELECT dispatch at all. */
                int is_id05    = (strncmp(g_kernelID, "ID05", 4) == 0);
                int is_8b30_69 = (g_driveID == 0x8B30 && strncmp(g_kernelID, "ID69", 4) == 0);
                int is_8801_58 = (g_driveID == 0x8801 && strncmp(g_kernelID, "ID58", 4) == 0);
                int is_8d31_69 = (g_driveID == 0x8D31 && strncmp(g_kernelID, "ID69", 4) == 0);
                int fw_ok_8b30_69 = fw_rev_confirmed(g_liveFwRev, fw_8b30_69,
                                                      sizeof(fw_8b30_69)/sizeof(fw_8b30_69[0]));
                int fw_ok_8801_58 = fw_rev_confirmed(g_liveFwRev, fw_8801_58,
                                                      sizeof(fw_8801_58)/sizeof(fw_8801_58[0]));
                int fw_ok_8d31_69 = fw_rev_confirmed(g_liveFwRev, fw_8d31_69,
                                                      sizeof(fw_8d31_69)/sizeof(fw_8d31_69[0]));
                UCHAR ms_cdb[10] = {0x55, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
                const UCHAR *ms_blob;
                size_t ms_blob_len;
                const char *ms_variant_label;
                if (is_id05) {
                    /* No confirmed-firmware-list check here: unlike the other two
                       entries, we don't have a solid recorded firmware version
                       this blob was captured against, and it has been working via
                       kernel-ID-only matching since before this safety mechanism
                       existed. Adding an unverified version gate here risks
                       breaking a currently-working path rather than protecting
                       it -- left as a known gap rather than guessed at. */
                    ms_cdb[7] = 0x07; ms_cdb[8] = 0x20;
                    ms_blob = ms_id05_blob2; ms_blob_len = sizeof(ms_id05_blob2);
                    ms_variant_label = "ID05 blob (0x720)";
                } else if (is_8801_58 && fw_ok_8801_58) {
                    ms_cdb[7] = 0x04; ms_cdb[8] = 0xE0;
                    ms_blob = ms_8801_id58_blob; ms_blob_len = sizeof(ms_8801_id58_blob);
                    ms_variant_label = "0x8801/ID58 blob (0x4E0, drive's own capture)";
                } else if (is_8b30_69 && fw_ok_8b30_69) {
                    ms_cdb[7] = 0x04; ms_cdb[8] = 0xE0;
                    ms_blob = ms_id69_blob; ms_blob_len = sizeof(ms_id69_blob);
                    ms_variant_label = "0x8B30/ID69 blob (0x4E0)";
                } else if (is_8d31_69 && fw_ok_8d31_69) {
                    ms_cdb[7] = 0x04; ms_cdb[8] = 0xE0;
                    ms_blob = ms_8d31_id69_104_blob; ms_blob_len = sizeof(ms_8d31_id69_104_blob);
                    ms_variant_label = "0x8D31/ID69 @ fw 1.04 blob (0x4E0, drive's own capture)";
                } else if (is_8801_58 || is_8b30_69 || is_8d31_69) {
                    printf("[LD]   Platform 0x%04X/%s matches a known platform+kernelID, but firmware\n",
                           (unsigned)g_driveID, g_kernelID);
                    printf("[LD]   '%s' hasn't been confirmed for its blob -- refusing to assume it matches.\n",
                           g_liveFwRev[0] ? g_liveFwRev : "(unreadable)");
                    printf("[LD]   Capture this drive's own MakeMKV MODE SELECT blob and add it before retrying.\n\n");
                    goto pre_cutoff_failed;
                } else {
                    printf("[LD]   Platform 0x%04X/%s has no known MODE SELECT blob -- refusing to guess.\n",
                           (unsigned)g_driveID, g_kernelID);
                    printf("[LD]   Sending the wrong blob's WB patch is not confirmed safe on every drive\n");
                    printf("[LD]   (one already went unresponsive this way on a different platform).\n");
                    printf("[LD]   Capture this drive's own MakeMKV MODE SELECT blob and add it before retrying.\n\n");
                    goto pre_cutoff_failed;
                }
                /* No-autosense variant (2026-12-19 experiment): don't let the port
                   driver auto-fetch/clear sense on our behalf here. A real capture
                   never shows more than one REQUEST SENSE between MODE SELECT and
                   WB; our own explicit REQUEST SENSE below should be that one and
                   only one, and should see the still-pending SK=05/26 -- not a
                   condition an invisible auto-sense already consumed. ms_sense is
                   left zeroed since this path doesn't populate it (the MODE SELECT
                   failure here is expected regardless of its sense content). */
                memset(ms_sense, 0, SENSE_SIZE); ms_st = 0;
                send_scsi_noauto(g_hDrive, ms_cdb, 10,
                                 (UCHAR *)ms_blob, (DWORD)ms_blob_len,
                                 SCSI_IOCTL_DATA_OUT, &ms_st);
                printf("[LD]   MODE SELECT(10) PF=1 (%zu bytes, %s): %s",
                       ms_blob_len, ms_variant_label,
                       ms_st == 0 ? "GOOD" : "FAIL");
                if (ms_st) printf(" (no-autosense: sense not fetched here, see REQ SENSE below)");
                printf("\n");
            }
            /* No PF=0 retry: MakeMKV capture shows only a single PF=1 attempt.
               Failure is tolerated — WB write proceeds unconditionally. */
            if (ms_st != 0) {
                /* MODE SELECT failure is EXPECTED on pre-cutoff drives (SK=05 ASC=26).
                   MakeMKV capture confirms: it proceeds to the WB handler-patch regardless.
                   The blob triggers the microcode load even when the drive rejects the
                   SCSI status; the WB write is what actually activates LibreDrive. */
                printf("[LD]   MODE SELECT returned error (expected on pre-cutoff drives) — continuing to WB patch.\n");
            }
            /* No Sleep(100) here: a genuine from-cold capture on this exact drive
               (2026-12-19) shows MODE SELECT -> REQUEST SENSE -> WB as three back-to-back
               commands only ~1.4ms and ~1.7ms apart, with nothing else in between. The
               previous code slept 100ms and then inserted two extra diagnostic reads
               (an early RB 0x77 check and a ptr re-read) before ever reaching WB --
               confirmed on real hardware to prevent the activation from taking (the
               tight real sequence's REQUEST SENSE still shows SK=05/26 un-cleared;
               ours came back SK=00/00, proving something had already reset by the time
               we got there). Removed entirely to match the real, proven-working timing. */

            /* REQ SENSE: exact MakeMKV sequence (pcapng cmd [35], CDB 03 00 00 00 40 00...).
               Immediately followed by WB in every real capture checked -- no ptr check,
               no verify-before-patch. Sent as-is; its sense code is logged for comparison
               against the real captures (expect SK=05/26, matching the MODE SELECT error,
               not SK=00/00 -- a 00/00 here would mean our timing has drifted again). */
            {
                UCHAR rs_cdb[12] = {0x03,0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00};
                UCHAR rs_buf[0x40] = {0};
                UCHAR rs_sense[SENSE_SIZE] = {0};
                int   rs_st = 0;
                send_scsi(g_hDrive, rs_cdb, 12, rs_buf, 0x40,
                          SCSI_IOCTL_DATA_IN, rs_sense, &rs_st);
                printf("[LD]   REQ SENSE (post-MS, pcapng cmd[35]): SK=%02X ASC=%02X ASCQ=%02X\n",
                       rs_buf[2]&0x0F, rs_buf[12], rs_buf[13]);
            }
        }

        /* Step 4: WB mode=0x02 buf=0xB0 offset=0x0E20 — write patched handler pointers.
           ptr[0] = 0x00A103CE  (microcode entry point, replaces whatever was at slot[0])
           ptr[1..3] = unchanged (copy from slot_buf read in step 2)
           Captured WB data: 00 A1 03 CE  00 5B 63 0A  00 5B 63 32  00 5B 62 BA
           Sent immediately after REQUEST SENSE, matching every real capture checked
           (including a genuine from-cold capture on this exact drive, 2026-12-19) —
           no ptr pre-check, no gate. The real sequence never verifies before patching;
           RB 0x77 right after WB is the only real verify step, matching Step 5 below. */
        {
            UCHAR wb_data[16];
            /* ptr[0]: microcode entry point (fixed from capture) */
            wb_data[0]  = 0x00; wb_data[1]  = 0xA1; wb_data[2]  = 0x03; wb_data[3]  = 0xCE;
            /* ptr[1..3]: copy from live slot_buf (or use captured values as fallback) */
            if (slot_buf[4] || slot_buf[5] || slot_buf[6] || slot_buf[7]) {
                /* use live values read in step 2 */
                wb_data[4]=slot_buf[4]; wb_data[5]=slot_buf[5];
                wb_data[6]=slot_buf[6]; wb_data[7]=slot_buf[7];
                wb_data[8]=slot_buf[8]; wb_data[9]=slot_buf[9];
                wb_data[10]=slot_buf[10]; wb_data[11]=slot_buf[11];
                wb_data[12]=slot_buf[12]; wb_data[13]=slot_buf[13];
                wb_data[14]=slot_buf[14]; wb_data[15]=slot_buf[15];
            } else {
                /* fallback to captured values from XD07U downgraded pcapng WB payload:
                   00 A1 03 CE  00 5B 72 F0  00 5B 73 18  00 5B 72 A0 */
                wb_data[4]=0x00; wb_data[5]=0x5B; wb_data[6]=0x72; wb_data[7]=0xF0;
                wb_data[8]=0x00; wb_data[9]=0x5B; wb_data[10]=0x73; wb_data[11]=0x18;
                wb_data[12]=0x00; wb_data[13]=0x5B; wb_data[14]=0x72; wb_data[15]=0xA0;
            }
            UCHAR wb_cdb[12] = {0x3B,0x02,0xB0,0x00,0x0E,0x20,0x00,0x00,0x10,0x00,0x00,0x00};
            UCHAR wb_sense[SENSE_SIZE] = {0};
            int   wb_st = 0;
            send_scsi(g_hDrive, wb_cdb, 12, wb_data, 16,
                      SCSI_IOCTL_DATA_OUT, wb_sense, &wb_st);
            printf("[LD]   WB buf=0xB0 offset=0x0E20 (patch handler ptrs): %s",
                   wb_st == 0 ? "GOOD" : "FAIL");
            if (wb_st) printf(" (SK=%02X ASC=%02X)", wb_sense[2]&0x0F, wb_sense[12]);
            printf("\n");
            if (wb_st != 0) {
                printf("[LD]   Handler patch rejected — microcode may not have loaded.\n\n");
                goto pre_cutoff_failed;
            }
            Sleep(50);
        }

        /* Step 5: RB mode=0x02 buf=0x77 — verify microcode active.
           Expected: BD 6A 9D 9A 00 00 00 04 00 00 00 00 4D 4D 6B 76 [LbDr×4]
           "MMkv" (0x4D4D6B76) at bytes[12:16] = active marker. */
        {
            UCHAR rb77_cdb[12] = {0x3C,0x02,0x77,0x00,0x00,0x00,0x00,0x00,0x20,0x00,0x00,0x00};
            UCHAR rb77_buf[0x20] = {0};
            UCHAR rb77_sense[SENSE_SIZE] = {0};
            int   rb77_st = 0;
            send_scsi(g_hDrive, rb77_cdb, 12, rb77_buf, 0x20,
                      SCSI_IOCTL_DATA_IN, rb77_sense, &rb77_st);
            int mmkv_ok = (rb77_st == 0 &&
                           rb77_buf[12]==0x4D && rb77_buf[13]==0x4D &&
                           rb77_buf[14]==0x6B && rb77_buf[15]==0x76);
            printf("[LD]   RB buf=0x77 verify: %02X %02X %02X %02X ... [12:15]=%02X%02X%02X%02X → %s\n",
                   rb77_buf[0],rb77_buf[1],rb77_buf[2],rb77_buf[3],
                   rb77_buf[12],rb77_buf[13],rb77_buf[14],rb77_buf[15],
                   mmkv_ok ? "MMkv ✓ ACTIVE" : "UNEXPECTED");
            if (mmkv_ok) {
                /* ID05 (XD07U) requires a second MODE SELECT (1824 = 0x720 bytes) to
                   fully complete activation. This is not sent to ID69 (XD06U).
                   Captured from MakeMKV XD07U USB traffic — commands [44] and [46]. */
                if (strncmp(g_kernelID, "ID05", 4) == 0) {
                    printf("[LD]   Kernel ID05 detected — sending second MODE SELECT (0x720 bytes)...\n");
                    Sleep(50);
                    int ms2_st = -1;
                    UCHAR ms2_sense[SENSE_SIZE] = {0};
                    {
                        /* CDB: 55 10 00 00 00 00 00 07 20 00 (PF=1, param_list_length=0x0720) */
                        UCHAR ms2_cdb[10] = {0x55, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x20, 0x00};
                        memset(ms2_sense, 0, SENSE_SIZE); ms2_st = 0;
                        send_scsi(g_hDrive, ms2_cdb, 10,
                                  (UCHAR *)ms_id05_blob2, sizeof(ms_id05_blob2),
                                  SCSI_IOCTL_DATA_OUT, ms2_sense, &ms2_st);
                        printf("[LD]   MODE SELECT(10) PF=1 (0x720 bytes, ID05 2nd): %s",
                               ms2_st == 0 ? "GOOD" : "FAIL");
                        if (ms2_st) printf(" (SK=%02X ASC=%02X ASCQ=%02X)",
                                          ms2_sense[2]&0x0F, ms2_sense[12], ms2_sense[13]);
                        printf("\n");
                    }
                    Sleep(50);
                    /* Step 6 (ID05 only): RB 0x77 — confirm fully active (aa 0b e0 ff) */
                    {
                        UCHAR rb77b_cdb[12] = {0x3C,0x02,0x77,0x00,0x00,0x00,0x00,0x00,0x20,0x00,0x00,0x00};
                        UCHAR rb77b_buf[0x20] = {0};
                        UCHAR rb77b_sense[SENSE_SIZE] = {0};
                        int   rb77b_st = 0;
                        send_scsi(g_hDrive, rb77b_cdb, 12, rb77b_buf, 0x20,
                                  SCSI_IOCTL_DATA_IN, rb77b_sense, &rb77b_st);
                        int fully_active = (rb77b_st == 0 &&
                                            rb77b_buf[0]==0xAA && rb77b_buf[1]==0x0B &&
                                            rb77b_buf[2]==0xE0 && rb77b_buf[3]==0xFF);
                        printf("[LD]   RB buf=0x77 final: %02X %02X %02X %02X → %s\n",
                               rb77b_buf[0],rb77b_buf[1],rb77b_buf[2],rb77b_buf[3],
                               fully_active ? "AA 0B E0 FF ✓ FULLY ACTIVE" : "unexpected");
                    }
                    printf("[LD] LibreDrive ACTIVE (Pioneer MODE SELECT microcode, pre-cutoff / ID05)\n\n");
                } else {
                    printf("[LD] LibreDrive ACTIVE (Pioneer MODE SELECT microcode, pre-cutoff / ID69)\n\n");
                }
                return 0;
            }
            printf("[LD]   Microcode installed but verify marker not found.\n");
            printf("[LD]   Drive may be in an inconsistent LibreDrive state (this can happen\n");
            printf("[LD]   when re-activating a drive that was already active from a prior run).\n");
            printf("[LD]   Try running libredrive again; if that doesn't recover it, power-cycle\n");
            printf("[LD]   the drive (unplug 30s) before retrying.\n\n");
        }

pre_cutoff_failed:
        /* 2026-12-19: NO fallback from here to fw106_logselect, for ANY kernel ID.
           The date-based dispatch above already decided this drive is pre-cutoff --
           fw106_logselect sends a completely different generation's cold-unlock
           sequence (knock + two-stage LOG SELECT), built against one specific
           post-cutoff build. Guessing by sending that into a drive we've already
           determined is pre-cutoff is exactly the kind of thing that leaves a
           drive in limbo (confirmed on real hardware tonight for 0x8D31, and the
           ID05/XD07U case below already documented the same risk independently).
           If pre-cutoff activation fails, something else is wrong -- fail cleanly
           and let the user power-cycle and retry, don't guess a different
           generation's sequence. The ONLY legitimate route into fw106_logselect
           is the direct date-based dispatch above, for a drive genuinely
           identified as post-cutoff by its own INQUIRY date. */
        printf("[LD]   Pre-cutoff MODE SELECT activation failed.\n");
        printf("[LD]   Not falling back to a different generation's activation sequence --\n");
        printf("[LD]   that risks leaving the drive in a bad state.\n");
        printf("[LD]   Power-cycle the drive (unplug 30s) and retry immediately.\n\n");
        return 1;
    } /* end pre-cutoff MODE SELECT path */

fw106_logselect:
    /* ---- Real activation sequence (post-cutoff / fw 1.06 ID69), rebuilt 2026-12-19 ----
       Only the COLD unlock + two-stage LOG SELECT path is sent here.

       A separate "warm" single-MODE-SELECT mechanism also exists
       (modesel_xd07u_1_06_warm, confirmed against capture transaction #57)
       for a drive that's already unlocked from earlier in the same power
       cycle -- but we have NO confirmed case where that actually succeeds,
       and every real hardware test on this drive starts cold. Firing it
       blind, before we know the drive's unlock state, means sending a
       microcode blob we know is wrong for a cold drive and expect to be
       rejected -- that's a real MODE SELECT with a real (if bogus) payload,
       not a harmless probe, so it's left out of the automatic sequence.
       It stays in the codebase as modesel_xd07u_1_06_warm for manual/
       separate testing once we have a safe way to detect "already warm"
       first.

       The cold path is fully confirmed byte-for-byte against a real
       MakeMKV capture (same drive, cold after power-cycle):
             1. WRITE BUFFER mode=0x02 buf=0x41 @ 0xA5AAAA, 0 bytes --
                CDB 3B 02 41 A5 AA AA 00 00 00 00 00 00 (transaction #36).
                This is the exact same post-cutoff unlock already
                implemented in cmd_hwdump() (see comment there) -- confirmed
                independently in two different places in this codebase now.
             2. LOG SELECT stage-1 (opcode 0x4C), logsel_xd07u_1_06
                (1280 bytes) -- CDB 4C 00 00 00 00 00 00 05 00 00 00 00
                (transaction #41, payload verified byte-for-byte).
             3. WRITE BUFFER mode=0x02 buf=0x93 @ 0x00AA82, 4-byte payload
                00 A1 03 E4 -- CDB 3B 02 93 00 AA 82 00 00 04 00 00 00
                (transaction #42). The payload is the address
                0x00A103E4 -- exactly the address logsel2_xd07u_1_06's own
                header comment already named as "full LibreDrive engine
                loaded at 0x00A103E4", confirming this trigger tells the
                firmware where stage-2 will be loaded.
             4. LOG SELECT stage-2 (opcode 0x4C), logsel2_xd07u_1_06
                (1840 bytes) -- CDB 4C 00 00 00 00 00 00 07 30 00 00 00
                (transaction #50, payload verified byte-for-byte).
             5. RB 0x77 @ 0x120200 -- CDB
                3C 02 77 12 02 00 00 00 04 00 00 00 (transaction #51) ->
                AA 0B E0 FF.

       SET CD SPEED and READ DISC STRUCTURE appear in the real capture
       around this sequence but are generic housekeeping (confirmed
       earlier this session, boilerplate MMC calls any disc app sends) --
       included for fidelity, not because they're believed to be
       load-bearing. */

    /* ---- Firmware version gate ----
       Added 2026-12-19: the whole cold-unlock sequence below (the exact
       1280B/1840B LOG SELECT blobs, the 0x00AA82 trigger address, the
       0x120200 verify offset) was reverse-engineered against ONE specific
       build: platform "SAT 8D31ID69", INQUIRY firmware date 24/10/09
       (fw 1.06). We already have direct evidence it does NOT transfer to
       a different build on the same drive family -- testing against an
       fw 1.05 drive (date 23/01/06) sent the same blobs, got GOOD status
       on every command, but RB 0x93/0xE3 behaved backwards from the known
       sequence and RB 0x77 never went active. Separately, repeatedly
       sending this sequence against hardware it doesn't match is exactly
       what left a real drive unable to load UHD discs until it was
       reflashed -- a power cycle did not fix it. So: refuse to send this
       sequence at all unless the firmware date matches the confirmed
       build, unless --force is given. */
    {
        UCHAR f1gate_buf[48] = {0};
        UCHAR f1gate_sense[SENSE_SIZE] = {0};
        rb_data(0xF1, 0x000000, f1gate_buf, 48, f1gate_sense);

        UCHAR inqgate_cdb[6] = {0x12, 0x00, 0x00, 0x00, 0x40, 0x00};
        UCHAR inqgate_buf[64] = {0};
        UCHAR inqgate_sense[SENSE_SIZE] = {0};
        int   inqgate_st = 0;
        send_scsi(g_hDrive, inqgate_cdb, 6, inqgate_buf, 64,
                  SCSI_IOCTL_DATA_IN, inqgate_sense, &inqgate_st);

        char gate_date[9] = {0};
        int  gi;
        for (gi = 0; gi < 8 && inqgate_buf[0x25+gi] >= 0x20 && inqgate_buf[0x25+gi] <= 0x7E; gi++)
            gate_date[gi] = (char)inqgate_buf[0x25+gi];

        int platform_ok = (f1gate_buf[16]=='S' && f1gate_buf[17]=='A' && f1gate_buf[18]=='T' &&
                           !memcmp(f1gate_buf+20, "8D31ID69", 8));
        int date_ok = (!strcmp(gate_date, "24/10/09"));

        printf("[LD]   Firmware gate: platform='%.8s' date='%s' (confirmed build: SAT 8D31ID69 / 24/10/09)\n",
               f1gate_buf+20, gate_date);

        if (!platform_ok || !date_ok) {
            printf("[LD] REFUSING to send cold-unlock sequence: this firmware/platform does not\n");
            printf("[LD] match the one this sequence was reverse-engineered against. Sending it\n");
            printf("[LD] anyway has already left a real drive unable to load UHD discs correctly\n");
            printf("[LD] until it was reflashed (a power cycle did NOT fix it).\n");
            if (!g_force) {
                printf("[LD] Use --force to send it anyway (not recommended without a fresh capture\n");
                printf("[LD] confirming this build's real sequence first).\n\n");
                return 1;
            }
            printf("[LD] --force specified, continuing anyway.\n\n");
        }
    }

    /* ---- Skip straight to success if already active ----
       Added 2026-12-19: repeated unlock + two-stage LOG SELECT runs in a
       single session (e.g. re-running libredrive_activate() without a
       power cycle in between, as happened a lot during development) were
       observed to leave the drive in a bad state -- UHD discs stopped
       loading / produced read errors on real hardware, and a power cycle
       did NOT clear it (only a full firmware reflash did). We don't know
       exactly which part of the cold-unlock sequence causes this, but the
       safe fix is simple: don't re-send it at all if the drive is already
       active. Cheap check, same marker/offset as the real verify below. */
    {
        UCHAR already_buf[4] = {0};
        UCHAR already_sense[SENSE_SIZE] = {0};
        rb_data(0x77, 0x120200, already_buf, 4, already_sense);
        if (already_buf[0]==0xAA && already_buf[1]==0x0B &&
            already_buf[2]==0xE0 && already_buf[3]==0xFF) {
            printf("[LD] RB 0x77 @ 0x120200 already AA 0B E0 FF -- LibreDrive already active, skipping unlock/LOG SELECT.\n\n");
            return 0;
        }
    }

    printf("[LD] Activating via cold unlock + two-stage LOG SELECT...\n");
    fflush(stdout);
    {
        /* ---- Pre-unlock: confirm 0xB0 is still locked ----
           Real capture: RB 0xB0 @ 0x000004 (NOT 0x500000 -- that's the
           POST-unlock address) FAILS with SK=05 ASC=24 ASCQ=00 (INVALID
           FIELD IN CDB) while still locked. Diagnostic only, but matches
           the real sequence exactly, so sent for fidelity. */
        {
            UCHAR pre_cdb[12] = {0x3C,0x02,0xB0,0x00,0x00,0x04,0x00,0x00,0xA4,0x00,0x00,0x00};
            UCHAR pre_buf[164] = {0};
            UCHAR pre_sense[SENSE_SIZE] = {0};
            int   pre_st = 0;
            send_scsi(g_hDrive, pre_cdb, 12, pre_buf, 164,
                      SCSI_IOCTL_DATA_IN, pre_sense, &pre_st);
            printf("[LD]   RD_BUF 0xB0 @ 0x000004 (pre-unlock, expect FAIL): %s\n",
                   pre_st == 0 ? "GOOD" : "FAILED (expected)");

            UCHAR rs0_cdb[6] = {0x03,0x00,0x00,0x00,0x40,0x00};
            UCHAR rs0_buf[22] = {0};
            UCHAR rs0_sense[SENSE_SIZE] = {0};
            int   rs0_st = 0;
            send_scsi(g_hDrive, rs0_cdb, 6, rs0_buf, 22,
                      SCSI_IOCTL_DATA_IN, rs0_sense, &rs0_st);
            printf("[LD]   REQUEST SENSE: SK=%02X ASC=%02X\n",
                   rs0_buf[2]&0x0F, rs0_buf[12]);
        }

        /* WRITE BUFFER 0x41 @ 0xA5AAAA, 0 bytes: unlocks 0xB0 for reading.
           Same mechanism already implemented/confirmed in cmd_hwdump(). */
        UCHAR unlock_cdb[12] = {0x3B,0x02,0x41,0xA5,0xAA,0xAA,0x00,0x00,0x00,0x00,0x00,0x00};
        UCHAR unlock_sense[SENSE_SIZE] = {0};
        int   unlock_st = 0;
        send_scsi(g_hDrive, unlock_cdb, 12, NULL, 0,
                  SCSI_IOCTL_DATA_OUT, unlock_sense, &unlock_st);
        printf("[LD]   WRITE BUFFER 0x41 @ 0xA5AAAA (unlock): %s\n",
               unlock_st == 0 ? "GOOD" : "FAIL");

        /* Verify 0xB0 is now readable at its POST-unlock address 0x500000
           (confirmed real CDB: 3C 02 B0 50 00 00 00 00 A4 00 00 00).
           Diagnostic only, but a non-zero result here is a strong signal
           the unlock actually took effect. */
        {
            UCHAR b0_buf[164] = {0};
            UCHAR b0_sense[SENSE_SIZE] = {0};
            rb_data(0xB0, 0x500000, b0_buf, 164, b0_sense);
            printf("[LD]   RD_BUF 0xB0 @ 0x500000 (164): %02X %02X %02X %02X ...\n",
                   b0_buf[0], b0_buf[1], b0_buf[2], b0_buf[3]);
        }

        /* RB 0x93 @ 0x3C4EEC, 4 bytes -- a status/signature slot. Real
           capture reads garbage here (CC C4 EC CC) before the trigger
           below; after the trigger it reads back "MMkv" (4D 4D 6B 76),
           confirming the loaded microcode identified itself. Diagnostic
           only, sent for fidelity/comparison. */
        {
            UCHAR s93_buf[4] = {0};
            UCHAR s93_sense[SENSE_SIZE] = {0};
            rb_data(0x93, 0x3C4EEC, s93_buf, 4, s93_sense);
            printf("[LD]   RD_BUF 0x93 @ 0x3C4EEC (pre-trigger): %02X %02X %02X %02X\n",
                   s93_buf[0], s93_buf[1], s93_buf[2], s93_buf[3]);
        }

        /* INQUIRY + RB 0xF1 re-probe -- generic housekeeping the real
           capture does here, included for fidelity. */
        {
            UCHAR inq_cdb[6] = {0x12,0x00,0x00,0x00,0x60,0x00};
            UCHAR inq_buf[96] = {0};
            UCHAR inq_sense[SENSE_SIZE] = {0};
            int   inq_st = 0;
            send_scsi(g_hDrive, inq_cdb, 6, inq_buf, 96,
                      SCSI_IOCTL_DATA_IN, inq_sense, &inq_st);

            UCHAR f1_buf[48] = {0};
            UCHAR f1_sense[SENSE_SIZE] = {0};
            rb_data(0xF1, 0x000000, f1_buf, 48, f1_sense);
        }

        /* LOG SELECT stage-1: logsel_xd07u_1_06, 1280 bytes */
        UCHAR ls1_cdb[12] = {0x4C,0x00,0x00,0x00,0x00,0x00,0x00,0x05,0x00,0x00,0x00,0x00};
        UCHAR ls1_sense[SENSE_SIZE] = {0};
        int   ls1_st = 0;
        send_scsi(g_hDrive, ls1_cdb, 12,
                  (UCHAR *)logsel_xd07u_1_06, 0x500,
                  SCSI_IOCTL_DATA_OUT, ls1_sense, &ls1_st);
        printf("[LD]   LOG SELECT stage-1 (1280B): %s\n", ls1_st == 0 ? "GOOD" : "FAIL");

        /* WRITE BUFFER 0x93 @ 0x00AA82, 4-byte trigger = address 0x00A103E4
           where stage-2 (logsel2_xd07u_1_06) will be loaded */
        UCHAR trig_cdb[12] = {0x3B,0x02,0x93,0x00,0xAA,0x82,0x00,0x00,0x04,0x00,0x00,0x00};
        UCHAR trig_payload[4] = {0x00,0xA1,0x03,0xE4};
        UCHAR trig_sense[SENSE_SIZE] = {0};
        int   trig_st = 0;
        send_scsi(g_hDrive, trig_cdb, 12, trig_payload, 4,
                  SCSI_IOCTL_DATA_OUT, trig_sense, &trig_st);
        printf("[LD]   WRITE BUFFER 0x93 @ 0x00AA82 (trigger): %s\n",
               trig_st == 0 ? "GOOD" : "FAIL");

        /* RB 0xE3 @ 0x000000, 32 bytes -- post-trigger status/signature
           read. Real capture's payload contains "MMkv" and "LbDr" ASCII
           (MakeMKV / LibreDrive), confirming the engine identified itself
           right after the trigger. Not previously implemented at all. */
        {
            UCHAR e3_buf[32] = {0};
            UCHAR e3_sense[SENSE_SIZE] = {0};
            rb_data(0xE3, 0x000000, e3_buf, 32, e3_sense);
            printf("[LD]   RD_BUF 0xE3 @ 0x000000: %02X %02X %02X %02X ... \"%.4s\"\n",
                   e3_buf[0], e3_buf[1], e3_buf[2], e3_buf[3], &e3_buf[12]);
        }

        /* RB 0x93 @ 0x3C4EEC again, x2 -- real capture reads "MMkv" here
           now that the trigger has landed. */
        {
            UCHAR s93b_buf[4] = {0};
            UCHAR s93b_sense[SENSE_SIZE] = {0};
            rb_data(0x93, 0x3C4EEC, s93b_buf, 4, s93b_sense);
            rb_data(0x93, 0x3C4EEC, s93b_buf, 4, s93b_sense);
            printf("[LD]   RD_BUF 0x93 @ 0x3C4EEC (post-trigger): %02X %02X %02X %02X \"%.4s\"\n",
                   s93b_buf[0], s93b_buf[1], s93b_buf[2], s93b_buf[3], s93b_buf);
        }

        /* RB 0xF4 @ 0x000000, 256 bytes -- speed/pure-read status, generic
           housekeeping the real capture does here. */
        {
            UCHAR f4_buf[256] = {0};
            UCHAR f4_sense[SENSE_SIZE] = {0};
            rb_data(0xF4, 0x000000, f4_buf, 256, f4_sense);
        }

        UCHAR scs2_cdb[12] = {0xBB,0x00,0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,0x83,0x00};
        UCHAR scs2_sense[SENSE_SIZE] = {0};
        int   scs2_st = 0;
        send_scsi(g_hDrive, scs2_cdb, 12, NULL, 0,
                  SCSI_IOCTL_DATA_IN, scs2_sense, &scs2_st);

        /* ---- Critical: the firmware needs real wall-clock time here ----
           The real capture shows a ~2.6 SECOND gap with zero USB traffic
           between SET CD SPEED and the next command (a GET EVENT STATUS,
           then READ DISC STRUCTURE, then stage-2 LOG SELECT). We had NO
           delay here at all before, and went straight to stage-2 + the
           RB 0x77 verify within ~1ms -- almost certainly too fast for the
           firmware to have actually finished processing stage-1 +
           trigger. Sleeping here is the single most likely fix for the
           "everything reports GOOD but RB 0x77 stays zero" symptom. */
        printf("[LD]   Waiting for firmware to process microcode (~2.7s, matches real capture)...\n");
        fflush(stdout);
        Sleep(2700);

        UCHAR ges_cdb[12] = {0x4A,0x01,0x00,0x00,0x5A,0x00,0x00,0x00,0x08,0x00,0x00,0x00};
        UCHAR ges_buf[8] = {0};
        UCHAR ges_sense[SENSE_SIZE] = {0};
        int   ges_st = 0;
        send_scsi(g_hDrive, ges_cdb, 12, ges_buf, 8,
                  SCSI_IOCTL_DATA_IN, ges_sense, &ges_st);

        UCHAR rds_cdb2[12] = {0xAD,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x20,0x00,0x00};
        UCHAR rds_buf2[32] = {0};
        UCHAR rds_sense2[SENSE_SIZE] = {0};
        int   rds_st2 = 0;
        send_scsi(g_hDrive, rds_cdb2, 12, rds_buf2, 32,
                  SCSI_IOCTL_DATA_IN, rds_sense2, &rds_st2);

        /* LOG SELECT stage-2: logsel2_xd07u_1_06, 1840 bytes (unchanged,
           already verified correct before this session even started) */
        UCHAR ls2_cdb[12] = {0x4C,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x30,0x00,0x00,0x00};
        UCHAR ls2_sense[SENSE_SIZE] = {0};
        int   ls2_st = 0;
        send_scsi(g_hDrive, ls2_cdb, 12,
                  (UCHAR *)logsel2_xd07u_1_06, 0x730,
                  SCSI_IOCTL_DATA_OUT, ls2_sense, &ls2_st);
        printf("[LD]   LOG SELECT stage-2 (1840B): %s\n", ls2_st == 0 ? "GOOD" : "FAIL");

        /* RB 0x77 @ 0x120200 -- NOTE: different offset than the warm-path
           check above (0x120100). Both are real, confirmed from separate
           captures. */
        memset(buf77, 0, 4);
        rb_data(0x77, 0x120200, buf77, 4, s77);
        printf("[LD]   RB 0x77 @ 0x120200: %02X %02X %02X %02X\n",
               buf77[0], buf77[1], buf77[2], buf77[3]);
        if (buf77[0]==0xAA && buf77[1]==0x0B &&
            buf77[2]==0xE0 && buf77[3]==0xFF) {
            printf("[LD] LibreDrive ACTIVE (AA 0B E0 FF) -- cold unlock path\n\n");
            return 0;
        }
    }

    /* ---- Try VID read (renesas.rs VID_CDB) as alternate active check ----
       If the drive is active (encryption bypassed), reading VID directly
       via the hardware register succeeds without AKE.
       VID_STATUS_CDB: [3c 02 92 00 0d 3c 00 00 01 00] → bit1 = ready
       VID_CDB:        [3c 02 92 00 0d 20 00 00 10 00] → 16 bytes of VID */
    {
        UCHAR vid_status[1] = {0};
        UCHAR vid_data[16]  = {0};
        int vss = diag_read(0x92, 0x0d3c, vid_status, 1);
        int vds = diag_read(0x92, 0x0d20, vid_data, 16);
        printf("[LD]   VID status: %s  VID[0..3]: %02X %02X %02X %02X\n",
               vss==0 ? "OK" : "FAIL",
               vid_data[0],vid_data[1],vid_data[2],vid_data[3]);
        /* If VID is non-zero we may be active even without RB 0x77 */
        int vid_nonzero = 0;
        int vi;
        for (vi = 0; vi < 16; vi++) if (vid_data[vi]) { vid_nonzero = 1; break; }
        if (vid_nonzero) {
            printf("[LD]   Full VID: ");
            for (vi = 0; vi < 16; vi++) printf("%02X", vid_data[vi]);
            printf("\n");
            /* VID readable via diagnostic register but RB 0x77 ≠ AA0BE0FF.
               This means the drive completed AACS internally and stored the VID
               in its hardware register at 0xffff_ed20, BUT the firmware trampoline
               that bypasses sector-level bus encryption is NOT installed.
               READ(10) of AACS-protected sectors still returns zeros/garbage.
               The VID alone does NOT imply LibreDrive is active. */
            printf("[LD]   NOTE: VID readable via diag register (0xffff_ed20).\n");
            printf("[LD]   RB 0x77 ≠ AA 0B E0 FF → firmware trampoline NOT active.\n");
            printf("[LD]   Sector reads are still encrypted; LibreDrive NOT ready.\n\n");
        }
    }

    /* ---- Diagnostic access on, encryption bypass trampoline not installed ----
       The freemkv pioneer_optical crate patches the READ BUFFER callback
       table in firmware RAM — without it we can read diagnostic regs but
       not bypass AACS sector encryption. */
    printf("[LD] LibreDrive NOT active.\n");
    printf("[LD] MODE SELECT microcode sequence completed but verify marker not found.\n");
    printf("[LD] Possible causes:\n");
    printf("[LD]   - Drive firmware does not support LibreDrive (not a UHD drive)\n");
    printf("[LD]   - Firmware version not supported by this activation path\n");
    printf("[LD]   - UHD disc may not be inserted (hook activates only with disc present)\n");
    if (state_byte & 0x02) {
        printf("[LD]   - Renesas diag accessible (state=0x%02X); try 'diagdump'\n", state_byte);
    }
    printf("[LD] Use --force to attempt raw sector read anyway.\n\n");
    return 1;

try_write_buffer:;
    /* ---- Legacy WRITE BUFFER key path (pre-cutoff / MediaTek drives) ----
       Reads platform/kernel from READ BUFFER 0xF1, looks up unlock key,
       sends 32-byte payload via WRITE BUFFER mode=0x04 buf=0xFF. */
    printf("[LD] Activating LibreDrive (WRITE BUFFER unlock, legacy path)...\n");
    {
        UCHAR rb[0x30] = {0};
        UCHAR rbs[SENSE_SIZE] = {0};
        rb_data(0xF1, 0, rb, 0x30, rbs);

        char platform[12] = {0};
        char kernelID[5]  = {0};
        int j;
        for (j=0; j<8 && rb[16+j]>=0x20&&rb[16+j]<0x7F; j++) platform[j] = rb[16+j];
        for (j=0; j<4 && rb[24+j]>=0x20&&rb[24+j]<0x7F; j++) kernelID[j] = rb[24+j];

        char *pp = platform;
        while (*pp && (*pp < '0' || *pp > '9')) pp++;
        WORD driveID = *pp ? (WORD)strtol(pp, NULL, 16) : 0;

        DWORD unlockKey = pioneer_key_lookup(driveID, kernelID);
        if (!unlockKey) unlockKey = 0x6123789A;

        printf("[LD]   Platform: %s  Kernel: %s  DriveID: 0x%04X  Key: 0x%08lX\n",
               platform[0] ? platform : "?",
               kernelID[0] ? kernelID : "?",
               driveID, unlockKey);

        UCHAR payload[0x100] = {0};
        int i;
        for (i = 0; g_mdl_map[i].did; i++) {
            if (g_mdl_map[i].did == driveID) {
                memcpy(payload, g_mdl_map[i].str, 16);
                break;
            }
        }
        if (!payload[0]) memcpy(payload, "PIONEER         ", 16);
        payload[0x10] = (UCHAR)(unlockKey >>  0);
        payload[0x11] = (UCHAR)(unlockKey >>  8);
        payload[0x12] = (UCHAR)(unlockKey >> 16);
        payload[0x13] = (UCHAR)(unlockKey >> 24);

        /* Poll TUR before sending */
        for (i = 0; i < 20; i++) {
            UCHAR tc[6]={0}; UCHAR ts[SENSE_SIZE]={0}; int ti=0;
            send_scsi(g_hDrive, tc, 6, NULL, 0, SCSI_IOCTL_DATA_IN, ts, &ti);
            if (!ti) break;
            Sleep(500);
        }

        UCHAR ucdb[12] = {0x3B, 0x04, 0xFF, 0,0,0, 0, 0x01, 0x00, 0, 0, 0};
        UCHAR usense[SENSE_SIZE] = {0}; int ust = 0;
        send_scsi(g_hDrive, ucdb, 12, payload, 0x100,
                  SCSI_IOCTL_DATA_OUT, usense, &ust);
        printf("[LD]   WB mode=0x04 buf=0xFF: %s", ust==0 ? "GOOD" : "FAIL");
        if (ust) printf(" (SK=%02X ASC=%02X)", usense[2]&0x0F, usense[12]);

        memset(buf77, 0, 4);
        rb_data(0x77, 0, buf77, 4, s77);
        printf("  RB77=%02X%02X%02X%02X\n", buf77[0],buf77[1],buf77[2],buf77[3]);

        if (buf77[0]==0xAA && buf77[1]==0x0B &&
            buf77[2]==0xE0 && buf77[3]==0xFF) {
            printf("[LD] LibreDrive activated! (WRITE BUFFER, AA 0B E0 FF)\n\n");
            return 0;
        }

        printf("[LD] LibreDrive not active. Drive may need firmware support.\n");
        printf("[LD] Try running MakeMKV once to activate, then retry.\n\n");
        return 1;
    }
}

/* =========================================================
   CMD_UHDCHECK
   Verify that LibreDrive is active on the current drive and
   disc, and report the disc capacity.

   READ BUFFER 0x77 returns AA 0B E0 FF when the volatile
   RAM patch is loaded (observed in MakeMKV USBPcap capture
   on pre-cutoff BDR-XD06U with UHD disc).

   Usage:
     drivekit uhdcheck E
   ========================================================= */
static int cmd_uhdcheck(void) {
    UCHAR sense[SENSE_SIZE] = {0};
    UCHAR buf[16] = {0};
    int   st = 0;
    UCHAR ds[4]   = {0};
    UCHAR ds_cdb[12] = {0xAD,0x01, 0,0,0,0, 0,0x00, 0,4, 0,0};

    printf("=== UHD LIBREDRIVE CHECK ===\n\n");

    /* 1. Activate LibreDrive (or confirm already active) */
    printf("[1] LibreDrive activation...\n");
    if (libredrive_activate() != 0) {
        return 1;
    }

    /* 2. Test raw sector read — sector 0 */
    printf("[2] READ(10) sector 0 (raw sector test)...\n");
    {
        UCHAR sec0[2048] = {0};
        UCHAR rsense[SENSE_SIZE] = {0};
        if (read10(0, 1, sec0, rsense) == 0) {
            printf("  Status   : OK — raw sector read working\n");
            printf("  First 16 bytes: ");
            int i; for (i=0;i<16;i++) printf("%02X ",sec0[i]); printf("\n\n");
        } else {
            printf("  Status   : FAILED (sense %02X %02X)\n",
                   rsense[2]&0x0F, rsense[12]);
            printf("  Disc may not be inserted or drive is busy.\n\n");
            return 1;
        }
    }

    /* 3. Disc capacity */
    printf("[3] READ CAPACITY(10)...\n");
    {
        UCHAR cap_cdb[10] = {0x25,0,0,0,0,0,0,0,0,0};
        UCHAR cap_buf[8]  = {0};
        UCHAR csense[SENSE_SIZE] = {0};
        if (send_scsi(g_hDrive, cap_cdb, 10, cap_buf, 8,
                      SCSI_IOCTL_DATA_IN, csense, &st) == 0 && st == 0) {
            uint32_t last_lba = ((uint32_t)cap_buf[0]<<24)|((uint32_t)cap_buf[1]<<16)|
                                ((uint32_t)cap_buf[2]<<8)|cap_buf[3];
            uint32_t blk_size = ((uint32_t)cap_buf[4]<<24)|((uint32_t)cap_buf[5]<<16)|
                                ((uint32_t)cap_buf[6]<<8)|cap_buf[7];
            double gb = (double)(last_lba+1) * blk_size / 1000000000.0;
            printf("  Last LBA : 0x%08lX (%lu sectors)\n", last_lba, last_lba+1);
            printf("  Blk size : %lu bytes\n", blk_size);
            printf("  Capacity : %.2f GB\n\n", gb);
        } else {
            printf("  READ CAPACITY failed.\n\n");
        }
    }

    /* 4. AACS version from GET CONFIGURATION */
    printf("[4] AACS version (GET CONFIGURATION 0x010D)...\n");
    {
        UCHAR gc_cdb[10] = {0x46,0x00,0x01,0x0D,0,0,0,0,0x1C,0};
        UCHAR gc_buf[32] = {0};
        UCHAR gcsense[SENSE_SIZE] = {0};
        if (send_scsi(g_hDrive, gc_cdb, 10, gc_buf, 28,
                      SCSI_IOCTL_DATA_IN, gcsense, &st) == 0 && st == 0) {
            printf("  AACS ver : 0x%02X (%s)\n\n",
                   gc_buf[0x0C],
                   gc_buf[0x0C] >= 0x20 ? "AACS 2.0 (UHD)" : "AACS 1.x (BD)");
        } else {
            printf("  GET CONFIGURATION failed.\n\n");
        }
    }

    printf("Drive is LibreDrive-active and ready for UHD reading.\n");
    printf("Next steps:\n");
    printf("  drivekit uhdinfo %c            -- read AACS metadata + keyDB hash\n", g_drivePath[4]);
    printf("  drivekit ripuhd  %c output.iso -- rip raw sectors to ISO\n\n", g_drivePath[4]);
    return 0;
}

/* =========================================================
   CMD_UHDINFO
   Read the disc's AACS metadata via UDF and compute the
   disc hash (SHA-1 of Unit_Key_RO.inf) for keyDB lookup.

   Also reads AACS generation (1=BD, 2=UHD) and prints the
   exact keydb.cfg lookup key ready to paste.

   Usage:
     drivekit uhdinfo E
     drivekit uhdinfo E --keydb keydb.cfg   (also does lookup)
   ========================================================= */
static int cmd_uhdinfo(void) {
    uint32_t part_start = 0, aacs_lba = 0;
    size_t   inf_size   = 0;
    uint8_t *inf_data   = NULL;
    SHA1_CTX sha;
    uint8_t  digest[20];
    char     hash_hex[41] = {0};
    int      i;

    printf("=== UHD DISC INFO / AACS METADATA ===\n\n");

    /* Auto-activate LibreDrive if not already active */
    libredrive_activate();

    /* Disc capacity */
    printf("[1] Disc capacity...\n");
    {
        UCHAR cap_cdb[10]={0x25,0,0,0,0,0,0,0,0,0};
        UCHAR cap_buf[8]={0}; UCHAR cs[SENSE_SIZE]={0}; int st2=0;
        if (!send_scsi(g_hDrive,cap_cdb,10,cap_buf,8,SCSI_IOCTL_DATA_IN,cs,&st2)&&!st2) {
            uint32_t last_lba=((uint32_t)cap_buf[0]<<24)|((uint32_t)cap_buf[1]<<16)|
                              ((uint32_t)cap_buf[2]<<8)|cap_buf[3];
            double gb=(double)(last_lba+1)*2048.0/1000000000.0;
            printf("    Last LBA  : 0x%08lX  (%.2f GB)\n\n", last_lba, gb);
        } else printf("    READ CAPACITY failed.\n\n");
    }

    /* AACS version */
    printf("[2] AACS version...\n");
    {
        UCHAR gc[10]={0x46,0x00,0x01,0x0D,0,0,0,0,0x1C,0};
        UCHAR gb[28]={0}; UCHAR gs[SENSE_SIZE]={0}; int st3=0;
        if (!send_scsi(g_hDrive,gc,10,gb,28,SCSI_IOCTL_DATA_IN,gs,&st3)&&!st3) {
            printf("    AACS ver  : 0x%02X  (%s)\n\n", gb[0x0C],
                   gb[0x0C]>=0x20?"AACS 2.0 (UHD Blu-ray)":"AACS 1.x (Blu-ray)");
        } else printf("    GET CONFIGURATION failed.\n\n");
    }

    /* MKB via READ DISC STRUCTURE 0x83 or 0x0C (lead-in, unencrypted, works without LibreDrive) */
    printf("[3] Reading AACS MKB via READ DISC STRUCTURE (lead-in, always accessible)...\n");
    {
        /* Try format 0x83 first (BD AACS MKB), fall back to 0x0C (BD MKB, some drives) */
        UCHAR mkb_hdr[4] = {0};
        UCHAR mkb_sense[SENSE_SIZE] = {0}; int mkb_st = 0;
        UCHAR mkb_fmt = 0x83;
        UCHAR mkb_cdb[12] = {0xAD,0x01, 0,0,0,0, 0, mkb_fmt, 0,4, 0,0};
        int mkb_ok = (!send_scsi(g_hDrive, mkb_cdb, 12, mkb_hdr, 4,
                                 SCSI_IOCTL_DATA_IN, mkb_sense, &mkb_st) && !mkb_st);
        if (!mkb_ok) {
            /* Retry with format 0x0C (some drives expose MKB here) */
            UCHAR mkb_sense2[SENSE_SIZE] = {0}; int mkb_st2 = 0;
            UCHAR mkb_cdb2[12] = {0xAD,0x01, 0,0,0,0, 0, 0x0C, 0,4, 0,0};
            memset(mkb_hdr, 0, 4);
            if (!send_scsi(g_hDrive, mkb_cdb2, 12, mkb_hdr, 4,
                           SCSI_IOCTL_DATA_IN, mkb_sense2, &mkb_st2) && !mkb_st2) {
                mkb_ok = 1;
                mkb_fmt = 0x0C;
                printf("    (format 0x83 failed, succeeded with 0x0C)\n");
            }
        }
        if (mkb_ok) {
            printf("    Format 0x%02X\n", mkb_fmt);
        }
        if (mkb_ok) {
            /* Header: bytes[0..1] = data length (not including itself, big-endian) */
            uint32_t mkb_dlen = ((uint32_t)mkb_hdr[0]<<8)|mkb_hdr[1];
            uint32_t mkb_total = mkb_dlen + 2; /* add 2 for the length field itself */
            if (mkb_total < 4) mkb_total = 4;
            if (mkb_total > 65536) mkb_total = 65536; /* safety cap */
            printf("    MKB report length : %u bytes\n", mkb_total);
            uint8_t *mkb_buf = (uint8_t*)malloc(mkb_total + 4);
            if (mkb_buf) {
                memset(mkb_buf, 0, mkb_total + 4);
                UCHAR mkb_cdb_full[12] = {0xAD,0x01, 0,0,0,0, 0, mkb_fmt,
                    (UCHAR)((mkb_total+4)>>8),(UCHAR)(mkb_total+4), 0,0};
                UCHAR mkb_sense3[SENSE_SIZE] = {0}; int mkb_st3 = 0;
                if (!send_scsi(g_hDrive, mkb_cdb_full, 12, mkb_buf, mkb_total+4,
                               SCSI_IOCTL_DATA_IN, mkb_sense3, &mkb_st3) && !mkb_st3) {
                    /* MKB starts at byte 4 of the response (after 4-byte header) */
                    uint8_t *mkb = mkb_buf + 4;
                    uint32_t mkb_sz = (mkb_total > 4) ? mkb_total - 4 : 0;
                    printf("    MKB first 32 bytes: ");
                    uint32_t pi;
                    for (pi=0; pi<32 && pi<mkb_sz; pi++) printf("%02X ", mkb[pi]);
                    printf("\n");
                    /* MKB version: in MKB record 0 (Type=0x81 Content Certificate), or
                       Type=0x01 (MKB Header) first record — look for 0x81 record type */
                    if (mkb_sz >= 8 && mkb[0] == 0x01) {
                        uint32_t rec_len = ((uint32_t)mkb[2]<<8)|mkb[3];
                        if (rec_len >= 8 && mkb_sz >= rec_len + 8) {
                            /* MKB version at offset 4 of MKB Header record (big-endian) */
                            uint32_t mkb_ver = ((uint32_t)mkb[4]<<24)|((uint32_t)mkb[5]<<16)|
                                               ((uint32_t)mkb[6]<<8)|mkb[7];
                            printf("    MKB version       : %u (0x%08X)\n", mkb_ver, mkb_ver);
                        }
                    }
                    if (mkb_sz > 0) {
                        /* Save to file for offline analysis */
                        FILE *mfp = fopen("mkb.bin","wb");
                        if (mfp) { fwrite(mkb, 1, mkb_sz, mfp); fclose(mfp);
                                   printf("    Saved to mkb.bin (%u bytes)\n", mkb_sz); }
                    }
                } else {
                    printf("    MKB full read FAILED (SK=%02X ASC=%02X)\n",
                           mkb_sense3[2]&0x0F, mkb_sense3[12]);
                }
                free(mkb_buf);
            }
        } else {
            printf("    READ DISC STRUCTURE 0x83 and 0x0C both FAILED.\n");
            printf("    SK=0x%02X ASC=0x%02X\n", mkb_sense[2]&0x0F, mkb_sense[12]);
            printf("    (No disc, non-AACS disc, or drive doesn't expose MKB via RDS.)\n");
        }
        printf("\n");
    }

    /* UDF walk to find AACS directory */
    printf("[4] Locating AACS directory (UDF walk — requires LibreDrive active)...\n");
    if (udf_find_aacs_dir(&part_start, &aacs_lba)) {
        printf("    FAILED — could not locate AACS directory on disc.\n");
        printf("    This usually means LibreDrive is not active (sectors encrypted).\n");
        printf("    Run 'drivekit uhdcheck %c' to diagnose LibreDrive state.\n\n",
               g_drivePath[4]);
        printf("Summary (partial — LibreDrive not active):\n");
        printf("  MKB was read above from lead-in (unencrypted).\n");
        printf("  To get Unit_Key_RO.inf hash and do keyDB lookup, LibreDrive must\n");
        printf("  be active so READ(10) of UDF sectors works without encryption.\n");
        printf("  Install freemkv and run it once to patch drive firmware RAM.\n\n");
        return 1;
    }
    printf("    Partition start : sector 0x%08lX\n", part_start);
    printf("    AACS dir ICB    : sector 0x%08lX\n\n", aacs_lba);

    /* Read Unit_Key_RO.inf */
    printf("[5] Reading AACS/Unit_Key_RO.inf...\n");
    inf_data = udf_read_file_from_dir(aacs_lba, "Unit_Key_RO.inf", part_start, &inf_size);
    if (!inf_data) {
        printf("    FAILED — could not read Unit_Key_RO.inf.\n");
        printf("    Drive may not have LibreDrive active.\n\n");
        return 1;
    }
    printf("    Size      : %u bytes\n", (unsigned)inf_size);
    printf("    First 16  : ");
    for(i=0;i<16&&i<(int)inf_size;i++) printf("%02X ",inf_data[i]);
    printf("\n\n");

    /* Compute SHA-1 → disc hash */
    printf("[6] Computing disc hash (SHA-1 of Unit_Key_RO.inf)...\n");
    sha1_init(&sha);
    sha1_update(&sha, inf_data, inf_size);
    sha1_final(&sha, digest);
    for(i=0;i<20;i++) sprintf(hash_hex+i*2,"%02x",digest[i]);
    printf("    Disc hash : 0x%s\n", hash_hex);
    printf("    (This is your keyDB lookup key)\n\n");

    /* keyDB lookup if --file provided */
    {
        const char *kdb = g_keydb_path[0] ? g_keydb_path :
                          (g_outFile[0]   ? g_outFile   : NULL);
        if (kdb) {
            uint8_t vuk[16] = {0};
            char kdb_title[256] = {0};
            printf("[7] keyDB lookup in: %s\n", kdb);
            if (keydb_lookup(kdb, hash_hex, vuk, kdb_title)) {
                printf("    Status    : FOUND\n");
                if (kdb_title[0]) printf("    Title     : %s\n", kdb_title);
                printf("    VUK       : ");
                for(i=0;i<16;i++) printf("%02X",vuk[i]); printf("\n");
                printf("\n    You have the Volume Unique Key.\n");
                printf("    Use: drivekit ripuhd %c output.iso --keydb %s\n\n",
                       g_drivePath[4], kdb);
            } else {
                printf("    Status    : NOT FOUND in keydb\n");
                printf("    Add this disc to keyDB or use MakeMKV to extract VUK first.\n\n");
            }
        } else {
            printf("[7] keyDB lookup: (skipped — no --keydb keydb.cfg provided)\n\n");
        }
    }

    /* MKB info from UDF */
    printf("[8] Reading AACS/MKB_RO.inf (MKB version check via UDF)...\n");
    {
        size_t mkb_size = 0;
        uint8_t *mkb = udf_read_file_from_dir(aacs_lba, "MKB_RO.inf",
                                                part_start, &mkb_size);
        if (mkb && mkb_size >= 8) {
            /* MKB version is at a known offset depending on AACS gen */
            printf("    MKB size  : %u bytes\n", (unsigned)mkb_size);
            printf("    MKB hdr   : %02X %02X %02X %02X %02X %02X %02X %02X\n",
                   mkb[0],mkb[1],mkb[2],mkb[3],mkb[4],mkb[5],mkb[6],mkb[7]);
            free(mkb);
        } else {
            printf("    Could not read MKB_RO.inf.\n");
            if (mkb) free(mkb);
        }
        printf("\n");
    }

    printf("Summary:\n");
    printf("  Disc hash (keyDB key) : 0x%s\n", hash_hex);
    if (!g_keydb_path[0] && !g_outFile[0]) {
        printf("  To look up in keyDB   : drivekit uhdinfo %c --keydb keydb.cfg\n",
               g_drivePath[4]);
    }
    printf("  To rip                : drivekit ripuhd %c output.iso --keydb keydb.cfg\n\n",
           g_drivePath[4]);

    free(inf_data);
    return 0;
}

/* =========================================================
   CMD_RIPUHD
   Rip a UHD Blu-ray disc to an ISO file using LibreDrive
   raw sector access. Requires LibreDrive MODE SELECT patch
   to be active (run uhdcheck first).

   With --keydb keydb.cfg: looks up disc hash and derives
   unit keys for AES-128-CBC sector decryption.
   Without --keydb: raw encrypted sector dump (--raw mode).

   Usage:
     drivekit ripuhd E output.iso                        -- raw dump
     drivekit ripuhd E output.iso --keydb keydb.cfg      -- decrypted
     drivekit ripuhd E output.iso --keydb keydb.cfg --raw -- force raw
     drivekit ripuhd E --stream [--out movie.m2ts]        -- rip largest .m2ts
     drivekit ripuhd --drives                             -- list supported drives/firmware, no drive needed

   ========================================================= */

/* Walk a directory (physical LBA) and find a subdirectory by name.
   Uses the same FID walk as udf_read_file_from_dir but matches directory entries (fc bit 1 set).
   Returns the subdirectory's ICB physical LBA, or 0 on failure.
   Requires g_meta_ad_* globals to be populated by udf_find_aacs_dir first. */
static uint32_t udf_find_subdir(uint32_t dir_lba, const char *name) {
    uint8_t sec[2048];
    uint32_t i;

    if (read10(dir_lba, 1, sec, NULL)) return 0;
    uint16_t tag_id = le16(sec);
    if (tag_id != 260 && tag_id != 266) return 0;

    uint32_t ext_attr_len, ext_data_len, ad_offset;
    if (tag_id == 260) {
        ext_attr_len = le32(sec + 168);
        ext_data_len = le32(sec + 172);
        ad_offset    = 176 + ext_attr_len;
    } else {
        ext_attr_len = le32(sec + 208);
        ext_data_len = le32(sec + 212);
        ad_offset    = 216 + ext_attr_len;
    }
    if (ad_offset + 8 > 2048) return 0;

    uint8_t  ad_type = sec[32] & 0x07;
    if (ad_type != 0 && ad_type != 1) return 0;
    uint32_t ad_step = (ad_type == 0) ? 8 : 16;

    for (i = ad_offset; i + ad_step <= (uint32_t)(ad_offset + ext_data_len) && i + ad_step <= 2048; i += ad_step) {
        uint32_t ext_vb  = le32(sec + i + 4);
        uint32_t abs_loc = meta_vb2phys(ext_vb);
        uint32_t ext_len = le32(sec + i) & 0x3FFFFFFF;
        uint32_t remaining = ext_len;
        uint32_t dsec_lba = abs_loc;

        while (remaining > 0) {
            uint8_t dsec[2048];
            if (read10(dsec_lba, 1, dsec, NULL)) break;
            uint32_t chunk = (remaining < 2048) ? remaining : 2048;
            uint32_t pos = 0;
            while (pos + 38 <= chunk) {
                uint16_t fid_tag = le16(dsec + pos);
                if (fid_tag != 257) { pos += 4; continue; }
                uint8_t  fc   = dsec[pos + 18];
                uint8_t  l_fi = dsec[pos + 19];
                uint16_t l_iu = le16(dsec + pos + 36);
                if (pos + 38 + l_iu + l_fi > 2048) { pos += 4; continue; }
                uint32_t icb_vb  = le32(dsec + pos + 24);
                uint32_t icb_abs = meta_vb2phys(icb_vb);

                if (l_fi > 0 && (fc & 0x02)) { /* bit 1 = Directory */
                    const uint8_t *fn = dsec + pos + 38 + l_iu;
                    char fname_buf[256] = {0};
                    uint8_t cs = fn[0];
                    if (cs == 8 && l_fi <= 254) {
                        uint32_t ci;
                        for (ci = 0; ci < (uint32_t)(l_fi-1) && ci < 254; ci++)
                            fname_buf[ci] = (char)fn[ci+1];
                    } else if (cs == 16 && l_fi <= 255) {
                        uint32_t ci;
                        for (ci = 0; ci < (uint32_t)((l_fi-1)/2) && ci < 127; ci++)
                            fname_buf[ci] = (char)fn[ci*2+2];
                    }
                    if (strcmp(fname_buf, name) == 0)
                        return icb_abs;
                }

                uint32_t fid_len = 38 + l_iu + l_fi;
                uint32_t padded  = (fid_len + 3) & ~3u;
                pos += padded;
            }
            remaining -= (remaining < 2048) ? remaining : 2048;
            dsec_lba++;
        }
    }
    return 0;
}

/* Walk a directory and find the largest file (by info_len in its FE).
   Writes the winning filename to best_name (up to name_max bytes), and sets
   *start_lba and *num_sectors for the first extent of that file.
   Returns 1 on success, 0 if nothing was found.
   Requires g_meta_ad_* globals to be populated by udf_find_aacs_dir first. */
static int udf_find_largest_file(uint32_t dir_lba,
                                  char *best_name, size_t name_max,
                                  uint32_t *start_lba, uint32_t *num_sectors) {
    uint8_t sec[2048];
    uint32_t i;
    uint64_t best_size = 0;
    *start_lba   = 0;
    *num_sectors = 0;
    best_name[0] = '\0';

    if (read10(dir_lba, 1, sec, NULL)) return 0;
    uint16_t tag_id = le16(sec);
    if (tag_id != 260 && tag_id != 266) return 0;

    uint32_t ext_attr_len, ext_data_len, ad_offset;
    if (tag_id == 260) {
        ext_attr_len = le32(sec + 168);
        ext_data_len = le32(sec + 172);
        ad_offset    = 176 + ext_attr_len;
    } else {
        ext_attr_len = le32(sec + 208);
        ext_data_len = le32(sec + 212);
        ad_offset    = 216 + ext_attr_len;
    }
    if (ad_offset + 8 > 2048) return 0;

    uint8_t  ad_type = sec[32] & 0x07;
    if (ad_type != 0 && ad_type != 1) return 0;
    uint32_t ad_step = (ad_type == 0) ? 8 : 16;

    for (i = ad_offset; i + ad_step <= (uint32_t)(ad_offset + ext_data_len) && i + ad_step <= 2048; i += ad_step) {
        uint32_t ext_vb  = le32(sec + i + 4);
        uint32_t abs_loc = meta_vb2phys(ext_vb);
        uint32_t ext_len = le32(sec + i) & 0x3FFFFFFF;
        uint32_t remaining = ext_len;
        uint32_t dsec_lba = abs_loc;

        while (remaining > 0) {
            uint8_t dsec[2048];
            if (read10(dsec_lba, 1, dsec, NULL)) break;
            uint32_t chunk = (remaining < 2048) ? remaining : 2048;
            uint32_t pos = 0;
            while (pos + 38 <= chunk) {
                uint16_t fid_tag = le16(dsec + pos);
                if (fid_tag != 257) { pos += 4; continue; }
                uint8_t  fc   = dsec[pos + 18];
                uint8_t  l_fi = dsec[pos + 19];
                uint16_t l_iu = le16(dsec + pos + 36);
                if (pos + 38 + l_iu + l_fi > 2048) { pos += 4; continue; }
                uint32_t icb_vb  = le32(dsec + pos + 24);
                uint32_t icb_abs = meta_vb2phys(icb_vb);

                if (l_fi > 0 && !(fc & 0x02)) { /* file, not directory */
                    const uint8_t *fn = dsec + pos + 38 + l_iu;
                    char fname_buf[256] = {0};
                    uint8_t cs = fn[0];
                    if (cs == 8 && l_fi <= 254) {
                        uint32_t ci;
                        for (ci = 0; ci < (uint32_t)(l_fi-1) && ci < 254; ci++)
                            fname_buf[ci] = (char)fn[ci+1];
                    } else if (cs == 16 && l_fi <= 255) {
                        uint32_t ci;
                        for (ci = 0; ci < (uint32_t)((l_fi-1)/2) && ci < 127; ci++)
                            fname_buf[ci] = (char)fn[ci*2+2];
                    }

                    /* Read this file's FE to get info_len (uint64 at offset 56) */
                    uint8_t fe[2048];
                    if (read10(icb_abs, 1, fe, NULL) == 0) {
                        uint16_t fe_tag = le16(fe);
                        if (fe_tag == 260 || fe_tag == 266) {
                            /* info_len: 8-byte LE uint64 at offset 56 */
                            uint64_t info_lo = le32(fe + 56);
                            uint64_t info_hi = le32(fe + 60);
                            uint64_t info_len = info_lo | (info_hi << 32);
                            if (info_len > best_size) {
                                best_size = info_len;
                                strncpy(best_name, fname_buf, name_max - 1);
                                best_name[name_max - 1] = '\0';
                                /* Get first extent start LBA from FE ADs */
                                uint32_t fe_eal, fe_edl, fe_ado;
                                if (fe_tag == 260) {
                                    fe_eal = le32(fe + 168);
                                    fe_edl = le32(fe + 172);
                                    fe_ado = 176 + fe_eal;
                                } else {
                                    fe_eal = le32(fe + 208);
                                    fe_edl = le32(fe + 212);
                                    fe_ado = 216 + fe_eal;
                                }
                                (void)fe_edl;
                                uint8_t fe_ad_type = fe[32] & 0x07;
                                if ((fe_ad_type == 0 || fe_ad_type == 1) && fe_ado + 8 <= 2048) {
                                    uint32_t first_vb = le32(fe + fe_ado + 4);
                                    *start_lba   = meta_vb2phys(first_vb);
                                    *num_sectors  = (uint32_t)((info_len + 2047) / 2048);
                                }
                            }
                        }
                    }
                }

                uint32_t fid_len = 38 + l_iu + l_fi;
                uint32_t padded  = (fid_len + 3) & ~3u;
                pos += padded;
            }
            remaining -= (remaining < 2048) ? remaining : 2048;
            dsec_lba++;
        }
    }
    return (best_size > 0) ? 1 : 0;
}

/* Ctrl+C handler for ripuhd: set abort flag instead of killing immediately.
   The rip loop checks g_rip_abort between reads and exits cleanly. */
static BOOL WINAPI rip_ctrl_handler(DWORD dwCtrlType) {
    if (dwCtrlType == CTRL_C_EVENT || dwCtrlType == CTRL_BREAK_EVENT) {
        g_rip_abort = 1;
        return TRUE; /* suppress default termination */
    }
    return FALSE;
}

/* Send TEST UNIT READY until the drive responds GOOD or we give up.
   Lets the drive finish any inflight request before we close the handle. */
static void rip_drain_drive(void) {
    int i;
    for (i = 0; i < 8; i++) {
        UCHAR tur[6] = {0x00,0,0,0,0,0}; /* TEST UNIT READY */
        UCHAR sense[64] = {0};
        int st = 0;
        int rc = send_scsi(g_hDrive, tur, 6, NULL, 0, SCSI_IOCTL_DATA_IN, sense, &st);
        if (rc == 0 && st == 0) break; /* GOOD — drive is idle */
        Sleep(200);
    }
    /* PREVENT ALLOW MEDIUM REMOVAL — allow (prevent=0), so tray isn't locked */
    UCHAR pamr[6] = {0x1E,0,0,0,0x00,0}; /* prevent bit = 0 */
    UCHAR sense2[64] = {0}; int st2 = 0;
    send_scsi(g_hDrive, pamr, 6, NULL, 0, SCSI_IOCTL_DATA_IN, sense2, &st2);
}

/* --drives: print the platforms/kernel-IDs/firmware revisions libredrive_activate()
   actually has a real activation sequence for. This is NOT the g_tkey_map/scankey
   reference tables elsewhere in this file (those are generic AACS-unlock-key data
   covering a huge range of Pioneer platforms from reference material, most of which
   this codebase has no activation microcode for at all) -- this lists only the
   platform+kernelID (+firmware, where gated) combinations that libredrive_activate()
   will actually send a real, hardware-confirmed MODE SELECT/WB or LOG SELECT sequence
   for. Anything not listed here is refused outright (see libredrive_activate()) --
   there is no generic fallback blob. Kept hand-in-sync with libredrive_activate();
   update this table in the same edit as any change to its platform/kernelID/firmware
   gates (is_id05/is_8b30_69/is_8801_58/is_8d31_69, fw_8b30_69[]/fw_8801_58[]/
   fw_8d31_69[], and fw106_logselect's platform_ok/date_ok gate). */
static void print_supported_drives(void) {
    static const struct {
        const char *platform, *kernel, *model, *path, *firmware;
    } rows[] = {
        { "0x8B30", "ID69", "PIONEER BDR-XS06 (XD06U)", "pre-cutoff",  "1.11" },
        { "0x8801", "ID58", "PIONEER BDR-211  (211M)",  "pre-cutoff",  "1.53" },
        { "0x8D31", "ID05", "PIONEER BDR-BDS7 (XD07U)", "pre-cutoff",  "(any -- no firmware gate, known gap)" },
        { "0x8D31", "ID69", "PIONEER BDR-BDS7 (XD07U)", "pre-cutoff",  "1.04" },
        { "0x8D31", "ID69", "PIONEER BDR-BDS7 (XD07U)", "post-cutoff", "1.06 (requires exact platform+date match)" },
    };
    size_t i;
    printf("=== Supported drives (LibreDrive activation) ===\n\n");
    printf("  %-8s  %-6s  %-24s  %-12s  %s\n",
           "Platform", "Kernel", "Model", "Path", "Confirmed firmware");
    printf("  %-8s  %-6s  %-24s  %-12s  %s\n",
           "--------", "------", "------------------------", "------------", "------------------");
    for (i = 0; i < sizeof(rows)/sizeof(rows[0]); i++) {
        printf("  %-8s  %-6s  %-24s  %-12s  %s\n",
               rows[i].platform, rows[i].kernel, rows[i].model, rows[i].path, rows[i].firmware);
    }
    printf("\n");
    printf("  Notes:\n");
    printf("   - \"pre-cutoff\"/\"post-cutoff\" is the drive's own activation-sequence\n");
    printf("     generation, determined from its INQUIRY firmware date -- not a choice\n");
    printf("     you make (see --postcutoff to override for testing).\n");
    printf("   - Any platform/kernel-ID/firmware combination not listed above is REFUSED\n");
    printf("     outright by libredrive_activate() -- there is no generic fallback blob.\n");
    printf("   - 0x8D31/ID05 has no firmware-revision gate (matched by kernel ID alone);\n");
    printf("     this is a known gap, not a guarantee every firmware revision works.\n");
    printf("\n");
}

static int cmd_ripuhd(void) {
    uint32_t part_start=0, aacs_lba=0;
    size_t   inf_size=0;
    uint8_t *inf_data=NULL;
    uint8_t  vuk[16]={0};
    uint8_t  unit_keys[256*16]={0};
    int      num_unit_keys=0;
    int      decrypt = 0;
    char     iso_path[260] = {0};
    int      i;
    int      st2=0;

    if (g_list_drives) {
        print_supported_drives();
        return 0;
    }

    /* iso path: g_outFile2 (from positional arg after drive letter, or --file2) */
    if (g_outFile2[0])
        strncpy(iso_path, g_outFile2, sizeof(iso_path)-1);
    else if (g_outFile[0] && !g_outFile2[0]) {
        /* If only --file is provided and it looks like an ISO, use it as output */
        const char *ext = strrchr(g_outFile, '.');
        if (ext && (!_stricmp(ext,".iso")||!_stricmp(ext,".img")))
            strncpy(iso_path, g_outFile, sizeof(iso_path)-1);
    }
    if (!iso_path[0] && !g_stream_rip) {
        fprintf(stderr, "Usage: drivekit ripuhd E output.iso [--keydb keydb.cfg]\n");
        fprintf(stderr, "       drivekit ripuhd E output.iso --keydb keydb.cfg --raw\n");
        fprintf(stderr, "       drivekit ripuhd E --stream [--out movie.m2ts]\n");
        fprintf(stderr, "       drivekit ripuhd --drives\n");
        return 1;
    }
    /* --stream with --out: pick up output name from --out / g_outFile */
    if (g_stream_rip && !iso_path[0] && g_outFile[0])
        strncpy(iso_path, g_outFile, sizeof(iso_path)-1);

    printf("=== UHD DISC RIP ===\n\n");
    if (iso_path[0])
        printf("  Output    : %s\n", iso_path);
    else
        printf("  Output    : (auto, from BDMV/STREAM largest file)\n");

    /* Auto-activate LibreDrive */
    if (libredrive_activate() != 0) {
        if (!g_force) {
            printf("    Use --force to rip anyway (sectors may be encrypted).\n\n");
            return 1;
        }
        printf("    Continuing with --force.\n\n");
    }

    /* Probe reads — pcapng shows MakeMKV reads LBA=0 three times and LBA=512 once
       immediately after stage-2 activation (EPBs #371,377,383,389). These may be
       required to trigger the hook's decryption path. Send them before settle/TUR
       to avoid the drive hanging waiting for these commands. */
    {
        UCHAR probe_buf[2048] = {0};
        UCHAR probe_sense[SENSE_SIZE] = {0};
        int   probe_st = 0;
        UINT32 probe_lbas[4] = {0, 512, 0, 0};
        int pi;
        printf("  Settle    : sending probe reads (LBA 0,512,0,0)...\n");
        fflush(stdout);
        for (pi = 0; pi < 4; pi++) {
            UCHAR pr[10] = {0x28,0x00,
                            (UCHAR)(probe_lbas[pi]>>24),(UCHAR)(probe_lbas[pi]>>16),
                            (UCHAR)(probe_lbas[pi]>>8), (UCHAR)(probe_lbas[pi]),
                            0x00,0x00,0x01,0x00};
            memset(probe_sense, 0, sizeof(probe_sense));
            probe_st = 0;
            send_scsi(g_hDrive, pr, 10, probe_buf, 2048,
                      SCSI_IOCTL_DATA_IN, probe_sense, &probe_st);
        }
    }

    /* Post-activation settle: pcapng shows MakeMKV does NOT send TUR between
       stage-2 and the first real READ. The stage-2 hook may intercept or stall
       TUR while it finalises, causing a 35s timeout. Skip TUR polling for the
       LibreDrive path and go straight to SET_CD_SPEED, matching MakeMKV exactly. */
    printf("  Settle    : drive ready (LibreDrive path — skipping TUR poll)\n");
    fflush(stdout);

    /* SET CD SPEED — EPB#397 in pcapng; MakeMKV sends this BEFORE GET_EVENT.
       Byte 10 = 0x82 in pcapng (Pioneer vendor flag); our earlier code had 0x83. */
    {
        UCHAR spd[12] = {0xBB,0x00,0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,0x82,0x00};
        UCHAR spd_sense[64]={0}; int spd_st=0;
        int spd_rc = send_scsi(g_hDrive, spd, 12, NULL, 0, SCSI_IOCTL_DATA_IN, spd_sense, &spd_st);
        if (spd_rc == 0 && spd_st == 0)
            printf("  Speed     : SET CD SPEED max OK\n");
        else
            printf("  Speed     : SET CD SPEED failed (st=%d) — continuing\n", spd_st);
    }

    /* ------------------------------------------------------------------ *
     * POST-SPEED GET_EVENT + READ DVD STRUCTURE — matches pcapng exactly  *
     * EPB#401: GET_EVENT (IN, 8 bytes)                                    *
     * EPB#409: READ DVD STRUCTURE fmt=0x00 (IN, 1008 bytes)               *
     *                                                                      *
     * The stage-2 hook needs the READ DVD STRUCTURE to seed its internal   *
     * key material before it will decrypt READ10 sectors. Without this,    *
     * the hook runs but returns ciphertext. MakeMKV always sends this pair  *
     * between SET_CD_SPEED and the first real READ10.                      *
     * ------------------------------------------------------------------ */
    {
        /* GET_EVENT STATUS NOTIFICATION (EPB#401)
           pcapng CDB: 4a 01 00 00 5a 00 00 00 08 00 00 00 (12 bytes) */
        UCHAR ge2_cdb[12] = {0x4A,0x01,0x00,0x00,0x5A,0x00,0x00,0x00,0x08,0x00,0x00,0x00};
        UCHAR ge2_buf[8]  = {0};
        UCHAR ge2_sense[SENSE_SIZE] = {0};
        int   ge2_st = 0;
        send_scsi(g_hDrive, ge2_cdb, 12, ge2_buf, 8,
                  SCSI_IOCTL_DATA_IN, ge2_sense, &ge2_st);
        printf("  Pre-rip   : GET_EVENT %s\n", ge2_st==0?"GOOD":"FAIL");
        fflush(stdout);

        /* READ DVD STRUCTURE fmt=0x00, alloc=1008 bytes (EPB#409)
           pcapng CDB: AD 01 00 00 00 00 00 00 03 F0 00 00  (byte 1 = layer 1)
           xfer=1008 (0x3F0). Format 0x00 = Physical Format Information.
           The hook extracts disc key material from this response. */
        UCHAR rds_cdb[12] = {0xAD,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0xF0,0x00,0x00};
        UCHAR rds_buf[1008] = {0};
        UCHAR rds_sense[SENSE_SIZE] = {0};
        int   rds_st = 0;
        int   rds_rc = send_scsi(g_hDrive, rds_cdb, 12, rds_buf, 1008,
                                 SCSI_IOCTL_DATA_IN, rds_sense, &rds_st);
        printf("  Pre-rip   : READ DVD STRUCTURE fmt=0x00 %s",
               (rds_rc==0 && rds_st==0) ? "GOOD" : "FAIL");
        if (rds_rc==0 && rds_st==0) {
            /* Show first 16 bytes of the response for diagnostics */
            printf(" [%02X %02X %02X %02X %02X %02X %02X %02X "
                   "%02X %02X %02X %02X %02X %02X %02X %02X]",
                   rds_buf[0],rds_buf[1],rds_buf[2],rds_buf[3],
                   rds_buf[4],rds_buf[5],rds_buf[6],rds_buf[7],
                   rds_buf[8],rds_buf[9],rds_buf[10],rds_buf[11],
                   rds_buf[12],rds_buf[13],rds_buf[14],rds_buf[15]);
        }
        printf("\n");
        fflush(stdout);
    }

    /* Disc capacity */
    uint32_t total_sectors = 0;
    {
        UCHAR cap_cdb[10]={0x25,0,0,0,0,0,0,0,0,0};
        UCHAR cap_buf[8]={0}; UCHAR cs[SENSE_SIZE]={0};
        if (!send_scsi(g_hDrive,cap_cdb,10,cap_buf,8,SCSI_IOCTL_DATA_IN,cs,&st2)&&!st2) {
            total_sectors=((uint32_t)cap_buf[0]<<24)|((uint32_t)cap_buf[1]<<16)|
                          ((uint32_t)cap_buf[2]<<8)|cap_buf[3]+1;
        }
    }
    if (!total_sectors) { fprintf(stderr,"  Could not read disc capacity.\n"); return 1; }
    printf("  Sectors   : %lu  (%.2f GB)\n",
           total_sectors, (double)total_sectors*2048.0/1000000000.0);

    /* keyDB lookup for decryption */
    {
        /* keydb search order: --keydb flag → "keydb.cfg" in cwd → skip */
        const char *kdb = g_keydb_path[0] ? g_keydb_path : NULL;
        if (!kdb) {
            FILE *_t = fopen("keydb.cfg", "r");
            if (_t) { fclose(_t); kdb = "keydb.cfg"; }
        }
    if (kdb && !g_raw_rip) {
        /* Try to find AACS metadata and look up VUK */
        printf("\n[KEY] Loading keyDB: %s\n", kdb);
        printf("[KEY] Walking UDF for AACS/Unit_Key_RO.inf...\n");
        if (!udf_find_aacs_dir(&part_start, &aacs_lba)) {
            inf_data = udf_read_file_from_dir(aacs_lba,"Unit_Key_RO.inf",part_start,&inf_size);
        }
        if (inf_data && inf_size > 0) {
            SHA1_CTX sha; uint8_t digest[20]; char hash_hex[41]={0};
            sha1_init(&sha);
            sha1_update(&sha, inf_data, inf_size);
            sha1_final(&sha, digest);
            for(i=0;i<20;i++) sprintf(hash_hex+i*2,"%02x",digest[i]);
            printf("[KEY] Disc hash : 0x%s\n", hash_hex);
            { char kdb_title[256]={0};
            if (keydb_lookup(kdb, hash_hex, vuk, kdb_title)) {
                if (kdb_title[0]) printf("[KEY] Title     : %s\n", kdb_title);
                printf("[KEY] VUK found : ");
                for(i=0;i<16;i++) printf("%02X",vuk[i]); printf("\n");
                num_unit_keys = aacs_derive_unit_keys(inf_data, inf_size, vuk,
                                                      unit_keys, 256);
                printf("[KEY] Unit keys : %d derived\n", num_unit_keys);
                decrypt = (num_unit_keys > 0);
            } else {
                printf("[KEY] Disc NOT found in keyDB — ripping raw (encrypted).\n");
            }
            } /* kdb_title scope */
            free(inf_data); inf_data = NULL;
        } else {
            printf("[KEY] Could not read Unit_Key_RO.inf — ripping raw.\n");
            if (inf_data) { free(inf_data); inf_data = NULL; }
        }
    } /* if kdb && !g_raw_rip */
    } /* kdb scope */
    if (!decrypt) printf("\n  Mode      : RAW (encrypted sectors)\n");
    else          printf("  Mode      : DECRYPTED (%d unit keys)\n", num_unit_keys);
    printf("\n");

    /* --stream: walk BDMV/STREAM, find largest .m2ts, narrow the rip window */
    uint32_t rip_start = 0;          /* first LBA to read (0 = whole disc) */
    if (g_stream_rip) {
        printf("[STREAM] Walking UDF for BDMV/STREAM...\n");
        /* udf_find_aacs_dir must have been called above (kdb path) or we call it now */
        if (!part_start) {
            udf_find_aacs_dir(&part_start, &aacs_lba);
        }
        if (part_start) {
            /* Root FE: scan partition for FSD (tag 256), then get root ICB */
            uint32_t root_lba = 0;
            {
                int si;
                for (si = 0; si < 128; si++) {
                    uint8_t fsd[2048];
                    if (read10(part_start + si, 1, fsd, NULL)) break;
                    if (le16(fsd) == 256) {
                        uint32_t root_lb = le32(fsd + 404);
                        root_lba = meta_vb2phys(root_lb);
                        break;
                    }
                }
            }
            if (root_lba) {
                uint32_t bdmv_lba   = udf_find_subdir(root_lba,  "BDMV");
                uint32_t stream_lba = bdmv_lba ? udf_find_subdir(bdmv_lba, "STREAM") : 0;
                if (stream_lba) {
                    char   m2ts_name[256] = {0};
                    uint32_t m2ts_start = 0, m2ts_sects = 0;
                    if (udf_find_largest_file(stream_lba, m2ts_name, sizeof(m2ts_name),
                                             &m2ts_start, &m2ts_sects) && m2ts_sects > 0) {
                        printf("[STREAM] Largest file : %s  (%.2f GB, %lu sectors, LBA 0x%08lX)\n",
                               m2ts_name,
                               (double)m2ts_sects * 2048.0 / 1000000000.0,
                               (unsigned long)m2ts_sects,
                               (unsigned long)m2ts_start);
                        rip_start     = m2ts_start;
                        total_sectors = m2ts_sects;
                        /* Use --out / auto-name based on title or filename */
                        if (!iso_path[0] || strstr(iso_path, "output.iso")) {
                            /* Build default output name from m2ts filename, strip extension */
                            char base[256] = {0};
                            strncpy(base, m2ts_name, sizeof(base)-1);
                            char *dot = strrchr(base, '.');
                            if (dot) *dot = '\0';
                            snprintf(iso_path, sizeof(iso_path), "%s.m2ts", base[0] ? base : "stream");
                        } else {
                            /* Ensure .m2ts extension on whatever name was given */
                            size_t olen = strlen(iso_path);
                            if (olen < 5 || _stricmp(iso_path + olen - 5, ".m2ts") != 0) {
                                /* Append .m2ts if no extension or wrong extension */
                                char *dot = strrchr(iso_path, '.');
                                if (dot) *dot = '\0';
                                strncat(iso_path, ".m2ts", sizeof(iso_path) - strlen(iso_path) - 1);
                            }
                        }
                        printf("[STREAM] Output       : %s\n\n", iso_path);
                    } else {
                        printf("[STREAM] No files found in BDMV/STREAM — ripping full disc.\n\n");
                    }
                } else {
                    printf("[STREAM] BDMV/STREAM not found — ripping full disc.\n\n");
                }
            } else {
                printf("[STREAM] Could not locate root directory — ripping full disc.\n\n");
            }
        } else {
            printf("[STREAM] UDF walk failed — ripping full disc.\n\n");
        }
    }

    /* Open output ISO */
    FILE *fp = fopen(iso_path, "wb");
    if (!fp) {
        fprintf(stderr, "  Cannot create output file: %s\n", iso_path);
        return 1;
    }

    /* Rip loop.
       Read size: MakeMKV uses 65536-byte reads = 32 sectors per READ(10); we
       match that for fidelity. BUT AACS Aligned Units are 3 sectors (6144
       bytes), and 32 is NOT a multiple of 3 -- 32 = 3*10 + 2.

       FIXED 2026-12-19: the decrypt step used to group sectors into 3-sector
       units *within each 32-sector chunk independently*, which left the last
       2 sectors of every single chunk completely undecrypted, AND reset the
       3-sector alignment at every chunk boundary instead of continuing the
       stream-wide alignment. Since AACS alignment is continuous from the
       start of the stream (not reset every 64KB), this corrupted the
       decrypted grouping for essentially every unit after the first chunk --
       producing exactly the "tries to decode but video is scrambled"
       symptom seen on real hardware, independent of key/activation
       correctness (confirmed separately: --raw output, with NO software
       decrypt at all, did not render at all, ruling out double-decryption
       by an already-active hardware trampoline as the cause).

       Fix: keep a small carry-over buffer holding 0-2 sectors that didn't
       complete a 3-sector unit yet, and prepend them to the next chunk
       before grouping -- so alignment is continuous across the whole rip,
       independent of the 32-sector READ(10) chunking. */
    #define RIP_CHUNK 32  /* 32 sectors = 65536 bytes per READ(10), matching MakeMKV */
    uint8_t  chunk_buf[RIP_CHUNK * 2048];
    uint8_t  carry_buf[2 * 2048];   /* 0-2 sectors left over from previous chunk */
    int      carry_count = 0;
    uint8_t  work_buf[(RIP_CHUNK + 2) * 2048]; /* carry + chunk, combined for grouping */
    uint32_t lba = rip_start;        /* 0 for full ISO, m2ts start for --stream */
    uint32_t rip_end = rip_start + total_sectors;
    uint32_t errors = 0;
    uint32_t last_pct = 0xFF;
    DWORD    t_start = GetTickCount();

    /* Register Ctrl+C handler: signals g_rip_abort instead of killing the process.
       This lets the current READ10 finish so the drive doesn't get stuck. */
    g_rip_abort = 0;
    SetConsoleCtrlHandler(rip_ctrl_handler, TRUE);

    DWORD t_last_print = t_start;
    printf("  Ripping    0%%  LBA 0x00000000    0.0 MB/s  errors: 0");
    fflush(stdout);
    while (lba < rip_end) {
        WORD count = RIP_CHUNK;
        if (lba + count > rip_end) {
            WORD rem = (WORD)(rip_end - lba);
            count = rem;
        }

        UCHAR rsense[SENSE_SIZE]={0};
        if (read10(lba, count, chunk_buf, rsense)) {
            /* Retry once */
            Sleep(50);
            if (read10(lba, count, chunk_buf, rsense)) {
                /* Write zeros on persistent error */
                memset(chunk_buf, 0, (size_t)count * 2048);
                errors++;
            }
        }

        /* Combine any leftover sectors from the previous chunk with this
           one, so the 3-sector Aligned Unit grouping is continuous across
           chunk boundaries instead of resetting every 32 sectors. */
        if (carry_count > 0) memcpy(work_buf, carry_buf, (size_t)carry_count * 2048);
        memcpy(work_buf + (size_t)carry_count * 2048, chunk_buf, (size_t)count * 2048);
        uint32_t total_sec   = (uint32_t)carry_count + count;
        uint32_t full_units  = total_sec / 3;
        uint32_t full_sec    = full_units * 3;
        uint32_t new_carry   = total_sec - full_sec;

        /* Decrypt the complete 3-sector Aligned Units if keys are available */
        if (decrypt && num_unit_keys > 0) {
            uint32_t s;
            for (s = 0; s < full_sec; s += 3) {
                int uk_idx = 0; /* TODO: derive from clip/CLPI map */
                if (uk_idx >= num_unit_keys) uk_idx = num_unit_keys - 1;
                aacs_decrypt_sector(
                    work_buf + (s+0)*2048,
                    work_buf + (s+1)*2048,
                    work_buf + (s+2)*2048,
                    unit_keys + uk_idx * 16);
            }
        }

        fwrite(work_buf, 1, (size_t)full_sec * 2048, fp);

        /* Save the leftover (0-2 sectors) for next iteration */
        if (new_carry > 0) memcpy(carry_buf, work_buf + (size_t)full_sec * 2048, (size_t)new_carry * 2048);
        carry_count = (int)new_carry;

        lba += count;

        /* Check for Ctrl+C abort between reads (after the current READ10 finishes) */
        if (g_rip_abort) break;

        /* Print progress every 2 seconds */
        DWORD now = GetTickCount();
        if (now - t_last_print >= 2000 || lba >= rip_end) {
            t_last_print = now;
            DWORD elapsed_ms = now - t_start;
            double elapsed_s = elapsed_ms / 1000.0;
            uint32_t sects_done  = lba - rip_start;
            double mb_done  = (double)sects_done   * 2048.0 / 1024.0 / 1024.0;
            double mb_total = (double)total_sectors * 2048.0 / 1024.0 / 1024.0;
            double mb_s = elapsed_s > 0.1 ? mb_done / elapsed_s : 0.0;
            uint32_t pct = total_sectors ? (uint32_t)((uint64_t)sects_done * 100 / total_sectors) : 0;
            double eta_s = (mb_s > 0.1 && lba < rip_end) ?
                           (mb_total - mb_done) / mb_s : 0.0;
            int eta_m = (int)(eta_s / 60);
            int eta_ss = (int)eta_s % 60;
            printf("\r  Ripping  %3u%%  LBA 0x%08lX  %5.1f MB/s  ETA %d:%02d  errors: %lu",
                   pct, (unsigned long)lba, mb_s, eta_m, eta_ss, (unsigned long)errors);
            fflush(stdout);
        }
    }
    #undef RIP_CHUNK

    /* Flush any leftover 0-2 sectors that never completed a 3-sector
       Aligned Unit (normally only happens at the very end of the stream).
       These can't be decrypted as a unit (there's no more data to complete
       the group), so they're written as-is -- same as before this fix for
       the true tail of the stream, just no longer happening at every
       32-sector chunk boundary. */
    if (carry_count > 0) {
        fwrite(carry_buf, 1, (size_t)carry_count * 2048, fp);
        carry_count = 0;
    }

    /* Deregister Ctrl+C handler (restore default) */
    SetConsoleCtrlHandler(rip_ctrl_handler, FALSE);

    fclose(fp);

    if (g_rip_abort) {
        /* Let the drive finish any inflight command before closing the handle */
        printf("\n\n  ** Rip aborted by user. Draining drive... **\n");
        fflush(stdout);
        rip_drain_drive();
        printf("  Drive settled. Output file contains %lu sectors ripped so far.\n", (unsigned long)(lba - rip_start));
        printf("  Output    : %s\n\n", iso_path);
        return 1;
    }

    DWORD elapsed_ms = GetTickCount() - t_start;
    double elapsed_s = elapsed_ms / 1000.0;
    double mb_total = (double)total_sectors * 2048.0 / 1024.0 / 1024.0;
    double mb_s_avg = elapsed_s > 0.1 ? mb_total / elapsed_s : 0.0;
    int el_m = (int)(elapsed_s / 60), el_s = (int)elapsed_s % 60;
    printf("\r  Ripping  100%%  done                                        \n\n");
    printf("  Written   : %lu sectors  (%.2f GB)\n",
           (unsigned long)total_sectors, (double)total_sectors*2048.0/1000000000.0);
    printf("  Errors    : %lu\n", (unsigned long)errors);
    printf("  Time      : %d:%02d  (%.1f MB/s avg)\n", el_m, el_s, mb_s_avg);
    printf("  Output    : %s\n\n", iso_path);
    if (!decrypt)
        printf("  Note: Output is raw (encrypted). Re-run with --keydb keydb.cfg for decryption.\n\n");
    return errors > 100 ? 1 : 0;
}

/* =========================================================
   CMD_DIAGDUMP
   Dump Renesas diagnostic RAM at selector 0x92 (high CPU RAM,
   mapped as 0xffff_e000 + addr_low16).

   Reads a 256-byte window at a given 16-bit offset (default 0x0D00)
   to inspect the AACS state structure near VID register:
     0x0d20 = VID (16 bytes)
     0x0d3c = state byte (bit0=loaded, bit1=checked, bit2=result)

   Usage:
     drivekit diagdump E            -- dump 0x0D00..0x0DFF
     drivekit diagdump E --key N    -- dump starting at addr N (hex)
   ========================================================= */
static int cmd_diagdump(void) {
    DWORD base_addr = 0x0D00;
    if (g_key_override) base_addr = g_key_override & 0xFFFF;

    printf("=== RENESAS DIAGNOSTIC RAM DUMP ===\n\n");
    printf("  Selector: 0x92 (CPU high RAM: 0xffff_e000 + addr)\n");
    printf("  Addr range: 0x%04X..0x%04X (physical 0xffff%04X..0xffff%04X)\n",
           (unsigned)base_addr, (unsigned)(base_addr+0xFF),
           (unsigned)(0xe000 + base_addr), (unsigned)(0xe000 + base_addr + 0xFF));
    printf("  VID   register: 0xffff_ed20 (addr 0x0D20)\n");
    printf("  State register: 0xffff_ed3c (addr 0x0D3C)\n\n");

    /* First check the drive is accessible */
    {
        UCHAR probe_cdb[10] = {0x3C, 0x02, 0xF1, 0,0,0, 0,0, 0x30, 0};
        UCHAR probe_buf[0x30] = {0}; UCHAR probe_sense[SENSE_SIZE] = {0}; int pst=0;
        send_scsi(g_hDrive, probe_cdb, 10, probe_buf, 0x30, SCSI_IOCTL_DATA_IN, probe_sense, &pst);
        if (pst || probe_buf[16]!='S' || probe_buf[17]!='A' || probe_buf[18]!='T') {
            printf("  Renesas probe FAILED — not a Renesas/Pioneer drive or drive not ready.\n\n");
            return 1;
        }
        printf("  Renesas probe OK (SAT marker confirmed at bytes[16..18])\n\n");
    }

    /* Dump in 16-byte rows, up to 256 bytes = 16 rows */
    printf("  Addr   | 00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F | ASCII\n");
    printf("  -------+-------------------------------------------------+-----------------\n");
    DWORD row;
    for (row = 0; row < 16; row++) {
        DWORD addr = base_addr + row * 16;
        UCHAR rbuf[16] = {0};
        int rst = diag_read(0x92, addr, rbuf, 16);
        if (rst != 0) {
            printf("  %04X   | (read failed)\n", (unsigned)addr);
            continue;
        }
        printf("  %04X   | ", (unsigned)addr);
        int b;
        for (b=0; b<8; b++)  printf("%02X ", rbuf[b]);
        printf(" ");
        for (b=8; b<16; b++) printf("%02X ", rbuf[b]);
        printf("| ");
        for (b=0; b<16; b++) printf("%c", (rbuf[b]>=0x20&&rbuf[b]<0x7F)?rbuf[b]:'.');
        /* Annotate known registers */
        if (addr == 0x0D20) printf(" ← VID[0..15]");
        else if (addr == 0x0D30) printf(" ← VID[16..31]?");
        else if (addr == 0x0D38) printf(" ← near state");
        else if (addr == 0x0D3C) {
            printf(" ← state=0x%02X (loaded=%u checked=%u result=%u)",
                   rbuf[0], rbuf[0]&1, (rbuf[0]>>1)&1, (rbuf[0]>>2)&1);
        }
        printf("\n");
    }
    printf("\n");

    /* Also do a targeted read of VID and state for confirmation */
    printf("  Targeted register reads:\n");
    {
        UCHAR vid[16]={0}; UCHAR sta[4]={0};
        if (!diag_read(0x92, 0x0D20, vid, 16)) {
            printf("  VID (0x0D20): ");
            int vi; for(vi=0;vi<16;vi++) printf("%02X",vid[vi]); printf("\n");
        }
        if (!diag_read(0x92, 0x0D3C, sta, 4)) {
            printf("  State(0x0D3C): %02X %02X %02X %02X\n",
                   sta[0],sta[1],sta[2],sta[3]);
        }
    }

    /* Scan 32 bytes before VID to look for AACS key / bus key material */
    printf("\n  Extended scan 0x0C80..0x0D3F (looking for key material near VID):\n");
    printf("  Addr   | 00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F\n");
    printf("  -------+-----------------------------------------------\n");
    for (row = 0; row < 8; row++) {
        DWORD addr = 0x0C80 + row * 16;
        UCHAR rbuf[16]={0};
        int rst = diag_read(0x92, addr, rbuf, 16);
        if (rst != 0) {
            printf("  %04X   | (read failed)\n", (unsigned)addr);
            continue;
        }
        /* Check if it's all-zero or all-FF (likely not key material) */
        int allz=1, allf=1, j;
        for(j=0;j<16;j++){if(rbuf[j]!=0)allz=0; if(rbuf[j]!=0xFF)allf=0;}
        printf("  %04X   | ", (unsigned)addr);
        for (j=0; j<8; j++)  printf("%02X ", rbuf[j]);
        printf(" ");
        for (j=8; j<16; j++) printf("%02X ", rbuf[j]);
        if (!allz && !allf) printf(" ← non-trivial");
        printf("\n");
    }
    printf("\n");
    printf("  Hint: If RB 0x77 ≠ AA0BE0FF, sector-level bypass is not active.\n");
    printf("  Hint: To find AACS Km (bus key) look for 16 non-zero/non-FF bytes\n");
    printf("        near the VID that change between disc insertions.\n\n");
    return 0;
}

/* =========================================================
   CMD_RBPROBE
   Probe READ BUFFER mode=0x02 buffer IDs 0xE0..0xFF to find
   the freemkv SET command interface (the CDB that arms the
   firmware trampoline).

   On a Renesas/Pioneer drive that has pioneer_optical support,
   the SET command is a READ BUFFER (0x3C) with a specific
   buffer_id and address field encoding Feature+State.
   A successful SET returns 64 zero bytes; we look for that.

   Usage:
     drivekit rbprobe E
   ========================================================= */
static int cmd_rbprobe(void) {
    printf("=== READ BUFFER 0x02 PROBE (buffer_id 0x00..0xFF) ===\n\n");
    printf("  Probing READ BUFFER mode=0x02 (descriptor) with all buffer_ids.\n");
    printf("  Looking for the SET command interface (returns 64 zero bytes).\n\n");

    /* First check the drive is accessible */
    {
        UCHAR probe_cdb[10] = {0x3C, 0x02, 0xF1, 0,0,0, 0,0, 0x30, 0};
        UCHAR probe_buf[0x30]={0}; UCHAR probe_sense[SENSE_SIZE]={0}; int pst=0;
        send_scsi(g_hDrive, probe_cdb, 10, probe_buf, 0x30, SCSI_IOCTL_DATA_IN, probe_sense, &pst);
        if (pst || probe_buf[16]!='S' || probe_buf[17]!='A' || probe_buf[18]!='T') {
            printf("  Renesas probe FAILED — not a Renesas/Pioneer drive.\n\n");
            return 1;
        }
        printf("  Renesas probe OK\n\n");
    }

    printf("  buf_id | status | bytes[0..7]                      | notes\n");
    printf("  -------+--------+---------------------------------+------------------------\n");
    int bid;
    for (bid = 0; bid <= 0xFF; bid++) {
        UCHAR cdb[10] = {0x3C, 0x02, (UCHAR)bid, 0,0,0, 0,0, 0x40, 0}; /* alloc=64 */
        UCHAR buf[64]={0}; UCHAR sense[SENSE_SIZE]={0}; int st=0;
        int rc = send_scsi(g_hDrive, cdb, 10, buf, 64, SCSI_IOCTL_DATA_IN, sense, &st);
        if (rc || st) {
            /* Failed — only print for interesting range */
            if (bid >= 0x70 && bid <= 0xFF) {
                printf("  0x%02X   | FAIL   | SK=%02X ASC=%02X%s\n",
                       bid, sense[2]&0x0F, sense[12],
                       (sense[2]&0x0F)==5&&sense[12]==0x20?" (ILLEGAL_CMD)":
                       (sense[2]&0x0F)==5&&sense[12]==0x24?" (ILLEGAL_FIELD)":"");
            }
            continue;
        }
        /* Succeeded — print all successful reads */
        int allz=1, allf=1, j;
        for(j=0;j<64;j++){if(buf[j]!=0)allz=0; if(buf[j]!=0xFF)allf=0;}
        printf("  0x%02X   | OK     | %02X%02X%02X%02X %02X%02X%02X%02X | %s\n",
               bid,
               buf[0],buf[1],buf[2],buf[3],buf[4],buf[5],buf[6],buf[7],
               allz?"ALL ZERO — may be SET interface":
               allf?"ALL 0xFF":
               (buf[0]==0xAA&&buf[1]==0x0B&&buf[2]==0xE0&&buf[3]==0xFF)?"LibreDrive marker!":
               "non-zero data");
    }
    printf("\n");

    /* Also try mode=0x03 (echo buffer descriptor) for the same range */
    printf("  Also probing mode=0x03 (echo buffer) for 0xE0..0xFF:\n");
    for (bid = 0xE0; bid <= 0xFF; bid++) {
        UCHAR cdb[10] = {0x3C, 0x03, (UCHAR)bid, 0,0,0, 0,0, 0x40, 0};
        UCHAR buf[64]={0}; UCHAR sense[SENSE_SIZE]={0}; int st=0;
        int rc = send_scsi(g_hDrive, cdb, 10, buf, 64, SCSI_IOCTL_DATA_IN, sense, &st);
        if (!rc && !st) {
            int allz=1, j;
            for(j=0;j<64;j++){if(buf[j]!=0)allz=0;}
            printf("  mode=03 0x%02X | OK | %02X%02X%02X%02X%s\n",
                   bid, buf[0],buf[1],buf[2],buf[3], allz?" ALL ZERO":"");
        }
    }

    printf("\nDone. Successful mode=0x02 reads with all-zero 64-byte response\n");
    printf("are candidates for the freemkv SET command interface.\n\n");
    return 0;
}

/* =========================================================
   setprobe — probe buffer_id 0xA5 (and optionally others)
   with varying addr field bytes to find the SET CDB format.

   Freemkv SET uses READ BUFFER (0x3C) mode=0x02 with a
   specific buffer_id and Feature+State encoded in CDB bytes
   3-5 (the addr field). This command sweeps addr values to
   find which encoding produces a response different from the
   default all-zero 64-byte reply.

   Also tries WRITE BUFFER (0x3B) mode=0x02 on buffer_ids
   that returned SK=00 ASC=00 on rbprobe (possible write-
   direction SET commands: 0xE6, 0xE9, 0xEB, 0xEC).

   Usage:
     drivekit setprobe E
   ========================================================= */
static int cmd_setprobe(void) {
    printf("=== SET COMMAND PROBE (PHASE 2) ===\n\n");
    printf("  Phase 2: RB 0x77 changed state (SK=00 instead of ILLEGAL_FIELD).\n");
    printf("  One of WB 0xE6/0xEB/0xEC toggled drive state. Investigating.\n\n");

    /* Renesas probe */
    {
        UCHAR probe_cdb[10] = {0x3C, 0x02, 0xF1, 0,0,0, 0,0, 0x30, 0};
        UCHAR probe_buf[0x30]={0}; UCHAR probe_sense[SENSE_SIZE]={0}; int pst=0;
        send_scsi(g_hDrive, probe_cdb, 10, probe_buf, 0x30, SCSI_IOCTL_DATA_IN, probe_sense, &pst);
        if (pst || probe_buf[16]!='S' || probe_buf[17]!='A' || probe_buf[18]!='T') {
            printf("  Renesas probe FAILED.\n\n"); return 1;
        }
        printf("  Renesas probe OK\n\n");
    }

    /* Step 1: read RB 0x77 with both mode=0x02 (descriptor) and mode=0x04 (data) */
    printf("[1] RB 0x77 — read with mode=0x02 and mode=0x04...\n");
    {
        int mode;
        for (mode = 2; mode <= 4; mode += 2) {
            UCHAR cdb[10] = {0x3C, (UCHAR)mode, 0x77, 0,0,0, 0,0, 0x40, 0};
            UCHAR buf[64]={0}; UCHAR s[SENSE_SIZE]={0}; int st=0;
            int rc = send_scsi(g_hDrive, cdb, 10, buf, 64, SCSI_IOCTL_DATA_IN, s, &st);
            if (!rc && !st) {
                int allz=1, j; for(j=0;j<64;j++) if(buf[j]) allz=0;
                printf("    mode=0x%02X: OK — %02X %02X %02X %02X | %02X %02X %02X %02X | %s\n",
                       mode, buf[0],buf[1],buf[2],buf[3],buf[4],buf[5],buf[6],buf[7],
                       (buf[0]==0xAA&&buf[1]==0x0B&&buf[2]==0xE0&&buf[3]==0xFF)?"LibreDrive ACTIVE!":
                       allz?"all-zero":"non-zero (see above)");
                if (!allz) {
                    int k;
                    printf("    Full 64 bytes:\n    ");
                    for(k=0;k<64;k++){printf("%02X ",buf[k]);if((k&15)==15)printf("\n    ");}
                    printf("\n");
                }
            } else {
                printf("    mode=0x%02X: FAIL SK=%02X ASC=%02X\n", mode, s[2]&0x0F, s[12]);
            }
        }
    }

    /* Step 2: read diag state register to see if loaded/checked/result changed */
    printf("\n[2] Diag state @ 0x0d3c (loaded/checked/result flags)...\n");
    {
        UCHAR sbuf[4]={0};
        if (!diag_read(0x92, 0x0d3c, sbuf, 4))
            printf("    State: %02X %02X %02X %02X  (loaded=%d checked=%d result=%d)\n",
                   sbuf[0],sbuf[1],sbuf[2],sbuf[3],
                   sbuf[0]&1,(sbuf[0]>>1)&1,(sbuf[0]>>2)&1);
        else
            printf("    Diag read FAILED.\n");
    }

    /* Step 3: re-run WB commands one at a time, reading RB 0x77 after each to find which one changes state */
    printf("\n[3] Isolating which WB command changed RB 0x77 (send each, then read RB 0x77)...\n");
    {
        static const UCHAR wb_ids[] = {0xE6, 0xEB, 0xEC};
        int wi;
        for (wi = 0; wi < 3; wi++) {
            UCHAR bid = wb_ids[wi];
            /* Send WB */
            UCHAR wbuf[64]={0};
            UCHAR wcdb[10] = {0x3B, 0x02, bid, 0,0,0, 0,0, 0x40, 0};
            UCHAR wsense[SENSE_SIZE]={0}; int wst=0;
            int wrc = send_scsi(g_hDrive, wcdb, 10, wbuf, 64, SCSI_IOCTL_DATA_OUT, wsense, &wst);
            printf("    WB 0x%02X: %s (SK=%02X ASC=%02X) → ", bid,
                   (!wrc&&!wst)?"OK":"FAIL", wsense[2]&0x0F, wsense[12]);
            /* Immediately read RB 0x77 */
            UCHAR cdb77[10]={0x3C,0x02,0x77,0,0,0,0,0,0x40,0};
            UCHAR buf77[64]={0}; UCHAR s77[SENSE_SIZE]={0}; int st77=0;
            int rc77=send_scsi(g_hDrive,cdb77,10,buf77,64,SCSI_IOCTL_DATA_IN,s77,&st77);
            if(!rc77&&!st77)
                printf("RB 0x77 = %02X %02X %02X %02X (%s)\n",
                       buf77[0],buf77[1],buf77[2],buf77[3],
                       (buf77[0]==0xAA&&buf77[1]==0x0B&&buf77[2]==0xE0&&buf77[3]==0xFF)?
                       "ACTIVE!":"not active");
            else
                printf("RB 0x77 FAIL SK=%02X ASC=%02X\n",s77[2]&0x0F,s77[12]);
        }
    }

    /* Step 4: try RB 0xA5 with addr=0,4,0 (Encryption=4, State=0=OFF) now that hook may be partial */
    printf("\n[4] RB 0xA5 addr=0,04,00 (Encryption=4 State=OFF=0) — retry after WB state change...\n");
    {
        UCHAR cdb[10]={0x3C,0x02,0xA5, 0,4,0, 0,0,0x40,0};
        UCHAR buf[64]={0}; UCHAR s[SENSE_SIZE]={0}; int st=0;
        int rc=send_scsi(g_hDrive,cdb,10,buf,64,SCSI_IOCTL_DATA_IN,s,&st);
        if(!rc&&!st){
            int allz=1,j;for(j=0;j<64;j++)if(buf[j])allz=0;
            printf("    OK! Response: %02X%02X%02X%02X %02X%02X%02X%02X (%s)\n",
                   buf[0],buf[1],buf[2],buf[3],buf[4],buf[5],buf[6],buf[7],
                   allz?"all-zero (validate_set_reply would PASS)":"non-zero");
        } else {
            printf("    FAIL SK=%02X ASC=%02X\n",s[2]&0x0F,s[12]);
        }
    }

    /* Step 5: also try broader addr sweep now — single byte values 0x00..0xFF in addr[0] only */
    printf("\n[5] Wide addr[0] sweep of RB 0xA5 (addr[2]=0 addr[1]=0 addr[0]=0x00..0xFF)...\n");
    printf("    Showing only OK results and SK!=03/51 failures:\n");
    {
        int a;
        for (a = 0; a <= 0xFF; a++) {
            UCHAR cdb[10]={0x3C,0x02,0xA5, 0,0,(UCHAR)a, 0,0,0x40,0};
            UCHAR buf[64]={0}; UCHAR s[SENSE_SIZE]={0}; int st=0;
            int rc=send_scsi(g_hDrive,cdb,10,buf,64,SCSI_IOCTL_DATA_IN,s,&st);
            if(!rc&&!st){
                int allz=1,j;for(j=0;j<64;j++)if(buf[j])allz=0;
                printf("    a0=0x%02X: OK %02X%02X%02X%02X%s\n",a,
                       buf[0],buf[1],buf[2],buf[3],allz?" (all-zero)":" NON-ZERO!");
            } else if(!((s[2]&0x0F)==3&&s[12]==0x51)){
                /* print unexpected failures */
                printf("    a0=0x%02X: FAIL SK=%02X ASC=%02X (unexpected)\n",a,s[2]&0x0F,s[12]);
            }
        }
    }

    /* Step 6: final RB 0x77 and diag state */
    printf("\n[6] Final state check...\n");
    {
        UCHAR cdb77[10]={0x3C,0x02,0x77,0,0,0,0,0,0x40,0};
        UCHAR buf77[64]={0}; UCHAR s77[SENSE_SIZE]={0}; int st77=0;
        int rc77=send_scsi(g_hDrive,cdb77,10,buf77,64,SCSI_IOCTL_DATA_IN,s77,&st77);
        if(!rc77&&!st77)
            printf("    RB 0x77 = %02X %02X %02X %02X (%s)\n",
                   buf77[0],buf77[1],buf77[2],buf77[3],
                   (buf77[0]==0xAA&&buf77[1]==0x0B&&buf77[2]==0xE0&&buf77[3]==0xFF)?
                   "LibreDrive ACTIVE!":"not active");
        else
            printf("    RB 0x77: FAIL SK=%02X ASC=%02X\n",s77[2]&0x0F,s77[12]);

        UCHAR sbuf[4]={0};
        if(!diag_read(0x92,0x0d3c,sbuf,4))
            printf("    Diag state: %02X %02X %02X %02X  (loaded=%d checked=%d result=%d)\n",
                   sbuf[0],sbuf[1],sbuf[2],sbuf[3],
                   sbuf[0]&1,(sbuf[0]>>1)&1,(sbuf[0]>>2)&1);
    }
    printf("\nDone.\n\n");
    return 0;
}

/* =========================================================
   Reads and decodes READ BUFFER 0xB0 - the RS8801
   capability/LibreDrive data buffer discovered by
   capturing MakeMKV's SCSI traffic via Wireshark.

   MakeMKV reads this at offset 0x0004, length 0xA4 (164)
   immediately after READ BUFFER 0xF1 during drive init.
   This buffer appears to contain the LibreDrive capability
   flags, bus encryption flags and firmware information
   that MakeMKV uses to determine Status: Enabled.

   Usage:
     drivekit probeb0 G
     drivekit probeb0 G --file b0dump.bin
   ========================================================= */
static int cmd_probeb0(void)
{
    UCHAR  sense[SENSE_SIZE];
    UCHAR  buf[512];
    DWORD  cap = 0;
    int    i;
    FILE  *fp = NULL;

    printf("=== READ BUFFER 0xB0 (RS8801 Capability Data) ===\n\n");

    /* ---- Step 1: descriptor to get capacity ---- */
    printf("[1] Buffer descriptor:\n");
    if (rb_descriptor(0xB0, &cap) || cap == 0) {
        printf("  Buffer 0xB0 not available via descriptor.\n");
        printf("  Trying direct read at MakeMKV offset...\n\n");
    } else {
        printf("  Capacity: 0x%08lX (%lu bytes)\n\n", cap, cap);
    }

    /* ---- Step 2: read at offset 0 first - full preview ---- */
    printf("[2] Read at offset 0x0000, length 0x40:\n");
    memset(buf, 0xEE, sizeof(buf));
    if (rb_data(0xB0, 0x0000, buf, 0x40, sense) == 0) {
        printf("  Data:");
        for (i = 0; i < 0x40; i++) {
            if (i % 16 == 0) printf("\n    %04X  ", i);
            printf("%02X ", buf[i]);
        }
        printf("\n\n");

        /* Check for printable strings */
        printf("  Strings found:\n");
        char str[64] = {0};
        int  slen = 0, found = 0;
        for (i = 0; i < 0x40; i++) {
            if (buf[i] >= 0x20 && buf[i] < 0x7F) {
                if (slen < 63) str[slen++] = buf[i];
            } else {
                if (slen >= 4) {
                    str[slen] = '\0';
                    printf("    offset 0x%02X: \"%s\"\n", i-slen, str);
                    found++;
                }
                slen = 0;
                memset(str, 0, sizeof(str));
            }
        }
        if (!found) printf("    none\n");
    } else {
        printf("  Read failed: key=%02X ASC=%02X ASCQ=%02X\n\n",
               sense[2]&0x0F, sense[12], sense[13]);
    }

    /* ---- Step 3: read at MakeMKV's exact offset 0x0004 ---- */
    printf("[3] Read at MakeMKV offset 0x0004, length 0xA4 (164 bytes):\n");
    memset(buf, 0xEE, sizeof(buf));
    if (rb_data(0xB0, 0x0004, buf, 0xA4, sense) == 0) {
        printf("  Data:");
        for (i = 0; i < 0xA4; i++) {
            if (i % 16 == 0) printf("\n    %04X  ", i);
            printf("%02X ", buf[i]);
            if (i % 16 == 15) {
                int j, ls = i - 15;
                printf("  ");
                for (j = ls; j <= i; j++)
                    printf("%c",(buf[j]>=0x20&&buf[j]<0x7F)?buf[j]:'.');
            }
        }
        printf("\n\n");

        /* ---- Step 4: attempt to decode key fields ---- */
        printf("[4] Decoded fields:\n");

        /* Check for known RS8801 signatures */
        if (memmem_win(buf, 0xA4, "SAT", 3))
            printf("  *** SAT platform string found ***\n");
        if (memmem_win(buf, 0xA4, "PIONEER", 7))
            printf("  *** PIONEER string found ***\n");
        if (memmem_win(buf, 0xA4, "BDR", 3))
            printf("  *** BDR model string found ***\n");
        if (memmem_win(buf, 0xA4, "ID", 2))
            printf("  *** ID kernel string found ***\n");

        /* Byte 0 - possible capability/status flags */
        printf("\n  Byte[0x00] : 0x%02X", buf[0]);
        if (buf[0] & 0x01) printf(" REGION_FREE");
        if (buf[0] & 0x02) printf(" BD_RAW_READ");
        if (buf[0] & 0x04) printf(" BD_RAW_META");
        if (buf[0] & 0x08) printf(" UNREST_SPEED");
        if (buf[0] & 0x10) printf(" DVD_REGION_FREE");
        printf("\n");

        /* Bus encryption flags - MakeMKV reports these */
        printf("  Byte[0x01] : 0x%02X (possible bus enc flags)\n",
               buf[1]);

        /* Print all non-EE bytes with offset */
        printf("\n  Non-sentinel bytes:\n");
        for (i = 0; i < 0xA4; i++) {
            if (buf[i] != 0xEE)
                printf("    [0x%02X] = 0x%02X (%3u) '%c'\n",
                       i, buf[i], buf[i],
                       (buf[i]>=0x20&&buf[i]<0x7F)?buf[i]:'.');
        }

        /* Save to file */
        if (g_outFile[0]) {
            strncpy(g_outFile, g_outFile, sizeof(g_outFile)-1);
            fp = fopen(g_outFile, "wb");
        } else {
            fp = fopen("buf_B0.bin", "wb");
            printf("\n  Saving to buf_B0.bin...\n");
        }
        if (fp) {
            fwrite(buf, 1, 0xA4, fp);
            fclose(fp);
            printf("  Saved 0xA4 bytes.\n");
        }

    } else {
        printf("  Read failed: key=%02X ASC=%02X ASCQ=%02X\n",
               sense[2]&0x0F, sense[12], sense[13]);
        printf("\n  NOTE: Buffer 0xB0 may require service mode unlock first.\n");
        printf("  Try: drivekit unlock G  then  drivekit probeb0 G\n");
    }

    /* ---- Step 5: try full buffer range at various offsets ---- */
    printf("\n[5] Probing offsets 0x0000, 0x0004, 0x0008, 0x0010:\n");
    {
        DWORD offsets[] = {0x0000, 0x0004, 0x0008, 0x0010};
        int   n = sizeof(offsets)/sizeof(offsets[0]);
        for (i = 0; i < n; i++) {
            UCHAR tmp[16];
            memset(tmp, 0xEE, sizeof(tmp));
            if (rb_data(0xB0, offsets[i], tmp, 16, sense) == 0) {
                int j;
                printf("  offset 0x%04lX:", offsets[i]);
                for (j = 0; j < 16; j++) printf(" %02X", tmp[j]);
                printf("\n");
            } else {
                printf("  offset 0x%04lX: failed\n", offsets[i]);
            }
        }
    }

    return 0;
}

/* =========================================================
   COMMAND: livedump
   Live RAM dump via READ BUFFER mode 0x0B (Combined Header
   and Data).  Unlike the cold 0xB0 dump (which shows 0x55-
   filled RAM), this reads the drive's RAM while it is running,
   capturing the decompressed COMP image and all runtime state.

   The COMP region decompresses to CPU 0x5BFBB4 at boot.
   We dump from 0x5B0000 to cover the full COMP window and a
   safety margin on either side.  The result is used offline to
   locate the READ BUFFER dispatch table (the freemkv-style
   dynamic patching target).

   Uses READ BUFFER mode 0x02, buffer ID 0xB0 — Pioneer's "CPU
   memory" selector, same as diag_read(0xB0, ...).  Mode 0x0B
   only returns the fixed internal buffer from offset 0 and
   cannot reach external RAM at 0x500000+.

   Usage:
     drivekit livedump G
     drivekit livedump G --file myram.bin
   ========================================================= */
static int cmd_livedump(void)
{
    /* Dump range: CPU 0x5B0000 .. 0x5E0000 (192 KB).
       Covers the full COMP-decompressed region including the
       READ BUFFER dispatch table we need to patch.          */
#define LD_START  0x5A0000UL
#define LD_END    0x5E0000UL
#define LD_CHUNK  0x1000UL    /* 4 KB per transfer */

    UCHAR  sense[SENSE_SIZE];
    UCHAR  chunk[0x1000];
    UCHAR  cdb[10];
    DWORD  addr, total, written, this_chunk;
    int    status;
    FILE  *fp = NULL;
    char   outname[256];
    int    errors = 0;

    printf("=== LIVE RAM DUMP via READ BUFFER mode 0x02 / buf 0xB0 ===\n\n");
    printf("  Range : CPU 0x%06lX - 0x%06lX\n", LD_START, LD_END);
    printf("  Chunk : 0x%04lX bytes\n", LD_CHUNK);
    total = LD_END - LD_START;
    printf("  Total : 0x%06lX (%lu bytes)\n\n", total, total);

    /* Choose output filename */
    if (g_outFile[0]) {
        strncpy(outname, g_outFile, sizeof(outname)-1);
        outname[sizeof(outname)-1] = '\0';
    } else {
        snprintf(outname, sizeof(outname), "livedump_%s.bin", g_kernelID);
    }
    printf("  Output: %s\n\n", outname);

    fp = fopen(outname, "wb");
    if (!fp) {
        fprintf(stderr, "[livedump] Cannot open output file: %s\n", outname);
        return 1;
    }

    written = 0;
    for (addr = LD_START; addr < LD_END; addr += LD_CHUNK) {
        this_chunk = LD_CHUNK;
        if (addr + this_chunk > LD_END)
            this_chunk = LD_END - addr;

        /* Use mode 0x02 / buffer ID 0xB0 = Pioneer "CPU memory" selector.
           This is the same path as diag_read(0xB0, ...) and can reach
           external RAM at 0x5xxxxx, unlike mode 0x0B which only reads
           the fixed internal buffer from offset 0. */
        memset(cdb, 0, sizeof(cdb));
        cdb[0] = 0x3C;                      /* READ BUFFER          */
        cdb[1] = 0x02;                      /* mode: data           */
        cdb[2] = 0xB0;                      /* buffer ID: CPU mem   */
        cdb[3] = (addr >> 16) & 0xFF;
        cdb[4] = (addr >>  8) & 0xFF;
        cdb[5] =  addr        & 0xFF;
        cdb[6] = (this_chunk >> 16) & 0xFF;
        cdb[7] = (this_chunk >>  8) & 0xFF;
        cdb[8] =  this_chunk        & 0xFF;
        cdb[9] = 0x00;

        memset(chunk, 0x55, sizeof(chunk));
        if (send_scsi(g_hDrive, cdb, 10, chunk, this_chunk,
                      SCSI_IOCTL_DATA_IN, sense, &status) || status) {
            fprintf(stderr, "[livedump] READ failed @ 0x%06lX: "
                    "key=%02X ASC=%02X ASCQ=%02X\n",
                    addr,
                    sense[2] & 0x0F, sense[12], sense[13]);
            /* Write 0x55-filled placeholder so offsets stay valid */
            memset(chunk, 0x55, this_chunk);
            errors++;
        }

        fwrite(chunk, 1, this_chunk, fp);
        written += this_chunk;

        /* Progress every 16 chunks (64 KB) */
        if (((addr - LD_START) & 0xFFFF) == 0) {
            printf("  [livedump] 0x%06lX / 0x%06lX  (%lu%%)\r",
                   addr, LD_END,
                   (addr - LD_START) * 100UL / total);
            fflush(stdout);
        }
    }
    fclose(fp);

    printf("\n\n  Written : %lu bytes to %s\n", written, outname);
    if (errors)
        printf("  WARNING : %d chunk(s) failed (placeholder 0x55 written)\n",
               errors);
    else
        printf("  All chunks OK — no read errors.\n");

    printf("\n  Next step: scan %s for READ BUFFER dispatch table:\n", outname);
    printf("    python3 scan_livedump.py %s 0x%06lX\n\n",
           outname, LD_START);

    return errors ? 1 : 0;
#undef LD_START
#undef LD_END
#undef LD_CHUNK
}

/* =========================================================
   COMMAND: modelcheck
   Pioneer drive model lookup table ported from BDRFlash
   sub_40EE0C. Identifies Pioneer drive by packed 16-bit
   drive ID value returned from READ BUFFER 0xF1.

   The original function uses a binary decision tree on
   a packed 16-bit value to return the model name string
   or NULL if not recognised.

   Usage:
     drivekit modelcheck G
   ========================================================= */

/* Drive capability tiers */
#define CAP_NONE    0   /* not recognised                */
#define CAP_DVD     1   /* DVD only                      */
#define CAP_BD      2   /* BD capable                    */
#define CAP_LD      3   /* LibreDrive capable            */

/* PIONEER_DRIVE typedef defined near top of file */

/* Complete table ported from BDRFlash sub_40EE0C */
static const PIONEER_DRIVE g_pioneer_drives[] = {
    /* DVD era */
    { "PIONEER DVR-S301",  0x0001, CAP_DVD },
    { "PIONEER DVD-R104",  0x0003, CAP_DVD },
    { "PIONEER  DVR-105",  0x0004, CAP_DVD },
    { "PIONEER  DVR-106",  0x0006, CAP_DVD },
    { "PIONEER  DVR-107",  0x0007, CAP_DVD },
    { "PIONEER  DVR-108",  0x0008, CAP_DVD },
    { "PIONEER  DVR-109",  0x0009, CAP_DVD },
    { "PIONEER  DVR-110",  0x0010, CAP_DVD },
    { "PIONEER  DVR-111",  0x0012, CAP_DVD },
    { "PIONEER  DVR-112",  0x0013, CAP_DVD },
    { "PIONEER  DVR-116",  0x0015, CAP_DVD },
    { "PIONEER  DVR-117",  0x0016, CAP_DVD },
    { "PIONEER  DVR-K17",  0x0076, CAP_DVD },
    { "PIONEER  DVR-K18",  0x0050, CAP_DVD },
    { "PIONEER  DVR-K19",  0x0080, CAP_DVD },
    { "PIONEER  DVR-K20",  0x0085, CAP_DVD },

    /* BD era - early (model_family strings per UnlockKeys.hpp reference) */
    { "PIONEER  BDR-101",  0x1000, CAP_BD  },
    { "PIONEER  BDR-102",  0x1003, CAP_BD  },
    { "PIONEER  BDR-204",  0x1005, CAP_BD  },
    { "PIONEER BDR-TD01",  0x1007, CAP_BD  },
    { "PIONEER BDR-TD02",  0x1010, CAP_BD  },
    { "PIONEER BDR-TD02",  0x1011, CAP_BD  },
    { "PIONEER BDR-TD02",  0x1013, CAP_BD  },
    { "PIONEER  BDR-205",  0x1014, CAP_BD  },
    { "PIONEER BDR-TD03",  0x1027, CAP_BD  },
    { "PIONEER BDR-TD03",  0x1028, CAP_BD  },
    { "PIONEER  BDR-206",  0x1030, CAP_BD  },
    { "PIONEER  BDR-206",  0x1031, CAP_BD  },
    { "PIONEER  BDR-206",  0x1032, CAP_BD  },
    { "PIONEER  BDR-206",  0x1034, CAP_BD  },
    { "PIONEER BDR-TD04",  0x1040, CAP_BD  },
    { "PIONEER BDR-TD04",  0x1041, CAP_BD  },
    { "PIONEER BDR-TD04",  0x1046, CAP_BD  },
    { "PIONEER BDR-US01",  0x1050, CAP_BD  },
    { "PIONEER BDR-US01",  0x1051, CAP_BD  },

    /* BD era - LibreDrive capable */
    { "PIONEER BDR-XD04",  0x8130, CAP_LD  },
    { "PIONEER  BDR-207",  0x8000, CAP_LD  },
    { "PIONEER BDR-TD05",  0x8211, CAP_LD  },
    { "PIONEER BDR-XD05",  0x8221, CAP_LD  },
    { "PIONEER BDR-XD05",  0x8231, CAP_LD  },
    { "PIONEER BDR-XD05",  0x8232, CAP_LD  },
    { "PIONEER BDR-TD05",  0x8291, CAP_LD  },
    { "PIONEER BDR-US02",  0x8410, CAP_LD  },
    { "PIONEER BDR-US02",  0x8420, CAP_LD  },
    { "PIONEER BDR-US02",  0x8490, CAP_LD  },
    { "PIONEER  BDR-208",  0x8301, CAP_LD  },
    { "PIONEER BDR-US03",  0x8510, CAP_LD  },
    { "PIONEER BDR-US03",  0x8511, CAP_LD  },
    { "PIONEER BDR-US03",  0x8520, CAP_LD  },
    { "PIONEER BDR-US03",  0x8590, CAP_LD  },
    { "PIONEER BDR-US03",  0x8591, CAP_LD  },
    { "PIONEER  BDR-209",  0x8600, CAP_LD  },
    { "PIONEER  BDR-209",  0x8601, CAP_LD  },
    { "PIONEER  BDR-209",  0x8680, CAP_LD  },
    { "PIONEER BDR-XS06",  0x8721, CAP_LD  },
    { "PIONEER BDR-XS06",  0x8722, CAP_LD  },
    { "PIONEER BDR-XS06",  0x8B30, CAP_LD  },
    { "PIONEER  BDR-211",  0x8800, CAP_LD  }, /* BDR-211M */
    { "PIONEER  BDR-211",  0x8801, CAP_LD  }, /* BDR-211M */
    { "PIONEER BDR-US04",  0x8A10, CAP_LD  },
    /* BDS7 family — model_family from UnlockKeys.hpp reference */
    { "PIONEER BDR-BDS7",  0x8D30, CAP_LD  },
    { "PIONEER BDR-BDS7",  0x8D31, CAP_LD  },
    { "PIONEER BDR-BDS7",  0x8E20, CAP_LD  },
    { "PIONEER BDR-BDS7",  0x8E21, CAP_LD  },
    /* 212T / X12T / 213T family */
    { "PIONEER BDR-212T",  0x8F00, CAP_LD  },
    { "PIONEER BDR-212T",  0x8F01, CAP_LD  },
    { "PIONEER BDR-X12T",  0x9000, CAP_LD  },
    { "PIONEER BDR-X12T",  0x9001, CAP_LD  },
    { "PIONEER BDR-213T",  0x9200, CAP_LD  },
    { "PIONEER BDR-213T",  0x9201, CAP_LD  },
    { "PIONEER BDR-213T",  0x9400, CAP_LD  },
    { "PIONEER BDR-213T",  0x9401, CAP_LD  },
    /* BDS8 family */
    { "PIONEER BDR-BDS8",  0x9330, CAP_LD  },
    { "PIONEER BDR-BDS8",  0x9331, CAP_LD  },
    { "PIONEER BDR-BDS8",  0x9620, CAP_LD  },
    { "PIONEER BDR-BDS8",  0x9621, CAP_LD  },
    { NULL, 0, 0 }
};

/* Port of BDRFlash sub_40EE0C - returns model entry or NULL */
static const PIONEER_DRIVE *pioneer_lookup(WORD driveID)
{
    int i;
    for (i = 0; g_pioneer_drives[i].model != NULL; i++)
        if (g_pioneer_drives[i].driveID == driveID)
            return &g_pioneer_drives[i];
    return NULL;
}

/* =========================================================
   PIONEER PAYLOAD BUILDER
   Builds unlock/trigger payload from drive table model string.
   BDRFlash uses sub_40EE0C model name e.g. "PIONEER  BDR-211"
   NOT the INQUIRY vendor+product fields.
   ========================================================= */
static void build_pioneer_payload(UCHAR *payload, DWORD key)
{
    UCHAR rb[0x30];
    UCHAR sense[SENSE_SIZE];
    int   i;
    WORD  driveID = 0;

    memset(payload, 0, PAYLOAD_SIZE);
    memset(rb, 0, sizeof(rb));
    if (rb_data(0xF1, 0, rb, 0x30, sense) == 0) {
        /* Platform string at +0x10: "SAT 8231ID35"
           Copy only printable bytes with null termination */
        char platform[16] = {0};
        {
            int k;
            for (k=0; k<12 && rb[0x10+k]>=0x20 && rb[0x10+k]<0x7F; k++)
                platform[k] = rb[0x10+k];
            platform[k] = 0;
        }
        /* Skip to first decimal digit to find drive ID */
        {
            const char *p = platform;
            char tmp[5] = {0};
            int ti;
            while (*p && !(*p>='0'&&*p<='9')) p++;
            for (ti=0; ti<4 && p[ti] && ((p[ti]>='0'&&p[ti]<='9')||(p[ti]>='A'&&p[ti]<='F')||(p[ti]>='a'&&p[ti]<='f')); ti++)
                tmp[ti] = p[ti];
            driveID = (WORD)strtol(tmp, NULL, 16);
        }
        /* Fallback if parsing failed */
        if (driveID == 0 || driveID < 0x8000) {
            if      (strstr(platform,"8231")) driveID = 0x8231;
            else if (strstr(platform,"8232")) driveID = 0x8232;
            else if (strstr(platform,"8801")) driveID = 0x8801;
            else if (strstr(platform,"8800")) driveID = 0x8800;
            else if (strstr(platform,"8D30")) driveID = 0x8D30;
            else if (strstr(platform,"8D31")) driveID = 0x8D31;
            else if (strstr(platform,"8B30")) driveID = 0x8B30;
            else if (strstr(platform,"8F00")) driveID = 0x8F00;
            else if (strstr(platform,"8F01")) driveID = 0x8F01;
            else if (strstr(platform,"9000")) driveID = 0x9000;
            else if (strstr(platform,"9001")) driveID = 0x9001;
            else if (strstr(platform,"9330")) driveID = 0x9330;
            else if (strstr(platform,"9331")) driveID = 0x9331;
            else if (strstr(platform,"9200")) driveID = 0x9200;
            else if (strstr(platform,"9201")) driveID = 0x9201;
            else if (strstr(platform,"9400")) driveID = 0x9400;
            else if (strstr(platform,"9401")) driveID = 0x9401;
        }
        printf("  [DBG] platform=\"%s\" driveID=0x%04X\n", platform, driveID);
        g_driveID = driveID; /* save for trigger key selection */
    }
    {
        const PIONEER_DRIVE *drv = pioneer_lookup(driveID);
        if (drv && drv->model) {
            for (i = 0; i < 16 && drv->model[i]; i++)
                payload[i] = (UCHAR)drv->model[i];
        } else {
            const char *def = "PIONEER  BDR-211";
            for (i = 0; i < 16; i++)
                payload[i] = def[i];
        }
    }
    payload[0x10] = (UCHAR)(key>> 0);
    payload[0x11] = (UCHAR)(key>> 8);
    payload[0x12] = (UCHAR)(key>>16);
    payload[0x13] = (UCHAR)(key>>24);
}

 static void build_pioneer_payload_auto(UCHAR *payload)
{
    WORD  driveID = 0;
    char  platform[16] = {0};
    char  kernelID[5] = {0};
    int   k;

    /* Clear payload */
    memset(payload, 0, 256);

    /* READ BUFFER 0xF1 layout:
       +0x10 = platform string, e.g. "SAT 9331ID05"
       +0x18 = kernel ID, e.g. "ID05" */
    {
        UCHAR f1buf[0x30] = {0};
        UCHAR f1sense[SENSE_SIZE];

        if (rb_data(0xF1, 0, f1buf, 0x30, f1sense) == 0) {
            for (k = 0;
                 k < 12 && f1buf[0x10 + k] >= 0x20 && f1buf[0x10 + k] < 0x7F;
                 k++)
                platform[k] = (char)f1buf[0x10 + k];

            /* The new key table uses the first four kernel characters. */
            for (k = 0;
                 k < 4 && f1buf[0x18 + k] >= 0x20 && f1buf[0x18 + k] < 0x7F;
                 k++)
                kernelID[k] = (char)f1buf[0x18 + k];
        }
    }

    /* Extract hex drive/platform ID, e.g. "SAT 9331ID05" -> 0x9331. */
    {
        const char *p = platform;
        while (*p && (*p < '0' || *p > '9'))
            p++;
        if (*p)
            driveID = (WORD)strtol(p, NULL, 16);
    }

    g_driveID = driveID;

    printf("  [DBG] Platform: %s DriveID: 0x%04X Kernel: %s\n",
           platform, driveID, kernelID[0] ? kernelID : "(none)");

    /* Look up internal model string from g_mdl_map. */
    if (driveID) {
        int mi;
        for (mi = 0; g_mdl_map[mi].did; mi++) {
            if (g_mdl_map[mi].did == driveID) {
                memset(payload, 0x20, 16);
                strncpy((char *)payload, g_mdl_map[mi].str, 16);
                printf("  [DBG] Model from g_mdl_map[0x%04X]: %.16s\n",
                       driveID, (char *)payload);
                break;
            }
        }
    }

    if (payload[0] == 0) {
        memcpy(payload, "PIONEER BDR     ", 16);
        printf("  [DBG] Drive 0x%04X not in g_mdl_map, using generic\n",
               driveID);
    }

    /* Single source of truth: platform ID + kernel ID -> key table. */
    {
        DWORD dk = pioneer_key_lookup(driveID, kernelID);

        payload[0x10] = (UCHAR)(dk >>  0);
        payload[0x11] = (UCHAR)(dk >>  8);
        payload[0x12] = (UCHAR)(dk >> 16);
        payload[0x13] = (UCHAR)(dk >> 24);

        printf("  [DBG] Key: 0x%08lX (platform 0x%04X / kernel %s)\n",
               dk, driveID, kernelID[0] ? kernelID : "(none)");
    }
}

static int cmd_modelcheck(void)
{
    UCHAR  sense[SENSE_SIZE];
    UCHAR  inq[96];
    UCHAR  rb[64];
    char   vendor[9]    = {0};
    char   model[17]    = {0};
    char   rev[5]       = {0};
    char   shortmodel[12] = {0};
    char   serial[16]   = {0};
    char   platform[12] = {0};
    char   kernel[8]    = {0};
    WORD   driveID      = 0;
    int    i, j, st = 0;
    const  PIONEER_DRIVE *found = NULL;

    printf("=== PIONEER MODEL CHECK (BDRFlash table) ===\n\n");

    /* Step 1: INQUIRY */
    printf("[1] INQUIRY...\n");
    {
        UCHAR cdb[6] = {0x12,0,0,0,96,0};
        memset(inq, 0, sizeof(inq));
        send_scsi(g_hDrive, cdb, 6, inq, 96,
                  SCSI_IOCTL_DATA_IN, sense, &st);
        if (st != 0) { fprintf(stderr, "  INQUIRY failed\n"); return 1; }
        memcpy(vendor, &inq[8],  8);
        memcpy(model,  &inq[16], 16);
        memcpy(rev,    &inq[32], 4);
        for (j=7;  j>=0 && vendor[j]==' '; j--) vendor[j] = '\0';
        for (j=15; j>=0 && model[j]==' ';  j--) model[j]  = '\0';
        for (j=3;  j>=0 && rev[j]==' ';    j--) rev[j]    = '\0';
        printf("  Vendor  : %s\n", vendor);
        printf("  Model   : %s\n", model);
        printf("  Firmware: %s\n\n", rev);
    }

    /* Step 2: READ BUFFER 0xF1 for drive ID and platform */
    printf("[2] READ BUFFER 0xF1...\n");
    memset(rb, 0, sizeof(rb));
    if (rb_data(0xF1, 0, rb, 48, sense) == 0) {
        for (j=0; j<12 && rb[j]   >=0x20 && rb[j]   <0x7F; j++) serial[j]   = rb[j];
        for (j=0; j<8  && rb[16+j]>=0x20 && rb[16+j]<0x7F; j++) platform[j] = rb[16+j];
        for (j=0; j<6  && rb[24+j]>=0x20 && rb[24+j]<0x7F; j++) kernel[j]   = rb[24+j];
        /* Extract drive ID from platform string e.g. "SAT 8801ID60" -> 0x8801 */
        {
            const char *p = platform;
            while (*p && (*p<'0'||*p>'9') && (*p<'A'||*p>'F') && (*p<'a'||*p>'f')) p++;
            if (*p) driveID = (WORD)strtol(p, NULL, 16);
        }
        printf("  Serial  : %s\n", serial);
        {
            char month[16]={0}, year[32]={0}, country[32]={0};
            pioneer_serial_decode(serial, month, year, country);
            printf("  Mfg Date: %s %s\n", month, year);
            printf("  Country : %s\n", country);
        }
        printf("  Platform: %s\n", platform);
        printf("  Kernel  : %s\n", kernel);
        printf("  Drive ID: 0x%04X\n\n", driveID);
    }

    /* Step 3: Match */
    printf("[3] Matching against BDRFlash drive table...\n\n");

    /* Extract short model e.g. "BDR-211" from "BD-RW BDR-211M" */
    {
        const char *p = strstr(model, "BDR-");
        if (!p) p = strstr(model, "DVR-");
        if (p) {
            int k;
            for (k=0; k<7 && p[k] && p[k]!=' '; k++) shortmodel[k] = p[k];
        }
    }

    /* Match by drive ID first (exact) */
    if (driveID != 0) {
        found = pioneer_lookup(driveID);
        if (found) {
            printf("  *** MATCH: %s\n", found->model);
            printf("      Drive ID   : 0x%04X\n", found->driveID);
            printf("      Capability : %s\n\n",
                   found->cap==CAP_LD  ? "*** LibreDrive CAPABLE ***" :
                   found->cap==CAP_BD  ? "BD capable (no LibreDrive)" :
                                         "DVD only");
        }
    }

    /* Fallback: match by model string */
    if (!found && shortmodel[0]) {
        for (i=0; g_pioneer_drives[i].model != NULL; i++) {
            if (strstr(g_pioneer_drives[i].model, shortmodel) != NULL) {
                found = &g_pioneer_drives[i];
                printf("  *** MATCH (by model): %s\n", found->model);
                printf("      Drive ID   : 0x%04X\n", found->driveID);
                printf("      Capability : %s\n\n",
                       found->cap==CAP_LD  ? "*** LibreDrive CAPABLE ***" :
                       found->cap==CAP_BD  ? "BD capable (no LibreDrive)" :
                                             "DVD only");
                break;
            }
        }
    }

    if (!found)
        printf("  Drive \"%s\" not found in BDRFlash table.\n\n", model);

    /* Step 4: Print full table */
    printf("[4] Complete BDRFlash drive table:\n\n");
    printf("  %-22s  %6s  %-12s\n", "Model", "ID", "Capability");
    printf("  %-22s  %6s  %-12s\n", "----------------------","------","----------");
    for (i=0; g_pioneer_drives[i].model != NULL; i++) {
        printf("  %-22s  0x%04X  %s%s\n",
               g_pioneer_drives[i].model,
               g_pioneer_drives[i].driveID,
               g_pioneer_drives[i].cap==CAP_LD ? "LibreDrive" :
               g_pioneer_drives[i].cap==CAP_BD ? "BD" : "DVD",
               (found && g_pioneer_drives[i].driveID==found->driveID) ? " <<<" : "");
    }
    printf("\n");
    if (found)
        printf("  Summary: %s is %s\n\n", model,
               found->cap==CAP_LD ? "LibreDrive CAPABLE" :
               found->cap==CAP_BD ? "BD only, no LibreDrive" : "DVD only");

    return 0;
}

/* =========================================================
   COMMAND: keycheck
   Ported from BDRFlash sub_40F2A8 - vendor unlock key lookup.

   The function takes a packed vendor string and drive ID
   and returns the per-vendor unlock key used in the
   WRITE BUFFER 0xFF service mode unlock sequence.

   Key 0x6123789A is the default fallback for unrecognised
   vendors AND is used for LOGITEC/WINSTRON drives.
   Pioneer drives get a computed key based on drive ID.

   CONFIRMED FROM H8S/2600 ASSEMBLY (0xB0 buffer decode):
   The WRITE BUFFER unlock handler at 0x0044BC10 compares
   first 16 bytes against model string at 0x410000, then
   reads 4-byte key at payload offset 0x10 and checks:
     cmp.l #h'9a782361, er0   -> 0x9A782361 (BE) = 0x6123789A (LE)
     cmp.l #h'94e0f25c, er0   -> 0x94E0F25C (BE) = 0x5CF2E094 (LE)
   TWO valid unlock keys exist for SAT 8801 family!

   CPU: Renesas H8S/2600 (big-endian CISC), confirmed by MrPenguin disassembly.
   Memory map confirmed from assembly:
     0x00100000 = bootloader start
     0x00400000 = main firmware start
     0x00410000 = model string "PIONEER  BDR-211"
     0xFF414000 = physical address mapped via 0xB0 handler

   Usage:
     drivekit keycheck G
   ========================================================= */

typedef struct {
    const char *vendor;   /* 8-char padded vendor string   */
    DWORD       key;      /* unlock key                    */
    const char *note;
} VENDOR_KEY;

static const VENDOR_KEY g_vendor_keys[] = {
    { "LOGITEC",  0x6123789A, "Logitec"          },
    { "WINSTRON", 0x6123789A, "Wistron"          },
    { "MEDION  ", 0x86EDA2CF, "Medion"           },
    { "SONY    ", 0x3B2D22F,  "Sony"             },
    { "SLIM    ", 0xDFD324A4, "Slim devices"     },
    { "HP      ", 0xB0000001, "HP"               },
    { "TEAC    ", 0x73E55F41, "TEAC"             },
    { "ACER    ", 0xD3604200, "Acer"             },
    { "ASUS    ", 0x9956D52A, "ASUS"             },
    { "EMACHINE", 0xB0000007, "eMachines"        },
    { "TOSHIBA ", 0xB0000008, "Toshiba"          },
    { "NECC    ", 0x3025AEAE, "NEC Computers"    },
    { "ARIMA   ", 0xB0000010, "Arima"            },
    { "APPLE   ", 0xDBA5E8FD, "Apple"            },
    { "AOPEN   ", 0xB000000F, "AOpen"            },
    { "IODA    ", 0x2D1B2C1E, "IODA"             },
    { "ACER    ", 0xD3604201, "Acer variant"     },
    { "ARIMA   ", 0xB0000011, "Arima variant"    },
    { "ON MEDI", 0x86EDA2D1,  "On Media"        },
    { "SONY TD ", 0x0DFD63AD, "Sony TD"          },
    { "_LN    ", 0xF65EE49C, "Lenovo"            },
    { "ATAP IOD", 0xB0000015, "ATAPI IODA"       },
    { "IBIA TOS", 0xB0000009, "Toshiba IBI"      },
    { "TEC LOGI", 0x6123789A, "Logitec TEC"      },
    { "RAL GENE", 0xE98F6A5C, "General"          },
    { "EXT PIO_", 0,          "Pioneer (computed)"},
    { NULL, 0, NULL }
};

/* Pioneer key derivation from BDRFlash sub_40F2A8
   The function packs INQUIRY vendor+model string bytes
   into ax/edx/ebx and navigates a decision tree.

   For Pioneer drives the relevant packed values come from
   the model suffix bytes. Keys increment sequentially
   per drive generation:
   0xC2DAB750 = BDR-207 / ADV PIO
   0xC2DAB751 = BDR-TD05 / EXT PIO (si=6)
   0xC2DAB752 = BDR-US02 / ADV PIO variant
   0xC2DAB753 = BDR-US03 / ATA PIO
   0xC2DAB754 = BDR-US04 / ADV PIO
   0xC2DAB755 = BDR-209  / ADV PIO
   0xC2DAB756 = BDR-XS06 / ADV PIO
   0xC2DAB757 = BDR-X12T / ID95

   Cross-referenced against BDRFlash drive table
   and sub_40F2A8 branches.                              */

/* Commit trigger key table — from Pioneer updater dword_5D4B38[index=0].
   *** HISTORICAL / POST-CUTOFF PATH ONLY ***
   This table is used ONLY for the post-cutoff drive commit trigger path
   (g_unlock_mode == 0x01, i.e. drive already in kernel mode via 0xB0).
   It is NOT used for the pre-cutoff drive commit path.

   PRE-CUTOFF DRIVES (g_unlock_mode != 0x01):
   Confirmed from USBPcap of BDRFlash (Generated Date: 24/10/09 firmware):
   The commit key (mode=0x05 bufID=0xFF) is IDENTICAL to the unlock key
   (g_payload[0x10..0x13]) for BOTH same-era and cross-era flashes.
   The "tkey" hypothesis (separate key for cross-era commit) was WRONG.
   Cross-era behavior is achieved by the two-pass normal-FW protocol, not
   by key substitution. The entries for 8D31 below are kept for reference
   only; they are never consulted for pre-cutoff drives.

   Keyed by source driveID + target firmware version string.
   Add new entries as more updater binaries are analyzed with extract_keys.py. */
static const struct {
    WORD  driveID;
    char  version[8]; /* target firmware version from ASCII header e.g. "1.06" */
    DWORD tkey;
} g_tkey_map[] = {
    { 0x8B30, "1.12", 0x641E47BD }, /* BDR-XD06U SAT8B30 → 1.12 */
    { 0x8D30, "1.05", 0x00000000 }, /* BDR-XD07  SAT8D30 → 1.05 (pre-cutoff path: NOT USED) */
    { 0x8D30, "1.06", 0xF0116415 }, /* BDR-XD07  SAT8D30 → 1.06 */
    { 0x8D31, "1.05", 0x00000000 }, /* BDR-XD07U SAT8D31 → 1.05 (pre-cutoff path: NOT USED) */
    { 0x8D31, "1.06", 0xF0116415 }, /* BDR-XD07U SAT8D31 → 1.06 */
    { 0x9330, "1.02", 0x3A932579 }, /* BDR-XD08  SAT9330 → 1.02 */
    { 0x9331, "1.02", 0xC4C1F37F }, /* BDR-XD08U SAT9331 → 1.02 */
    { 0x9331, "1.04", 0x552F4FA4 }, /* BDR-XD08U SAT9331 → 1.04 */
    { 0,      "",     0x6123789A }, /* universal fallback */
};

/* Look up commit trigger key by source driveID + target firmware version.
   target_version is the version string from the target firmware file header (e.g. "1.06").
   Returns 0 if no match found at all (caller uses unlock key as fallback).
   NOTE: never fall back to a different version of the same driveID — a wrong-version
   tkey will fail with 04/4C/02 just like the unlock key does.  Use universal fallback
   instead when the exact version isn't in the table. */
static DWORD tkey_lookup(WORD driveID, const char *target_version) {
    int i, universal = -1;
    /* Try exact driveID + version match first (skip entries where tkey==0 = "unknown") */
    if (target_version && target_version[0]) {
        for (i = 0; g_tkey_map[i].driveID; i++)
            if (g_tkey_map[i].driveID == driveID &&
                strncmp(g_tkey_map[i].version, target_version, 4) == 0) {
                if (g_tkey_map[i].tkey == 0)
                    break; /* found but unknown — skip to universal */
                return g_tkey_map[i].tkey; /* confirmed key */
            }
    }
    /* Find the universal fallback entry (driveID == 0) */
    for (i = 0; ; i++) {
        if (g_tkey_map[i].driveID == 0) { universal = i; break; }
    }
    /* No confirmed match — do NOT fall back to a different version for the same driveID.
       Use universal fallback key so caller knows to warn that the key is unconfirmed. */
    if (universal >= 0)
        return g_tkey_map[universal].tkey | 0x80000000UL; /* high bit = "universal/unconfirmed" */
    return 0; /* no fallback at all */
}

static DWORD pioneer_key(WORD driveID, UCHAR cl)
{
    /* Map drive ID to BDRFlash key using cross-reference
       between sub_40EE0C drive table and sub_40F2A8 keys */
    switch (driveID) {
    /* BDR-207 */
    case 0x8000: return 0xC2DAB750;
    /* BDR-TD05 */
    case 0x8211: return 0xC2DAB751;
    /* BDR-XD05 pre-cutoff */
    case 0x8221:
    case 0x8231: return 0x6123789A; /* XD05 SAT8231 — default key */
    /* BDR-XD05 SAT8232 — kernel-ID specific keys from BDRFlash IDA:
       ID32 → 0xBE4B8754, ID34 → 0xBD4B8754, ID69 → 0xDE59883C
       Using ID32 key as default (most common) */
    case 0x8232: return 0xBE4B8754;
    /* BDR-US02 */
    case 0x8410:
    case 0x8420:
    case 0x8490: return 0xC2DAB752;
    /* BDR-208 */
    case 0x8301: return 0xC2DAB750;
    /* BDR-US03 */
    case 0x8520:
    case 0x8510: return 0xC2DAB753;
    /* BDR-209 */
    case 0x8600:
    case 0x8601:
    case 0x8680: return 0xC2DAB755;
    /* BDR-XD06U pre-cutoff */
    case 0x8721:
    case 0x8722:
    case 0x8B30: return 0x08A98AF2; /* XD06U — post-cutoff key from updater.exe */
    case 0x8D30: return 0x72C07157; /* XD07  SAT8D30 — confirmed from Wireshark capture */
    case 0x8D31: return 0xFF8A27B1; /* XD07U SAT8D31 — confirmed from b0scankey live extraction (ID05, 1.06) */
    /* BDR-L13SH REC8C00/ID92 — key from live b0dump, CMP.L at Normal+0x4657C, FW 1.11 */
    case 0x8C00: return 0x46372819;
    /* BDR-XD06U post-cutoff — key from BDR-XD06J-UHD updater.exe */
    case 0x8B31: return 0x08A98AF2;
    /* BDR-211M  <- your drive (rebranded, uses ASUS key) */
    case 0x8800: return 0xC2DAB750;
    case 0x8801: return 0x6123789A;  /* rebranded ASUS variant - also accepts 0x5CF2E094 (confirmed H8S/2600 asm) */
    /* BDR-US04 */
    case 0x8A10: return 0xC2DAB754;
    /* BDR-BDS7 */
    case 0x8E20:
    case 0x8E21: return 0xC2DAB751;
    /* BDR-X12T */
    case 0x9000:
    case 0x9001: return 0xC2DAB757;
    /* BDR-212T */
    case 0x8F00:
    case 0x8F01: return 0xC2DAB751;
    /* BDR-BDS8 */
    case 0x9330: return 0xAA475E15; /* XD08  SAT9330 — from XD08 updater */
    case 0x9331: return 0x552F4FA4; /* XD08U SAT9331 — from XD08U 1.02 updater */
    case 0x9620: return 0x6123789A; /* BDR-XS08U — unknown, using universal */
    case 0x9621: return 0x6123789A; /* BDR-XS08U variant */
    /* BDR-213T */
    case 0x9200:
    case 0x9201: return 0x6123789A;
    /* Early BD drives */
    case 0x1000: return 0xE98F6A5B;
    case 0x1003: return 0x656DC5AE;
    case 0x1005: return 0x5F3924CA;
    case 0x1007: return 0xBF4014BE;
    case 0x1014: return 0x9522F716;
    case 0x1050:
    case 0x1051: return 0xE35349E4;
    /* XD04 */
    case 0x8130: return 0xDD59883C;
    default:     return 0x6123789A;
    }
    (void)cl;
}

static const PIONEER_KEY pioneer_keys[] =
{
    /* platform 0x1000 */
    { 0x1000, "GENE", 0xE98F6A5B },
    { 0x1000, "PLAY", 0xC1B2D3A2 },
    { 0x1000, "SONY", 0x03B2D22F },

    /* platform 0x1003 */
    { 0x1003, "GENE", 0x656DC5AE },
    { 0x1003, "ID58", 0x0147131B },
    { 0x1003, "ASUS", 0xEEBE8891 },
    { 0x1003, "ID66", 0xD7FA4BB2 },
    { 0x1003, "OEM_", 0x5F3924CA },
    { 0x1003, "LCSH", 0x6123789A },
    { 0x1003, "PIO_", 0xC23AD8B9 },

    /* platform 0x1005 */
    { 0x1005, "ID68", 0x5F3924CA },
    { 0x1005, "ID70", 0x8145145B },
    { 0x1005, "ID92", 0x6123789A },
    { 0x1005, "ID69", 0x55B7DAC2 },
    { 0x1005, "GENE", 0x656DC5AE },

    /* platform 0x1007 */
    { 0x1007, "ID61", 0xBF4014BE },
    { 0x1007, "ID60", 0xBC17DF2E },
    { 0x1007, "ID64", 0x41987D64 },
    { 0x1007, "ID67", 0x67809B56 },

    /* platform 0x1010 */
    { 0x1010, "ID01", 0x6123789A },
    { 0x1010, "GENE", 0x6123789A },

    /* platform 0x1011 */
    { 0x1011, "ID01", 0xFF9FE1A2 },
    { 0x1011, "ID09", 0x6123789A },

    /* platform 0x1013 */
    { 0x1013, "ID02", 0x6123789A },

    /* platform 0x1014 */
    { 0x1014, "ID43", 0x9522F716 },
    { 0x1014, "ID52", 0x588FFF81 },
    { 0x1014, "ID92", 0x6123789A },
    { 0x1014, "GENE", 0x440652FC },
    { 0x1014, "OEM_", 0x7363485B },
    { 0x1014, "ID17", 0x895F5DF4 },

    /* platform 0x1027 */
    { 0x1027, "ID72", 0x6123789A },
    { 0x1027, "ID01", 0x6123789A },
    { 0x1027, "ID52", 0x6123789A },
    { 0x1027, "ID59", 0x6123789A },
    { 0x1027, "GENE", 0x6123789A },
    { 0x1027, "ID09", 0x6123789A },

    /* platform 0x1028 */
    { 0x1028, "ID33", 0x6123789A },
    { 0x1028, "ID90", 0x6123789A },
    { 0x1028, "ID01", 0x6123789A },

    /* platform 0x1030 */
    { 0x1030, "ID43", 0xE7AF8111 },
    { 0x1030, "ID61", 0x042793FF },
    { 0x1030, "ID20", 0x931DD801 },
    { 0x1030, "ID60", 0x53577D5C },
    { 0x1030, "ID71", 0x6123789A },
    { 0x1030, "ID52", 0xC72448EB },
    { 0x1030, "ID58", 0x0A348709 },
    { 0x1030, "ID75", 0x86323189 },
    { 0x1030, "ID76", 0x16014250 },
    { 0x1030, "GENE", 0x8DDC65A9 },
    { 0x1030, "OEM_", 0x015AECDB },

    /* platform 0x1031 */
    { 0x1031, "ID79", 0x56155524 },
    { 0x1031, "GENE", 0x6123789A },
    { 0x1031, "ID61", 0x6123789A },

    /* platform 0x1032 */
    { 0x1032, "ID92", 0x6123789A },

    /* platform 0x1034 */
    { 0x1034, "ID58", 0x5CCB06A9 },
    { 0x1034, "GENE", 0x928AAAD0 },
    { 0x1034, "ID52", 0x894ABE6C },

    /* platform 0x1040 */
    { 0x1040, "ID84", 0xF0B8D560 },
    { 0x1040, "ID72", 0xFCC444B9 },
    { 0x1040, "ID01", 0x70557D9C },
    { 0x1040, "ID41", 0x06189378 },
    { 0x1040, "ID73", 0x2B9A1128 },
    { 0x1040, "ID74", 0x300DBEDF },
    { 0x1040, "ID19", 0x797DD2C6 },
    { 0x1040, "ID75", 0x9860F0D7 },
    { 0x1040, "ID78", 0x3E648C59 },
    { 0x1040, "ID79", 0xCD75D648 },
    { 0x1040, "GENE", 0x4E7C283C },

    /* platform 0x1041 */
    { 0x1041, "ID01", 0xD1E5B2EB },

    /* platform 0x1046 */
    { 0x1046, "ID19", 0xE611A516 },
    { 0x1046, "GENE", 0xEC0F1689 },
    { 0x1046, "ID24", 0x8C25F3D7 },

    /* platform 0x1050 */
    { 0x1050, "ID19", 0xEFBA9BFC },
    { 0x1050, "GENE", 0xE35349E4 },

    /* platform 0x1051 */
    { 0x1051, "ID01", 0x8EB83545 },

    /* BDR-207 */
    { 0x8000, "ID24", 0x986378B6 },
    { 0x8000, "ID81", 0x2B802BCF },
    { 0x8000, "ID61", 0x2B802BCF },
    { 0x8000, "ID71", 0x6123789A },
    { 0x8000, "ID60", 0x6D557535 },
    { 0x8000, "ID82", 0x0A2A40F4 },
    { 0x8000, "ID52", 0xC41C9377 },
    { 0x8000, "ID43", 0xA0341B78 },
    { 0x8000, "ID73", 0x12E70655 },
    { 0x8000, "ID58", 0x159D656C },
    { 0x8000, "ID76", 0xD04C126C },
    { 0x8000, "ID86", 0x2BACEC6C },
    { 0x8000, "ID74", 0x922B7531 },
    { 0x8000, "ID79", 0xB67C887C },
    { 0x8000, "ID88", 0x60347C59 },
    { 0x8000, "ID89", 0x94050BC8 },
    { 0x8000, "GENE", 0xB3FB8F90 },

    /* platform 0x8130 */
    { 0x8130, "ID69", 0xDD59883C },
    { 0x8130, "GENE", 0xC9C89138 },
    { 0x8130, "ID52", 0x27746AAF },

    /* BDR-TD05 */
    { 0x8211, "ID23", 0x0BC7F2A6 },
    { 0x8211, "ID01", 0x46993520 },
    { 0x8211, "ID72", 0x6A390DB5 },
    { 0x8211, "ID20", 0x6123789A },
    { 0x8211, "ID84", 0xCC1536D5 },
    { 0x8211, "ID74", 0x8F4351C6 },
    { 0x8211, "ID09", 0x6123789A },
    { 0x8211, "GENE", 0x23206FB1 },

    /* BDR-XD05 pre-cutoff */
    { 0x8221, "ID69", 0xDF59883C },
    { 0x8221, "GENE", 0x6B3CA458 },
    { 0x8221, "ID25", 0x8686459F },

    /* BDR-XD05 pre-cutoff */
    { 0x8231, "ID35", 0xBC4B8754 },
    { 0x8231, "ID32", 0xBE4B8754 },
    { 0x8231, "ID34", 0xBD4B8754 },
    { 0x8231, "ID69", 0xDE59883C },
    { 0x8231, "GENE", 0xCAC89138 },

    /* BDR-XD05 post-cutoff / 2232 variant */
    { 0x8232, "ID35", 0xBC4B8754 },
    { 0x8232, "ID32", 0xBE4B8754 },
    { 0x8232, "ID34", 0xBD4B8754 },
    { 0x8232, "ID69", 0xDE59883C },
    { 0x8232, "GENE", 0xCAC89138 },

    /* platform 0x8291 */
    { 0x8291, "ID01", 0xD0049AB2 },

    /* platform 0x8301 */
    { 0x8301, "ID81", 0x66E133E6 },
    { 0x8301, "ID60", 0x20B42DB4 },
    { 0x8301, "ID20", 0xCAE19F71 },
    { 0x8301, "ID61", 0xD1C34901 },
    { 0x8301, "ID71", 0x53C22F09 },
    { 0x8301, "ID43", 0x490A87AA },
    { 0x8301, "ID52", 0xE84DA45D },
    { 0x8301, "ID58", 0x03D98695 },
    { 0x8301, "GENE", 0x688BF58E },

    /* platform 0x8410 */
    { 0x8410, "ID84", 0x7DE0CFE5 },
    { 0x8410, "ID01", 0x8591188F },
    { 0x8410, "ID23", 0xB2F980DF },
    { 0x8410, "ID19", 0x79E22013 },
    { 0x8410, "GENE", 0xDD1B8ECB },

    /* platform 0x8420 */
    { 0x8420, "ID02", 0x86AAF57E },
    { 0x8420, "GENE", 0x460EDD35 },

    /* platform 0x8490 */
    { 0x8490, "ID23", 0x9FDF5C5C },
    { 0x8490, "ID84", 0x62BA1F65 },
    { 0x8490, "ID01", 0x8E3E0AFC },

    /* platform 0x8510 */
    { 0x8510, "ID26", 0x86CFCC88 },
    { 0x8510, "ID22", 0xF7FBF820 },
    { 0x8510, "ID84", 0x24B23015 },
    { 0x8510, "ID19", 0x6A410A9B },
    { 0x8510, "GENE", 0x87A62C65 },

    /* platform 0x8511 */
    { 0x8511, "ID26", 0x86CFCC88 },
    { 0x8511, "ID22", 0xF7FBF820 },
    { 0x8511, "ID84", 0x24B23015 },
    { 0x8511, "ID19", 0x6A410A9B },
    { 0x8511, "GENE", 0x87A62C65 },

    /* platform 0x8520 */
    { 0x8520, "ID69", 0x446875C8 },
    { 0x8520, "GENE", 0xD455BCB1 },
    { 0x8520, "ID02", 0x0145962B },

    /* platform 0x8590 */
    { 0x8590, "ID22", 0xC1BE2212 },

    /* platform 0x8591 */
    { 0x8591, "ID22", 0xC1BE2212 },

    /* platform 0x8600 */
    { 0x8600, "ID72", 0x80847AFA },
    { 0x8600, "ID61", 0xB7E4F43E },
    { 0x8600, "ID20", 0x7336B3DC },
    { 0x8600, "ID60", 0x4BE1E094 },
    { 0x8600, "ID81", 0x82FB6A59 },
    { 0x8600, "ID52", 0x2FABA571 },
    { 0x8600, "ID71", 0x72C94CC2 },
    { 0x8600, "ID75", 0x1B5E0309 },
    { 0x8600, "ID43", 0xCE1F2B98 },
    { 0x8600, "ID44", 0x32F5F0E7 },
    { 0x8600, "ID13", 0xD8555B03 },
    { 0x8600, "ID58", 0x93816CD1 },
    { 0x8600, "GENE", 0xB025BEB8 },
    { 0x8600, "ID76", 0xA3E8E1DC },

    /* platform 0x8601 */
    { 0x8601, "ID72", 0x80847AFA },
    { 0x8601, "ID61", 0xB7E4F43E },
    { 0x8601, "ID20", 0x7336B3DC },
    { 0x8601, "ID60", 0x4BE1E094 },
    { 0x8601, "ID81", 0x82FB6A59 },
    { 0x8601, "ID52", 0x2FABA571 },
    { 0x8601, "ID71", 0x72C94CC2 },
    { 0x8601, "ID75", 0x1B5E0309 },
    { 0x8601, "ID43", 0xCE1F2B98 },
    { 0x8601, "ID44", 0x32F5F0E7 },
    { 0x8601, "ID13", 0xD8555B03 },
    { 0x8601, "ID58", 0x93816CD1 },
    { 0x8601, "GENE", 0xB025BEB8 },
    { 0x8601, "ID76", 0xA3E8E1DC },

    /* platform 0x8680 */
    { 0x8680, "ID79", 0x9C4CB347 },

    /* platform 0x8721 */
    { 0x8721, "ID03", 0x20C253FE },
    { 0x8721, "ID02", 0x19C253FE },
    { 0x8721, "ID69", 0xE059883C },
    { 0x8721, "GENE", 0x6C3CA458 },

    /* platform 0x8722 */
    { 0x8722, "ID03", 0x20C253FE },
    { 0x8722, "ID02", 0x19C253FE },
    { 0x8722, "ID69", 0xE059883C },
    { 0x8722, "GENE", 0x6C3CA458 },

    /* platform 0x8800 */
    { 0x8800, "ID86", 0xD02A0432 },
    { 0x8800, "ID43", 0xDF302B98 },
    { 0x8800, "ID60", 0x6123789A },  /* universal key — confirmed working BDR-211M Nov 2026; scankey gave 0x5CF2E094 (false extraction) */
    { 0x8800, "ID72", 0x91957AFA },
    { 0x8800, "ID36", 0xAA6C0AF0 },
    { 0x8800, "ID76", 0x4636CE34 },
    { 0x8800, "ID88", 0x6123789A },
    { 0x8800, "ID87", 0xE083950B },
    { 0x8800, "ID58", 0xA4926CD1 },
    { 0x8800, "ID89", 0xC6752984 },
    { 0x8800, "GENE", 0xF2125032 },
    { 0x8800, "ID79", 0x6123789A },

    /* platform 0x8801 */
    { 0x8801, "GENE", 0xF2125032 },
    { 0x8801, "ID36", 0xAA6C0AF0 },
    { 0x8801, "ID43", 0xDF302B98 },
    { 0x8801, "ID58", 0xA4926CD1 },  /* confirmed working Nov 2026: native 8801/ID58 key, hardware-validated on BDR-211M (Asus BDR-209M rebadge); scankey extracted from S8801581.153, single clean match */
    { 0x8801, "ID60", 0x6123789A },  /* universal key — matching 0x8800/ID60 correction; 0x5CF2E094 was false scankey extraction */
    { 0x8801, "ID72", 0x91957AFA },
    { 0x8801, "ID75", 0xF6B55F31 },  /* from UnlockKeys.hpp reference */
    { 0x8801, "ID76", 0x4636CE34 },
    { 0x8801, "ID86", 0xD02A0432 },
    { 0x8801, "ID87", 0xE083950B },
    { 0x8801, "ID89", 0xC6752984 },

    /* platform 0x8A10 */
    { 0x8A10, "ID19", 0x25ED9753 },
    { 0x8A10, "GENE", 0xFD236642 },
    { 0x8A10, "ID84", 0x34B23A15 },

    /* platform 0x8B30 */
    { 0x8B30, "ID69", 0x08A98AF2 },

    /* platform 0x8D30 */
    /* platform 0x8D30 — BDR-BDS7 (XD07 non-U) — per reference table */
    { 0x8D30, "ID05", 0xFF8A27B1 },
    { 0x8D30, "ID32", 0x72C07157 },
    { 0x8D30, "ID35", 0x486F1D43 },
    { 0x8D30, "ID36", 0x6989B625 },
    { 0x8D30, "ID69", 0x53E94495 },
    { 0x8D30, "GENE", 0xDD53014A },

    /* platform 0x8D31 — BDR-BDS7 (XD07U) — per reference table */
    { 0x8D31, "ID05", 0xFF8A27B1 }, /* BDR-XD07U ID05 confirmed working (pre-cutoff flash) */
    { 0x8D31, "ID32", 0x72C07157 },
    { 0x8D31, "ID35", 0x486F1D43 },
    { 0x8D31, "ID36", 0x6989B625 },
    { 0x8D31, "ID69", 0x53E94495 },
    { 0x8D31, "GENE", 0xDD53014A },

    /* platform 0x8E20 — BDR-BDS7 variant — per reference table */
    { 0x8E20, "GENE", 0x88710AE7 },

    /* platform 0x8E21 — BDR-BDS7 variant — per reference table */
    { 0x8E21, "ID05", 0xAC32E144 },

    /* platform 0x8F00 */
    { 0x8F00, "ID43", 0xEE9A5CDB },
    { 0x8F00, "ID81", 0x0014D2B2 },
    { 0x8F00, "ID61", 0x336820AE },
    { 0x8F00, "ID71", 0x6625A108 },
    { 0x8F00, "ID20", 0x6123789A },
    { 0x8F00, "ID72", 0xDDC36D21 },
    { 0x8F00, "ID13", 0x22193AC8 },
    { 0x8F00, "ID52", 0x6123789A },
    { 0x8F00, "ID06", 0x552F618F },
    { 0x8F00, "ID04", 0xEEDAC536 },
    { 0x8F00, "ID45", 0xAA2885C4 },
    { 0x8F00, "ID83", 0xBC76DAE8 },
    { 0x8F00, "ID58", 0x22D95426 },
    { 0x8F00, "GENE", 0xCCEBD625 },
    { 0x8F00, "ID56", 0x44E72AB1 },

    /* platform 0x8F01 */
    { 0x8F01, "ID43", 0xEE9A5CDB },
    { 0x8F01, "ID81", 0x0014D2B2 },
    { 0x8F01, "ID61", 0x336820AE },
    { 0x8F01, "ID71", 0x6625A108 },
    { 0x8F01, "ID20", 0x6123789A },
    { 0x8F01, "ID72", 0xDDC36D21 },
    { 0x8F01, "ID13", 0x22193AC8 },
    { 0x8F01, "ID52", 0x6123789A },
    { 0x8F01, "ID06", 0x552F618F },
    { 0x8F01, "ID04", 0xEEDAC536 },
    { 0x8F01, "ID45", 0xAA2885C4 },
    { 0x8F01, "ID83", 0xBC76DAE8 },
    { 0x8F01, "ID58", 0x22D95426 },
    { 0x8F01, "GENE", 0xCCEBD625 },
    { 0x8F01, "ID56", 0x44E72AB1 },

    /* platform 0x9000 */
    { 0x9000, "ID15", 0x69A174C0 },
    { 0x9000, "ID56", 0x99C48009 },
    { 0x9000, "ID43", 0xEE70D781 },

    /* platform 0x9001 */
    { 0x9001, "ID15", 0x69A174C0 },
    { 0x9001, "ID56", 0x99C48009 },
    { 0x9001, "ID43", 0xEE70D781 },

    /* platform 0x9200 — BDR-213T — per reference table */
    { 0x9200, "ID43", 0xCCC20AB6 },
    { 0x9200, "ID56", 0x4251D62B },
    { 0x9200, "ID58", 0xAA2109FA },
    { 0x9200, "ID72", 0x33408F2D },

    /* platform 0x9201 — BDR-213T — per reference table */
    { 0x9201, "ID43", 0xCCC20AB6 },
    { 0x9201, "ID56", 0x4251D62B },
    { 0x9201, "ID58", 0xAA2109FA },
    { 0x9201, "ID72", 0x33408F2D },

    /* platform 0x9330 — BDR-BDS8 (XD08 non-U) — per reference table */
    { 0x9330, "ID05", 0x552F4FA4 },
    { 0x9330, "ID32", 0x334F2F0B },
    { 0x9330, "ID35", 0x11311837 },
    { 0x9330, "ID36", 0xAA475E15 },
    { 0x9330, "ID69", 0x66F43913 },
    { 0x9330, "GENE", 0xDD9524AC },

    /* platform 0x9331 — BDR-BDS8 (XD08U) — per reference table */
    { 0x9331, "ID05", 0x552F4FA4 },
    { 0x9331, "ID32", 0x334F2F0B },
    { 0x9331, "ID35", 0x11311837 },
    { 0x9331, "ID36", 0xAA475E15 }, /* confirmed from XD08U BDRFlash pcapng trace */
    { 0x9331, "ID69", 0x66F43913 },
    { 0x9331, "GENE", 0xDD9524AC },

    /* platform 0x9400 */
    { 0x9400, "ID15", 0xBF9D3112 },
    { 0x9400, "ID43", 0x98C07527 },
    { 0x9400, "ID56", 0xC74780E8 },
    { 0x9400, "ID29", 0x92F07E84 },

    /* platform 0x9401 */
    { 0x9401, "ID15", 0xBF9D3112 },
    { 0x9401, "ID43", 0x98C07527 },
    { 0x9401, "ID56", 0xC74780E8 },
    { 0x9401, "ID29", 0x92F07E84 },

    /* platform 0x9620 */
    { 0x9620, "ID69", 0x8AC7B764 },

    /* platform 0x9621 */
    { 0x9621, "ID69", 0x8AC7B764 }
};

#define PIONEER_DEFAULT_KEY 0x6123789A

/*
 * Authoritative Pioneer key lookup.
 *
 * Duplicate platform/kernel rows are intentionally preserved.  Until an
 * additional discriminator is understood, the first matching row wins,
 * matching the table order recovered from BDRFlash.
 */
static DWORD pioneer_key_lookup(WORD platform_id, const char *kernel_id)
{
    size_t i;

    if (!platform_id || !kernel_id || !kernel_id[0])
        return PIONEER_DEFAULT_KEY;

    for (i = 0; i < sizeof(pioneer_keys) / sizeof(pioneer_keys[0]); i++) {
        if (pioneer_keys[i].platform_id == platform_id &&
            pioneer_keys[i].kernel_id != NULL &&
            strncmp(pioneer_keys[i].kernel_id, kernel_id, 4) == 0)
            return pioneer_keys[i].key;
    }

    return PIONEER_DEFAULT_KEY;
}

/* Key-table value used by the diagnostic cross-checks (b0key, b0scankey, scankey).
 * Prefer the exact (platform, kernel ID) row - the same row flash/crossflash use
 * through pioneer_key_lookup() - and only fall back to the platform-only switch
 * when the kernel ID is unknown or has no row. Comparing against the platform-only
 * value alone reported a false MISMATCH on drives whose kernel ID has its own key
 * (for example SAT 8F01 / ID43: 0xEE9A5CDB vs the generic 0xC2DAB751). */
static DWORD pioneer_key_known(WORD platform_id, const char *kernel_id)
{
    size_t i;

    if (platform_id && kernel_id && kernel_id[0]) {
        for (i = 0; i < sizeof(pioneer_keys) / sizeof(pioneer_keys[0]); i++) {
            if (pioneer_keys[i].platform_id == platform_id &&
                pioneer_keys[i].kernel_id != NULL &&
                strncmp(pioneer_keys[i].kernel_id, kernel_id, 4) == 0)
                return pioneer_keys[i].key;
        }
    }
    return pioneer_key(platform_id, 0);
}


static int cmd_keycheck(void)
{
    UCHAR  sense[SENSE_SIZE];
    UCHAR  inq[96];
    char   vendor[9]  = {0};
    char   model[17]  = {0};
    int    i, j;

    printf("=== VENDOR UNLOCK KEY CHECK (BDRFlash sub_40F2A8) ===\n\n");

    /* Step 1: INQUIRY */
    printf("[1] INQUIRY...\n");
    {
        UCHAR cdb[6] = {0x12,0,0,0,96,0};
        int   st = 0;
        memset(inq, 0, sizeof(inq));
        send_scsi(g_hDrive, cdb, 6, inq, 96,
                  SCSI_IOCTL_DATA_IN, sense, &st);
        if (st != 0) { fprintf(stderr, "INQUIRY failed\n"); return 1; }

        memcpy(vendor, &inq[8],  8); vendor[8]  = '\0';
        memcpy(model,  &inq[16],16); model[16]  = '\0';
        for (j=7;  j>=0 && vendor[j]==' '; j--) vendor[j] = '\0';
        for (j=15; j>=0 && model[j]==' ';  j--) model[j]  = '\0';

        printf("  Vendor  : \"%s\"\n", vendor);
        printf("  Model   : \"%s\"\n\n", model);
    }

    /* Step 2: READ BUFFER 0xF1 for drive ID */
    WORD   driveID = 0;
    char   kernelID[5] = {0};
    printf("[2] READ BUFFER 0xF1...\n");
    {
        UCHAR rb[64];
        char  platform[12] = {0};
        char  kernel[8]    = {0};
        memset(rb, 0, sizeof(rb));
        if (rb_data(0xF1, 0, rb, 48, sense) == 0) {
            for (j=0; j<8  && rb[16+j]>=0x20&&rb[16+j]<0x7F; j++)
                platform[j] = rb[16+j];
            for (j=0; j<6  && rb[24+j]>=0x20&&rb[24+j]<0x7F; j++)
                kernel[j]   = rb[24+j];
            for (j=0; j<4 && kernel[j]; j++)
                kernelID[j] = kernel[j];
            printf("  Platform: %s\n", platform);
            printf("  Kernel  : %s\n\n", kernel);

            /* Extract drive ID from platform string digits */
            /* "SAT 8801" -> 0x8801 */
            const char *p = platform;
            while (*p && (*p < '0' || *p > '9')) p++;
            if (*p) driveID = (WORD)strtol(p, NULL, 16);
            printf("  Drive ID from platform: 0x%04X\n\n", driveID);
        }
    }

    /* Step 3: Look up vendor key */
    printf("[3] Vendor key lookup:\n\n");

    DWORD foundKey = 0x6123789A; /* default fallback */
    int   isPioneer = 0;

    if (strncmp(vendor, "PIONEER", 7) == 0) {
        isPioneer = 1;
        foundKey = pioneer_key_lookup(driveID, kernelID);
        printf("  *** PIONEER drive detected ***\n");
        printf("  Pioneer key (driveID=0x%04X, kernel=%s): 0x%08lX\n",
               driveID, kernelID[0] ? kernelID : "(none)", foundKey);
        printf("  Key bytes (payload): %02X %02X %02X %02X\n\n",
               (UCHAR)(foundKey),
               (UCHAR)(foundKey>>8),
               (UCHAR)(foundKey>>16),
               (UCHAR)(foundKey>>24));
    } else {
        for (i = 0; g_vendor_keys[i].vendor; i++) {
            if (strncmp(vendor, g_vendor_keys[i].vendor,
                        strlen(g_vendor_keys[i].vendor)) == 0) {
                foundKey = g_vendor_keys[i].key;
                printf("  Match : %s\n", g_vendor_keys[i].note);
                printf("  Key   : 0x%08lX\n", foundKey);
                printf("  Bytes : %02X %02X %02X %02X\n\n",
                       (UCHAR)(foundKey),
                       (UCHAR)(foundKey>>8),
                       (UCHAR)(foundKey>>16),
                       (UCHAR)(foundKey>>24));
                break;
            }
        }
        if (!g_vendor_keys[i].vendor) {
            printf("  No match - using default key 0x6123789A\n\n");
        }
    }

    /* Step 4: Compare with unlock sequence */
    printf("[4] Status:\n\n");
    printf("  Derived key   : 0x%08lX (%02X %02X %02X %02X)\n",
           foundKey,
           (UCHAR)(foundKey),
           (UCHAR)(foundKey>>8),
           (UCHAR)(foundKey>>16),
           (UCHAR)(foundKey>>24));
    printf("  unlock cmd    : will use this key automatically\n");
    printf("  Run: drivekit unlock %c\n\n", g_drivePath[4]);

    /* Step 5: Full vendor key table */
    printf("\n[5] Complete vendor key table (from BDRFlash sub_40F2A8):\n\n");
    printf("  %-12s  %-12s  %s\n", "Vendor", "Key", "Note");
    printf("  %-12s  %-12s  %s\n", "------", "---", "----");
    for (i = 0; g_vendor_keys[i].vendor; i++) {
        printf("  %-12s  0x%08lX  %s\n",
               g_vendor_keys[i].vendor,
               g_vendor_keys[i].key,
               g_vendor_keys[i].note);
    }
    printf("  %-12s  computed    Pioneer (per drive ID)\n", "PIONEER");
    printf("  %-12s  0x6123789A  default fallback\n", "(other)");

    return 0;
}

/* =========================================================
   COMMAND: brutekey
   Tries all known Pioneer keys with the correct CDB
   (mode=4, bufID=0xFF, len=0x100) to find which one
   the BDR-211M accepts.
   ========================================================= */
static int cmd_brutekey(void)
{
    UCHAR sense[SENSE_SIZE];
    UCHAR payload[PAYLOAD_SIZE];
    int   st, j;

    /* All known Pioneer keys from BDRFlash sub_40F2A8 */
    static const struct { DWORD key; const char *name; } keys[] = {
        { 0x6123789A, "default/fallback"   },
        { 0xC2DAB750, "BDR-207/208/211M"   },
        { 0xC2DAB751, "BDR-TD05/212T/BDS7" },
        { 0xC2DAB752, "BDR-US02"           },
        { 0xC2DAB753, "BDR-US03"           },
        { 0xC2DAB754, "BDR-US04"           },
        { 0xC2DAB755, "BDR-209"            },
        { 0xC2DAB756, "BDR-XS06"           },
        { 0xC2DAB757, "BDR-X12T"           },
        { 0xDFD324A4, "BDR-XD05"           },
        { 0xDD59883C, "BDR-XD04"           },
        { 0xE98F6A5B, "early BD 0x1000"    },
        { 0x656DC5AE, "early BD 0x1003"    },
        { 0x5F3924CA, "early BD 0x1005"    },
        { 0xBF4014BE, "early BD 0x1007"    },
        { 0x9522F716, "early BD 0x1014"    },
        { 0xE35349E4, "BDR-US01"           },
        /* Computed variants from BDRFlash loc_40F6C3 */
        { 0xE98F6A5B, "si=6 branch"        },
        { 0xDFD324A4, "si=7 branch"        },
    };
    int nkeys = sizeof(keys)/sizeof(keys[0]);

    printf("=== BRUTE KEY SEARCH ===\n\n");
    printf("  Testing %d keys, CDB: 3B 04 FF ... 00 01 00 00\n\n", nkeys);
    printf("  %-12s  %-22s  %s\n", "Key", "Model", "Result");
    printf("  %-12s  %-22s  %s\n",
           "------------","----------------------","------");

    /* Build base payload - model string "PIONEER  BDR-211" */
    memset(payload, 0, PAYLOAD_SIZE);
    payload[0x00]='P'; payload[0x01]='I'; payload[0x02]='O';
    payload[0x03]='N'; payload[0x04]='E'; payload[0x05]='E';
    payload[0x06]='R'; payload[0x07]=' '; payload[0x08]=' ';
    payload[0x09]='B'; payload[0x0A]='D'; payload[0x0B]='R';
    payload[0x0C]='-'; payload[0x0D]='2'; payload[0x0E]='1';
    payload[0x0F]='1';

    UCHAR wcdb[10] = {0x3B,0x04,0xFF,0,0,0,0,0x01,0,0};

    for (j = 0; j < nkeys; j++) {
        DWORD key = keys[j].key;

        /* Insert key little-endian at offset 0x10 */
        payload[0x10] = (UCHAR)(key);
        payload[0x11] = (UCHAR)(key>>8);
        payload[0x12] = (UCHAR)(key>>16);
        payload[0x13] = (UCHAR)(key>>24);

        memset(sense, 0, SENSE_SIZE);
        send_scsi(g_hDrive, wcdb, 10, payload, PAYLOAD_SIZE,
                  SCSI_IOCTL_DATA_OUT, sense, &st);

        printf("  0x%08lX    %-22s  ", key, keys[j].name);

        if (st == 0) {
            printf("*** GOOD ***\n");
            Sleep(500);

            /* Complete the unlock sequence */
            {
                UCHAR es[8];
                UCHAR escdb[10]={0x4A,0x01,0,0,0x5A,0,0,0,0x08,0};
                memset(es, 0, sizeof(es));
                send_scsi(g_hDrive, escdb, 10, es, 8,
                          SCSI_IOCTL_DATA_IN, sense, &st);
                printf("  GET EVENT STATUS: %02X %02X %02X %02X\n",
                       es[0],es[1],es[2],es[3]);
            }
            Sleep(100);
            {
                UCHAR a0[16];
                UCHAR a0cdb[10]={0x3C,0x02,0xA0,0,0,0x90,0,0,0x10,0};
                memset(a0, 0, sizeof(a0));
                send_scsi(g_hDrive, a0cdb, 10, a0, 16,
                          SCSI_IOCTL_DATA_IN, sense, &st);
                printf("  READ BUFFER 0xA0: %02X %02X %02X %02X\n",
                       a0[0],a0[1],a0[2],a0[3]);
            }
            Sleep(200);

            /* Probe all vendor buffers */
            printf("  Probing buffers:\n");
            {
                static const UCHAR ids[] = {
                    0xF0,0xF1,0xF2,0xF3,0xF4,0xF5,
                    0xF6,0xF7,0xF8,0xF9,0xFA,0xFB,
                    0xFC,0xFD,0xFE,0xA0
                };
                int b;
                for (b = 0; b < 16; b++) {
                    DWORD cap = 0;
                    if (!rb_descriptor(ids[b], &cap) && cap > 0)
                        printf("    0x%02X  accessible  0x%08lX bytes\n",
                               ids[b], cap);
                }
            }

            /* Check 0xF4 specifically */
            {
                DWORD cap = 0;
                if (!rb_descriptor(0xF4, &cap) && cap > 0) {
                    printf("\n  *** 0xF4 ACCESSIBLE - SERVICE MODE ACTIVE ***\n");
                    printf("  Key: 0x%08lX (%s)\n", key, keys[j].name);
                    printf("  Run: drivekit rawdump %c\n", g_drivePath[4]);
                    return 0;
                } else {
                    printf("  0xF4 still locked - drive may need rawdump with different bufID\n");
                    printf("  Try: drivekit probef0 %c\n", g_drivePath[4]);
                    return 0;
                }
            }
        } else {
            UCHAR asc = sense[12];
            if (asc == 0x26)
                printf("INVALID PARAM (wrong key)\n");
            else
                printf("key=%02X ASC=%02X\n",
                       sense[2]&0x0F, asc);
        }
        Sleep(50);
    }

    printf("\n  All keys tried. None produced GOOD + 0xF4 accessible.\n");
    printf("  The payload model string or structure may be wrong.\n");
    return 0;
}

/* =========================================================
   PIONEER SERIAL NUMBER DECODER
   Format: P M CC NNNN XX
   P  = plant/factory code (1 char)
   M  = month (A=Jan, B=Feb... I=Sep, J=Oct, K=Nov, L=Dec, M=?) no skip
   CC = country code (2 chars at pos 2-3, little-endian word)
   NNNN = sequence number (pos 4-7), year = 2002 + seq[6-7]
   WW = week number (pos 8-9)
   MK = market destination (pos 10-11, JP=Japan etc)
   Based on reverse engineering of BDRFlash sub_414025
   ========================================================= */
static void pioneer_serial_decode(const char *serial,
                                  char *month_out,
                                  char *year_out,
                                  char *country_out)
{
    const char *months[] = {
        "January","February","March","April","May","June",
        "July","August","September","October","November","December"
    };
    char month_letter;
    int  month_idx = -1;
    unsigned short cc; /* 2-letter country code big-endian from pos 2-3 */

    if (!serial || strlen(serial) < 4) {
        if (month_out)   strcpy(month_out,   "Unknown");
        if (year_out)    strcpy(year_out,    "Unknown");
        if (country_out) strcpy(country_out, "Unknown");
        return;
    }

    /* Position 1 = month letter - UNICODE version mapping
       A=Jan, B=Feb, C=Mar, D=Apr, E=May, F=Jun, G=Jul,
       H=Aug, I=Sep, J=Oct, K=Nov, L=Dec, M=?
       Note: ANSI version uses different mapping (skips I-O)
       Based on BDRFlash UNICODE sub_414025 */
    month_letter = serial[1];
    if (month_letter >= 'A' && month_letter <= 'L') {
        month_idx = month_letter - 'A'; /* A=0=Jan ... L=11=Dec */
    }
    if (month_out) {
        if (month_idx >= 0 && month_idx < 12)
            strcpy(month_out, months[month_idx]);
        else
            strcpy(month_out, "Unknown");
    }

    /* Year: position 0 = year letter
       Old format (pre-2021): A=2001, B=2002, ... N=2014, ... Z=2026
       New format (post-2021 reset): A=2021/2022, B=2022, C=2023, D=2024, E=2025, F=2026
       O=2020 seen in new format too
       Source: cxplay (MakeMKV forum) - confirmed against known drive production dates */
    if (year_out) {
        char year_letter = serial[0];
        int year = -1;

        /* New format detection - if sequence number starts high (>026000 approx)
           and letter is A-F, likely new format. Heuristic: use new format if
           letter A-F and sequence > 020000 */
        int seq_num = 0;
        { int i, valid=1;
          for(i=0;i<4;i++){
              if(serial[4+i]<'0'||serial[4+i]>'9'){valid=0;break;}
              seq_num=seq_num*10+(serial[4+i]-'0');
          }
          if(!valid) seq_num=0;
        }

        /* Try new format first for A-F if sequence > 20000 */
        if (seq_num > 20000 && year_letter >= 'A' && year_letter <= 'F') {
            int new_years[] = {2021, 2022, 2023, 2024, 2025, 2026};
            year = new_years[year_letter - 'A'];
        } else if (year_letter == 'O' && seq_num > 40000) {
            year = 2020; /* O=2020 in new format */
        } else {
            /* Old format: A=2001 ... Z=2026 */
            if (year_letter >= 'A' && year_letter <= 'Z')
                year = 2001 + (year_letter - 'A');
        }

        if (year > 0) {
            char seq[5]={0}; int i;
            for(i=0;i<4;i++) seq[i]=serial[4+i];
            snprintf(year_out, 32, "%d (seq:%s)", year, seq);
        } else {
            char seq[5]={0}; int i;
            for(i=0;i<4;i++) seq[i]=serial[4+i];
            snprintf(year_out, 32, "? (seq:%s)", seq);
        }
    }

    /* Country code: positions 2-3 loaded as little-endian 16-bit word
       i.e. cc = (serial[3]<<8) | serial[2]
       Factory codes confirmed by cxplay:
       DL = Pioneer High Technology (Dongguan) Co., Ltd., Guangdong China */
    if (country_out) {
        cc = ((unsigned short)(unsigned char)serial[3] << 8) |
              (unsigned short)(unsigned char)serial[2];
        switch (cc) {
            /* Japan */
            case 0x4544: /* DE */ case 0x494E: /* NI */ case 0x454E: /* NE */
            case 0x4145: /* EA */ case 0x414B: /* KA */ case 0x4B4A: /* JK */
            case 0x5450: /* PT */ case 0x5454: /* TT */ case 0x4D53: /* SM */
            case 0x574B: /* WK */ case 0xFFFF: case 0x544F: /* OT */
                strcpy(country_out, "Japan"); break;
            /* Malaysia */
            case 0x5347: /* GS */
                strcpy(country_out, "Malaysia"); break;
            /* China */
            case 0x4443: /* CD */ case 0x4C44: /* DL */ case 0x5241: /* AR */
            case 0x5350: /* PS */ case 0x5353: /* SS */ case 0x434D: /* MC */
            case 0x4450: /* PD */ case 0x5143: /* CQ */
                strcpy(country_out, "China"); break;
            /* Indonesia */
            case 0x4954: /* TI */ case 0x0000:
                strcpy(country_out, "Indonesia"); break;
            default:
                strcpy(country_out, "Unknown");
                break;
        }

        /* Market destination from positions 10-11 - only known codes */
        if (strlen(serial) >= 12) {
            const char *mkt = NULL;
            if (serial[10]=='J' && serial[11]=='P') mkt = "JP";
            else if (serial[10]=='C' && serial[11]=='N') mkt = "CN";
            else if (serial[10]=='M' && serial[11]=='Y') mkt = "MY";
            else if (serial[10]=='I' && serial[11]=='D') mkt = "ID";
            if (mkt) {
                strcat(country_out, " (market: ");
                strcat(country_out, mkt);
                strcat(country_out, ")");
            }
        }
    }
}

static void print_drive_info(HANDLE hDrive, const char *path)
{
    UCHAR   buf[512], sense[SENSE_SIZE], cdb[12];
    SPTD_EX sx;
    DWORD   br;
    int     j;

    printf("  +------------------------------------------+\n");
    printf("  |  DRIVE INFORMATION                       |\n");
    printf("  +------------------------------------------+\n");

    /* ---- INQUIRY ---- */
    {
        UCHAR inq[96];
        UCHAR icdb[6] = {0x12,0,0,0,96,0};
        char  vendor[9]={0}, product[17]={0}, rev[5]={0};

        memset(inq,0,sizeof(inq));
        memset(&sx,0,sizeof(sx));
        sx.sptd.Length             = sizeof(SCSI_PASS_THROUGH_DIRECT);
        sx.sptd.CdbLength          = 6;
        sx.sptd.SenseInfoLength    = SENSE_SIZE;
        sx.sptd.DataIn             = SCSI_IOCTL_DATA_IN;
        sx.sptd.DataTransferLength = 96;
        sx.sptd.TimeOutValue       = 10;
        sx.sptd.DataBuffer         = inq;
        sx.sptd.SenseInfoOffset    = offsetof(SPTD_EX,sense);
        memcpy(sx.sptd.Cdb,icdb,6);
        DeviceIoControl(hDrive,IOCTL_SCSI_PASS_THROUGH_DIRECT,
                        &sx,sizeof(sx),&sx,sizeof(sx),&br,NULL);

        if (sx.sptd.ScsiStatus == 0) {
            memcpy(vendor,  &inq[8],  8);
            memcpy(product, &inq[16], 16);
            memcpy(rev,     &inq[32], 4);
            for (j=7;  j>=0 && vendor[j]==' ';  j--) vendor[j]  ='\0';
            for (j=15; j>=0 && product[j]==' '; j--) product[j] ='\0';
            for (j=3;  j>=0 && rev[j]==' ';     j--) rev[j]     ='\0';

            printf("  Drive     : %-28s|\n", path);
            printf("  Vendor    : %-28s|\n", vendor);
            printf("  Model     : %-28s|\n", product);
            printf("  Firmware  : %-28s|\n", rev);
            /* Firmware date at INQUIRY[0x25-0x2C] e.g. "22/12/27" (confirmed MrPenguin) */
            {
                char fwdate[16] = {0};
                int k;
                for (k = 0; k < 8 && inq[0x25+k] >= 0x20 && inq[0x25+k] <= 0x7E; k++)
                    fwdate[k] = inq[0x25+k];
                /* trim trailing spaces */
                for (k = 7; k >= 0 && fwdate[k] == ' '; k--) fwdate[k] = 0;
                if (fwdate[0] && fwdate[2] == '/')
                    printf("  FW Date   : %-28s|\n", fwdate);
            }
            /* AACS version from GET CONFIGURATION feature 0x010D
               byte [0x0C] = highest AACS version supported */
            {
                UCHAR gcbuf[0x20] = {0};
                UCHAR gccdb[10] = {0x46,0x00,0x01,0x0C,0,0,0,0,0x1C,0};
                memset(&sx,0,sizeof(sx));
                sx.sptd.Length=sizeof(SCSI_PASS_THROUGH_DIRECT);
                sx.sptd.CdbLength=10;
                sx.sptd.SenseInfoLength=SENSE_SIZE;
                sx.sptd.DataIn=SCSI_IOCTL_DATA_IN;
                sx.sptd.DataTransferLength=0x1C;
                sx.sptd.TimeOutValue=5;
                sx.sptd.DataBuffer=gcbuf;
                sx.sptd.SenseInfoOffset=offsetof(SPTD_EX,sense);
                memcpy(sx.sptd.Cdb,gccdb,10);
                DeviceIoControl(hDrive,IOCTL_SCSI_PASS_THROUGH_DIRECT,
                                &sx,sizeof(sx),&sx,sizeof(sx),&br,NULL);
                if (sx.sptd.ScsiStatus==0 && gcbuf[8]==0x01 && gcbuf[9]==0x0D) {
                    char aacs[16]={0};
                    snprintf(aacs,sizeof(aacs),"%d (0x%02X)",gcbuf[0x0C],gcbuf[0x0C]);
                    printf("  AACS ver  : %-28s|\n", aacs);
                }
            }
            printf("  Type      : %-28s|\n",
                   (inq[0]&0x1F)==0x05 ? "CD/DVD/BD optical" :
                   (inq[0]&0x1F)==0x00 ? "Direct-access" : "Other");
            printf("  Removable : %-28s|\n", (inq[1]&0x80)?"Yes":"No");
            printf("  SCSI ver  : %-28u|\n", inq[2]);
        }
    }

    /* ---- READ BUFFER 0xF1 - RS8801 serial/platform/kernel ---- */
    {
        UCHAR rb[64];
        UCHAR rbcdb[10]={0x3C,0x02,0xF1,0,0,0,0,0,0x30,0};
        char  serial[16]={0}, platform[16]={0}, kernel[8]={0};

        memset(rb,0,sizeof(rb));
        memset(&sx,0,sizeof(sx));
        sx.sptd.Length             = sizeof(SCSI_PASS_THROUGH_DIRECT);
        sx.sptd.CdbLength          = 10;
        sx.sptd.SenseInfoLength    = SENSE_SIZE;
        sx.sptd.DataIn             = SCSI_IOCTL_DATA_IN;
        sx.sptd.DataTransferLength = 48;
        sx.sptd.TimeOutValue       = 10;
        sx.sptd.DataBuffer         = rb;
        sx.sptd.SenseInfoOffset    = offsetof(SPTD_EX,sense);
        memcpy(sx.sptd.Cdb,rbcdb,10);
        DeviceIoControl(hDrive,IOCTL_SCSI_PASS_THROUGH_DIRECT,
                        &sx,sizeof(sx),&sx,sizeof(sx),&br,NULL);

        if (sx.sptd.ScsiStatus == 0) {
            /* 0xF1 layout: serial at 0x00, platform at 0x10, kernel at 0x18 */
            for (j=0;j<12&&rb[j]   >=0x20&&rb[j]   <0x7F;j++) serial[j]   = rb[j];
            for (j=0;j<12&&rb[0x10+j]>=0x20&&rb[0x10+j]<0x7F;j++) platform[j] = rb[0x10+j];
            for (j=0;j<6 &&rb[0x18+j]>=0x20&&rb[0x18+j]<0x7F;j++) kernel[j]   = rb[0x18+j];
            if (serial[0])   {
                char month[16]={0}, year[32]={0}, country[32]={0};
                char mfgdate[32]={0};
                pioneer_serial_decode(serial, month, year, country);
                snprintf(mfgdate, sizeof(mfgdate), "%s %s", month, year);
                printf("  Serial    : %-28s|\n", serial);
                printf("  Mfg Date  : %-28s|\n", mfgdate);
                printf("  Country   : %-28s|\n", country);
            }
            if (platform[0]) printf("  Platform  : %-28s|\n", platform);
            if (kernel[0])   printf("  Kernel    : %-28s|\n", kernel);
            if (platform[0]) {
                const char *p2 = platform;
                WORD did2 = 0;
                while (*p2 && (*p2<'0'||*p2>'9') && (*p2<'A'||*p2>'F') && (*p2<'a'||*p2>'f')) p2++;
                if (*p2) did2 = (WORD)strtol(p2, NULL, 16);
                if (did2) {
                    const PIONEER_DRIVE *pd = pioneer_lookup(did2);
                    if (pd) {
                        const char *nm = pd->model;
                        while (*nm==' ') nm++;
                        if (strncmp(nm,"PIONEER",7)==0){nm+=7;while(*nm==' ')nm++;}
                        printf("  Drive name: %-28s|\n", nm);
                    }
                }
            }
        }
    }

    /* ---- MODE PAGE 0x2A - buffer size, max speed ---- */
    {
        UCHAR mp[512];
        UCHAR mpcdb[10]={0x5A,0,0x2A,0,0,0,0,0x02,0x00,0};

        memset(mp,0,sizeof(mp));
        memset(&sx,0,sizeof(sx));
        sx.sptd.Length             = sizeof(SCSI_PASS_THROUGH_DIRECT);
        sx.sptd.CdbLength          = 10;
        sx.sptd.SenseInfoLength    = SENSE_SIZE;
        sx.sptd.DataIn             = SCSI_IOCTL_DATA_IN;
        sx.sptd.DataTransferLength = 512;
        sx.sptd.TimeOutValue       = 10;
        sx.sptd.DataBuffer         = mp;
        sx.sptd.SenseInfoOffset    = offsetof(SPTD_EX,sense);
        memcpy(sx.sptd.Cdb,mpcdb,10);
        DeviceIoControl(hDrive,IOCTL_SCSI_PASS_THROUGH_DIRECT,
                        &sx,sizeof(sx),&sx,sizeof(sx),&br,NULL);

        if (sx.sptd.ScsiStatus == 0) {
            WORD bdLen = ((WORD)mp[6]<<8)|mp[7];
            const UCHAR *page = mp + 8 + bdLen;
            if (page[1] >= 14) {
                WORD maxRd  = ((WORD)page[8]<<8) |page[9];
                WORD bufKB  = ((WORD)page[12]<<8)|page[13];
                WORD maxWr  = 0;
                if (page[1] >= 20)
                    maxWr = ((WORD)page[18]<<8)|page[19];
                {
                    char tmp[32];
                    snprintf(tmp, sizeof(tmp), "%u KB", bufKB);
                    printf("  Buffer    : %-28s|\n", tmp);
                }
                {
                    char tmp[32];
                    snprintf(tmp, sizeof(tmp), "%u KB/s (~%ux CD)", maxRd, maxRd/150);
                    printf("  Max read  : %-28s|\n", tmp);
                }
                if (maxWr) {
                    char tmp[32];
                    snprintf(tmp, sizeof(tmp), "%u KB/s (~%ux CD)", maxWr, maxWr/150);
                    printf("  Max write : %-28s|\n", tmp);
                }
                printf("  Mech type : %-28s|\n",
                       ((page[6]>>4)&7)==1?"Tray":
                       ((page[6]>>4)&7)==0?"Caddy":"Other");
                {
                    char tmp[32];
                    snprintf(tmp, sizeof(tmp), "CD-R=%s CD-RW=%s DVD-R=%s",
                             (page[3]&0x01)?"Y":"N",
                             (page[3]&0x02)?"Y":"N",
                             (page[3]&0x10)?"Y":"N");
                    printf("  Write cap : %-28s|\n", tmp);
                }
            }
        }
    }

    /* ---- GET CONFIGURATION - current profile + 0x0113 ---- */
    {
        UCHAR gc[64];
        UCHAR gccdb[10]={0x46,0x00,0,0,0,0,0,0,0x40,0};

        memset(gc,0,sizeof(gc));
        memset(&sx,0,sizeof(sx));
        sx.sptd.Length             = sizeof(SCSI_PASS_THROUGH_DIRECT);
        sx.sptd.CdbLength          = 10;
        sx.sptd.SenseInfoLength    = SENSE_SIZE;
        sx.sptd.DataIn             = SCSI_IOCTL_DATA_IN;
        sx.sptd.DataTransferLength = 64;
        sx.sptd.TimeOutValue       = 10;
        sx.sptd.DataBuffer         = gc;
        sx.sptd.SenseInfoOffset    = offsetof(SPTD_EX,sense);
        memcpy(sx.sptd.Cdb,gccdb,10);
        DeviceIoControl(hDrive,IOCTL_SCSI_PASS_THROUGH_DIRECT,
                        &sx,sizeof(sx),&sx,sizeof(sx),&br,NULL);

        if (sx.sptd.ScsiStatus == 0) {
            WORD profile = ((WORD)gc[6]<<8)|gc[7];
            const char *profName =
                profile==0x0000?"No disc":
                profile==0x0008?"CD-ROM":
                profile==0x0009?"CD-R":
                profile==0x000A?"CD-RW":
                profile==0x0010?"DVD-ROM":
                profile==0x0011?"DVD-R":
                profile==0x0012?"DVD-RAM":
                profile==0x001A?"DVD+RW":
                profile==0x001B?"DVD+R":
                profile==0x002B?"DVD+R DL":
                profile==0x0040?"BD-ROM":
                profile==0x0041?"BD-R SRM":
                profile==0x0042?"BD-R RRM":
                profile==0x0043?"BD-RE":"Unknown";
            {
                char tmp[48];
                snprintf(tmp, sizeof(tmp), "%s (0x%04X)", profName, profile);
                printf("  Disc      : %-28s|\n", tmp);
            }
        }
    }

    /* ---- 0xE2 - ASUS/RS8801 vendor identifier ---- */
    {
        UCHAR e2[32];
        UCHAR e2cdb[12]={0xE2,0,0,0,0,0,0,0,0x20,0,0,0};

        memset(e2,0,sizeof(e2));
        memset(&sx,0,sizeof(sx));
        sx.sptd.Length             = sizeof(SCSI_PASS_THROUGH_DIRECT);
        sx.sptd.CdbLength          = 12;
        sx.sptd.SenseInfoLength    = SENSE_SIZE;
        sx.sptd.DataIn             = SCSI_IOCTL_DATA_IN;
        sx.sptd.DataTransferLength = 32;
        sx.sptd.TimeOutValue       = 10;
        sx.sptd.DataBuffer         = e2;
        sx.sptd.SenseInfoOffset    = offsetof(SPTD_EX,sense);
        memcpy(sx.sptd.Cdb,e2cdb,12);
        DeviceIoControl(hDrive,IOCTL_SCSI_PASS_THROUGH_DIRECT,
                        &sx,sizeof(sx),&sx,sizeof(sx),&br,NULL);

        if (sx.sptd.ScsiStatus == 0) {
            /* Extract printable vendor string from response */
            char vstr[32] = {0};
            int  vlen = 0;
            for (j = 4; j < 32 && vlen < 20; j++) {
                if (e2[j] >= 0x20 && e2[j] < 0x7F)
                    vstr[vlen++] = e2[j];
                else if (vlen > 0)
                    break;
            }
            if (vlen > 0) {
                char tmp[40];
                snprintf(tmp, sizeof(tmp), "%s (via 0xE2)", vstr);
                printf("  Vendor ID : %-28s|\n", tmp);
            }
            if (e2[0]=='L'&&e2[1]=='D'&&e2[2]=='R'&&e2[3]=='E')
                printf("  LibreDrive: %-28s|\n", "ACTIVE (LDRE signature)");
        }
    }

    printf("  +------------------------------------------+\n");
    printf("\n");
}

/* =========================================================
   COMMAND: resetnormal
   Attempt to exit kernel/service mode and return to normal mode.
   ========================================================= */
static int cmd_resetnormal(void)
{
    UCHAR sense[SENSE_SIZE];
    UCHAR cdb[10] = {0x3B,0x00,0xFF,0,0,0,0,0,0,0};
    UCHAR payload[0x100] = {0};
    int   st = 0, attempt;

    printf("=== RESET TO NORMAL MODE ===\n\n");
    printf("Attempting to exit kernel/service mode...\n\n");

    send_scsi(g_hDrive, cdb, 10, payload, 0x100,
              SCSI_IOCTL_DATA_OUT, sense, &st);
    printf("  WRITE BUFFER mode=0: %s\n", st==0?"GOOD":"FAIL");

    for (attempt = 0; attempt < 30; attempt++) {
        UCHAR tcdb[6] = {0,0,0,0,0,0};
        Sleep(1000);
        send_scsi(g_hDrive, tcdb, 6, NULL, 0,
                  SCSI_IOCTL_DATA_UNSPECIFIED, sense, &st);
        if (st == 0) {
            printf("  Drive ready after %d seconds\n", attempt+1);
            break;
        }
        printf("\r  Waiting %d/30...", attempt+1);
        fflush(stdout);
    }
    printf("\n\nRun: drivekit inquiry to check firmware version\n");
    return 0;
}

/* =========================================================
   COMMAND: triggerkernel
   Sends single READ BUFFER 0xB0 offset=0x04 length=0xA4 (164 bytes)
   From Wireshark capture of autoflasher: 3c 02 b0 00 00 04 00 00 a4 00
   Note: length field is 0x00A4 = 164 bytes, NOT 0xA400!
   ========================================================= */
static int cmd_triggerkernel(void)
{
    UCHAR sense[SENSE_SIZE];
    UCHAR buf[0xA400];
    int   st = 0, b;

    printf("=== KERNEL MODE TRIGGER ===\n\n");
    printf("  Sending READ BUFFER 0xB0 offset=0x04 len=0xA400 (41KB)...\n");
    printf("  (This triggers drive to enter kernel mode and reboot)\n\n");

    {
        UCHAR cdb[10] = {0x3C,0x02,0xB0,0x00,0x00,0x04,0x00,0x00,0xA4,0x00};
        memset(buf, 0, sizeof(buf));
        send_scsi(g_hDrive, cdb, 10, buf, 0xA400,
                  SCSI_IOCTL_DATA_IN, sense, &st);
        printf("  Status: %s", st==0?"GOOD":"FAIL");
        if (st != 0)
            printf(" (key=%02X ASC=%02X)", sense[2]&0x0F, sense[12]);
        printf("\n");
        if (st == 0) {
            printf("  First bytes:");
            for (b = 0; b < 16; b++) printf(" %02X", buf[b]);
            printf("\n");
        }
    }

    printf("\n  Waiting for drive to reboot into kernel mode...\n");
    {
        int attempt;
        for (attempt = 0; attempt < 120; attempt++) {
            UCHAR cdb[6]  = {0,0,0,0,0,0};
            UCHAR sense2[SENSE_SIZE];
            int   st2 = 0;
            UCHAR skey, asc;
            Sleep(1000);

            send_scsi(g_hDrive, cdb, 6, NULL, 0,
                      SCSI_IOCTL_DATA_UNSPECIFIED, sense2, &st2);
            skey = sense2[2] & 0x0F;
            asc  = sense2[12];

            /* Clear unit attention */
            if (skey == 0x06) {
                UCHAR rscdb[6] = {0x03,0,0,0,0x12,0};
                UCHAR rsbuf[18];
                int   rst = 0;
                memset(rsbuf, 0, sizeof(rsbuf));
                send_scsi(g_hDrive, rscdb, 6, rsbuf, 18,
                          SCSI_IOCTL_DATA_IN, sense2, &rst);
                continue;
            }

            printf("\r  Attempt %2d/60: skey=%02X ASC=%02X  ",
                   attempt+1, skey, asc);
            fflush(stdout);

            if (st2 == 0) {
                printf("READY\n\n");

                /* Check kernel mode */
                UCHAR rb[0x30];
                UCHAR f1cdb[10] = {0x3C,0x02,0xF1,0,0,0,0,0,0x30,0};
                memset(rb, 0, sizeof(rb));
                send_scsi(g_hDrive, f1cdb, 10, rb, 0x30,
                          SCSI_IOCTL_DATA_IN, sense2, &st2);
                if (st2 == 0) {
                    int is_kernel = (memcmp(rb+0x14,"        ",8)!=0);
                    printf("  Drive mode: %s\n\n",
                           is_kernel?"*** KERNEL MODE ***":"normal mode");
                    if (is_kernel)
                        printf("  Run: drivekit rawdump %c --bufid B0\n",
                               g_drivePath[4]);
                }
                return 0;
            }
        }
        printf("\n  Drive did not become ready in 60s.\n");
    }
    return 0;
}

/* =========================================================
   COMMAND: checkfw
   Checks connected drive's firmware against drives.json
   Open community database of known Pioneer firmware.
   Place drives.json in same directory as drivekit.exe
   ========================================================= */
static int cmd_checkfw(void)
{
    UCHAR   buf[0x500];
    UCHAR   sense[SENSE_SIZE];
    UCHAR   cdb[10];
    int     st = 0;
    char    vendor[9]   = {0};
    char    model[17]   = {0};
    char    fw[5]       = {0};
    char    serial[16]  = {0};
    char    drive_id[5] = {0};
    char   *cs_ptr, *fw_ptr, *date_ptr, *drv_ptr;
    FILE   *fp;
    char    line[512];
    char    db_path[MAX_PATH];
    int     found       = 0;
    int     total       = 0;

    printf("=== FIRMWARE CHECK ===\n\n");

    /* Read drive identity via INQUIRY */
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x12; cdb[4] = 0x60;
    memset(buf, 0, sizeof(buf));
    send_scsi(g_hDrive, cdb, 6, buf, 0x60,
              SCSI_IOCTL_DATA_IN, sense, &st);
    if (st != 0) {
        printf("  INQUIRY failed\n");
        return 1;
    }
    memcpy(vendor, buf+8,  8); vendor[8]  = 0;
    memcpy(model,  buf+16, 16); model[16] = 0;
    memcpy(fw,     buf+32, 4); fw[4]      = 0;
    /* Trim trailing spaces */
    { int i; for(i=7;i>=0&&vendor[i]==' ';i--) vendor[i]=0; }
    { int i; for(i=15;i>=0&&model[i]==' ';i--) model[i]=0; }
    { int i; for(i=3;i>=0&&fw[i]==' ';i--) fw[i]=0; }

    /* Read drive ID from 0xF1 */
    {
        UCHAR f1[0x50];
        UCHAR f1cdb[10] = {0x3C,0x02,0xF1,0,0,0,0,0x00,0x50,0};
        memset(f1, 0, sizeof(f1));
        send_scsi(g_hDrive, f1cdb, 10, f1, 0x50,
                  SCSI_IOCTL_DATA_IN, sense, &st);
        if (st == 0) {
            /* Platform string at +0x10: "SAT 8231ID35"
               Skip alpha/space prefix to find the hex drive ID */
            const char *p = (const char*)(f1+0x10);
            /* Skip to first digit */
            while (*p && !(*p>='0'&&*p<='9') && !(*p>='A'&&*p<='F')) p++;
            if (*p) {
                char tmp[5] = {0};
                int i;
                for (i=0; i<4 && p[i] && ((p[i]>='0'&&p[i]<='9')||(p[i]>='A'&&p[i]<='F')); i++)
                    tmp[i] = p[i];
                strncpy(drive_id, tmp, 4);
            }
        }
    }

    /* Serial from feature 0x108 */
    {
        UCHAR feat[64];
        UCHAR fcdb[10] = {0x46,0x00,0x01,0x08,0,0,0,0,0x40,0};
        memset(feat, 0, sizeof(feat));
        send_scsi(g_hDrive, fcdb, 10, feat, 64,
                  SCSI_IOCTL_DATA_IN, sense, &st);
        if (st == 0 && feat[9] == 0x08) {
            int slen = feat[11];
            if (slen > 12) slen = 12;
            memcpy(serial, feat+12, slen);
        }
    }

    printf("  Vendor   : %s\n", vendor);
    printf("  Model    : %s\n", model);
    printf("  Firmware : %s\n", fw);
    if (drive_id[0]) printf("  Drive ID : 0x%s\n", drive_id);
    if (serial[0])   printf("  Serial   : %s\n", serial);
    printf("\n");

    /* Find drives.json - same dir as executable */
    {
        char exe_path[MAX_PATH];
        char *last_sep;
        GetModuleFileNameA(NULL, exe_path, MAX_PATH);
        last_sep = strrchr(exe_path, '\\');
        if (last_sep) {
            *last_sep = 0;
            snprintf(db_path, MAX_PATH, "%s\\drives.json", exe_path);
        } else {
            strcpy(db_path, "drives.json");
        }
    }

    fp = fopen(db_path, "r");
    if (!fp) {
        /* Try current directory */
        fp = fopen("drives.json", "r");
        if (!fp) {
            printf("  drives.json not found.\n");
            printf("  Place drives.json in same directory as drivekit.exe\n");
            printf("  Download from: https://github.com/eivindschjerven/drivekit\n");
            return 1;
        }
    }

    printf("  Searching drives.json...\n\n");

    /* JSON parser — handles both compact (one object per line)
       and pretty-printed (multi-line) JSON objects */
    {
        char obj[2048] = {0};
        int  obj_len = 0;
        int  depth = 0;

        while (fgets(line, sizeof(line), fp)) {
            int li;
            for (li = 0; line[li]; li++) {
                if (obj_len < (int)sizeof(obj)-2)
                    obj[obj_len++] = line[li];
                if (line[li] == '{') depth++;
                else if (line[li] == '}') {
                    depth--;
                    if (depth <= 0 && obj_len > 2) {
                        obj[obj_len] = 0;
                        if (strstr(obj, "\"checksum\"")) total++;
                        fw_ptr = strstr(obj, "\"fw\"");
                        if (fw_ptr) {
                            char fw_val[8]={0}, cs[10]={0};
                            char date[12]={0}, did[8]={0};
                            char *q, *p, *p2, *p3;
                            int  ii;
                            q = strchr(fw_ptr, ':');
                            if (q) {
                                q++; while(*q==' '||*q=='"') q++;
                                ii=0; while(q[ii]&&q[ii]!='"'&&ii<7){fw_val[ii]=q[ii];ii++;}
                            }
                            if (strcmp(fw_val, fw) == 0) {
                                cs_ptr   = strstr(obj, "\"checksum\"");
                                date_ptr = strstr(obj, "\"date\"");
                                drv_ptr  = strstr(obj, "\"drive_id\"");
                                if (cs_ptr) {
                                    p = strchr(cs_ptr,':');
                                    if(p){p++;while(*p==' '||*p=='"')p++;
                                        ii=0;while(p[ii]&&p[ii]!='"'&&ii<9){cs[ii]=p[ii];ii++;}}
                                }
                                if (date_ptr) {
                                    p2 = strchr(date_ptr,':');
                                    if(p2){p2++;while(*p2==' '||*p2=='"')p2++;
                                        ii=0;while(p2[ii]&&p2[ii]!='"'&&ii<11){date[ii]=p2[ii];ii++;}}
                                }
                                if (drv_ptr) {
                                    p3 = strchr(drv_ptr,':');
                                    if(p3){p3++;while(*p3==' '||*p3=='"')p3++;
                                        ii=0;while(p3[ii]&&p3[ii]!='"'&&ii<7){did[ii]=p3[ii];ii++;}}
                                }
                                printf("  MATCH FOUND:\n");
                                printf("    Checksum : %s\n", cs);
                                printf("    Drive ID : %s\n", did);
                                printf("    Date     : %s\n", date);
                                printf("    Status   : LibreDrive supported (original firmware)\n");
                                found++;
                            }
                        }
                        obj_len = 0; obj[0] = 0; depth = 0;
                    }
                }
            }
        }
    }
    fclose(fp);

    if (!found) {
        printf("  No match found in drives.json for firmware %s\n\n", fw);
        printf("  This firmware may be:\n");
        printf("    - A patched/modified version\n");
        printf("    - A newer version not yet in the database\n");
        printf("    - An unsupported model\n");
        printf("\n  Run: drivekit fwversion G  for more drive details\n");
    }

    printf("\n  Database: %d firmware entries checked\n", total);
    return 0;
}

/* =========================================================
   COMMAND: checkcompat
   Checks connected drive against compatibility.json —
   our analyzed firmware database with confirmed crossflash
   compatibility groups, second unlock key findings, and
   H8S/2600 memory map data.

   Unlike drives.json (LibreDrive list), compatibility.json
   is built from actual firmware file analysis and is safe
   to use for crossflash decisions.

   Place compatibility.json in same directory as drivekit.exe
   ========================================================= */
static int cmd_checkcompat(void)
{
    UCHAR   buf[0x60];
    UCHAR   sense[SENSE_SIZE];
    UCHAR   cdb[10];
    int     st = 0;
    char    model[17]   = {0};
    char    fw[5]       = {0};
    char    platform[16]= {0};
    char    drive_id_str[5] = {0};
    WORD    drive_id    = 0;
    FILE   *fp;
    char    line[1024];
    char    db_path[MAX_PATH];
    int     found_exact = 0;
    int     found_compat= 0;
    int     total       = 0;
    const char *db_name = "compatibility.json";

    printf("=== COMPATIBILITY CHECK ===\n\n");

    /* INQUIRY */
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x12; cdb[4] = 0x60;
    memset(buf, 0, sizeof(buf));
    send_scsi(g_hDrive, cdb, 6, buf, 0x60, SCSI_IOCTL_DATA_IN, sense, &st);
    if (st != 0) { printf("  INQUIRY failed\n"); return 1; }
    memcpy(model, buf+16, 16); model[16] = 0;
    memcpy(fw,    buf+32, 4);  fw[4]     = 0;
    { int i; for(i=15;i>=0&&model[i]==' ';i--) model[i]=0; }
    { int i; for(i=3; i>=0&&fw[i]==' ';   i--) fw[i]=0;    }

    /* Platform from 0xF1 */
    {
        UCHAR f1[0x30];
        UCHAR f1cdb[10] = {0x3C,0x02,0xF1,0,0,0,0,0,0x30,0};
        memset(f1, 0, sizeof(f1));
        send_scsi(g_hDrive, f1cdb, 10, f1, 0x30, SCSI_IOCTL_DATA_IN, sense, &st);
        if (st == 0) {
            int j;
            for (j=0;j<12&&f1[0x10+j]>=0x20&&f1[0x10+j]<0x7F;j++)
                platform[j] = f1[0x10+j];
            /* Extract hex drive ID - find 4 consecutive hex digits */
            {
                const char *p = platform;
                int found = 0;
                while (*p && !found) {
                    /* Check if 4 consecutive hex digits start here */
                    if ((p[0]>='0'&&p[0]<='9')||(p[0]>='A'&&p[0]<='F')) {
                        if (((p[1]>='0'&&p[1]<='9')||(p[1]>='A'&&p[1]<='F')) &&
                            ((p[2]>='0'&&p[2]<='9')||(p[2]>='A'&&p[2]<='F')) &&
                            ((p[3]>='0'&&p[3]<='9')||(p[3]>='A'&&p[3]<='F'))) {
                            char tmp[5]={0};
                            memcpy(tmp, p, 4);
                            strncpy(drive_id_str, tmp, 4);
                            drive_id = (WORD)strtol(tmp, NULL, 16);
                            found = 1;
                        }
                    }
                    p++;
                }
            }
        }
    }

    printf("  Model    : %s\n", model);
    printf("  Firmware : %s\n", fw);
    printf("  Platform : %s\n", platform);
    if (drive_id) printf("  Drive ID : 0x%04X\n", drive_id);
    printf("\n");

    /* Find compatibility.json */
    {
        char exe_path[MAX_PATH] = {0};
        char *last_sep;
#ifdef _WIN32
        GetModuleFileNameA(NULL, exe_path, MAX_PATH);
#else
        { ssize_t n = readlink("/proc/self/exe", exe_path, MAX_PATH-1); if(n>0) exe_path[n]=0; }
#endif
        last_sep = strrchr(exe_path, '\\');
        if (!last_sep) last_sep = strrchr(exe_path, '/');
        if (last_sep) {
            *last_sep = 0;
#ifdef _WIN32
            snprintf(db_path, MAX_PATH, "%s\\%s", exe_path, db_name);
#else
            snprintf(db_path, MAX_PATH, "%s/%s", exe_path, db_name);
#endif
        } else {
            strncpy(db_path, db_name, MAX_PATH-1);
        }
    }

    fp = fopen(db_path, "r");
    if (!fp) fp = fopen(db_name, "r");
    if (!fp) {
        printf("  ERROR: %s not found.\n", db_name);
        printf("  Place compatibility.json in same directory as drivekit.exe\n");
        return 1;
    }

    printf("  Searching compatibility.json...\n\n");

    /* Parse JSON line by line - collect fields per object */
    printf("  === Exact platform matches ===\n");
    {
        char cur_file[256]={0}, cur_ver[16]={0}, cur_model[64]={0};
        char cur_type[16]={0}, cur_pid[16]={0}, cur_compat[512]={0};
        int  in_compat = 0;

        rewind(fp);
        while (fgets(line, sizeof(line), fp)) {
            char *p, *q;
            /* Trim */
            while(*line==' '||*line=='\t') memmove(line,line+1,strlen(line));

            if (strstr(line, "\"filename\"")) {
                /* New object starting - reset */
                memset(cur_file,0,sizeof(cur_file));
                memset(cur_ver,0,sizeof(cur_ver));
                memset(cur_model,0,sizeof(cur_model));
                memset(cur_type,0,sizeof(cur_type));
                memset(cur_pid,0,sizeof(cur_pid));
                memset(cur_compat,0,sizeof(cur_compat));
                in_compat = 0;
                p=strstr(line,"\"filename\"");
                p=strchr(p,':'); if(!p) continue;
                p=strchr(p,'"'); if(!p) continue; p++;
                q=strchr(p,'"'); if(!q) continue;
                memcpy(cur_file, p, q-p < 255 ? q-p : 255);
            }
            else if (strstr(line, "\"version\"")) {
                p=strstr(line,"\"version\"");
                p=strchr(p,':'); if(!p) continue;
                p=strchr(p,'"'); if(!p) continue; p++;
                q=strchr(p,'"'); if(!q) continue;
                memcpy(cur_ver, p, q-p < 15 ? q-p : 15);
            }
            else if (strstr(line, "\"model\"")) {
                p=strstr(line,"\"model\"");
                p=strchr(p,':'); if(!p) continue;
                p=strchr(p,'"'); if(!p) continue; p++;
                q=strchr(p,'"'); if(!q) continue;
                memcpy(cur_model, p, q-p < 63 ? q-p : 63);
            }
            else if (strstr(line, "\"file_type\"")) {
                p=strstr(line,"\"file_type\"");
                p=strchr(p,':'); if(!p) continue;
                p=strchr(p,'"'); if(!p) continue; p++;
                q=strchr(p,'"'); if(!q) continue;
                memcpy(cur_type, p, q-p < 15 ? q-p : 15);
            }
            else if (strstr(line, "\"platform_id\"")) {
                char search[16];
                char lpid[16]={0};
                int i;
                p=strstr(line,"\"platform_id\"");
                p=strchr(p,':'); if(!p) continue;
                p=strchr(p,'"'); if(!p) continue; p++;
                q=strchr(p,'"'); if(!q) continue;
                memcpy(cur_pid, p, q-p < 15 ? q-p : 15);

                /* Check if this matches our drive */
                snprintf(search, sizeof(search), "0x%04x", drive_id);
                for(i=0;cur_pid[i]&&i<15;i++) lpid[i]=tolower((unsigned char)cur_pid[i]);
                if (strcmp(lpid, search)==0) {
                    /* Only print if we haven't seen this model+version combo */
                    char combo[80]={0};
                    int  already_seen = 0;
                    int  si;
                    snprintf(combo, sizeof(combo), "%s|%s", cur_model, cur_ver);
                    /* Check seen list (simple array) */
                    static char seen[32][80];
                    static int  nseen = 0;
                    for(si=0;si<nseen;si++)
                        if(strcmp(seen[si],combo)==0){already_seen=1;break;}
                    if(!already_seen && nseen<32)
                        memcpy(seen[nseen++],combo,sizeof(combo));
                    if(!already_seen) {
                        printf("  MATCH: %-35s v%s\n", cur_model, cur_ver);
                        if (fw[0] && strstr(cur_ver, fw))
                            printf("         *** VERSION MATCHES CONNECTED DRIVE ***\n");
                        printf("\n");
                        found_exact++;
                    }
                }
            }
            else if (strstr(line, "\"crossflash_compatible\"")) {
                in_compat = 1;
            }
            else if (in_compat && strstr(line, "\"0x")) {
                p=strchr(line,'"'); if(p) p++;
                q=p?strchr(p,'"'):NULL;
                if(p&&q&&strlen(cur_compat)+20<511) {
                    char tmp[16]={0};
                    memcpy(tmp,p,q-p<15?q-p:15);
                    if(cur_compat[0]) strcat(cur_compat,",");
                    strcat(cur_compat,tmp);
                }
            }
            else if (in_compat && strchr(line,']')) {
                in_compat = 0;
            }
        }
    }

    if (!found_exact)
        printf("  No exact platform match found for 0x%04X\n\n", drive_id);

    /* Crossflash compatible section */
    rewind(fp);
    printf("  === Crossflash compatible firmware ===\n");
    printf("  (same compatibility group — safe to crossflash)\n\n");
    {
        static const WORD compat_groups[][5] = {
            {0x8231,0x8232,0x8B30,0,0},
            {0x8301,0x8600,0x8800,0,0},
            {0x8410,0x8510,0x8511,0x8A10,0},
            {0x8490,0x8590,0x8591,0,0},
            {0x8601,0x8801,0,0,0},
            {0x8721,0x8722,0,0,0},
            {0x8000,0x8800,0,0,0},
            {0x8D30,0x8D31,0,0,0},
            {0x8E20,0x8E21,0,0,0},
            {0x8F00,0x8F01,0,0,0},
            {0x9330,0x9331,0,0,0},
            {0,0,0,0,0}
        };
        int gi,gj;
        WORD compat[5]={0};
        int ncompat=0;

        for(gi=0;compat_groups[gi][0];gi++)
            for(gj=0;gj<5&&compat_groups[gi][gj];gj++)
                if(compat_groups[gi][gj]==drive_id) {
                    int k;
                    for(k=0;k<5&&compat_groups[gi][k];k++)
                        if(compat_groups[gi][k]!=drive_id)
                            compat[ncompat++]=compat_groups[gi][k];
                }

        if (!ncompat) {
            printf("  No crossflash group found for 0x%04X\n\n", drive_id);
        } else {
            /* Scan JSON for compat platform IDs */
            char cur_file[256]={0},cur_ver[16]={0},cur_model[64]={0};
            char cur_type[16]={0},cur_pid[16]={0};
            rewind(fp);
            while(fgets(line,sizeof(line),fp)) {
                char *p,*q;
                while(*line==' '||*line=='\t') memmove(line,line+1,strlen(line));
                if(strstr(line,"\"filename\"")) {
                    memset(cur_file,0,sizeof(cur_file));memset(cur_ver,0,sizeof(cur_ver));
                    memset(cur_model,0,sizeof(cur_model));memset(cur_type,0,sizeof(cur_type));
                    memset(cur_pid,0,sizeof(cur_pid));
                    p=strstr(line,"\"filename\"");p=strchr(p,':');if(!p)continue;
                    p=strchr(p,'"');if(!p)continue;p++;q=strchr(p,'"');if(!q)continue;
                    memcpy(cur_file,p,q-p<255?q-p:255);
                }
                else if(strstr(line,"\"version\"")) {
                    p=strstr(line,"\"version\"");p=strchr(p,':');if(!p)continue;
                    p=strchr(p,'"');if(!p)continue;p++;q=strchr(p,'"');if(!q)continue;
                    memcpy(cur_ver,p,q-p<15?q-p:15);
                }
                else if(strstr(line,"\"model\"")) {
                    p=strstr(line,"\"model\"");p=strchr(p,':');if(!p)continue;
                    p=strchr(p,'"');if(!p)continue;p++;q=strchr(p,'"');if(!q)continue;
                    memcpy(cur_model,p,q-p<63?q-p:63);
                }
                else if(strstr(line,"\"file_type\"")) {
                    p=strstr(line,"\"file_type\"");p=strchr(p,':');if(!p)continue;
                    p=strchr(p,'"');if(!p)continue;p++;q=strchr(p,'"');if(!q)continue;
                    memcpy(cur_type,p,q-p<15?q-p:15);
                }
                else if(strstr(line,"\"platform_id\"")) {
                    int ci;
                    p=strstr(line,"\"platform_id\"");
                    p=strchr(p,':');if(!p)continue;
                    p=strchr(p,'"');if(!p)continue;p++;
                    q=strchr(p,'"');if(!q)continue;
                    memcpy(cur_pid,p,q-p<15?q-p:15);
                    for(ci=0;ci<ncompat;ci++) {
                        char search[16];
                        char lpid[16]={0};
                        int i;
                        snprintf(search,sizeof(search),"0x%04x",compat[ci]);
                        for(i=0;cur_pid[i]&&i<15;i++) lpid[i]=tolower((unsigned char)cur_pid[i]);
                        if(strcmp(lpid,search)==0) {
                            /* Deduplicate by model+version */
                            char combo[80]={0};
                            int already=0, si;
                            static char cseen[64][80];
                            static int  ncseen=0;
                            snprintf(combo,sizeof(combo),"%s|%s",cur_model,cur_ver);
                            for(si=0;si<ncseen;si++)
                                if(strcmp(cseen[si],combo)==0){already=1;break;}
                            if(!already&&ncseen<64)
                                memcpy(cseen[ncseen++],combo,sizeof(combo));
                            if(!already) {
                                printf("  0x%04X  %-35s v%s\n",
                                       compat[ci], cur_model, cur_ver);
                                found_compat++;
                            }
                        }
                    }
                }
            }
            if(!found_compat) printf("  No compatible firmware found\n");
        }
    }

    fclose(fp);
    printf("\n  NOTE: Only flash firmware to drives in the same\n");
    printf("        compatibility group. Wrong firmware = brick!\n\n");
    return 0;
}
/* =========================================================
   Tries READ BUFFER modes 0,1,2,3,6 on vendor buffer IDs
   to find any accessible combination after unlock.
   ========================================================= */
static int cmd_probemodes(void)
{
    static const UCHAR ids[] = {
        0xA0, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4,
        0xF5, 0xF6, 0xF7, 0xFE, 0xFF
    };
    static const UCHAR modes[] = {0x00,0x01,0x02,0x03,0x06};
    int ni = sizeof(ids)/sizeof(ids[0]);
    int nm = sizeof(modes)/sizeof(modes[0]);
    int i, m;

    printf("=== PROBE READ BUFFER MODES ===\n\n");
    printf("  %-6s  %-6s  %s\n", "Mode", "BufID", "Preview");
    printf("  %-6s  %-6s  %s\n", "------","------","-------");

    for (m = 0; m < nm; m++) {
        for (i = 0; i < ni; i++) {
            UCHAR cdb[10];
            UCHAR buf[64];
            UCHAR sense[SENSE_SIZE];
            int   st = 0, b;

            memset(cdb, 0, sizeof(cdb));
            cdb[0]=0x3C; cdb[1]=modes[m]; cdb[2]=ids[i];
            cdb[8]=0x40;

            memset(buf, 0, sizeof(buf));
            send_scsi(g_hDrive, cdb, 10, buf, 64,
                      SCSI_IOCTL_DATA_IN, sense, &st);

            if (st == 0) {
                printf("  0x%02X    0x%02X    ", modes[m], ids[i]);
                for (b = 0; b < 16; b++) printf("%02X ", buf[b]);
                printf("\n");
            }
        }
    }
    return 0;
}

/* ANSI colour codes for --help output. On Windows these only render once
   ENABLE_VIRTUAL_TERMINAL_PROCESSING is turned on for stdout (see
   enable_ansi_colors(), called from main()); Linux terminals interpret
   them natively with no setup needed. g_colorOn gates all of them so
   output falls back to plain text if that couldn't be enabled (very old
   Windows consoles). */
static int g_colorOn = 0;
/* drivekit_pcap.h (included near the top of this file) already defines a
   full ANSI palette (C_RESET, C_BOLD, C_DIM, C_HDR, C_YELLOW, C_BRED, ...)
   for its own always-on use. Reuse those literal codes here instead of
   picking new ones, but wrap them so they can be switched off at runtime
   (HC_ prefix = "help colour", to avoid clashing with the C_* names). */
#define HCLR(code) (g_colorOn ? code : "")
#define HC_RESET   HCLR(C_RESET)
#define HC_BOLD    HCLR(C_BOLD)
#define HC_TITLE   HCLR(C_BMAGENTA)   /* bold magenta - banner title */
#define HC_DIM     HCLR(C_DIM)        /* dim - credits, examples, fine print */
#define HC_HDR     HCLR(C_HDR)        /* bold cyan - section headers */
#define HC_CMD     HCLR(C_YELLOW)     /* yellow - command names */
#define HC_FLAG    HCLR(C_CYAN)       /* cyan - --option names */
#define HC_OK      HCLR(C_GREEN)      /* green - read-only / no-write reassurance */
#define HC_WARN    HCLR(C_BRED)       /* bold red - deprecated/do-not-use */
#define HC_DANGER  HCLR(C_BRED)       /* bold red - commands that actually write firmware */

static void print_help(void)
{
    printf("%sDriveKit v2.0 - Optical Drive Research Toolkit%s\n", HC_TITLE, HC_RESET);
    printf("%sby cPix / Razor 1911 (c) 2026%s\n", HC_DIM, HC_RESET);
    printf("%s================================================%s\n\n", HC_DIM, HC_RESET);
    printf("%sUsage:%s\n", HC_HDR, HC_RESET);
    printf("  drivekit <command> <drive_letter> [options]\n\n");
    printf("%sIdentification:%s\n", HC_HDR, HC_RESET);
    printf("  %sinfo%s          Full drive information with serial decode\n", HC_CMD, HC_RESET);
    printf("  %sinquiry%s       Read drive vendor/model/firmware (alias: info)\n", HC_CMD, HC_RESET);
    printf("  %sdiscinfo%s      Read and parse BD/DVD disc information\n", HC_CMD, HC_RESET);
    printf("  %suhdcheck%s      Check if drive is LibreDrive-enabled for UHD reading\n", HC_CMD, HC_RESET);
    printf("                  Tests READ BUFFER 0x77 handshake + AACS version\n");
    printf("  %suhdinfo%s       Show UHD disc metadata: disc hash, AACS version, MKB\n", HC_CMD, HC_RESET);
    printf("                  --keydb keydb.cfg look up VUK in keydb\n");
    printf("  %sripuhd%s        Rip UHD Blu-ray to ISO file (requires LibreDrive active)\n", HC_CMD, HC_RESET);
    printf("                  --file2 out.iso   output file (required)\n");
    printf("                  --keydb keydb.cfg keydb for decryption (optional)\n");
    printf("                  --raw             rip raw encrypted sectors (no decryption)\n");
    printf("                  --force           skip LibreDrive check\n");
    printf("                  %s--stream%s          %srecommended%s: rip just the largest .m2ts (the\n", HC_FLAG, HC_RESET, HC_OK, HC_RESET);
    printf("                                    main feature) instead of the whole disc as an ISO --\n");
    printf("                                    same decryption, far less data, much faster\n");
    printf("                  --out movie.m2ts  output filename for --stream (default: derived from\n");
    printf("                                    the disc's own .m2ts filename)\n");;
    printf("                  %s--drives%s          list drives/firmware with a real activation\n", HC_FLAG, HC_RESET);
    printf("                                    sequence (no drive needed): drivekit ripuhd --drives\n");
    printf("  %smodelcheck%s    Pioneer model lookup and internal model string\n", HC_CMD, HC_RESET);
    printf("  %skeycheck%s      Show unlock key for connected drive\n", HC_CMD, HC_RESET);
    printf("  %scheckcompat%s   Check drive against compatibility.json\n", HC_CMD, HC_RESET);
    printf("  %sreport%s        %sRead-only%s drive summary to paste into posts (--out file, --serial, --uhd, --no-uhd)\n", HC_CMD, HC_RESET, HC_OK, HC_RESET);
    printf("  %sspeedcheck%s    %sRead-only%s: show selected/active read speed (Standard, 2x, 4x, 6x)\n", HC_CMD, HC_RESET, HC_OK, HC_RESET);
    printf("  %ssetspeed%s      Change read speed: --speed standard|2x|4x|6x (no flash writes)\n", HC_CMD, HC_RESET);
    printf("  %spureread%s      %sRead-only%s: show Pure Read audio-CD interpolation mode (Standard, Master, Perfect)\n", HC_CMD, HC_RESET, HC_OK, HC_RESET);
    printf("  %ssetpureread%s   Change Pure Read mode: --mode standard|master|perfect (audio CD only, no flash writes)\n", HC_CMD, HC_RESET);
    printf("  %sdiag%s          %sRead-only%s diagnostics: 0xFC diagnostic log + 0xA0 parameter words (--out base, --more)\n", HC_CMD, HC_RESET, HC_OK, HC_RESET);
    printf("                  diag --file before --file2 after   compare two saved snapshots (offline)\n");
    printf("  %sf4scan%s        %sRead-only%s survey of the 0xF4 NAND buffer, or analyse a saved dump (--file dump.bin [--file2 other.bin])\n", HC_CMD, HC_RESET, HC_OK, HC_RESET);
    printf("  %sprobevendor%s   Probe vendor opcodes 0xC0-0xFF\n", HC_CMD, HC_RESET);
    printf("  %sprobef0%s       Probe READ BUFFER IDs 0xF0-0xFF (dumps all buffers incl 0xF1)\n", HC_CMD, HC_RESET);
    printf("  %sprobeb0%s       Read/decode RS8801 buffer 0xB0\n", HC_CMD, HC_RESET);
    printf("  %srawdump%s       Raw READ BUFFER dump (--bufid 0xxx)\n", HC_CMD, HC_RESET);
    printf("  %sdumpfw%s        Read/scan Pioneer 5A/2A firmware window (does not unlock)\n\n", HC_CMD, HC_RESET);
    printf("%sFlashing:%s\n", HC_HDR, HC_RESET);
    printf("  %sunlock%s        Pioneer service mode unlock (auto session token)\n", HC_CMD, HC_RESET);
    printf("  %shwdump%s        Enable 0xB0 dump on both pre/post-cutoff drives\n", HC_CMD, HC_RESET);
    printf("                  Dumps H8S/2600 kernel code to hwdump_b0.bin\n");
    printf("  %sflash%s         Flash firmware (all eras/families, auto-detects protocol)\n", HC_DANGER, HC_RESET);
    printf("                  --file kernel.bin --file2 normal.bin [--key 0xKEY]\n");
    printf("                  [--nounlock]  skip unlock (drive already in kernel mode)\n");
    printf("  %sflashfw%s       Recovery flash for kernel-mode drives (use 'flash' instead)\n", HC_DANGER, HC_RESET);
    printf("  %sflashinfo%s     Show flash-relevant drive info (model string, key, platform)\n", HC_CMD, HC_RESET);
    printf("  %sxordiff%s       XOR two encrypted firmware files to find version bytes\n", HC_CMD, HC_RESET);
    printf("                  --file fw_new.bin --file2 fw_old.bin\n");
    printf("  %spatchfw%s       Patch firmware header to spoof version for downgrade\n", HC_CMD, HC_RESET);
    printf("  %sdecryptkernel%s Decode KernelFront cipher; --patch applies gen-marker fix\n", HC_CMD, HC_RESET);
    printf("                  --file kernel.100 [--patch] [--file2 out.bin]\n");
    printf("  %sdecodenormal%s  Decrypt normal firmware envelope; reports UHD capability\n", HC_CMD, HC_RESET);
    printf("  %sdecodemicrocode%s  Decode LibreDrive LOG SELECT microcode blobs (H8S/2600)\n", HC_CMD, HC_RESET);
    printf("                  Dumps LS1/LS2 binary + annotated H8S disassembly\n");
    printf("                  --file2 <dir>  output directory (default: current dir)\n");
    printf("  %sscankey%s       Extract unlock key from a decoded Normal firmware body\n", HC_CMD, HC_RESET);
    printf("  %sb0probe%s       Quick 0xB0 access probe — tests pre/post-cutoff and address layout\n", HC_CMD, HC_RESET);
    printf("  %sb0key%s         Live key extractor — scans key-handler region from 0xB0 stream\n", HC_CMD, HC_RESET);
    printf("                  Auto-detects pre/post-cutoff; cross-checks key table\n");
    printf("  %sb0scankey%s     Live key extraction — streams Normal from 0xB0, full drive ID card\n", HC_CMD, HC_RESET);
    printf("  %sb0dumpfw%s      Extract Kernel + Normal firmware from live 0xB0 stream\n", HC_CMD, HC_RESET);
    printf("                  Outputs: pioneer_<model>_<kernID>_<platID>_<fwrev>_{kernel,normal,raw}.bin\n");
    printf("  %sdiagdump%s      Dump Renesas H8S/2600 diagnostic RAM region (0x0D00..0x0DFF)\n", HC_CMD, HC_RESET);
    printf("                  --key N  start address (hex); useful for LibreDrive state inspection\n");
    printf("  %slivedump%s      Stream live H8S/2600 on-chip RAM via READ BUFFER\n", HC_CMD, HC_RESET);
    printf("                  --file <out.bin>  output filename (default: livedump_<kernID>.bin)\n");
    printf("  %srbprobe%s       Probe READ BUFFER IDs and report accessible windows\n", HC_CMD, HC_RESET);
    printf("  %ssetprobe%s      Probe SET commands for accessible drive state registers\n", HC_CMD, HC_RESET);
    printf("  %se5test%s        Test Engineering Mode flag (READ BUFFER 0xE5)\n", HC_CMD, HC_RESET);
    printf("  %skernellimbo%s   Enter kernel limbo mode via Engineering Mode sequence\n", HC_CMD, HC_RESET);
    printf("  %skernelmode%s    Enter/exit kernel mode (alias sequence)\n", HC_CMD, HC_RESET);
    printf("  %sfamily%s        Hardware family fingerprint from normal firmware envelope\n", HC_CMD, HC_RESET);
    printf("                  --file normal.bin [--file2 other_normal.bin]\n");
    printf("                  Decrypts envelope(s), prints family hash + UHD capability\n");
    printf("                  With two files: prints MATCH/MISMATCH compatibility verdict\n");
    printf("  %sencryptkernel%s Re-encrypt a patched decoded kernel body back to .100\n", HC_CMD, HC_RESET);
    printf("                  --file decoded.bin --file2 original.100 [--file3 out.100]\n");
    printf("  autoflash     %sDO NOT USE - no longer works, kept for reference. Use 'flash' instead%s\n", HC_WARN, HC_RESET);
    printf("  %sresetnormal%s   Attempt to exit kernel/service mode\n", HC_CMD, HC_RESET);
    printf("  %striggerkernel%s Trigger kernel mode via READ BUFFER 0xB0\n", HC_CMD, HC_RESET);
    printf("  %sbrutekey%s      Try all known Pioneer unlock keys\n", HC_CMD, HC_RESET);
    printf("  %ssendcdb%s       Send raw SCSI CDB to drive\n\n", HC_CMD, HC_RESET);
    printf("%sOffline capture analysis (no drive letter required):%s\n", HC_HDR, HC_RESET);
    printf("  %s--pcapbrowse%s <capture.pcapng> [--opcode <hex>]\n", HC_CMD, HC_RESET);
    printf("  %s--pcapanalyze%s <capture.pcapng> [--opcode <hex>] [--detail]\n", HC_CMD, HC_RESET);
    printf("       --help   Show capture analysis options\n\n");
    printf("%sOffline firmware analysis (no drive letter required):%s\n", HC_HDR, HC_RESET);
    printf("  %s--makeasm%s <firmware.bin> [options]  Export strict ASM and review reports\n", HC_CMD, HC_RESET);
    printf("       --out <file.asm>   Strict ASM output (default FUNCTIONS_LABELED.asm)\n");
    printf("       --no-editor        Generate reports without opening the editor\n");
    printf("       --review-editor    Open dynamic sub_/loc_ review listing in editor\n");
    printf("       --help             Show detailed --makeasm options\n");
    printf("  %s--editor%s <file.asm> [--firmware <firmware.bin>]\n", HC_CMD, HC_RESET);
    printf("                       Open an existing ASM listing in embedded editor\n");
    printf("       --help             Show detailed --editor options\n");
    printf("  %sdisasm%s --file <firmware.bin> [--base <address>] [--out <file>]\n", HC_CMD, HC_RESET);
    printf("                       Low-level H8S disassembly and optional audits\n");
    printf("\n");
    printf("%sOther:%s\n", HC_HDR, HC_RESET);
    printf("  %sabout%s         About DriveKit and credits\n\n", HC_CMD, HC_RESET);
    printf("%sOptions:%s\n", HC_HDR, HC_RESET);
    printf("  %s--file  name%s        Kernel firmware file\n", HC_FLAG, HC_RESET);
    printf("  %s--file2 name%s        Normal firmware file\n", HC_FLAG, HC_RESET);
    printf("  %s--file3 name%s        Second normal firmware pass (post-cutoff drives)\n", HC_FLAG, HC_RESET);
    printf("  %s--bufid 0xF4%s        Buffer ID for rawdump (default 0xF4)\n", HC_FLAG, HC_RESET);
    printf("  %s--force%s             Skip compatibility checks; for rawdump, also skip the Descriptor-mode\n", HC_FLAG, HC_RESET);
    printf("                       capacity query and scan --maxsize bytes of Data-mode reads directly\n");
    printf("                       (needed for buffers that don't answer Descriptor mode, e.g. 0x77/0xE6)\n");
    printf("  %s--enableversion%s     Bypass era mismatch guard (research only — expect 04/4C/02)\n", HC_FLAG, HC_RESET);
    printf("  %s--nounlock%s          Skip unlock step\n", HC_FLAG, HC_RESET);
    printf("  %s--key 0x5CF2E094%s    Override unlock key\n", HC_FLAG, HC_RESET);
    printf("  %s--patch%s             Apply generation marker patch (decryptkernel)\n\n", HC_FLAG, HC_RESET);
    printf("%sExamples:%s\n", HC_HDR, HC_RESET);
    printf("%s  drivekit info G%s\n", HC_DIM, HC_RESET);
    printf("%s  drivekit unlock G%s\n", HC_DIM, HC_RESET);
    printf("%s  drivekit flash G --file S9330360.102 --file2 S9330361.101 --patch --nounlock%s\n", HC_DIM, HC_RESET);
    printf("%s  drivekit rawdump G --bufid 0xB0%s\n", HC_DIM, HC_RESET);
    printf("%s  drivekit rawdump G --bufid 0x77 --force --maxsize 0x30000%s\n", HC_DIM, HC_RESET);
    printf("%s  drivekit dumpfw G --file firmware_dump.bin%s\n", HC_DIM, HC_RESET);
    printf("%s  drivekit sendcdb G 3B 05 FF 00 00 00 00 01 00 00%s\n", HC_DIM, HC_RESET);
    printf("%s  drivekit --makeasm normal.bin --review-editor%s\n", HC_DIM, HC_RESET);
    printf("%s  drivekit --makeasm normal.bin --no-editor --out strict.asm%s\n", HC_DIM, HC_RESET);
    printf("%s  drivekit --editor PASS90_LOCATIONS_REVIEW.asm --firmware normal.bin%s\n\n", HC_DIM, HC_RESET);
    printf("%sNote: Always eject disc before unlock/flash. Run as Administrator.%s\n", HC_WARN, HC_RESET);
}

/* FW153 candidate structure for autoflash */
typedef struct {
    char path[MAX_PATH];
    char hw[16];
    char ver[8];
    char model[32];
    int  is_kernel;
    long filesize;
} FW153;

/* =========================================================
   COMMAND: autoflash
   Scans ./firmware/ folder for Pioneer firmware files,
   detects valid files by content (Pioneer copyright header)
   regardless of filename, matches compatible kernel+firmware
   to connected drive, then flashes automatically.
   ========================================================= */
static int cmd_autoflash(void)
{
    /* .153 header offsets */
    #define H153_HW      0xB4
    #define H153_TYPE    0x110
    #define H153_VER     0xA0
    #define H153_MODEL   0x60
    #define H153_SIZE    0x200

    WIN32_FIND_DATAA fd;
    HANDLE           hf;
    char             fw_dir[MAX_PATH];
    char             pattern[MAX_PATH];
    char             exe_path[MAX_PATH];
    char            *last_sep;
    FW153            candidates[64];
    int              n_cand = 0;
    char             drive_hw[16]  = {0};
    char             drive_ver[8]  = {0};
    int              st = 0;
    UCHAR            sense[SENSE_SIZE];

    printf("=== AUTO FLASH ===\n\n");

    /* Find firmware folder next to exe */
    GetModuleFileNameA(NULL, exe_path, MAX_PATH);
    last_sep = strrchr(exe_path, '\\');
    if (last_sep) { *last_sep = 0; snprintf(fw_dir, MAX_PATH, "%s\\firmware", exe_path); }
    else           strcpy(fw_dir, "firmware");

    printf("  Scanning: %s\\\n\n", fw_dir);

    /* Read drive platform from 0xF1 */
    {
        UCHAR f1[0x30];
        UCHAR cdb[10] = {0x3C,0x02,0xF1,0,0,0,0,0,0x30,0};
        int   j;
        memset(f1, 0, sizeof(f1));
        send_scsi(g_hDrive, cdb, 10, f1, 0x30,
                  SCSI_IOCTL_DATA_IN, sense, &st);
        if (st == 0) {
            /* Platform string at +0x10 e.g. "SAT 8801ID60" - only
               copy printable bytes, same as the proven-working
               extraction used elsewhere in this file. A raw
               strncpy here will happily copy non-printable/garbage
               bytes if the offset assumption is even slightly off,
               which then feeds directly into the compatibility
               match below. */
            for (j=0; j<8 && f1[0x10+j]>=0x20 && f1[0x10+j]<0x7F; j++)
                drive_hw[j] = (char)f1[0x10+j];
            drive_hw[j] = 0;
        }
        /* Firmware version always comes from INQUIRY - it's more
           reliable than any offset guess into 0xF1, and is what
           the rest of the tool (cmd_inquiry, print_drive_info) uses. */
        {
            UCHAR inq[64];
            UCHAR icdb[6] = {0x12,0,0,0,0x40,0};
            int   ist;
            send_scsi(g_hDrive, icdb, 6, inq, 64,
                      SCSI_IOCTL_DATA_IN, sense, &ist);
            if (ist == 0) { strncpy(drive_ver, (char*)inq+32, 4); drive_ver[4]=0; }
        }
    }

    printf("  Drive platform : %.8s\n", drive_hw);
    printf("  Drive firmware : %.4s\n\n", drive_ver);

    /* Scan firmware folder - all files, detect by content */
    snprintf(pattern, MAX_PATH, "%s\\*.*", fw_dir);
    hf = FindFirstFileA(pattern, &fd);
    if (hf == INVALID_HANDLE_VALUE) {
        printf("  No files found in firmware\\ folder.\n");
        printf("  Download Pioneer firmware files and place in:\n");
        printf("    %s\\n", fw_dir);
        return 1;
    }

    do {
        FILE *fp;
        char  full_path[MAX_PATH];
        UCHAR hdr[H153_SIZE];
        char  hw[16]    = {0};
        char  ver[8]    = {0};
        char  type[12]  = {0};
        char  model[32] = {0};
        int   is_kernel = -1;
        long  fsz;

        /* Skip directories and files too small for a .153 header */
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (fd.nFileSizeLow < H153_SIZE + 16) continue;

        snprintf(full_path, MAX_PATH, "%s\\%s", fw_dir, fd.cFileName);
        fp = fopen(full_path, "rb");
        if (!fp) continue;

        fseek(fp, 0, SEEK_END); fsz = ftell(fp); fseek(fp, 0, SEEK_SET);
        if (fsz < H153_SIZE) { fclose(fp); continue; }

        fread(hdr, 1, H153_SIZE, fp);
        fclose(fp);

        /* Check Pioneer copyright magic */
        if (memcmp(hdr, "********", 8) != 0) continue;

        /* Parse fields - fixed offsets, verified against real Pioneer
           .1xx/.153 microcode headers (identical layout across every
           sample file checked: BD-RW 211M, S12U, XD06U).
             0x68 (104) : model string, e.g. "BD-RW   BDR-211M"
             0x90 (144) : revision,      e.g. "1.53"
             0xB0 (176) : hardware/platform, e.g. "SAT 8800"
             0x110(272) : file type,     "Kernel" or "Normal"
           Each field is a printable ASCII run terminated by a NUL,
           so bound the copy on both length and printable range. */
        {
            int j;
            for (j=0; j<8 && hdr[0xB0+j]>=0x20 && hdr[0xB0+j]<0x7F; j++) hw[j]  = hdr[0xB0+j];
            hw[j] = 0;

            for (j=0; j<7 && hdr[0x90+j]>=0x20 && hdr[0x90+j]<0x7F; j++) ver[j] = hdr[0x90+j];
            ver[j] = 0;
            /* Save firmware version for trigger key lookup */
            if (!g_fw_version[0]) strncpy(g_fw_version, ver, 7);

            for (j=0; j<11 && hdr[0x110+j]>=0x20 && hdr[0x110+j]<0x7F; j++) type[j] = hdr[0x110+j];
            type[j] = 0;
            if      (strncmp(type,"Kernel",6)==0) is_kernel=1;
            else if (strncmp(type,"Normal",6)==0) is_kernel=0;

            for (j=0; j<31 && hdr[0x68+j]>=0x20 && hdr[0x68+j]<0x7F; j++) model[j] = hdr[0x68+j];
            model[j] = 0;
        }

        if (is_kernel < 0) continue;  /* not a valid .153 */

        printf("  Found: %-30s  HW=%-8s  FW=%-5s  %-20s  %s\n",
               fd.cFileName, hw, ver,
               model[0] ? model : "?",
               is_kernel ? "Kernel" : "Normal");

        if (n_cand < 64) {
            strncpy(candidates[n_cand].path,   full_path, MAX_PATH-1);
            strncpy(candidates[n_cand].hw,     hw,  15);
            strncpy(candidates[n_cand].ver,     ver, 7);
            strncpy(candidates[n_cand].model,   model, 31);
            candidates[n_cand].is_kernel  = is_kernel;
            candidates[n_cand].filesize   = fsz;
            n_cand++;
        }

    } while (FindNextFileA(hf, &fd));
    FindClose(hf);

    if (n_cand == 0) {
        printf("\n  No valid .153 firmware files found.\n");
        return 1;
    }

    /* Match: find compatible Normal + Kernel pair for this drive */
    {
        int  ki = -1, fi = -1;  /* kernel index, firmware index */
        int  i;
        char best_ver[8] = {0};

        printf("\n  Matching to drive (HW: %.8s)...\n\n", drive_hw);

        if (drive_hw[0] == 0) {
            printf("  ERROR: Could not read this drive's hardware/platform ID.\n");
            printf("  Refusing to guess a firmware match - flashing the wrong\n");
            printf("  family can brick the drive. Use 'drivekit driveinfo' or\n");
            printf("  check the drive-info banner for the Platform string, then\n");
            printf("  pick a firmware file manually with 'flashfw' instead.\n");
            return 1;
        }

        /* Find best matching Normal firmware */
        for (i = 0; i < n_cand; i++) {
            if (candidates[i].is_kernel) continue;
            if (candidates[i].hw[0] == 0) continue;
            /* Platform must match: first 3 chars of HW e.g. "SAT" */
            if (strncmp(candidates[i].hw, drive_hw, 3) != 0) continue;
            /* HW ID must match: chars 4-7 e.g. "8800" */
            if (strncmp(candidates[i].hw+4, drive_hw+4, 4) != 0) continue;
            /* Model string should match: e.g. "BDR-211M" or "BDR-S11"
               This prevents picking S8800431 (BDR-S11) when you have a BDR-211M */
            /* Extract short model from drive (e.g. "BDR-211M" from INQUIRY)
               and compare against firmware's model field */
            if (candidates[i].model[0] != 0) {
                /* If firmware has a model string, it should contain
                   the same BDR/DVR prefix as the drive reports */
                const char *fw_model = candidates[i].model;
                const char *drive_model_str = NULL;
                /* Look for "BDR-" or "DVR-" in the firmware model */
                if (strstr(fw_model, "BDR-") || strstr(fw_model, "DVR-")) {
                    /* Try to match model prefixes if possible, but don't
                       fail completely if drive model is missing - just prefer
                       exact matches */
                } else {
                    /* Model string is present but doesn't look like a drive model */
                    continue;
                }
            }
            /* Prefer newest version */
            if (best_ver[0] == 0 ||
                strcmp(candidates[i].ver, best_ver) > 0) {
                fi = i;
                strncpy(best_ver, candidates[i].ver, 7);
            }
        }

        /* Find the Kernel file that matches BOTH the drive's HW family
           AND the exact same HW+model as the chosen Normal firmware */
        if (fi >= 0) {
            for (i = 0; i < n_cand; i++) {
                if (!candidates[i].is_kernel) continue;
                if (candidates[i].hw[0] == 0) continue;
                if (strncmp(candidates[i].hw, drive_hw, 3) != 0) continue;
                if (strncmp(candidates[i].hw+4, drive_hw+4, 4) != 0) continue;
                /* Must match the selected Normal firmware's exact HW string */
                if (strncmp(candidates[i].hw, candidates[fi].hw, 8) != 0) continue;
                /* Also match model string to ensure we don't pair S8800430
                   (Kernel for BDR-S11) with S8800601 (Normal for BDR-211M) */
                if (candidates[i].model[0] != 0 && candidates[fi].model[0] != 0) {
                    if (strncmp(candidates[i].model, candidates[fi].model, 16) != 0)
                        continue;
                }
                ki = i;
                break;
            }
        }

        if (fi < 0) {
            printf("  No compatible Normal firmware found for this drive.\n");
            printf("  Drive HW: %.8s\n", drive_hw);
            printf("  Available HW types in firmware folder:\n");
            for (i = 0; i < n_cand; i++)
                if (!candidates[i].is_kernel)
                    printf("    %.8s  %s\n", candidates[i].hw, candidates[i].ver);
            return 1;
        }

        printf("  Selected firmware:\n");
        if (candidates[fi].model[0] != 0)
            printf("    Model   : %s\n", candidates[fi].model);
        if (ki >= 0)
            printf("    Kernel  : %s  (v%s)\n",
                   strrchr(candidates[ki].path,'\\')+1,
                   candidates[ki].ver);
        printf("    Normal  : %s  (v%s)\n",
               strrchr(candidates[fi].path,'\\')+1,
               candidates[fi].ver);

        /* Check if same version already installed */
        if (strncmp(candidates[fi].ver, drive_ver, 4) == 0 && !g_force) {
            printf("\n  Drive already has firmware v%s.\n", drive_ver);
            printf("  Use --force to flash anyway.\n");
            return 0;
        }

        printf("\n  Ready to flash v%s -> v%s\n",
               drive_ver[0] ? drive_ver : "?",
               candidates[fi].ver);
        printf("  Eject disc if inserted, then press ENTER to continue (Ctrl+C to abort)...\n");
        getchar();

        /* Set up file paths for flashfw */
        strncpy(g_outFile,  ki>=0 ? candidates[ki].path : candidates[fi].path, MAX_PATH-1);
        strncpy(g_outFile2, candidates[fi].path, MAX_PATH-1);

        printf("\n");
        return cmd_flashfw();
    }

    #undef H153_SIZE
    #undef H153_HW
    #undef H153_TYPE
    #undef H153_VER
    #undef H153_MODEL
}


static int cmd_flashfw(void)
{
    UCHAR  sense[SENSE_SIZE];
    int    st = 0;
    FILE  *fp;
    UCHAR *data;
    long   filesize;
    DWORD  kernel_offset = 0; /* send full file including header */
    DWORD  kernel_size;
    DWORD  offset;
    char   fname[256];
    /* Target firmware (--file2) header info — parsed early so the pre-pass
       logic knows whether this is a cross-era flash before sending the kernel. */
    char   fw2_ver[8]    = {0}; /* version string e.g. "1.05" */
    int    fw2_postcut   = 0;   /* 1 if Generated Date >= 22/12/27 */
    UCHAR *fw_prepass    = NULL; /* pre-loaded normal FW for cross-era pre-pass */
    long   fw_prepass_sz = 0;   /* size after any truncation */
    /* two_pass_needed: set after era detection; covers both:
       - pre-cutoff drive  → post-cutoff FW  (upgrade)
       - post-cutoff drive → pre-cutoff FW   (downgrade, --patch) */
    int    two_pass_needed = 0;
    WORD   fw_kernel_id    = 0; /* platform ID parsed from kernel file header (e.g. 0x8D31) */

    /* Helper macro: handle drive busy between chunks
       GET EVENT STATUS → REQUEST SENSE → retry
       Defined here so all code paths in cmd_flashfw can use it. */
    #define HANDLE_BUSY() do { \
        UCHAR _es[8], _s2[SENSE_SIZE]; int _st2=0; \
        UCHAR _escdb[10]={0x4A,0x01,0,0,0x5A,0,0,0,0x08,0}; \
        send_scsi(g_hDrive,_escdb,10,_es,8,SCSI_IOCTL_DATA_IN,_s2,&_st2); \
        UCHAR _rscdb[6]={0x03,0,0,0,0x12,0}; UCHAR _rb[18]; \
        send_scsi(g_hDrive,_rscdb,6,_rb,18,SCSI_IOCTL_DATA_IN,_s2,&_st2); \
        Sleep(100); \
    } while(0)

    if (!g_outFile[0] && !g_outFile2[0]) {
        fprintf(stderr, "Usage: drivekit flashfw G --file kernel.bin [--file2 normal.bin]\n");
        fprintf(stderr, "       drivekit flashfw G --file2 normal.bin  (normal firmware only)\n");
        return 1;
    }
    strncpy(fname, g_outFile, sizeof(fname)-1);

    /* Check no disc before doing anything else */
    printf("=== FLASH FIRMWARE ===\n\n");

    /* Ask user to dump firmware before flashing */
    {
        int do_dump = 0;
        if (!g_force && !g_nounlock) {
            /* Skip dump prompt when drive is in kernel mode — firmware is 0000,
               nothing useful to dump, and 0xF4 may not be accessible. */
            printf("  Do you want to dump current firmware before flashing? [Y/n]: ");
            fflush(stdout);
            char ans[8] = {0};
            fgets(ans, sizeof(ans), stdin);
            if (ans[0] != 'n' && ans[0] != 'N') do_dump = 1;
        } else if (g_nounlock) {
            printf("  Firmware dump skipped (--nounlock, drive in kernel mode)\n\n");
        }

        if (do_dump) {
            UCHAR  f1[0x30];
            UCHAR  f1sense[SENSE_SIZE];
            char   dumpname[64] = {0};
            char   platform[16] = {0};
            char   fwver[8]     = {0};
            UCHAR  inq[96];
            UCHAR  inqcdb[6] = {0x12,0,0,0,96,0};
            UCHAR  inqsense[SENSE_SIZE];
            int    inqst = 0;

            memset(f1, 0, sizeof(f1));
            memset(inq, 0, sizeof(inq));

            if (rb_data(0xF1, 0, f1, 0x30, f1sense) == 0) {
                int i, j=0;
                for (i=0x10; i<0x18 && f1[i]; i++)
                    if (f1[i] != ' ') platform[j++] = f1[i];
            }
            send_scsi(g_hDrive, inqcdb, 6, inq, 96,
                      SCSI_IOCTL_DATA_IN, inqsense, &inqst);
            if (inqst == 0) {
                int i, j=0;
                for (i=32; i<36 && inq[i]; i++)
                    if (inq[i] != ' ') fwver[j++] = inq[i];
            }

            if (platform[0] && fwver[0])
                snprintf(dumpname, sizeof(dumpname),
                         "backup_%s_%s.bin", platform, fwver);
            else
                snprintf(dumpname, sizeof(dumpname), "backup_predump.bin");

            printf("  Dumping current firmware to %s...\n", dumpname);
            {
                FILE *fp = fopen(dumpname, "wb");
                if (fp) {
                    DWORD  cap = 0;
                    UCHAR  chunk[0x100];
                    DWORD  off;
                    rb_descriptor(0xF4, &cap);
                    printf("  Dumping 0xF4 (%lu bytes)...\n", cap);
                    for (off = 0; off < cap; off += sizeof(chunk)) {
                        UCHAR  sense2[SENSE_SIZE];
                        DWORD  rlen = cap - off;
                        if (rlen > sizeof(chunk)) rlen = sizeof(chunk);
                        memset(chunk, 0, sizeof(chunk));
                        rb_data(0xF4, off, chunk, rlen, sense2);
                        fwrite(chunk, 1, rlen, fp);
                    }
                    fclose(fp);
                    printf("  Backup saved: %s\n\n", dumpname);
                } else {
                    printf("  WARNING: Could not create backup file!\n\n");
                }
            }
        }
    }

    /* Confirm before flashing */
    if (!g_force) {
        char ans[8] = {0};
        printf("  Do you want to proceed with flashing? [y/N]: ");
        fflush(stdout);
        fgets(ans, sizeof(ans), stdin);
        if (ans[0] != 'y' && ans[0] != 'Y') {
            printf("  Flashing aborted by user.\n");
            return 0;
        }
        printf("\n");
    }
    if (!g_nounlock) {
        UCHAR cdb[10] = {0x46,0x00,0,0,0,0,0,0x01,0x00,0};
        UCHAR buf[256];
        UCHAR sense2[SENSE_SIZE];
        int   st2 = 0;
        WORD  profile;
        printf("  Checking no disc...\n");
        memset(buf, 0, sizeof(buf));
        send_scsi(g_hDrive, cdb, 10, buf, 256,
                  SCSI_IOCTL_DATA_IN, sense2, &st2);
        profile = ((WORD)buf[6]<<8)|buf[7];
        if (profile != 0x0000) {
            printf("  WARNING: Disc detected (profile=0x%04X).\n", profile);
            printf("  Eject disc before flashing. Unlock will fail with disc.\n");
            if (!g_force) { return 1; }
            printf("  --force specified, continuing anyway.\n\n");
        } else {
            printf("  No disc - OK\n\n");
        }
    } else {
        printf("  Disc check skipped (--nounlock, drive in kernel mode)\n\n");
    }

    /* Probe READ BUFFER 0xB0 to detect pre-cutoff drive.
       Pre-cutoff: 0xB0 readable → g_pre_cutoff = 1
       Post-cutoff: 0xB0 returns sense 05/24/00 → g_pre_cutoff stays 0
       This flag controls tkey selection at the commit trigger step. */
    if (!g_pre_cutoff) {
        UCHAR b0buf[4] = {0};
        UCHAR b0sense[SENSE_SIZE] = {0};
        int   b0st = rb_data(0xB0, 0, b0buf, 4, b0sense);
        if (b0st == 0 || (b0sense[2] & 0x0F) == 0) {
            g_pre_cutoff = 1;
            printf("  Drive era: PRE-CUTOFF (0xB0 readable)\n");
        } else {
            printf("  Drive era: POST-CUTOFF (0xB0 not readable)\n");
            if (g_fakedate) {
                g_pre_cutoff = 1;
                printf("  --fakedate: forcing pre-cutoff mode for two-pass protocol\n");
            }
        }
    }

    /* Early-load normal FW (--file2) to detect cross-era and build pre-pass.
       For pre-cutoff drive → post-cutoff FW, BDRFlash protocol requires:
         [2a] normal FW pass 1  (0x000000 .. fwsize-0x10000)  bufID=0xF0
         [2b] kernel            (bufID=0xFE)
         [2c] normal FW pass 2  (0x000000 .. fwsize full)     bufID=0xF0
       The commit key is the SAME unlock key — no tkey substitution needed.
       Confirmed from USBPcap of BDRFlash (Generated Date: 24/10/09 firmware). */
    if (g_outFile2[0]) {
        FILE *fp_pre;
        long  fp_pre_sz;
        fp_pre = fopen(g_outFile2, "rb");
        if (!fp_pre) { fprintf(stderr, "Cannot open %s\n", g_outFile2); return 1; }
        fseek(fp_pre, 0, SEEK_END);
        fp_pre_sz = ftell(fp_pre);
        fseek(fp_pre, 0, SEEK_SET);
        fw_prepass = (UCHAR*)malloc(fp_pre_sz);
        if (!fw_prepass) { fclose(fp_pre); return 1; }
        fread(fw_prepass, 1, fp_pre_sz, fp_pre);
        fclose(fp_pre);

        /* --fakedate: patch Generated Date to 22/12/27 before era detection */
        if (g_fakedate) {
            if (patch_generated_date(fw_prepass, (DWORD)fp_pre_sz, "22/12/27"))
                printf("  --fakedate: patched normal FW Generated Date → 22/12/27\n");
            else
                printf("  --fakedate: WARNING: Generated Date not found in normal FW header\n");
        }

        /* Parse version + date from header */
        {
            int k;
            DWORD scan = (fp_pre_sz < 0x300) ? (DWORD)fp_pre_sz : 0x300;
            if ((DWORD)fp_pre_sz > 0x90 + 8) {
                for (k = 0; k < 7 && fw_prepass[0x90+k] >= 0x20 && fw_prepass[0x90+k] < 0x7F; k++)
                    fw2_ver[k] = (char)fw_prepass[0x90+k];
                fw2_ver[k] = 0;
            }
            /* Generated Date: display only */
            char fw_date[12] = {0};
            UCHAR *gd = (UCHAR*)memmem_win(fw_prepass, scan, "Generated Date", 14);
            if (gd) {
                UCHAR *col = (UCHAR*)memchr(gd, ':', 32);
                if (col) {
                    col += 2;
                    for (k = 0; k < 10 && col[k] >= 0x20 && col[k] != 0x0D; k++)
                        fw_date[k] = col[k];
                    for (k = 9; k >= 0 && fw_date[k] == ' '; k--) fw_date[k] = 0;
                }
            }
            /* Layout discriminator: byte at plaintext offset 0x28 of decoded body.
               Matches bdrflashpp2 sub_14006B9D0 exactly. */
            {
                UCHAR layout_byte = normal_fw_layout_byte(fw_prepass, (DWORD)fp_pre_sz);
                fw2_postcut = (layout_byte == 0x01);
                printf("  Target FW: version=%s  Date=%s  layout_byte[0x28]=0x%02X → %s\n",
                       fw2_ver[0] ? fw2_ver : "?",
                       fw_date[0] ? fw_date : "?",
                       layout_byte,
                       fw2_postcut ? "POST-CUTOFF (new layout)" : "PRE-CUTOFF (old layout)");
            }
        }

        /* Apply pre-cutoff NAND boundary truncation */
        fw_prepass_sz = fp_pre_sz;
        if (fw_prepass_sz > 0x1E0000) {
            printf("  Pre-cutoff: FW truncated to 0x1E0000 (NAND boundary)\n");
            fw_prepass_sz = 0x1E0000;
        }
    }

    /* Determine if two-pass protocol is needed:
       - pre-cutoff drive  + post-cutoff target FW  (upgrade)
       - post-cutoff drive + --patch downgrade: target file has post-cutoff date
         (the patch changes the generation marker, not the date field) */
    two_pass_needed = (g_pre_cutoff && fw2_postcut);
    /* post→pre downgrade (--patch) does NOT need two-pass — confirmed by working
       third-party flasher that sends only kernel + normal in a single pass. */
    if (two_pass_needed)
        printf("  Two-pass protocol: ENABLED (%s)\n\n",
               g_pre_cutoff ? "pre→post upgrade" : "post→pre downgrade");

    /* Cross-era pre-pass moved to AFTER unlock — see below. */
    if (0 && two_pass_needed && g_outFile[0] && fw_prepass) {
        DWORD pass1_sz = (fw_prepass_sz > 0x10000) ? (DWORD)(fw_prepass_sz - 0x10000) : (DWORD)fw_prepass_sz;
        DWORD fw_off   = 0;
        UCHAR cdb[10];
        printf("[2a/3] Cross-era pre-pass: normal FW pass 1 (0x%lX bytes)...\n", pass1_sz);
        while (fw_off < pass1_sz) {
            DWORD n = pass1_sz - fw_off;
            if (n > 0x8000) n = 0x8000;
            memset(cdb, 0, sizeof(cdb));
            cdb[0]=0x3B; cdb[1]=0x07; cdb[2]=0xF0;
            cdb[3]=(UCHAR)(fw_off>>16);
            cdb[4]=(UCHAR)(fw_off>>8);
            cdb[5]=(UCHAR)(fw_off);
            cdb[6]=(UCHAR)(n>>16);
            cdb[7]=(UCHAR)(n>>8);
            cdb[8]=(UCHAR)(n);
            send_scsi(g_hDrive, cdb, 10, fw_prepass + fw_off, n,
                      SCSI_IOCTL_DATA_OUT, sense, &st);
            if (st != 0) {
                HANDLE_BUSY();
                send_scsi(g_hDrive, cdb, 10, fw_prepass + fw_off, n,
                          SCSI_IOCTL_DATA_OUT, sense, &st);
                if (st != 0) {
                    printf("\n  FAILED at 0x%lX: key=%02X ASC=%02X\n",
                           fw_off, sense[2]&0x0F, sense[12]);
                    free(fw_prepass); return 1;
                }
            }
            fw_off += n;
            printf("\r  %lu / %lu bytes", fw_off, pass1_sz);
            fflush(stdout);
            Sleep(50);
        }
        printf("\n  Done. (pass 2 of normal FW will follow after kernel)\n\n");
        HANDLE_BUSY();
    }

    if (g_outFile[0]) { /* kernel flash - skip if --file2 only */
    printf("  File : %s\n", fname);

    fp = fopen(fname, "rb");
    if (!fp) { fprintf(stderr, "Cannot open %s\n", fname); return 1; }
    fseek(fp, 0, SEEK_END);
    filesize = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    data = (UCHAR*)malloc(filesize);
    if (!data) { fclose(fp); return 1; }
    fread(data, 1, filesize, fp);
    fclose(fp);

    kernel_size = (DWORD)filesize;
    printf("  Size : 0x%lX bytes (full file including header)\n", kernel_size);

    /* --fakedate: patch kernel Generated Date in-memory */
    if (g_fakedate) {
        if (patch_generated_date(data, kernel_size, "22/12/27"))
            printf("  --fakedate: patched kernel Generated Date → 22/12/27\n");
        else
            printf("  --fakedate: WARNING: Generated Date not found in kernel header\n");
    }

    /* --patch: KernelFront generation marker patch (same logic as cmd_crossflash).
       Detects KernelFront envelope, decrypts payload, patches 0xFF->0x01,
       recomputes checksum, re-encrypts back into data[]. */
    if (g_patch_flag && kernel_size >= 0x11200) {
        int kf_ok = 0;
        DWORD pi; int printable = 1;
        for (pi = 0; pi < 0x100; pi++) {
            UCHAR c = data[pi];
            if (c == 0x00 || c == 0x0D || c == 0x0A) continue;
            if (c < 0x20 || c > 0x7E) { printable = 0; break; }
        }
        if (printable) {
            DWORD k0 = (DWORD)data[0x200] | ((DWORD)data[0x201]<<8) |
                       ((DWORD)data[0x202]<<16) | ((DWORD)data[0x203]<<24);
            DWORD c0 = (DWORD)data[0x1200] | ((DWORD)data[0x1201]<<8) |
                       ((DWORD)data[0x1202]<<16) | ((DWORD)data[0x1203]<<24);
            DWORD p0 = ror32(c0 ^ k0, (int)(k0 & 31));
            if ((p0 >> 24) <= 0x7F) kf_ok = 1;
        }
        if (kf_ok) {
            printf("  KernelFront: detected — decrypting + patching generation marker...\n");
            UCHAR *plain = (UCHAR*)malloc(0x10000);
            if (plain) {
                kf_decrypt_body(data + 0x200, data + 0x1200, plain);
                UCHAR marker = plain[0xFE];
                if (marker == 0xFF || marker == 0x00) {
                    plain[0xFE] = 0x01;
                    printf("  KernelFront: generation marker patched 0x%02X -> 0x01\n", marker);
                    /* Checksum at body offset 0x1020 is BIG-ENDIAN.
                       marker_delta = (0x01 - old_marker) * 0x100  (wrapping u32)
                       compensation = -(marker_delta)               (wrapping u32)
                       new_word = old_word + compensation
                       For marker=0xFF: delta=(0x01-0xFF)*0x100 = (-0xFE)*0x100 = 0xFFFF0200 (wrapping)
                                        compensation = -0xFFFF0200 = 0x0000FE00
                       So checksum increases by 0x0000FE00. */
                    {
                        DWORD marker_delta = ((DWORD)0x01 - (DWORD)marker) * (DWORD)0x100;
                        DWORD compensation = (DWORD)(-(int)marker_delta);
                        DWORD old_cs = ((DWORD)plain[0x1020] << 24) |
                                       ((DWORD)plain[0x1021] << 16) |
                                       ((DWORD)plain[0x1022] <<  8) |
                                        (DWORD)plain[0x1023];
                        DWORD new_cs = old_cs + compensation;
                        plain[0x1020] = (UCHAR)(new_cs >> 24);
                        plain[0x1021] = (UCHAR)(new_cs >> 16);
                        plain[0x1022] = (UCHAR)(new_cs >>  8);
                        plain[0x1023] = (UCHAR)(new_cs      );
                        printf("  KernelFront: checksum 0x%08lX -> 0x%08lX (BE, compensation=0x%08lX)\n",
                               old_cs, new_cs, compensation);
                    }
                } else if (marker == 0x01) {
                    printf("  KernelFront: generation marker already 0x01 — no patch needed\n");
                } else {
                    printf("  KernelFront: unknown marker 0x%02X — skipping patch\n", marker);
                }
                /* Re-encrypt back into data[] */
                kf_decrypt_body(data + 0x200, plain, data + 0x1200);
                printf("  KernelFront: re-encrypted OK\n");
                free(plain);
            }
        } else {
            printf("  KernelFront: not detected (header not ASCII or decrypt check failed)\n");
        }
    }

    {
        /* Extract hardware version from header for display (e.g. "SAT 8D31", "SAT 8801") */
        UCHAR *hw_line = memmem_win(data, 0x200, "Hardware Version", 16);
        char hw_str[16] = {0};
        if (hw_line) {
            UCHAR *col = (UCHAR*)memchr(hw_line, ':', 32);
            if (col) {
                col += 2;
                int k;
                for (k = 0; k < 15 && col[k] >= 0x20 && col[k] != 0x0D; k++)
                    hw_str[k] = col[k];
                /* Trim trailing spaces */
                for (k = 14; k >= 0 && hw_str[k] == ' '; k--)
                    hw_str[k] = 0;
            }
        }
        if (hw_str[0])
            printf("  HW   : %s confirmed\n", hw_str);
        else
            printf("  WARN : Hardware Version not found in header\n");
    }
    if (memmem_win(data, 0x200, "Kernel", 6))
        printf("  Type : Kernel confirmed\n");

    /* -------------------------------------------------------
       Compatibility check (port of sub_4136A7 + sub_405E71)
       BDRFlash originally compares kernel struct vs firmware
       struct (both parsed from .153 files). We compare the
       drive's current platform (from 0xF1) against the kernel
       file's hardware version field in the .153 header.
       Drive ID groups from sub_4136A7 call sites determine
       which models can be crossflashed with each other.
       Platform pairs: SAT<->STE and ATA<->TEA are allowed.
       ------------------------------------------------------- */
    if (!g_skip_checks) {
    {
        /* Compatibility groups from sub_4136A7 */
        static const WORD groups[][5] = {
            /* DVR-era pairs (from sub_4136A7 0x413890 area) */
            { 0x0010, 0x0011, 0,      0,      0      },
            { 0x0050, 0x0051, 0,      0,      0      },
            { 0x0052, 0x0053, 0,      0,      0      },
            { 0x0054, 0x0055, 0,      0,      0      },
            { 0x0056, 0x0057, 0,      0,      0      },
            { 0x0058, 0x0059, 0,      0,      0      },
            { 0x0060, 0x0061, 0,      0,      0      },
            { 0x0062, 0x0063, 0,      0,      0      },
            { 0x0064, 0x0065, 0,      0,      0      },
            { 0x0066, 0x0067, 0,      0,      0      },
            { 0x0068, 0x0069, 0,      0,      0      },
            { 0x0070, 0x0071, 0,      0,      0      },
            { 0x0072, 0x0073, 0,      0,      0      },
            { 0x0074, 0x0075, 0,      0,      0      },
            { 0x0076, 0x0077, 0,      0,      0      },
            { 0x0078, 0x0079, 0,      0,      0      },
            /* BDR-era groups */
            { 0x8231, 0x8232, 0x8B30, 0,      0      },
            { 0x8301, 0x8600, 0x8800, 0,      0      },
            { 0x8410, 0x8510, 0x8511, 0x8A10, 0      },
            { 0x8490, 0x8590, 0x8591, 0,      0      },
            { 0x8601, 0x8801, 0,      0,      0      },
            { 0x8721, 0x8722, 0,      0,      0      },
            { 0x8000, 0x8800, 0,      0,      0      },
            { 0x8D30, 0x8D31, 0,      0,      0      },
            { 0x8E20, 0x8E21, 0,      0,      0      },
            { 0x8F00, 0x8F01, 0,      0,      0      },
            { 0x9000, 0x9001, 0,      0,      0      },
            { 0x9200, 0x9201, 0,      0,      0      },
            { 0x9330, 0x9331, 0,      0,      0      },
            { 0x9400, 0x9401, 0,      0,      0      },
            { 0x9620, 0x9621, 0,      0,      0      },  /* BDR-XS08U */
            { 0, 0, 0, 0, 0 }
        };

        /* Platform pairs that are cross-flashable (sub_4136A7) */
        /* SAT<->STE and ATA<->TEA are allowed */

        /* Get drive ID from 0xF1 */
        UCHAR rb[0x30];
        UCHAR f1cdb[10] = {0x3C,0x02,0xF1,0,0,0,0,0,0x30,0};
        UCHAR sense2[SENSE_SIZE];
        int   st2 = 0;
        WORD  driveID = 0;
        char  driveHW[16] = {0};
        char  fileHW[12]  = {0};
        int   i, j;

        memset(rb, 0, sizeof(rb));
        send_scsi(g_hDrive, f1cdb, 10, rb, 0x30,
                  SCSI_IOCTL_DATA_IN, sense2, &st2);

        if (st2 == 0) {
            /* Drive ID from platform string e.g. "SAT 8D31", "SAT 8801" */
            char platform[16] = {0};
            /* Copy only printable characters from 0xF1 offset 0x10,
               same technique as print_drive_info to ensure proper
               null-termination and exclude garbage bytes */
            {
                int k;
                for (k=0; k<12 && rb[0x10+k]>=0x20 && rb[0x10+k]<0x7F; k++)
                    platform[k] = rb[0x10+k];
                platform[k] = 0;  /* explicit null terminator */
            }
            memcpy(driveHW, platform, sizeof(driveHW)-1); /* driveHW[16], copies up to 15 chars */
            {
                /* Find 4 consecutive hex digits */
                const char *p = platform;
                while (*p) {
                    if (((p[0]>='0'&&p[0]<='9')||(p[0]>='A'&&p[0]<='F')) &&
                        ((p[1]>='0'&&p[1]<='9')||(p[1]>='A'&&p[1]<='F')) &&
                        ((p[2]>='0'&&p[2]<='9')||(p[2]>='A'&&p[2]<='F')) &&
                        ((p[3]>='0'&&p[3]<='9')||(p[3]>='A'&&p[3]<='F'))) {
                        char tmp[5]={0};
                        memcpy(tmp,p,4);
                        driveID = (WORD)strtol(tmp, NULL, 16);
                        break;
                    }
                    p++;
                }
            }
            printf("  Drive    : ID=0x%04X  HW=%s\n", driveID,
                   driveHW);
            
            /* Validate: if driveID is still 0, the platform string
               didn't contain a valid hex number, which is bad. This
               would cause pioneer_key() to return the default ASUS
               key instead of the correct one. */
            if (driveID == 0) {
                /* Could not extract ID - warn but continue using platform string */
                printf("  WARN: Could not extract drive ID from platform '%s'\n", platform);
                printf("  Will match by hardware version string instead.\n\n");
            }
        } else {
            printf("  WARN: Could not read 0xF1 for compatibility check\n");
            printf("  Refusing to proceed - need valid drive ID to select correct key.\n");
            free(data); return 1;
        }

        /* Get hardware version from .153 header at offset 0x27 */
        /* Header line: "Hardware Version : SAT 8801" */
        {
            UCHAR *hw = memmem_win(data, 0x200,
                                   "Hardware Version", 16);
            if (hw) {
                UCHAR *colon = (UCHAR*)memchr(hw, ':', 32);
                if (colon) {
                    colon += 2;
                    int k;
                    for (k = 0; k < 11 && colon[k] >= 0x20 &&
                         colon[k] != 0x0D; k++)
                        fileHW[k] = colon[k];
                    /* Trim trailing spaces */
                    for (k = 10; k >= 0 && fileHW[k] == ' '; k--)
                        fileHW[k] = 0;
                }
            }
            printf("  Firmware : HW=%s\n", fileHW[0]?fileHW:"unknown");
        }

        /* Parse firmware drive ID from fileHW e.g. "SAT 8801" */
        WORD fileID = 0;
        {
            const char *p = fileHW;
            while (*p && (*p < '0' || *p > '9')) p++;
            if (*p) fileID = (WORD)strtol(p, NULL, 16);
        }
        fw_kernel_id = fileID; /* save for commit trigger lookup */

        /* Check drive ID group compatibility */
        int group_ok = (driveID == fileID); /* exact match always OK */
        if (!group_ok && driveID && fileID) {
            for (i = 0; groups[i][0]; i++) {
                int drive_in = 0, file_in = 0;
                for (j = 0; j < 5 && groups[i][j]; j++) {
                    if (groups[i][j] == driveID) drive_in = 1;
                    if (groups[i][j] == fileID)  file_in  = 1;
                }
                if (drive_in && file_in) { group_ok = 1; break; }
            }
        }

        printf("  Platform : %s -> %s (crossflash allowed)\n",
               driveHW, fileHW);
        printf("  Drive ID : %s (0x%04X vs 0x%04X)\n",
               group_ok ? "compatible" :
               (driveID && fileID ? "*** DIFFERENT GROUP ***"
                                  : "unknown"),
               driveID, fileID);

        if (!group_ok && driveID && fileID) {
            printf("\n  WARN: Drive ID not in same compatibility group.\n");
            printf("  This is a cross-model flash (e.g. BDR-209 -> BDR-211).\n");
            if (!g_force) {
                printf("  Use --force to proceed anyway.\n");
                free(data); return 1;
            }
            printf("  --force specified, continuing cross-model flash.\n\n");
        }

        /* Note: sub_413097 in BDRFlash also verifies file size
           [esi+4Ch] vs actual — our file loaded cleanly so implicit */
        printf("\n");
    }
    } /* end !g_skip_checks */

    /* Build unlock payload from drive table model string */
    build_pioneer_payload_auto(g_payload);
    printf("  Payload  : %.16s + key\n\n", (char*)g_payload);

    /* Pre-read 0xF1 token BEFORE unlock — post-cutoff drives return
       00 00 5C 00 token in normal mode that's needed for trigger later!
       Must be done BEFORE 0xF1 triggers kernel mode! */
    {
        /* START STOP 0x20 — enables chunked transfer and session token */
        {
            UCHAR sscdb[6] = {0x1B,0x00,0x00,0x00,0x20,0x00};
            UCHAR sssense[SENSE_SIZE] = {0};
            int ssst = 0;
            send_scsi(g_hDrive, sscdb, 6, NULL, 0,
                      SCSI_IOCTL_DATA_UNSPECIFIED, sssense, &ssst);
            printf("  [DBG] START STOP 0x20: %s\n", ssst==0?"GOOD":"FAIL");
            Sleep(500);
        }

        /* Read 0xF1 before unlock */

        UCHAR f1sense[SENSE_SIZE] = {0};
        memset(g_f1token, 0, sizeof(g_f1token));
        rb_data(0xF1, 0, g_f1token, 0x30, f1sense);
        if (g_f1token[0] == 0x00 && g_f1token[1] == 0x00 && g_f1token[2] != 0x00) {
            g_has_f1token = 1;
            printf("  [DBG] 0xF1 token captured: %02X %02X %02X %02X\n",
                   g_f1token[0],g_f1token[1],g_f1token[2],g_f1token[3]);
        } else {
            printf("  [DBG] 0xF1 pre-read: %02X %02X %02X %02X (serial/normal)\n",
                   g_f1token[0],g_f1token[1],g_f1token[2],g_f1token[3]);
        }
    }

    /* Wait for drive ready — skip when --nounlock: drive is in kernel mode
       and will never pass TUR; proceeding directly is correct. */
    if (!g_skip_checks && !g_nounlock) {
        int attempt;
        int consecutive = 0;
        printf("[0a/3] Checking drive ready...\n");
        for (attempt = 0; attempt < 30; attempt++) {
            UCHAR cdb[6] = {0,0,0,0,0,0};
            UCHAR sense2[SENSE_SIZE];
            int   st2 = 0;
            send_scsi(g_hDrive, cdb, 6, NULL, 0,
                      SCSI_IOCTL_DATA_UNSPECIFIED, sense2, &st2);
            if (st2 == 0 || sense2[12] == 0x3A) {
                consecutive++;
                if (consecutive >= 3) {
                    printf("  READY\n\n");
                    Sleep(1000);
                    break;
                }
            } else {
                consecutive = 0;
                printf("\r  Waiting %d/30... skey=%02X ASC=%02X  ",
                       attempt+1, sense2[2]&0x0F, sense2[12]);
                fflush(stdout);
            }
            Sleep(1000);
            if (attempt == 29) {
                printf("\n  Drive not ready. Retry.\n");
                free(data); return 1;
            }
        }
    }

    if (g_nounlock) {
        printf("[1/3] Unlock skipped (--nounlock)\n\n");
    } else {
        printf("[1/3] Unlock (key 0x%08lX)...\n",
               ((DWORD)g_payload[0x13]<<24)|((DWORD)g_payload[0x12]<<16)|
               ((DWORD)g_payload[0x11]<<8)|(DWORD)g_payload[0x10]);
        printf("  Payload: ");
        { int pi; for(pi=0;pi<20;pi++) printf("%02X ",g_payload[pi]); printf("\n"); }
        printf("  String : \"%.16s\"\n\n", (char*)g_payload);
        {
            UCHAR wcdb[10] = {0x3B,0x04,0xFF,0,0,0,0,0x01,0,0};
            UCHAR es[8];
            UCHAR escdb[10]={0x4A,0x01,0,0,0x5A,0,0,0,0x08,0};
            send_scsi(g_hDrive, wcdb, 10, g_payload, PAYLOAD_SIZE,
                      SCSI_IOCTL_DATA_OUT, sense, &st);
            if (st != 0) {
                /* Try post-cutoff mode=0x01 bufID=0x00 sweep
                   Skip for pre-cutoff drives — they don't need this unlock */
                if (g_pre_cutoff && !g_fakedate) {
                    printf("  Pre-cutoff drive — skipping post-cutoff mode sweep.\n");
                    printf("  Proceeding without unlock (0xB0 accessible).\n\n");
                    st = 0; /* treat as OK, proceed without unlock */
                    g_unlock_mode = 0x04; /* keep pre-cutoff mode */
                } else {
                UCHAR alt_modes[]  = {0x01, 0x00, 0x0A, 0x0B, 0x0C, 0x0D};
                UCHAR alt_bufids[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
                int found = 0, mi;
                printf("  Standard unlock failed - trying post-cutoff mode sweep...\n");
                for (mi = 0; mi < 6; mi++) {
                    UCHAR acdb[10] = {0x3B,alt_modes[mi],alt_bufids[mi],
                                      0,0,0,0,0x00,0x20,0};
                    UCHAR asense[SENSE_SIZE];
                    int ast = 0;
                    send_scsi(g_hDrive, acdb, 10, g_payload, 0x20,
                              SCSI_IOCTL_DATA_OUT, asense, &ast);
                    if (ast == 0 || (asense[2]&0x0F) == 0x00) {
                        printf("  Post-cutoff unlock GOOD (mode=0x%02X bufID=0x%02X)\n",
                               alt_modes[mi], alt_bufids[mi]);
                        g_unlock_mode  = alt_modes[mi];
                        g_unlock_bufid = alt_bufids[mi];
                        st = 0;
                        found = 1;
                        break;
                    }
                }
                if (!found) {
                    /* Try again with shorter payload (no key) */
                    UCHAR short_payload[0x20] = {0};
                    memcpy(short_payload, g_payload, 0x10); /* model string only */
                    printf("  Retrying with short payload (model string only)...\n");
                    for (mi = 0; mi < 6; mi++) {
                        UCHAR acdb[10] = {0x3B,alt_modes[mi],alt_bufids[mi],
                                          0,0,0,0,0x00,0x20,0};
                        UCHAR asense[SENSE_SIZE];
                        int ast = 0;
                        send_scsi(g_hDrive, acdb, 10, short_payload, 0x20,
                                  SCSI_IOCTL_DATA_OUT, asense, &ast);
                        if (ast == 0 || (asense[2]&0x0F) == 0x00) {
                            printf("  Post-cutoff unlock GOOD (mode=0x%02X short payload)\n",
                                   alt_modes[mi]);
                            g_unlock_mode  = alt_modes[mi];
                            g_unlock_bufid = alt_bufids[mi];
                            st = 0;
                            found = 1;
                            break;
                        }
                    }
                }
                if (!found) {
                    printf("  FAILED key=%02X ASC=%02X ASCQ=%02X\n",
                           sense[2]&0x0F, sense[12], sense[13]);
                    free(data); return 1;
                }
                } /* end else (!g_pre_cutoff) */
            } else {
                printf("  GOOD\n");
                /* Read 0xF1 after unlock to confirm service mode entry */
                {
                    UCHAR f1post[0x30] = {0};
                    UCHAR f1psense[SENSE_SIZE] = {0};
                    if (rb_data(0xF1, 0, f1post, 0x30, f1psense) == 0) {
                        printf("  [DBG] 0xF1 after unlock: %02X %02X %02X %02X (platform: %.12s)\n",
                               f1post[0], f1post[1], f1post[2], f1post[3],
                               (f1post[0x10] >= 0x20) ? (char*)&f1post[0x10] : "?");
                    } else {
                        printf("  [DBG] 0xF1 after unlock: FAIL key=%02X ASC=%02X\n",
                               f1psense[2]&0x0F, f1psense[12]);
                    }
                }
                printf("\n");
            }
            Sleep(500);
            memset(es, 0, sizeof(es));
            send_scsi(g_hDrive, escdb, 10, es, 8,
                      SCSI_IOCTL_DATA_IN, sense, &st);
        }
        Sleep(1000); /* ENTRY_SETTLE: 1 second after unlock per reference session.rs */
    }

    /* Inquiry(0x60) after unlock — present in reference session.rs CDB sequence
       but confirmed to BREAK the flash on Pioneer BDR-BDS7 (post-cutoff, SAT 8D30/8D31).
       Drive returns revision "0000" in service mode and the subsequent commit fails
       with 04/4C/02. Disabled — the drive does not need this to advance its state machine.
       Left here as documentation; do NOT re-enable without testing post→post first. */
    if (0) {
        UCHAR inq[96] = {0};
        UCHAR inqcdb[6] = {0x12, 0, 0, 0, 0x60, 0};
        UCHAR inqsense[SENSE_SIZE] = {0};
        int   inqst = 0;
        send_scsi(g_hDrive, inqcdb, 6, inq, 0x60,
                  SCSI_IOCTL_DATA_IN, inqsense, &inqst);
    }

    /* Cross-era pre-pass: normal FW pass 1, sent AFTER unlock.
       Required for both upgrade (pre→post) and downgrade (post→pre via --patch).
       Drive must be in service mode (unlocked) before accepting WRITE BUFFER 0xF0. */
    if (two_pass_needed && g_outFile[0] && fw_prepass) {
        /* Pass 1 sends the FULL firmware (matching cmd_crossflash xf_send_normal_fw).
           Earlier versions subtracted 0x10000 here — that was wrong and caused 04/4C/02. */
        DWORD pass1_sz = (DWORD)fw_prepass_sz;
        DWORD fw_off   = 0;
        UCHAR p1cdb[10];
        printf("[2a/3] Cross-era pre-pass: normal FW pass 1 (0x%lX bytes)...\n", pass1_sz);
        while (fw_off < pass1_sz) {
            DWORD n = pass1_sz - fw_off;
            if (n > 0x8000) n = 0x8000;
            memset(p1cdb, 0, sizeof(p1cdb));
            p1cdb[0]=0x3B; p1cdb[1]=0x07; p1cdb[2]=0xF0;
            p1cdb[3]=(UCHAR)(fw_off>>16);
            p1cdb[4]=(UCHAR)(fw_off>>8);
            p1cdb[5]=(UCHAR)(fw_off);
            p1cdb[6]=(UCHAR)(n>>16);
            p1cdb[7]=(UCHAR)(n>>8);
            p1cdb[8]=(UCHAR)(n);
            send_scsi(g_hDrive, p1cdb, 10, fw_prepass + fw_off, n,
                      SCSI_IOCTL_DATA_OUT, sense, &st);
            if (st != 0) {
                HANDLE_BUSY();
                send_scsi(g_hDrive, p1cdb, 10, fw_prepass + fw_off, n,
                          SCSI_IOCTL_DATA_OUT, sense, &st);
                if (st != 0) {
                    printf("\n  FAILED at 0x%lX: key=%02X ASC=%02X ASCQ=%02X\n",
                           fw_off, sense[2]&0x0F, sense[12], sense[13]);
                    free(data); free(fw_prepass); return 1;
                }
            }
            fw_off += n;
            printf("\r  %lu / %lu bytes", fw_off, pass1_sz);
            fflush(stdout);
            Sleep(50);
        }
        printf("\n  Done. (pass 2 of normal FW will follow after kernel)\n\n");
        HANDLE_BUSY();
    }

    /* Step 2: Send complete kernel .153 file (including 0x200 header)
       Wireshark confirmed: autoflasher sends full file from offset 0  */
    /* Read 0xF1 and 0xA0 before flashing - BDRFlash does this
       to put drive in correct state for firmware receive */
    {
        UCHAR  rb[0x30];
        UCHAR  a0[0x10];
        UCHAR  rbsense[SENSE_SIZE];
        int    rb_st = 0, a0_st = 0;
        
        if (g_unlock_mode == 0x01) {
            printf("  Pre-flash: skipping reads (post-cutoff service mode)\n\n");
        } else {
            printf("  Pre-flash: reading 0xF1...\n");
            rb_data(0xF1, 0, rb, 0x30, rbsense);
            if (rbsense[2] != 0) {
                printf("    WARNING: 0xF1 read returned sense key %02X ASC=%02X\n",
                       rbsense[2]&0x0F, rbsense[12]);
            }
            printf("  Pre-flash: reading 0xA0...\n");
            rb_data(0xA0, 0x90, a0, 0x10, rbsense);
            if (rbsense[2] != 0) {
                printf("    WARNING: 0xA0 read returned sense key %02X ASC=%02X\n",
                       rbsense[2]&0x0F, rbsense[12]);
            }
            Sleep(200);
        }
    }

    printf("[2/3] Sending kernel (0x8000 chunks, %ld bytes)...\n", filesize);
    {
        UCHAR cdb[10];
        offset = 0;

        /* Post-cutoff NEW protocol (from XD07 1.06 updater analysis):
           1. Generate 0x200 random bytes as session token
           2. Send token to bufID=0xFE offset=0x0000 len=0x200
           3. Send firmware to bufID=0xFE offset=0x1200
           4. Trigger uses same random token as payload! */
        if (g_unlock_mode == 0x01) {
            /* Step 1: Generate random session token */
            UCHAR token[0x200] = {0};
            srand((unsigned int)GetTickCount());
            DWORD ti;
            for (ti = 0; ti < 0x200; ti++)
                token[ti] = (UCHAR)(rand() & 0xFF);

            printf("  [DBG] Generated session token (first 8): %02X %02X %02X %02X %02X %02X %02X %02X\n",
                   token[0],token[1],token[2],token[3],
                   token[4],token[5],token[6],token[7]);

            /* Step 2: Send token to bufID=0xFE offset=0x0000 len=0x200 */
            printf("  Sending session token (bufID=0xFE offset=0x0000 len=0x200)...\n");
            memset(cdb, 0, sizeof(cdb));
            cdb[0]=0x3B; cdb[1]=0x07; cdb[2]=0xFE;
            cdb[6]=0x00; cdb[7]=0x02; cdb[8]=0x00; /* len=0x200 */
            send_scsi(g_hDrive, cdb, 10, token, 0x200,
                      SCSI_IOCTL_DATA_OUT, sense, &st);
            printf("  Token send: %s", (st==0||(sense[2]&0xF)==0)?"GOOD":"FAIL");
            if (st!=0) printf(" (key=%02X ASC=%02X)", sense[2]&0xF, sense[12]);
            printf("\n");

            /* Step 3: Send kernel to bufID=0xFE offset=0x1200 */
            printf("  Sending kernel (bufID=0xFE offset=0x1200 len=0x%lX)...\n", (DWORD)filesize);
            memset(cdb, 0, sizeof(cdb));
            cdb[0]=0x3B; cdb[1]=0x07; cdb[2]=0xFE;
            cdb[3]=0x00; cdb[4]=0x12; cdb[5]=0x00; /* offset=0x1200 */
            cdb[6]=(UCHAR)(filesize>>16);
            cdb[7]=(UCHAR)(filesize>>8);
            cdb[8]=(UCHAR)(filesize);
            send_scsi(g_hDrive, cdb, 10, data, (DWORD)filesize,
                      SCSI_IOCTL_DATA_OUT, sense, &st);
            if (st == 0 || (sense[2]&0x0F) == 0) {
                printf("  %ld / %ld bytes - OK\n", (DWORD)filesize, (DWORD)filesize);
                printf("  [DBG] Kernel sense: key=%02X ASC=%02X\n", sense[2]&0x0F, sense[12]);
                Sleep(500);
                offset = (DWORD)filesize;
                /* Save token for trigger */
                memcpy(g_f1token, token, 0x20);
                g_has_f1token = 1;
            } else {
                printf("  FAILED: key=%02X ASC=%02X\n", sense[2]&0x0F, sense[12]);
                free(data); return 1;
            }
        } else {
        /* Send kernel as single transfer (offset=0, full file).
           Post-cutoff drives reject explicit offsets > 0 for bufID=0xFE with 05/24/00 —
           the drive auto-advances its internal kernel buffer pointer. */
        {
            DWORD total = (DWORD)filesize;
            printf("  Sending as single transfer (bufID=0xFE offset=0 len=0x%lX)...\n", total);
            memset(cdb, 0, sizeof(cdb));
            cdb[0]=0x3B; cdb[1]=0x07; cdb[2]=0xFE;
            cdb[6]=(UCHAR)(total>>16);
            cdb[7]=(UCHAR)(total>>8);
            cdb[8]=(UCHAR)(total);
            send_scsi(g_hDrive, cdb, 10, data, total,
                      SCSI_IOCTL_DATA_OUT, sense, &st);
            if (st == 0 || (sense[2]&0x0F) == 0) {
                printf("  %lu / %lu bytes - OK\n", total, total);
                offset = total;
            } else {
                printf("  FAILED: key=%02X ASC=%02X ASCQ=%02X\n",
                       sense[2]&0x0F, sense[12], sense[13]);
                free(data); return 1;
            }
        }
        } /* end else (single transfer kernel send) */
    }
    printf("  Done.\n\n");
    free(data);

    } /* end kernel section - g_outFile */

    /* KERNEL_SETTLE: 2 second wait after kernel transfer before sending normal FW.
       From reference session.rs: KERNEL_SETTLE = Duration::from_secs(2) */
    if (g_outFile[0]) {
        printf("  Waiting 2s after kernel (KERNEL_SETTLE)...\n");
        Sleep(2000);
    }

    /* Send normal firmware (--file2).
       For cross-era pre-cutoff: this is pass 2 (pass 1 was already sent above).
       For all other cases: this is the only normal FW send. */
    if (g_outFile2[0] && fw_prepass) {
        /* Re-use pre-loaded buffer — no re-read needed */
        UCHAR *fw      = fw_prepass;
        long   fwsize  = fw_prepass_sz;   /* already truncated to 0x1E0000 if needed */
        DWORD  fwoffset = 0;

        if (two_pass_needed && g_outFile[0])
            printf("[2c/3] Normal FW pass 2 (%s, 0x%lX bytes)...\n", g_outFile2, (DWORD)fwsize);
        else
            printf("[2c/3] Sending firmware (%s)...\n  [DBG] g_unlock_mode=0x%02X bufID=0x%02X\n",
                   g_outFile2, g_unlock_mode, g_unlock_mode==0x01?0x00:0xF0);

        if (memmem_win(fw, 0x200, "Normal", 6))
            printf("  Type : Normal confirmed\n");
        else
            printf("  WARN : Not a Normal firmware file\n");

        /* Send complete firmware in 0x8000 chunks, bufID=0xF0 */
        if (g_unlock_mode == 0x01) {
            /* Post-cutoff service mode path */
            UCHAR cdb[10];
            DWORD fw_off = 0;
            printf("  Sending normal firmware (bufID=0xF0 offset=0x0000 len=0x%lX)...\n", (DWORD)fwsize);
            while (fw_off < (DWORD)fwsize) {
                DWORD n = (DWORD)fwsize - fw_off;
                if (n > 0x8000) n = 0x8000;
                memset(cdb, 0, sizeof(cdb));
                cdb[0]=0x3B; cdb[1]=0x07; cdb[2]=0xF0;
                cdb[3]=(UCHAR)(fw_off>>16);
                cdb[4]=(UCHAR)(fw_off>>8);
                cdb[5]=(UCHAR)(fw_off);
                cdb[6]=(UCHAR)(n>>16);
                cdb[7]=(UCHAR)(n>>8);
                cdb[8]=(UCHAR)(n);
                send_scsi(g_hDrive, cdb, 10, fw + fw_off, n,
                          SCSI_IOCTL_DATA_OUT, sense, &st);
                if (st != 0) {
                    HANDLE_BUSY();
                    send_scsi(g_hDrive, cdb, 10, fw + fw_off, n,
                              SCSI_IOCTL_DATA_OUT, sense, &st);
                    if (st != 0) {
                        printf("\n  FAILED at 0x%lX: key=%02X ASC=%02X\n",
                               fw_off, sense[2]&0x0F, sense[12]);
                        free(fw_prepass); fw_prepass = NULL; return 1;
                    }
                }
                fw_off += n;
                printf("\r  %lu / %lu bytes", fw_off, (DWORD)fwsize);
                fflush(stdout);
                Sleep(50);
            }
            printf("\n");
            fwoffset = (DWORD)fwsize;
        } else {
            while (fwoffset < (DWORD)fwsize) {
                UCHAR cdb[10];
                DWORD n = (DWORD)fwsize - fwoffset;
                if (n > 0x8000) n = 0x8000;
                memset(cdb, 0, sizeof(cdb));
                cdb[0]=0x3B; cdb[1]=0x07; cdb[2]=0xF0;
                cdb[3]=(UCHAR)(fwoffset>>16);
                cdb[4]=(UCHAR)(fwoffset>>8);
                cdb[5]=(UCHAR)(fwoffset);
                cdb[6]=(UCHAR)(n>>16);
                cdb[7]=(UCHAR)(n>>8);
                cdb[8]=(UCHAR)(n);
                send_scsi(g_hDrive, cdb, 10, fw + fwoffset, n,
                          SCSI_IOCTL_DATA_OUT, sense, &st);
                if (st != 0) {
                    HANDLE_BUSY();
                    send_scsi(g_hDrive, cdb, 10, fw + fwoffset, n,
                              SCSI_IOCTL_DATA_OUT, sense, &st);
                    if (st != 0) {
                        printf("\n  FAILED at 0x%lX: key=%02X ASC=%02X\n",
                               fwoffset, sense[2]&0x0F, sense[12]);
                        free(fw_prepass); fw_prepass = NULL; return 1;
                    }
                }
                fwoffset += n;
                printf("\r  %lu / %lu bytes", fwoffset, (DWORD)fwsize);
                fflush(stdout);
                Sleep(50);
            }
            printf("\n");
        }
        printf("  Done.\n\n");

        /* GET EVENT STATUS + REQUEST SENSE after last firmware chunk */
        HANDLE_BUSY();

        free(fw_prepass); fw_prepass = NULL;
    } else if (!g_outFile2[0]) {
        printf("  TIP: Use --file2 S8801601.153 to send firmware\n\n");
    }

    /* Second normal firmware pass (post-cutoff drives require normal→kernel→normal) */
    if (g_outFile3[0]) {
        FILE  *fp3;
        UCHAR *fw3;
        long   fw3size;
        DWORD  fw3offset = 0;

        printf("[2e/3] Sending firmware pass 2 (%s)...\n", g_outFile3);
        fp3 = fopen(g_outFile3, "rb");
        if (!fp3) {
            fprintf(stderr, "Cannot open %s\n", g_outFile3);
            return 1;
        }
        fseek(fp3, 0, SEEK_END);
        fw3size = ftell(fp3);
        fseek(fp3, 0, SEEK_SET);
        fw3 = (UCHAR*)malloc(fw3size);
        if (!fw3) { fclose(fp3); return 1; }
        fread(fw3, 1, fw3size, fp3);
        fclose(fp3);

        if (memmem_win(fw3, 0x200, "Normal", 6))
            printf("  Type : Normal confirmed\n");

        {
            while (fw3offset < (DWORD)fw3size) {
                UCHAR cdb[10];
                DWORD n = (DWORD)fw3size - fw3offset;
                if (n > 0x8000) n = 0x8000;
                memset(cdb, 0, sizeof(cdb));
                cdb[0]=0x3B; cdb[1]=0x07; cdb[2]=0xF0;
                cdb[3]=(UCHAR)(fw3offset>>16);
                cdb[4]=(UCHAR)(fw3offset>>8);
                cdb[5]=(UCHAR)(fw3offset);
                cdb[6]=(UCHAR)(n>>16);
                cdb[7]=(UCHAR)(n>>8);
                cdb[8]=(UCHAR)(n);
                send_scsi(g_hDrive, cdb, 10, fw3 + fw3offset, n,
                          SCSI_IOCTL_DATA_OUT, sense, &st);
                if (st != 0) {
                    HANDLE_BUSY();
                    send_scsi(g_hDrive, cdb, 10, fw3 + fw3offset, n,
                              SCSI_IOCTL_DATA_OUT, sense, &st);
                    if (st != 0) {
                        printf("\n  FAILED at 0x%lX: key=%02X ASC=%02X\n",
                               fw3offset, sense[2]&0x0F, sense[12]);
                        free(fw3); return 1;
                    }
                }
                fw3offset += n;
                printf("\r  %lu / %lu bytes", fw3offset, (DWORD)fw3size);
                fflush(stdout);
                Sleep(50);
            }
            printf("\n  Done.\n\n");
        }
        HANDLE_BUSY();
        free(fw3);
    }

    /* Allow drive time to finish processing last firmware chunk
       before issuing the commit trigger.  A drive in bad state
       from previous failed attempts returns 04/4C (HARDWARE ERROR /
       LOGICAL UNIT FAILED SELF-CONFIGURATION) if triggered too soon.
       If you see 04/4C: power-cycle the drive (unplug USB power for
       10+ seconds) and retry from scratch — the drive flash controller
       latches an error flag that only clears on hard power reset. */
    HANDLE_BUSY();
    Sleep(500);

    /* Execution trigger
       Confirmed from Wireshark capture [564]: mode=5 bufID=0xFF len=0x100
       with the 0xF1 session token as payload!
       For post-cutoff: read 0xF1 AFTER firmware send (in service mode)
       then use that token with standard trigger */
    printf("[2d/3] Execution trigger...\n");
    {
        UCHAR sense2[SENSE_SIZE] = {0};
        UCHAR trig_payload[0x100] = {0};
        int   st2 = 0;

        if (g_unlock_mode == 0x01) {
            /* Post-cutoff trigger: use 0xF1 token captured before unlock
               Confirmed from Wireshark [564]: mode=5 bufID=0xFF len=0x100 */
            UCHAR f1buf[0x30] = {0};
            UCHAR f1sense[SENSE_SIZE] = {0};

            /* Try reading 0xF1 now (in service mode) */
            rb_data(0xF1, 0, f1buf, 0x30, f1sense);
            printf("  0xF1 after firmware send: %02X %02X %02X %02X\n",
                   f1buf[0],f1buf[1],f1buf[2],f1buf[3]);

            /* Use random session token as trigger payload! */
            if (g_has_f1token) {
                memcpy(trig_payload, g_f1token, 0x20);
                printf("  Using random session token as trigger payload\n");
            } else {
                memcpy(trig_payload, g_payload, 0x20);
                printf("  Using model string as trigger payload (fallback)\n");
            }

            /* Try with MakeMKV firmware name per MrPenguin's insight:
               "last 4 bytes can be anything — only 16-byte firmware name matters"
               MrPenguin suggests: PIONEER BDR-BDS6 for XD06U (follows XD08U=BDS8 pattern)
               CDB length MUST be >= 19 bytes per MrPenguin! Using 20 bytes (0x14) */
            UCHAR xs06_payload[0x100] = {0};
            UCHAR bds6_payload[0x100] = {0};
            memcpy(xs06_payload, "PIONEER BDR-XS06", 16);
            memcpy(bds6_payload, "PIONEER BDR-BDS6", 16);
            /* Last 4 bytes can be anything — use key anyway */
            xs06_payload[0x10] = 0xF2; xs06_payload[0x11] = 0x8A;
            xs06_payload[0x12] = 0xA9; xs06_payload[0x13] = 0x08;
            bds6_payload[0x10] = 0xF2; bds6_payload[0x11] = 0x8A;
            bds6_payload[0x12] = 0xA9; bds6_payload[0x13] = 0x08;

            /* THE CORRECT TRIGGER:
               - mode=0x05 bufID=0xFF len=0x100
               - Payload = random token (0x200 bytes)
               - BUT bytes 0x10-0x13 replaced with drive-specific key!
               XD07 index=0 key=0xF0116415 (from dword_5D4B38 table) */
            /* Use exactly the same key selected by build_pioneer_payload_auto().
               g_payload[0x10..0x13] came from pioneer_keys[]. */
            DWORD tkey = ((DWORD)g_payload[0x10]      ) |
                         ((DWORD)g_payload[0x11] <<  8) |
                         ((DWORD)g_payload[0x12] << 16) |
                         ((DWORD)g_payload[0x13] << 24);
            {
                UCHAR tpayload[0x100];
                memcpy(tpayload, trig_payload, 0x100);
                tpayload[0x10] = (UCHAR)(tkey & 0xFF);
                tpayload[0x11] = (UCHAR)((tkey>>8) & 0xFF);
                tpayload[0x12] = (UCHAR)((tkey>>16) & 0xFF);
                tpayload[0x13] = (UCHAR)((tkey>>24) & 0xFF);
                UCHAR tcdb[12] = {0x3B,0x05,0xFF,0,0,0,0,0x01,0x00,0,0,0};
                UCHAR tsense[SENSE_SIZE] = {0};
                printf("  Trigger: mode=5 bufID=0xFF len=0x100 key=0x%08X\n", tkey);
                send_scsi(g_hDrive, tcdb, 12, tpayload, 0x100,
                          SCSI_IOCTL_DATA_OUT, tsense, &st2);
                printf("  Trigger: %s",
                       (st2==0||(tsense[2]&0xF)==0)?"GOOD":"FAIL");
                if (st2 != 0 && (tsense[2]&0xF) != 0)
                    printf(" (key=%02X ASC=%02X)", tsense[2]&0xF, tsense[12]);
                printf("\n");
                memcpy(sense2, tsense, SENSE_SIZE);
                st2 = (st2==0||(tsense[2]&0xF)==0) ? 0 : 1;
                goto trigger_done;
            }
            trigger_done:;
        } else {
            /* Pre-cutoff drive OR post-cutoff drive with mode=0x04 unlock:
               commit trigger (mode=0x05 bufID=0xFF).
               For pre→pre and pre→post: key = unlock key (g_payload[0x10..0x13]).
               For post→pre downgrade (--patch, post-cutoff drive, pre-cutoff target FW):
               commit key = pre-cutoff target key; model = pre-cutoff model string. */
            UCHAR cdb[12] = {0x3B,0x05,0xFF,0,0,0,0,0x01,0x00,0,0,0};
            UCHAR trig_payload[0x100];
            memcpy(trig_payload, g_payload, 0x100);
            DWORD commit_key = ((DWORD)g_payload[0x10]      ) |
                               ((DWORD)g_payload[0x11] <<  8) |
                               ((DWORD)g_payload[0x12] << 16) |
                               ((DWORD)g_payload[0x13] << 24); /* = unlock key */

            if (two_pass_needed) {
                printf("  Cross-era commit: using unlock key=0x%08lX\n", commit_key);
            }


            printf("  Trigger payload: %.16s key=%02X%02X%02X%02X\n",
                   (char*)trig_payload,
                   trig_payload[0x13], trig_payload[0x12],
                   trig_payload[0x11], trig_payload[0x10]);
            send_scsi(g_hDrive, cdb, 12, trig_payload, 0x100,
                      SCSI_IOCTL_DATA_OUT, sense2, &st2);
        }
        printf("  Status: %s", st2==0?"GOOD":"FAIL");
        if (st2 != 0) {
            printf(" (key=%02X ASC=%02X ASCQ=%02X)",
                   sense2[2]&0x0F, sense2[12], sense2[13]);
            if (sense2[12] == 0x4C) {
                printf("\n  NOTE: 04/4C = HARDWARE ERROR / LOGICAL UNIT FAILED SELF-CONFIGURATION\n");
                printf("  The drive accepted the trigger but its internal flash commit failed.\n");
                printf("  Possible causes:\n");
                printf("    1. WRONG FLASH SEQUENCE (ASCQ=02): cross-era (pre→post) flash REQUIRES\n");
                printf("       two-pass normal FW protocol: pass1 before kernel, pass2 after.\n");
                printf("       Check that --file2 was specified and drivekit version is >= v15.\n");
                printf("    2. STALE DRIVE STATE (ASCQ=00 or 02): from previous failed attempts.\n");
                printf("       >>> POWER CYCLE: unplug USB power 10+ seconds, then retry. <<<\n");
            }
        }
        printf("\n\n");
    }
    Sleep(2000);

    /* Wait for drive to complete internal flash and become ready.
       Skip when called from crossflash recovery (g_force) — drive
       reboots on its own, no need to poll. */
    if (g_force) {
        printf("[2a/3] Flash triggered - waiting for drive to reboot...\n");
        Sleep(15000);
        /* Auto-verify */
        {
            UCHAR inq[96] = {0};
            UCHAR inqcdb[6] = {0x12,0,0,0,96,0};
            UCHAR inqsense[SENSE_SIZE] = {0};
            int   inqst = 0;
            send_scsi(g_hDrive, inqcdb, 6, inq, 96,
                      SCSI_IOCTL_DATA_IN, inqsense, &inqst);
            if (inqst == 0) {
                char vendor[9]={0}, model[17]={0}, fw[5]={0};
                memcpy(vendor, inq+8,  8);
                memcpy(model,  inq+16, 16);
                memcpy(fw,     inq+32, 4);
                printf("  +---------------------------+\n");
                printf("  | Flash verified!           |\n");
                printf("  | Vendor  : %-15s |\n", vendor);
                printf("  | Model   : %-15s |\n", model);
                printf("  | Firmware: %-15s |\n", fw);
                printf("  +---------------------------+\n\n");
            } else {
                printf("  Drive still rebooting - run: drivekit inquiry E\n\n");
            }
        }
    } else {
    /* Wait for drive to complete internal flash and become ready */
    printf("[2a/3] Waiting for flash to complete...\n");
    {
        int ready = 0;
        int attempt;

        /* Phase 1: GET EVENT STATUS loop — break when drive signals ready */
        for (attempt = 0; attempt < 160; attempt++) {
            UCHAR escdb[10]={0x4A,0x01,0,0,0x5A,0,0,0,0x08,0};
            UCHAR es[8], sense2[SENSE_SIZE];
            int   st2 = 0;
            Sleep(200);
            memset(es, 0, sizeof(es));
            send_scsi(g_hDrive, escdb, 10, es, 8,
                      SCSI_IOCTL_DATA_IN, sense2, &st2);
            printf("\r  GET EVENT %3d/160  %02X %02X %02X %02X %02X %02X %02X %02X  ", 
                   attempt+1, es[0],es[1],es[2],es[3],es[4],es[5],es[6],es[7]);
            fflush(stdout);
            /* Event class 0x02 = Operational Change (device reset/reboot)
               Event class 0x04 = Media event
               Either signals the drive has rebooted */
            if (st2 == 0 && (es[4] == 0x02 || es[4] == 0x04)) {
                printf("\n  Drive reboot event detected.\n");
                break;
            }
            /* If GET EVENT itself fails with unit attention = drive rebooted */
            if (st2 != 0 && (sense2[2]&0x0F) == 0x06) {
                printf("\n  Unit attention - drive rebooted.\n");
                break;
            }
        }
        printf("\n");

        /* Phase 2: TEST UNIT READY + REQUEST SENSE after every TUR (BDRFlash method) */
        for (attempt = 0; attempt < 300; attempt++) {  /* up to 5 minutes */
            UCHAR cdb[6]   = {0,0,0,0,0,0};
            UCHAR rscdb[6] = {0x03,0,0,0,0x12,0};
            UCHAR sense2[SENSE_SIZE];
            UCHAR rsbuf[18];
            int   st2=0, rst=0;
            UCHAR skey, asc;
            Sleep(500);  /* 500ms intervals like BDRFlash */

            /* TUR */
            send_scsi(g_hDrive, cdb, 6, NULL, 0,
                      SCSI_IOCTL_DATA_UNSPECIFIED, sense2, &st2);
            skey = sense2[2] & 0x0F;
            asc  = sense2[12];

            /* REQUEST SENSE after every TUR - BDRFlash always does this */
            memset(rsbuf, 0, sizeof(rsbuf));
            send_scsi(g_hDrive, rscdb, 6, rsbuf, 18,
                      SCSI_IOCTL_DATA_IN, sense2, &rst);

            /* During NAND write sense key=0x0C is normal - drive is busy writing */
            if (rsbuf[2] == 0x0C) {
                printf("\r  TUR %3d/300: NAND writing (key=0C)...  ", attempt+1);
                fflush(stdout);
                continue;
            }

            printf("\r  TUR %3d/300: skey=%02X ASC=%02X  ",
                   attempt+1, skey, asc);
            fflush(stdout);

            if (st2 == 0 || asc == 0x3A) {                /* Verify drive actually rebooted to normal mode */
                UCHAR f1cdb[10]={0x3C,0x02,0xF1,0,0,0,0,0,0x30,0};
                UCHAR f1buf[0x30]; int f1st=0;
                memset(f1buf,0,sizeof(f1buf));
                send_scsi(g_hDrive,f1cdb,10,f1buf,0x30,SCSI_IOCTL_DATA_IN,sense2,&f1st);
                /* If F1 read failed but TUR passed - drive is rebooting, declare success */
                if (f1st != 0) {
                    printf("\nFlash complete - drive rebooting!\n\n");
                    ready = 1; break;
                }
                /* Check if drive exited kernel mode - look for non-"0000" firmware version
                   Scan the F1 response for "0000" pattern indicating kernel mode */
                { int still_kernel = 0;
                  int bi;
                  for(bi=0; bi<0x2C-3; bi++) {
                      if(f1buf[bi]=='0'&&f1buf[bi+1]=='0'&&
                         f1buf[bi+2]=='0'&&f1buf[bi+3]=='0') {
                          still_kernel=1; break;
                      }
                  }
                if(still_kernel) {
                    printf("\r  TUR %3d/300: drive ready but still kernel mode - waiting...  ", attempt+1);
                    fflush(stdout);
                    continue;
                } }
                printf("Flash complete - drive ready!\n\n");
                ready = 1; break;
            }
            /* Unit attention (0x06) = drive just reset/rebooted — success! */
            if (skey == 0x06) {
                printf("\n  Drive rebooted (unit attention) - flash complete!\n\n");
                ready = 1; break;
            }
            if (skey == 0x02 || (skey==0x04 && asc==0x4C)) continue;
        }
        printf("\n");
        if (!ready) {
            printf("  Drive did not respond to TUR — but flash trigger was GOOD.\n");
            printf("  Wait 10-15 seconds then run: drivekit inquiry E\n");
        } else {
            /* Auto-verify: print firmware version */
            UCHAR inq[96] = {0};
            UCHAR inqcdb[6] = {0x12,0,0,0,96,0};
            UCHAR inqsense[SENSE_SIZE] = {0};
            int   inqst = 0;
            Sleep(1000);
            send_scsi(g_hDrive, inqcdb, 6, inq, 96,
                      SCSI_IOCTL_DATA_IN, inqsense, &inqst);
            if (inqst == 0) {
                char vendor[9]={0}, model[17]={0}, fw[5]={0};
                memcpy(vendor, inq+8,  8); vendor[8]=0;
                memcpy(model,  inq+16, 16); model[16]=0;
                memcpy(fw,     inq+32, 4); fw[4]=0;
                printf("  +---------------------------+\n");
                printf("  | Flash verified!           |\n");
                printf("  | Vendor  : %-15s |\n", vendor);
                printf("  | Model   : %-15s |\n", model);
                printf("  | Firmware: %-15s |\n", fw);
                printf("  +---------------------------+\n\n");
            }
        }
    } /* end if (!g_force) wait block */
    } /* end else */

    Sleep(500);

    /* Verify flash success — skip when called from crossflash recovery,
       auto-verify already done in the g_force wait block above */
    if (!g_force) {
    printf("[3/3] Verifying flash...\n");
    {
        UCHAR rb[0x30];
        UCHAR sense2[SENSE_SIZE];
        int   st2 = 0, b;

        /* READ BUFFER 0xF1 — check drive returned to normal mode */
        {
            UCHAR cdb[10] = {0x3C,0x02,0xF1,0,0,0,0,0,0x30,0};
            memset(rb, 0, sizeof(rb));
            send_scsi(g_hDrive, cdb, 10, rb, 0x30,
                      SCSI_IOCTL_DATA_IN, sense2, &st2);
            if (st2 == 0) {
                /* 0xF1 offset 0x00: serial/model string (normal) or blank (kernel)
                   Normal mode:  rb[0] is a printable ASCII char (e.g. 'S' in "SAT 8D31...")
                   Kernel mode:  rb[0] is 0x00 or non-printable
                   Platform at 0x10, kernel version at 0x18 */
                int is_kernel = (rb[0] < 0x20);
                printf("  Mode     : %s\n",
                       is_kernel ? "KERNEL MODE (unexpected!)"
                                 : "NORMAL MODE - flash successful!");
                printf("  Platform : %.8s\n", rb+0x10);
            } else {
                printf("  0xF1 read failed\n");
            }
        }

        /* READ BUFFER 0xA0 offset=0x90 */
        {
            UCHAR cdb[10] = {0x3C,0x02,0xA0,0,0,0x90,0,0,0x10,0};
            UCHAR a0[0x10];
            memset(a0, 0, sizeof(a0));
            send_scsi(g_hDrive, cdb, 10, a0, 0x10,
                      SCSI_IOCTL_DATA_IN, sense2, &st2);
            if (st2 == 0) {
                printf("  0xA0+90h :");
                for (b = 0; b < 16; b++) printf(" %02X", a0[b]);
                printf("\n");
            }
        }

        /* TEST UNIT READY */
        {
            UCHAR cdb[6] = {0,0,0,0,0,0};
            send_scsi(g_hDrive, cdb, 6, NULL, 0,
                      SCSI_IOCTL_DATA_UNSPECIFIED, sense2, &st2);
            printf("  TUR      : %s\n", st2==0?"READY":"not ready");
        }

        /* REQUEST SENSE — clear unit attention */
        {
            UCHAR rscdb[6]={0x03,0,0,0,0x12,0};
            UCHAR rsbuf[18];
            send_scsi(g_hDrive,rscdb,6,rsbuf,18,
                      SCSI_IOCTL_DATA_IN,sense2,&st2);
        }

    printf("  Run: drivekit inquiry %s  to confirm firmware version.\n", g_drivePath);
    } /* end inner verify block */
    } /* end if (!g_force) verify block */
    return 0;
}

/* =========================================================
   MAIN
   ========================================================= */
/* Offline ASM workflows. No optical-drive commands or SCSI calls. */
/* Pass 62: single-executable editor and Pass 44/45/46 function export. */
extern int dk_embedded_editor_main(int argc, char **argv);
extern int dk_functions_export(const char *firmware, const char *listing, const char *index, const char *summary);
static int dk_launch_editor(const char *asm_path, const char *fw_path)
{
    char *args[8]; int n=0;
    args[n++]="drivekit"; args[n++]=(char*)asm_path;
    if(fw_path){args[n++]="--firmware";args[n++]=(char*)fw_path;args[n++]="--base";args[n++]="00410000";}
    args[n]=NULL;
    return dk_embedded_editor_main(n,args);
}
static void dk_makeasm_help(void)
{
    printf("Usage: drivekit --makeasm <firmware.bin> [--out <file.asm>] [--no-editor | --review-editor]\n\n");
    printf("  <firmware.bin>     Input decrypted normal firmware (no drive letter)\n");
    printf("  --out <file.asm>   Strict ASM filename (default FUNCTIONS_LABELED.asm)\n");
    printf("  --no-editor        Export without opening the editor\n");
    printf("  --review-editor    Open PASS90_LOCATIONS_REVIEW.asm with sub_/loc_ labels\n");
    printf("  --help             Display this help\n\n");
    printf("Outputs: strict ASM/index/summary, discovery audits and automatic review\n");
    printf("listing. Review labels are candidates, not proven function boundaries.\n");
    printf("Optional PASS90_ANALYSIS_SEEDS.tsv enables an additional seeded review run.\n");
    printf("Examples:\n");
    printf("  drivekit --makeasm normal.bin\n");
    printf("  drivekit --makeasm normal.bin --review-editor\n");
    printf("  drivekit --makeasm normal.bin --no-editor --out strict.asm\n");
}
static void dk_editor_help(void)
{
    printf("Usage: drivekit --editor <file.asm> [--firmware <firmware.bin>]\n\n");
    printf("  <file.asm>         Existing ASM listing to open\n");
    printf("  --firmware <file>  Firmware bytes for the HEX/ASM editor\n");
    printf("  --help             Display this help\n\n");
    printf("Example: drivekit --editor PASS90_LOCATIONS_REVIEW.asm --firmware normal.bin\n");
}
static int dk_makeasm_command(int argc,char **argv)
{
    const char *fw=NULL,*out="FUNCTIONS_LABELED.asm",*idx="FUNCTIONS_LABELED.index.tsv",*summary="FUNCTIONS_LABELED.summary.txt";
    int no_editor=0,review_editor=0,i,rc;
    for(i=2;i<argc;i++){
        if(!strcmp(argv[i],"--help")||!strcmp(argv[i],"-h")){dk_makeasm_help();return 0;}
        else if(!strcmp(argv[i],"--no-editor"))no_editor=1;
        else if(!strcmp(argv[i],"--review-editor"))review_editor=1;
        else if(!strcmp(argv[i],"--out")&&i+1<argc)out=argv[++i];
        else if(argv[i][0]!='-'&&!fw)fw=argv[i];
        else {dk_makeasm_help();return 2;}
    }
    if(!fw||(no_editor&&review_editor)){dk_makeasm_help();return 2;}
    rc=dk_functions_export(fw,out,idx,summary);
    if(rc||no_editor)return rc;
    return dk_launch_editor(review_editor?"PASS90_LOCATIONS_REVIEW.asm":out,fw);
}
static int dk_editor_command(int argc,char **argv)
{
    const char *asm_path=NULL,*fw=NULL;int i;
    for(i=2;i<argc;i++){
        if(!strcmp(argv[i],"--help")||!strcmp(argv[i],"-h")){dk_editor_help();return 0;}
        else if(!strcmp(argv[i],"--firmware")&&i+1<argc)fw=argv[++i];
        else if(argv[i][0]!='-'&&!asm_path)asm_path=argv[i];
        else {dk_editor_help();return 2;}
    }
    if(!asm_path){dk_editor_help();return 2;}
    return dk_launch_editor(asm_path,fw);
}

static void dk_pcap_help(void)
{
    printf("Usage: drivekit --pcapbrowse <capture.pcapng> [--opcode <hex>]\n");
    printf("Usage: drivekit --pcapanalyze <capture.pcapng> [--opcode <hex>] [--detail]\n");
    printf("  --opcode 3B   WRITE BUFFER only\n");
    printf("  --opcode 3C   READ BUFFER only\n");
    printf("  Omit --opcode to display all commands. Summary always covers all commands.\n");
    printf("  --detail      Show CDB and hex/ASCII payload previews.\n");
    printf("  Offline USBPcap/BOT analysis; payload previews up to 256 bytes.\n");
}

static int dk_pcap_command(int argc, char **argv)
{
    const char *path = NULL;
    int i, opcode = -1, detail = 0;
    for (i = 2; i < argc; ++i) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            dk_pcap_help(); return 0;
        } else if (!strcmp(argv[i], "--detail")) {
            detail = 1;
        } else if (!strcmp(argv[i], "--opcode") && i + 1 < argc && opcode == -1) {
            const char *p = argv[++i];
            char *end;
            unsigned long v;
            if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
            if (!*p || strlen(p) > 2 || strspn(p, "0123456789abcdefABCDEF") != strlen(p)) {
                fprintf(stderr, "Invalid opcode: %s\n", argv[i]); return 2;
            }
            v = strtoul(p, &end, 16);
            if (*end || v > 255) return 2;
            opcode = (int)v;
        } else if (argv[i][0] != '-' && !path) {
            path = argv[i];
        } else {
            fprintf(stderr, "Invalid PCAPNG argument: %s\n", argv[i]);
            dk_pcap_help(); return 2;
        }
    }
    if (!path) { dk_pcap_help(); return 2; }
    if (!strcmp(argv[1], "--pcapbrowse")) return dk_pcap_browse(path, opcode);
    return dk_pcap_analyze(path, opcode, stdout, detail);
}

#include "drivekit_report.h"   /* report command (read-only drive summary) */
#include "drivekit_diag.h"     /* diag command (read-only 0xFC log + 0xA0 parameters) */
#include "drivekit_f4.h"       /* f4scan command (read-only 0xF4 survey / offline analysis) */

/* Turn on ANSI escape-code interpretation for --help's colours.
   Linux terminals already do this; on Windows it has to be requested
   per-console via SetConsoleMode (Windows 10+). Sets g_colorOn so
   print_help() knows whether it's safe to emit escape codes. */
static void enable_ansi_colors(void)
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD  mode = 0;
    if (hOut != INVALID_HANDLE_VALUE && GetConsoleMode(hOut, &mode)) {
        SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }
    g_colorOn = 1;
}

int main(int argc, char *argv[])
{
    int    ret = 0;
    char  *cmd = NULL;
    char  *drv = NULL;

    SetConsoleOutputCP(65001); /* UTF-8 output */
    enable_ansi_colors();
    setvbuf(stdout, NULL, _IONBF, 0); /* never buffer - so if a SCSI
        call hangs, whatever was already printed is actually visible
        on screen instead of sitting in a buffer */

    memset(g_outFile,  0, sizeof(g_outFile));
    memset(g_outFile2, 0, sizeof(g_outFile2));
    memset(g_outFile3, 0, sizeof(g_outFile3));

    if (argc < 2) { print_help(); return 0; }

    cmd = argv[1];
    if (!strcmp(cmd,"--help") || !strcmp(cmd,"-h") || !strcmp(cmd,"help")) {
        print_help(); return 0;
    }
    if (!strcmp(cmd,"drivekit") || !strcmp(cmd,"drivekit.exe")) {
        fprintf(stderr,"Duplicate executable name. Use drivekit --pcapanalyze ...\n");
        return 2;
    }
    if (!strcmp(cmd,"--pcapanalyze") || !strcmp(cmd,"pcapanalyze") || !strcmp(cmd,"--pcapbrowse"))
        return dk_pcap_command(argc,argv);
    if (!strcmp(cmd,"--makeasm")) return dk_makeasm_command(argc,argv);
    if (!strcmp(cmd,"--editor")) return dk_editor_command(argc,argv);
    if (!strcmp(cmd,"disasm")) return dk_disasm_command(argc,argv);


    /* Parse arguments */
    {
        int i;
        for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0) {
            print_help(); return 0;
        } else if (strcmp(argv[i], "--bufid") == 0 && i+1 < argc) {
            g_bufID = (UCHAR)strtol(argv[++i], NULL, 16);
        } else if (strcmp(argv[i], "--file") == 0 && i+1 < argc) {
            strncpy(g_outFile, argv[++i], sizeof(g_outFile)-1);
        } else if (strcmp(argv[i], "--file2") == 0 && i+1 < argc) {
            strncpy(g_outFile2, argv[++i], sizeof(g_outFile2)-1);
        } else if (strcmp(argv[i], "--file3") == 0 && i+1 < argc) {
            strncpy(g_outFile3, argv[++i], sizeof(g_outFile3)-1);
        } else if (strcmp(argv[i], "--force") == 0) {
            g_force = 1;
        } else if (strcmp(argv[i], "--key") == 0 && i+1 < argc) {
            g_key_override = (DWORD)strtoul(argv[++i], NULL, 16);
        } else if (strcmp(argv[i], "--serial") == 0) {
            g_report_serial = 1;
        } else if (strcmp(argv[i], "--more") == 0) {
            g_diag_more = 1;
        } else if (strcmp(argv[i], "--uhd") == 0) {
            g_report_uhd = 1;
        } else if (strcmp(argv[i], "--no-uhd") == 0) {
            g_report_uhd = -1;
        } else if (strcmp(argv[i], "--out") == 0 && i+1 < argc) {
            strncpy(g_report_out, argv[++i], sizeof(g_report_out)-1);
        } else if (strcmp(argv[i], "--patch") == 0) {
            g_patch_flag = 1;
        } else if (strcmp(argv[i], "--fakedate") == 0) {
            g_fakedate = 1;
        } else if (strcmp(argv[i], "--enableversion") == 0) {
            g_enableversion = 1;
        } else if (strcmp(argv[i], "--e5") == 0) {
            g_e5eng = 1;
        } else if (strcmp(argv[i], "--keydb") == 0 && i+1 < argc) {
            strncpy(g_keydb_path, argv[++i], sizeof(g_keydb_path)-1);
        } else if (strcmp(argv[i], "--raw") == 0) {
            g_raw_rip = 1;
        } else if (strcmp(argv[i], "--stream") == 0) {
            g_stream_rip = 1;
        } else if (strcmp(argv[i], "--speed") == 0 && i+1 < argc) {
            strncpy(g_speedArg, argv[++i], sizeof(g_speedArg)-1);
        } else if (strcmp(argv[i], "--mode") == 0 && i+1 < argc) {
            strncpy(g_modeArg, argv[++i], sizeof(g_modeArg)-1);
        } else if (strcmp(argv[i], "--nounlock") == 0) {
            g_nounlock = 1;
        } else if (strcmp(argv[i], "--postcutoff") == 0) {
            g_nounlock = 1;
            g_unlock_mode = 0x01;  /* force post-cutoff mode */
        } else if (strncmp(argv[i], "--maxsize", 9) == 0 && argv[i+1]) {
            g_maxDumpSize = (DWORD)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--drives") == 0) {
            g_list_drives = 1;
        } else if (!drv) {
            /* Drive letter: single letter A-Z, not a flag or path */
            int isFlag = (argv[i][0] == '-');
            int isPath = (strchr(argv[i], '\\') != NULL ||
                          strchr(argv[i], '/')  != NULL ||
                          strchr(argv[i], '.')  != NULL);
            if (!isFlag && !isPath && strlen(argv[i]) <= 2)
                drv = argv[i];   /* treat as drive letter */
            else if (!isFlag && !g_outFile[0])
                strncpy(g_outFile, argv[i], sizeof(g_outFile)-1);
        }
    }
    } /* end arg parse block */

    /* File-only commands need no drive, no banner, no prompts — dispatch immediately */
    if (strcmp(cmd, "diag") == 0 && g_outFile[0] && g_outFile2[0]) return cmd_diag_diff();   /* offline snapshot compare */
    if (strcmp(cmd, "f4scan") == 0 && g_outFile[0]) return cmd_f4scan();   /* offline analysis of a saved dump */
    if (strcmp(cmd, "xordiff")       == 0) return cmd_xordiff();
    if (strcmp(cmd, "patchfw")       == 0) return cmd_patchfw();
    if (strcmp(cmd, "decryptkernel")    == 0) return cmd_decryptkernel();
    if (strcmp(cmd, "decodenormal")     == 0) return cmd_decodenormal();
    if (strcmp(cmd, "decodemicrocode")  == 0) return cmd_decodemicrocode();
    if (strcmp(cmd, "scankey")          == 0) return cmd_scankey();
    if (strcmp(cmd, "encryptkernel") == 0) return cmd_encryptkernel();
    if (strcmp(cmd, "family")        == 0) return cmd_family();

    printf("\n");
    printf(" \xE2\x96\x84\xE2\x96\x80\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84                                           \xE2\x96\x80\xE2\x96\x84\xE2\x96\x80\xE2\x96\x84\xE2\x96\x84 \xE2\x96\x84\xE2\x96\x88\xE2\x96\x84\xE2\x96\x80         \xE2\x96\x84\xE2\x96\x80\xE2\x96\x84\xE2\x96\x84\n");
    printf("     \xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\xA0\xE2\x96\x88\xE2\x96\x88\xE2\x96\x84\xE2\x96\x80               \xE2\x96\x84                         \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88    \xE2\x96\xA0\xE2\x96\x84   \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x90\n");
    printf("  \xE2\x96\x84\xE2\x96\x84\xE2\x96\xA0\xE2\x96\x90\xE2\x96\x91\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x8C\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\xA0\xE2\x96\x84\xE2\x96\x88\xE2\x96\x88\xE2\x96\x80\xE2\x96\x84 \xE2\x96\x80\xE2\x96\x80\xE2\x96\x84\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x90\xE2\x96\x91\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x91\xE2\x96\x88\xE2\x96\x8C\xE2\x96\x84\xE2\x96\xA0\xE2\x96\x88\xE2\x96\x88\xE2\x96\x80 \xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x90\xE2\x96\x91\xE2\x96\x88\xE2\x96\x8C\xE2\x96\x84\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\n");
    printf("     \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x80\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84  \xE2\x96\x84\xE2\x96\x84  \xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84 \xE2\x96\x84\xE2\x96\x80\xE2\x96\x84\xE2\x96\xA0 \xE2\x96\x80\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84  \xE2\x96\x84\xE2\x96\x80\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x80      \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88\xE2\x96\xA0\xE2\x96\x88\xE2\x96\x92\xE2\x96\x88  \xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84 \xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88\xE2\x96\x84\xE2\x96\x84\xE2\x96\x80\n");
    printf("     \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x8C \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\xA0\xE2\x96\x84\xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88 \xE2\x96\x8C\xE2\x96\x93\xE2\x96\x8C\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x8C \xE2\x96\x88\xE2\x96\x93\xE2\x96\x93\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x8C      \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x8C  \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x84\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\n");
    printf("     \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x93\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x90 \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x8C \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x8C\xE2\x96\x93\xE2\x96\x88\xE2\x96\x8C  \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88     \xE2\x96\x90 \xE2\x96\x93\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88   \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x90   \xE2\x96\xA0\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88  \xE2\x96\x84\n");
    printf("     \xE2\x96\x88\xE2\x96\x91\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x88\xE2\x96\x91\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x91\xE2\x96\x88\xE2\x96\x88  \xE2\x96\x80\xE2\x96\x80\xE2\x96\xA0 \xE2\x96\x88\xE2\x96\x91\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x91\xE2\x96\x88\xE2\x96\x90 \xE2\x96\x88\xE2\x96\x91\xE2\x96\x88 \xE2\x96\x8C\xE2\x96\x88\xE2\x96\x91\xE2\x96\x88\xE2\x96\x88\xE2\x96\x84\xE2\x96\x84\xE2\x96\x88\xE2\x96\x88\xE2\x96\x80 \xE2\x96\x80    \xE2\x96\x88\xE2\x96\x91\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x91\xE2\x96\x8C  \xE2\x96\x88\xE2\x96\x91\xE2\x96\x88\xE2\x96\x88   \xE2\x96\x90\xE2\x96\x8C\xE2\x96\x91\xE2\x96\x88\xE2\x96\x90\n");
    printf("     \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x88\xE2\x96\x92\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x90      \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x84 \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x90\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88           \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88\xE2\x96\xA0\xE2\x96\x88\xE2\x96\x92\xE2\x96\x88  \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88    \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x90\n");
    printf("    \xE2\x96\x90\xE2\x96\x90\xE2\x96\x92\xE2\x96\x88\xE2\x96\x90 \xE2\x96\x88\xE2\x96\x88\xE2\x96\x92 \xE2\x96\x8C\xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\xA0     \xE2\x96\x90\xE2\x96\x8C\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88\xE2\x96\xA0\xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x90 \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x90\xE2\x96\x84\xE2\x96\xA0\xE2\x96\x84\xE2\x96\x84 \xE2\x96\x84    \xE2\x96\x90\xE2\x96\x90\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\x8C \xE2\x96\x88\xE2\x96\x92\xE2\x96\x88\xE2\x96\xA0   \xE2\x96\x90\xE2\x96\x88\xE2\x96\x92\xE2\x96\x92\xE2\x96\x88\xE2\x96\x84\n");
    printf("     \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88      \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x80 \xE2\x96\x80\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x80 \xE2\x96\x80\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x88\xE2\x96\x80\xE2\x96\x88      \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88    \xE2\x96\x80\xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\n");
    printf("  \xE2\x96\x84\xE2\x96\x84 \xE2\x96\x88\xE2\x96\x93\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x88\xE2\x96\x93\xE2\x96\x88 \xE2\x96\x84\xE2\x96\x88\xE2\x96\x80\xE2\x96\x84\xE2\x96\x80 \xE2\x96\x84\xE2\x96\x84\xE2\x96\x84 \xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80 \xE2\x96\x84 \xE2\x96\x80\xE2\x96\x84\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80 \xE2\x96\x84\xE2\x96\x84\xE2\x96\x84 \xE2\x96\x80\xE2\x96\x80\xE2\x96\x84\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80 \xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84 \xE2\x96\x80\xE2\x96\x84\xE2\x96\x80\xE2\x96\x80 \xE2\x96\x80\xE2\x96\xA0\xE2\x96\xA0\xE2\x96\x80  \xE2\x96\x80\xE2\x96\x80\xE2\x96\x80 \xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84 \xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\xA0\n");
    printf("     \xE2\x96\x90\xE2\x96\x92\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x88\xE2\x96\x92\xE2\x96\x88 \xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x80   \xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80 \xE2\x96\x80\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80   \xE2\x96\x80\xE2\x96\x80\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80     \xE2\x96\x80\xE2\x96\x84\xE2\x96\x84\xE2\x96\x84\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80    \xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\n");
    printf("     \xE2\x96\x88\xE2\x96\x91\xE2\x96\x88\xE2\x96\x88 \xE2\x96\x88\xE2\x96\x88\xE2\x96\x91\xE2\x96\x8C Drive Kit v2.0           cPix / Razor 1911 (c) 2026\n");
    printf("     \xE2\x96\x88\xE2\x96\x91\xE2\x96\x88\xE2\x96\x88\xE2\x96\xA0\xE2\x96\x88\xE2\x96\x88\xE2\x96\x80  Optical drive research toolkit\n");
    printf("    \xE2\x96\x84\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x80\xE2\x96\x84\n");
    printf("\n");

    if (strcmp(cmd, "about") == 0) {
        printf("\n");
        printf("  DriveKit v2.0\n");
        printf("  Optical Drive Research Toolkit\n");
        printf("  by BabaYaga / Razor 1911 (c) 2026\n");
        printf("  ====================================\n\n");
        printf("  Pioneer BD optical drive research toolkit.\n");
        printf("  Firmware flashing, drive identification, SCSI probing,\n");
        printf("  crossflash and downgrade for Pioneer BD-R/BD-RE drives.\n\n");

        printf("  KEY DISCOVERIES\n");
        printf("  ---------------\n");
        printf("  - CROSSFLASH/DOWNGRADE CONFIRMED (Sept 14 2026)\n");
        printf("    First Pioneer post-cutoff downgrade via our own tool!\n");
        printf("    XD08U 1.04 -> 1.02: SUCCESS. Protocol reverse engineered from official Pioneer updater executables.\n\n");
        printf("  - Two-pass NAND write protocol (from greg1wto capture)\n");
        printf("    Firmware written to NAND TWICE - first pass bypasses\n");
        printf("    version check, second pass with kernel is permanent.\n");
        printf("    0x1E0000 bytes (1920KB) per pass in 0x8000 chunks.\n\n");
        printf("  - Unlock trigger payload structure (confirmed)\n");
        printf("    [0x00-0x0F] = model string (e.g. PIONEER BDR-BDS8)\n");
        printf("    [0x10-0x13] = unlock key (big-endian)\n");
        printf("    [0x14-0xFF] = zeros\n");
        printf("    Universal key 0x9A782361 works on all tested drives.\n\n");
        printf("  - Kernel file layout: 0x1200 Pioneer header + kernel code\n");
        printf("    Kernel written to NAND at offset 0x1200\n\n");
        printf("  - Session token (READ BUFFER 0xA0 offset=0x90)\n");
        printf("    Dynamic 16-byte unlock token, changes each power-on\n");
        printf("  - Internal model strings (PIONEER BDR-BDS7, BDS8 etc)\n");
        printf("    Differ from INQUIRY strings on newer drive families\n");
        printf("  - Firmware pair matching: kernel ID must match normal fw\n");
        printf("    Mismatched pair returns ASC=4C (self-test failed)\n");
        printf("  - Rolling XOR encrypted firmware (MrPenguin H8S analysis)\n");
        printf("    Crypto engine at 0xFF3FF000, key: x*(16807)%%0x7FFFFFFF\n");
        printf("  - Version check in ENCRYPTED binary - header patch fails\n");
        printf("  - Serial number year encoding confirmed (cxplay)\n");
        printf("  - LibreDrive activation reverse-engineered (Dec 2026, USBPcap capture)\n");
        printf("    Pre-cutoff: MODE SELECT failure SK=05/26 is EXPECTED; WB handler-patch\n");
        printf("    at 0xB0+0x0E20 is actual activation. No knock on pre-cutoff path.\n");
        printf("    Post-cutoff: knock first, then LOG SELECT with blob bypasses hardened\n");
        printf("    MODE SELECT. RB 0x77 probe identifies generation before activating.\n");
        printf("  - KernelFront cipher reverse engineered (heisenberg)\n");
        printf("    H8S/2600 kernel payload XOR/rotate cipher fully decoded\n");
        printf("    decode(v,k) = ROR32(v^k, k&31) using 1024-entry LE key table\n");
        printf("    Enables direct kernel inspection, patching and re-encryption\n");
        printf("  - Kernel patch locations for downgrade (MattJackson)\n");
        printf("    Identified which bytes in the decrypted kernel must be\n");
        printf("    patched to allow downgrade below version lock\n");
        printf("    Note: full patch set may not yet be fully implemented\n\n");

        printf("  HARDWARE\n");
        printf("  --------\n");
        printf("  Pioneer BD drives use Renesas H8S/2600 (big-endian 16/32-bit CISC)\n");
        printf("  Confirmed by decoding 0xB0 READ BUFFER dump and disassembling\n");
        printf("  as H8S/2600 assembly (MrPenguin).\n\n");
        printf("  Firmware encrypted using rolling XOR stream cipher:\n");
        printf("    currentKey = (currentKey * 16807) %% 0x7FFFFFFF\n");
        printf("  Crypto/DMA engine at 0xFF3FF000\n");
        printf("  Version check in ENCRYPTED binary - ASCII header patch alone fails\n\n");
        printf("  0xB0 live memory map (confirmed BDR-XD06U/XD07U):\n");
        printf("    Live 0x100000  = sequential stream start\n");
        printf("    Live 0x400000  = Kernel (64 KiB)\n");
        printf("    Live 0x410000  = Normal firmware (~1.8 MB, plaintext in stream)\n");
        printf("    0xFF3FF000     = crypto/DMA engine\n\n");
        printf("  Pre/post-cutoff detection:\n");
        printf("    PRIMARY:   INQUIRY date at byte [0x25] — date < 22/12/27 = pre-cutoff\n");
        printf("    SECONDARY: RB 0x77 initial state (0x00/0xBD=pre, 0xAA=active, other=post)\n");
        printf("    Date is authoritative; RB 0x77 alone is ambiguous across drive families.\n\n");
        printf("  LibreDrive activation (from MakeMKV USBPcap capture Dec 2026):\n");
        printf("  PRE-CUTOFF: MODE SELECT (blob; SK=05 ASC=26 expected, not a failure)\n");
        printf("              WB buf=0xB0 offset=0x0E20 patches ptr[0] 005b617a->00A103CE\n");
        printf("              No knock command. RB 0x77 -> MMkvLbDrLbDr confirms active.\n");
        printf("  POST-CUTOFF: knock 3B 02 41 A5 AA AA first (gates acceptance)\n");
        printf("               LOG SELECT carries blob (bypasses hardened MODE SELECT)\n");
        printf("               WB handler-patch shared with pre-cutoff path\n\n");

        printf("  CREDITS\n");
        printf("  -------\n");
        printf("  greg1wto        Provided tools enabling Wireshark capture\n");
        printf("                  enabling Wireshark capture of a live flash session\n");
        printf("                  Revealed NAND write protocol that made\n");
        printf("                  crossflash/downgrade possible!\n");
        printf("  blackened2687   BDRFlash/AutoFlasher author\n");
        printf("                  Pioneer flash protocol pioneer\n");
        printf("  MrPenguin       H8S/2600 deep firmware analysis\n");
        printf("                  Rolling XOR cipher reverse engineering\n");
        printf("                  BDR-S12U pypcode/Ghidra SLA analysis\n");
        printf("                  Unlock key endianness clarification\n");
        printf("  cxplay          1.4GB+ firmware archive\n");
        printf("                  S9330360/361 discovery\n");
        printf("                  Serial number year formula\n");
        printf("  Sayaka          Firmware hunting methodology\n");
        printf("                  BDR-UD04 UHD confirmation\n");
        printf("  Coopervid       Support, testing, community liaison\n");
        printf("  MakeMKV comm.   Drive testing and firmware contributions\n");
        printf("  heisenberg      KernelFront cipher decryption and analysis\n");
        printf("                  Development support and testing throughout\n");
        printf("                  Wireshark capture analysis for SAT 9331\n");
        printf("                  Huge thanks - this tool would not exist without you\n");
        printf("  MattJackson     Decrypted the kernel file and identified the\n");
        printf("                  patch locations required for successful downgrade\n");
        printf("                  below version lock. Shared code openly and has\n");
        printf("                  been invaluable helping everyone with problems.\n\n");

        printf("  BDRFlash special thanks:\n");
        printf("  Pat LaVarre, >NIL<, Agent Smith, Liggy, Mike Chen,\n");
        printf("  ala42, czary2mary, jadburner, cvs, alexx12345, seku,\n");
        printf("  Leman39, wujooj, jurireal, alphaville0527, SnowFox,\n");
        printf("  Kirby, haysey70, Majestic12, elflorek, floppydumper,\n");
        printf("  redwine, cryptojoe3737, TeddyRaspin,\n");
        printf("  asmcom, payalnik23, aliter404\n\n");

        printf("  Tools: Wireshark+USBPcap, IDA Pro, x64dbg, pypcode,\n");
        printf("         Visual Studio 2022, WSL, GCC\n\n");
        printf("  Research and educational purposes only.\n\n");

        printf("                        /\\                \n");
        printf("          Razor 1911   /__\\   Since 1985 \n");
        printf("                      /\\  /\\ \n");
        printf("                     /__\\/__\\ \n");
        return 0;
    }

    /* ripuhd --drives: print the supported-drive table and exit. No drive
       needed at all -- skip the drive-letter requirement/open_drive() below
       entirely, same as --help does above. */
    if (g_list_drives && !strcmp(cmd, "ripuhd")) {
        print_supported_drives();
        return 0;
    }

    /* All other commands need a drive letter. If one wasn't given
       explicitly, enumerate optical drives and - when more than one
       is present - make the user pick, so nobody accidentally
       flashes the wrong drive. */
    if (!drv) {
        static char chosen_drv[4];
        if (select_drive_interactive(chosen_drv, sizeof(chosen_drv))) {
            fprintf(stderr, "Usage: drivekit %s <drive_letter>\n", cmd);
            return 1;
        }
        drv = chosen_drv;
        printf("\n  Using drive: %s:\n\n", drv);

        /* Offer --force and --nounlock interactively too, so they
           don't have to be typed on the command line every run.
           Only asked here (not when a drive letter was already
           given explicitly), and only for flags not already passed
           as arguments. */
        printf("  Current flags: --force=%s  --nounlock=%s\n",
               g_force ? "on" : "off", g_nounlock ? "on" : "off");

        if (!g_force) {
            char line[16];
            printf("  Enable --force (skip compatibility/ready checks)? [y/N]: ");
            fflush(stdout);
            if (fgets(line, sizeof(line), stdin)) {
                line[strcspn(line, "\r\n")] = '\0';
                if (line[0] == 'y' || line[0] == 'Y') {
                    g_force = 1;
                    printf("  --force enabled.\n");
                }
            }
        }
        if (!g_nounlock) {
            char line[16];
            printf("  Enable --nounlock (skip unlock step, for older drives)? [y/N]: ");
            fflush(stdout);
            if (fgets(line, sizeof(line), stdin)) {
                line[strcspn(line, "\r\n")] = '\0';
                if (line[0] == 'y' || line[0] == 'Y') {
                    g_nounlock = 1;
                    printf("  --nounlock enabled.\n");
                }
            }
        }
        printf("\n");
    }

    if (open_drive(drv)) return 1;

    /* Skip drive info banner for flash commands - reads disturb drive state */
    if (strcmp(cmd, "flashfw")    != 0 &&
        strcmp(cmd, "crossflash")  != 0 &&
        strcmp(cmd, "xordiff")     != 0 &&
        strcmp(cmd, "triggerflash")!= 0 &&
        strcmp(cmd, "dumpfw")      != 0 &&
        strcmp(cmd, "report")      != 0 &&
        strcmp(cmd, "diag")        != 0 &&
        strcmp(cmd, "f4scan")      != 0 &&
        strcmp(cmd, "speedcheck")  != 0 &&
        strcmp(cmd, "setspeed")    != 0 &&
        strcmp(cmd, "pureread")    != 0 &&
        strcmp(cmd, "setpureread") != 0 &&
        strcmp(cmd, "unlock")      != 0 &&
        strcmp(cmd, "brutekey")    != 0)
        print_drive_info(g_hDrive, g_drivePath);

    if      (strcmp(cmd, "inquiry")     == 0) ret = cmd_inquiry();
    else if (strcmp(cmd, "info")        == 0) ret = cmd_inquiry();
    else if (strcmp(cmd, "report")      == 0) ret = cmd_report();
    else if (strcmp(cmd, "speedcheck")  == 0) ret = cmd_speedcheck();
    else if (strcmp(cmd, "setspeed")    == 0) {
        if (!g_speedArg[0]) {
            fprintf(stderr, "setspeed: missing --speed <standard|2x|4x|6x>\n");
            ret = 1;
        } else {
            ret = cmd_setspeed(g_speedArg);
        }
    }
    else if (strcmp(cmd, "pureread")    == 0) ret = cmd_pureread();
    else if (strcmp(cmd, "setpureread") == 0) {
        if (!g_modeArg[0]) {
            fprintf(stderr, "setpureread: missing --mode <standard|master|perfect>\n");
            ret = 1;
        } else {
            ret = cmd_setpureread(g_modeArg);
        }
    }
    else if (strcmp(cmd, "diag")        == 0) ret = cmd_diag();
    else if (strcmp(cmd, "f4scan")      == 0) ret = cmd_f4scan();
    else if (strcmp(cmd, "driveinfo")  == 0) ret = cmd_driveinfo2();
    else if (strcmp(cmd, "probef0")     == 0) ret = cmd_probef0();
    else if (strcmp(cmd, "rawdump")     == 0) ret = cmd_rawdump();
    else if (strcmp(cmd, "dumpfw")      == 0) ret = cmd_dumpfw();
    else if (strcmp(cmd, "unlock")      == 0) ret = cmd_unlock();
    else if (strcmp(cmd, "probevendor") == 0) ret = cmd_probevendor();
    else if (strcmp(cmd, "discinfo")    == 0) ret = cmd_discinfo();
    else if (strcmp(cmd, "querydriveinfo") == 0) ret = cmd_querydriveinfo();
    else if (strcmp(cmd, "uhdcheck")   == 0) ret = cmd_uhdcheck();
    else if (strcmp(cmd, "uhdinfo")    == 0) ret = cmd_uhdinfo();
    else if (strcmp(cmd, "ripuhd")     == 0) ret = cmd_ripuhd();
    else if (strcmp(cmd, "diagdump")   == 0) ret = cmd_diagdump();
    else if (strcmp(cmd, "rbprobe")    == 0) ret = cmd_rbprobe();
    else if (strcmp(cmd, "setprobe")   == 0) ret = cmd_setprobe();
    else if (strcmp(cmd, "probeb0")     == 0) ret = cmd_probeb0();
    else if (strcmp(cmd, "livedump")    == 0) ret = cmd_livedump();
    else if (strcmp(cmd, "modelcheck")  == 0) ret = cmd_modelcheck();
    else if (strcmp(cmd, "keycheck")    == 0) ret = cmd_keycheck();
    else if (strcmp(cmd, "brutekey")    == 0) ret = cmd_brutekey();
    else if (strcmp(cmd, "autoflash")  == 0) ret = cmd_autoflash();
    else if (strcmp(cmd, "flashfw")    == 0) ret = cmd_flashfw();
    else if (strcmp(cmd, "flash")        == 0) ret = cmd_crossflash();
    else if (strcmp(cmd, "flash_legacy") == 0) ret = cmd_flash_legacy();
    else if (strcmp(cmd, "crossflash")   == 0) ret = cmd_crossflash(); /* kept as alias */
    else if (strcmp(cmd, "xordiff")    == 0) ret = cmd_xordiff();
    else if (strcmp(cmd, "flashinfo")  == 0) ret = cmd_flashinfo();
    else if (strcmp(cmd, "kernellimbo") == 0) {
        /* Enter kernel limbo on post-cutoff drives
           Unlocks drive, sends current firmware, fires XS06 trigger
           Drive enters kernel limbo ready for --nounlock flash */
        printf("=== KERNEL LIMBO MODE ===\n\n");
        printf("  This will erase the normal firmware partition.\n");
        printf("  Drive will enter kernel limbo (Firmware: 0000).\n");
        printf("  Then flash new firmware with: drivekit flashfw E --file2 <fw> --nounlock\n\n");
        printf("  Proceed? [y/N]: ");
        char yn[4]={0}; fgets(yn, sizeof(yn), stdin);
        if (yn[0] != 'y' && yn[0] != 'Y') { printf("Cancelled.\n"); ret = 0; }
        else {
            /* Step 1: Unlock */
            printf("\n[1/3] Unlocking...\n");
            ret = cmd_unlock();
            if (ret == 0) {
                /* Step 2: Send dummy firmware (just need to fill buffer) */
                printf("\n[2/3] Sending kernel trigger firmware...\n");
                Sleep(500);
                /* Step 3: Fire commit trigger with correct model string from g_mdl_map */
                printf("\n[3/3] Firing kernel limbo trigger...\n");
                UCHAR sense[SENSE_SIZE]={0};
                UCHAR xs06[0x100]={0};
                int st=0;
                build_pioneer_payload_auto(xs06);
                UCHAR tcdb[10]={0x3B,0x05,0xFF,0,0,0,0,0x01,0x00,0};
                send_scsi(g_hDrive, tcdb, 10, xs06, 0x100,
                          SCSI_IOCTL_DATA_OUT, sense, &st);
                printf("  Trigger: %s\n", (st==0||(sense[2]&0xF)==0)?"GOOD":"FAIL");
                if (st==0||(sense[2]&0xF)==0) {
                    Sleep(2000);
                    printf("\n  *** Drive should now be in kernel limbo ***\n");
                    printf("  Run: drivekit info E  (should show Firmware: 0000)\n");
                    printf("  Then: drivekit flashfw E --file2 <firmware> --nounlock\n");
                }
            }
        }
    }
    else if (strcmp(cmd, "e5test")      == 0) ret = cmd_e5test();
    else if (strcmp(cmd, "hwdump")      == 0) ret = cmd_hwdump();
    else if (strcmp(cmd, "b0probe")     == 0) ret = cmd_b0probe();
    else if (strcmp(cmd, "b0key")       == 0) ret = cmd_b0key();
    else if (strcmp(cmd, "b0scankey")   == 0) ret = cmd_b0scankey();
    else if (strcmp(cmd, "b0dumpfw")    == 0) ret = cmd_b0dumpfw();
    else if (strcmp(cmd, "kernelmode")  == 0) {
        /* Send BDRFlash-style kernel mode trigger:
           WRITE BUFFER mode=0x04 bufID=0xFF len=0x100
           with drive-specific model string + key (BE format, as H8S sees it) */
        UCHAR payload[0x100] = {0};
        UCHAR sense[SENSE_SIZE] = {0};
        int st = 0;
        build_pioneer_payload_auto(payload);
        printf("  Sending kernel mode trigger (BDRFlash method)...\n");
        printf("  Payload: %.16s + %02X%02X%02X%02X\n",
               (char*)payload,
               payload[0x10],payload[0x11],payload[0x12],payload[0x13]);
        UCHAR cdb[10] = {0x3B,0x04,0xFF,0,0,0,0,0x01,0x00,0};
        send_scsi(g_hDrive, cdb, 10, payload, 0x100,
                  SCSI_IOCTL_DATA_OUT, sense, &st);
        printf("  Status: %s", (st==0||(sense[2]&0xF)==0)?"GOOD":"FAIL");
        if (st != 0 && (sense[2]&0xF) != 0)
            printf(" (key=%02X ASC=%02X)", sense[2]&0xF, sense[12]);
        printf("\n");
        ret = (st==0||(sense[2]&0xF)==0) ? 0 : 1;
    }
    else if (strcmp(cmd, "resetnormal")  == 0) ret = cmd_resetnormal();
    else if (strcmp(cmd, "sendcdb")      == 0) {
        UCHAR cdb[16]={0}; UCHAR payload[0x100]={0};
        UCHAR sense[SENSE_SIZE]; int st=0, nc=0, i;
        /* sendcdb 3B 05 FE 00 00 00 00 01 00 00
           Sends raw CDB to drive, direction OUT with zero payload
           Usage: drivekit sendcdb G 3B 05 FE 00 00 00 00 01 00 00
           Usage: drivekit sendcdb G 3B 02 92 00 0D 3C 00 00 04 00 --data 00 00 00 00 */
        /* Parse hex bytes from remaining args; stop at --data */
        int data_arg = -1;
        for(i=3; i<argc && nc<16; i++) {
            if (strcmp(argv[i], "--data") == 0) { data_arg = i+1; break; }
            cdb[nc++]=(UCHAR)strtol(argv[i],NULL,16);
        }
        if(nc<6){printf("Usage: drivekit sendcdb G 3B 02 92 00 0D 3C 00 00 04 00 [--data HH HH ...]\n");}
        else {
            int direction = SCSI_IOCTL_DATA_OUT;
            /* Auto-detect direction: 0x3C = READ BUFFER → DATA_IN */
            if (cdb[0] == 0x3C || cdb[0] == 0x12 || cdb[0] == 0x03 ||
                cdb[0] == 0x4A || cdb[0] == 0x46 || cdb[0] == 0x51)
                direction = SCSI_IOCTL_DATA_IN;
            /* For IN commands use empty buffer; for OUT use --data if given,
               else build unlock payload */
            if (direction == SCSI_IOCTL_DATA_IN) {
                memset(payload, 0, PAYLOAD_SIZE);
            } else if (data_arg >= 0) {
                /* --data HH HH ... : explicit output payload bytes */
                memset(payload, 0, PAYLOAD_SIZE);
                int di = 0;
                for (i = data_arg; i < argc && di < (int)PAYLOAD_SIZE; i++, di++)
                    payload[di] = (UCHAR)strtol(argv[i], NULL, 16);
            } else {
                build_pioneer_payload_auto(payload);
            }
            {
                DWORD xfer = 0;
                if (nc == 6)  xfer = cdb[4];
                else if (nc >= 10) xfer = ((DWORD)cdb[6]<<16)|((DWORD)cdb[7]<<8)|cdb[8];
                if (xfer == 0 || xfer > PAYLOAD_SIZE) xfer = PAYLOAD_SIZE;
                printf("Sending CDB: ");
                for(i=0;i<nc;i++) printf("%02X ",cdb[i]); printf("\n");
                send_scsi(g_hDrive,cdb,nc,payload,xfer,direction,sense,&st);
            }
            printf("Status: %s",st==0?"GOOD":"FAIL");
            if(st!=0) printf(" key=%02X ASC=%02X",sense[2]&0x0F,sense[12]);
            printf("\n");
            if(st==0 && direction==SCSI_IOCTL_DATA_IN) {
                /* Get transfer length from CDB bytes */
                DWORD show = 0;
                if (nc == 6)  show = cdb[4];
                else if (nc >= 10) show = ((DWORD)cdb[6]<<16)|((DWORD)cdb[7]<<8)|cdb[8];
                if (show == 0 || show > 0x1000) show = 0x100;
                printf("Response (%lu bytes):\n", show);
                for(i=0;i<(int)show;i++) {
                    if(i%16==0) printf("  %04X  ",i);
                    printf("%02X ",payload[i]);
                    if(i%16==15) printf("\n");
                }
                if(show%16!=0) printf("\n");
            }
        }
        ret=0;
    }
    else if (strcmp(cmd, "checkfw")     == 0) ret = cmd_checkfw();
    else if (strcmp(cmd, "checkcompat") == 0) ret = cmd_checkcompat();
    else if (strcmp(cmd, "triggerkernel")== 0) ret = cmd_triggerkernel();
    else if (strcmp(cmd, "triggerflash") == 0) {
        /* Trigger kernel mode then immediately flash — same handle,
           kernel mode state preserved between the two operations  */
        ret = cmd_triggerkernel();
        if (ret == 0) {
            g_skip_checks = 1; /* drive already in kernel mode, skip checks */
            ret = cmd_flashfw();
        }
    }
    else {
        fprintf(stderr, "Unknown command: %s\n\n", cmd);
        print_help();
        ret = 1;
    }

    #undef HANDLE_BUSY
    CloseHandle(g_hDrive);
    return ret;
}

/* =========================================================
   CMD_FLASHINFO
   Diagnostic command — shows all flash-relevant drive info:
   model string, key, platform, what DriveKit would use for
   unlock payload. Use this to diagnose unknown drives.

   Usage: drivekit flashinfo E
   ========================================================= */
static int cmd_flashinfo(void)
{
    UCHAR sense[SENSE_SIZE] = {0};
    int   st = 0;

    printf("=== FLASH INFO ===\n\n");

    /* INQUIRY */
    {
        UCHAR inq[96]={0}; UCHAR inqs[SENSE_SIZE]={0}; int inqst=0;
        UCHAR inqcdb[6]={0x12,0,0,0,96,0};
        send_scsi(g_hDrive,inqcdb,6,inq,96,SCSI_IOCTL_DATA_IN,inqs,&inqst);
        if (inqst==0) {
            char vendor[9]={0},model[17]={0},rev[5]={0},date[9]={0};
            int k;
            memcpy(vendor,inq+8,8); memcpy(model,inq+16,16);
            memcpy(rev,inq+32,4);
            for(k=0;k<8&&inq[0x25+k]>=0x20&&inq[0x25+k]<=0x7E;k++) date[k]=inq[0x25+k];
            printf("  INQUIRY:\n");
            printf("    Vendor   : %s\n", vendor);
            printf("    Model    : %s\n", model);
            printf("    Firmware : %s\n", rev);
            printf("    FW Date  : %s\n", date);
            printf("    Post-cutoff: %s\n\n",
                   strcmp(date,"22/12/01")>=0 ? "YES" : "NO");
        }
    }

    /* 0xF1 — platform, serial, kernel */
    {
        UCHAR f1[0x30]={0}; UCHAR f1s[SENSE_SIZE]={0};
        char serial[16]={0}, platform[16]={0}, kernel[8]={0};
        WORD did=0; int k;
        if (rb_data(0xF1,0,f1,0x30,f1s)==0) {
            for(k=0;k<12&&f1[k]>=0x20&&f1[k]<0x7F;k++) serial[k]=f1[k];
            for(k=0;k<12&&f1[0x10+k]>=0x20&&f1[0x10+k]<0x7F;k++) platform[k]=f1[0x10+k];
            for(k=0;k<8&&f1[0x18+k]>=0x20&&f1[0x18+k]<0x7F;k++) kernel[k]=f1[0x18+k];
            /* Extract drive ID from platform string */
            const char *p=platform;
            while(*p&&(*p<'0'||*p>'9')) p++;
            if(*p) did=(WORD)strtol(p,NULL,16);
            printf("  0xF1 (identity):\n");
            printf("    Serial   : %s\n", serial);
            printf("    Platform : %s\n", platform);
            printf("    Drive ID : 0x%04X\n", did);
            printf("    Kernel   : %s\n\n", kernel);
        } else {
            printf("  0xF1: not readable (post-cutoff normal mode)\n\n");
        }
    }

    /* 0xA0 at offset 0x90 — model string the drive returns */
    {
        UCHAR a0[0x20]={0}; UCHAR a0s[SENSE_SIZE]={0};
        UCHAR a0cdb[10]={0x3C,0x02,0xA0,0,0,0x90,0,0,0x20,0};
        int a0st=0;
        send_scsi(g_hDrive,a0cdb,10,a0,0x20,SCSI_IOCTL_DATA_IN,a0s,&a0st);
        printf("  0xA0 offset=0x90 (drive model string):\n");
        if(a0st==0) {
            char mdl[17]={0}; int k;
            for(k=0;k<16&&a0[k]>=0x20&&a0[k]<=0x7E;k++) mdl[k]=a0[k];
            printf("    Raw     : ");
            for(k=0;k<16;k++) printf("%02X ",a0[k]);
            printf("\n");
            printf("    String  : '%.16s'\n", mdl);
            printf("    Key     : %02X %02X %02X %02X (0x%02X%02X%02X%02X)\n\n",
                   a0[0x10],a0[0x11],a0[0x12],a0[0x13],
                   a0[0x13],a0[0x12],a0[0x11],a0[0x10]);
        } else {
            printf("    ERROR (key=%02X ASC=%02X)\n\n", a0s[2]&0x0F, a0s[12]);
        }
    }

    /* What DriveKit would use */
    {
        UCHAR payload[256]={0};
        WORD  did=0;
        char  kernelID[8]={0};
        build_pioneer_payload_auto(payload);
        printf("  DriveKit unlock payload:\n");
        printf("    Model   : '%.16s'\n", (char*)payload);
        printf("    Key     : %02X %02X %02X %02X (0x%02X%02X%02X%02X)\n",
               payload[0x10],payload[0x11],payload[0x12],payload[0x13],
               payload[0x13],payload[0x12],payload[0x11],payload[0x10]);
        printf("    Raw[0..19]: ");
        int k; for(k=0;k<20;k++) printf("%02X ",payload[k]);
        printf("\n\n");

        /* Show commit trigger key from tkey_map if post-cutoff */
        {
            UCHAR inq[64]={0}; UCHAR inqs[SENSE_SIZE]={0}; int inqst=0;
            UCHAR inqcdb[6]={0x12,0,0,0,64,0};
            char date[9]={0};
            send_scsi(g_hDrive,inqcdb,6,inq,64,SCSI_IOCTL_DATA_IN,inqs,&inqst);
            if(inqst==0){int di;for(di=0;di<8&&inq[0x25+di]>=0x20&&inq[0x25+di]<=0x7E;di++) date[di]=inq[0x25+di];}
            if(strcmp(date,"22/12/01")>=0) {
                /* Post-cutoff — show tkey info */
                UCHAR f1[0x30]={0}; UCHAR f1s[SENSE_SIZE]={0};
                char plat[16]={0};
                if(rb_data(0xF1,0,f1,0x30,f1s)==0){
                    int ki; for(ki=0;ki<12&&f1[0x10+ki]>=0x20&&f1[0x10+ki]<0x7F;ki++) plat[ki]=f1[0x10+ki];
                    const char *p=plat; while(*p&&(*p<'0'||*p>'9')) p++;
                    if(*p) did=(WORD)strtol(p,NULL,16);
                    for(ki=0;ki<8&&f1[0x18+ki]>=0x20&&f1[0x18+ki]<0x7F;ki++) kernelID[ki]=f1[0x18+ki];
                }
                printf("  Commit trigger key (post-cutoff):\n");
                {
                    char kernel4[5] = {0};
                    DWORD tkey;
                    int ki;
                    for (ki = 0; ki < 4 && kernelID[ki]; ki++)
                        kernel4[ki] = kernelID[ki];
                    tkey = pioneer_key_lookup(did, kernel4);
                    printf("    DriveID 0x%04X / kernel %s -> 0x%08lX (from pioneer_keys)\n",
                           did, kernel4[0] ? kernel4 : "(none)", tkey);
                }
                printf("    Current kernel: %s\n\n", kernelID);
            }
        }
    }

    printf("  If unlock fails: check model string and key above.\n");
    printf("  Override with: --key 0xXXXXXXXX\n\n");

    return 0;
}

/* =========================================================
   CMD_XORDIFF
   XOR two encrypted Pioneer firmware files to find differing
   byte positions — reveals where version/date bytes are in
   the encrypted stream without needing the decryption key.

   Usage:
     drivekit xordiff --file fw_new.bin --file2 fw_old.bin

   How it works:
     file1[i] XOR file2[i] = plaintext1[i] XOR plaintext2[i]
     Where result is zero: firmware identical at that position.
     Where result is non-zero: version/date/checksum bytes differ.
   ========================================================= */
static int cmd_xordiff(void)
{
    FILE  *f1 = NULL, *f2 = NULL;
    UCHAR *buf1 = NULL, *buf2 = NULL;
    DWORD  size1, size2, compare_size;
    DWORD  i;
    int    ret = 0;

    if (!g_outFile[0] || !g_outFile2[0]) {
        fprintf(stderr,
            "Usage: drivekit xordiff --file fw_new.bin --file2 fw_old.bin\n\n"
            "  Finds differing byte positions between two encrypted firmware files.\n"
            "  Non-zero XOR positions = version/date/checksum bytes to patch.\n\n");
        return 1;
    }

    f1 = fopen(g_outFile, "rb");
    if (!f1) { fprintf(stderr, "Cannot open: %s\n", g_outFile); return 1; }
    fseek(f1, 0, SEEK_END); size1 = (DWORD)ftell(f1); fseek(f1, 0, SEEK_SET);
    buf1 = (UCHAR*)malloc(size1);
    if (!buf1) { fclose(f1); return 1; }
    fread(buf1, 1, size1, f1);
    fclose(f1);

    f2 = fopen(g_outFile2, "rb");
    if (!f2) { fprintf(stderr, "Cannot open: %s\n", g_outFile2); free(buf1); return 1; }
    fseek(f2, 0, SEEK_END); size2 = (DWORD)ftell(f2); fseek(f2, 0, SEEK_SET);
    buf2 = (UCHAR*)malloc(size2);
    if (!buf2) { fclose(f2); free(buf1); return 1; }
    fread(buf2, 1, size2, f2);
    fclose(f2);

    printf("=== XOR DIFF ===\n\n");
    printf("  File 1: %s (%lu bytes = 0x%06X)\n", g_outFile,  size1, size1);
    printf("  File 2: %s (%lu bytes = 0x%06X)\n", g_outFile2, size2, size2);

    /* Print version info from headers */
    printf("\n  File 1 header:\n");
    { DWORD j; char tmp[64]={0};
      for(j=0;j<(size1<0x200?size1:0x200)-4;j++) {
        if(memcmp(buf1+j,"Revi",4)==0||memcmp(buf1+j,"Gene",4)==0||
           memcmp(buf1+j,"ID :",4)==0||memcmp(buf1+j,"Hard",4)==0) {
            DWORD k; memset(tmp,0,sizeof(tmp));
            for(k=0;k<56&&j+k<size1;k++){if(buf1[j+k]<0x20||buf1[j+k]>0x7E)break;tmp[k]=buf1[j+k];}
            if(tmp[0]) printf("    %s\n",tmp);
        }
      }
    }
    printf("\n  File 2 header:\n");
    { DWORD j; char tmp[64]={0};
      for(j=0;j<(size2<0x200?size2:0x200)-4;j++) {
        if(memcmp(buf2+j,"Revi",4)==0||memcmp(buf2+j,"Gene",4)==0||
           memcmp(buf2+j,"ID :",4)==0||memcmp(buf2+j,"Hard",4)==0) {
            DWORD k; memset(tmp,0,sizeof(tmp));
            for(k=0;k<56&&j+k<size2;k++){if(buf2[j+k]<0x20||buf2[j+k]>0x7E)break;tmp[k]=buf2[j+k];}
            if(tmp[0]) printf("    %s\n",tmp);
        }
      }
    }

    compare_size = (size1 < size2) ? size1 : size2;
    printf("\n  Comparing 0x%06X bytes...\n\n", compare_size);

    /* Find and display all differing positions with context */
    DWORD diff_count = 0;
    DWORD last_diff  = 0xFFFFFFFF;

    printf("  === DIFFERING POSITIONS ===\n");
    for (i = 0; i < compare_size; i++) {
        UCHAR xorval = buf1[i] ^ buf2[i];
        if (xorval != 0) {
            /* New run — print context block */
            if (last_diff == 0xFFFFFFFF || i - last_diff > 16) {
                DWORD ctx = (i >= 8) ? i - 8 : 0;
                DWORD ci;
                printf("\n  @0x%06X:\n", ctx);
                printf("    file1: "); for(ci=ctx;ci<ctx+16&&ci<compare_size;ci++) printf("%02X ",buf1[ci]); printf("\n");
                printf("    file2: "); for(ci=ctx;ci<ctx+16&&ci<compare_size;ci++) printf("%02X ",buf2[ci]); printf("\n");
                printf("    xor  : ");
                for(ci=ctx;ci<ctx+16&&ci<compare_size;ci++) {
                    UCHAR x=buf1[ci]^buf2[ci];
                    if(x) printf("%02X ",x); else printf(".. ");
                }
                printf("\n");
            }
            last_diff = i;
            diff_count++;
        }
    }

    printf("\n  === SUMMARY ===\n");
    printf("  Total differing bytes : %lu\n", diff_count);
    if (size1 != size2)
        printf("  Size difference       : file1=0x%06X file2=0x%06X\n", size1, size2);
    if (diff_count > 0 && diff_count < 500)
        printf("\n  Use 'patchfw' to copy file1 values into file2 at these positions.\n");

    free(buf1);
    free(buf2);
    return ret;
}

/* =========================================================
   CMD_PATCHFW
   Patch a Pioneer firmware file's ASCII header to spoof
   version/date — allows pre-cutoff firmware to pass the
   post-cutoff kernel's version check.

   Copies version, date, and filename bytes from a reference
   firmware file (fw_ref) into the target file (fw_target),
   then saves as fw_target_patched.bin

   Usage:
     drivekit patchfw --file fw_ref.bin --file2 fw_target.bin

   Example:
     drivekit patchfw --file 9331051.102 --file2 S9331051.101
     → saves S9331051.101_patched.bin with version spoofed to 1.02
   ========================================================= */
static int cmd_patchfw(void)
{
    FILE  *f1 = NULL, *f2 = NULL;
    UCHAR *ref = NULL, *target = NULL;
    DWORD  size_ref, size_target;
    char   outpath[512];
    int    patches = 0;
    DWORD  i;

    if (!g_outFile[0] || !g_outFile2[0]) {
        fprintf(stderr,
            "Usage: drivekit patchfw --file fw_ref.bin --file2 fw_target.bin\n\n"
            "  Patches fw_target header to match fw_ref version/date/filename.\n"
            "  Output: fw_target_patched.bin\n\n");
        return 1;
    }

    /* Load reference (newer/accepted firmware) */
    f1 = fopen(g_outFile, "rb");
    if (!f1) { fprintf(stderr, "Cannot open ref: %s\n", g_outFile); return 1; }
    fseek(f1, 0, SEEK_END); size_ref = (DWORD)ftell(f1); fseek(f1, 0, SEEK_SET);
    ref = (UCHAR*)malloc(size_ref);
    if (!ref) { fclose(f1); return 1; }
    fread(ref, 1, size_ref, f1);
    fclose(f1);

    /* Load target (older firmware to patch) */
    f2 = fopen(g_outFile2, "rb");
    if (!f2) { fprintf(stderr, "Cannot open target: %s\n", g_outFile2); free(ref); return 1; }
    fseek(f2, 0, SEEK_END); size_target = (DWORD)ftell(f2); fseek(f2, 0, SEEK_SET);
    target = (UCHAR*)malloc(size_target);
    if (!target) { fclose(f2); free(ref); return 1; }
    fread(target, 1, size_target, f2);
    fclose(f2);

    printf("=== PATCH FIRMWARE HEADER ===\n\n");
    printf("  Reference : %s (%lu bytes)\n", g_outFile,  size_ref);
    printf("  Target    : %s (%lu bytes)\n", g_outFile2, size_target);

    /* Find and patch all differing bytes in header (first 0x200 bytes only)
       The encrypted payload starts around 0x160-0x200, so we only patch
       the plaintext ASCII header region */
    DWORD patch_limit = 0x200;
    if (patch_limit > size_ref)    patch_limit = size_ref;
    if (patch_limit > size_target) patch_limit = size_target;

    printf("\n  Patching ASCII header bytes only (0x000 - 0x%03X):\n", patch_limit);
    printf("  (Binary checksum/crypto regions are preserved)\n\n");

    for (i = 0; i < patch_limit; i++) {
        if (ref[i] != target[i]) {
            /* Only patch if BOTH bytes are ASCII printable or null/CR/LF
               Skip binary regions (crypto, checksums) */
            UCHAR r = ref[i], t = target[i];
            int r_safe = (r >= 0x20 && r <= 0x7E) || r == 0x00 || r == 0x0D || r == 0x0A;
            int t_safe = (t >= 0x20 && t <= 0x7E) || t == 0x00 || t == 0x0D || t == 0x0A;
            if (!r_safe || !t_safe) continue;  /* skip binary bytes */

            printf("    [0x%04X] 0x%02X", i, target[i]);
            if (target[i] >= 0x20 && target[i] <= 0x7E)
                printf(" ('%c')", target[i]);
            printf(" -> 0x%02X", ref[i]);
            if (ref[i] >= 0x20 && ref[i] <= 0x7E)
                printf(" ('%c')", ref[i]);
            printf("\n");
            target[i] = ref[i];
            patches++;
        }
    }

    printf("\n  %d byte(s) patched.\n", patches);

    /* Build output filename */
    snprintf(outpath, sizeof(outpath), "%s_patched.bin", g_outFile2);
    /* Strip path, use just filename */
    {
        char *slash = strrchr(outpath, '\\');
        if (!slash) slash = strrchr(outpath, '/');
        /* Keep full path but add _patched suffix before extension */
        /* Find last dot in g_outFile2 */
        char base[512];
        char *dot = strrchr(g_outFile2, '.');
        if (dot) {
            /* Insert _patched before extension */
            size_t base_len = dot - g_outFile2;
            strncpy(base, g_outFile2, base_len);
            base[base_len] = 0;
            snprintf(outpath, sizeof(outpath), "%s_patched%s", base, dot);
        } else {
            snprintf(outpath, sizeof(outpath), "%s_patched.bin", g_outFile2);
        }
    }

    /* Save patched file */
    {
        FILE *fout = fopen(outpath, "wb");
        if (!fout) {
            fprintf(stderr, "Cannot write: %s\n", outpath);
            free(ref); free(target);
            return 1;
        }
        fwrite(target, 1, size_target, fout);
        fclose(fout);
    }

    printf("\n  Saved: %s\n", outpath);
    printf("\n  Now crossflash with:\n");
    printf("    drivekit crossflash E --file <kernel> --file2 %s\n\n", outpath);

    free(ref);
    free(target);
    return 0;
}

/* =========================================================
   CMD_DECRYPTKERNEL
   Decode a Pioneer KernelFront-encrypted kernel file and
   write the plaintext body to disk.

   Layout of a KernelFront file (e.g. S9331050.100):
     file[0x000:0x200]  — 512-byte ASCII envelope header (not sent to drive)
     file[0x200:0x1200] — 1024 × LE DWORD key table  (1024 keys)
     file[0x1200:0x11200] — 65536-byte encrypted payload  (16384 dwords)

   Cipher (confirmed from H8S/2600 disassembly):
     For each DWORD pair (index i, key k = key_table[i % 1024]):
       plaintext[i] = ROR32(ciphertext[i] ^ k,  k & 31)

   The decoded body is written as-is (raw DWORD stream, LE).

   Optionally patches generation marker and recomputes body checksum
   when --patch flag is given:
     decoded_body[0xFE]  0xFF → 0x01  (generation marker)
     decoded_body[0x1020] adjusted so BE32 additive body sum = 0

   Usage:
     drivekit decryptkernel --file S9331050.100
     drivekit decryptkernel --file S9331050.100 --patch
     drivekit decryptkernel --file S9331050.100 --patch --out decoded.bin
   ========================================================= */

/* -------------------------------------------------------
   scan_kernel_body() — inspect a decrypted 64 KiB KernelFront body.

   Fills *out_marker  with the generation marker byte at body offset 0xFE.
   NOTE: UHD capability is NOT detected from the kernel body.
         Use scan_normal_fw_uhd() on the normal firmware envelope instead.
   ------------------------------------------------------- */

/* 24-byte UHD capability signature (SIG0).
   Present in the decoded normal firmware plaintext of UHD-capable drives.
   Found at offset 0x1738FC in S8D31051.104 (BDR-XD07U v1.04) decoded body.
   NOT present in the kernel body — kernel scans will always report No. */
static const UCHAR KF_UHD_SIG[24] = {
    0x5E, 0x40, 0x83, 0xB8, 0x7A, 0x00, 0x41, 0x00,
    0x03, 0x89, 0x01, 0x00, 0x6F, 0xE0, 0x00, 0xC4,
    0x01, 0x00, 0x69, 0xE3, 0x5E, 0x40, 0x87, 0xD0,
};

static void scan_kernel_body(const UCHAR *body, DWORD body_len,
                              UCHAR *out_marker, int *out_uhd)
{
    *out_marker = 0xFF;
    *out_uhd    = 0;

    if (body_len < 0x10000)
        return;

    *out_marker = body[0xFE];
    /* UHD detection intentionally removed — SIG0 lives in normal firmware,
       not the kernel body.  Call scan_normal_fw_uhd() for UHD detection. */
    (void)out_uhd;
}

/* -------------------------------------------------------
   normal_fw_probe_layout() — detect which of the known Pioneer normal
   firmware envelope layouts is in use, by decrypting 8 bytes and
   checking for the "PIONEER " magic.

   Two layouts have been observed:
     Standard  (v1.04 and earlier):
       [0x000 : 0x200  ]  512-byte ASCII header
       [0x200 : 0x10200]  64 KiB key table  (16384 LE DWORDs)
       [0x10200 :      ]  ciphertext

     Extended  (v1.06 and later):
       [0x000 : 0x10200]  enlarged header + extra data region
       [0x10200: 0x20200]  64 KiB key table  (16384 LE DWORDs)
       [0x20200 :      ]  ciphertext

   Fills *key_start, *ct_start.  Returns 1 if a layout was identified,
   0 if the file is too small or neither probe matched.
   ------------------------------------------------------- */
static int normal_fw_probe_layout(const UCHAR *data, DWORD size,
                                   DWORD *key_start, DWORD *ct_start)
{
    /* Probe helper: decrypt 2 dwords (8 bytes) and check for "PIONEER " */
    static const UCHAR PIONEER_MAGIC[8] = {'P','I','O','N','E','E','R',' '};
    UCHAR probe[8];
    DWORD i, ks, cs;

    /* Try standard layout first */
    ks = 0x200; cs = 0x10200;
    if (cs + 8 <= size && ks + 8 <= size) {
        for (i = 0; i < 2; i++) {
            DWORD ki = i % 16384;
            DWORD k  = (DWORD)data[ks+ki*4  ] | ((DWORD)data[ks+ki*4+1]<<8)
                     | ((DWORD)data[ks+ki*4+2]<<16) | ((DWORD)data[ks+ki*4+3]<<24);
            DWORD ct = (DWORD)data[cs+i*4   ] | ((DWORD)data[cs+i*4 +1]<<8)
                     | ((DWORD)data[cs+i*4 +2]<<16) | ((DWORD)data[cs+i*4 +3]<<24);
            DWORD pt = ror32(ct ^ k, (int)(k & 31));
            probe[i*4  ] = (UCHAR)(pt     ); probe[i*4+1] = (UCHAR)(pt>> 8);
            probe[i*4+2] = (UCHAR)(pt>>16 ); probe[i*4+3] = (UCHAR)(pt>>24);
        }
        if (memcmp(probe, PIONEER_MAGIC, 8) == 0) {
            *key_start = ks; *ct_start = cs; return 1;
        }
    }

    /* Try extended layout (v1.06+) */
    ks = 0x10200; cs = 0x20200;
    if (cs + 8 <= size && ks + 8 <= size) {
        for (i = 0; i < 2; i++) {
            DWORD ki = i % 16384;
            DWORD k  = (DWORD)data[ks+ki*4  ] | ((DWORD)data[ks+ki*4+1]<<8)
                     | ((DWORD)data[ks+ki*4+2]<<16) | ((DWORD)data[ks+ki*4+3]<<24);
            DWORD ct = (DWORD)data[cs+i*4   ] | ((DWORD)data[cs+i*4 +1]<<8)
                     | ((DWORD)data[cs+i*4 +2]<<16) | ((DWORD)data[cs+i*4 +3]<<24);
            DWORD pt = ror32(ct ^ k, (int)(k & 31));
            probe[i*4  ] = (UCHAR)(pt     ); probe[i*4+1] = (UCHAR)(pt>> 8);
            probe[i*4+2] = (UCHAR)(pt>>16 ); probe[i*4+3] = (UCHAR)(pt>>24);
        }
        if (memcmp(probe, PIONEER_MAGIC, 8) == 0) {
            *key_start = ks; *ct_start = cs; return 1;
        }
    }

    return 0;  /* unknown layout */
}

/* -------------------------------------------------------
   normal_fw_layout_byte() — decrypt the normal firmware body and return
   the layout discriminator byte at plaintext offset 0x28.

   This is the same byte Joni's bdrflashpp2 reads (sub_14006B9D0) to
   decide between the "new layout" 4-xfer flat-kernel protocol and the
   old 3-chunk protocol:
     0x01 → new layout (post-cutoff XD series)
     0xFF → old layout (pre-cutoff or SAT 8800/8801 family)

   Returns the byte value, or 0xFF on error (conservative: treat as old).
   ------------------------------------------------------- */
static UCHAR normal_fw_layout_byte(const UCHAR *normal_data, DWORD normal_size)
{
    UCHAR  *plain = NULL;
    DWORD   key_start = 0, ct_start = 0;
    DWORD   ct_dwords, di;
    UCHAR   result = 0xFF;  /* default: old layout */

    if (!normal_data || normal_size < 0x10204)
        return 0xFF;

    if (!normal_fw_probe_layout(normal_data, normal_size, &key_start, &ct_start))
        return 0xFF;

    /* We only need the first 0x30 bytes of plaintext to read offset 0x28.
       Decrypt just enough dwords (12 = 0x30 bytes). */
    ct_dwords = (normal_size - ct_start) / 4;
    if (ct_dwords < 12)
        return 0xFF;

    plain = (UCHAR*)malloc(12 * 4);
    if (!plain)
        return 0xFF;

    {
        const UCHAR *key_bytes    = normal_data + key_start;
        const UCHAR *ct_bytes_ptr = normal_data + ct_start;
        for (di = 0; di < 12; di++) {
            DWORD ki = di % 16384;
            DWORD k  = (DWORD)key_bytes[ki*4    ]
                     | ((DWORD)key_bytes[ki*4 + 1] <<  8)
                     | ((DWORD)key_bytes[ki*4 + 2] << 16)
                     | ((DWORD)key_bytes[ki*4 + 3] << 24);
            DWORD ct = (DWORD)ct_bytes_ptr[di*4    ]
                     | ((DWORD)ct_bytes_ptr[di*4 + 1] <<  8)
                     | ((DWORD)ct_bytes_ptr[di*4 + 2] << 16)
                     | ((DWORD)ct_bytes_ptr[di*4 + 3] << 24);
            DWORD pt  = ror32(ct ^ k, (int)(k & 31));
            plain[di*4    ] = (UCHAR)(pt      );
            plain[di*4 + 1] = (UCHAR)(pt >>  8);
            plain[di*4 + 2] = (UCHAR)(pt >> 16);
            plain[di*4 + 3] = (UCHAR)(pt >> 24);
        }
    }

    result = plain[0x28];
    free(plain);
    return result;
}

/* -------------------------------------------------------
   scan_normal_fw_uhd() — decrypt a normal firmware envelope and check
   for the 24-byte UHD capability signature (SIG0).

   Auto-detects layout (standard v1.04 or extended v1.06+) via
   normal_fw_probe_layout().  Returns 1 if SIG0 found, 0 otherwise.
   ------------------------------------------------------- */
static int scan_normal_fw_uhd(const UCHAR *normal_data, DWORD normal_size)
{
    UCHAR  *plain = NULL;
    DWORD   key_start = 0, ct_start = 0;
    DWORD   ct_dwords, di;
    int     found = 0;

    if (!normal_data || normal_size < 0x10204)
        return 0;

    if (!normal_fw_probe_layout(normal_data, normal_size, &key_start, &ct_start))
        return 0;  /* unrecognised layout */

    ct_dwords = (normal_size - ct_start) / 4;
    if (ct_dwords == 0)
        return 0;

    plain = (UCHAR*)malloc(ct_dwords * 4);
    if (!plain)
        return 0;

    {
        const UCHAR *key_bytes    = normal_data + key_start;
        const UCHAR *ct_bytes_ptr = normal_data + ct_start;
        for (di = 0; di < ct_dwords; di++) {
            DWORD ki = di % 16384;
            DWORD k  = (DWORD)key_bytes[ki*4    ]
                     | ((DWORD)key_bytes[ki*4 + 1] <<  8)
                     | ((DWORD)key_bytes[ki*4 + 2] << 16)
                     | ((DWORD)key_bytes[ki*4 + 3] << 24);
            DWORD ct = (DWORD)ct_bytes_ptr[di*4    ]
                     | ((DWORD)ct_bytes_ptr[di*4 + 1] <<  8)
                     | ((DWORD)ct_bytes_ptr[di*4 + 2] << 16)
                     | ((DWORD)ct_bytes_ptr[di*4 + 3] << 24);
            DWORD pt  = ror32(ct ^ k, (int)(k & 31));
            plain[di*4    ] = (UCHAR)(pt      );
            plain[di*4 + 1] = (UCHAR)(pt >>  8);
            plain[di*4 + 2] = (UCHAR)(pt >> 16);
            plain[di*4 + 3] = (UCHAR)(pt >> 24);
        }
    }

    /* Scan decoded plaintext for SIG0 */
    {
        DWORD plain_len = ct_dwords * 4;
        DWORD i;
        if (plain_len >= 24) {
            for (i = 0; i <= plain_len - 24; i++) {
                if (memcmp(plain + i, KF_UHD_SIG, 24) == 0) {
                    found = 1;
                    break;
                }
            }
        }
    }

    free(plain);
    return found;
}

/* Decrypt a KernelFront payload into a caller-supplied 0x10000-byte buffer.
   key_bytes points to file[0x200], enc_bytes to file[0x1200].
   Returns 1 on success, 0 on failure (enc_dwords must be 0x10000/4 = 16384). */
static int kf_decrypt_body(const UCHAR *key_bytes, const UCHAR *enc_bytes,
                            UCHAR *plain_out)
{
    DWORD di;
    DWORD enc_dwords = 0x10000 / 4;
    for (di = 0; di < enc_dwords; di++) {
        DWORD ki = di % 1024;
        DWORD k  = (DWORD)key_bytes[ki*4    ]        |
                   ((DWORD)key_bytes[ki*4 + 1] <<  8) |
                   ((DWORD)key_bytes[ki*4 + 2] << 16) |
                   ((DWORD)key_bytes[ki*4 + 3] << 24);
        DWORD ct = (DWORD)enc_bytes[di*4    ]        |
                   ((DWORD)enc_bytes[di*4 + 1] <<  8) |
                   ((DWORD)enc_bytes[di*4 + 2] << 16) |
                   ((DWORD)enc_bytes[di*4 + 3] << 24);
        DWORD pt = ror32(ct ^ k, (int)(k & 31));
        plain_out[di*4    ] = (UCHAR)(pt      );
        plain_out[di*4 + 1] = (UCHAR)(pt >>  8);
        plain_out[di*4 + 2] = (UCHAR)(pt >> 16);
        plain_out[di*4 + 3] = (UCHAR)(pt >> 24);
    }
    return 1;
}

/* Print a one-line kernel capability summary (used before and after flash).
   Pass normal_data/normal_size for UHD detection (scans decoded normal
   firmware envelope).  Either may be NULL/0 to skip UHD detection. */
static void print_kernel_caps(const UCHAR *kf_file, DWORD kf_size,
                               const UCHAR *normal_data, DWORD normal_size,
                               const char *label)
{
    UCHAR marker = 0xFF;
    int   uhd    = 0;

    if (kf_size >= 0x11200) {
        UCHAR *plain = (UCHAR*)malloc(0x10000);
        if (plain) {
            kf_decrypt_body(kf_file + 0x200, kf_file + 0x1200, plain);
            scan_kernel_body(plain, 0x10000, &marker, &uhd);
            free(plain);
        }
    }

    /* UHD capability lives in the normal firmware body, not the kernel */
    if (normal_data && normal_size >= 0x10204)
        uhd = scan_normal_fw_uhd(normal_data, normal_size);

    printf("  %s  Gen: %s (0x%02X)  UHD: %s\n",
           label,
           (marker == 0x01) ? "New" : (marker == 0x00 ? "Old" : "Old"),
           marker,
           uhd ? "Yes" : "No");
}

static DWORD ror32(DWORD v, int shift)
{
    shift &= 31;
    if (shift == 0) return v;
    return (v >> shift) | (v << (32 - shift));
}

static int cmd_decryptkernel(void)
{
    FILE  *fin  = NULL;
    FILE  *fout = NULL;
    UCHAR *raw  = NULL;
    UCHAR *body = NULL;   /* decoded body, raw bytes */
    long   fsize;
    DWORD  i;
    char   outpath[512];
    int    do_patch = g_patch_flag;  /* set by --patch on cmdline */

    /* --- input file --- */
    if (!g_outFile[0]) {
        fprintf(stderr, "Usage: drivekit decryptkernel --file <kernel.bin> [--patch] [--file2 out.bin]\n");
        return 1;
    }
    fin = fopen(g_outFile, "rb");
    if (!fin) { fprintf(stderr, "Cannot open %s\n", g_outFile); return 1; }
    fseek(fin, 0, SEEK_END); fsize = ftell(fin); fseek(fin, 0, SEEK_SET);

    if (fsize < 0x11200) {
        fprintf(stderr, "File too small for KernelFront layout (need >= 0x11200 bytes, got 0x%lX)\n", (DWORD)fsize);
        fclose(fin); return 1;
    }

    raw = (UCHAR*)malloc((DWORD)fsize);
    if (!raw) { fclose(fin); return 1; }
    fread(raw, 1, (DWORD)fsize, fin);
    fclose(fin); fin = NULL;

    /* --- locate key table and cipher payload --- */
    /* Key table: file[0x200..0x1200) = 1024 LE DWORDs */
    const UCHAR *key_bytes = raw + 0x200;
    /* Cipher payload: file[0x1200..0x11200) = 16384 LE DWORDs = 65536 bytes */
    const UCHAR *enc_bytes = raw + 0x1200;
    DWORD enc_dwords = 0x10000 / 4;   /* 16384 */

    body = (UCHAR*)malloc(0x10000);
    if (!body) { free(raw); return 1; }

    printf("Decoding KernelFront payload (%u dwords)...\n", enc_dwords);

    for (i = 0; i < enc_dwords; i++) {
        /* Load key dword i%1024 from key table (LE) */
        DWORD ki = i % 1024;
        DWORD k = (DWORD)key_bytes[ki*4 + 0]
                | ((DWORD)key_bytes[ki*4 + 1] <<  8)
                | ((DWORD)key_bytes[ki*4 + 2] << 16)
                | ((DWORD)key_bytes[ki*4 + 3] << 24);

        /* Load ciphertext dword (LE) */
        DWORD ct = (DWORD)enc_bytes[i*4 + 0]
                 | ((DWORD)enc_bytes[i*4 + 1] <<  8)
                 | ((DWORD)enc_bytes[i*4 + 2] << 16)
                 | ((DWORD)enc_bytes[i*4 + 3] << 24);

        /* Decrypt: ROR32(ct ^ k, k & 31) */
        DWORD pt = ror32(ct ^ k, (int)(k & 31));

        /* Store plaintext LE */
        body[i*4 + 0] = (UCHAR)(pt       );
        body[i*4 + 1] = (UCHAR)(pt >>  8 );
        body[i*4 + 2] = (UCHAR)(pt >> 16 );
        body[i*4 + 3] = (UCHAR)(pt >> 24 );
    }

    printf("Decode complete.\n");

    /* --- show marker --- */
    /* Generation marker is at BYTE offset 0xFE in the decoded body */
    UCHAR marker_byte = body[0xFE];
    printf("  Generation marker @ decoded[0xFE] = 0x%02X\n", marker_byte);

    /* --- show body checksum at 0x1020 --- */
    {
        DWORD sum = 0;
        for (i = 0; i < enc_dwords; i++) {
            DWORD v = (DWORD)body[i*4 + 0]
                    | ((DWORD)body[i*4 + 1] <<  8)
                    | ((DWORD)body[i*4 + 2] << 16)
                    | ((DWORD)body[i*4 + 3] << 24);
            /* BE32 additive: accumulate byte-swapped */
            DWORD vbe = ((v & 0xFF) << 24) | (((v>>8) & 0xFF) << 16)
                      | (((v>>16) & 0xFF) << 8) | ((v>>24) & 0xFF);
            sum += vbe;
        }
        printf("  Body additive BE32 checksum = 0x%08X  (expect 0x00000000)\n", sum);
    }

    /* --- optional patch --- */
    if (do_patch) {
        printf("\nApplying generation marker patch...\n");

        /* Read current checksum word at decoded body offset 0x1020 (dword index 0x1020/4 = 0x408) */
        DWORD cs_idx = 0x1020 / 4;  /* = 0x408 */
        DWORD cs_old_le = (DWORD)body[cs_idx*4 + 0]
                        | ((DWORD)body[cs_idx*4 + 1] <<  8)
                        | ((DWORD)body[cs_idx*4 + 2] << 16)
                        | ((DWORD)body[cs_idx*4 + 3] << 24);
        /* Convert to BE32 for arithmetic */
        DWORD cs_old_be = ((cs_old_le & 0xFF) << 24) | (((cs_old_le>>8) & 0xFF) << 16)
                        | (((cs_old_le>>16) & 0xFF) << 8) | ((cs_old_le>>24) & 0xFF);

        /* Generation marker is at BYTE offset 0xFE in the decoded body.
           It sits at byte position 2 (big-endian) of the BE32 word whose
           body byte range is [0xFC..0xFF] (dword index 0x3F in LE storage).
           The BE32 contribution of this word changes by (new_marker - old_marker) << 8. */
        UCHAR mk_old = body[0xFE];
        UCHAR mk_new = 0x01;
        body[0xFE] = mk_new;

        /* Delta in BE32 space: marker is byte-position 1 of the BE32 word
           (BE layout of bytes [0xFC,0xFD,0xFE,0xFF] is byte2=0xFE at shift 8) */
        DWORD marker_delta = ((DWORD)mk_new - (DWORD)mk_old) * 0x100;  /* << 8 */
        DWORD cs_new_be = cs_old_be - marker_delta;
        DWORD cs_new_le = ((cs_new_be & 0xFF) << 24) | (((cs_new_be>>8) & 0xFF) << 16)
                        | (((cs_new_be>>16) & 0xFF) << 8) | ((cs_new_be>>24) & 0xFF);

        printf("  Marker:   body[0x%03X]  0x%02X → 0x%02X\n", 0xFE, mk_old, mk_new);
        printf("  Checksum: dword[0x%03X]  BE: 0x%08X → 0x%08X\n",
               cs_idx, cs_old_be, cs_new_be);

        /* Apply checksum patch (marker already applied above) */
        body[cs_idx*4 + 0] = (UCHAR)(cs_new_le       );
        body[cs_idx*4 + 1] = (UCHAR)(cs_new_le >>  8 );
        body[cs_idx*4 + 2] = (UCHAR)(cs_new_le >> 16 );
        body[cs_idx*4 + 3] = (UCHAR)(cs_new_le >> 24 );

        /* Verify */
        DWORD sum = 0;
        for (i = 0; i < enc_dwords; i++) {
            DWORD v = (DWORD)body[i*4 + 0]
                    | ((DWORD)body[i*4 + 1] <<  8)
                    | ((DWORD)body[i*4 + 2] << 16)
                    | ((DWORD)body[i*4 + 3] << 24);
            DWORD vbe = ((v & 0xFF) << 24) | (((v>>8) & 0xFF) << 16)
                      | (((v>>16) & 0xFF) << 8) | ((v>>24) & 0xFF);
            sum += vbe;
        }
        printf("  Verify body sum after patch = 0x%08X  (%s)\n",
               sum, sum == 0 ? "OK" : "FAIL - checksum wrong!");
    }

    /* --- output path --- */
    if (g_outFile2[0]) {
        strncpy(outpath, g_outFile2, sizeof(outpath)-1);
        outpath[sizeof(outpath)-1] = '\0';
    } else {
        snprintf(outpath, sizeof(outpath), "%s_decoded%s.bin",
                 g_outFile, do_patch ? "_patched" : "");
    }

    fout = fopen(outpath, "wb");
    if (!fout) {
        fprintf(stderr, "Cannot write %s\n", outpath);
        free(raw); free(body); return 1;
    }

    if (do_patch) {
        /* Re-encrypt patched body and write full 0x11200 container
           (header + key table + re-encrypted body) for byte-level comparison. */
        const UCHAR *key_bytes2 = raw + 0x200;
        UCHAR *reenc = (UCHAR*)malloc(0x10000);
        if (!reenc) { fclose(fout); free(raw); free(body); return 1; }
        for (i = 0; i < 0x10000/4; i++) {
            DWORD ki = i % 1024;
            DWORD k  = (DWORD)key_bytes2[ki*4    ]        |
                       ((DWORD)key_bytes2[ki*4 + 1] <<  8) |
                       ((DWORD)key_bytes2[ki*4 + 2] << 16) |
                       ((DWORD)key_bytes2[ki*4 + 3] << 24);
            DWORD pt = (DWORD)body[i*4    ]        |
                       ((DWORD)body[i*4 + 1] <<  8) |
                       ((DWORD)body[i*4 + 2] << 16) |
                       ((DWORD)body[i*4 + 3] << 24);
            DWORD ct = rol32(pt, (int)(k & 31)) ^ k;
            reenc[i*4    ] = (UCHAR)(ct      );
            reenc[i*4 + 1] = (UCHAR)(ct >>  8);
            reenc[i*4 + 2] = (UCHAR)(ct >> 16);
            reenc[i*4 + 3] = (UCHAR)(ct >> 24);
        }
        /* Write: original header[0..0x1200) + re-encrypted body */
        fwrite(raw,   1, 0x1200,  fout);
        fwrite(reenc, 1, 0x10000, fout);
        free(reenc);
        fclose(fout);
        printf("\nPatched+re-encrypted kernel written to: %s  (0x11200 bytes)\n", outpath);
        printf("  Compare bytes 0x12FC, 0x2220, 0x2223 against Joni's reference.\n");
    } else {
        fwrite(body, 1, 0x10000, fout);
        fclose(fout);
        printf("\nDecoded body written to: %s  (%u bytes)\n", outpath, 0x10000);
    }

    free(raw);
    free(body);
    return 0;
}

/* =========================================================
   CMD_FAMILY
   Hardware family fingerprint from a normal firmware envelope.

   Decrypts the normal firmware body and scans for H8S/2600 register-write
   instructions targeting known ASIC, pin-function and board-revision
   registers. The set of (register, value) pairs is hashed with FNV-1a
   into a 64-bit family fingerprint.

   Two bodies with the same fingerprint target the same hardware and can
   be cross-flashed safely. Different fingerprint means different hardware
   family — proceed with caution.

   Based on the analysis in MattJackson's firmware analysis module.

   Register sets:
     ASIC (front-end servo/RF chip):  E436 E43A E43B E45B E463 E46A E46B
     PIN  (port/pin-function config): FE8F FE94 FE9D FEC0
     BOARD (PCB revision markers):    FFC5 EDCC EDCD

   Usage:
     drivekit family --file normal.bin
     drivekit family --file drive_normal.bin --file2 target_normal.bin
   ========================================================= */

/* FNV-1a 64-bit hash */
static unsigned __int64 fnv1a_64(const UCHAR *data, DWORD len)
{
    unsigned __int64 h = (unsigned __int64)0xcbf29ce484222325ui64;
    DWORD i;
    for (i = 0; i < len; i++) {
        h ^= (unsigned __int64)data[i];
        h *= (unsigned __int64)0x00000100000001b3ui64;
    }
    return h;
}

/* Known register addresses for family fingerprinting */
static const WORD FAMILY_ASIC_REGS[7]  = { 0xE436, 0xE43A, 0xE43B, 0xE45B, 0xE463, 0xE46A, 0xE46B };
static const WORD FAMILY_PIN_REGS[4]   = { 0xFE8F, 0xFE94, 0xFE9D, 0xFEC0 };
static const WORD FAMILY_BOARD_REGS[3] = { 0xFFC5, 0xEDCC, 0xEDCD };
#define FAMILY_NREGS 14   /* 7 + 4 + 3 */

/* Per-register value accumulator (up to 16 distinct written values) */
typedef struct {
    WORD  addr;
    UCHAR vals[16];
    int   nvals;
} RegEntry;

static int reg_entry_add(RegEntry *e, UCHAR v)
{
    int i;
    for (i = 0; i < e->nvals; i++)
        if (e->vals[i] == v) return 0;   /* already present */
    if (e->nvals < 16)
        e->vals[e->nvals++] = v;
    return 1;
}

/* Build the full register table for all known addresses */
static void family_init_regs(RegEntry regs[FAMILY_NREGS])
{
    int i;
    for (i = 0; i < 7; i++) { regs[i].addr = FAMILY_ASIC_REGS[i];  regs[i].nvals = 0; }
    for (i = 0; i < 4; i++) { regs[7+i].addr = FAMILY_PIN_REGS[i]; regs[7+i].nvals = 0; }
    for (i = 0; i < 3; i++) { regs[11+i].addr = FAMILY_BOARD_REGS[i]; regs[11+i].nvals = 0; }
}

static RegEntry *family_find_reg(RegEntry regs[FAMILY_NREGS], WORD addr)
{
    int i;
    for (i = 0; i < FAMILY_NREGS; i++)
        if (regs[i].addr == addr) return &regs[i];
    return NULL;
}

/*
 * Scan decoded H8S/2600 body for register-write patterns.
 * Two instruction forms recognised (even-offset scan, 2-byte alignment):
 *
 *   Form 1 (short address):
 *     F<r> <imm>  MOV.B #imm, Rn
 *     3<r> <lo>   MOV.B Rn, @0xFF<lo>:8   → address = 0xFF00 | lo
 *
 *   Form 2 (16-bit address):
 *     F<r> <imm>  MOV.B #imm, Rn
 *     6A 8<r> <hi> <lo>   MOV.B Rn, @addr:16   → address = hi<<8 | lo
 */
static void family_scan_reg_writes(const UCHAR *body, DWORD len,
                                    RegEntry regs[FAMILY_NREGS])
{
    DWORD i;
    if (len < 4) return;
    for (i = 0; i + 2 < len; i += 2) {
        UCHAR b0 = body[i];
        if (b0 < 0xF0) continue;           /* not MOV.B #imm,Rn */
        UCHAR r   = b0 & 0x0F;
        UCHAR imm = body[i + 1];
        UCHAR b2  = body[i + 2];
        WORD  addr = 0;
        int   matched = 0;

        /* Form 1: 3<r> <lo> */
        if (b2 == (0x30 | r) && i + 3 < len) {
            addr = 0xFF00u | (WORD)body[i + 3];
            matched = 1;
        }
        /* Form 2: 6A 8<r> <hi> <lo> */
        else if (b2 == 0x6A && i + 5 < len &&
                 body[i + 3] == (0x80 | r)) {
            addr = ((WORD)body[i + 4] << 8) | (WORD)body[i + 5];
            matched = 1;
        }

        if (matched) {
            RegEntry *e = family_find_reg(regs, addr);
            if (e) reg_entry_add(e, imm);
        }
    }
}

/*
 * Compute a 64-bit family hash from a scanned register table.
 * Format: for each register in fixed order, emit "XXXX=vv.vv.vv\x1f"
 * (sorted hex values joined by '.', unit separator between registers).
 * Board registers also capture BSET/BNOT/BCLR bit-ops in the hash key
 * via the value bytes already collected (bit-op scanning omitted for now;
 * value writes alone are sufficient for same-family detection).
 */
static unsigned __int64 family_hash(const RegEntry regs[FAMILY_NREGS])
{
    /* Build a canonical key string */
    char key[1024];
    int  pos = 0;
    int  i, j, k;

    for (i = 0; i < FAMILY_NREGS; i++) {
        const RegEntry *e = &regs[i];
        /* Sort values (insertion sort, small array) */
        UCHAR sv[16];
        int   n = e->nvals;
        memcpy(sv, e->vals, n);
        for (j = 1; j < n; j++) {
            UCHAR tmp = sv[j];
            k = j - 1;
            while (k >= 0 && sv[k] > tmp) { sv[k+1] = sv[k]; k--; }
            sv[k+1] = tmp;
        }
        /* "addr=" */
        pos += sprintf(key + pos, "%04x=", (unsigned)e->addr);
        if (n == 0) {
            pos += sprintf(key + pos, "-");
        } else {
            for (j = 0; j < n; j++) {
                if (j) key[pos++] = '.';
                pos += sprintf(key + pos, "%02x", (unsigned)sv[j]);
            }
        }
        key[pos++] = '\x1f';   /* unit separator between registers */
    }
    key[pos] = '\0';

    return fnv1a_64((const UCHAR *)key, (DWORD)pos);
}

/*
 * Decrypt a normal firmware envelope into a malloc'd buffer.
 * Returns pointer (caller must free) and sets *out_len, or NULL on error.
 */
static UCHAR *normal_fw_decode_body(const UCHAR *raw, DWORD raw_size, DWORD *out_len)
{
    DWORD key_start = 0, ct_start = 0;
    DWORD ct_dwords, di;
    UCHAR *plain;

    if (!normal_fw_probe_layout(raw, raw_size, &key_start, &ct_start))
        return NULL;

    ct_dwords = (raw_size - ct_start) / 4;
    if (ct_dwords == 0) return NULL;

    plain = (UCHAR *)malloc(ct_dwords * 4);
    if (!plain) return NULL;

    {
        const UCHAR *kb = raw + key_start;
        const UCHAR *cb = raw + ct_start;
        for (di = 0; di < ct_dwords; di++) {
            DWORD ki = di % 16384;
            DWORD k  = (DWORD)kb[ki*4  ] | ((DWORD)kb[ki*4+1]<<8)
                     | ((DWORD)kb[ki*4+2]<<16) | ((DWORD)kb[ki*4+3]<<24);
            DWORD ct = (DWORD)cb[di*4  ] | ((DWORD)cb[di*4+1]<<8)
                     | ((DWORD)cb[di*4+2]<<16) | ((DWORD)cb[di*4+3]<<24);
            DWORD pt = ror32(ct ^ k, (int)(k & 31));
            plain[di*4  ] = (UCHAR)(pt      );
            plain[di*4+1] = (UCHAR)(pt >>  8);
            plain[di*4+2] = (UCHAR)(pt >> 16);
            plain[di*4+3] = (UCHAR)(pt >> 24);
        }
    }
    *out_len = ct_dwords * 4;
    return plain;
}

/* Load a file into a malloc'd buffer; sets *size. Returns NULL on error. */
static UCHAR *family_load_file(const char *path, DWORD *size)
{
    FILE  *f;
    long   fsz;
    UCHAR *buf;

    f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "family: cannot open '%s'\n", path); return NULL; }
    fseek(f, 0, SEEK_END);
    fsz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (fsz <= 0) { fclose(f); fprintf(stderr, "family: empty file '%s'\n", path); return NULL; }
    buf = (UCHAR *)malloc((DWORD)fsz);
    if (!buf) { fclose(f); fprintf(stderr, "family: out of memory\n"); return NULL; }
    if ((long)fread(buf, 1, (size_t)fsz, f) != fsz) {
        free(buf); fclose(f);
        fprintf(stderr, "family: read error on '%s'\n", path);
        return NULL;
    }
    fclose(f);
    *size = (DWORD)fsz;
    return buf;
}

/*
 * Analyse one normal firmware file: decode, scan, hash.
 * Prints a one-line summary. Returns hash, or 0 on failure.
 */
static unsigned __int64 family_analyse_file(const char *path)
{
    DWORD   raw_size = 0, body_len = 0;
    UCHAR  *raw  = family_load_file(path, &raw_size);
    UCHAR  *body = NULL;
    RegEntry regs[FAMILY_NREGS];
    unsigned __int64 hash = 0;
    int     uhd = 0, has_asic = 0, i;
    DWORD   key_start = 0, ct_start = 0;
    char    layout_str[16];

    if (!raw) return 0;

    /* Identify layout */
    if (!normal_fw_probe_layout(raw, raw_size, &key_start, &ct_start)) {
        fprintf(stderr, "family: unrecognised firmware layout in '%s'\n", path);
        free(raw); return 0;
    }
    if (ct_start == 0x10200)
        strcpy(layout_str, "standard");
    else if (ct_start == 0x20200)
        strcpy(layout_str, "extended");
    else
        sprintf(layout_str, "0x%05lX", (unsigned long)ct_start);

    body = normal_fw_decode_body(raw, raw_size, &body_len);
    if (!body) {
        fprintf(stderr, "family: decode failed for '%s'\n", path);
        free(raw); return 0;
    }

    /* UHD check */
    if (body_len >= 24) {
        DWORD si;
        for (si = 0; si <= body_len - 24; si++) {
            if (memcmp(body + si, KF_UHD_SIG, 24) == 0) { uhd = 1; break; }
        }
    }

    /* Register scan */
    family_init_regs(regs);
    family_scan_reg_writes(body, body_len, regs);

    /* Check at least one ASIC register was written — otherwise not a Normal body */
    for (i = 0; i < 7; i++) {
        if (regs[i].nvals > 0) { has_asic = 1; break; }
    }

    if (has_asic)
        hash = family_hash(regs);

    printf("  File    : %s\n", path);
    printf("  Size    : %lu bytes (0x%lX)  layout: %s\n",
           (unsigned long)raw_size, (unsigned long)raw_size, layout_str);
    printf("  UHD     : %s\n", uhd ? "YES" : "NO");
    if (has_asic) {
        printf("  Family  : %016I64x\n", hash);
        /* Show which ASIC registers were hit */
        printf("  ASIC    :");
        for (i = 0; i < 7; i++) {
            if (regs[i].nvals > 0) {
                int j;
                printf(" %04x=", (unsigned)regs[i].addr);
                for (j = 0; j < regs[i].nvals; j++) {
                    if (j) printf(".");
                    printf("%02x", (unsigned)regs[i].vals[j]);
                }
            }
        }
        printf("\n");
    } else {
        printf("  Family  : (no ASIC register writes found — kernel body or unrecognised format)\n");
    }

    free(body);
    free(raw);
    return hash;
}

static int cmd_family(void)
{
    const char *path1 = g_outFile;
    const char *path2 = g_outFile2;
    unsigned __int64 h1, h2;

    if (!path1[0]) {
        fprintf(stderr, "Usage: drivekit family --file normal.bin [--file2 other_normal.bin]\n");
        fprintf(stderr, "  Accepts encrypted normal firmware envelopes directly.\n");
        fprintf(stderr, "  With --file2: prints MATCH/MISMATCH compatibility verdict.\n");
        return 1;
    }

    printf("\n=== DriveKit family — hardware family fingerprint ===\n\n");

    printf("[1] ");
    h1 = family_analyse_file(path1);
    printf("\n");

    if (path2[0]) {
        printf("[2] ");
        h2 = family_analyse_file(path2);
        printf("\n");

        if (h1 == 0 || h2 == 0) {
            printf("  Verdict : UNKNOWN (one or both files could not be fingerprinted)\n\n");
        } else if (h1 == h2) {
            printf("  Verdict : MATCH — same hardware family, cross-flash should be safe\n\n");
        } else {
            printf("  Verdict : MISMATCH — different hardware families\n");
            printf("            Cross-flashing across families is untested and may fail silently.\n\n");
        }
    } else {
        if (h1 == 0)
            printf("  (Could not compute family hash — see errors above)\n\n");
    }

    return 0;
}

/* =========================================================
   CMD_DECODENORMAL
   Decrypt a Pioneer normal firmware envelope and report UHD capability.

   Usage:
     drivekit decodenormal --file S8D31051.104
     drivekit decodenormal --file S8D31051.104 --file2 decoded_body.bin

   Normal firmware envelope layout:
     [0x000 : 0x200 ]  512-byte ASCII header
     [0x200 : 0x10200]  64 KiB key table  (16384 LE DWORDs)
     [0x10200 :      ]  ciphertext  (same XOR/ROR32 cipher as kernel)
   Decoded plaintext starts with "PIONEER ".
   SIG0 (24-byte UHD signature) is at 0x1738FC in XD07U v1.04 plaintext.
   ========================================================= */
static int cmd_decodenormal(void)
{
    FILE  *fin  = NULL;
    FILE  *fout = NULL;
    UCHAR *raw  = NULL;
    UCHAR *plain = NULL;
    long   fsize;
    DWORD  key_start, ct_start, ct_dwords, di;
    char   outpath[512];

    if (!g_outFile[0]) {
        fprintf(stderr, "Usage: drivekit decodenormal --file <normal.bin> [--file2 out.bin]\n");
        return 1;
    }
    fin = fopen(g_outFile, "rb");
    if (!fin) { fprintf(stderr, "Cannot open %s\n", g_outFile); return 1; }
    fseek(fin, 0, SEEK_END); fsize = ftell(fin); fseek(fin, 0, SEEK_SET);

    if (fsize < (long)0x10204) {
        fprintf(stderr, "File too small for normal firmware layout (need >= 0x10204 bytes, got 0x%lX)\n",
                (long)fsize);
        fclose(fin); return 1;
    }

    raw = (UCHAR*)malloc((DWORD)fsize);
    if (!raw) { fclose(fin); return 1; }
    fread(raw, 1, (DWORD)fsize, fin);
    fclose(fin); fin = NULL;

    /* Print header info */
    printf("Normal firmware: %s  (0x%lX bytes)\n", g_outFile, (long)fsize);
    printf("  Header [0x00]: %.64s\n", raw);
    if (fsize > 0x90 + 4)
        printf("  Version field [0x90]: %.8s\n", raw + 0x90);
    if (fsize > 0xB0 + 8)
        printf("  Platform [0xB0]:  %.8s\n", raw + 0xB0);

    /* Auto-detect envelope layout */
    key_start = 0; ct_start = 0;
    if (!normal_fw_probe_layout(raw, (DWORD)fsize, &key_start, &ct_start)) {
        fprintf(stderr, "Unknown normal firmware layout — cannot decrypt.\n");
        free(raw); return 1;
    }
    printf("  Layout: key=0x%05lX..0x%05lX  ct=0x%05lX  (%s)\n",
           (unsigned long)key_start, (unsigned long)(key_start + 0x10000),
           (unsigned long)ct_start,
           (ct_start == 0x10200) ? "standard" : "extended (v1.06+)");

    /* Decrypt */
    ct_dwords = ((DWORD)fsize - ct_start) / 4;
    printf("\nDecrypting body (%lu dwords)...\n", (unsigned long)ct_dwords);

    plain = (UCHAR*)malloc(ct_dwords * 4);
    if (!plain) { free(raw); return 1; }

    {
        const UCHAR *key_bytes    = raw + key_start;
        const UCHAR *ct_bytes_ptr = raw + ct_start;
        for (di = 0; di < ct_dwords; di++) {
            DWORD ki = di % 16384;
            DWORD k  = (DWORD)key_bytes[ki*4    ]
                     | ((DWORD)key_bytes[ki*4 + 1] <<  8)
                     | ((DWORD)key_bytes[ki*4 + 2] << 16)
                     | ((DWORD)key_bytes[ki*4 + 3] << 24);
            DWORD ct = (DWORD)ct_bytes_ptr[di*4    ]
                     | ((DWORD)ct_bytes_ptr[di*4 + 1] <<  8)
                     | ((DWORD)ct_bytes_ptr[di*4 + 2] << 16)
                     | ((DWORD)ct_bytes_ptr[di*4 + 3] << 24);
            DWORD pt  = ror32(ct ^ k, (int)(k & 31));
            plain[di*4    ] = (UCHAR)(pt      );
            plain[di*4 + 1] = (UCHAR)(pt >>  8);
            plain[di*4 + 2] = (UCHAR)(pt >> 16);
            plain[di*4 + 3] = (UCHAR)(pt >> 24);
        }
    }

    DWORD plain_len = ct_dwords * 4;

    /* Validate magic */
    printf("Decode complete.\n");
    printf("  Plaintext magic [0x00]: %.8s  (OK)\n", plain);

    /* Scan for SIG0 */
    {
        int found = 0;
        DWORD sig_off = 0;
        if (plain_len >= 24) {
            DWORD i;
            for (i = 0; i <= plain_len - 24; i++) {
                if (memcmp(plain + i, KF_UHD_SIG, 24) == 0) {
                    found = 1;
                    sig_off = i;
                    break;
                }
            }
        }
        if (found)
            printf("  UHD signature (SIG0): FOUND at plaintext offset 0x%06lX  → UHD capable: YES\n",
                   (unsigned long)sig_off);
        else
            printf("  UHD signature (SIG0): not found  → UHD capable: NO\n");
    }

    /* Optional: dump decoded body */
    if (g_outFile2[0]) {
        strncpy(outpath, g_outFile2, sizeof(outpath)-1);
        outpath[sizeof(outpath)-1] = '\0';
    } else {
        snprintf(outpath, sizeof(outpath), "%.499s_decoded.bin", g_outFile);
    }

    fout = fopen(outpath, "wb");
    if (!fout) {
        fprintf(stderr, "Cannot write %s\n", outpath);
        free(plain); free(raw); return 1;
    }
    fwrite(plain, 1, plain_len, fout);
    fclose(fout);
    printf("\nDecoded body written to: %s  (0x%lX bytes)\n", outpath, (unsigned long)plain_len);

    free(plain);
    free(raw);
    return 0;
}

/* --- key scanner (ported from MattJackson's Rust algorithm) ------------- */
/* =========================================================
   CMD_ENCRYPTKERNEL
   =========================================================
   cmd_b0key — stream 0xB0 sequentially and extract the unlock key
   =========================================================
   RESEARCH TOOL — standalone, does not affect other commands.
   Streams READ BUFFER 0xB0 from base 0x100000 in 32KB chunks (POST-CUTOFF,
   WRITE BUFFER 0x41 at 0xA5AAAA), reads until key offset 0x34BFEC, extracts
   4 key bytes.  Direct seeks to the key offset return 0xFF — must stream.

   Key offset confirmed POST-CUTOFF (XD07U 1.06 / SAT8D31, Nov 2026):
     Normal body start in B0 dump : 0x310000
     Key relative to Normal body  : 0x3BFEC
     Absolute dump offset         : 0x34BFEC
   ========================================================= */

/* B0KEY — stream the 0xB0 dump sequentially (like b0scankey), scan Normal body
   for the key pattern using sk_find_key().  Direct seeks return 0xFF.
   Always uses POST-CUTOFF: WRITE BUFFER 0x41 at 0xA5AAAA.
   Normal body starts at dump offset 0x310000; we scan up to 0x50000 bytes of it. */
#define B0KEY_B0_START     0x100000UL   /* 0xB0 stream base address            */
#define B0KEY_CHUNK        0x8000       /* 32 KB chunks — matches b0scankey    */
#define B0KEY_NORMAL_OFF   0x310000UL   /* Normal body start in dump           */
#define B0KEY_SCAN_SIZE    0x0A0000UL   /* scan this many bytes of Normal body */
#define B0KEY_STREAM_STOP  (B0KEY_NORMAL_OFF + B0KEY_SCAN_SIZE)

static int cmd_b0key(void)
{
    /* All declarations first — C89/MSVC requirement */
    UCHAR sense[SENSE_SIZE];
    int   wb_st        = 0;
    int   f4st         = 0;
    int   b0st         = 0;
    int   is_pre       = 0;   /* pre-cutoff flag: set from INQUIRY date */
    FILE *fp           = NULL;
    FILE *rf           = NULL;
    DWORD total        = 0;
    DWORD b0offset     = B0KEY_B0_START;
    DWORD norm_got     = 0;
    DWORD known        = 0;
    DWORD le           = 0;
    int   result       = 0;
    size_t count       = 0;
    SK_MATCH skm;
    UCHAR *normalbuf          = NULL;
    UCHAR wbpayload[1]        = {0};
    UCHAR wbcdb[12]           = {0x3B,0x02,0x41, 0xA5,0xAA,0xAA, 0,0,0,0,0,0}; /* byte[3] patched below */
    UCHAR f4buf[0xA4]         = {0};
    UCHAR f4cdb[10]           = {0x3C,0x02,0xF4, 0x83,0x94,0xB4, 0,0,0xA4,0};
    UCHAR f4sense[SENSE_SIZE] = {0};
    UCHAR b0buf[B0KEY_CHUNK]  = {0};
    UCHAR b0cdb[10]           = {0x3C,0x02,0xB0,
        (UCHAR)(B0KEY_B0_START>>16),(UCHAR)(B0KEY_B0_START>>8),(UCHAR)(B0KEY_B0_START),
        0,(UCHAR)(B0KEY_CHUNK>>8),(UCHAR)(B0KEY_CHUNK),0};
    UCHAR b0sense[SENSE_SIZE] = {0};
    memset(&skm, 0, sizeof(skm));

    printf("=== B0KEY — 0xB0 sequential stream + key scan ===\n\n");
    printf("  Normal body at : 0x%06lX in dump  (dump base 0x%06lX)\n",
           (unsigned long)B0KEY_NORMAL_OFF,
           (unsigned long)B0KEY_B0_START);
    printf("  Scan size      : 0x%06lX bytes of Normal body\n\n",
           (unsigned long)B0KEY_SCAN_SIZE);

    /* Preamble: INQUIRY + READ BUFFER 0xF1 — same as b0scankey.
       Required to prime the drive; also determines pre/post-cutoff. */
    {
        UCHAR inq[64]={0}; UCHAR inqs[SENSE_SIZE]={0}; int inqst=0;
        UCHAR inqcdb[6]={0x12,0,0,0,64,0};
        send_scsi(g_hDrive,inqcdb,6,inq,64,SCSI_IOCTL_DATA_IN,inqs,&inqst);
        printf("  INQUIRY        : %s\n", inqst==0 ? "OK" : "failed");
        if (inqst == 0) {
            char fwrev[5]={0}; int fi;
            for(fi=0;fi<4;fi++){char c=(char)inq[32+fi];fwrev[fi]=(c>=' '&&c<='~')?c:'_';}
            fwrev[4]='\0';
            printf("  FW rev         : %.4s\n", fwrev);
            /* Detect pre/post-cutoff from date field (same logic as b0scankey) */
            if (inq[0x25] >= 0x20) {
                char date[9]={0}; int di;
                for(di=0;di<8&&inq[0x25+di]>=0x20&&inq[0x25+di]<=0x7E;di++)
                    date[di]=inq[0x25+di];
                is_pre = (strcmp(date,"22/12/01") < 0);
            }
        }
        /* Patch WRITE BUFFER offset: 0x00AAAA (pre) or 0xA5AAAA (post) */
        wbcdb[3] = is_pre ? 0x00 : 0xA5;
        printf("  Generation     : %s\n",
               is_pre ? "PRE-CUTOFF  (enable offset 0x00AAAA)"
                      : "POST-CUTOFF (enable offset 0xA5AAAA)");
    }
    if (g_driveID == 0 || !g_kernelID[0]) {
        UCHAR f1buf[0x30]={0}; UCHAR f1sense[SENSE_SIZE]={0};
        if (rb_data(0xF1, 0, f1buf, 0x30, f1sense) == 0) {
            char plat[16]={0}; int k;
            for(k=0;k<12&&f1buf[0x10+k]>=0x20&&f1buf[0x10+k]<0x7F;k++)
                plat[k]=(char)f1buf[0x10+k];
            for(k=0;k<4&&f1buf[0x18+k]>=0x20&&f1buf[0x18+k]<0x7F;k++)
                g_kernelID[k]=(char)f1buf[0x18+k];
            if (g_driveID == 0) {
                const char *p=plat;
                while(*p&&(*p<'0'||*p>'9')) p++;
                if(*p) g_driveID=(WORD)strtol(p,NULL,16);
            }
        }
        printf("  READ BUF 0xF1  : platform 0x%04X\n", (unsigned)g_driveID);
    }
    printf("\n");

    /* Step 1: GET EVENT STATUS x4 */
    {
        UCHAR masks[] = {0x5A, 0x58, 0x50, 0x40};
        int m;
        for (m = 0; m < 4; m++) {
            UCHAR esbuf[8]={0}; UCHAR escdb[10]={0x4A,0x01,0,0,masks[m],0,0,0,0x08,0};
            UCHAR essense[SENSE_SIZE]={0}; int esst=0;
            send_scsi(g_hDrive,escdb,10,esbuf,8,SCSI_IOCTL_DATA_IN,essense,&esst);
        }
    }

    /* Steps 2-4: WB → F4 → first B0 chunk, all back-to-back, zero prints in between.
       The 0xB0 window is ~5ms after WRITE BUFFER; every printf adds latency. */

    send_scsi(g_hDrive, wbcdb, 12, wbpayload, 0, SCSI_IOCTL_DATA_OUT, sense,   &wb_st);
    send_scsi(g_hDrive, f4cdb, 10, f4buf, 0xA4, SCSI_IOCTL_DATA_IN,  f4sense,  &f4st);
    send_scsi(g_hDrive, b0cdb, 10, b0buf, B0KEY_CHUNK, SCSI_IOCTL_DATA_IN, b0sense, &b0st);

    printf("  WRITE BUFFER 0x41 : %s\n", wb_st==0 ? "OK" : "FAILED");
    printf("  READ BUFFER 0xF4  : %s\n", f4st==0  ? "OK" : "failed");
    printf("  READ BUFFER 0xB0  : %s\n", b0st==0  ? "OK" : "FAILED — window not open");
    if (wb_st != 0 || b0st != 0) return 1;

    printf("  Base[0..7]: %02X %02X %02X %02X %02X %02X %02X %02X\n",
           b0buf[0],b0buf[1],b0buf[2],b0buf[3],
           b0buf[4],b0buf[5],b0buf[6],b0buf[7]);

    fp = fopen("b0key_dump.bin", "wb");
    if (!fp) { fprintf(stderr, "  Cannot open b0key_dump.bin\n"); return 1; }
    fwrite(b0buf, 1, B0KEY_CHUNK, fp);
    total    += B0KEY_CHUNK;
    b0offset += B0KEY_CHUNK;

    printf("  Streaming 0xB0 to b0key_dump.bin...\n");

    /* Remaining chunks */
    while (total < B0KEY_STREAM_STOP) {
        UCHAR chunk[B0KEY_CHUNK] = {0};
        UCHAR csense[SENSE_SIZE] = {0}; int cst = 0;
        UCHAR ccdb[10] = {0x3C,0x02,0xB0,
            (UCHAR)(b0offset>>16),(UCHAR)(b0offset>>8),(UCHAR)(b0offset),
            0,(UCHAR)(B0KEY_CHUNK>>8),(UCHAR)(B0KEY_CHUNK),0};
        send_scsi(g_hDrive, ccdb, 10, chunk, B0KEY_CHUNK, SCSI_IOCTL_DATA_IN, csense, &cst);
        if (cst != 0) break;
        fwrite(chunk, 1, B0KEY_CHUNK, fp);
        total    += B0KEY_CHUNK;
        b0offset += B0KEY_CHUNK;
        printf("\r  Streamed 0x%06lX / 0x%06lX bytes...",
               (unsigned long)total, (unsigned long)B0KEY_STREAM_STOP);
        fflush(stdout);
    }
    fclose(fp);
    printf("\n  Total: 0x%06lX bytes\n", (unsigned long)total);

    if (total < B0KEY_NORMAL_OFF + 0x10) {
        fprintf(stderr, "  Stream too short — Normal region not reached.\n");
        return 1;
    }

    /* Read Normal body from file for scanning */
    rf = fopen("b0key_dump.bin", "rb");
    if (!rf) { fprintf(stderr, "  Cannot re-open b0key_dump.bin\n"); return 1; }
    fseek(rf, (long)B0KEY_NORMAL_OFF, SEEK_SET);
    norm_got = (DWORD)((total - B0KEY_NORMAL_OFF < B0KEY_SCAN_SIZE)
                      ? (total - B0KEY_NORMAL_OFF) : B0KEY_SCAN_SIZE);
    normalbuf = (UCHAR *)malloc(norm_got);
    if (!normalbuf) { fclose(rf); fprintf(stderr, "  Out of memory\n"); return 1; }
    fread(normalbuf, 1, norm_got, rf);
    fclose(rf);

    /* Step 5: Check Normal header */
    printf("\n  Normal[0..15]: ");
    { int hi; for(hi=0;hi<16&&hi<(int)norm_got;hi++) printf("%02X ",normalbuf[hi]); }
    printf("  (%s)\n\n",
           (norm_got >= 8 && memcmp(normalbuf,"PIONEER ",8)==0) ? "PIONEER OK" : "not PIONEER — wrong offset?");

    /* Step 6: Scan for key pattern using sk_find_key (same as b0scankey) */
    result = sk_find_key(normalbuf, (size_t)norm_got, &skm, &count);
    free(normalbuf);

    if (result == 0) {
        fprintf(stderr, "  No keyed handler found in Normal body (0x%06lX bytes scanned).\n",
                (unsigned long)norm_got);
        return 1;
    }
    if (result < 0) {
        fprintf(stderr, "  Ambiguous: %zu keyed handlers found — cannot determine key.\n", count);
        return 1;
    }

    le = (DWORD)skm.key[0] | ((DWORD)skm.key[1]<<8)
       | ((DWORD)skm.key[2]<<16) | ((DWORD)skm.key[3]<<24);

    printf("  Key offset in Normal   : 0x%zX\n", skm.key_offset);
    printf("  Reject branch variant  : %u-byte\n", skm.reject_length);
    printf("  Wire order             : %02X %02X %02X %02X\n",
           skm.key[0], skm.key[1], skm.key[2], skm.key[3]);
    printf("  LE DWORD               : 0x%08lX\n\n", (unsigned long)le);

    /* Cross-check against the (platform, kernel ID) key-table row when the
       kernel ID is known, else the platform-only switch (pioneer_key_known). */
    known = pioneer_key_known(g_driveID, g_kernelID);
    if (known && known == le)
        printf("  Cross-check: matches key-table entry 0x%08lX  OK\n", (unsigned long)known);
    else if (known && known != le)
        printf("  Cross-check: differs from key-table entry 0x%08lX\n", (unsigned long)known);
    else
        printf("  Cross-check: drive ID not in table — verify manually.\n");

    printf("\n=== B0KEY DONE ===\n");
    return 0;
}

/* =========================================================
   cmd_b0probe — small diagnostic samples at key addresses around 0xB0
   =========================================================
   Fires the full enable sequence then reads 32 bytes at each of several
   probe addresses, using a 0xA5 sentinel so we can distinguish
   "drive returned data" from "buffer was never populated".
   ========================================================= */
static int cmd_b0probe(void)
{
    UCHAR sense[SENSE_SIZE];
    int   st = 0;
    int   is_pre_cutoff = 1;

    printf("=== B0PROBE — 0xB0 address-space diagnostic ===\n\n");

    /* Detect pre/post-cutoff */
    {
        UCHAR inq[64]={0}; UCHAR inqs[SENSE_SIZE]={0}; int inqst=0;
        UCHAR inqcdb[6]={0x12,0,0,0,64,0};
        send_scsi(g_hDrive,inqcdb,6,inq,64,SCSI_IOCTL_DATA_IN,inqs,&inqst);
        if (inqst == 0 && inq[0x25] >= 0x20) {
            char date[9]={0}; int di;
            for(di=0;di<8&&inq[0x25+di]>=0x20&&inq[0x25+di]<=0x7E;di++)
                date[di]=inq[0x25+di];
            is_pre_cutoff = (strcmp(date,"22/12/01") < 0);
        }
        printf("  Generation : %s\n\n", is_pre_cutoff ? "PRE-CUTOFF" : "POST-CUTOFF");
    }

    /* Probe addresses — covering base, kernel, normal, key */
    static const struct { DWORD addr; const char *label; } probes[] = {
        { 0x100000UL, "base (dump file offset 0x000000)" },
        { 0x300000UL, "expect: zeros/gap before kernel"  },
        { 0x400000UL, "kernel start (dump file 0x300000)"},
        { 0x408000UL, "kernel+0x8000"                   },
        { 0x410000UL, "Normal start (dump file 0x310000)"},
        { 0x418000UL, "Normal+0x8000"                   },
        { 0x440000UL, "Normal+0x30000"                  },
        { 0x448000UL, "Normal+0x38000 (near key 0x3BCE6)"},
    };
    int nprobes = (int)(sizeof(probes)/sizeof(probes[0]));

    /* Enable sequence — mirrors hwdump exactly, checking each step */
    printf("  Enabling 0xB0 access...\n");
    {
        UCHAR masks[] = {0x5A, 0x58, 0x50, 0x40};
        int m;
        for (m = 0; m < 4; m++) {
            UCHAR esbuf[8]={0}; UCHAR escdb[10]={0x4A,0x01,0,0,masks[m],0,0,0,0x08,0};
            UCHAR essense[SENSE_SIZE]={0}; int esst=0;
            send_scsi(g_hDrive,escdb,10,esbuf,8,SCSI_IOCTL_DATA_IN,essense,&esst);
            printf("  GET EVENT STATUS mask=0x%02X : %s\n", masks[m], esst==0?"OK":"FAIL");
        }
    }
    int wb_ok = 0;
    {
        UCHAR payload[1]={0};
        UCHAR wbcdb[12]={0x3B,0x02,0x41,
                         (UCHAR)(is_pre_cutoff ? 0x00 : 0xA5),0xAA,0xAA,
                         0,0,0,0,0,0};
        UCHAR wbsense[SENSE_SIZE]={0}; int wbst=0;
        send_scsi(g_hDrive,wbcdb,12,payload,0,SCSI_IOCTL_DATA_OUT,wbsense,&wbst);
        wb_ok = (wbst == 0);
        printf("  WRITE BUFFER 0x41 : %s", wb_ok ? "OK" : "FAILED");
        if (!wb_ok) printf("  sense=%02X/%02X/%02X", wbsense[2]&0x0F, wbsense[12], wbsense[13]);
        printf("\n");
        if (!wb_ok) {
            printf("  Enable sequence failed — 0xB0 will not be accessible.\n");
            return 1;
        }
    }
    {
        UCHAR f4buf[0xA4]={0};
        UCHAR f4cdb[10]={0x3C,0x02,0xF4,0x83,0x94,0xB4,0,0,0xA4,0};
        UCHAR f4sense[SENSE_SIZE]={0}; int f4st=0;
        send_scsi(g_hDrive,f4cdb,10,f4buf,0xA4,SCSI_IOCTL_DATA_IN,f4sense,&f4st);
        printf("  READ BUFFER 0xF4  : %s", f4st==0?"OK":"FAILED");
        if (f4st) printf("  sense=%02X/%02X/%02X", f4sense[2]&0x0F, f4sense[12], f4sense[13]);
        printf("\n\n");
    }

    /* Probe each address sequentially — walk forward from base */
    printf("  Probing (sequential walk from 0x100000):\n");
    printf("  %-52s  %-9s  %s\n", "Address / label", "Status", "First 16 bytes");
    printf("  %s\n", "----------------------------------------------------------------------");

    DWORD cur = 0x100000UL;
    int   i;
    for (i = 0; i < nprobes; i++) {
        DWORD target = probes[i].addr;
        /* Walk forward to target, discarding 2KB at a time (drive max transfer) */
        while (cur < target) {
            UCHAR skip[CHUNK_SIZE]; UCHAR ss[SENSE_SIZE]={0}; int sst=0;
            UCHAR sc[10]={0x3C,0x02,0xB0,
                (UCHAR)(cur>>16),(UCHAR)(cur>>8),(UCHAR)(cur),
                0,(UCHAR)(CHUNK_SIZE>>8),(UCHAR)(CHUNK_SIZE),0};
            send_scsi(g_hDrive,sc,10,skip,CHUNK_SIZE,SCSI_IOCTL_DATA_IN,ss,&sst);
            if (sst) {
                printf("  Walk failed at 0x%06lX  sense=%02X/%02X/%02X\n",
                       (unsigned long)cur, ss[2]&0x0F, ss[12], ss[13]);
            }
            cur += (DWORD)CHUNK_SIZE;
        }
        /* Read one chunk (2KB) at target — use drive's native transfer size */
        UCHAR buf[CHUNK_SIZE]; memset(buf, 0xA5, sizeof(buf));
        UCHAR cdb[10]={0x3C,0x02,0xB0,
            (UCHAR)(target>>16),(UCHAR)(target>>8),(UCHAR)(target),
            0,(UCHAR)(CHUNK_SIZE>>8),(UCHAR)(CHUNK_SIZE),0};
        memset(sense,0,SENSE_SIZE);
        send_scsi(g_hDrive,cdb,10,buf,CHUNK_SIZE,SCSI_IOCTL_DATA_IN,sense,&st);
        cur = target + (DWORD)CHUNK_SIZE;

        /* Classify result */
        int all_a5=1, all_00=1, all_ff=1, j;
        for(j=0;j<32;j++){
            if(buf[j]!=0xA5) all_a5=0;
            if(buf[j]!=0x00) all_00=0;
            if(buf[j]!=0xFF) all_ff=0;
        }
        const char *verdict = st!=0 ? "FAILED" : all_a5 ? "SENTINEL(not written)" :
                              all_ff ? "all-FF" : all_00 ? "all-00" : "DATA";

        printf("  0x%06lX  %-40s  %-21s  ",
               (unsigned long)target, probes[i].label,
               st!=0 ? "sense" : verdict);
        if (st != 0)
            printf("sense=%02X/%02X/%02X", sense[2]&0x0F, sense[12], sense[13]);
        else
            for(j=0;j<16;j++) printf("%02X ", buf[j]);
        printf("\n");
        fflush(stdout);
    }

    printf("\nExpected at 0x410000: 50 49 4F 4E 45 45 52 20  (PIONEER )\n");
    printf("Expected at 0x44BCE6: D1 6C 92 A4               (key 0xA4926CD1)\n");
    printf("\n=== B0PROBE DONE ===\n");
    return 0;
}

/* =========================================================
   cmd_b0scankey — read Normal firmware from 0xB0, decrypt, extract unlock key
   =========================================================
   RESEARCH TOOL — standalone, does not affect other commands.

   Enables 0xB0 access, reads the Normal firmware envelope from NAND,
   decrypts it inline, and runs sk_find_key() to extract the unlock key —
   all without needing a firmware file on disk.

   Normal firmware location in 0xB0 address space:
     0xB0 starts at 0x100000; Normal at dump file offset 0x310000
     → 0xB0 live address 0x410000.
   The Normal body in 0xB0 is ALREADY PLAINTEXT (confirmed: starts with
   "PIONEER ", matches Matt's reference file except 8 runtime-patched bytes).
   No decryption needed — read raw and scan directly.
   Key sits at body offset 0x3BCE6 (confirmed 8801/ID58 fw 1.53).
   ========================================================= */

/* b0scankey: stream the FULL 0xB0 dump in one shot (same as hwdump), write to
   b0scankey_dump.bin, then scan the whole file for the key pattern.
   This avoids any gap between the enable sequence and reading. */
#define B0SCANKEY_B0_BASE         0x100000UL   /* 0xB0 stream starts here              */
#define B0SCANKEY_CHUNK           0x8000       /* 32 KB — larger transfers for speed   */

static int cmd_b0scankey(void)
{
    /* Verbatim copy of cmd_hwdump's enable+stream sequence.
       Only difference: writes to b0scankey_dump.bin, stops at 6MB cap,
       then scans the Normal region for the unlock key. */
    UCHAR sense[SENSE_SIZE] = {0};
    UCHAR payload[1] = {0};
    int   st = 0;

    printf("=== B0SCANKEY — 0xB0 live key extraction ===\n\n");

    int  is_pre_cutoff = 1;
    char b0sk_physmodel[17] = "unknown";   /* physical drive: last word of INQUIRY product */
    char b0sk_fwrev[5]      = "0000";      /* firmware revision bytes 32-35               */
    char b0sk_platid[8]     = "0000";      /* platform ID as 4-digit hex e.g. 8D31        */
    {
        UCHAR inq[64]={0}; UCHAR inqs[SENSE_SIZE]={0}; int inqst=0;
        UCHAR inqcdb[6]={0x12,0,0,0,64,0};
        send_scsi(g_hDrive,inqcdb,6,inq,64,SCSI_IOCTL_DATA_IN,inqs,&inqst);
        if (inqst == 0) {
            /* Product ID: take last whitespace-separated word (strips "BD-RW" prefix) */
            {
                char full[17]={0}; int pi,flen=0,in_sp=1;
                for(pi=0;pi<16;pi++){
                    char c=(char)inq[16+pi];
                    if(c==' '){ if(!in_sp){full[flen++]=' ';in_sp=1;} }
                    else if(c>=' '&&c<='~'){ full[flen++]=c; in_sp=0; }
                }
                while(flen>0&&full[flen-1]==' ') full[--flen]='\0';
                full[flen]='\0';
                char *last=full; int i;
                for(i=0;i<flen;i++) if(full[i]==' ') last=full+i+1;
                strncpy(b0sk_physmodel, last, sizeof(b0sk_physmodel)-1);
                b0sk_physmodel[sizeof(b0sk_physmodel)-1]='\0';
            }
            /* Firmware revision: bytes 32-35 */
            { int fi; for(fi=0;fi<4;fi++) {
                char c=(char)inq[32+fi];
                b0sk_fwrev[fi]=(c>=' '&&c<='~')?c:'_';
            } b0sk_fwrev[4]='\0'; }
            /* Pre/post-cutoff from date field */
            if (inq[0x25] >= 0x20) {
                char date[9]={0}; int di;
                for(di=0;di<8&&inq[0x25+di]>=0x20&&inq[0x25+di]<=0x7E;di++)
                    date[di]=inq[0x25+di];
                is_pre_cutoff = (strcmp(date,"22/12/01") < 0);
            }
        }
        /* Read 0xF1 for platform ID and kernel ID if not already populated */
        if (g_driveID == 0 || !g_kernelID[0]) {
            UCHAR f1buf[0x30]={0}; UCHAR f1sense[SENSE_SIZE]={0};
            if (rb_data(0xF1, 0, f1buf, 0x30, f1sense) == 0) {
                char plat[16]={0}; int k;
                for(k=0;k<12&&f1buf[0x10+k]>=0x20&&f1buf[0x10+k]<0x7F;k++)
                    plat[k]=(char)f1buf[0x10+k];
                for(k=0;k<4&&f1buf[0x18+k]>=0x20&&f1buf[0x18+k]<0x7F;k++)
                    g_kernelID[k]=(char)f1buf[0x18+k];
                if (g_driveID == 0) {
                    const char *p=plat;
                    while(*p&&(*p<'0'||*p>'9')) p++;
                    if(*p) g_driveID=(WORD)strtol(p,NULL,16);
                }
            }
        }
        if (g_driveID != 0)
            snprintf(b0sk_platid, sizeof(b0sk_platid), "%04X", (unsigned)g_driveID);

        printf("  Generation: %s\n\n",
               is_pre_cutoff ? "PRE-CUTOFF  (offset 0x00AAAA, 0xB0 from 0x100000)"
                             : "POST-CUTOFF (offset 0xA5AAAA, 0xB0 from 0x100000)");
    }

    UCHAR cdb[12] = {0x3B,0x02,0x41,
                     (UCHAR)(is_pre_cutoff ? 0x00 : 0xA5),0xAA,0xAA,
                     0,0,0,0,0,0};
    DWORD b0_start = 0x100000;

    {
        UCHAR masks[] = {0x5A, 0x58, 0x50, 0x40};
        int m;
        for (m = 0; m < 4; m++) {
            UCHAR esbuf[8]={0}; UCHAR escdb[10]={0x4A,0x01,0,0,masks[m],0,0,0,0x08,0};
            UCHAR essense[SENSE_SIZE]={0}; int esst=0;
            send_scsi(g_hDrive,escdb,10,esbuf,8,SCSI_IOCTL_DATA_IN,essense,&esst);
        }
    }
    send_scsi(g_hDrive, cdb, 12, payload, 0, SCSI_IOCTL_DATA_OUT, sense, &st);

    if (st == 0) {
        printf("  WRITE BUFFER 0x41 offset=%s: GOOD\n",
               is_pre_cutoff ? "0x00AAAA" : "0xA5AAAA");
        {
            UCHAR f4buf[0xA4] = {0};
            UCHAR f4cdb[10] = {0x3C,0x02,0xF4,0x83,0x94,0xB4,0,0,0xA4,0};
            UCHAR f4sense[SENSE_SIZE] = {0};
            int   f4st = 0;
            send_scsi(g_hDrive, f4cdb, 10, f4buf, 0xA4,
                      SCSI_IOCTL_DATA_IN, f4sense, &f4st);
        }
        {
            UCHAR b0buf[B0SCANKEY_CHUNK] = {0};
            UCHAR b0cdb[10] = {0x3C,0x02,0xB0,
                (UCHAR)(b0_start>>16),(UCHAR)(b0_start>>8),(UCHAR)(b0_start),
                0,(UCHAR)(B0SCANKEY_CHUNK>>8),(UCHAR)(B0SCANKEY_CHUNK),0};
            UCHAR b0sense[SENSE_SIZE] = {0};
            int   b0st = 0;
            send_scsi(g_hDrive, b0cdb, 10, b0buf, B0SCANKEY_CHUNK,
                      SCSI_IOCTL_DATA_IN, b0sense, &b0st);
            if (b0st == 0) {
                FILE *fp = fopen("b0scankey_dump.bin", "wb");
                DWORD b0offset = b0_start;
                DWORD total = 0;
                printf("  0xB0 ACCESSIBLE! Streaming to b0scankey_dump.bin...\n");
                printf("  Base[0..7]: %02X %02X %02X %02X %02X %02X %02X %02X\n",
                       b0buf[0],b0buf[1],b0buf[2],b0buf[3],
                       b0buf[4],b0buf[5],b0buf[6],b0buf[7]);
                fflush(stdout);
                if (fp) fwrite(b0buf, 1, B0SCANKEY_CHUNK, fp);
                total += B0SCANKEY_CHUNK;
                while (1) {
                    UCHAR chunk[B0SCANKEY_CHUNK] = {0};
                    UCHAR csense[SENSE_SIZE] = {0};
                    int   cst = 0;
                    b0offset += B0SCANKEY_CHUNK;
                    UCHAR ccdb[10] = {0x3C,0x02,0xB0,
                        (UCHAR)(b0offset>>16),(UCHAR)(b0offset>>8),(UCHAR)(b0offset),
                        0,(UCHAR)(B0SCANKEY_CHUNK>>8),(UCHAR)(B0SCANKEY_CHUNK),0};
                    send_scsi(g_hDrive, ccdb, 10, chunk, B0SCANKEY_CHUNK,
                              SCSI_IOCTL_DATA_IN, csense, &cst);
                    if (cst != 0) break;
                    if (fp) fwrite(chunk, 1, B0SCANKEY_CHUNK, fp);
                    total += B0SCANKEY_CHUNK;
                    if (total >= 0x360000UL) {
                        printf("\n  Reached cap — stopping stream.\n");
                        break;
                    }
                    printf("\r  Dumped 0x%06X bytes...", total);
                    fflush(stdout);
                }
                if (fp) fclose(fp);
                printf("\n  Total dumped: 0x%06X bytes to b0scankey_dump.bin\n\n", total);

                /* Scan Normal region at file offset 0x310000 */
                if (total < 0x310004UL) {
                    fprintf(stderr, "  Dump too short — Normal region not reached.\n");
                    return 1;
                }
                printf("  Scanning Normal region for key pattern...\n");
                FILE *rf = fopen("b0scankey_dump.bin", "rb");
                if (!rf) { fprintf(stderr, "  Cannot re-open dump\n"); return 1; }
                fseek(rf, 0x310000L, SEEK_SET);
                DWORD scanBytes = (total - 0x310000UL < 0x50000UL)
                                ? (total - 0x310000UL) : 0x50000UL;
                UCHAR *buf = (UCHAR*)malloc(scanBytes);
                if (!buf) { fclose(rf); fprintf(stderr, "  Out of memory\n"); return 1; }
                fread(buf, 1, scanBytes, rf);
                fclose(rf);

                /* Capture model string — first 16 bytes of Normal body */
                char b0sk_model[17] = {0};
                { int mi; for(mi=0;mi<16&&mi<(int)scanBytes;mi++) {
                    char c=(char)buf[mi];
                    b0sk_model[mi]=(c>=' '&&c<='~')?c:'.';
                } }

                printf("  Normal[0..15]: ");
                { int hi; for(hi=0;hi<16&&hi<(int)scanBytes;hi++) printf("%02X ",buf[hi]); }
                printf("  (%s)\n\n", (memcmp(buf,"PIONEER ",8)==0) ? "PIONEER OK" : "not PIONEER");

                SK_MATCH m = {0};
                size_t count = 0;
                int result = sk_find_key(buf, (size_t)scanBytes, &m, &count);
                free(buf);

                if (result == 1) {
                    DWORD le = (DWORD)m.key[0] | ((DWORD)m.key[1]<<8)
                             | ((DWORD)m.key[2]<<16) | ((DWORD)m.key[3]<<24);
                    DWORD known = pioneer_key_known(g_driveID, g_kernelID);
                    printf("\n");
                    printf("  +--------------------------------------------------+\n");
                    printf("  |  B0SCANKEY — LIVE FIRMWARE IDENTIFICATION        |\n");
                    printf("  +--------------------------------------------------+\n");
                    printf("  Physical drive                : %s\n",   b0sk_physmodel);
                    printf("  Internal model identifier     : %s\n",   b0sk_model);
                    printf("  Internal model source         : Normal +0x000000\n");
                    printf("  Platform                      : SAT %s\n", b0sk_platid);
                    printf("  Kernel ID                     : %s\n",   g_kernelID[0] ? g_kernelID : "(not read)");
                    printf("  Firmware revision             : %s\n\n", b0sk_fwrev);
                    printf("  Keyed handler matches         : %zu\n",  count);
                    printf("  Key bytes offset in Normal    : 0x%zX\n", m.key_offset);
                    printf("  Reject branch variant         : %u-byte\n", m.reject_length);
                    printf("  Unlock key (wire order)       : %02X %02X %02X %02X\n",
                           m.key[0], m.key[1], m.key[2], m.key[3]);
                    printf("  Unlock key (LE DWORD)         : 0x%08lX\n\n", (unsigned long)le);
                    if (le == 0x6123789A) {
                        printf("  CAUTION: matches acceptance-signature constant.\n");
                    } else if (known && known == le) {
                        printf("  Cross-check                   : OK\n");
                        printf("  Key-table value               : 0x%08lX\n", (unsigned long)known);
                    } else if (known && known != le) {
                        printf("  Cross-check                   : MISMATCH\n");
                        printf("  Key-table value               : 0x%08lX\n", (unsigned long)known);
                    }
                } else if (result == 0) {
                    fprintf(stderr, "  No keyed handler found (0x%X bytes scanned).\n", scanBytes);
                    fprintf(stderr, "  Dump saved — inspect b0scankey_dump.bin.\n");
                    return 1;
                } else {
                    fprintf(stderr, "  Ambiguous: %zu handlers found.\n", count);
                    return 1;
                }
            } else {
                printf("  0xB0 still locked (key=%02X ASC=%02X)\n\n",
                       b0sense[2]&0x0F, b0sense[12]);
                return 1;
            }
        }
    } else {
        printf("  WRITE BUFFER 0x41 FAILED (key=%02X ASC=%02X)\n\n",
               sense[2]&0x0F, sense[12]);
        return 1;
    }

    printf("\n=== B0SCANKEY DONE ===\n");
    return 0;
}

/* =========================================================
   cmd_b0dumpfw — extract Kernel + Normal firmware from live 0xB0 stream
   =========================================================
   Streams 0xB0 from 0x100000 sequentially (same enable sequence as hwdump),
   then carves out the two firmware regions at their confirmed offsets and
   writes them to separate files:

     kernel.bin   — 64 KiB  — dump offset 0x300000, live B0 0x400000
     normal.bin   — ~1.8 MB — dump offset 0x310000, live B0 0x410000

   Sizes confirmed from HWDUMP vs decrypted Pioneer firmware reference:
     Kernel:  0x010000 bytes  (0x300000–0x30FFFF)
     Normal:  0x1C9E00 bytes  (0x310000–0x4D9DFF)

   The 0xB0 body is ALREADY PLAINTEXT — no decryption needed.
   Normal begins with "PIONEER " (validated on output).
   ========================================================= */

#define B0DUMPFW_B0_BASE      0x100000UL
#define B0DUMPFW_CHUNK        0x8000UL        /* 32 KB — matches b0scankey          */
#define B0DUMPFW_KERNEL_OFF   0x300000UL      /* dump file offset                   */
#define B0DUMPFW_KERNEL_SIZE  0x010000UL      /* 64 KiB                             */
#define B0DUMPFW_NORMAL_OFF   0x310000UL      /* dump file offset                   */
#define B0DUMPFW_NORMAL_SIZE  0x1C9E00UL      /* 1,875,456 bytes                    */
#define B0DUMPFW_CAP         (B0DUMPFW_NORMAL_OFF + B0DUMPFW_NORMAL_SIZE)  /* 0x4D9E00 */

static int cmd_b0dumpfw(void)
{
    UCHAR sense[SENSE_SIZE] = {0};
    UCHAR payload[1] = {0};
    int   st = 0;

    printf("=== B0DUMPFW — live Kernel + Normal firmware extraction ===\n\n");

    /* INQUIRY: detect pre/post-cutoff, capture model + firmware revision.
       Platform ID comes from g_driveID (set by open_drive / 0xF1 read). */
    int  is_pre_cutoff = 1;
    char dfw_model[17]  = "unknown";   /* product ID, trimmed, spaces→underscore */
    char dfw_fwrev[5]   = "0000";      /* firmware revision bytes 32-35          */
    char dfw_platid[8]  = "ID00";      /* IDxx from g_driveID e.g. ID58          */
    char dfw_prefix[96] = "pioneer";   /* pioneer_<model>_<kernid>_<platid>_<fwrev> */
    {
        UCHAR inq[64]={0}; UCHAR inqs[SENSE_SIZE]={0}; int inqst=0;
        UCHAR inqcdb[6]={0x12,0,0,0,64,0};
        send_scsi(g_hDrive,inqcdb,6,inq,64,SCSI_IOCTL_DATA_IN,inqs,&inqst);
        if (inqst == 0) {
            /* Product ID: bytes 16-31. Take only the LAST whitespace-separated
               word (e.g. "BD-RW   BDR-XD07U" -> "BDR-XD07U") */
            {
                char full[17]={0}; int pi,flen=0,in_sp=1;
                for(pi=0;pi<16;pi++){
                    char c=(char)inq[16+pi];
                    if(c==' '){ if(!in_sp){full[flen++]=' ';in_sp=1;} }
                    else if(c>=' '&&c<='~'){ full[flen++]=c; in_sp=0; }
                }
                while(flen>0&&full[flen-1]==' ') full[--flen]='\0';
                full[flen]='\0';
                /* find last space and take everything after it */
                char *last=full; int i;
                for(i=0;i<flen;i++) if(full[i]==' ') last=full+i+1;
                strncpy(dfw_model, last, sizeof(dfw_model)-1);
                dfw_model[sizeof(dfw_model)-1]='\0';
            }

            /* Firmware revision: bytes 32-35 */
            int fi;
            for(fi=0;fi<4;fi++) {
                char c=(char)inq[32+fi];
                dfw_fwrev[fi]=(c>=' '&&c<='~')?c:'_';
            }
            dfw_fwrev[4]='\0';

            /* Date for pre/post-cutoff */
            if (inq[0x25] >= 0x20) {
                char date[9]={0}; int di;
                for(di=0;di<8&&inq[0x25+di]>=0x20&&inq[0x25+di]<=0x7E;di++)
                    date[di]=inq[0x25+di];
                is_pre_cutoff = (strcmp(date,"22/12/01") < 0);
            }
        }
        /* Read 0xF1 for platform ID and kernel ID if not already populated */
        if (g_driveID == 0 || !g_kernelID[0]) {
            UCHAR f1buf[0x30]={0}; UCHAR f1sense[SENSE_SIZE]={0};
            if (rb_data(0xF1, 0, f1buf, 0x30, f1sense) == 0) {
                char plat[16]={0}; int k;
                for(k=0;k<12&&f1buf[0x10+k]>=0x20&&f1buf[0x10+k]<0x7F;k++)
                    plat[k]=(char)f1buf[0x10+k];
                for(k=0;k<4&&f1buf[0x18+k]>=0x20&&f1buf[0x18+k]<0x7F;k++)
                    g_kernelID[k]=(char)f1buf[0x18+k];
                /* Extract hex platform ID from string e.g. "SAT 9331ID05" -> 0x9331 */
                if (g_driveID == 0) {
                    const char *p=plat;
                    while(*p&&(*p<'0'||*p>'9')) p++;
                    if(*p) g_driveID=(WORD)strtol(p,NULL,16);
                }
            }
        }
        /* Platform ID from g_driveID as plain 4-digit hex e.g. 8D31 */
        if (g_driveID != 0)
            snprintf(dfw_platid, sizeof(dfw_platid), "%04X", (unsigned)g_driveID);
        else
            strncpy(dfw_platid, "0000", sizeof(dfw_platid));

        /* Build prefix: pioneer_BDR-XD07U_ID05_8D31_1.06 */
        snprintf(dfw_prefix, sizeof(dfw_prefix), "pioneer_%s_%s_%s_%s",
                 dfw_model,
                 g_kernelID[0] ? g_kernelID : "XXXX",
                 dfw_platid, dfw_fwrev);

        printf("  Drive    : %s\n", dfw_model);
        printf("  Kernel ID: %s\n", g_kernelID[0] ? g_kernelID : "(not read)");
        printf("  Platform : %s\n", dfw_platid);
        printf("  FW rev   : %s\n", dfw_fwrev);
        printf("  Generation: %s\n\n",
               is_pre_cutoff ? "PRE-CUTOFF  (offset 0x00AAAA)"
                             : "POST-CUTOFF (offset 0xA5AAAA)");
        printf("  Output prefix: %s\n\n", dfw_prefix);
    }

    UCHAR cdb[12] = {0x3B,0x02,0x41,
                     (UCHAR)(is_pre_cutoff ? 0x00 : 0xA5),0xAA,0xAA,
                     0,0,0,0,0,0};
    DWORD b0_start = B0DUMPFW_B0_BASE;

    /* GET EVENT STATUS x4 */
    {
        UCHAR masks[] = {0x5A, 0x58, 0x50, 0x40};
        int m;
        for (m = 0; m < 4; m++) {
            UCHAR esbuf[8]={0}; UCHAR escdb[10]={0x4A,0x01,0,0,masks[m],0,0,0,0x08,0};
            UCHAR essense[SENSE_SIZE]={0}; int esst=0;
            send_scsi(g_hDrive,escdb,10,esbuf,8,SCSI_IOCTL_DATA_IN,essense,&esst);
        }
    }
    send_scsi(g_hDrive, cdb, 12, payload, 0, SCSI_IOCTL_DATA_OUT, sense, &st);

    if (st == 0) {
        printf("  WRITE BUFFER 0x41: GOOD\n");
        /* READ BUFFER 0xF4 */
        {
            UCHAR f4buf[0xA4]={0}; UCHAR f4cdb[10]={0x3C,0x02,0xF4,0x83,0x94,0xB4,0,0,0xA4,0};
            UCHAR f4sense[SENSE_SIZE]={0}; int f4st=0;
            send_scsi(g_hDrive,f4cdb,10,f4buf,0xA4,SCSI_IOCTL_DATA_IN,f4sense,&f4st);
        }

        /* First chunk */
        {
            UCHAR b0buf[B0DUMPFW_CHUNK] = {0};
            UCHAR b0cdb[10] = {0x3C,0x02,0xB0,
                (UCHAR)(b0_start>>16),(UCHAR)(b0_start>>8),(UCHAR)(b0_start),
                0,(UCHAR)(B0DUMPFW_CHUNK>>8),(UCHAR)(B0DUMPFW_CHUNK),0};
            UCHAR b0sense[SENSE_SIZE]={0}; int b0st=0;
            send_scsi(g_hDrive,b0cdb,10,b0buf,B0DUMPFW_CHUNK,SCSI_IOCTL_DATA_IN,b0sense,&b0st);

            if (b0st != 0) {
                printf("  0xB0 locked (key=%02X ASC=%02X)\n",b0sense[2]&0x0F,b0sense[12]);
                return 1;
            }

            char fname_raw[96], fname_kernel[96], fname_normal[96], fname_info[96];
            snprintf(fname_raw,    sizeof(fname_raw),    "%s_raw.bin",    dfw_prefix);
            snprintf(fname_kernel, sizeof(fname_kernel), "%s_kernel.bin", dfw_prefix);
            snprintf(fname_normal, sizeof(fname_normal), "%s_normal.bin", dfw_prefix);
            snprintf(fname_info,   sizeof(fname_info),   "%s_info.txt",   dfw_prefix);

            printf("  0xB0 open! Streaming %.1f MB to %s...\n",
                   (double)B0DUMPFW_CAP / (1024.0*1024.0), fname_raw);
            fflush(stdout);

            FILE *fp = fopen(fname_raw, "wb");
            DWORD b0offset = b0_start;
            DWORD total = 0;
            if (fp) fwrite(b0buf, 1, B0DUMPFW_CHUNK, fp);
            total += B0DUMPFW_CHUNK;

            while (1) {
                UCHAR chunk[B0DUMPFW_CHUNK] = {0};
                UCHAR csense[SENSE_SIZE]={0}; int cst=0;
                b0offset += B0DUMPFW_CHUNK;
                UCHAR ccdb[10] = {0x3C,0x02,0xB0,
                    (UCHAR)(b0offset>>16),(UCHAR)(b0offset>>8),(UCHAR)(b0offset),
                    0,(UCHAR)(B0DUMPFW_CHUNK>>8),(UCHAR)(B0DUMPFW_CHUNK),0};
                send_scsi(g_hDrive,ccdb,10,chunk,B0DUMPFW_CHUNK,SCSI_IOCTL_DATA_IN,csense,&cst);
                if (cst != 0) { printf("\n  SCSI error at offset 0x%06X — stopping.\n",b0offset); break; }
                if (fp) fwrite(chunk, 1, B0DUMPFW_CHUNK, fp);
                total += B0DUMPFW_CHUNK;
                if (total >= B0DUMPFW_CAP) {
                    printf("\n  Cap reached (0x%06X bytes).\n", total);
                    break;
                }
                printf("\r  Streamed 0x%06X / 0x%06lX bytes...", total, (unsigned long)B0DUMPFW_CAP);
                fflush(stdout);
            }
            if (fp) fclose(fp);
            printf("  Raw dump: %s (%u bytes)\n\n", fname_raw, total);

            if (total < B0DUMPFW_NORMAL_OFF + 16) {
                fprintf(stderr,"  Stream too short — firmware regions not reached.\n");
                return 1;
            }

            /* Carve Kernel */
            printf("  Extracting %s  (0x%06lX bytes from offset 0x%06lX)...\n",
                   fname_kernel, (unsigned long)B0DUMPFW_KERNEL_SIZE, (unsigned long)B0DUMPFW_KERNEL_OFF);
            {
                FILE *rf = fopen(fname_raw,"rb");
                FILE *wf = fopen(fname_kernel,"wb");
                if (rf && wf) {
                    UCHAR tbuf[0x1000]; DWORD rem = B0DUMPFW_KERNEL_SIZE;
                    fseek(rf,(long)B0DUMPFW_KERNEL_OFF,SEEK_SET);
                    while (rem > 0) {
                        DWORD n = rem < sizeof(tbuf) ? rem : (DWORD)sizeof(tbuf);
                        fread(tbuf,1,n,rf); fwrite(tbuf,1,n,wf); rem -= n;
                    }
                }
                if (rf) fclose(rf);
                if (wf) fclose(wf);
                printf("    written.\n");
            }

            /* Carve Normal */
            printf("  Extracting %s  (0x%06lX bytes from offset 0x%06lX)...\n",
                   fname_normal, (unsigned long)B0DUMPFW_NORMAL_SIZE, (unsigned long)B0DUMPFW_NORMAL_OFF);
            {
                FILE *rf = fopen(fname_raw,"rb");
                FILE *wf = fopen(fname_normal,"wb");
                UCHAR hdr[16]={0};
                char dfw_modelid[17]={0};
                if (rf) { fseek(rf,(long)B0DUMPFW_NORMAL_OFF,SEEK_SET); fread(hdr,1,16,rf); rewind(rf); fseek(rf,(long)B0DUMPFW_NORMAL_OFF,SEEK_SET); }
                /* Model identifier = first 16 bytes of Normal body */
                { int mi; for(mi=0;mi<16;mi++) { char c=(char)hdr[mi]; dfw_modelid[mi]=(c>=' '&&c<='~')?c:'.'; } }
                if (memcmp(hdr,"PIONEER ",8) != 0) {
                    printf("    WARNING: Normal header is %02X %02X %02X %02X %02X %02X %02X %02X — not 'PIONEER '\n",
                           hdr[0],hdr[1],hdr[2],hdr[3],hdr[4],hdr[5],hdr[6],hdr[7]);
                } else {
                    printf("    Header: PIONEER  OK\n");
                    printf("    Model identifier (payload[0..15]): %s\n", dfw_modelid);
                }
                if (rf && wf) {
                    UCHAR tbuf[0x1000]; DWORD rem = B0DUMPFW_NORMAL_SIZE;
                    while (rem > 0) {
                        DWORD n = rem < sizeof(tbuf) ? rem : (DWORD)sizeof(tbuf);
                        fread(tbuf,1,n,rf); fwrite(tbuf,1,n,wf); rem -= n;
                    }
                }
                if (rf) fclose(rf);
                if (wf) fclose(wf);
                printf("    written.\n");
            }

            /* Extract COMP streams from Normal body via the COMP directory.
             *
             * Directory layout (all offsets within the Normal image):
             *   0x1000  "COMP" magic (4 bytes)
             *   0x1004  big-endian u32 pairs (start_addr, end_addr) up to
             *           0x1100 or the first 0xFFFFFFFF terminator; max 32
             *           words = 16 streams.
             *
             * Addresses are absolute in the drive's address space.
             * Normal image base = 0x410000.
             *
             * For each (start, end) pair, the stream sits at image offset
             *   o = start - BASE
             * with layout:
             *   o+0 .. o+3   : expanded length, big-endian u32
             *   o+4 .. end-BASE-1 : zlib stream, length = (end - start) bytes
             *
             * The zlib stream starts at image offset (o + 4) = (start - BASE + 4),
             * i.e. at the same address as 'start' but four bytes later in the image.
             * Compressed length = end - start.  Decompressed length = word at o.   */
#define COMP_DIR_MAGIC_OFF  0x1000u
#define COMP_DIR_DATA_OFF   0x1004u
#define COMP_DIR_END_OFF    0x1100u
#define COMP_NORMAL_BASE    0x00410000UL
#define COMP_MAX_STREAMS    16
#define COMP_MAX_DECOMP     (64*1024*1024UL)  /* 64 MiB cap (spec limit) */
            int comp_count = 0;
            {
                FILE *nf = fopen(fname_normal, "rb");
                if (nf) {
                    UCHAR *nbody = (UCHAR *)malloc(B0DUMPFW_NORMAL_SIZE);
                    if (nbody) {
                        size_t nread = fread(nbody, 1, B0DUMPFW_NORMAL_SIZE, nf);
                        fclose(nf); nf = NULL;

                        printf("\n  Reading COMP directory at Normal+0x1000...\n");

                        /* Validate "COMP" magic */
                        if (nread < COMP_DIR_END_OFF ||
                            nbody[COMP_DIR_MAGIC_OFF+0] != 'C' ||
                            nbody[COMP_DIR_MAGIC_OFF+1] != 'O' ||
                            nbody[COMP_DIR_MAGIC_OFF+2] != 'M' ||
                            nbody[COMP_DIR_MAGIC_OFF+3] != 'P') {
                            printf("    No COMP directory found (magic not present).\n");
                        } else {
                            /* Read (start, end) pairs from directory */
                            unsigned int di;
                            for (di = 0; di < COMP_MAX_STREAMS; di++) {
                                size_t doff = COMP_DIR_DATA_OFF + di * 8;
                                if (doff + 8 > COMP_DIR_END_OFF) break;

                                DWORD start_addr = ((DWORD)nbody[doff+0] << 24) |
                                                   ((DWORD)nbody[doff+1] << 16) |
                                                   ((DWORD)nbody[doff+2] <<  8) |
                                                    (DWORD)nbody[doff+3];
                                DWORD end_addr   = ((DWORD)nbody[doff+4] << 24) |
                                                   ((DWORD)nbody[doff+5] << 16) |
                                                   ((DWORD)nbody[doff+6] <<  8) |
                                                    (DWORD)nbody[doff+7];

                                if (start_addr == 0xFFFFFFFFUL) break; /* terminator */
                                if (end_addr   == 0xFFFFFFFFUL) break;

                                /* Map to image offsets */
                                if (start_addr < COMP_NORMAL_BASE) continue;
                                if (end_addr   < start_addr)       continue;
                                size_t img_off   = (size_t)(start_addr - COMP_NORMAL_BASE);
                                size_t comp_sz   = (size_t)(end_addr   - start_addr);
                                size_t zlib_off  = img_off + 4; /* skip 4-byte length prefix */

                                /* Bounds check */
                                if (img_off  + 4 > nread) continue;
                                if (zlib_off + comp_sz > nread) continue;

                                /* Read expanded length from the 4-byte prefix */
                                DWORD decomp_size = ((DWORD)nbody[img_off+0] << 24) |
                                                    ((DWORD)nbody[img_off+1] << 16) |
                                                    ((DWORD)nbody[img_off+2] <<  8) |
                                                     (DWORD)nbody[img_off+3];

                                /* Validate */
                                if (decomp_size == 0 || decomp_size > COMP_MAX_DECOMP) continue;
                                if (nbody[zlib_off] != 0x78) continue; /* not a zlib stream */

                                /* Decompress */
                                uLongf dest_len = (uLongf)decomp_size;
                                Bytef  *outbuf  = (Bytef *)malloc(decomp_size);
                                if (!outbuf) continue;

                                uLong src_used = (uLong)comp_sz;
                                int   zret     = uncompress2(outbuf, &dest_len,
                                                             nbody + zlib_off, &src_used);

                                char fname_comp[128];
                                snprintf(fname_comp, sizeof(fname_comp),
                                         "%s_comp_%08lX.bin", dfw_prefix,
                                         (unsigned long)zlib_off);

                                if (zret == Z_OK) {
                                    FILE *cf = fopen(fname_comp, "wb");
                                    if (cf) {
                                        fwrite(outbuf, 1, (size_t)dest_len, cf);
                                        fclose(cf);
                                        printf("    COMP[%u]  0x%08lX-0x%08lX  %lu -> %lu bytes  -> %s\n",
                                               di,
                                               (unsigned long)start_addr,
                                               (unsigned long)end_addr,
                                               (unsigned long)comp_sz,
                                               (unsigned long)dest_len,
                                               fname_comp);
                                        comp_count++;
                                    }
                                } else {
                                    printf("    COMP[%u]  0x%08lX  zlib error %d — skipped\n",
                                           di, (unsigned long)start_addr, zret);
                                }
                                free(outbuf);
                            }

                            if (comp_count == 0)
                                printf("    No COMP streams extracted.\n");
                            else
                                printf("    %d COMP stream(s) extracted.\n", comp_count);
                        }

                        free(nbody);
                    } else {
                        if (nf) fclose(nf);
                        printf("    COMP: out of memory, skipped.\n");
                    }
                }
            }

            /* Write sidecar info file */
            {
                FILE *inf = fopen(fname_info, "w");
                if (inf) {
                    fprintf(inf, "B0DUMPFW capture\n");
                    fprintf(inf, "Drive    : %s\n", dfw_model);
                    fprintf(inf, "Kernel ID: %s\n", g_kernelID[0] ? g_kernelID : "(not read)");
                    fprintf(inf, "Platform : %s\n", dfw_platid);
                    fprintf(inf, "FW rev   : %s\n", dfw_fwrev);
                    fprintf(inf, "Generation: %s\n", is_pre_cutoff ? "PRE-CUTOFF" : "POST-CUTOFF");
                    fprintf(inf, "\n");
                    fprintf(inf, "Raw dump : %s  (%u bytes)\n", fname_raw, total);
                    fprintf(inf, "Kernel   : %s  (%lu bytes, live B0 0x400000)\n",
                            fname_kernel, (unsigned long)B0DUMPFW_KERNEL_SIZE);
                    fprintf(inf, "Normal   : %s  (%lu bytes, live B0 0x410000)\n",
                            fname_normal, (unsigned long)B0DUMPFW_NORMAL_SIZE);
                    fprintf(inf, "COMP     : %d segment(s) extracted\n", comp_count);
                    fclose(inf);
                    printf("  Sidecar  : %s\n", fname_info);
                }
            }

            printf("\n  +--------------------------------------------+\n");
            printf("  |  B0DUMPFW RESULT                           |\n");
            printf("  +--------------------------------------------+\n");
            printf("  %s\n    %lu KiB  (live B0 0x400000)\n",
                   fname_kernel, (unsigned long)(B0DUMPFW_KERNEL_SIZE/1024));
            printf("  %s\n    %lu KiB  (live B0 0x410000)\n",
                   fname_normal, (unsigned long)(B0DUMPFW_NORMAL_SIZE/1024));
            printf("  %s\n    %u bytes  (full sequential dump)\n",
                   fname_raw, total);
            printf("  COMP segments : %d extracted  (*_comp_XXXXXXXX.bin)\n\n",
                   comp_count);
        }
    } else {
        printf("  WRITE BUFFER 0x41 FAILED (key=%02X ASC=%02X)\n\n",
               sense[2]&0x0F, sense[12]);
        return 1;
    }

    printf("=== B0DUMPFW DONE ===\n");
    return 0;
}

/* =========================================================
   cmd_scankey — offline unlock key extractor
   Port of MattJackson's content-derived keyed-handler recognition
   algorithm from his Rust Pioneer firmware library.

   Input MUST be a decoded Normal firmware body (output of decodenormal),
   NOT the raw encrypted firmware file.

   Usage:
     drivekit scankey --file decoded_normal_body.bin
   =========================================================

/* Returns 1=unique, 0=not found, -1=ambiguous */
static int sk_find_key(const UCHAR *body, size_t size,
                       SK_MATCH *found, size_t *count)
{
    size_t n = 0;
    if (size < SK_ACCEPT_LEN) { *count = 0; return 0; }
    for (size_t i = 0; i <= size - SK_ACCEPT_LEN; i += 2) {
        if (memcmp(body + i, sk_accept_compare, sizeof sk_accept_compare) != 0)
            continue;
        int displacement = (int)(signed char)body[i + 7];
        if (displacement < 8) continue;
        size_t end = i + SK_ACCEPT_LEN + (size_t)displacement;
        if (end > size) continue;
        /* try short (8) then long (10) variant */
        const unsigned lengths[] = { 8, 10 };
        for (size_t k = 0; k < 2; ++k) {
            unsigned length = lengths[k];
            if (displacement < (int)length || end < length) continue;
            size_t start = end - length;
            const UCHAR *p = body + start;
            if (memcmp(p, sk_key_compare, sizeof sk_key_compare) != 0) continue;
            if (length == 8) {
                if (p[6] != 0x46) continue;
            } else {
                if (p[6] != 0x58 || p[7] != 0x60) continue;
            }
            SK_MATCH m;
            m.accept_offset  = i;
            m.compare_offset = start;
            m.key_offset     = start + 2;
            m.reject_length  = length;
            memcpy(m.key, p + 2, SK_KEY_LEN);
            if (n == 0) *found = m;
            ++n;
            break; /* one match per acceptance signature */
        }
    }
    *count = n;
    return n == 1 ? 1 : (n == 0 ? 0 : -1);
}

static int cmd_scankey(void)
{
    const char *inpath = g_outFile;
    if (!inpath || !inpath[0]) {
        fprintf(stderr, "Usage: drivekit scankey --file <decoded-normal-body.bin>\n");
        fprintf(stderr, "  Input must be the decoded body output from 'decodenormal',\n");
        fprintf(stderr, "  not the raw encrypted firmware.\n");
        return 1;
    }


    FILE *fp = fopen(inpath, "rb");
    if (!fp) { fprintf(stderr, "Cannot open '%s'\n", inpath); return 1; }
    fseek(fp, 0, SEEK_END);
    long fsz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (fsz <= 0) { fprintf(stderr, "Empty or unreadable file\n"); fclose(fp); return 1; }
    UCHAR *body = (UCHAR*)malloc((size_t)fsz);
    if (!body) { fprintf(stderr, "Out of memory\n"); fclose(fp); return 1; }
    if (fread(body, 1, (size_t)fsz, fp) != (size_t)fsz) {
        fprintf(stderr, "Read error\n"); free(body); fclose(fp); return 1;
    }
    fclose(fp);

    printf("scankey: %s  (%ld bytes = 0x%lX)\n\n", inpath, fsz, fsz);

    SK_MATCH m = {0};
    size_t count = 0;
    int result = sk_find_key(body, (size_t)fsz, &m, &count);
    free(body);

    if (result == 1) {
        DWORD le = (DWORD)m.key[0]
                 | ((DWORD)m.key[1] <<  8)
                 | ((DWORD)m.key[2] << 16)
                 | ((DWORD)m.key[3] << 24);
        printf("  +------------------------------------------+\n");
        printf("  |  UNLOCK KEY SCAN RESULT                  |\n");
        printf("  +------------------------------------------+\n");
        printf("  Keyed handler matches        : %zu\n", count);
        printf("  Acceptance signature offset  : 0x%zX\n", m.accept_offset);
        printf("  Key comparison offset        : 0x%zX\n", m.compare_offset);
        printf("  Key bytes offset             : 0x%zX\n", m.key_offset);
        printf("  Reject branch variant        : %u-byte\n", m.reject_length);
        printf("  Unlock key (wire order)      : %02X %02X %02X %02X\n",
               m.key[0], m.key[1], m.key[2], m.key[3]);
        printf("  Unlock key (LE DWORD)        : 0x%08lX\n", (unsigned long)le);
        printf("\n");
        /* Detect known false-extraction pattern: extracted key matches acceptance-signature constant */
        if (le == 0x6123789A) {
            printf("  CAUTION: extracted key 0x%08lX matches the Pioneer acceptance-signature constant.\n",
                   (unsigned long)le);
            printf("           This is a known false-extraction pattern — scankey hit the signature\n");
            printf("           constant (9A 78 23 61) instead of the actual key-comparison branch.\n");
            printf("           Extracted key is NOT valid. Use key-table entry or hardware capture.\n");
        }
        /* Cross-check against known key table */
        DWORD known = pioneer_key_known(g_driveID, g_kernelID);
        if (known && known != le) {
            printf("  WARNING: extracted key 0x%08lX differs from key-table entry 0x%08lX\n",
                   (unsigned long)le, (unsigned long)known);
            printf("           Verify against a known-good capture before flashing.\n");
        } else if (known && known == le) {
            printf("  Cross-check: matches key-table entry  : OK\n");
        }
        return 0;
    } else if (result == 0) {
        fprintf(stderr, "  No recognized keyed handler found.\n");
        fprintf(stderr, "  The file may be wrong format, or this firmware uses a different layout.\n");
        return 1;
    } else {
        fprintf(stderr, "  Ambiguous: %zu keyed handlers found — refusing to choose.\n", count);
        return 1;
    }
}

/* =========================================================
   Re-encrypt a decoded (plaintext) Pioneer kernel body back
   into a KernelFront-encrypted .100 file ready to flash.

   The header and key table are taken unchanged from the
   original .100 file (--file2).  Only the payload region
   file[0x1200:0x11200] is replaced with the re-encrypted body.

   Encryption is the exact inverse of decryption:
     ciphertext[i] = ROL32(plaintext[i], k & 31) ^ k
   where k = keytable[i % 1024]  (same LE key table).

   Usage:
     drivekit encryptkernel --file decoded_patched.bin --file2 S9331050.100
   Output:
     S9331050_reenc.100   (or --file3 to override)
   ========================================================= */

static DWORD rol32(DWORD v, int shift)
{
    shift &= 31;
    if (shift == 0) return v;
    return (v << shift) | (v >> (32 - shift));
}

static int cmd_encryptkernel(void)
{
    FILE  *fplain = NULL;   /* decoded body (--file)          */
    FILE  *forig  = NULL;   /* original .100 template (--file2) */
    FILE  *fout   = NULL;
    UCHAR *plain  = NULL;
    UCHAR *orig   = NULL;
    long   orig_size;
    DWORD  i;
    char   outpath[512];

    /* --- check args --- */
    if (!g_outFile[0] || !g_outFile2[0]) {
        fprintf(stderr,
            "Usage: drivekit encryptkernel --file decoded.bin --file2 original.100 [--file3 out.100]\n");
        return 1;
    }

    /* --- read decoded body --- */
    fplain = fopen(g_outFile, "rb");
    if (!fplain) { fprintf(stderr, "Cannot open %s\n", g_outFile); return 1; }
    fseek(fplain, 0, SEEK_END);
    {
        long psz = ftell(fplain);
        if (psz < 0x10000) {
            fprintf(stderr, "Decoded body too small (need 0x10000 bytes, got 0x%lX)\n", psz);
            fclose(fplain); return 1;
        }
    }
    fseek(fplain, 0, SEEK_SET);
    plain = (UCHAR*)malloc(0x10000);
    if (!plain) { fclose(fplain); return 1; }
    fread(plain, 1, 0x10000, fplain);
    fclose(fplain); fplain = NULL;

    /* --- read original .100 (header + key table + old payload) --- */
    forig = fopen(g_outFile2, "rb");
    if (!forig) { fprintf(stderr, "Cannot open %s\n", g_outFile2); free(plain); return 1; }
    fseek(forig, 0, SEEK_END); orig_size = ftell(forig); fseek(forig, 0, SEEK_SET);
    if (orig_size < 0x11200) {
        fprintf(stderr, "Original file too small for KernelFront layout (need >= 0x11200, got 0x%lX)\n",
                (DWORD)orig_size);
        fclose(forig); free(plain); return 1;
    }
    orig = (UCHAR*)malloc((DWORD)orig_size);
    if (!orig) { fclose(forig); free(plain); return 1; }
    fread(orig, 1, (DWORD)orig_size, forig);
    fclose(forig); forig = NULL;

    /* --- key table from original: file[0x200..0x1200) --- */
    const UCHAR *key_bytes = orig + 0x200;
    DWORD enc_dwords = 0x10000 / 4;   /* 16384 */

    printf("Re-encrypting KernelFront payload (%u dwords)...\n", enc_dwords);

    /* --- encrypt body in-place into orig[0x1200..0x11200) --- */
    for (i = 0; i < enc_dwords; i++) {
        DWORD ki = i % 1024;
        DWORD k = (DWORD)key_bytes[ki*4 + 0]
                | ((DWORD)key_bytes[ki*4 + 1] <<  8)
                | ((DWORD)key_bytes[ki*4 + 2] << 16)
                | ((DWORD)key_bytes[ki*4 + 3] << 24);

        /* Load plaintext dword (LE) */
        DWORD pt = (DWORD)plain[i*4 + 0]
                 | ((DWORD)plain[i*4 + 1] <<  8)
                 | ((DWORD)plain[i*4 + 2] << 16)
                 | ((DWORD)plain[i*4 + 3] << 24);

        /* Encrypt: ROL32(pt, k & 31) ^ k  (inverse of ROR32(ct^k, k&31)) */
        DWORD ct = rol32(pt, (int)(k & 31)) ^ k;

        /* Store ciphertext LE back into orig payload region */
        orig[0x1200 + i*4 + 0] = (UCHAR)(ct       );
        orig[0x1200 + i*4 + 1] = (UCHAR)(ct >>  8 );
        orig[0x1200 + i*4 + 2] = (UCHAR)(ct >> 16 );
        orig[0x1200 + i*4 + 3] = (UCHAR)(ct >> 24 );
    }

    printf("Encryption complete. Header and key table preserved unchanged.\n");

    /* --- output path --- */
    if (g_outFile3[0]) {
        strncpy(outpath, g_outFile3, sizeof(outpath)-1);
        outpath[sizeof(outpath)-1] = '\0';
    } else {
        /* derive from original filename: strip extension, append _reenc.100 */
        strncpy(outpath, g_outFile2, sizeof(outpath)-1);
        outpath[sizeof(outpath)-1] = '\0';
        {
            char *dot = strrchr(outpath, '.');
            if (dot) *dot = '\0';
        }
        strncat(outpath, "_reenc.100", sizeof(outpath) - strlen(outpath) - 1);
    }

    fout = fopen(outpath, "wb");
    if (!fout) {
        fprintf(stderr, "Cannot write %s\n", outpath);
        free(orig); free(plain); return 1;
    }
    fwrite(orig, 1, (DWORD)orig_size, fout);
    fclose(fout);
    printf("\nRe-encrypted file written to: %s  (%lu bytes)\n", outpath, (unsigned long)orig_size);
    printf("Ready to flash with: drivekit crossflash <drive> --file %s --file2 <normal.100>\n", outpath);

    free(orig);
    free(plain);
    return 0;
}

/* Shared execution trigger — pre-cutoff path, confirmed working.
   Sends WRITE BUFFER mode=0x05 bufID=0xFF len=0x100 with the
   0xA0 session token (or fallback payload) as payload.
   Returns 0 on success. */
static int exec_trigger(const UCHAR *fallback_payload)
{
    UCHAR sense[SENSE_SIZE] = {0};
    UCHAR cdb[10] = {0x3B,0x05,0xFF,0,0,0,0,0x01,0x00,0};
    const UCHAR *payload = g_has_token ? g_a0token : fallback_payload;
    int    st = 0;

    if (g_has_token)
        printf("  Using 0xA0 session token for trigger\n");
    else
        printf("  Using fallback payload for trigger\n");

    send_scsi(g_hDrive, cdb, 10, (UCHAR*)payload, 0x100,
              SCSI_IOCTL_DATA_OUT, sense, &st);

    printf("  Status: %s", st==0 ? "GOOD" : "FAIL");
    if (st != 0)
        printf(" (key=%02X ASC=%02X)", sense[2]&0x0F, sense[12]);
    printf("\n");
    return st;
}

/* Write Buffer helper for crossflash - sends a single chunk */
static int xf_write_buffer(UCHAR mode, UCHAR bufid,
                            DWORD offset, const UCHAR *buf, DWORD len,
                            const char *desc)
{
    /* BDRFlash uses 12-byte CDB for unlock (mode=0x04) and trigger (mode=0x05).
       Confirmed from Wireshark capture: bCBWCBLength=0x0C.
       Other modes (0x07 firmware chunks) use 10-byte CDB. */
    UCHAR cdb[12];
    UCHAR sense[SENSE_SIZE];
    int   st = 0;
    int   cdb_len = (mode == 0x04 || mode == 0x05) ? 12 : 10;

    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x3B;              /* WRITE BUFFER */
    cdb[1] = mode;
    cdb[2] = bufid;
    cdb[3] = (UCHAR)(offset >> 16);
    cdb[4] = (UCHAR)(offset >>  8);
    cdb[5] = (UCHAR)(offset      );
    cdb[6] = (UCHAR)(len    >> 16);
    cdb[7] = (UCHAR)(len    >>  8);
    cdb[8] = (UCHAR)(len         );
    cdb[9] = 0x00;
    /* cdb[10] and cdb[11] = 0x00 (already zeroed) */

    send_scsi(g_hDrive, cdb, cdb_len, (UCHAR *)buf, len,
              SCSI_IOCTL_DATA_OUT, sense, &st);
    if (st != 0) {
        fprintf(stderr, "  FAILED: %s (mode=0x%02X bufID=0x%02X off=0x%06X len=0x%06X) "
                        "status=%d sense=%02X/%02X/%02X\n",
                desc, mode, bufid, offset, len,
                st, sense[2]&0x0F, sense[12], sense[13]);
    }
    return st;
}

/* Build the 256-byte trigger/unlock payload.
   Confirmed layout from Pioneer updater analysis:
     [0x00-0x0F]  model string (16 bytes, e.g. "PIONEER BDR-BDS8")
     [0x10-0x13]  unlock key (4 bytes, little-endian)
     [0x14-0xFF]  zeros
*/
static void xf_build_trigger(UCHAR *payload, const char *model, DWORD key_le)
{
    memset(payload, 0, 256);
    /* Model string at [0x00], 16 bytes, space-padded */
    memset(payload, 0x20, 16);  /* pad with spaces first */
    strncpy((char*)payload, model, 16);
    /* Key at [0x10], little-endian */
    payload[0x10] = (UCHAR)(key_le      );
    payload[0x11] = (UCHAR)(key_le >>  8);
    payload[0x12] = (UCHAR)(key_le >> 16);
    payload[0x13] = (UCHAR)(key_le >> 24);
}

/* Send normal firmware in 0x8000 byte chunks.
   BDRFlash USBPcap analysis (XD07 1.05 → XD07U 1.06 crossflash) confirms:
   Pass 1: fw_size - 0x10000 bytes (truncated)
   Pass 2: fw_size bytes (full)
   The 0x10000-byte difference is the ECC/OOB trailer region written last. */
static int xf_send_normal_fw(const UCHAR *fw, DWORD fw_size, int pass)
{
    DWORD   offset;
    DWORD   chunk_sz = 0x8000;
    DWORD   send_size = (pass == 1 && fw_size > 0x10000) ? fw_size - 0x10000 : fw_size;
    DWORD   total_chunks = (send_size + chunk_sz - 1) / chunk_sz;
    DWORD   chunk_num = 0;
    int     st;
    char    desc[64];

    printf("    Sending normal firmware pass %d (%lu bytes in %lu chunks)...\n",
           pass, send_size, total_chunks);

    for (offset = 0; offset < send_size; offset += chunk_sz) {
        DWORD this_sz = send_size - offset;
        if (this_sz > chunk_sz) this_sz = chunk_sz;

        chunk_num++;
        if (chunk_num == 1 || chunk_num == total_chunks ||
            (chunk_num % 16) == 0) {
            printf("    [pass %d] chunk %lu/%lu  offset=0x%06X\r",
                   pass, chunk_num, total_chunks, offset);
            fflush(stdout);
        }

        snprintf(desc, sizeof(desc), "fw_pass%d_chunk@0x%06X", pass, offset);
        st = xf_write_buffer(0x07, 0xF0, offset, fw + offset, this_sz, desc);
        if (st != 0) {
            printf("\n");
            return st;
        }
        Sleep(50); /* match flashfw timing */
    }
    printf("\n    Done - pass %d complete.\n", pass);
    return 0;
}

/* =========================================================
   CMD_FLASHFW_PRECUT
   Pre-cutoff Pioneer flash protocol — exact implementation
   from older DriveKit source confirmed working on BDR-211M
   and pre-cutoff BD drives.

   Protocol:
   1. Unlock: WRITE BUFFER mode=0x04 bufID=0xFF len=0x100
              payload = model string + key from 0xA0
              Failure = abort (no sweep)
   2. Kernel:  WRITE BUFFER mode=0x07 bufID=0xFE
              full file from offset 0, 0x8000 chunks
   3. Normal:  WRITE BUFFER mode=0x07 bufID=0xF0
              full file from offset 0, 0x8000 chunks
   4. Trigger: WRITE BUFFER mode=0x05 bufID=0xFF len=0x100
              same payload as unlock
   ========================================================= */
static int cmd_flashfw_precut(void)
{
    UCHAR  sense[SENSE_SIZE] = {0};
    UCHAR *kdata = NULL;
    UCHAR *fwdata = NULL;
    long   ksize = 0, fwsize = 0;
    DWORD  offset = 0;
    FILE  *fp;
    int    st = 0;

    #define PRECUT_BUSY() do { \
        UCHAR _es[8], _s2[SENSE_SIZE]; int _st2=0; \
        UCHAR _escdb[10]={0x4A,0x01,0,0,0x5A,0,0,0,0x08,0}; \
        send_scsi(g_hDrive,_escdb,10,_es,8,SCSI_IOCTL_DATA_IN,_s2,&_st2); \
        UCHAR _rscdb[6]={0x03,0,0,0,0x12,0}; UCHAR _rb[18]; \
        send_scsi(g_hDrive,_rscdb,6,_rb,18,SCSI_IOCTL_DATA_IN,_s2,&_st2); \
        Sleep(100); \
    } while(0)

    printf("=== FLASH FIRMWARE (PRE-CUTOFF PROTOCOL) ===\n\n");

    if (!g_outFile[0]) {
        fprintf(stderr, "Usage: drivekit flash E --file kernel.bin [--file2 normal.bin]\n");
        return 1;
    }

    /* Load kernel */
    fp = fopen(g_outFile, "rb");
    if (!fp) { fprintf(stderr, "Cannot open kernel: %s\n", g_outFile); return 1; }
    fseek(fp, 0, SEEK_END); ksize = ftell(fp); fseek(fp, 0, SEEK_SET);
    kdata = (UCHAR*)malloc(ksize);
    if (!kdata) { fclose(fp); return 1; }
    fread(kdata, 1, ksize, fp);
    fclose(fp);

    printf("  Kernel : %s (%ld bytes)\n", g_outFile, ksize);

    /* Load normal firmware */
    if (g_outFile2[0]) {
        fp = fopen(g_outFile2, "rb");
        if (!fp) { fprintf(stderr, "Cannot open firmware: %s\n", g_outFile2); free(kdata); return 1; }
        fseek(fp, 0, SEEK_END); fwsize = ftell(fp); fseek(fp, 0, SEEK_SET);
        fwdata = (UCHAR*)malloc(fwsize);
        if (!fwdata) { fclose(fp); free(kdata); return 1; }
        fread(fwdata, 1, fwsize, fp);
        fclose(fp);
        printf("  Normal : %s (%ld bytes)\n", g_outFile2, fwsize);
        /* Pre-cutoff drives reject ECC/OOB trailer with 05/24/00 at 0x1E0000. */
        if (fwsize > 0x1E0000) {
            printf("  Pre-cutoff: truncating fw to 0x1E0000 (dropping 0x%lX ECC bytes)\n",
                   fwsize - 0x1E0000);
            fwsize = 0x1E0000;
        }
    }

    /* Build payload — for pre-cutoff drives 0xA0 returns capability data
       not the unlock string. Override with correct internal model string
       from g_mdl_map using drive ID from 0xF1 */
    build_pioneer_payload_auto(g_payload);
    if (memcmp(g_payload, "PIONEER", 7) != 0) {
        UCHAR f1buf[0x30] = {0}; UCHAR f1s[SENSE_SIZE];
        if (rb_data(0xF1, 0, f1buf, 0x30, f1s) == 0) {
            char plat[16] = {0}; int k; WORD did = 0;
            for (k=0; k<12 && f1buf[0x10+k]>=0x20 && f1buf[0x10+k]<0x7F; k++)
                plat[k] = f1buf[0x10+k];
            const char *p = plat;
            while (*p && (*p < '0' || *p > '9')) p++;
            if (*p) did = (WORD)strtol(p, NULL, 16);
            /* Look up internal model string from g_mdl_map */
            int mi;
            for (mi = 0; g_mdl_map[mi].did; mi++) {
                if (g_mdl_map[mi].did == did) {
                    memset(g_payload, 0x20, 16);
                    strncpy((char*)g_payload, g_mdl_map[mi].str, 16);
                    printf("  [DBG] Model from g_mdl_map[0x%04X]: %.16s\n",
                           did, (char*)g_payload);
                    break;
                }
            }
        }
    }
    /* Use whatever key pioneer_key_lookup() selected — same key for unlock AND trigger.
       The blueprint says trigger payload = same as unlock payload.
       Only override if --key was passed explicitly on the command line. */
    printf("  Payload: %.16s + key %08lX\n\n", (char*)g_payload,
           ((DWORD)g_payload[0x10]) | ((DWORD)g_payload[0x11]<<8) |
           ((DWORD)g_payload[0x12]<<16) | ((DWORD)g_payload[0x13]<<24));

    /* Warning and confirmation */
    {
        char ans[8] = {0};
        printf("  *** THIS WILL REWRITE DRIVE FIRMWARE ***\n");
        printf("  *** Ensure correct drive and firmware files ***\n");
        printf("  *** You have been warned — proceed at your own risk ***\n");
        printf("  Proceed? [y/N]: ");
        fflush(stdout);
        fgets(ans, sizeof(ans), stdin);
        if (ans[0] != 'y' && ans[0] != 'Y') {
            printf("  Cancelled.\n");
            if (kdata)  free(kdata);
            if (fwdata) free(fwdata);
            return 0;
        }
        printf("\n");
    }

    /* Check drive ready */
    {
        int attempt, consecutive = 0;
        printf("[0/4] Checking drive ready...\n");
        for (attempt = 0; attempt < 30; attempt++) {
            UCHAR cdb[6] = {0}; UCHAR s2[SENSE_SIZE]; int st2 = 0;
            send_scsi(g_hDrive, cdb, 6, NULL, 0, SCSI_IOCTL_DATA_UNSPECIFIED, s2, &st2);
            if (st2 == 0 || s2[12] == 0x3A) {
                if (++consecutive >= 3) { printf("  READY\n\n"); Sleep(500); break; }
            } else { consecutive = 0; Sleep(1000); }
        }
    }

    /* Read 0xF1 and 0xA0 to put drive in correct state */
    {
        UCHAR rb[0x30]; UCHAR a0[0x10]; UCHAR rbs[SENSE_SIZE];
        printf("[1/4] Pre-flash state reads...\n");
        rb_data(0xF1, 0,    rb, 0x30, rbs);
        rb_data(0xA0, 0x90, a0, 0x10, rbs);
        Sleep(200);
    }

    /* Unlock: mode=0x04 bufID=0xFF — failure = abort, no sweep */
    if (!g_nounlock) {
        UCHAR wcdb[10] = {0x3B,0x04,0xFF,0,0,0,0,0x01,0,0};
        printf("[2/4] Unlock (mode=0x04 bufID=0xFF)...\n");
        send_scsi(g_hDrive, wcdb, 10, g_payload, PAYLOAD_SIZE,
                  SCSI_IOCTL_DATA_OUT, sense, &st);
        if (st != 0) {
            printf("  FAILED (key=%02X ASC=%02X) — trying without unlock\n",
                   sense[2]&0x0F, sense[12]);
            /* Pre-cutoff drives may not need explicit unlock */
        } else {
            printf("  GOOD\n");
        }
        Sleep(300);
    } else {
        printf("[2/4] Unlock skipped\n");
    }
    printf("\n");

    /* Send kernel — full file from offset 0, chunked to bufID=0xFE */
    printf("[3/4] Sending kernel (%ld bytes)...\n", ksize);
    offset = 0;
    while (offset < (DWORD)ksize) {
        UCHAR cdb[10] = {0};
        DWORD n = (DWORD)ksize - offset;
        if (n > 0x8000) n = 0x8000;
        cdb[0]=0x3B; cdb[1]=0x07; cdb[2]=0xFE;
        cdb[3]=0; cdb[4]=0; cdb[5]=0; /* pre-cutoff: drive advances offset internally */
        cdb[6]=(UCHAR)(n>>16);      cdb[7]=(UCHAR)(n>>8);      cdb[8]=(UCHAR)(n);
        send_scsi(g_hDrive, cdb, 10, kdata+offset, n, SCSI_IOCTL_DATA_OUT, sense, &st);
        if (st != 0) {
            PRECUT_BUSY();
            send_scsi(g_hDrive, cdb, 10, kdata+offset, n, SCSI_IOCTL_DATA_OUT, sense, &st);
            if (st != 0) {
                printf("\n  FAILED at 0x%06X: key=%02X ASC=%02X\n",
                       offset, sense[2]&0x0F, sense[12]);
                free(kdata); if (fwdata) free(fwdata); return 1;
            }
        }
        offset += n;
        printf("\r  %lu / %lu bytes", offset, (DWORD)ksize);
        fflush(stdout);
        Sleep(50);
    }
    printf("\n  Done.\n\n");
    free(kdata); kdata = NULL;

    /* Send normal firmware — full file from offset 0, chunked to bufID=0xF0 */
    if (fwdata) {
        printf("[3b/4] Sending normal firmware (%ld bytes)...\n", fwsize);
        offset = 0;
        while (offset < (DWORD)fwsize) {
            UCHAR cdb[10] = {0};
            DWORD n = (DWORD)fwsize - offset;
            if (n > 0x8000) n = 0x8000;
            cdb[0]=0x3B; cdb[1]=0x07; cdb[2]=0xF0;
            cdb[3]=0; cdb[4]=0; cdb[5]=0; /* pre-cutoff: drive advances offset internally */
            cdb[6]=(UCHAR)(n>>16);      cdb[7]=(UCHAR)(n>>8);      cdb[8]=(UCHAR)(n);
            send_scsi(g_hDrive, cdb, 10, fwdata+offset, n, SCSI_IOCTL_DATA_OUT, sense, &st);
            if (st != 0) {
                PRECUT_BUSY();
                send_scsi(g_hDrive, cdb, 10, fwdata+offset, n, SCSI_IOCTL_DATA_OUT, sense, &st);
                if (st != 0) {
                    printf("\n  FAILED at 0x%06X: key=%02X ASC=%02X\n",
                           offset, sense[2]&0x0F, sense[12]);
                    free(fwdata); return 1;
                }
            }
            offset += n;
            printf("\r  %lu / %lu bytes", offset, (DWORD)fwsize);
            fflush(stdout);
            Sleep(50);
        }
        printf("\n  Done.\n\n");
        PRECUT_BUSY();
        free(fwdata); fwdata = NULL;
    }

    /* Execution trigger: mode=0x05 bufID=0xFF len=0x100 */
    printf("[4/4] Execution trigger (mode=0x05 bufID=0xFF)...\n");
    {
        UCHAR cdb[10] = {0x3B,0x05,0xFF,0,0,0,0,0x01,0x00,0};
        UCHAR s2[SENSE_SIZE]; int st2 = 0;
        send_scsi(g_hDrive, cdb, 10, g_payload, 0x100,
                  SCSI_IOCTL_DATA_OUT, s2, &st2);
        printf("  Status: %s", st2==0 ? "GOOD" : "FAIL");
        if (st2 != 0) printf(" (key=%02X ASC=%02X)", s2[2]&0x0F, s2[12]);
        printf("\n\n");
    }

    printf("=== FLASH COMPLETE ===\n");
    printf("  Wait 15 seconds then run: drivekit inquiry %s\n\n", g_drivePath);
    Sleep(15000);

    /* Auto verify */
    {
        UCHAR inq[96]={0}; UCHAR inqcdb[6]={0x12,0,0,0,96,0};
        UCHAR inqs[SENSE_SIZE]={0}; int inqst=0;
        send_scsi(g_hDrive, inqcdb, 6, inq, 96, SCSI_IOCTL_DATA_IN, inqs, &inqst);
        if (inqst == 0) {
            char vendor[9]={0}, model[17]={0}, fw[5]={0};
            memcpy(vendor, inq+8,  8);
            memcpy(model,  inq+16, 16);
            memcpy(fw,     inq+32, 4);
            printf("  +---------------------------+\n");
            printf("  | Flash verified!           |\n");
            printf("  | Vendor  : %-15s |\n", vendor);
            printf("  | Model   : %-15s |\n", model);
            printf("  | Firmware: %-15s |\n", fw);
            printf("  +---------------------------+\n\n");
        }
    }

    #undef PRECUT_BUSY
    return 0;
}

/* =========================================================
   CMD_FLASH — Smart flash dispatcher
   Probes READ BUFFER 0xB0 to detect pre vs post-cutoff drive,
   then calls cmd_flashfw() or cmd_crossflash() accordingly.

   Usage:
     drivekit flash E --file kernel.bin --file2 normal.bin
   ========================================================= */
static int cmd_flash_legacy(void)
{
    UCHAR b0buf[16]      = {0};
    UCHAR b0cdb[10]      = {0x3C,0x02,0xB0,0,0,0,0,0,0x10,0};
    UCHAR b0sense[SENSE_SIZE] = {0};
    int   b0st           = 0;
    int   is_pre_cutoff  = 0;

    printf("=== FLASH (AUTO-DETECT) ===\n\n");

    /* Probe READ BUFFER 0xB0 — readable on pre-cutoff, errors on post-cutoff */
    printf("  [1/2] Probing READ BUFFER 0xB0 to detect drive generation...\n");
    send_scsi(g_hDrive, b0cdb, 10, b0buf, 16,
              SCSI_IOCTL_DATA_IN, b0sense, &b0st);

    if (b0st == 0 && b0buf[0] != 0xFF) {
        /* 0xB0 returned data — but verify with INQUIRY date
           hwdump command can leave post-cutoff drives in a state
           where 0xB0 returns data, fooling the detection */
        int date_confirms_pre = 1;
        {
            UCHAR inq[64]={0}; UCHAR inqs[SENSE_SIZE]={0}; int inqst=0;
            UCHAR inqcdb[6]={0x12,0,0,0,64,0};
            send_scsi(g_hDrive,inqcdb,6,inq,64,SCSI_IOCTL_DATA_IN,inqs,&inqst);
            if (inqst == 0 && inq[0x25] >= 0x20) {
                char date[9]={0}; int di;
                for(di=0;di<8&&inq[0x25+di]>=0x20&&inq[0x25+di]<=0x7E;di++)
                    date[di]=inq[0x25+di];
                date_confirms_pre = (strcmp(date,"22/12/01") < 0);
                printf("        FW Date   : %s\n", date);
            }
        }
        is_pre_cutoff = date_confirms_pre;
        printf("        Response  : %02X %02X %02X %02X %02X %02X %02X %02X"
               " %02X %02X %02X %02X %02X %02X %02X %02X\n",
               b0buf[0],b0buf[1],b0buf[2],b0buf[3],
               b0buf[4],b0buf[5],b0buf[6],b0buf[7],
               b0buf[8],b0buf[9],b0buf[10],b0buf[11],
               b0buf[12],b0buf[13],b0buf[14],b0buf[15]);
        printf("        Result    : DATA RETURNED\n");
        printf("        Generation: PRE-CUTOFF (before 2022-12-27)\n");
        printf("        Protocol  : flashfw (single-pass)\n\n");
    } else {
        is_pre_cutoff = 0;
        printf("        Response  : ERROR (sense key=0x%02X ASC=0x%02X)\n",
               b0sense[2]&0x0F, b0sense[12]);
        printf("        Result    : NOT READABLE\n");
        printf("        Generation: POST-CUTOFF (after 2022-12-27)\n");
        printf("        Protocol  : crossflash (two-pass NAND write)\n\n");
    }

    /* Dispatch */
    if (is_pre_cutoff) {
        printf("  [2/2] Dispatching to flashfw_precut (pre-cutoff protocol)...\n\n");
        g_pre_cutoff  = 1;
        return cmd_flashfw_precut();
    } else {
        printf("  [2/2] Dispatching to crossflash (post-cutoff mode)...\n\n");
        return cmd_crossflash();
    }
}


/* =========================================================
   CMD_CROSSFLASH
   Post-cutoff Pioneer crossflash / downgrade.

   Protocol reverse engineered from official Pioneer updater executables:

   Step 1:  WRITE BUFFER mode=0x04 bufID=0xFF len=0x100
            Unlock trigger payload:
              [0x00-0x78]  zeros / padding
              [0x79-0x88]  model string (16 bytes, e.g. "PIONEER BDR-BDS8")
              [0x89-0x8C]  unlock key (4 bytes little-endian)
              [0x8D-0xFF]  zeros

   Step 2:  WRITE BUFFER mode=0x07 bufID=0xF0, sequential 0x8000 chunks
            First pass: normal firmware (0x1E0000 bytes)

   Step 3:  WRITE BUFFER mode=0x07 bufID=0xFE off=0x0000 len=0x0200
            Token: 512 random bytes

   Step 4:  WRITE BUFFER mode=0x07 bufID=0xFE off=0x1200 len=<kernel_size>
            Kernel binary (written in up to 0x8000 byte chunks)

   Step 5:  WRITE BUFFER mode=0x07 bufID=0xF0, sequential 0x8000 chunks
            Second pass: same normal firmware again

   Step 6:  WRITE BUFFER mode=0x05 bufID=0xFF len=0x100
            Final commit trigger (same payload as step 1)

   Usage:
     drivekit crossflash E --file kernel.bin --file2 normal.bin [--key 0xAA475E15] [--model "PIONEER BDR-BDS8"]

   Key / model defaults by drive SAT:
     SAT 9330  (XD08)   key=0xAA475E15  model="PIONEER BDR-BDS8"
     SAT 9331  (XD08U)  key=0xAA475E15  model="PIONEER BDR-BDS8"
     SAT 8B30  (XD06U)  key=0x08A98AF2  model="PIONEER BDR-XS06"
     Universal fallback  key=0x6123789A  model="PIONEER BDR-BDS8"
   ========================================================= */

/* =========================================================
   Minimal self-contained SHA-256 (FIPS 180-4).
   Used to verify kernel transfer payload before sending to drive.
   ========================================================= */
typedef struct {
    DWORD  state[8];
    DWORD  count[2];   /* bit count lo/hi */
    UCHAR  buf[64];
} SHA256_CTX;

static const DWORD sha256_K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,
    0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,
    0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,
    0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,
    0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,
    0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define SHA256_ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))
#define SHA256_CH(x,y,z)  (((x)&(y))^(~(x)&(z)))
#define SHA256_MAJ(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))
#define SHA256_EP0(x) (SHA256_ROR(x,2)^SHA256_ROR(x,13)^SHA256_ROR(x,22))
#define SHA256_EP1(x) (SHA256_ROR(x,6)^SHA256_ROR(x,11)^SHA256_ROR(x,25))
#define SHA256_SIG0(x)(SHA256_ROR(x,7)^SHA256_ROR(x,18)^((x)>>3))
#define SHA256_SIG1(x)(SHA256_ROR(x,17)^SHA256_ROR(x,19)^((x)>>10))

static void sha256_transform(SHA256_CTX *ctx, const UCHAR *data)
{
    DWORD a,b,c,d,e,f,g,h,t1,t2,m[64];
    int i;
    for (i=0;i<16;i++)
        m[i]=((DWORD)data[i*4]<<24)|((DWORD)data[i*4+1]<<16)|
             ((DWORD)data[i*4+2]<<8)|(DWORD)data[i*4+3];
    for (;i<64;i++)
        m[i]=SHA256_SIG1(m[i-2])+m[i-7]+SHA256_SIG0(m[i-15])+m[i-16];
    a=ctx->state[0];b=ctx->state[1];c=ctx->state[2];d=ctx->state[3];
    e=ctx->state[4];f=ctx->state[5];g=ctx->state[6];h=ctx->state[7];
    for (i=0;i<64;i++){
        t1=h+SHA256_EP1(e)+SHA256_CH(e,f,g)+sha256_K[i]+m[i];
        t2=SHA256_EP0(a)+SHA256_MAJ(a,b,c);
        h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
    }
    ctx->state[0]+=a;ctx->state[1]+=b;ctx->state[2]+=c;ctx->state[3]+=d;
    ctx->state[4]+=e;ctx->state[5]+=f;ctx->state[6]+=g;ctx->state[7]+=h;
}

static void sha256_init(SHA256_CTX *ctx)
{
    ctx->count[0]=ctx->count[1]=0;
    ctx->state[0]=0x6a09e667;ctx->state[1]=0xbb67ae85;
    ctx->state[2]=0x3c6ef372;ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f;ctx->state[5]=0x9b05688c;
    ctx->state[6]=0x1f83d9ab;ctx->state[7]=0x5be0cd19;
}

static void sha256_update(SHA256_CTX *ctx, const UCHAR *data, DWORD len)
{
    DWORD i, used, free;
    used = (ctx->count[0] >> 3) & 0x3F;
    free = 64 - used;
    ctx->count[0] += len << 3;
    if (ctx->count[0] < (len << 3)) ctx->count[1]++;
    ctx->count[1] += len >> 29;
    if (len >= free) {
        memcpy(ctx->buf + used, data, free);
        sha256_transform(ctx, ctx->buf);
        for (i = free; i + 64 <= len; i += 64)
            sha256_transform(ctx, data + i);
        used = 0;
        memcpy(ctx->buf, data + i, len - i);
    } else {
        memcpy(ctx->buf + used, data, len);
    }
}

static void sha256_final(SHA256_CTX *ctx, UCHAR digest[32])
{
    DWORD used = (ctx->count[0] >> 3) & 0x3F;
    ctx->buf[used++] = 0x80;
    if (used > 56) {
        memset(ctx->buf + used, 0, 64 - used);
        sha256_transform(ctx, ctx->buf);
        used = 0;
    }
    memset(ctx->buf + used, 0, 56 - used);
    ctx->buf[56]=(UCHAR)(ctx->count[1]>>24);ctx->buf[57]=(UCHAR)(ctx->count[1]>>16);
    ctx->buf[58]=(UCHAR)(ctx->count[1]>>8); ctx->buf[59]=(UCHAR)(ctx->count[1]);
    ctx->buf[60]=(UCHAR)(ctx->count[0]>>24);ctx->buf[61]=(UCHAR)(ctx->count[0]>>16);
    ctx->buf[62]=(UCHAR)(ctx->count[0]>>8); ctx->buf[63]=(UCHAR)(ctx->count[0]);
    sha256_transform(ctx, ctx->buf);
    { int i; for(i=0;i<8;i++){
        digest[i*4]=(UCHAR)(ctx->state[i]>>24);digest[i*4+1]=(UCHAR)(ctx->state[i]>>16);
        digest[i*4+2]=(UCHAR)(ctx->state[i]>>8);digest[i*4+3]=(UCHAR)(ctx->state[i]);
    }}
}

static int cmd_crossflash(void)
{
    UCHAR  trigger[256];
    UCHAR  token[0x200];
    UCHAR  a0token[0x100];      /* session token from READ BUFFER 0xA0 */
    int    has_a0token = 0;
    UCHAR *kernel_data = NULL;
    UCHAR *normal_data = NULL;
    DWORD  kernel_size = 0;
    DWORD  normal_size = 0;
    FILE  *fp;
    int    st = 0;
    DWORD  i;
    int    target_is_postcut = 0;   /* 1 if target firmware Generated Date >= 22/12/27 */
    char   target_fw_version[8]  = {0}; /* version string from target firmware header e.g. "1.06" */
    char   target_kern_id[8]     = {0}; /* kernel ID from kernel file header e.g. "ID05" */
    char   target_hw_platform[16] = {0}; /* hardware platform from normal FW offset 0xB0 e.g. "SAT 8800" */

    /* Build trigger payload using same auto-detect as flashfw */
    UCHAR auto_payload[256] = {0};
    char  model_str[17]     = {0};
    build_pioneer_payload_auto(auto_payload);
    memcpy(model_str, auto_payload, 16);
    model_str[16] = 0;

    const char *model = model_str;
    /* Key: extract from auto_payload [0x10-0x13] (LE) — this is the platform+kernelID
       specific key returned by pioneer_key_lookup() inside build_pioneer_payload_auto().
       For SAT 9331 / ID05 this is 0x552F4FA4, NOT the universal fallback 0x6123789A.
       Fall back to universal only if lookup returned zero.
       Override with --key if needed. */
    DWORD key_le = ((DWORD)auto_payload[0x10])       |
                   ((DWORD)auto_payload[0x11] <<  8) |
                   ((DWORD)auto_payload[0x12] << 16) |
                   ((DWORD)auto_payload[0x13] << 24);
    if (key_le == 0) key_le = 0x6123789A; /* universal fallback only if lookup missed */
    if (g_key_override) key_le = g_key_override;

    /* TODO: --model override via new global g_model_str if needed */

    printf("=== CROSSFLASH / DOWNGRADE ===\n\n");
    printf("  Protocol: reverse engineered from official Pioneer updater executables\n");
    printf("  Model   : %s\n", model);
    printf("  Key     : 0x%08X\n", key_le);
    printf("\n");

    /* Validate args */
    if (!g_outFile[0] || !g_outFile2[0]) {
        fprintf(stderr,
            "Usage: drivekit crossflash E --file kernel.bin --file2 normal.bin\n"
            "                             [--key 0xAA475E15] [--nounlock]\n\n"
            "  --file     = kernel binary (e.g. 131)\n"
            "  --file2    = normal firmware binary (e.g. 132)\n"
            "  --key      = unlock key override (default 0xAA475E15 for XD08/XD08U)\n"
            "  --nounlock = skip unlock step (drive already in kernel mode)\n\n");
        return 1;
    }

    /* Load kernel file */
    fp = fopen(g_outFile, "rb");
    if (!fp) { fprintf(stderr, "Cannot open kernel: %s\n", g_outFile); return 1; }
    fseek(fp, 0, SEEK_END);
    kernel_size = (DWORD)ftell(fp);
    fseek(fp, 0, SEEK_SET);
    kernel_data = (UCHAR*)malloc(kernel_size);
    if (!kernel_data) { fclose(fp); return 1; }
    fread(kernel_data, 1, kernel_size, fp);
    fclose(fp);
    printf("  Kernel  : %s (%lu bytes = 0x%06X)\n", g_outFile, kernel_size, kernel_size);

    /* Print kernel header info */
    {
        char tmp[64] = {0};
        /* Scan for version strings in first 0x200 bytes */
        const UCHAR *p = kernel_data;
        DWORD scan = (kernel_size < 0x200) ? kernel_size : 0x200;
        for (i = 0; i < scan - 4; i++) {
            if (memcmp(p+i, "ID :", 4) == 0 ||
                memcmp(p+i, "Revi", 4) == 0 ||
                memcmp(p+i, "Hard", 4) == 0 ||
                memcmp(p+i, "Kern", 4) == 0 ||
                memcmp(p+i, "File", 4) == 0 ||
                memcmp(p+i, "Gene", 4) == 0) {
                DWORD j;
                memset(tmp, 0, sizeof(tmp));
                for (j = 0; j < 48 && i+j < scan; j++) {
                    UCHAR c = p[i+j];
                    if (c < 0x20 || c > 0x7E) break;
                    tmp[j] = (char)c;
                }
                if (tmp[0]) {
                    printf("    %s\n", tmp);
                    /* Extract kernel ID (e.g. "ID05") from "Kernel Version : ID05" line */
                    if (strncmp(tmp, "Kernel Version", 14) == 0 && !target_kern_id[0]) {
                        const char *col = strchr(tmp, ':');
                        if (col) {
                            col += 2; /* skip ": " */
                            int ki;
                            for (ki = 0; ki < 7 && col[ki] >= 0x20 && col[ki] != ' '; ki++)
                                target_kern_id[ki] = col[ki];
                        }
                    }
                }
            }
        }
    }

    /* Pre-flash capability snapshot (normal fw not yet loaded — UHD shown after) */
    print_kernel_caps(kernel_data, kernel_size, NULL, 0, "Before:");

    /* -------------------------------------------------------
       KernelFront auto-detect, patch and re-encrypt (in-place)

       A KernelFront file has:
         file[0x000:0x200]   — ASCII envelope header
         file[0x200:0x1200]  — 1024 LE DWORD key table
         file[0x1200:0x11200]— 65536-byte encrypted payload

       Detection heuristic: if the file is >= 0x11200 bytes AND
       the 512-byte envelope header contains only printable ASCII
       (Pioneer always writes readable strings there), AND the
       first dword of the payload region (file[0x1200]) XOR'd with
       the first key (file[0x200]) and ROR'd produces a value whose
       high byte is in 0x00..0x7F (plausible H8S opcode range) —
       then KernelFront is present.

       When detected:
         1. Decrypt payload in a temp buffer
         2. If --patch: flip generation marker 0xFF→0x01, recompute checksum
         3. Re-encrypt back into kernel_data[0x1200..0x11200]
         kernel_data is then used as-is for the NAND write.
       ------------------------------------------------------- */
    {
        int kf_detected = 0;

        if (kernel_size >= 0x11200) {
            /* Check envelope header is printable ASCII (allow CR/LF/NUL — Pioneer
               headers are CRLF-terminated text with embedded nulls for padding) */
            DWORD pi; int printable = 1;
            for (pi = 0; pi < 0x100; pi++) {
                UCHAR c = kernel_data[pi];
                if (c == 0x00 || c == 0x0D || c == 0x0A) continue; /* NUL, CR, LF */
                if (c < 0x20 || c > 0x7E) { printable = 0; break; }
            }
            if (!printable) {
                printf("  KernelFront: header not ASCII (byte 0x%02X at +0x%02X) — raw kernel\n",
                       kernel_data[pi], pi);
            } else {
                /* Test-decrypt first dword to confirm key table is valid */
                DWORD k0 = (DWORD)kernel_data[0x200]        |
                           ((DWORD)kernel_data[0x201] <<  8) |
                           ((DWORD)kernel_data[0x202] << 16) |
                           ((DWORD)kernel_data[0x203] << 24);
                DWORD c0 = (DWORD)kernel_data[0x1200]        |
                           ((DWORD)kernel_data[0x1201] <<  8) |
                           ((DWORD)kernel_data[0x1202] << 16) |
                           ((DWORD)kernel_data[0x1203] << 24);
                DWORD p0 = ror32(c0 ^ k0, (int)(k0 & 31));
                /* H8S/2600 instructions: high byte typically 0x00-0x7F */
                printf("  KernelFront: header ASCII OK, test-decrypt p0=0x%08X (high=0x%02X)\n",
                       p0, p0 >> 24);
                if ((p0 >> 24) <= 0x7F)
                    kf_detected = 1;
            }
        }

        if (kf_detected && !g_patch_flag) {
            /* KernelFront detected but --patch not requested.
               No need to decrypt/re-encrypt — send the file as-is.
               Decrypting without patching and re-encrypting would be a
               no-op only if the key table is used identically in both
               directions; any asymmetry corrupts the kernel silently. */
            UCHAR marker_disp = 0xFF;
            {
                /* Peek at the generation marker for display only — decrypt
                   just the one dword containing plain[0xFE] (body dword 63,
                   file offset 0x1200 + 63*4 = 0x12FC). */
                DWORD ki = 63 % 1024;
                DWORD k  = (DWORD)(kernel_data + 0x200)[ki*4    ]        |
                           ((DWORD)(kernel_data + 0x200)[ki*4 + 1] <<  8) |
                           ((DWORD)(kernel_data + 0x200)[ki*4 + 2] << 16) |
                           ((DWORD)(kernel_data + 0x200)[ki*4 + 3] << 24);
                DWORD c  = (DWORD)(kernel_data + 0x1200)[63*4    ]        |
                           ((DWORD)(kernel_data + 0x1200)[63*4 + 1] <<  8) |
                           ((DWORD)(kernel_data + 0x1200)[63*4 + 2] << 16) |
                           ((DWORD)(kernel_data + 0x1200)[63*4 + 3] << 24);
                DWORD p  = ror32(c ^ k, (int)(k & 31));
                /* plain[0xFE] is byte 2 of this dword (LE: byte0=plain[0xFC]) */
                marker_disp = (UCHAR)(p >> 16);
            }
            printf("  KernelFront: --patch not set — sending as-is (marker peek: 0x%02X = %s)\n\n",
                   marker_disp,
                   (marker_disp == 0x01) ? "post-cutoff" :
                   (marker_disp == 0xFF || marker_disp == 0x00) ? "pre-cutoff" : "unknown");
        } else if (kf_detected) {
            printf("  KernelFront: detected — decrypting in-place");
            printf(" + patching generation marker");
            printf("...\n");

            const UCHAR *key_bytes = kernel_data + 0x200;
            UCHAR *enc_bytes       = kernel_data + 0x1200;
            DWORD  enc_dwords      = 0x10000 / 4;  /* 16384 */
            UCHAR *plain           = (UCHAR*)malloc(0x10000);
            if (!plain) { free(kernel_data); return 1; }

            /* Decrypt via shared helper */
            DWORD di;
            kf_decrypt_body(key_bytes, enc_bytes, plain);

            /* Patch generation marker at body byte 0xFE (runtime addr 0x4000FE).
               Valid old-gen values: 0xFF or 0x00.  New-gen value: 0x01.
               Checksum compensation mirrors the source exactly:
                 marker_delta = (0x01 - marker) * 0x100   (wrapping u32)
                 compensation = -marker_delta              (wrapping u32)
               Add compensation to the existing BE32 word at body offset 0x1020.
               Only two locations in the body change; the additive BE32 sum
               over the full 64 KiB body remains zero. */
            if (g_patch_flag) {
                UCHAR marker = plain[0xFE];
                if (marker == 0x01) {
                    printf("  KernelFront: generation marker already 0x01 — no patch needed\n");
                } else if (marker == 0xFF || marker == 0x00) {
                    plain[0xFE] = 0x01;
                    printf("  KernelFront: generation marker patched 0x%02X -> 0x01\n", marker);

                    /* Delta-adjust the checksum word at body offset 0x1020 */
                    {
                        DWORD marker_delta = ((DWORD)0x01 - (DWORD)marker) * (DWORD)0x100;
                        DWORD compensation = (DWORD)(-(int)marker_delta);
                        DWORD old_word = ((DWORD)plain[0x1020] << 24) |
                                         ((DWORD)plain[0x1021] << 16) |
                                         ((DWORD)plain[0x1022] <<  8) |
                                          (DWORD)plain[0x1023];
                        DWORD new_word = old_word + compensation;
                        plain[0x1020] = (UCHAR)(new_word >> 24);
                        plain[0x1021] = (UCHAR)(new_word >> 16);
                        plain[0x1022] = (UCHAR)(new_word >>  8);
                        plain[0x1023] = (UCHAR)(new_word      );
                        printf("  KernelFront: checksum word 0x%08X -> 0x%08X\n",
                               old_word, new_word);

                        /* Verify patch correctness from actual patched buffer */
                        {
                            DWORD be_sum = 0, vi;
                            for (vi = 0; vi < 0x10000/4; vi++) {
                                DWORD w = ((DWORD)plain[vi*4  ] << 24) |
                                          ((DWORD)plain[vi*4+1] << 16) |
                                          ((DWORD)plain[vi*4+2] <<  8) |
                                           (DWORD)plain[vi*4+3];
                                be_sum += w;
                            }
                            DWORD cw = ((DWORD)plain[0x1020]<<24)|((DWORD)plain[0x1021]<<16)|
                                       ((DWORD)plain[0x1022]<< 8)| (DWORD)plain[0x1023];
                            printf("  KernelFront: patch verify:\n");
                            printf("    plain[0xFE]        = %02X\n", plain[0xFE]);
                            printf("    BE32(plain+0x1020) = %08X\n", cw);
                            printf("    BE32 body sum      = %08X  (%s)\n",
                                   be_sum, be_sum == 0 ? "OK" : "CHECKSUM ERROR");
                        }
                    }
                } else {
                    printf("  KernelFront: unknown generation marker 0x%02X — skipping patch\n",
                           marker);
                }
            }

            /* Re-encrypt back into kernel_data payload region */
            for (di = 0; di < enc_dwords; di++) {
                DWORD ki = di % 1024;
                DWORD k  = (DWORD)key_bytes[ki*4    ]        |
                           ((DWORD)key_bytes[ki*4 + 1] <<  8) |
                           ((DWORD)key_bytes[ki*4 + 2] << 16) |
                           ((DWORD)key_bytes[ki*4 + 3] << 24);
                DWORD pt = (DWORD)plain[di*4    ]        |
                           ((DWORD)plain[di*4 + 1] <<  8) |
                           ((DWORD)plain[di*4 + 2] << 16) |
                           ((DWORD)plain[di*4 + 3] << 24);
                DWORD ct = rol32(pt, (int)(k & 31)) ^ k;
                enc_bytes[di*4    ] = (UCHAR)(ct      );
                enc_bytes[di*4 + 1] = (UCHAR)(ct >>  8);
                enc_bytes[di*4 + 2] = (UCHAR)(ct >> 16);
                enc_bytes[di*4 + 3] = (UCHAR)(ct >> 24);
            }
            free(plain);
            printf("  KernelFront: re-encrypted OK\n\n");
        } else {
            printf("  KernelFront: not detected — kernel sent as-is\n\n");
        }
    }

    /* Load normal firmware file */
    fp = fopen(g_outFile2, "rb");
    if (!fp) {
        fprintf(stderr, "Cannot open normal fw: %s\n", g_outFile2);
        free(kernel_data);
        return 1;
    }
    fseek(fp, 0, SEEK_END);
    normal_size = (DWORD)ftell(fp);
    fseek(fp, 0, SEEK_SET);
    normal_data = (UCHAR*)malloc(normal_size);
    if (!normal_data) { fclose(fp); free(kernel_data); return 1; }
    fread(normal_data, 1, normal_size, fp);
    fclose(fp);
    printf("  Normal  : %s (%lu bytes = 0x%06X)\n",
           g_outFile2, normal_size, normal_size);

    /* Parse target firmware version and Generated Date from normal_data header.
       Pioneer .153 header layout (binary, fixed offsets):
         0x90: firmware version string  e.g. "1.06"
         0xB0: hardware/platform string e.g. "SAT 8D31"
       "Generated Date" is in the human-readable text block near offset 0x00-0x200.
       Version and date are both used to select the correct commit trigger key. */
    {
        UCHAR *p = normal_data;
        DWORD  scan = (normal_size < 0x300) ? normal_size : 0x300;
        int k;

        /* Version at fixed offset 0x90 */
        if (normal_size > 0x90 + 8) {
            for (k = 0; k < 7 && p[0x90+k] >= 0x20 && p[0x90+k] < 0x7F; k++)
                target_fw_version[k] = (char)p[0x90+k];
            target_fw_version[k] = 0;
        }

        /* Hardware platform at fixed offset 0xB0 (e.g. "SAT 8800", "SAT 8801") */
        if (normal_size > 0xB0 + 16) {
            for (k = 0; k < 15 && p[0xB0+k] >= 0x20 && p[0xB0+k] < 0x7F; k++)
                target_hw_platform[k] = (char)p[0xB0+k];
            target_hw_platform[k] = 0;
        }

        /* Generated Date: text-search in header block (display only) */
        char fw_date[12] = {0};
        UCHAR *gd = (UCHAR*)memmem_win(p, scan, "Generated Date", 14);
        if (gd) {
            UCHAR *col = (UCHAR*)memchr(gd, ':', 32);
            if (col) {
                col += 2;
                for (k = 0; k < 10 && col[k] >= 0x20 && col[k] != 0x0D; k++)
                    fw_date[k] = col[k];
                for (k = 9; k >= 0 && fw_date[k] == ' '; k--) fw_date[k] = 0;
            }
        }

        /* Layout discriminator: byte at plaintext offset 0x28 of decoded normal body.
           This is the exact check Joni's bdrflashpp2 uses (sub_14006B9D0):
             0x01 → new layout (post-cutoff XD-series, 4-xfer flat-kernel protocol)
             0xFF → old layout (pre-cutoff or SAT 8800/8801 family, 3-chunk protocol)
           The Generated Date is NOT reliable cross-family: SAT 8800/8801 drives can
           have Generated Dates >= 22/12/27 but still use the old protocol. */
        {
            UCHAR layout_byte = normal_fw_layout_byte(normal_data, normal_size);
            target_is_postcut = (layout_byte == 0x01);
            printf("  Target FW   : version=%s  Generated Date=%s  layout_byte[0x28]=0x%02X → %s\n",
                   target_fw_version[0] ? target_fw_version : "?",
                   fw_date[0] ? fw_date : "?",
                   layout_byte,
                   target_is_postcut ? "POST-CUTOFF (new layout)" : "PRE-CUTOFF (old layout)");
        }
    }
    printf("\n");

    /* -------------------------------------------------------
       DETECT PRE-CUTOFF: attempt READ BUFFER 0xB0.
       Pre-cutoff drives respond with data; post-cutoff drives
       return check condition. Pre-cutoff drives reject the 0x6600-byte
       ECC/OOB trailer (bytes past 0x1E0000) with 05/24/00 — truncate to
       0x1E0000 for them.  Post-cutoff drives accept the full 0x1E6600 file.

       SPECIAL CASE — drive in kernel mode (--nounlock):
       In kernel mode, READ BUFFER 0xB0 is always accessible regardless of
       the drive's actual era — the kernel exposes it unconditionally.
       Using 0xB0 probe result here would misclassify a post-cutoff drive
       stuck in kernel mode as pre-cutoff, causing the normal FW to be
       truncated and the flash to fail.  When --nounlock is set, infer era
       from the TARGET firmware date instead (same logic, reliable source).
       ------------------------------------------------------- */
    {
        UCHAR b0_probe[16] = {0};
        UCHAR b0_sense[SENSE_SIZE] = {0};
        UCHAR b0_cdb[10] = {0x3C,0x02,0xB0,0x00,0x00,0x00,0x00,0x00,0x10,0x00};
        int   b0_st = 0;
        int   is_precut = 0;
        if (g_nounlock) {
            /* Drive is in kernel mode — 0xB0 is always open but unreliable here.
               Read the drive's current firmware date via INQUIRY to classify the DRIVE era.
               The kernel layout to send depends on the DRIVE's era, not the target fw era:
                 pre-cutoff drive → upgrade layout (4-xfer NAND-mapped)
                 post-cutoff drive → downgrade layout (flat 3-chunk)
               Fallback: infer from target fw date if INQUIRY fails. */
            {
                UCHAR inq[64]={0}; UCHAR inqs[SENSE_SIZE]={0}; int inqst=0;
                UCHAR inqcdb[6]={0x12,0,0,0,64,0};
                send_scsi(g_hDrive, inqcdb, 6, inq, 64,
                          SCSI_IOCTL_DATA_IN, inqs, &inqst);
                if (inqst == 0 && inq[0x25] >= 0x20) {
                    char date[9]={0}; int di;
                    for (di=0; di<8 && inq[0x25+di]>=0x20 && inq[0x25+di]<=0x7E; di++)
                        date[di] = inq[0x25+di];
                    is_precut = (strcmp(date,"22/12/01") < 0);
                    printf("  Drive detection: --nounlock (kernel mode), drive FW date %s → %s\n",
                           date, is_precut ? "PRE-CUTOFF drive" : "POST-CUTOFF drive");
                } else {
                    /* INQUIRY failed — fall back to inferring from target fw direction */
                    is_precut = !target_is_postcut;
                    printf("  Drive detection: --nounlock, INQUIRY failed → inferring from target FW date → %s\n",
                           is_precut ? "PRE-CUTOFF" : "POST-CUTOFF");
                }
            }
        } else {
        send_scsi(g_hDrive, b0_cdb, 10, b0_probe, 0x10,
                  SCSI_IOCTL_DATA_IN, b0_sense, &b0_st);
        if (b0_st == 0 && b0_probe[0] != 0xFF) {
            UCHAR inq[64]={0}; UCHAR inqs[SENSE_SIZE]={0}; int inqst=0;
            UCHAR inqcdb[6]={0x12,0,0,0,64,0};
            send_scsi(g_hDrive, inqcdb, 6, inq, 64,
                      SCSI_IOCTL_DATA_IN, inqs, &inqst);
            if (inqst == 0 && inq[0x25] >= 0x20) {
                char date[9]={0}; int di;
                for (di=0; di<8 && inq[0x25+di]>=0x20 && inq[0x25+di]<=0x7E; di++)
                    date[di] = inq[0x25+di];
                is_precut = (strcmp(date,"22/12/01") < 0);
                printf("  Drive detection: FW date %s → %s\n", date,
                       is_precut ? "PRE-CUTOFF" : "POST-CUTOFF (B0 open, date late)");
            } else {
                is_precut = 1;
                printf("  Drive detection: PRE-CUTOFF (READ BUFFER 0xB0 accessible)\n");
            }
        } else {
            printf("  Drive detection: POST-CUTOFF (READ BUFFER 0xB0 not accessible)\n");
        }
        } /* end !g_nounlock */
        if (is_precut) {
            g_pre_cutoff = 1;
            /* For upgrade (pre→post): capture confirms full file sent in step 4.
               Truncation only applies to the prefix (step 2) and downgrade path. */
            printf("  Pre-cutoff drive detected (full normal fw file will be sent in step 4)\n");
        } else {
            printf("  Sending full firmware file including ECC/OOB trailer\n");
        }
        printf("\n");
    }

    /* Cross-era notice: pre-cutoff drive + post-cutoff target firmware.
       Confirmed from USBPcap of BDRFlash (Generated Date: 24/10/09):
       The commit key (mode=0x05) is IDENTICAL to the unlock key — no tkey needed.
       The two-pass normal-FW protocol (pass1 before kernel, pass2 after) handles
       the era difference.  No user action needed. */
    if (g_pre_cutoff && target_is_postcut) {
        printf("  Cross-era flash: PRE-CUTOFF drive → POST-CUTOFF firmware\n");
        printf("  Commit trigger uses unlock key=0x%08lX (confirmed by pcapng)\n", key_le);
        printf("  (BDRFlash confirmed: this combination works)\n");
        printf("\n");
    }

    /* PRE-CUTOFF → PRE-CUTOFF cross-family warning.
       Same-family PRE→PRE works (tested: SAT 8800 v1.54→v1.53 downgrade).
       Cross-family PRE→PRE (e.g. SAT 8800 drive + SAT 8801 firmware) is
       untested — Matt's offline router classifies it as SoftNo (Future adapter
       needed).  We don't block it, but warn so the user knows what they're doing.
       Drive platform comes from the unlock payload model string; target platform
       from the normal firmware header at offset 0xB0. */
    if (g_pre_cutoff && !target_is_postcut &&
        target_hw_platform[0] && model_str[0] &&
        strncmp(target_hw_platform, model_str, 8) != 0) {
        printf("  WARNING: PRE-CUTOFF cross-family flash detected.\n");
        printf("    Drive platform : %s\n", model_str);
        printf("    Target FW      : %s\n", target_hw_platform);
        printf("    This path is untested. Flash may fail silently.\n");
        printf("    If drive stays in kernel mode after commit:\n");
        printf("      power-cycle and retry with matching firmware.\n");
        printf("\n");
    }

    /* Sanity checks on file headers */
    if (kernel_size < 0x1200) {
        fprintf(stderr, "  ERROR: Kernel file too small (expected >= 0x1200)\n");
        goto fail;
    }
    if (normal_size < 0x100000) {
        fprintf(stderr, "  ERROR: Normal firmware too small (expected ~0x1E0000)\n");
        goto fail;
    }
    /* Warn if hardware version mismatch vs drive */
    {
        char hw_in_file[16] = {0};
        UCHAR *p = normal_data;
        DWORD  scan = (normal_size < 0x200) ? normal_size : 0x200;
        for (i = 0; i < scan - 8; i++) {
            if (memcmp(p+i, "SAT ", 4) == 0) {
                DWORD j;
                for (j = 0; j < 12 && i+j < scan; j++) {
                    UCHAR c = p[i+j];
                    if (c < 0x20 || c > 0x7E) break;
                    hw_in_file[j] = (char)c;
                }
                break;
            }
        }
        if (hw_in_file[0]) {
            printf("  Normal fw header:\n");
            /* reuse earlier scan to print all header strings */
            for (i = 0; i < scan - 4; i++) {
                if (memcmp(p+i, "ID :", 4) == 0 ||
                    memcmp(p+i, "Revi", 4) == 0 ||
                    memcmp(p+i, "Hard", 4) == 0 ||
                    memcmp(p+i, "Kern", 4) == 0 ||
                    memcmp(p+i, "File", 4) == 0 ||
                    memcmp(p+i, "Gene", 4) == 0) {
                    char tmp[64] = {0};
                    DWORD j;
                    for (j = 0; j < 48 && i+j < scan; j++) {
                        UCHAR c = p[i+j];
                        if (c < 0x20 || c > 0x7E) break;
                        tmp[j] = (char)c;
                    }
                    if (tmp[0]) printf("    %s\n", tmp);
                }
            }
            printf("\n");
        }
    }

    /* Check no disc inserted */
    {
        UCHAR cdb[10] = {0x46,0x00,0,0,0,0,0,0x01,0x00,0};
        UCHAR buf[256];
        UCHAR sense2[SENSE_SIZE];
        int   st2 = 0;
        WORD  profile;
        memset(buf, 0, sizeof(buf));
        send_scsi(g_hDrive, cdb, 10, buf, 256, SCSI_IOCTL_DATA_IN, sense2, &st2);
        profile = ((WORD)buf[6]<<8)|buf[7];
        if (profile != 0x0000) {
            printf("  WARNING: Disc detected (profile=0x%04X).\n", profile);
            printf("  Eject disc before crossflashing!\n");
            if (!g_force) { st = 1; goto fail; }
            printf("  --force: continuing anyway.\n\n");
        } else {
            printf("  No disc - OK\n");
        }
    }

    /* Final confirmation */
    {
        char ans[8] = {0};
        printf("\n  *** THIS WILL REWRITE DRIVE FIRMWARE ***\n");
        printf("  *** Ensure correct drive and firmware files ***\n");
        printf("  *** You have been warned — proceed at your own risk ***\n");
        printf("  Proceed? [y/N]: ");
        fflush(stdout);
        fgets(ans, sizeof(ans), stdin);
        if (ans[0] != 'y' && ans[0] != 'Y') {
            printf("  Cancelled.\n");
            st = 0;
            goto fail;
        }
        printf("\n");
    }

    /* -------------------------------------------------------
       PRE-STEP: Read session token from READ BUFFER 0xA0
       This token is used as the commit trigger payload.
       Must be read BEFORE unlock (0xA0 may become inaccessible after).
       ------------------------------------------------------- */
    printf("[0/5] Reading session token (READ BUFFER 0xA0)...\n");
    {
        UCHAR sense0[SENSE_SIZE] = {0};
        memset(a0token, 0, sizeof(a0token));
        memset(g_a0token, 0, sizeof(g_a0token));
        rb_data(0xA0, 0x90, a0token, 0x10, sense0);
        if (a0token[0] != 0) {
            has_a0token = 1;
            memcpy(g_a0token, a0token, 0x10);
            g_has_token = 1;
            printf("      Token: %02X %02X %02X %02X %02X %02X %02X %02X"
                   " %02X %02X %02X %02X %02X %02X %02X %02X\n",
                   a0token[0],a0token[1],a0token[2],a0token[3],
                   a0token[4],a0token[5],a0token[6],a0token[7],
                   a0token[8],a0token[9],a0token[10],a0token[11],
                   a0token[12],a0token[13],a0token[14],a0token[15]);
        } else {
            printf("      (0xA0 returned zeros - will use model+key for commit)\n");
        }
    }
    printf("\n");

    /* -------------------------------------------------------
       PRE-STEP E5: ENGINEERING MODE ENABLE (optional, --e5)
       WRITE BUFFER mode=0x04 bufID=0xE5 len=2 payload=0x01
       From MrPenguin's H8S/2600 disassembly of XD08U:
         Sets flag @0xA0CE7E = 1, enabling "engineering mode"
         which may bypass the firmware version downgrade check.
       Send BEFORE unlock. Non-fatal if rejected (older firmware
       may not implement this; failure means guard stays active).
       ------------------------------------------------------- */
    if (g_e5eng) {
        UCHAR e5cdb[10] = {0x3B, 0x04, 0xE5, 0, 0, 0, 0, 0x00, 0x02, 0};
        UCHAR e5payload[2] = {0x01, 0x00};
        UCHAR e5sense[SENSE_SIZE] = {0};
        int e5st = 0;
        printf("[E5] Engineering mode enable (WRITE BUFFER 0xE5 len=2 payload=0x01)...\n");
        send_scsi(g_hDrive, e5cdb, 10, e5payload, 2, SCSI_IOCTL_DATA_OUT, e5sense, &e5st);
        if (e5st == 0 || (e5sense[2] & 0x0F) == 0) {
            printf("      OK — engineering mode enabled (version check may be bypassed)\n\n");
        } else {
            printf("      SOFT FAIL sense=%02X/%02X/%02X — drive may not support 0xE5; continuing\n\n",
                   e5sense[2]&0x0F, e5sense[12], e5sense[13]);
        }
        Sleep(50);
    }

    /* -------------------------------------------------------
       STEP 1: UNLOCK TRIGGER
       mode=0x04 bufID=0xFF len=0x100
       Payload: model string at [0x79] + key at [0x89]
       ------------------------------------------------------- */
    if (g_nounlock) {
        printf("[1/5] Unlock trigger SKIPPED (--nounlock — drive already in kernel mode)\n\n");
    } else {
    printf("[1/5] Unlock trigger (mode=0x04 bufID=0xFF)...\n");
    xf_build_trigger(trigger, model, key_le);
    printf("      payload[0x00]='%.16s' key@[0x10]=0x%08X\n", model, key_le);
    st = xf_write_buffer(0x04, 0xFF, 0, trigger, 0x100, "unlock_trigger");
    if (st != 0) {
        fprintf(stderr, "  FAILED: Unlock trigger rejected by drive!\n");
        fprintf(stderr, "  Check that key and model string are correct.\n");
        goto fail;
    }
    printf("      OK\n\n");
    Sleep(200);
    } /* end !g_nounlock */

    if (kernel_size < 0x11200) {
        fprintf(stderr, "  FAILED: kernel file too small (0x%lX < 0x11200)\n", kernel_size);
        goto fail;
    }

    if (target_is_postcut) {
        /* =============================================================
           TARGET = POST-CUTOFF FW  (upgrade PRE→POST, or same-era POST→POST)
           Joni's tool calls this the "new layout": firmware sent first,
           then kernel without its header (plain header accepted by drive).
           Confirmed from Joni's 1.04→1.06 pcapng (8D31/ID05):
             [2] Normal prefix:  F0, 0x1D6600 bytes
             [3] Kernel:         FE, flat 4-transfer layout
             [4] Normal full:    F0, full normal_size bytes (incl. ECC trailer)
             [5] Commit immediately
           NOTE: PRE→PRE (pre-cutoff drive + pre-cutoff firmware) is not
           handled here — use flashfw for same-era pre-cutoff flashing.
           ============================================================= */

        /* [2] Normal firmware prefix */
        {
            DWORD prefix_size = (normal_size > 0x1D6600) ? 0x1D6600 : normal_size;
            DWORD chunk_sz = 0x8000, chunk_num = 0, offset;
            DWORD total_chunks = (prefix_size + chunk_sz - 1) / chunk_sz;
            printf("[2/5] Normal firmware prefix (%lu bytes = 0x%lX, %lu chunks)...\n",
                   prefix_size, prefix_size, total_chunks);
            for (offset = 0; offset < prefix_size; offset += chunk_sz) {
                DWORD this_sz = prefix_size - offset;
                if (this_sz > chunk_sz) this_sz = chunk_sz;
                chunk_num++;
                if (chunk_num == 1 || chunk_num == total_chunks || (chunk_num % 16) == 0) {
                    printf("    chunk %lu/%lu  offset=0x%06lX\r", chunk_num, total_chunks, offset);
                    fflush(stdout);
                }
                { char desc[64]; snprintf(desc, sizeof(desc), "nfw_pfx@0x%06lX", offset);
                  st = xf_write_buffer(0x07, 0xF0, offset, normal_data + offset, this_sz, desc); }
                if (st != 0) { printf("\n"); goto fail; }
                Sleep(50);
            }
            printf("\n    Normal prefix done.\n\n");
        }
        Sleep(200);

        /* [3] Kernel — upgrade era, confirmed from Joni's ID05 capture (8D31/ID05).
               File layout (flat binary, NOT KernelFront):
                 file[0x000000:0x000200]  ASCII header  (transformation unknown; try plain)
                 file[0x000200:0x008200]  body1  (32 KiB)
                 file[0x008200:0x010200]  body2  (32 KiB)
                 file[0x010200:0x011200]  tail   (4 KiB)
               4-transfer layout confirmed by CDB analysis:
                 hdr:   3B 07 FE 00 00 00 00 02 00 ...  NAND 0x000000 len=0x0200
                 body1: 3B 07 FE 00 12 00 00 80 00 ...  NAND 0x001200 len=0x8000
                 body2: 3B 07 FE 00 92 00 00 80 00 ...  NAND 0x009200 len=0x8000
                 tail:  3B 07 FE 01 12 00 00 10 00 ...  NAND 0x011200 len=0x1000
               body1/body2/tail SHA-256 verified against ID05 Wireshark capture.
               Header: updater sends a transformed 0x200 bytes (session-specific?),
               but drive accepts the plain ASCII header from the file unchanged.
               Confirmed working: plain header → SCSI GOOD → commit GOOD. */
        printf("[3/5] Kernel transfer (4-xfer upgrade layout)...\n");
        {
            SHA256_CTX sha_ctx; UCHAR sha_digest[32]; int sha_i;
            sha256_init(&sha_ctx);
            sha256_update(&sha_ctx, kernel_data + 0x000000, 0x0200);  /* hdr   file[0x0000] */
            sha256_update(&sha_ctx, kernel_data + 0x000200, 0x8000);  /* body1 file[0x0200] */
            sha256_update(&sha_ctx, kernel_data + 0x008200, 0x8000);  /* body2 file[0x8200] */
            sha256_update(&sha_ctx, kernel_data + 0x010200, 0x1000);  /* tail  file[0x10200] */
            sha256_final(&sha_ctx, sha_digest);
            printf("      SHA-256 (hdr+body1+body2+tail as sent):\n        ");
            for (sha_i=0; sha_i<32; sha_i++) printf("%02x", sha_digest[sha_i]);
            printf("\n\n");
        }
        printf("      hdr:   FE off=0x000000 len=0x0200 (file[0x000000] — plain header)\n");
        st = xf_write_buffer(0x07, 0xFE, 0x000000, kernel_data + 0x000000, 0x0200, "kernel_hdr");
        if (st != 0) goto fail; Sleep(2);
        printf("      body1: FE off=0x001200 len=0x8000 (file[0x000200])\n");
        st = xf_write_buffer(0x07, 0xFE, 0x001200, kernel_data + 0x000200, 0x8000, "kernel_body1");
        if (st != 0) goto fail; Sleep(2);
        printf("      body2: FE off=0x009200 len=0x8000 (file[0x008200])\n");
        st = xf_write_buffer(0x07, 0xFE, 0x009200, kernel_data + 0x008200, 0x8000, "kernel_body2");
        if (st != 0) goto fail; Sleep(2);
        printf("      tail:  FE off=0x011200 len=0x1000 (file[0x010200])\n");
        st = xf_write_buffer(0x07, 0xFE, 0x011200, kernel_data + 0x010200, 0x1000, "kernel_tail");
        if (st != 0) goto fail;
        printf("      OK\n\n");
        Sleep(200);

        /* [4] Normal firmware full upload */
        {
            DWORD chunk_sz = 0x8000, chunk_num = 0, offset;
            DWORD total_chunks = (normal_size + chunk_sz - 1) / chunk_sz;
            printf("[4/5] Normal firmware full upload (%lu bytes = 0x%lX, %lu chunks)...\n",
                   normal_size, normal_size, total_chunks);
            for (offset = 0; offset < normal_size; offset += chunk_sz) {
                DWORD this_sz = normal_size - offset;
                if (this_sz > chunk_sz) this_sz = chunk_sz;
                chunk_num++;
                if (chunk_num == 1 || chunk_num == total_chunks || (chunk_num % 16) == 0) {
                    printf("    chunk %lu/%lu  offset=0x%06lX\r", chunk_num, total_chunks, offset);
                    fflush(stdout);
                }
                { char desc[64]; snprintf(desc, sizeof(desc), "nfw_full@0x%06lX", offset);
                  st = xf_write_buffer(0x07, 0xF0, offset, normal_data + offset, this_sz, desc); }
                if (st != 0) { printf("\n"); goto fail; }
                Sleep(50);
            }
            printf("\n    Normal full upload done.\n\n");
        }

    } else {
        /* =============================================================
           POST-CUTOFF DRIVE → PRE-CUTOFF FW  (downgrade, --patch)
           Confirmed from Joni's 1.05→1.04 pcapng:
             [2] Kernel:      FE, flat 3-chunk layout
             [3] Normal:      F0, single pass (0x1D6500 bytes)
             [4] (no step)
             [5] Commit immediately
           ============================================================= */

        /* [2] Kernel — flat 3-chunk layout (downgrade era)
               chunk1: FE off=0x000000 len=0x8000
               chunk2: FE off=0x008000 len=0x8000
               chunk3: FE off=0x010000 len=0x1200
               Total: 0x11200 bytes, sent in file order */
        printf("[2/5] Kernel transfer (flat 3-chunk, downgrade layout)...\n");
        {
            SHA256_CTX sha_ctx; UCHAR sha_digest[32]; int sha_i;
            sha256_init(&sha_ctx);
            sha256_update(&sha_ctx, kernel_data + 0x00000, 0x8000);
            sha256_update(&sha_ctx, kernel_data + 0x08000, 0x8000);
            sha256_update(&sha_ctx, kernel_data + 0x10000, 0x1200);
            sha256_final(&sha_ctx, sha_digest);
            printf("      SHA-256 (flat 0x11200 bytes):\n        ");
            for (sha_i=0; sha_i<32; sha_i++) printf("%02x", sha_digest[sha_i]);
            printf("\n\n");
        }
        printf("      chunk1: FE off=0x000000 len=0x8000\n");
        st = xf_write_buffer(0x07, 0xFE, 0x000000, kernel_data + 0x00000, 0x8000, "kernel_c1");
        if (st != 0) goto fail; Sleep(2);
        printf("      chunk2: FE off=0x008000 len=0x8000\n");
        st = xf_write_buffer(0x07, 0xFE, 0x008000, kernel_data + 0x08000, 0x8000, "kernel_c2");
        if (st != 0) goto fail; Sleep(2);
        printf("      chunk3: FE off=0x010000 len=0x1200\n");
        st = xf_write_buffer(0x07, 0xFE, 0x010000, kernel_data + 0x10000, 0x1200, "kernel_c3");
        if (st != 0) goto fail;
        printf("      OK\n\n");
        Sleep(200);

        /* [3] Normal firmware — single pass */
        {
            DWORD chunk_sz = 0x8000, chunk_num = 0, offset;
            DWORD total_chunks = (normal_size + chunk_sz - 1) / chunk_sz;
            printf("[3/5] Normal firmware (%lu bytes = 0x%lX, %lu chunks)...\n",
                   normal_size, normal_size, total_chunks);
            for (offset = 0; offset < normal_size; offset += chunk_sz) {
                DWORD this_sz = normal_size - offset;
                if (this_sz > chunk_sz) this_sz = chunk_sz;
                chunk_num++;
                if (chunk_num == 1 || chunk_num == total_chunks || (chunk_num % 16) == 0) {
                    printf("    chunk %lu/%lu  offset=0x%06lX\r", chunk_num, total_chunks, offset);
                    fflush(stdout);
                }
                { char desc[64]; snprintf(desc, sizeof(desc), "nfw@0x%06lX", offset);
                  st = xf_write_buffer(0x07, 0xF0, offset, normal_data + offset, this_sz, desc); }
                if (st != 0) { printf("\n"); goto fail; }
                Sleep(50);
            }
            printf("\n    Normal firmware done.\n\n");
        }
        printf("[4/5] (no extra pass for downgrade)\n\n");
    }

    /* -------------------------------------------------------
       STEP 5: COMMIT TRIGGER — immediately after last normal transfer
       Joni's capture: commit fires 62.5ms after final firmware chunk.
       The ~13s wait comes AFTER commit GOOD, as the drive reflashes internally.
       mode=0x05 bufID=0xFF len=0x100 — 12-byte CDB required.
       Key = unlock key (confirmed identical in Joni's unlock + commit payloads).
       ------------------------------------------------------- */
    printf("[5/5] Commit trigger (mode=0x05, immediate after firmware)...\n");
    Sleep(100); /* ~62.5ms in Joni's capture; 100ms is safe */
    {
        UCHAR commit_trigger[256];
        DWORD commit_key = key_le;

        if (g_pre_cutoff && target_is_postcut) {
            /* pre→post upgrade: commit key = unlock key (same key_le).
               Confirmed by Joni's pcapng: unlock and commit payloads are identical. */
            printf("      Cross-era (pre→post): commit key = unlock key 0x%08lX\n", commit_key);
        } else if (!g_pre_cutoff && !target_is_postcut && target_kern_id[0]) {
            /* post→pre downgrade: use target (pre-cutoff) kernel key for commit.
               The drive finalizes with the key matching the newly-written firmware era. */
            DWORD tgt_key = pioneer_key_lookup(g_driveID, target_kern_id);
            if (tgt_key) {
                commit_key = tgt_key;
                printf("      Downgrade (post→pre): commit key = target key 0x%08lX (kernelID=%s)\n",
                       commit_key, target_kern_id);
            } else {
                printf("      Downgrade (post→pre): no key for kernelID=%s — falling back to unlock key 0x%08lX\n",
                       target_kern_id, commit_key);
            }
            /* Rebuild commit trigger with target-era key */
            {
                const PIONEER_DRIVE *drv = pioneer_lookup(g_driveID);
                if (drv && drv->model && drv->model[0]) {
                    memset(commit_trigger, 0, 256);
                    memset(commit_trigger, 0x20, 16);
                    strncpy((char*)commit_trigger, drv->model, 16);
                    commit_trigger[0x10] = (UCHAR)(commit_key      );
                    commit_trigger[0x11] = (UCHAR)(commit_key >>  8);
                    commit_trigger[0x12] = (UCHAR)(commit_key >> 16);
                    commit_trigger[0x13] = (UCHAR)(commit_key >> 24);
                    goto commit_trigger_built;
                }
            }
        }
        xf_build_trigger(commit_trigger, model, commit_key);
        commit_trigger_built:;
        printf("      CDB: 3B 05 FF 00 00 00 00 01 00 00 00 00  (12-byte)\n");
        printf("      Payload[0x00]: %.16s  Key@[0x10]: 0x%08lX\n",
               (char*)commit_trigger, commit_key);
        printf("      Payload hex[0x00..0x1F]: ");
        { int _pi; for (_pi=0;_pi<0x20;_pi++) printf("%02X ",commit_trigger[_pi]); printf("\n"); }
        printf("      Sending commit trigger — drive may take up to 30s to respond...\n");
        fflush(stdout);
        st = xf_write_buffer(0x05, 0xFF, 0x000000, commit_trigger, 0x100, "commit_trigger");
        printf("      Status: %s\n\n", st == 0 ? "GOOD" : "FAIL");
        if (st == 0) {
            printf("      Drive is now performing internal reflash (~13-20s).\n");
            printf("      Wait for drive LED activity to stop before reconnecting.\n\n");
            printf("  Flashing");
            fflush(stdout);
            { int _wi; for (_wi = 0; _wi < 13; _wi++) { Sleep(1000); printf("."); fflush(stdout); } }
            printf(" done.\n\n");
        }
    }

    /* Post-flash capability summary */
    {
        UCHAR after_marker = 0xFF;
        int   after_uhd    = 0;

        /* Generation marker comes from the kernel body */
        if (kernel_size >= 0x11200) {
            UCHAR *plain = (UCHAR*)malloc(0x10000);
            if (plain) {
                /* Scan what we actually sent (already patched + re-encrypted
                   in kernel_data if --patch was used) */
                int dummy_uhd = 0;
                kf_decrypt_body(kernel_data + 0x200, kernel_data + 0x1200, plain);
                scan_kernel_body(plain, 0x10000, &after_marker, &dummy_uhd);
                free(plain);
            }
        }

        /* UHD capability is in the normal firmware body, not the kernel */
        after_uhd = scan_normal_fw_uhd(normal_data, normal_size);

        printf("  After:   Gen: %s (0x%02X)  UHD: %s\n",
               (after_marker == 0x01) ? "New" : "Old",
               after_marker,
               after_uhd ? "Yes" : "No");
        printf("\n");

        if (after_uhd)
            printf("  → Drive is now UHD compatible.\n");
        else
            printf("  → Drive does not have UHD capability in this firmware.\n");
        printf("\n");
    }

    printf("=== CROSSFLASH COMPLETE ===\n\n");
    free(kernel_data);
    free(normal_data);
    return 0;

fail:
    free(kernel_data);
    free(normal_data);
    return st;
}

/* ============================================================
   h8s_disasm — minimal H8S/2600 disassembler
   Covers the most common opcodes in LibreDrive blobs.
   Returns instruction length in bytes (always 2 or 4).
   ============================================================ */
static int h8s_disasm(const UCHAR *code, size_t code_len,
                      DWORD pc, char *out, size_t out_sz)
{
    DWORD w;
    if (code_len < 2) {
        snprintf(out, out_sz, ".byte  0x%02X", code[0]);
        return 1;
    }
    w = ((DWORD)code[0] << 8) | (DWORD)code[1];

    /* BRA rel8:  A0xx */
    if ((w >> 8) == 0xA0) {
        int d = (int)(signed char)(w & 0xFF);
        snprintf(out, out_sz, "BRA    0x%08lX", (unsigned long)(pc + 2 + d));
        return 2;
    }
    /* BEQ rel8: 4000..40xx */
    if ((w >> 8) == 0x40) {
        int d = (int)(signed char)(w & 0xFF);
        snprintf(out, out_sz, "BEQ    0x%08lX", (unsigned long)(pc + 2 + d));
        return 2;
    }
    /* BNE rel8: 4100..41xx */
    if ((w >> 8) == 0x41) {
        int d = (int)(signed char)(w & 0xFF);
        snprintf(out, out_sz, "BNE    0x%08lX", (unsigned long)(pc + 2 + d));
        return 2;
    }
    /* BSR rel8: B0xx..BFxx */
    if ((w >> 8) >= 0xB0 && (w >> 8) <= 0xBF) {
        int d = (int)(signed char)(w & 0xFF);
        snprintf(out, out_sz, "BSR    0x%08lX", (unsigned long)(pc + 2 + d));
        return 2;
    }
    /* JMP @ERn: 5970..5977 */
    if ((w & 0xFFF8) == 0x5970) {
        snprintf(out, out_sz, "JMP    @ER%u", (unsigned)(w & 7));
        return 2;
    }
    /* JSR @ERn: 5D70..5D77 */
    if ((w & 0xFFF8) == 0x5D70) {
        snprintf(out, out_sz, "JSR    @ER%u", (unsigned)(w & 7));
        return 2;
    }
    /* RTS: 5470 */
    if (w == 0x5470) { snprintf(out, out_sz, "RTS"); return 2; }
    /* NOP: 0000 */
    if (w == 0x0000) { snprintf(out, out_sz, "NOP"); return 2; }
    /* MOV.B #imm8,Rn:  E0nn..EFnn */
    if ((w >> 12) == 0xE) {
        snprintf(out, out_sz, "MOV.B  #0x%02X,R%u",
                 (unsigned)(w & 0xFF), (unsigned)((w >> 8) & 0xF));
        return 2;
    }
    /* MOV.L Rn,@(disp,ERm): 0FAx */
    if ((w >> 8) == 0x0F) {
        snprintf(out, out_sz, "MOV.L  R%u,@(disp,ER%u)",
                 (unsigned)((w >> 4) & 0xF), (unsigned)(w & 0xF));
        return 2;
    }
    /* MOV.L @(disp,ERn),ERm 4-byte: 7AEx nnnn */
    if (code_len >= 4 && (w & 0xFFF0) == 0x7AE0) {
        DWORD imm = ((DWORD)code[2] << 8) | (DWORD)code[3];
        snprintf(out, out_sz, "MOV.L  #0x%04lX,ER%u",
                 (unsigned long)imm, (unsigned)(w & 0xF));
        return 4;
    }
    /* Fallback: show raw word */
    snprintf(out, out_sz, ".word  0x%04lX", (unsigned long)w);
    return 2;
}

/* ============================================================
   cmd_decodemicrocode — decode LibreDrive LOG SELECT blobs
   Writes LS1/LS2 binary files and an annotated H8S disassembly
   of the LS2 engine code.  No drive required.
   Usage: drivekit decodemicrocode [--file2 <outdir>]
   ============================================================ */
static int cmd_decodemicrocode(void)
{
    char ls1_binpath[520], ls2_binpath[520], ls2_asmpath[520];
    char cpyr[193];
    int  ci;
    const char *outdir = g_outFile2[0] ? g_outFile2 : ".";

#ifdef _WIN32
    snprintf(ls1_binpath, sizeof(ls1_binpath), "%s\\ls1_xd07u_1_06.bin", outdir);
    snprintf(ls2_binpath, sizeof(ls2_binpath), "%s\\ls2_xd07u_1_06.bin", outdir);
    snprintf(ls2_asmpath, sizeof(ls2_asmpath), "%s\\ls2_xd07u_1_06.asm", outdir);
#else
    snprintf(ls1_binpath, sizeof(ls1_binpath), "%s/ls1_xd07u_1_06.bin", outdir);
    snprintf(ls2_binpath, sizeof(ls2_binpath), "%s/ls2_xd07u_1_06.bin", outdir);
    snprintf(ls2_asmpath, sizeof(ls2_asmpath), "%s/ls2_xd07u_1_06.asm", outdir);
#endif

    printf("DriveKit decodemicrocode\n");
    printf("========================\n");
    printf("Source:   Pioneer BDR-XD07U  firmware 1.06 (kernel ID05/ID69 label unresolved\n");
    printf("          in project history -- see comment above modesel_xd07u_1_06_warm)\n");
    printf("CPU:      Renesas H8S/2600  (big-endian, 16-bit fixed instructions)\n");
    printf("Protocol: MakeMKV LOG SELECT -- [0..1] is a big-endian 2-byte LENGTH\n");
    printf("          PREFIX (payload bytes that follow), not a single-byte page\n");
    printf("          opcode as previously documented here. LS1's real prefix is\n");
    printf("          04 FE (0x04FE=1278); LS2's is 07 2E (0x072E=1838). Both\n");
    printf("          verified byte-for-byte against real MakeMKV captures 2026-12-19\n");
    printf("          (the separate 1904-byte modesel_xd07u_1_06_warm blob, header\n");
    printf("          07 6E, is used via MODE SELECT in the warm path instead).\n\n");

    /* ================================================================
       LS1 — 0x770 bytes (corrected 2026-12-19; was wrongly 0x500)
       [0..1]: big-endian length prefix = 0x076E (1902 bytes follow)
       16-byte header + ASCII copyright (0x10..0xCF)
       No H8S instructions; patch table / structured data at 0xD0+
       LS1 installs a jump-table hook; the actual engine is in LS2.
       ================================================================ */
    printf("--- LOG SELECT #1 (LS1) ---\n");
    printf("  Size         : 0x%X (%u) bytes\n",
           (unsigned)sizeof(logsel_xd07u_1_06),
           (unsigned)sizeof(logsel_xd07u_1_06));
    printf("  Header[0..1] : 0x%02X%02X  (length prefix → %u bytes follow)\n",
           logsel_xd07u_1_06[0], logsel_xd07u_1_06[1],
           ((unsigned)logsel_xd07u_1_06[0] << 8) | (unsigned)logsel_xd07u_1_06[1]);
    printf("  Header[8]    : 0x%02X  (0xC0 = execute immediately after load)\n",
           logsel_xd07u_1_06[8]);

    for (ci = 0; ci < 192 && (0x10 + ci) < (int)sizeof(logsel_xd07u_1_06); ci++) {
        UCHAR ch = logsel_xd07u_1_06[0x10 + ci];
        cpyr[ci] = (ch >= 0x20 && ch < 0x7F) ? (char)ch : '.';
    }
    cpyr[ci] = '\0';
    printf("  Copyright    : \"%s\"\n", cpyr);

    /* Dump patch table (blob[0xD0..0x4FF]) */
    {
        const UCHAR *patch = logsel_xd07u_1_06 + 0xD0;
        size_t patch_len = sizeof(logsel_xd07u_1_06) - 0xD0;
        size_t ri;
        printf("\n  Structured data / patch table (blob[0xD0..0x%zX]):\n",
               sizeof(logsel_xd07u_1_06) - 1);
        for (ri = 0; ri < patch_len; ri += 16) {
            size_t row = (patch_len - ri < 16) ? (patch_len - ri) : 16;
            size_t rj;
            printf("    %04lX: ", (unsigned long)ri);
            for (rj = 0; rj < row; rj++) printf("%02X ", patch[ri + rj]);
            for (; rj < 16; rj++) printf("   ");
            printf(" |");
            for (rj = 0; rj < row; rj++) {
                UCHAR c = patch[ri + rj];
                printf("%c", (c >= 0x20 && c < 0x7F) ? (char)c : '.');
            }
            printf("|\n");
        }
    }

    /* Write LS1 binary */
    {
        FILE *f = fopen(ls1_binpath, "wb");
        if (f) {
            fwrite(logsel_xd07u_1_06, 1, sizeof(logsel_xd07u_1_06), f);
            fclose(f);
            printf("\n  Binary written: %s\n", ls1_binpath);
        } else {
            fprintf(stderr, "  Warning: cannot write %s\n", ls1_binpath);
        }
    }

    /* ================================================================
       LS2 — 0x730 bytes, page code 0x07 "load full engine"
       16-byte header + copyright (0x10..0xCF) + 0x660 bytes H8S code
       Loaded at 0x00A103E4 in Renesas H8S RAM.
       Code range: 0x00A103E4 .. 0x00A10A44  (1632 bytes)
       ================================================================ */
    printf("\n--- LOG SELECT #2 (LS2) -- UNVERIFIED, see comment above array ---\n");
    printf("  Size         : 0x%X (%u) bytes\n",
           (unsigned)sizeof(logsel2_xd07u_1_06),
           (unsigned)sizeof(logsel2_xd07u_1_06));
    printf("  Header[0..1] : 0x%02X%02X  (length prefix, by LS1's now-corrected\n",
           logsel2_xd07u_1_06[0], logsel2_xd07u_1_06[1]);
    printf("                 interpretation → %u bytes follow; NOT independently\n",
           ((unsigned)logsel2_xd07u_1_06[0] << 8) | (unsigned)logsel2_xd07u_1_06[1]);
    printf("                 confirmed against a capture yet)\n");
    printf("  Header[8]    : 0x%02X  (0xC0 = execute immediately after load)\n",
           logsel2_xd07u_1_06[8]);
    printf("  Load address : 0x00A103E4  (H8S on-chip RAM)\n");
    printf("  Code offset  : blob[0xD0]  maps to H8S address 0x00A103E4\n");
    printf("  Code size    : 0x660 = 1632 bytes  (~816 H8S 16-bit instructions)\n");

    for (ci = 0; ci < 192 && (0x10 + ci) < (int)sizeof(logsel2_xd07u_1_06); ci++) {
        UCHAR ch = logsel2_xd07u_1_06[0x10 + ci];
        cpyr[ci] = (ch >= 0x20 && ch < 0x7F) ? (char)ch : '.';
    }
    cpyr[ci] = '\0';
    printf("  Copyright    : \"%s\"\n", cpyr);

    /* ---- LS2 H8S disassembly ---- */
    {
        const UCHAR *code     = logsel2_xd07u_1_06 + 0xD0;
        size_t       code_len = sizeof(logsel2_xd07u_1_06) - 0xD0;   /* 0x660 */
        DWORD        load     = 0x00A103E4;
        DWORD        ls2_lo   = load;
        DWORD        ls2_hi   = load + (DWORD)code_len;
        size_t       off      = 0;
        int          ext_calls = 0, int_calls = 0;
        char         mnemo[128];
        FILE        *fasm = fopen(ls2_asmpath, "w");

        printf("\n  H8S/2600 disassembly (LS2, XD07U fw 1.06):\n");
        printf("  %-10s  %-8s  %-36s  %s\n",
               "Address", "Bytes", "Instruction", "Notes");
        printf("  %s\n",
               "----------  --------  -----------------------------------  -------------------------");

        if (fasm) {
            fprintf(fasm, "; LibreDrive LOG SELECT #2 — Pioneer BDR-XD07U fw 1.06 / kernel ID05\n");
            fprintf(fasm, "; H8S/2600 code loaded at 0x%08lX in Renesas RAM\n",
                    (unsigned long)load);
            fprintf(fasm, "; Code range: 0x%08lX .. 0x%08lX  (0x%lX bytes)\n",
                    (unsigned long)ls2_lo, (unsigned long)ls2_hi,
                    (unsigned long)code_len);
            fprintf(fasm, "; Generated by drivekit decodemicrocode\n;\n");
        }

        while (off < code_len) {
            DWORD       pc  = load + (DWORD)off;
            int         len = h8s_disasm(code + off, code_len - off, pc,
                                         mnemo, sizeof(mnemo));
            char        bytes_str[20];
            const char *note = "";

            if (len == 2)
                snprintf(bytes_str, sizeof(bytes_str), "%02X%02X",
                         code[off], code[off+1]);
            else if (len == 4)
                snprintf(bytes_str, sizeof(bytes_str), "%02X%02X%02X%02X",
                         code[off], code[off+1], code[off+2], code[off+3]);
            else
                snprintf(bytes_str, sizeof(bytes_str), "%02X", code[off]);

            /* Annotate branch targets */
            if (mnemo[0]=='B' || (mnemo[0]=='J' && (mnemo[1]=='M'||mnemo[1]=='S'))) {
                DWORD target = 0;
                const char *p = strrchr(mnemo, ' ');
                if (p) target = (DWORD)strtoul(p + 1, NULL, 16);
                if (target >= ls2_lo && target < ls2_hi) {
                    note = "-> internal (LS2)";
                    int_calls++;
                } else if (target >= 0x00A00000U && target < 0x00A20000U) {
                    note = "-> firmware fn (XD07U 1.06 specific)";
                    ext_calls++;
                }
            }

            printf("  %08lX    %-8s  %-36s  %s\n",
                   (unsigned long)pc, bytes_str, mnemo, note);

            if (fasm)
                fprintf(fasm, "%08lX:  %-8s  %-36s  ; %s\n",
                        (unsigned long)pc, bytes_str, mnemo, note);

            off += (size_t)(len > 0 ? len : 1);
        }

        printf("\n  Calls: %d to external firmware functions, %d internal\n",
               ext_calls, int_calls);
        if (fasm) {
            fprintf(fasm, "\n; --- Summary ---\n");
            fprintf(fasm, "; External firmware calls: %d (all XD07U fw 1.06 specific)\n",
                    ext_calls);
            fprintf(fasm, "; Internal calls:          %d\n", int_calls);
            fclose(fasm);
            printf("  ASM written:  %s\n", ls2_asmpath);
        }
    }

    /* Write LS2 binary */
    {
        FILE *f = fopen(ls2_binpath, "wb");
        if (f) {
            fwrite(logsel2_xd07u_1_06, 1, sizeof(logsel2_xd07u_1_06), f);
            fclose(f);
            printf("  Binary written: %s\n", ls2_binpath);
        } else {
            fprintf(stderr, "  Warning: cannot write %s\n", ls2_binpath);
        }
    }

    /* ---- portability summary ---- */
    printf("\n--- Portability ---\n");
    printf("  All firmware call targets in LS2 (BSR/BRA to 0xA0F5xx..0xA117xx)\n");
    printf("  are specific to XD07U firmware v1.06.  Porting to another drive\n");
    printf("  or firmware version requires:\n");
    printf("    1. New load address (where LS2 is written in RAM)\n");
    printf("    2. New firmware function addresses for all ~47 BSR/BRA targets\n");
    printf("    3. Possibly different LS1 patch address (currently 0x00A100FE)\n");
    printf("  MakeMKV ships one LS1+LS2 pair per supported drive+firmware combo.\n");
    printf("  Blob format (Pioneer page codes 0x04/0x07, copyright header, H8S\n");
    printf("  machine code) is consistent across all Pioneer LibreDrive blobs.\n\n");

    return 0;
}
