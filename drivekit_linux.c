/*
 * drivekit_linux.c -- Linux back end for DriveKit.
 *
 * drivekit.c is built UNMODIFIED on Linux; its Win32 calls are satisfied by
 * the shim headers in compat/ (declarations) and by this file (behaviour).
 *
 * STATUS
 *   Phase 1: everything the OFFLINE commands need (decryptkernel, decodenormal,
 *            scankey, disasm, pcapbrowse, ...).
 *   Phase 2: live drive access via SG_IO (see "Drive access" below).  Verified
 *            against a fake kernel handler (tests/fake_sgio.c, `make test`);
 *            NOT yet verified on real hardware.
 */
#define _GNU_SOURCE
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <dirent.h>
#include <fcntl.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#include <scsi/sg.h>

#include <stdarg.h>
#undef printf
#undef fprintf
#undef sprintf
#undef snprintf

/* ---- printf family with Windows (LLP64) %l semantics ----
 * Rewrites %[flags][width][.prec]l{u,x,X,d,i} -> same without the 'l'
 * (a lone 'l', not 'll'), so 32-bit DWORD values print correctly.        */
static void dk_fix_fmt(const char *in, char *out, size_t cap)
{
    size_t o = 0;
    while (*in && o + 1 < cap) {
        if (*in != '%') { out[o++] = *in++; continue; }
        out[o++] = *in++;                       /* '%' */
        if (*in == '%') { out[o++] = *in++; continue; }
        while (*in && strchr("-+ #0123456789.*", *in) && o + 1 < cap)
            out[o++] = *in++;                   /* flags/width/precision */
        if (in[0] == 'l' && in[1] != 'l' && in[1] && strchr("uxXdi", in[1]))
            in++;                               /* drop the single 'l'   */
    }
    out[o] = 0;
}

#define DK_FMT_BUF 2048
static int dk_vformat(int kind, void *dst, size_t n, const char *fmt, va_list ap)
{
    char f[DK_FMT_BUF];
    dk_fix_fmt(fmt, f, sizeof(f));
    switch (kind) {
    case 0:  return vprintf(f, ap);
    case 1:  return vfprintf((FILE *)dst, f, ap);
    case 2:  return vsprintf((char *)dst, f, ap);
    default: return vsnprintf((char *)dst, n, f, ap);
    }
}
int dk_printf(const char *fmt, ...)
{ va_list ap; int r; va_start(ap, fmt); r = dk_vformat(0, NULL, 0, fmt, ap); va_end(ap); return r; }
int dk_fprintf(FILE *fp, const char *fmt, ...)
{ va_list ap; int r; va_start(ap, fmt); r = dk_vformat(1, fp, 0, fmt, ap); va_end(ap); return r; }
int dk_sprintf(char *b, const char *fmt, ...)
{ va_list ap; int r; va_start(ap, fmt); r = dk_vformat(2, b, 0, fmt, ap); va_end(ap); return r; }
int dk_snprintf(char *b, size_t n, const char *fmt, ...)
{ va_list ap; int r; va_start(ap, fmt); r = dk_vformat(3, b, n, fmt, ap); va_end(ap); return r; }

static DWORD g_last_error = 0;

DWORD GetLastError(void) { return g_last_error; }

void Sleep(DWORD ms)
{
    struct timespec ts;
    ts.tv_sec  = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) { }
}

DWORD GetTickCount(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (DWORD)((uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u);
}

/* Path of the running executable (used to find drives.json beside it). */
DWORD GetModuleFileNameA(HANDLE mod, char *buf, DWORD size)
{
    ssize_t n;
    (void)mod;
    if (!buf || !size) return 0;
    n = readlink("/proc/self/exe", buf, size - 1);
    if (n < 0) { buf[0] = 0; return 0; }
    buf[n] = 0;
    return (DWORD)n;
}

/* `makeasm` lives in drivekit_functions.c, which needs headers that are not
 * in the repository yet.  Weak stub: the real definition wins if linked.  */
__attribute__((weak))
int dk_functions_export(const char *firmware, const char *listing,
                        const char *index, const char *summary)
{
    (void)firmware; (void)listing; (void)index; (void)summary;
    fprintf(stderr, "makeasm: not available in this build "
                    "(drivekit_functions.c not linked).\n");
    return 1;
}

/* Linux terminals are UTF-8 already. */
BOOL SetConsoleOutputCP(unsigned cp) { (void)cp; return TRUE; }

/* Linux terminals interpret ANSI escape codes natively -- no console mode
   dance needed like on Windows, so these are harmless no-ops. */
HANDLE GetStdHandle(DWORD nStdHandle) { (void)nStdHandle; return (HANDLE)(intptr_t)1; }
BOOL   GetConsoleMode(HANDLE h, DWORD *mode) { (void)h; if(mode) *mode=0; return TRUE; }
BOOL   SetConsoleMode(HANDLE h, DWORD mode)  { (void)h; (void)mode; return TRUE; }

/* ---- Ctrl+C (used by ripuhd) ---- */
static PHANDLER_ROUTINE g_ctrl_handler;
static void dk_sigint(int sig)
{
    (void)sig;
    if (g_ctrl_handler) g_ctrl_handler(CTRL_C_EVENT);
}
BOOL SetConsoleCtrlHandler(PHANDLER_ROUTINE fn, BOOL add)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    if (add) { g_ctrl_handler = fn; sa.sa_handler = dk_sigint; }
    else     { g_ctrl_handler = NULL; sa.sa_handler = SIG_DFL; }
    sigemptyset(&sa.sa_mask);
    return sigaction(SIGINT, &sa, NULL) == 0;
}

/* ---- Firmware-folder scan: FindFirstFileA & friends ----
 * drivekit.c passes "<dir>\*.*".  We strip the wildcard tail, accept either
 * separator, and iterate the directory (everything matches "*.*").        */
typedef struct { DIR *d; } dk_find;

HANDLE FindFirstFileA(LPCSTR pattern, WIN32_FIND_DATAA *fd)
{
    char dir[MAX_PATH];
    size_t n;
    dk_find *f;
    strncpy(dir, pattern, sizeof(dir) - 1);
    dir[sizeof(dir) - 1] = 0;
    n = strlen(dir);
    while (n && dir[n - 1] != '\\' && dir[n - 1] != '/') n--;   /* drop mask */
    if (n) dir[n - 1] = 0; else strcpy(dir, ".");
    { size_t i; for (i = 0; dir[i]; i++) if (dir[i] == '\\') dir[i] = '/'; }
    f = (dk_find *)calloc(1, sizeof(*f));
    if (!f) return INVALID_HANDLE_VALUE;
    f->d = opendir(dir[0] ? dir : ".");
    if (!f->d) { free(f); g_last_error = 3; return INVALID_HANDLE_VALUE; }
    if (!FindNextFileA((HANDLE)f, fd)) {
        FindClose((HANDLE)f);
        g_last_error = 2;
        return INVALID_HANDLE_VALUE;
    }
    return (HANDLE)f;
}

BOOL FindNextFileA(HANDLE h, WIN32_FIND_DATAA *fd)
{
    dk_find *f = (dk_find *)h;
    struct dirent *e;
    if (!f || !f->d) return FALSE;
    while ((e = readdir(f->d)) != NULL) {
        memset(fd, 0, sizeof(*fd));
        strncpy(fd->cFileName, e->d_name, sizeof(fd->cFileName) - 1);
        fd->dwFileAttributes = (e->d_type == DT_DIR) ? FILE_ATTRIBUTE_DIRECTORY : 0;
        return TRUE;
    }
    return FALSE;
}

BOOL FindClose(HANDLE h)
{
    dk_find *f = (dk_find *)h;
    if (!f) return FALSE;
    if (f->d) closedir(f->d);
    free(f);
    return TRUE;
}

/* ======================================================================
 * Drive access (phase 2): SG_IO pass-through
 *
 * drivekit.c identifies a drive by ONE LETTER ("drivekit info D") and scans
 * A:..Z: for CD-ROM class drives.  We keep that interface unchanged by
 * mapping letters onto optical devices:
 *
 *      first drive  /dev/sr0 -> D:      second /dev/sr1 -> E:   ...
 *
 * Override / pin the list with  DK_DEVICES=/dev/sr1:/dev/sg3  (colon
 * separated; first entry = D:).  The mapping is recomputed on every call, so
 * a drive that re-enumerates after a reflash is found again.  With several
 * drives, letters follow device order -- check the "[linux] D: = ..." line
 * printed the first time each device is opened.
 * ====================================================================== */
#define DK_FIRST_LETTER 'D'
#define DK_MAX_DEVS     ('Z' - DK_FIRST_LETTER + 1)
#define DK_DEVPATH_MAX  96

static int dk_sr_cmp(const void *a, const void *b)
{
    const char *x = (const char *)a, *y = (const char *)b;
    int nx = atoi(x + strlen("/dev/sr")), ny = atoi(y + strlen("/dev/sr"));
    return nx - ny;
}

/* Fill paths[] with the optical devices to expose as D:, E:, ... */
static int dk_find_devices(char paths[][DK_DEVPATH_MAX], int max)
{
    const char *env = getenv("DK_DEVICES");
    int n = 0;

    if (env && *env) {
        char tmp[DK_DEVPATH_MAX * 4];
        char *tok, *save = NULL;
        strncpy(tmp, env, sizeof(tmp) - 1);
        tmp[sizeof(tmp) - 1] = 0;
        for (tok = strtok_r(tmp, ":", &save); tok && n < max;
             tok = strtok_r(NULL, ":", &save)) {
            strncpy(paths[n], tok, DK_DEVPATH_MAX - 1);
            paths[n][DK_DEVPATH_MAX - 1] = 0;
            n++;
        }
        return n;
    }

    {
        DIR *d = opendir("/dev");
        struct dirent *e;
        if (!d) return 0;
        while ((e = readdir(d)) != NULL && n < max) {
            const char *nm = e->d_name;
            size_t i;
            if (strncmp(nm, "sr", 2) != 0 || !nm[2]) continue;
            for (i = 2; nm[i]; i++) if (!isdigit((unsigned char)nm[i])) break;
            if (nm[i]) continue;
            snprintf(paths[n], DK_DEVPATH_MAX, "/dev/%s", nm);
            n++;
        }
        closedir(d);
        qsort(paths, (size_t)n, DK_DEVPATH_MAX, dk_sr_cmp);
    }
    return n;
}

static DWORD dk_errno_to_win(int e)
{
    switch (e) {
    case EACCES: case EPERM: return 5;     /* ERROR_ACCESS_DENIED  */
    case ENOENT: case ENXIO: case ENODEV: return 2;   /* FILE_NOT_FOUND */
    case EBUSY:  return 32;                /* ERROR_SHARING_VIOLATION */
    case ETIMEDOUT: return 1460;           /* ERROR_TIMEOUT        */
    case EINVAL: return 87;                /* ERROR_INVALID_PARAMETER */
    default:     return 1117;              /* ERROR_IO_DEVICE      */
    }
}

DWORD GetDriveTypeA(LPCSTR root)
{
    char paths[DK_MAX_DEVS][DK_DEVPATH_MAX];
    int  n, idx;
    int  c = root ? toupper((unsigned char)root[0]) : 0;
    if (c < DK_FIRST_LETTER || c > 'Z') return DRIVE_UNKNOWN;
    n   = dk_find_devices(paths, (int)DK_MAX_DEVS);
    idx = c - DK_FIRST_LETTER;
    return idx < n ? DRIVE_CDROM : DRIVE_UNKNOWN;
}

/* fd is stored as (fd + 1) so a valid handle is never NULL or -1. */
#define DK_H2FD(h) ((int)((intptr_t)(h)) - 1)
#define DK_FD2H(fd) ((HANDLE)(intptr_t)((fd) + 1))

HANDLE CreateFileA(LPCSTR name, DWORD access, DWORD share, void *sec,
                   DWORD disp, DWORD flags, HANDLE tmpl)
{
    char paths[DK_MAX_DEVS][DK_DEVPATH_MAX];
    static char announced[DK_MAX_DEVS][DK_DEVPATH_MAX];
    int  n, idx, fd, c;
    (void)access; (void)share; (void)sec; (void)disp; (void)flags; (void)tmpl;

    /* drivekit.c opens "\\.\X:" (X = drive letter) */
    if (!name || strncmp(name, "\\\\.\\", 4) != 0 || !name[4]) {
        g_last_error = 2; return INVALID_HANDLE_VALUE;
    }
    c = toupper((unsigned char)name[4]);
    if (c < DK_FIRST_LETTER || c > 'Z') { g_last_error = 2; return INVALID_HANDLE_VALUE; }
    n = dk_find_devices(paths, (int)DK_MAX_DEVS);
    idx = c - DK_FIRST_LETTER;
    if (idx >= n) {
        fprintf(stderr, "[linux] no optical drive mapped to %c: "
                        "(found %d; letters start at %c:)\n", c, n, DK_FIRST_LETTER);
        g_last_error = 2; return INVALID_HANDLE_VALUE;
    }

    /* O_NONBLOCK: lets sr devices open with an empty tray / no medium. */
    fd = open(paths[idx], O_RDWR | O_NONBLOCK);
    if (fd < 0 && (errno == EACCES || errno == EROFS)) {
        fd = open(paths[idx], O_RDONLY | O_NONBLOCK);
        if (fd >= 0)
            fprintf(stderr, "[linux] %s opened read-only: write-type commands will be "
                            "refused. Run as root (sudo).\n", paths[idx]);
    }
    if (fd < 0) {
        int e = errno;
        fprintf(stderr, "[linux] cannot open %s: %s%s\n", paths[idx], strerror(e),
                (e == EACCES || e == EPERM)
                  ? "\n        run as root, or add yourself to the 'cdrom' group"
                  : "");
        g_last_error = dk_errno_to_win(e);
        return INVALID_HANDLE_VALUE;
    }
    if (strcmp(announced[idx], paths[idx]) != 0) {
        strcpy(announced[idx], paths[idx]);
        fprintf(stderr, "[linux] %c: = %s\n", c, paths[idx]);
    }
    return DK_FD2H(fd);
}

BOOL CloseHandle(HANDLE h)
{
    int fd = DK_H2FD(h);
    if (fd < 0) return FALSE;
    return close(fd) == 0;
}

/* One-time hint when a big transfer is rejected by the block layer. */
static void dk_hint_transfer_limit(int fd, unsigned len)
{
    static int told;
    struct stat st;
    char p[128], v[32];
    FILE *f;
    if (told || fstat(fd, &st) != 0 || !S_ISBLK(st.st_mode)) return;
    snprintf(p, sizeof(p), "/sys/dev/block/%u:%u/queue/max_sectors_kb",
             major(st.st_rdev), minor(st.st_rdev));
    f = fopen(p, "r");
    if (!f) return;
    if (fgets(v, sizeof(v), f)) {
        told = 1;
        fprintf(stderr, "[linux] transfer of %u bytes was rejected; device limit "
                        "max_sectors_kb = %s"
                        "        (raise it with: echo <KB> > %s, up to "
                        "max_hw_sectors_kb)\n", len, v, p);
    }
    fclose(f);
}

BOOL DeviceIoControl(HANDLE h, DWORD code, void *in, DWORD inLen,
                     void *out, DWORD outLen, DWORD *ret, void *ovl)
{
    SCSI_PASS_THROUGH_DIRECT *sp = (SCSI_PASS_THROUGH_DIRECT *)in;
    unsigned char *sense_dst;
    struct sg_io_hdr hdr;
    int fd = DK_H2FD(h);
    (void)out; (void)outLen; (void)ovl;
    if (ret) *ret = 0;

    if (code != IOCTL_SCSI_PASS_THROUGH_DIRECT || !sp || inLen < sizeof(*sp) || fd < 0) {
        g_last_error = ERROR_NOT_SUPPORTED;
        return FALSE;
    }

    memset(&hdr, 0, sizeof(hdr));
    hdr.interface_id = 'S';
    switch (sp->DataIn) {
    case SCSI_IOCTL_DATA_IN:  hdr.dxfer_direction = SG_DXFER_FROM_DEV; break;
    case SCSI_IOCTL_DATA_OUT: hdr.dxfer_direction = SG_DXFER_TO_DEV;   break;
    default:                  hdr.dxfer_direction = SG_DXFER_NONE;     break;
    }
    hdr.cmd_len = sp->CdbLength;
    hdr.cmdp    = sp->Cdb;
    if (hdr.dxfer_direction != SG_DXFER_NONE) {
        hdr.dxfer_len = sp->DataTransferLength;
        hdr.dxferp    = sp->DataBuffer;
    }
    sense_dst   = (unsigned char *)in + sp->SenseInfoOffset;
    hdr.mx_sb_len = sp->SenseInfoLength;
    hdr.sbp       = sense_dst;
    memset(sense_dst, 0, sp->SenseInfoLength);
    hdr.timeout = (sp->TimeOutValue ? sp->TimeOutValue : 30) * 1000u;  /* ms */

    if (ioctl(fd, SG_IO, &hdr) < 0) {
        int e = errno;
        if (e == EPERM || e == EACCES) {
            /* The kernel refuses many raw/vendor SCSI commands to
               unprivileged users before they reach the drive, so what the
               tool then reports is not an answer from the drive itself. */
            static int warned;
            if (!warned) {
                warned = 1;
                fprintf(stderr,
                    "[linux] the kernel refused a SCSI command (%s).\n"
                    "        Run DriveKit as root (sudo); results without root are not reliable.\n",
                    strerror(e));
            }
        }
        if (e == EINVAL || e == EIO || e == ENOMEM)
            dk_hint_transfer_limit(fd, sp->DataTransferLength);
        g_last_error = dk_errno_to_win(e);
        return FALSE;
    }

    /* Transport-level failure (no SCSI status to report). */
    if (hdr.host_status) {
        g_last_error = (hdr.host_status == 0x03 /* DID_TIME_OUT */) ? 1460 : 1117;
        return FALSE;
    }
    switch (hdr.driver_status & 0x0F) {
    case 5: /* DRIVER_INVALID */ case 6: /* DRIVER_TIMEOUT */ case 7: /* DRIVER_HARD */
        g_last_error = ((hdr.driver_status & 0x0F) == 6) ? 1460 : 1117;
        return FALSE;
    default: break;   /* OK / SENSE (= CHECK CONDITION, a normal result) */
    }

    sp->ScsiStatus = hdr.status;
    sp->DataTransferLength = sp->DataTransferLength >= (ULONG)hdr.resid
                           ? sp->DataTransferLength - (ULONG)hdr.resid : 0;
    return TRUE;
}

/* NULL -> send_scsi() falls back to its direct blocking call. */
HANDLE CreateThread(void *attr, size_t stack, LPTHREAD_START_ROUTINE fn,
                    LPVOID arg, DWORD flags, DWORD *tid)
{
    (void)attr; (void)stack; (void)fn; (void)arg; (void)flags; (void)tid;
    return NULL;
}

DWORD WaitForSingleObject(HANDLE h, DWORD ms)
{
    (void)h; (void)ms;
    return WAIT_OBJECT_0;
}

