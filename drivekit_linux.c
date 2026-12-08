/*
 * drivekit_linux.c -- Linux back end for DriveKit.
 *
 * drivekit.c is built UNMODIFIED on Linux; its Win32 calls are satisfied by
 * the shim headers in compat/ (declarations) and by this file (behaviour).
 *
 * STATUS
 *   Phase 1 (this file): everything needed for the OFFLINE commands
 *   (decryptkernel, decodenormal, scankey, disasm, pcapbrowse, ...).
 *   Drive access is stubbed: CreateFileA / DeviceIoControl fail cleanly.
 *   Phase 2 will add SG_IO pass-through + optical drive enumeration.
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
#include <sys/stat.h>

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

/* ---- Drive access: PHASE 1 STUBS (phase 2 = SG_IO) ---- */
HANDLE CreateFileA(LPCSTR name, DWORD access, DWORD share, void *sec,
                   DWORD disp, DWORD flags, HANDLE tmpl)
{
    (void)name; (void)access; (void)share; (void)sec;
    (void)disp; (void)flags; (void)tmpl;
    g_last_error = ERROR_NOT_SUPPORTED;
    return INVALID_HANDLE_VALUE;
}

BOOL CloseHandle(HANDLE h) { (void)h; return TRUE; }

BOOL DeviceIoControl(HANDLE h, DWORD code, void *in, DWORD inLen,
                     void *out, DWORD outLen, DWORD *ret, void *ovl)
{
    (void)h; (void)code; (void)in; (void)inLen;
    (void)out; (void)outLen; (void)ovl;
    if (ret) *ret = 0;
    g_last_error = ERROR_NOT_SUPPORTED;
    return FALSE;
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

DWORD GetDriveTypeA(LPCSTR root) { (void)root; return DRIVE_UNKNOWN; }
