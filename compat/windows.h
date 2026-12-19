/*
 * compat/windows.h -- minimal Win32 shim for building DriveKit on Linux.
 *
 * drivekit.c is compiled UNMODIFIED with  -I compat  so that its
 * #include <windows.h> / <winioctl.h> / <ntddscsi.h> / <process.h> lines
 * land here.  Real behaviour (SG_IO, drive enumeration, ...) lives in
 * drivekit_linux.c.  Not a general Win32 emulation -- only what DriveKit uses.
 */
#ifndef DK_COMPAT_WINDOWS_H
#define DK_COMPAT_WINDOWS_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>

/* DWORD must be exactly 32 bits (long is 64-bit on LP64 Linux). */
typedef unsigned char   UCHAR, BYTE;
typedef unsigned short  USHORT, WORD;
typedef uint32_t        DWORD, ULONG;
typedef int32_t         LONG;
typedef int             BOOL;
typedef void           *HANDLE, *LPVOID;
typedef uint64_t        ULONGLONG;
typedef int64_t         LONGLONG;
typedef const char     *LPCSTR;
typedef char           *LPSTR;
typedef uintptr_t       ULONG_PTR;

#define TRUE  1
#define FALSE 0
#define WINAPI
#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)

#define ERROR_TIMEOUT 1460

/* ---- Console mode (for ANSI colour output) ---- */
#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004

/* ---- SCSI pass-through types (ntddscsi.h subset) ---- */
#define SCSI_IOCTL_DATA_OUT         0
#define SCSI_IOCTL_DATA_IN          1
#define SCSI_IOCTL_DATA_UNSPECIFIED 2

typedef struct {
    USHORT Length;
    UCHAR  ScsiStatus;
    UCHAR  PathId, TargetId, Lun;
    UCHAR  CdbLength;
    UCHAR  SenseInfoLength;
    UCHAR  DataIn;
    ULONG  DataTransferLength;
    ULONG  TimeOutValue;
    void  *DataBuffer;
    ULONG  SenseInfoOffset;
    UCHAR  Cdb[16];
} SCSI_PASS_THROUGH_DIRECT;

/* ---- misc Win32 constants / types used by drivekit.c ---- */
typedef uint32_t UINT32;
typedef int      SOCKET_UNUSED_;
#define MAX_PATH 260
#define GENERIC_READ        0x80000000u
#define GENERIC_WRITE       0x40000000u
#define FILE_SHARE_READ     1
#define FILE_SHARE_WRITE    2
#define OPEN_EXISTING       3
#define FILE_ATTRIBUTE_DIRECTORY 0x10
#define DRIVE_UNKNOWN       0
#define DRIVE_CDROM         5
#define WAIT_TIMEOUT        0x102L
#define WAIT_OBJECT_0       0
#define INFINITE            0xFFFFFFFFu
#define CTRL_C_EVENT        0
#define CTRL_BREAK_EVENT    1
#define ERROR_NOT_SUPPORTED 50
#define IOCTL_SCSI_PASS_THROUGH_DIRECT 0x4D014u
typedef DWORD (WINAPI *LPTHREAD_START_ROUTINE)(LPVOID);
typedef BOOL  (*PHANDLER_ROUTINE)(DWORD);

typedef struct { DWORD dwLowDateTime, dwHighDateTime; } DK_FILETIME;
typedef struct {
    DWORD       dwFileAttributes;
    DK_FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD       nFileSizeHigh, nFileSizeLow;
    DWORD       dwReserved0, dwReserved1;
    char        cFileName[MAX_PATH];
    char        cAlternateFileName[14];
} WIN32_FIND_DATAA;

/* ---- API implemented in drivekit_linux.c ---- */
#ifdef __cplusplus
extern "C" {
#endif
void   Sleep(DWORD ms);
DWORD  GetTickCount(void);
DWORD  GetLastError(void);
DWORD  GetModuleFileNameA(HANDLE mod, char *buf, DWORD size);
HANDLE CreateFileA(LPCSTR name, DWORD access, DWORD share, void *sec,
                   DWORD disp, DWORD flags, HANDLE tmpl);
BOOL   CloseHandle(HANDLE h);
BOOL   DeviceIoControl(HANDLE h, DWORD code, void *in, DWORD inLen,
                       void *out, DWORD outLen, DWORD *ret, void *ovl);
HANDLE CreateThread(void *attr, size_t stack, LPTHREAD_START_ROUTINE fn,
                    LPVOID arg, DWORD flags, DWORD *tid);
DWORD  WaitForSingleObject(HANDLE h, DWORD ms);
DWORD  GetDriveTypeA(LPCSTR root);
BOOL   SetConsoleCtrlHandler(PHANDLER_ROUTINE fn, BOOL add);
BOOL   SetConsoleOutputCP(unsigned cp);
HANDLE GetStdHandle(DWORD nStdHandle);
BOOL   GetConsoleMode(HANDLE h, DWORD *mode);
BOOL   SetConsoleMode(HANDLE h, DWORD mode);
HANDLE FindFirstFileA(LPCSTR pattern, WIN32_FIND_DATAA *fd);
BOOL   FindNextFileA(HANDLE h, WIN32_FIND_DATAA *fd);
BOOL   FindClose(HANDLE h);
#ifdef __cplusplus
}
#endif

#define strnicmp strncasecmp
#define _stricmp  strcasecmp
#define _strnicmp strncasecmp

#endif /* DK_COMPAT_WINDOWS_H */
