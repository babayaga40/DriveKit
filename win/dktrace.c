/*
 * dktrace.c - injected capture DLL for "drivekit traceprogram"
 *
 * Purpose: injected into a target process (e.g. makemkvcon64.exe) to
 * capture the real CDB bytes and data-buffer payloads that process sends
 * via DeviceIoControl for SCSI/ATA passthrough IOCTLs. This exists because
 * neither USBPcap (USB-only) nor Windows ETW (StorPort curates events and
 * drops CDBs entirely; Classpnp uses private WPP format files we don't have
 * and tracerpt can't decode its event payloads at all) can see this data.
 *
 * Mechanism: on DLL_PROCESS_ATTACH, installs an INLINE hook (via the
 * vendored MinHook library, win/minhook/) directly on the real
 * ntdll.dll!NtDeviceIoControlFile function - the undocumented native API
 * that kernel32.dll!DeviceIoControl itself calls into internally to reach
 * the kernel. Patches the function's own machine code with a jump to
 * HookedNtDeviceIoControlFile() below, preserving the overwritten original
 * bytes in a generated trampoline so the real function can still be
 * called afterward.
 *
 * Why ntdll, not kernel32: two earlier approaches were tried and both
 * failed for this specific target (MakeMKV). (1) Import Address Table
 * (IAT) patching found no static import of DeviceIoControl anywhere in
 * any loaded module except an unrelated internal ADVAPI32.dll usage -
 * MakeMKV must resolve the function dynamically via GetProcAddress,
 * bypassing any import table entirely. (2) An inline hook directly on
 * kernel32.dll!DeviceIoControl - which should catch a caller regardless of
 * how it obtained the function pointer - STILL caught nothing: zero IOCTL
 * log entries across multiple real MakeMKV runs that definitely did disc
 * I/O. That means MakeMKV bypasses kernel32 entirely and calls the native
 * ntdll API directly. Since kernel32!DeviceIoControl's own implementation
 * also goes through this same ntdll function, hooking here catches BOTH
 * a caller that uses the documented Win32 API and one that calls the
 * native API directly - it's the lowest common point short of a raw
 * syscall instruction, which would be a far more unusual thing for an
 * application (rather than security/anti-cheat software) to do.
 *
 * Build (from an "x64 Native Tools Command Prompt for VS"):
 *   cl /LD /O2 /W3 dktrace.c minhook\src\buffer.c minhook\src\hook.c ^
 *      minhook\src\trampoline.c minhook\src\hde\hde64.c ^
 *      /I minhook\include /Fe:dktrace.dll
 * (handled automatically by buildx64.bat)
 *
 * Output: appends to <TEMP>\dktrace_capture.log, where <TEMP> is resolved
 * at runtime via GetTempPathA() - i.e. the TARGET process's own %TEMP%
 * (e.g. makemkvcon64.exe's), not drivekit.exe's. This matters because the
 * DLL runs with the target process's own permissions, not the injector's:
 * an un-elevated target can't write to C:\ root at all, which is why an
 * earlier hardcoded "C:\dktrace_capture.log" silently produced nothing.
 * %TEMP% is always writable by whatever user account owns the process.
 * Safe to leave running for an entire MakeMKV session - the hook adds
 * negligible overhead to unrelated I/O since the opcode check is the very
 * first thing it does.
 */

#include <windows.h>
#include <winternl.h>
#include <ntddscsi.h>
#include <stdio.h>
#include <stdarg.h>
#include "minhook/include/MinHook.h"

/* NtDeviceIoControlFile is an undocumented native API - deliberately
   omitted from winternl.h and every other public header - but its ABI
   has been stable since Windows XP and it's commonly hooked by security
   and diagnostic tools for exactly this reason. We declare the prototype
   ourselves. IO_STATUS_BLOCK and PIO_APC_ROUTINE do come from winternl.h. */
typedef NTSTATUS (NTAPI *NtDeviceIoControlFile_t)(
    HANDLE FileHandle,
    HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine,
    PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock,
    ULONG IoControlCode,
    PVOID InputBuffer,
    ULONG InputBufferLength,
    PVOID OutputBuffer,
    ULONG OutputBufferLength);

#ifndef NT_SUCCESS
/* Avoid pulling in ntstatus.h just for this one macro - it conflicts with
   winternl.h's own (narrower) NTSTATUS-related definitions if both are
   included together. */
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif
#define STATUS_PENDING_LOCAL ((NTSTATUS)0x00000103L)

static NtDeviceIoControlFile_t g_OrigNtDeviceIoControlFile = NULL;
static CRITICAL_SECTION g_LogLock;
static HANDLE g_LogFile = INVALID_HANDLE_VALUE;
static char g_LogPath[MAX_PATH];

static void ResolveLogPath(void) {
    char tempPath[MAX_PATH];
    DWORD len = GetTempPathA(sizeof(tempPath), tempPath);
    if (len == 0 || len >= sizeof(tempPath)) {
        /* GetTempPathA failing at all would be unusual, but fall back to
           the current directory rather than silently logging nothing. */
        strcpy(g_LogPath, "dktrace_capture.log");
        return;
    }
    snprintf(g_LogPath, sizeof(g_LogPath), "%sdktrace_capture.log", tempPath);
}

/* ---- logging helpers ---- */

static void LogRaw(const char *buf, int len) {
    if (len <= 0) return;
    EnterCriticalSection(&g_LogLock);
    if (g_LogFile != INVALID_HANDLE_VALUE) {
        DWORD written;
        WriteFile(g_LogFile, buf, (DWORD)len, &written, NULL);
    }
    LeaveCriticalSection(&g_LogLock);
}

static void LogLine(const char *fmt, ...) {
    char buf[4096];
    va_list args;
    va_start(args, fmt);
    int len = vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    LogRaw(buf, len);
}

static void LogHexBlock(const char *label, const unsigned char *data, DWORD len) {
    char linebuf[128];
    LogLine("  %s (%lu bytes):\n", label, (unsigned long)len);
    if (!data) {
        LogLine("    <null pointer>\n");
        return;
    }
    for (DWORD i = 0; i < len; i += 16) {
        int pos = 0;
        pos += sprintf(linebuf + pos, "    %04lx: ", (unsigned long)i);
        for (DWORD j = 0; j < 16 && (i + j) < len; j++) {
            pos += sprintf(linebuf + pos, "%02x ", data[i + j]);
        }
        linebuf[pos++] = '\n';
        LogRaw(linebuf, pos);
    }
}

/* ---- the hook ---- */

static NTSTATUS NTAPI HookedNtDeviceIoControlFile(
    HANDLE FileHandle,
    HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine,
    PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock,
    ULONG IoControlCode,
    PVOID InputBuffer,
    ULONG InputBufferLength,
    PVOID OutputBuffer,
    ULONG OutputBufferLength)
{
    BOOL isScsiPT  = (IoControlCode == IOCTL_SCSI_PASS_THROUGH);
    BOOL isScsiPTD = (IoControlCode == IOCTL_SCSI_PASS_THROUGH_DIRECT);
    BOOL isAtaPTD  = (IoControlCode == IOCTL_ATA_PASS_THROUGH_DIRECT);
    BOOL isAtaPT   = (IoControlCode == IOCTL_ATA_PASS_THROUGH);

    if (!(isScsiPT || isScsiPTD || isAtaPT || isAtaPTD)) {
        return g_OrigNtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext,
            IoStatusBlock, IoControlCode, InputBuffer, InputBufferLength,
            OutputBuffer, OutputBufferLength);
    }

    SYSTEMTIME st;
    GetLocalTime(&st);
    LogLine("==== IOCTL 0x%08lx at %02d:%02d:%02d.%03d (handle=%p) ====\n",
        (unsigned long)IoControlCode, st.wHour, st.wMinute, st.wSecond,
        st.wMilliseconds, FileHandle);

    if (isScsiPTD && InputBuffer && InputBufferLength >= sizeof(SCSI_PASS_THROUGH_DIRECT)) {
        PSCSI_PASS_THROUGH_DIRECT p = (PSCSI_PASS_THROUGH_DIRECT)InputBuffer;
        LogLine("  Mode: SCSI_PASS_THROUGH_DIRECT, DataIn=%u, DataTransferLength=%lu\n",
            p->DataIn, (unsigned long)p->DataTransferLength);
        LogHexBlock("CDB", p->Cdb, p->CdbLength);
        if (p->DataIn == SCSI_IOCTL_DATA_OUT && p->DataTransferLength)
            LogHexBlock("OUT payload (request)", (unsigned char *)p->DataBuffer, p->DataTransferLength);
    } else if (isScsiPT && InputBuffer && InputBufferLength >= sizeof(SCSI_PASS_THROUGH)) {
        PSCSI_PASS_THROUGH p = (PSCSI_PASS_THROUGH)InputBuffer;
        LogLine("  Mode: SCSI_PASS_THROUGH, DataIn=%u, DataTransferLength=%lu, DataBufferOffset=%lu\n",
            p->DataIn, (unsigned long)p->DataTransferLength, (unsigned long)p->DataBufferOffset);
        LogHexBlock("CDB", p->Cdb, p->CdbLength);
        if (p->DataIn == SCSI_IOCTL_DATA_OUT && p->DataTransferLength &&
            p->DataBufferOffset && (p->DataBufferOffset + p->DataTransferLength) <= InputBufferLength)
            LogHexBlock("OUT payload (request)",
                (unsigned char *)InputBuffer + p->DataBufferOffset, p->DataTransferLength);
    } else if (isAtaPTD && InputBuffer && InputBufferLength >= sizeof(ATA_PASS_THROUGH_DIRECT)) {
        PATA_PASS_THROUGH_DIRECT p = (PATA_PASS_THROUGH_DIRECT)InputBuffer;
        LogLine("  Mode: ATA_PASS_THROUGH_DIRECT, DataTransferLength=%lu, AtaFlags=0x%x\n",
            (unsigned long)p->DataTransferLength, p->AtaFlags);
        LogHexBlock("TASKFILE", (unsigned char *)&p->CurrentTaskFile, sizeof(p->CurrentTaskFile));
        if ((p->AtaFlags & ATA_FLAGS_DATA_OUT) && p->DataTransferLength)
            LogHexBlock("OUT payload (request)", (unsigned char *)p->DataBuffer, p->DataTransferLength);
    } else if (isAtaPT) {
        LogLine("  Mode: ATA_PASS_THROUGH (non-direct) - raw input dump follows\n");
        LogHexBlock("Raw input buffer", (unsigned char *)InputBuffer, InputBufferLength);
    }

    NTSTATUS status = g_OrigNtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext,
        IoStatusBlock, IoControlCode, InputBuffer, InputBufferLength,
        OutputBuffer, OutputBufferLength);

    /* STATUS_PENDING means the I/O completes asynchronously later (the
       caller - kernel32's own DeviceIoControl, or MakeMKV directly - will
       wait on Event/ApcRoutine for that itself); IoStatusBlock isn't
       guaranteed valid yet in that case, so skip logging the result/
       response for this call rather than risk reading stale data. The
       overwhelming common case for a synchronous device handle (as used
       for simple SCSI passthrough) returns the real final status directly. */
    if (status == STATUS_PENDING_LOCAL) {
        LogLine("  Result: STATUS_PENDING (async - result logged elsewhere or not at all)\n====\n\n");
        return status;
    }

    BOOL ok = NT_SUCCESS(status);
    ULONG_PTR bytesRet = IoStatusBlock ? IoStatusBlock->Information : 0;
    LogLine("  Result: %s (0x%08lx), BytesReturned=%lu\n",
        ok ? "OK" : "FAILED", (unsigned long)status, (unsigned long)bytesRet);

    if (ok && OutputBuffer) {
        if (isScsiPTD && OutputBufferLength >= sizeof(SCSI_PASS_THROUGH_DIRECT)) {
            PSCSI_PASS_THROUGH_DIRECT p = (PSCSI_PASS_THROUGH_DIRECT)OutputBuffer;
            if (p->DataIn == SCSI_IOCTL_DATA_IN && p->DataTransferLength)
                LogHexBlock("IN payload (response)", (unsigned char *)p->DataBuffer, p->DataTransferLength);
        } else if (isScsiPT && OutputBufferLength >= sizeof(SCSI_PASS_THROUGH)) {
            PSCSI_PASS_THROUGH p = (PSCSI_PASS_THROUGH)OutputBuffer;
            if (p->DataIn == SCSI_IOCTL_DATA_IN && p->DataTransferLength &&
                p->DataBufferOffset && (p->DataBufferOffset + p->DataTransferLength) <= OutputBufferLength)
                LogHexBlock("IN payload (response)",
                    (unsigned char *)OutputBuffer + p->DataBufferOffset, p->DataTransferLength);
        } else if (isAtaPTD && OutputBufferLength >= sizeof(ATA_PASS_THROUGH_DIRECT)) {
            PATA_PASS_THROUGH_DIRECT p = (PATA_PASS_THROUGH_DIRECT)OutputBuffer;
            if (!(p->AtaFlags & ATA_FLAGS_DATA_OUT) && p->DataTransferLength)
                LogHexBlock("IN payload (response)", (unsigned char *)p->DataBuffer, p->DataTransferLength);
        }
    }

    LogLine("====\n\n");
    return status;
}

/* ---- inline hook install (MinHook) ---- */

static BOOL InstallHook(void)
{
    MH_STATUS st = MH_Initialize();
    if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) {
        LogLine("dktrace: MH_Initialize failed: %s\n", MH_StatusToString(st));
        return FALSE;
    }

    /* MH_CreateHookApi resolves ntdll.dll!NtDeviceIoControlFile itself and
       creates the hook on its real address directly. Hooking here - rather
       than kernel32.dll!DeviceIoControl - catches a caller that uses the
       documented Win32 wrapper AND one that calls the native API directly
       (confirmed to be what MakeMKV does: a prior kernel32-level inline
       hook, which should have caught every caller regardless of how it
       resolved the function pointer, still logged zero calls across
       multiple real runs that definitely did disc I/O). */
    st = MH_CreateHookApi(L"ntdll.dll", "NtDeviceIoControlFile",
        (LPVOID)HookedNtDeviceIoControlFile, (LPVOID *)&g_OrigNtDeviceIoControlFile);
    if (st != MH_OK) {
        LogLine("dktrace: MH_CreateHookApi failed: %s\n", MH_StatusToString(st));
        return FALSE;
    }

    st = MH_EnableHook(MH_ALL_HOOKS);
    if (st != MH_OK) {
        LogLine("dktrace: MH_EnableHook failed: %s\n", MH_StatusToString(st));
        return FALSE;
    }

    return TRUE;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    (void)lpvReserved;
    switch (fdwReason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hinstDLL);
        InitializeCriticalSection(&g_LogLock);
        ResolveLogPath();
        g_LogFile = CreateFileA(g_LogPath, GENERIC_WRITE, FILE_SHARE_READ, NULL,
            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (g_LogFile != INVALID_HANDLE_VALUE)
            SetFilePointer(g_LogFile, 0, NULL, FILE_END);

        LogLine("dktrace attached to PID %lu, installing inline hook on NtDeviceIoControlFile...\n",
            (unsigned long)GetCurrentProcessId());
        {
            BOOL ok = InstallHook();
            LogLine("dktrace: hook %s\n", ok ? "installed" : "FAILED - see error above");
        }
        break;
    case DLL_PROCESS_DETACH:
        LogLine("dktrace detaching from PID %lu\n", (unsigned long)GetCurrentProcessId());
        MH_DisableHook(MH_ALL_HOOKS);
        MH_Uninitialize();
        if (g_LogFile != INVALID_HANDLE_VALUE) CloseHandle(g_LogFile);
        DeleteCriticalSection(&g_LogLock);
        break;
    }
    return TRUE;
}
