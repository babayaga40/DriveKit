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
 * Mechanism: on DLL_PROCESS_ATTACH, patches the target's own Import
 * Address Table entry for kernel32.dll!DeviceIoControl to point at
 * HookedDeviceIoControl() below. Only recognized passthrough IOCTLs are
 * inspected; everything else is passed straight through to the real
 * DeviceIoControl with no added overhead.
 *
 * This only catches calls resolved through the target's statically linked
 * import table, which is the normal case for an API this ubiquitous.
 *
 * Build (from an "x64 Native Tools Command Prompt for VS"):
 *   cl /LD /O2 /W3 dktrace.c /Fe:dktrace.dll
 *
 * Output: appends to C:\dktrace_capture.log (hardcoded; change LOG_PATH
 * below if you want it elsewhere). Safe to leave running for an entire
 * MakeMKV session - the hook adds negligible overhead to unrelated I/O
 * since the opcode check is the very first thing it does.
 */

#include <windows.h>
#include <ntddscsi.h>
#include <stdio.h>
#include <stdarg.h>

typedef BOOL(WINAPI *DeviceIoControl_t)(
    HANDLE hDevice, DWORD dwIoControlCode,
    LPVOID lpInBuffer, DWORD nInBufferSize,
    LPVOID lpOutBuffer, DWORD nOutBufferSize,
    LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped);

static DeviceIoControl_t g_OrigDeviceIoControl = NULL;
static CRITICAL_SECTION g_LogLock;
static HANDLE g_LogFile = INVALID_HANDLE_VALUE;

#define LOG_PATH "C:\\dktrace_capture.log"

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

static BOOL WINAPI HookedDeviceIoControl(
    HANDLE hDevice, DWORD dwIoControlCode,
    LPVOID lpInBuffer, DWORD nInBufferSize,
    LPVOID lpOutBuffer, DWORD nOutBufferSize,
    LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped)
{
    BOOL isScsiPT  = (dwIoControlCode == IOCTL_SCSI_PASS_THROUGH);
    BOOL isScsiPTD = (dwIoControlCode == IOCTL_SCSI_PASS_THROUGH_DIRECT);
    BOOL isAtaPTD  = (dwIoControlCode == IOCTL_ATA_PASS_THROUGH_DIRECT);
    BOOL isAtaPT   = (dwIoControlCode == IOCTL_ATA_PASS_THROUGH);

    if (!(isScsiPT || isScsiPTD || isAtaPT || isAtaPTD)) {
        return g_OrigDeviceIoControl(hDevice, dwIoControlCode,
            lpInBuffer, nInBufferSize, lpOutBuffer, nOutBufferSize,
            lpBytesReturned, lpOverlapped);
    }

    SYSTEMTIME st;
    GetLocalTime(&st);
    LogLine("==== IOCTL 0x%08lx at %02d:%02d:%02d.%03d (handle=%p) ====\n",
        (unsigned long)dwIoControlCode, st.wHour, st.wMinute, st.wSecond,
        st.wMilliseconds, hDevice);

    if (isScsiPTD && lpInBuffer && nInBufferSize >= sizeof(SCSI_PASS_THROUGH_DIRECT)) {
        PSCSI_PASS_THROUGH_DIRECT p = (PSCSI_PASS_THROUGH_DIRECT)lpInBuffer;
        LogLine("  Mode: SCSI_PASS_THROUGH_DIRECT, DataIn=%u, DataTransferLength=%lu\n",
            p->DataIn, (unsigned long)p->DataTransferLength);
        LogHexBlock("CDB", p->Cdb, p->CdbLength);
        if (p->DataIn == SCSI_IOCTL_DATA_OUT && p->DataTransferLength)
            LogHexBlock("OUT payload (request)", (unsigned char *)p->DataBuffer, p->DataTransferLength);
    } else if (isScsiPT && lpInBuffer && nInBufferSize >= sizeof(SCSI_PASS_THROUGH)) {
        PSCSI_PASS_THROUGH p = (PSCSI_PASS_THROUGH)lpInBuffer;
        LogLine("  Mode: SCSI_PASS_THROUGH, DataIn=%u, DataTransferLength=%lu, DataBufferOffset=%lu\n",
            p->DataIn, (unsigned long)p->DataTransferLength, (unsigned long)p->DataBufferOffset);
        LogHexBlock("CDB", p->Cdb, p->CdbLength);
        if (p->DataIn == SCSI_IOCTL_DATA_OUT && p->DataTransferLength &&
            p->DataBufferOffset && (p->DataBufferOffset + p->DataTransferLength) <= nInBufferSize)
            LogHexBlock("OUT payload (request)",
                (unsigned char *)lpInBuffer + p->DataBufferOffset, p->DataTransferLength);
    } else if (isAtaPTD && lpInBuffer && nInBufferSize >= sizeof(ATA_PASS_THROUGH_DIRECT)) {
        PATA_PASS_THROUGH_DIRECT p = (PATA_PASS_THROUGH_DIRECT)lpInBuffer;
        LogLine("  Mode: ATA_PASS_THROUGH_DIRECT, DataTransferLength=%lu, AtaFlags=0x%x\n",
            (unsigned long)p->DataTransferLength, p->AtaFlags);
        LogHexBlock("TASKFILE", (unsigned char *)&p->CurrentTaskFile, sizeof(p->CurrentTaskFile));
        if ((p->AtaFlags & ATA_FLAGS_DATA_OUT) && p->DataTransferLength)
            LogHexBlock("OUT payload (request)", (unsigned char *)p->DataBuffer, p->DataTransferLength);
    } else if (isAtaPT) {
        LogLine("  Mode: ATA_PASS_THROUGH (non-direct) - raw input dump follows\n");
        LogHexBlock("Raw input buffer", (unsigned char *)lpInBuffer, nInBufferSize);
    }

    BOOL ok = g_OrigDeviceIoControl(hDevice, dwIoControlCode,
        lpInBuffer, nInBufferSize, lpOutBuffer, nOutBufferSize,
        lpBytesReturned, lpOverlapped);

    DWORD bytesRet = lpBytesReturned ? *lpBytesReturned : 0;
    LogLine("  Result: %s, BytesReturned=%lu\n", ok ? "OK" : "FAILED", (unsigned long)bytesRet);

    if (ok && lpOutBuffer) {
        if (isScsiPTD && nOutBufferSize >= sizeof(SCSI_PASS_THROUGH_DIRECT)) {
            PSCSI_PASS_THROUGH_DIRECT p = (PSCSI_PASS_THROUGH_DIRECT)lpOutBuffer;
            if (p->DataIn == SCSI_IOCTL_DATA_IN && p->DataTransferLength)
                LogHexBlock("IN payload (response)", (unsigned char *)p->DataBuffer, p->DataTransferLength);
        } else if (isScsiPT && nOutBufferSize >= sizeof(SCSI_PASS_THROUGH)) {
            PSCSI_PASS_THROUGH p = (PSCSI_PASS_THROUGH)lpOutBuffer;
            if (p->DataIn == SCSI_IOCTL_DATA_IN && p->DataTransferLength &&
                p->DataBufferOffset && (p->DataBufferOffset + p->DataTransferLength) <= nOutBufferSize)
                LogHexBlock("IN payload (response)",
                    (unsigned char *)lpOutBuffer + p->DataBufferOffset, p->DataTransferLength);
        } else if (isAtaPTD && nOutBufferSize >= sizeof(ATA_PASS_THROUGH_DIRECT)) {
            PATA_PASS_THROUGH_DIRECT p = (PATA_PASS_THROUGH_DIRECT)lpOutBuffer;
            if (!(p->AtaFlags & ATA_FLAGS_DATA_OUT) && p->DataTransferLength)
                LogHexBlock("IN payload (response)", (unsigned char *)p->DataBuffer, p->DataTransferLength);
        }
    }

    LogLine("====\n\n");
    return ok;
}

/* ---- IAT patch ---- */

static BOOL PatchImport(HMODULE hModule, const char *dllName, const char *funcName,
                         void *newFunc, void **origFunc)
{
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)hModule;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE *)hModule + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return FALSE;

    PIMAGE_IMPORT_DESCRIPTOR imp = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE *)hModule +
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);

    for (; imp->Name; imp++) {
        const char *modName = (const char *)((BYTE *)hModule + imp->Name);
        if (_stricmp(modName, dllName) != 0) continue;

        PIMAGE_THUNK_DATA thunk = (PIMAGE_THUNK_DATA)((BYTE *)hModule + imp->FirstThunk);
        PIMAGE_THUNK_DATA origThunk = (PIMAGE_THUNK_DATA)((BYTE *)hModule +
            (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));

        for (; origThunk->u1.AddressOfData; thunk++, origThunk++) {
            if (IMAGE_SNAP_BY_ORDINAL(origThunk->u1.Ordinal)) continue;
            PIMAGE_IMPORT_BY_NAME byName = (PIMAGE_IMPORT_BY_NAME)((BYTE *)hModule + origThunk->u1.AddressOfData);
            if (strcmp((char *)byName->Name, funcName) != 0) continue;

            DWORD oldProtect;
            if (!VirtualProtect(&thunk->u1.Function, sizeof(ULONG_PTR), PAGE_READWRITE, &oldProtect))
                return FALSE;
            *origFunc = (void *)thunk->u1.Function;
            thunk->u1.Function = (ULONG_PTR)newFunc;
            VirtualProtect(&thunk->u1.Function, sizeof(ULONG_PTR), oldProtect, &oldProtect);
            return TRUE;
        }
    }
    return FALSE;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    (void)lpvReserved;
    switch (fdwReason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hinstDLL);
        InitializeCriticalSection(&g_LogLock);
        g_LogFile = CreateFileA(LOG_PATH, GENERIC_WRITE, FILE_SHARE_READ, NULL,
            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (g_LogFile != INVALID_HANDLE_VALUE)
            SetFilePointer(g_LogFile, 0, NULL, FILE_END);

        {
            HMODULE hMain = GetModuleHandle(NULL);
            BOOL patched = PatchImport(hMain, "kernel32.dll", "DeviceIoControl",
                (void *)HookedDeviceIoControl, (void **)&g_OrigDeviceIoControl);
            LogLine("dktrace attached to PID %lu, hook %s\n",
                (unsigned long)GetCurrentProcessId(),
                patched ? "installed" : "FAILED (static import not found in main module)");
        }
        break;
    case DLL_PROCESS_DETACH:
        LogLine("dktrace detaching from PID %lu\n", (unsigned long)GetCurrentProcessId());
        if (g_LogFile != INVALID_HANDLE_VALUE) CloseHandle(g_LogFile);
        DeleteCriticalSection(&g_LogLock);
        break;
    }
    return TRUE;
}
