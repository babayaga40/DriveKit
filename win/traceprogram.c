/*
 * traceprogram.c - injector for "drivekit traceprogram <name-or-pid>"
 *
 * Finds the target process (by image name, e.g. makemkvcon64.exe, or by
 * numeric PID), then injects dktrace.dll into it via the classic
 * LoadLibraryA + CreateRemoteThread technique. Once loaded, dktrace.dll
 * hooks DeviceIoControl inside the target and logs to C:\dktrace_capture.log
 * for as long as the target process lives - this injector's job is done
 * once the DLL is loaded, so it exits immediately after confirming success.
 *
 * NOTE: this technique (CreateRemoteThread + LoadLibrary into another
 * process) is the single most commonly flagged pattern by AV/EDR products,
 * even though the intent here is benign (capturing our own drive's
 * passthrough traffic for compatibility work). Expect Defender or other
 * AV to potentially quarantine or alert on drivekit.exe when this runs.
 *
 * Usage:
 *   drivekit traceprogram makemkvcon64.exe
 *   drivekit traceprogram 12345
 *   drivekit traceprogram makemkvcon64.exe C:\path\to\dktrace.dll
 *
 * If no DLL path is given, defaults to dktrace.dll next to drivekit.exe.
 */

#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>

static DWORD FindPidByName(const char *imageName)
{
    DWORD pid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, imageName) == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static BOOL InjectDll(DWORD pid, const char *dllPath)
{
    HANDLE hProc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, pid);
    if (!hProc) {
        fprintf(stderr, "traceprogram: OpenProcess failed for PID %lu (error %lu)\n",
            (unsigned long)pid, (unsigned long)GetLastError());
        fprintf(stderr, "  (if this is access denied, try running drivekit as Administrator)\n");
        return FALSE;
    }

    size_t pathLen = strlen(dllPath) + 1;
    LPVOID remotePath = VirtualAllocEx(hProc, NULL, pathLen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remotePath) {
        fprintf(stderr, "traceprogram: VirtualAllocEx failed (error %lu)\n", (unsigned long)GetLastError());
        CloseHandle(hProc);
        return FALSE;
    }

    if (!WriteProcessMemory(hProc, remotePath, dllPath, pathLen, NULL)) {
        fprintf(stderr, "traceprogram: WriteProcessMemory failed (error %lu)\n", (unsigned long)GetLastError());
        VirtualFreeEx(hProc, remotePath, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    /* kernel32.dll is loaded at the same base address in every process on a
       given system boot (and ASLR for system DLLs is session-wide, not
       per-process), so resolving LoadLibraryA in our own process and using
       that address in the target is a valid, standard technique. */
    HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
    FARPROC loadLibraryAddr = GetProcAddress(hKernel32, "LoadLibraryA");

    HANDLE hThread = CreateRemoteThread(hProc, NULL, 0,
        (LPTHREAD_START_ROUTINE)loadLibraryAddr, remotePath, 0, NULL);
    if (!hThread) {
        fprintf(stderr, "traceprogram: CreateRemoteThread failed (error %lu)\n", (unsigned long)GetLastError());
        VirtualFreeEx(hProc, remotePath, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    WaitForSingleObject(hThread, 10000); /* 10s timeout for LoadLibrary to run */

    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode); /* LoadLibraryA's return value: the loaded HMODULE, or 0 on failure */

    CloseHandle(hThread);
    VirtualFreeEx(hProc, remotePath, 0, MEM_RELEASE);
    CloseHandle(hProc);

    if (exitCode == 0) {
        fprintf(stderr, "traceprogram: LoadLibraryA in target returned NULL - DLL failed to load.\n");
        fprintf(stderr, "  Check that dktrace.dll is a 64-bit DLL matching the target process's bitness,\n");
        fprintf(stderr, "  and that the path is reachable from the target process.\n");
        return FALSE;
    }

    return TRUE;
}

int cmd_traceprogram(int argc, char **argv)
{
    if (argc < 1) {
        fprintf(stderr, "usage: drivekit traceprogram <processname-or-pid> [dllpath]\n");
        fprintf(stderr, "example: drivekit traceprogram makemkvcon64.exe\n");
        return 1;
    }

    const char *target = argv[0];
    char dllPath[MAX_PATH];

    if (argc >= 2) {
        strncpy(dllPath, argv[1], sizeof(dllPath) - 1);
        dllPath[sizeof(dllPath) - 1] = 0;
    } else {
        /* default: dktrace.dll next to our own exe */
        GetModuleFileNameA(NULL, dllPath, sizeof(dllPath));
        char *lastSlash = strrchr(dllPath, '\\');
        if (lastSlash) {
            strcpy(lastSlash + 1, "dktrace.dll");
        } else {
            strcpy(dllPath, "dktrace.dll");
        }
    }

    DWORD fileAttr = GetFileAttributesA(dllPath);
    if (fileAttr == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "traceprogram: dll not found at '%s'\n", dllPath);
        return 1;
    }

    DWORD pid = 0;
    /* numeric argument -> treat as PID; otherwise treat as an image name */
    char *endp = NULL;
    unsigned long maybePid = strtoul(target, &endp, 10);
    if (endp && *endp == '\0' && maybePid != 0) {
        pid = (DWORD)maybePid;
    } else {
        pid = FindPidByName(target);
        if (pid == 0) {
            fprintf(stderr, "traceprogram: no running process found named '%s'\n", target);
            return 1;
        }
    }

    printf("traceprogram: injecting '%s' into PID %lu...\n", dllPath, (unsigned long)pid);

    if (!InjectDll(pid, dllPath)) {
        fprintf(stderr, "traceprogram: injection failed.\n");
        return 1;
    }

    printf("traceprogram: injected successfully. Capture is now active in that process.\n");
    printf("traceprogram: log file is C:\\dktrace_capture.log - it will grow for as long as\n");
    printf("              the target process keeps running and issuing passthrough IOCTLs.\n");
    printf("traceprogram: this command has nothing further to do and is exiting; the hook\n");
    printf("              remains active inside the target process until it exits.\n");
    return 0;
}
