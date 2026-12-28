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
 *   drivekit traceprogram --watch makemkvcon64.exe [dllpath] [idle_timeout_ms]
 *
 * --watch mode: the named process isn't running yet. Polls for it to
 * appear (1ms-resolution loop via timeBeginPeriod) and injects the instant
 * it's seen, to minimize - though not eliminate - the race between process
 * start and the target opening/talking to the drive. This is NOT the same
 * guarantee as attaching a debugger before the loader runs (zero race,
 * but needs launching the target ourselves with its exact command line);
 * --watch is the pragmatic middle ground: start "drivekit traceprogram
 * --watch ..." FIRST, then start MakeMKV normally through its own GUI.
 *
 * --watch is CONTINUOUS: MakeMKV's GUI was observed spawning several
 * short-lived makemkvcon64.exe instances in a row (disc detection/info
 * queries) before the actual ripping backend process ever starts, so
 * injecting into only the first instance seen catches the wrong,
 * uninteresting process. --watch instead keeps running, injects into
 * EVERY new instance of the named process as it appears (skipping ones
 * already injected, by PID), and only stops once idle_timeout_ms passes
 * with no NEW instance appearing (default 120000ms, reset every time a new
 * instance is seen) - or you Ctrl+C it once you've seen the real one.
 *
 * If no DLL path is given, defaults to dktrace.dll next to drivekit.exe.
 */

#include <windows.h>
#include <tlhelp32.h>
#include <mmsystem.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#pragma comment(lib, "winmm.lib")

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

/* Finds ALL currently-running processes named imageName (there can be more
   than one alive at once, briefly, during handover between instances) and
   appends any PID not already in seenPids[] to it. Returns how many new
   ones were appended. */
static int FindNewPids(const char *imageName, DWORD *seenPids, int *seenCount, int maxSeen)
{
    int added = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, imageName) != 0) continue;
            int alreadySeen = 0;
            for (int i = 0; i < *seenCount; i++) {
                if (seenPids[i] == pe.th32ProcessID) { alreadySeen = 1; break; }
            }
            if (!alreadySeen && *seenCount < maxSeen) {
                seenPids[(*seenCount)++] = pe.th32ProcessID;
                added++;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return added;
}

/* Continuously polls for imageName at 1ms resolution (via timeBeginPeriod)
   and injects dllPath into EVERY new instance seen, for as long as new
   instances keep appearing within idleTimeoutMs of the last one (or of
   start, if none seen yet). Returns the count of instances successfully
   injected. Ctrl+C stops it outright (no cleanup needed - the hooks already
   installed stay installed in whichever processes are still running).
   This tightens, but does not eliminate, the race between a process
   starting and it opening/talking to the drive - see the --watch doc
   comment at the top of this file for why a true zero-race solution needs
   a debugger-based launcher instead. */
static int WatchAndInjectAll(const char *imageName, const char *dllPath, DWORD idleTimeoutMs)
{
    #define MAX_TRACKED_PIDS 256
    static DWORD seenPids[MAX_TRACKED_PIDS];
    int seenCount = 0;
    int injectedCount = 0;

    MMRESULT gotHighResTimer = timeBeginPeriod(1); /* best-effort; Sleep(1)
        still works without this, just with worse (~15.6ms default) granularity */

    ULONGLONG lastNewInstance = GetTickCount64();
    ULONGLONG lastHeartbeat = lastNewInstance;
    printf("traceprogram: watching for '%s' (continuous - injects into every new\n", imageName);
    printf("              instance; stops after %lu ms with no new one, or Ctrl+C)...\n",
        (unsigned long)idleTimeoutMs);

    for (;;) {
        int newOnes = FindNewPids(imageName, seenPids, &seenCount, MAX_TRACKED_PIDS);
        if (newOnes > 0) {
            for (int i = seenCount - newOnes; i < seenCount; i++) {
                DWORD pid = seenPids[i];
                printf("traceprogram: '%s' appeared as PID %lu, injecting immediately...\n",
                    imageName, (unsigned long)pid);
                if (InjectDll(pid, dllPath)) {
                    injectedCount++;
                    printf("traceprogram: injected successfully into PID %lu.\n", (unsigned long)pid);
                } else {
                    fprintf(stderr, "traceprogram: injection into PID %lu failed (see above); continuing to watch.\n",
                        (unsigned long)pid);
                }
            }
            lastNewInstance = GetTickCount64();
        }

        ULONGLONG now = GetTickCount64();
        if (now - lastNewInstance >= idleTimeoutMs) break;
        if (now - lastHeartbeat >= 5000) { /* heartbeat every 5s so it's clear this isn't hung */
            printf("traceprogram: still watching... (%d instance(s) injected so far, %lu ms since last new one)\n",
                injectedCount, (unsigned long)(now - lastNewInstance));
            lastHeartbeat = now;
        }
        Sleep(1);
    }

    if (gotHighResTimer == TIMERR_NOERROR) timeEndPeriod(1);
    return injectedCount;
    #undef MAX_TRACKED_PIDS
}

int cmd_traceprogram(int argc, char **argv)
{
    if (argc < 1) {
        fprintf(stderr, "usage: drivekit traceprogram <processname-or-pid> [dllpath]\n");
        fprintf(stderr, "       drivekit traceprogram --watch <processname> [dllpath] [timeout_ms]\n");
        fprintf(stderr, "example: drivekit traceprogram makemkvcon64.exe\n");
        fprintf(stderr, "example: drivekit traceprogram --watch makemkvcon64.exe\n");
        return 1;
    }

    int watchMode = 0;
    int argIdx = 0;
    if (!strcmp(argv[0], "--watch")) {
        watchMode = 1;
        argIdx = 1;
        if (argc < 2) {
            fprintf(stderr, "usage: drivekit traceprogram --watch <processname> [dllpath] [timeout_ms]\n");
            return 1;
        }
    }

    const char *target = argv[argIdx];
    char dllPath[MAX_PATH];
    DWORD watchTimeoutMs = 120000; /* 2 minutes default */

    if (argc > argIdx + 1) {
        strncpy(dllPath, argv[argIdx + 1], sizeof(dllPath) - 1);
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

    if (watchMode && argc > argIdx + 2) {
        watchTimeoutMs = (DWORD)strtoul(argv[argIdx + 2], NULL, 10);
        if (watchTimeoutMs == 0) watchTimeoutMs = 120000;
    }

    DWORD fileAttr = GetFileAttributesA(dllPath);
    if (fileAttr == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "traceprogram: dll not found at '%s'\n", dllPath);
        return 1;
    }

    if (watchMode) {
        int injectedCount = WatchAndInjectAll(target, dllPath, watchTimeoutMs);
        if (injectedCount == 0) {
            fprintf(stderr, "traceprogram: no instance of '%s' ever appeared (timed out after %lu ms idle).\n",
                target, (unsigned long)watchTimeoutMs);
            return 1;
        }

        char tempPath[MAX_PATH];
        DWORD len = GetTempPathA(sizeof(tempPath), tempPath);
        printf("traceprogram: done watching. Injected into %d instance(s) total.\n", injectedCount);
        if (len > 0 && len < sizeof(tempPath)) {
            printf("traceprogram: log file is %sdktrace_capture.log (all instances share this\n", tempPath);
            printf("              one log file, appended - look for the one with CDB entries)\n");
        } else {
            printf("traceprogram: log file is <target process's %%TEMP%%>\\dktrace_capture.log\n");
        }
        return 0;
    }

    /* single-shot mode: target is already running right now */
    DWORD pid = 0;
    char *endp = NULL;
    unsigned long maybePid = strtoul(target, &endp, 10);
    if (endp && *endp == '\0' && maybePid != 0) {
        pid = (DWORD)maybePid;
    } else {
        pid = FindPidByName(target);
        if (pid == 0) {
            fprintf(stderr, "traceprogram: no running process found named '%s'\n", target);
            fprintf(stderr, "  (if it hasn't started yet, use: drivekit traceprogram --watch %s)\n", target);
            return 1;
        }
    }
    printf("traceprogram: injecting '%s' into PID %lu...\n", dllPath, (unsigned long)pid);

    if (!InjectDll(pid, dllPath)) {
        fprintf(stderr, "traceprogram: injection failed.\n");
        return 1;
    }

    {
        char tempPath[MAX_PATH];
        DWORD len = GetTempPathA(sizeof(tempPath), tempPath);
        printf("traceprogram: injected successfully. Capture is now active in that process.\n");
        if (len > 0 && len < sizeof(tempPath)) {
            printf("traceprogram: log file is %sdktrace_capture.log\n", tempPath);
            printf("              (this is YOUR %%TEMP%%, which matches the target process's\n");
            printf("              own %%TEMP%% since both run under the same user account)\n");
        } else {
            printf("traceprogram: log file is <target process's %%TEMP%%>\\dktrace_capture.log\n");
        }
        printf("traceprogram: it will grow for as long as the target process keeps running\n");
        printf("              and issuing passthrough IOCTLs.\n");
        printf("traceprogram: this command has nothing further to do and is exiting; the hook\n");
        printf("              remains active inside the target process until it exits.\n");
    }
    return 0;
}
