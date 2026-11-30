/* Group FW (wave 13): a small Windows console program for FreeBSD's Wine and the Linux Wine
 * on Hydra. Built twice with mingw-w64 (tools/personality/build-fwwin.sh): fwhello64.exe and
 * fwhello32.exe (32-bit: runs through Wine's WoW64 mode).
 *
 * Checks: the Windows version, a thread (CreateThread/WaitForSingleObject, a TLS slot), an
 * access violation caught by a vectored exception handler and resumed, a breakpoint
 * (int3) caught the same way, a file written and read back, QueryPerformanceCounter.
 * Prints "FWHELLO <bits> ok" when everything passed, "FWHELLO <bits> FAIL <what>" otherwise.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static volatile int av_seen, bp_seen;
static DWORD tls_slot;
static char *guard;

static LONG CALLBACK handler(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_ACCESS_VIOLATION && !av_seen) {
        av_seen = 1;
        /* make the page writable and resume the faulting instruction */
        DWORD old;
        VirtualProtect(guard, 4096, PAGE_READWRITE, &old);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXCEPTION_BREAKPOINT) {
        bp_seen = 1;
#ifdef _WIN64
        ep->ContextRecord->Rip += 1;
#else
        ep->ContextRecord->Eip += 1;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI worker(void *arg)
{
    TlsSetValue(tls_slot, (void *)(ULONG_PTR)0x1234);
    Sleep(10);
    *(int *)arg = (TlsGetValue(tls_slot) == (void *)(ULONG_PTR)0x1234) ? 42 : -1;
    return 7;
}

int main(int argc, char **argv)
{
    int bits = (int)sizeof(void *) * 8;
    const char *fail = NULL;
    setvbuf(stdout, NULL, _IONBF, 0);
    /* `sleep N` first: stay alive N seconds (to look at the process's mappings meanwhile) */
    if (argc > 2 && !strcmp(argv[1], "sleep"))
        Sleep((DWORD)atoi(argv[2]) * 1000);
    OSVERSIONINFOA vi = { sizeof(vi) };
    GetVersionExA(&vi);
    printf("FWHELLO %d version %lu.%lu.%lu\n", bits, vi.dwMajorVersion, vi.dwMinorVersion, vi.dwBuildNumber);

    /* a thread with its own TLS value */
    tls_slot = TlsAlloc();
    TlsSetValue(tls_slot, (void *)(ULONG_PTR)1);
    int result = 0;
    DWORD code = 0;
    HANDLE t = CreateThread(NULL, 0, worker, &result, 0, NULL);
    if (!t || WaitForSingleObject(t, 10000) != WAIT_OBJECT_0 || !GetExitCodeThread(t, &code) || code != 7 || result != 42)
        fail = "thread";
    if (TlsGetValue(tls_slot) != (void *)(ULONG_PTR)1)
        fail = "tls";
    printf("FWHELLO %d thread %s\n", bits, fail ? fail : "ok");

    /* an access violation, resumed after the handler fixed the page */
    AddVectoredExceptionHandler(1, handler);
    guard = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    guard[16] = 5;
    if (!av_seen || guard[16] != 5)
        fail = "access violation";
    printf("FWHELLO %d access violation %s\n", bits, av_seen ? "handled" : "missed");

    /* a breakpoint */
#if defined(__GNUC__)
    __asm__ volatile("int3");
#endif
    if (!bp_seen)
        fail = "breakpoint";
    printf("FWHELLO %d breakpoint %s\n", bits, bp_seen ? "handled" : "missed");

    /* a file */
    char path[MAX_PATH], tmp[MAX_PATH];
    GetTempPathA(sizeof(tmp), tmp);
    snprintf(path, sizeof(path), "%sfwhello%d.txt", tmp, bits);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    if (f == INVALID_HANDLE_VALUE || !WriteFile(f, "hydra", 5, &n, NULL) || n != 5)
        fail = "file write";
    CloseHandle(f);
    char buf[16] = { 0 };
    f = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE || !ReadFile(f, buf, sizeof(buf), &n, NULL) || n != 5 || memcmp(buf, "hydra", 5))
        fail = "file read";
    CloseHandle(f);
    DeleteFileA(path);

    LARGE_INTEGER a, b, fq;
    QueryPerformanceFrequency(&fq);
    QueryPerformanceCounter(&a);
    Sleep(20);
    QueryPerformanceCounter(&b);
    if (b.QuadPart <= a.QuadPart || fq.QuadPart == 0)
        fail = "performance counter";

    if (fail)
        printf("FWHELLO %d FAIL %s\n", bits, fail);
    else
        printf("FWHELLO %d ok\n", bits);
    fflush(stdout);
    return fail ? 1 : 0;
}
