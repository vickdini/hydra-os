/*
 * macrun: runs the macOS test programs (wave 15 Group M, milestones a and b). The Mach-O
 * files are built in (Hydra's boot import takes only ELF files): tests/macos/rawmac.c and
 * macstatic.c, built by tools/personality/build-mac-gm.sh.
 *
 *   macrun          rawmac and macstatic must pass; a malformed Mach-O and a Mach-O whose
 *                   page zero is below 4 GiB are refused with ENOEXEC (never run as Linux)
 * Prints "MACRUN-DONE fails=N"; exit status 0 when nothing failed.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "rawmac_bin.h"
#if __has_include("hello_bin.h") && __has_include("dyld_bin.h")
#include "hello_bin.h"
#include "dyld_bin.h"
#define HAVE_DYLD 1
#endif
#if __has_include("macstatic_bin.h")
#include "macstatic_bin.h"
#define HAVE_MACSTATIC 1
#endif

static int fails;
#define CHECK(c, ...) do { if (c) printf("ok   " __VA_ARGS__); else { printf("FAIL " __VA_ARGS__); fails++; } printf("\n"); } while (0)

static int run(const char *path, const char *out)
{
    int p[2];
    if (pipe2(p, O_CLOEXEC) < 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        int fd = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) { dup2(fd, 1); close(fd); }
        char *argv[] = { (char *)path, NULL };
        char *env[] = { "HOME=/root", NULL };
        execve(path, argv, env);
        int e = errno;
        write(p[1], &e, sizeof e);
        _exit(127);
    }
    close(p[1]);
    int e = 0;
    ssize_t n = read(p[0], &e, sizeof e);
    close(p[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    return n == sizeof e ? (0x10000 | e) : st;
}

static const char *desc(int st, char *buf)
{
    if (st & 0x10000) sprintf(buf, "execve failed, errno %d (%s)", st & 0xffff, strerror(st & 0xffff));
    else if (WIFEXITED(st)) sprintf(buf, "exit %d", WEXITSTATUS(st));
    else if (WIFSIGNALED(st)) sprintf(buf, "signal %d", WTERMSIG(st));
    else sprintf(buf, "status %#x", st);
    return buf;
}

static void put(const char *path, const unsigned char *b, unsigned n)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    write(fd, b, n);
    close(fd);
}

static int file_has(const char *f, const char *s)
{
    FILE *fp = fopen(f, "r");
    if (!fp) return 0;
    char line[512];
    int found = 0;
    while (fgets(line, sizeof line, fp)) if (strstr(line, s)) found = 1;
    fclose(fp);
    return found;
}

int main(void)
{
    char b[128];
    setvbuf(stdout, NULL, _IONBF, 0);
    put("/tmp/rawmac", rawmac, rawmac_len);
    int st = run("/tmp/rawmac", "/tmp/rawmac.out");
    system("cat /tmp/rawmac.out");
    CHECK(st == 0 && file_has("/tmp/rawmac.out", "RAWMAC-DONE"), "milestone a: rawmac (BSD and Mach calls by class): %s", desc(st, b));

#ifdef HAVE_MACSTATIC
    put("/tmp/macstatic", macstatic, macstatic_len);
    st = run("/tmp/macstatic", "/tmp/macstatic.out");
    system("cat /tmp/macstatic.out");
    CHECK(st == 0 && file_has("/tmp/macstatic.out", "MACSTATIC-DONE fails=0"), "milestone b: macstatic (layouts, signals, fork, pipe, commpage, TLS): %s", desc(st, b));
#else
    printf("skip macstatic (not built in)\n");
#endif

#ifdef HAVE_DYLD
    /* Milestone (c) probe: Darling's dyld and a hello world linked against libSystem. The
     * program's LC_LOAD_DYLINKER path /usr/lib/dyld is changed to /tmp/gm/dyld (no /macos
     * root here; dyld comes gzip'd, GM_DYLD_PROBE=1 build only); informational only (Darling's libSystem still uses its Linux emulation). */
    mkdir("/tmp/gm", 0755);
    put("/tmp/gm/dyld.gz", dyld, dyld_len);
    system("gunzip -f /tmp/gm/dyld.gz");
    unsigned char *h = malloc(hello_len);
    memcpy(h, hello, hello_len);
    for (unsigned i = 0; i + 14 < hello_len; i++)
        if (!memcmp(h + i, "/usr/lib/dyld\0", 14)) { memcpy(h + i, "/tmp/gm/dyld\0\0", 14); break; }
    put("/tmp/gm/hello", h, hello_len);
    st = run("/tmp/gm/hello", "/tmp/gm/hello.out");
    system("cat /tmp/gm/hello.out");
    printf("info dyld probe (hello through Darling's dyld): %s\n", desc(st, b));
#endif

    /* Refused: cut after the load commands' first bytes, and page zero shrunk below 4 GiB */
    put("/tmp/badmac1", rawmac, 200);
    st = run("/tmp/badmac1", "/dev/null");
    CHECK(st == (0x10000 | ENOEXEC), "truncated Mach-O: ENOEXEC: %s", desc(st, b));
    unsigned char *m = malloc(rawmac_len);
    memcpy(m, rawmac, rawmac_len);
    /* the first load command is __PAGEZERO (vmsize at 32 + 32) */
    if (!memcmp(m + 32 + 8, "__PAGEZERO", 10)) {
        unsigned long small = 0x1000;
        memcpy(m + 32 + 32, &small, 8);
        put("/tmp/badmac2", m, rawmac_len);
        st = run("/tmp/badmac2", "/dev/null");
        CHECK(st == (0x10000 | ENOEXEC), "page zero below 4 GiB: ENOEXEC: %s", desc(st, b));
    } else
        CHECK(0, "rawmac's first load command is __PAGEZERO");
    printf("MACRUN-DONE fails=%d\n", fails);
    return fails != 0;
}
