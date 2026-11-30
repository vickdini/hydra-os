/*
 * fxjail: FreeBSD jails on Hydra (microkernel wave 13, Group FX), with FreeBSD's own tools.
 *
 *   fxjail          (as root inside the FreeBSD root)
 *
 * jail -c (persist, host.hostname, a root of its own), jls, jexec: the jail's host name,
 * security.jail.jailed, ps inside sees only the jail, ls of the jail's root, a mount and a
 * kill of a host process refused, sysctl writes refused; jail_get by name and lastjid;
 * jail -r kills and removes. Prints "ok NAME" / "FAIL NAME ..."; last line
 * "FXJAIL-DONE fails=N".
 * Build: tools/personality/build-fxtests.sh (-ljail)
 */
#include <sys/param.h>
#include <sys/jail.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/event.h>
#include <errno.h>
#include <jail.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fails;
static char out[16384];

static void check(const char *name, int ok, const char *detail)
{
    if (ok)
        printf("ok %s\n", name);
    else {
        printf("FAIL %s [%s]\n", name, detail ? detail : "");
        fails++;
    }
    fflush(stdout);
}

/* Runs a shell command; its output (stdout+stderr) in out; returns the exit status. */
static int sh(const char *cmd)
{
    char full[2048];
    snprintf(full, sizeof full, "%s 2>&1", cmd);
    FILE *p = popen(full, "r");
    if (!p) {
        out[0] = 0;
        return -1;
    }
    size_t n = fread(out, 1, sizeof out - 1, p);
    out[n] = 0;
    int st = pclose(p);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

static int lines(const char *s)
{
    int n = 0;
    for (; *s; s++)
        n += *s == '\n';
    return n;
}

/* (review) inside a jail: an EVFILT_PROC knote on a host process must fail with ESRCH */
static int kq_mode(int pid)
{
    int kq = kqueue();
    struct kevent ch, ev;
    EV_SET(&ch, pid, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, NULL);
    struct timespec ts = { 0, 0 };
    int n = kevent(kq, &ch, 1, &ev, 1, &ts);
    int err = n == 1 && (ev.flags & EV_ERROR) ? (int)ev.data : (n < 0 ? errno : 0);
    if (err == ESRCH)
        printf("KQ-ESRCH\n");
    else
        printf("KQ-OTHER %d %d\n", n, err);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 2 && strcmp(argv[1], "kq") == 0)
        return kq_mode(atoi(argv[2]));
    char cmd[1024];
    sh("jail -r fxt1 fxt2 >/dev/null 2>&1; rm -rf /tmp/fxjr; mkdir -p /tmp/fxjr/bin /tmp/fxjr/tmp && cp /rescue/sh /tmp/fxjr/bin/sh && cp /rescue/ls /tmp/fxjr/bin/ls && echo inside > /tmp/fxjr/marker");
    int r = sh("jail -c name=fxt1 path=/ host.hostname=fxjailhost persist");
    check("jail -c name=fxt1 path=/ host.hostname=fxjailhost persist", r == 0, out);
    r = sh("jls");
    check("jls lists fxt1's host name", r == 0 && strstr(out, "fxjailhost") != NULL, out);
    int jid = jail_getid("fxt1");
    check("jail_getid(fxt1) (jail_get by name)", jid > 0, "");
    r = sh("jexec fxt1 hostname");
    check("hostname inside: fxjailhost", r == 0 && strstr(out, "fxjailhost") != NULL, out);
    sh("hostname");
    check("hostname outside unchanged", strstr(out, "fxjailhost") == NULL, out);
    r = sh("jexec fxt1 sysctl -n security.jail.jailed");
    check("security.jail.jailed inside: 1", r == 0 && out[0] == '1', out);
    sh("sysctl -n security.jail.jailed");
    check("security.jail.jailed outside: 0", out[0] == '0', out);
    /* A sleeper in the jail, then ps inside: the jail's processes only */
    sh("jexec fxt1 sh -c 'sleep 60 >/dev/null 2>&1 & echo $!'");
    int sleeper = atoi(out);
    r = sh("jexec fxt1 ps ax -o pid,jid,comm");
    int n = lines(out);
    check("ps ax inside sees only the jail (header, sleep, ps: at most 4 lines)", r == 0 && n >= 2 && n <= 4 && strstr(out, "sleep") && !strstr(out, "fxjail"), out);
    sh("ps ax -o pid,jid,comm");
    char want[32];
    snprintf(want, sizeof want, "%d", sleeper);
    check("ps outside sees the jailed sleep", sleeper > 0 && strstr(out, want) != NULL && lines(out) > 4, out);
    snprintf(cmd, sizeof cmd, "jexec fxt1 kill -0 %d", (int)getpid());
    r = sh(cmd);
    check("kill of a host process from inside refused", r != 0, out);
    snprintf(cmd, sizeof cmd, "jexec fxt1 /tmp/fxjail kq %d", (int)getpid());
    sh(cmd);
    check("kqueue EVFILT_PROC on a host process from inside: ESRCH", strstr(out, "KQ-ESRCH") != NULL, out);
    r = sh("jexec fxt1 mount -t tmpfs tmpfs /mnt");
    check("mount inside refused", r != 0, out);
    r = sh("jexec fxt1 sysctl kern.hostname=other");
    check("sysctl write inside refused", r != 0, out);
    sh("jexec fxt1 hostname");
    check("host name inside unchanged", strstr(out, "fxjailhost") != NULL, out);
    r = sh("jexec fxt1 jail -c name=nested path=/ persist");
    check("a jail inside the jail refused (children.max 0)", r != 0, out);

    /* A jail with a root of its own */
    r = sh("jail -c name=fxt2 path=/tmp/fxjr host.hostname=second persist");
    check("jail -c name=fxt2 path=/tmp/fxjr", r == 0, out);
    r = sh("jexec fxt2 /bin/ls /");
    check("ls / inside fxt2 shows its own root", r == 0 && strstr(out, "marker") && strstr(out, "bin") && !strstr(out, "usr"), out);
    r = sh("jls -n name host.hostname");
    check("jls -n shows both jails", r == 0 && strstr(out, "name=fxt1") && strstr(out, "name=fxt2") && strstr(out, "host.hostname=second"), out);

    /* jail_get through libjail: lastjid walks the jails */
    struct jailparam jp[2];
    jailparam_init(&jp[0], "lastjid");
    jailparam_init(&jp[1], "name");
    jailparam_import(&jp[0], "0");
    int seen = 0, j;
    while ((j = jailparam_get(jp, 2, 0)) > 0) {
        seen++;
        jailparam_import_raw(&jp[0], &j, sizeof j);
    }
    jailparam_free(jp, 2);
    check("jail_get with lastjid walks 2 jails", seen == 2, "");

    /* jail -r: the sleeper is killed, the jail goes */
    r = sh("jail -r fxt1");
    check("jail -r fxt1", r == 0, out);
    sleep(1);
    snprintf(cmd, sizeof cmd, "kill -0 %d", sleeper);
    r = sh(cmd);
    check("the jailed sleep was killed", sleeper > 0 && r != 0, out);
    sh("jail -r fxt2");
    r = sh("jls");
    check("jls empty after removal", lines(out) <= 1, out);
    check("jail_getid(fxt1) gone", jail_getid("fxt1") < 0, "");
    sh("rm -rf /tmp/fxjr");
    printf("FXJAIL-DONE fails=%d\n", fails);
    return fails != 0;
}
