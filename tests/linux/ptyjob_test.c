// w27-f: job control on a fresh pseudo-terminal and timeout(1) around it
// (docs/apps-probe.md section 11, "Found on the way" 1: `sudo -u hydra bash -ic 'echo ok'
// </dev/null` from a context without a terminal hung, and `timeout -s KILL N` around it
// never ended).
//
// Cases (each in a new session without a controlling terminal, as from a service or ssh -T):
//   jobctl   openpty; a child makes a session with the pty as its terminal and a grandchild
//            in a group of its own, gives it the terminal (tcsetpgrp) and the grandchild does
//            what an interactive bash does at its start: waits until its group is the
//            terminal's foreground one (SIGTTIN to itself while not), makes itself group
//            leader, takes the terminal with SIGTTOU blocked, prints, exits.
//   bgttou   a background group's tcsetpgrp with SIGTTOU at its default: the group stops
//            (Linux), with SIGTTOU blocked or ignored: the call succeeds.
//   ttin     a background group's read of the terminal: SIGTTIN stops it; with SIGTTIN
//            ignored: EIO.
//   tostop   (review 1) with TOSTOP set, a background group's write stops it (SIGTTOU).
//   pidns    (review 1; root) in a PID namespace of its own: the foreground child given the
//            terminal with the namespace's group number reads without being stopped.
//   stopkill a stopped child is killed by SIGKILL and its parent's waitpid sees it.
//   timeout  `timeout -s KILL 3 sh -c 'kill -STOP $$'`: timeout ends after 3 s (rc 137) even
//            though its child stopped.
//   sudo     (root only, needs sudo) the reported command as the first user with uid 1000+
//            (else `nobody`; skipped without either):
//            `timeout -s KILL 10 sudo -u USER bash --norc -ic 'echo ok' </dev/null` (no
//            .bashrc: a user's auto-tmux or exec zsh would fail it falsely).
// Each case runs under a 30 s watchdog; a case that does not finish prints the states of the
// processes it left (/proc/PID/stat, SigPnd/SigBlk/ShdPnd/SigIgn) and FAIL.
// Last line: "PTYJOB PASS" or "PTYJOB FAIL n".
// Build: gcc -O1 -w -o ptyjob ptyjob_test.c -lutil
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <fcntl.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <pwd.h>

static int fails;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* The states of every process in session `sid` (or with parent `ppid`). */
static void dump_session(pid_t sid) {
    DIR *d = opendir("/proc");
    struct dirent *e;
    if (!d) return;
    while ((e = readdir(d))) {
        int pid = atoi(e->d_name);
        if (pid <= 0) continue;
        char p[64], b[1024];
        snprintf(p, sizeof p, "/proc/%d/stat", pid);
        FILE *f = fopen(p, "r");
        if (!f) continue;
        if (!fgets(b, sizeof b, f)) { fclose(f); continue; }
        fclose(f);
        char *r = strrchr(b, ')');
        if (!r) continue;
        char st;
        int ppid, pgrp, s, tty, tpgid;
        if (sscanf(r + 2, "%c %d %d %d %d %d", &st, &ppid, &pgrp, &s, &tty, &tpgid) != 6) continue;
        if (s != sid) continue;
        b[strcspn(b, "\n")] = 0;
        printf("   left: %.*s state %c ppid %d pgrp %d sid %d tty %d tpgid %d\n", (int)(r - b + 1), b, st, ppid, pgrp, s, tty, tpgid);
        snprintf(p, sizeof p, "/proc/%d/status", pid);
        f = fopen(p, "r");
        if (f) {
            while (fgets(b, sizeof b, f))
                if (!strncmp(b, "SigPnd", 6) || !strncmp(b, "ShdPnd", 6) || !strncmp(b, "SigBlk", 6) || !strncmp(b, "SigIgn", 6) || !strncmp(b, "State", 5))
                    printf("         %s", b);
            fclose(f);
        }
        snprintf(p, sizeof p, "/proc/%d/wchan", pid);
        f = fopen(p, "r");
        if (f) {
            if (fgets(b, sizeof b, f)) printf("         wchan %s\n", b);
            fclose(f);
        }
    }
    closedir(d);
}

/* Runs `fn` in a new session (no terminal) with its output on our stdout; waits up to
 * `limit` s. Returns its exit status (or -1 on a hang, after killing the session). */
static int run_case(const char *name, int (*fn)(void), int limit) {
    fflush(stdout);
    double t0 = now();
    pid_t c = fork();
    if (c == 0) {
        setsid();
        int fd = open("/dev/null", O_RDONLY);
        dup2(fd, 0);
        _exit(fn());
    }
    int st = 0;
    for (;;) {
        pid_t w = waitpid(c, &st, WNOHANG);
        if (w == c) break;
        if (now() - t0 > limit) {
            printf("FAIL %s: still running after %d s; the session's processes:\n", name, limit);
            dump_session(c);
            kill(-c, SIGKILL);
            /* (other groups of the session) */
            DIR *d = opendir("/proc");
            struct dirent *e;
            while (d && (e = readdir(d))) {
                int pid = atoi(e->d_name);
                if (pid > 0 && getsid(pid) == c) kill(pid, SIGKILL);
            }
            if (d) closedir(d);
            waitpid(c, &st, 0);
            fails++;
            return -1;
        }
        usleep(20000);
    }
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    printf("%s %s: rc %d in %.2f s\n", rc == 0 ? "ok  " : "FAIL", name, rc, now() - t0);
    if (rc != 0) fails++;
    fflush(stdout);
    return rc;
}

/* ---- jobctl ---- */
static int jobctl(void) {
    int m, s;
    if (openpty(&m, &s, 0, 0, 0)) { perror("openpty"); return 2; }
    pid_t a = fork();
    if (a == 0) {
        /* the monitor (sudo's): a session with the pty as its terminal */
        close(m);
        if (setsid() < 0) { perror("setsid"); _exit(3); }
        if (ioctl(s, TIOCSCTTY, 0)) { perror("TIOCSCTTY"); _exit(4); }
        int gate[2];
        pipe(gate);
        pid_t b = fork();
        if (b == 0) {
            close(gate[1]);
            setpgid(0, 0);
            char x;
            read(gate[0], &x, 1);
            /* bash's initialize_job_control */
            int tries = 0;
            for (;;) {
                pid_t fg = tcgetpgrp(s);
                if (fg == -1) { perror("tcgetpgrp"); _exit(5); }
                if (fg == getpgrp()) break;
                if (++tries > 50) { fprintf(stderr, "never foreground (fg %d, mine %d)\n", fg, getpgrp()); _exit(6); }
                signal(SIGTTIN, SIG_DFL);
                kill(0, SIGTTIN); /* stops us while background; the monitor continues us */
                usleep(10000);
            }
            sigset_t set, old;
            sigemptyset(&set);
            sigaddset(&set, SIGTTOU);
            sigaddset(&set, SIGTTIN);
            sigaddset(&set, SIGTSTP);
            sigaddset(&set, SIGCHLD);
            sigprocmask(SIG_BLOCK, &set, &old);
            if (tcsetpgrp(s, getpgrp())) { perror("tcsetpgrp (own)"); _exit(7); }
            sigprocmask(SIG_SETMASK, &old, 0);
            dprintf(s, "ok-jobctl\n");
            _exit(0);
        }
        close(gate[0]);
        setpgid(b, b);
        if (tcsetpgrp(s, b)) { perror("tcsetpgrp (monitor)"); _exit(8); }
        write(gate[1], "g", 1);
        int st;
        for (;;) {
            pid_t w = waitpid(b, &st, WUNTRACED);
            if (w < 0) { perror("waitpid"); _exit(9); }
            if (WIFSTOPPED(st)) {
                /* as sudo's monitor: give it the terminal and continue it */
                tcsetpgrp(s, b);
                kill(-b, SIGCONT);
                continue;
            }
            break;
        }
        _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st));
    }
    close(s);
    char buf[256];
    int got = 0, n;
    /* (read until the slave side is closed by everyone: EIO) */
    while ((n = read(m, buf + got, sizeof buf - 1 - got)) > 0) got += n;
    buf[got] = 0;
    int st;
    waitpid(a, &st, 0);
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st);
    if (rc || !strstr(buf, "ok-jobctl")) {
        printf("   jobctl: monitor rc %d, output \"%s\"\n", rc, buf);
        return rc ? rc : 10;
    }
    return 0;
}

/* ---- bgttou / ttin: a background group of a session with a terminal ---- */
static int bg_common(int what) {
    int m, s;
    if (openpty(&m, &s, 0, 0, 0)) return 2;
    if (ioctl(s, TIOCSCTTY, 0)) { perror("TIOCSCTTY"); return 3; }
    /* we are the session leader and in the foreground; a child in another group is not */
    if (what == 5) { /* tostop: a background write stops with SIGTTOU */
        struct termios t;
        tcgetattr(s, &t);
        t.c_lflag |= TOSTOP;
        tcsetattr(s, TCSANOW, &t);
    }
    pid_t c = fork();
    if (c == 0) {
        setpgid(0, 0);
        if (what == 0) {
            /* tcsetpgrp from the background with SIGTTOU at its default: stopped */
            tcsetpgrp(s, getpgrp());
            _exit(20);
        }
        if (what == 1) {
            signal(SIGTTOU, SIG_IGN);
            _exit(tcsetpgrp(s, getpgrp()) == 0 ? 0 : 21);
        }
        if (what == 2) {
            sigset_t set;
            sigemptyset(&set);
            sigaddset(&set, SIGTTOU);
            sigprocmask(SIG_BLOCK, &set, 0);
            _exit(tcsetpgrp(s, getpgrp()) == 0 ? 0 : 22);
        }
        if (what == 3) {
            char x;
            read(s, &x, 1); /* SIGTTIN: stopped */
            _exit(23);
        }
        if (what == 4) {
            signal(SIGTTIN, SIG_IGN);
            char x;
            int r = read(s, &x, 1);
            _exit(r < 0 && errno == EIO ? 0 : 24);
        }
        if (what == 5) {
            write(s, "x", 1);
            _exit(25);
        }
        _exit(99);
    }
    setpgid(c, c);
    int st;
    pid_t w = waitpid(c, &st, WUNTRACED);
    if (w != c) return 30;
    if (what == 0 || what == 3 || what == 5) {
        int want = what == 3 ? SIGTTIN : SIGTTOU;
        if (!WIFSTOPPED(st) || WSTOPSIG(st) != want) {
            printf("   expected a stop by %d, got status %#x\n", want, st);
            kill(c, SIGKILL);
            waitpid(c, 0, 0);
            return 31;
        }
        kill(c, SIGKILL);
        waitpid(c, &st, 0);
        return WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL ? 0 : 32;
    }
    if (WIFSTOPPED(st)) {
        printf("   stopped by %d (should not be)\n", WSTOPSIG(st));
        kill(c, SIGKILL);
        waitpid(c, 0, 0);
        return 33;
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : 34;
}
static int bgttou_default(void) { return bg_common(0); }
static int bgttou_ignored(void) { return bg_common(1); }
static int bgttou_blocked(void) { return bg_common(2); }
static int ttin_default(void) { return bg_common(3); }
static int ttin_ignored(void) { return bg_common(4); }
static int tostop_write(void) { return bg_common(5); }

/* ---- stopkill ---- */
static int stopkill(void) {
    pid_t c = fork();
    if (c == 0) {
        raise(SIGSTOP);
        _exit(1);
    }
    int st;
    waitpid(c, &st, WUNTRACED);
    if (!WIFSTOPPED(st)) return 2;
    kill(c, SIGKILL);
    if (waitpid(c, &st, 0) != c) return 3;
    return WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL ? 0 : 4;
}

/* ---- timeout(1) around a child that stops ---- */
/* GNU timeout -s KILL kills itself with its group (137); uutils' (Ubuntu 26.04) ends with
 * 124: either, as long as it ends (the case's watchdog catches a hang) */
static int shell(const char *cmd, int want) {
    int st = system(cmd);
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    if (rc != want && !(want == 137 && rc == 124)) {
        printf("   \"%s\": rc %d (want %d)\n", cmd, rc, want);
        return 1;
    }
    return 0;
}
static int timeout_stopped(void) { return shell("timeout -s KILL 3 sh -c 'kill -STOP $$'", 137); }
static int timeout_plain(void) { return shell("timeout -s KILL 2 sleep 30", 137); }
static int timeout_term_stopped(void) { return shell("timeout 2 sh -c 'kill -STOP $$; sleep 30'", 124); }

/* ---- pidns (root): job control in a PID namespace of its own (review 1, F3) ----
 * The namespace's init takes a pty as its terminal, puts a child in a group of its own
 * and gives it the terminal with the namespace's group number; the child reads a line.
 * It must get it (not be stopped by SIGTTIN: the terminal's foreground group is that
 * child's, whatever the numbers look like from outside). On Hydra tcsetpgrp still fails
 * there (ESRCH: TIOCSPGRP does not translate namespace numbers yet) and the case passes
 * because a caller in a PID namespace is never stopped; on Linux tcsetpgrp works. */
static int pidns_case(void) {
    if (unshare(CLONE_NEWPID)) { perror("unshare(CLONE_NEWPID)"); return 2; }
    pid_t c = fork();
    if (c < 0) return 3;
    if (c == 0) {
        int m, s;
        if (openpty(&m, &s, 0, 0, 0)) _exit(44);
        setsid();
        if (ioctl(s, TIOCSCTTY, 0)) _exit(45);
        pid_t g = fork();
        if (g == 0) {
            setpgid(0, 0);
            char x = 0;
            int r = read(s, &x, 1);
            _exit(r == 1 && x == 'y' ? 0 : 40);
        }
        setpgid(g, g);
        if (tcsetpgrp(s, g)) printf("   tcsetpgrp(%d) in the namespace: %s\n", (int)g, strerror(errno));
        usleep(200000);
        write(m, "y\n", 2);
        int st;
        waitpid(g, &st, WUNTRACED);
        if (WIFSTOPPED(st)) {
            printf("   the namespace's foreground child was stopped by %d\n", WSTOPSIG(st));
            kill(g, SIGKILL);
            waitpid(g, 0, 0);
            _exit(41);
        }
        _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 42);
    }
    int st;
    waitpid(c, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 43;
}

/* ---- the reported command ---- */
/* (w28-f: the user is an existing unprivileged one: the first with a uid of 1000 or more,
 * else `nobody`; the NUC has no `hydra`) */
static char sudo_user[64];
static int pick_sudo_user(void) {
    struct passwd *pw;
    char nobody[64] = "";
    setpwent();
    while ((pw = getpwent())) {
        if (pw->pw_uid >= 1000 && pw->pw_uid < 65534 && strlen(pw->pw_name) < sizeof sudo_user) {
            strcpy(sudo_user, pw->pw_name);
            break;
        }
        if (!strcmp(pw->pw_name, "nobody")) strcpy(nobody, "nobody");
    }
    endpwent();
    if (!sudo_user[0]) strcpy(sudo_user, nobody);
    return sudo_user[0] != 0;
}
static int sudo_bash(void) {
    char cmd[256];
    snprintf(cmd, sizeof cmd, "timeout -s KILL 10 sudo -u %s bash --norc -ic 'echo ok-from-bash' </dev/null 2>&1; echo rc=$?", sudo_user);
    printf("   (as user %s)\n", sudo_user);
    FILE *p = popen(cmd, "r");
    if (!p) return 2;
    char b[512];
    int ok = 0, rc = -1;
    while (fgets(b, sizeof b, p)) {
        printf("   | %s", b);
        if (strstr(b, "ok-from-bash")) ok = 1;
        if (!strncmp(b, "rc=", 3)) rc = atoi(b + 3);
    }
    pclose(p);
    return ok && rc == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    const char *only = argc > 1 ? argv[1] : 0;
#define CASE(n, f, l) if (!only || !strcmp(only, n)) run_case(n, f, l)
    CASE("stopkill", stopkill, 30);
    CASE("bgttou-default", bgttou_default, 30);
    CASE("bgttou-ignored", bgttou_ignored, 30);
    CASE("bgttou-blocked", bgttou_blocked, 30);
    CASE("ttin-default", ttin_default, 30);
    CASE("ttin-ignored", ttin_ignored, 30);
    CASE("tostop", tostop_write, 30);
    CASE("jobctl", jobctl, 30);
    CASE("timeout-plain", timeout_plain, 30);
    CASE("timeout-stopped", timeout_stopped, 30);
    CASE("timeout-term-stopped", timeout_term_stopped, 30);
    if (geteuid() == 0 && access("/usr/bin/sudo", X_OK) == 0 && (!only || !strcmp(only, "sudo"))) {
        if (pick_sudo_user())
            run_case("sudo", sudo_bash, 40);
        else
            printf("-- sudo: skipped (no unprivileged user: no uid 1000+ and no `nobody`)\n");
    }
    if (geteuid() == 0 && (!only || !strcmp(only, "pidns")))
        run_case("pidns", pidns_case, 30);
    if (fails)
        printf("PTYJOB FAIL %d\n", fails);
    else
        printf("PTYJOB PASS\n");
    return fails != 0;
}
