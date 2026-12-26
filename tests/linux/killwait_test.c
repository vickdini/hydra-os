// w28-f: a parent must wake when its child is killed with SIGKILL while blocked.
// (NUC, 2026-12-26: hydra-sleep-test (bash, under sudo, from ssh) waited on `mmd`, which
// was stuck reading an answer from the terminal; `kill -9` of mmd removed it, but bash
// stayed in state S forever with no children; killing bash left sudo waiting the same way.)
//
// Each case: a child blocks in some call; the parent waits for it in some way; a third
// process (no child of the parent, alive for 8 s after) sends the child SIGKILL 300 ms
// later. The parent must see the child killed
// (WIFSIGNALED, SIGKILL) within 5 s.
//   Child blocks in:  pipe (read of an empty pipe), sock (read of a socketpair, as a
//                     command's stdin under sshd without a terminal), pty (read of a pty slave, not its
//                     terminal), ctty (read of its controlling terminal, a pty, in the
//                     foreground group: as mmd under ssh), sleep (nanosleep), wait (its own
//                     wait4 for a grandchild that sleeps), futex (pthread-less FUTEX_WAIT).
//   Parent waits in:  wait4 (waitpid(pid)), any (waitpid(-1, WUNTRACED), as bash), the two
//                     with SIGCHLD at SIG_DFL (wait4-dfl, any-dfl: no signal ends the wait,
//                     only the exit's wakeup), sigsuspend (a SIGCHLD handler,
//                     waitpid(WNOHANG) after sigsuspend), ppoll (a SIGCHLD handler writing a
//                     self-pipe, ppoll on it: as sudo). Seen more than 1.5 s after the kill
//                     counts as a FAIL (a wait its own timeout ended: a lost wakeup).
// Then the reported chain with real programs (when /bin/bash is there): bash -c 'CHILD;
// echo after' where CHILD reads its terminal; CHILD killed -> bash goes on (prints "after")
// and exits; then the same with bash killed while it waits -> its parent sees it.
//   killwait [ROUNDS]     all cases ROUNDS times (default 1)
//   killwait hold SEC     pipe/sock/ctty/sleep x the six waits at once, killed SEC s later
//                         (a suspend to RAM in between: tests/sleep/vm-sleep.sh w28kill)
// Last line: "KILLWAIT PASS" or "KILLWAIT FAIL n".
// Build: gcc -O1 -w -o killwait killwait_test.c -lutil
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static int fails;
static int chld_pipe[2] = {-1, -1};
static volatile sig_atomic_t chld_seen;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void on_chld(int s) {
    (void)s;
    chld_seen = 1;
    if (chld_pipe[1] >= 0) {
        int e = errno;
        (void)!write(chld_pipe[1], "c", 1);
        errno = e;
    }
}

static void state_of(pid_t pid, char *out, size_t n) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/stat", pid);
    FILE *f = fopen(p, "r");
    out[0] = 0;
    if (!f) {
        snprintf(out, n, "(no /proc/%d)", pid);
        return;
    }
    if (!fgets(out, n, f)) out[0] = 0;
    fclose(f);
    char *nl = strchr(out, '\n');
    if (nl) *nl = 0;
}

/* The child's blocking call. Never returns. */
static void child_block(const char *how, int fd) {
    if (!strcmp(how, "pipe") || !strcmp(how, "sock") || !strcmp(how, "pty") || !strcmp(how, "ctty")) {
        char c;
        for (;;) (void)!read(fd, &c, 1);
    } else if (!strcmp(how, "sleep")) {
        for (;;) sleep(100);
    } else if (!strcmp(how, "wait")) {
        pid_t g = fork();
        if (g == 0) {
            sleep(30);
            _exit(0);
        }
        for (;;) waitpid(g, NULL, 0);
    } else if (!strcmp(how, "futex")) {
        static int word;
        for (;;) syscall(SYS_futex, &word, FUTEX_WAIT, 0, NULL, NULL, 0);
    }
    _exit(99);
}

/* Sends `pid` SIGKILL after `ms` from a process that is no child of the caller and lives
   on for 8 s after it (as the NUC's `kill -9` from another ssh session): no other exit in
   the parent's family, nor any exit at all, wakes the parent meanwhile (any exit wakes
   every waiter's check, which would hide a lost wakeup). The intermediate process is
   reaped here before the kill. */
static void killer(pid_t pid, int ms) {
    pid_t k = fork();
    if (k == 0) {
        if (fork() == 0) {
            usleep(ms * 1000);
            kill(pid, SIGKILL);
            sleep(8);
            _exit(0);
        }
        _exit(0);
    }
    waitpid(k, NULL, 0);
}

/* Waits for `pid` the way `wait_how` says, at most `limit` s. 1: seen killed. */
static int parent_wait(pid_t pid, const char *wait_how, double limit, int *status) {
    double end = now() + limit;
    if (!strncmp(wait_how, "wait4", 5) || !strncmp(wait_how, "any", 3)) {
        /* blocking, ended by an alarm; "-dfl": SIGCHLD at SIG_DFL meanwhile (review 1: with a
           handler the signal itself ends the wait, which would hide a lost wakeup) */
        int dfl = strstr(wait_how, "-dfl") != NULL;
        struct sigaction old_sa, dfl_sa;
        memset(&dfl_sa, 0, sizeof dfl_sa);
        dfl_sa.sa_handler = SIG_DFL;
        if (dfl) sigaction(SIGCHLD, &dfl_sa, &old_sa);
        alarm((unsigned)limit + 1);
        int ret = 0;
        for (;;) {
            pid_t r = !strncmp(wait_how, "wait4", 5) ? waitpid(pid, status, 0) : waitpid(-1, status, WUNTRACED);
            if (r == pid) {
                ret = 1;
                break;
            }
            if (r < 0 && errno == EINTR && now() >= end) break;
            if (r < 0 && errno != EINTR) {
                printf("  waitpid: %s\n", strerror(errno));
                break;
            }
            /* another child (the killer) */
        }
        alarm(0);
        if (dfl) sigaction(SIGCHLD, &old_sa, NULL);
        return ret;
    }
    if (!strcmp(wait_how, "sigsuspend")) {
        sigset_t blocked, old;
        sigemptyset(&blocked);
        sigaddset(&blocked, SIGCHLD);
        sigprocmask(SIG_BLOCK, &blocked, &old);
        alarm((unsigned)limit + 1);
        for (;;) {
            pid_t r = waitpid(pid, status, WNOHANG);
            if (r == pid) {
                alarm(0);
                sigprocmask(SIG_SETMASK, &old, NULL);
                return 1;
            }
            if (now() >= end) break;
            sigset_t wait_mask = old;
            sigdelset(&wait_mask, SIGCHLD);
            sigsuspend(&wait_mask);
        }
        alarm(0);
        sigprocmask(SIG_SETMASK, &old, NULL);
        return 0;
    }
    if (!strcmp(wait_how, "ppoll")) {
        for (;;) {
            pid_t r = waitpid(pid, status, WNOHANG);
            if (r == pid) return 1;
            double left = end - now();
            if (left <= 0) return 0;
            struct pollfd p = {chld_pipe[0], POLLIN, 0};
            struct timespec ts = {(time_t)left, (long)((left - (time_t)left) * 1e9)};
            int n = ppoll(&p, 1, &ts, NULL);
            if (n > 0) {
                char b[16];
                (void)!read(chld_pipe[0], b, sizeof b);
            }
        }
    }
    return 0;
}

static void on_alarm(int s) { (void)s; }

static void one_at(const char *how, const char *wait_how, int kill_ms, double limit) {
    int fds[2] = {-1, -1}, master = -1, slave = -1;
    if (!strcmp(how, "pipe")) {
        if (pipe(fds)) { perror("pipe"); fails++; return; }
    } else if (!strcmp(how, "sock")) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds)) { perror("socketpair"); fails++; return; }
    } else if (!strcmp(how, "pty") || !strcmp(how, "ctty")) {
        if (openpty(&master, &slave, NULL, NULL, NULL)) { perror("openpty"); fails++; return; }
    }
    chld_seen = 0;
    double t0 = now();
    pid_t c = fork();
    if (c == 0) {
        int fd = fds[0];
        if (!strcmp(how, "pty")) fd = slave;
        if (!strcmp(how, "ctty")) {
            setsid();
            ioctl(slave, TIOCSCTTY, 0);
            tcsetpgrp(slave, getpgrp());
            fd = open("/dev/tty", O_RDONLY);
            if (fd < 0) fd = slave;
        }
        child_block(how, fd);
    }
    usleep(100 * 1000); /* the child is in its call */
    killer(c, kill_ms);
    int status = 0;
    int ok = parent_wait(c, wait_how, limit, &status);
    double dt = now() - t0;
    /* (review 1: seen late is a lost wakeup too: an alarm or a timeout ended the wait and
       the reap came after; the kill is due kill_ms after the 100 ms start) */
    double due = 0.1 + kill_ms / 1000.0, late = dt - due;
    if (ok && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL && late > 1.5) {
        printf("  %-6s %-10s: FAIL (seen %.2f s after the kill: the wakeup was lost, the wait ended by its own timeout)\n", how, wait_how, late);
        fails++;
    } else if (ok && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) {
        printf("  %-6s %-10s: ok (%.2f s)\n", how, wait_how, dt);
    } else {
        char st[512];
        state_of(c, st, sizeof st);
        printf("  %-6s %-10s: FAIL (%s, status %#x, after %.2f s; child: %s)\n", how, wait_how, ok ? "wrong status" : "the parent did not see the child killed", status, dt, st);
        fails++;
        kill(c, SIGKILL);
        waitpid(c, NULL, WNOHANG);
    }
    /* (ppoll: a SIGCHLD for the killer may still be in the pipe) */
    if (chld_pipe[0] >= 0) {
        char b[64];
        while (read(chld_pipe[0], b, sizeof b) > 0) {}
    }
    if (fds[0] >= 0) { close(fds[0]); close(fds[1]); }
    if (master >= 0) { close(master); close(slave); }
}

static void one(const char *how, const char *wait_how) { one_at(how, wait_how, 300, 5.0); }

/* w28-f `hold SEC`: the cases at once, each killed SEC s later (a suspend to RAM in
   between: the NUC's parent had waited across sleeps); each case in its own process */
static int hold(int sec) {
    const char *hows[] = {"pipe", "sock", "ctty", "sleep"};
    const char *waits[] = {"wait4", "any", "wait4-dfl", "any-dfl", "sigsuspend", "ppoll"};
    int n = 0, bad = 0;
    for (unsigned i = 0; i < sizeof hows / sizeof *hows; i++)
        for (unsigned j = 0; j < sizeof waits / sizeof *waits; j++) {
            pid_t p = fork();
            if (p == 0) {
                fails = 0;
                /* (its own SIGCHLD pipe: the others' would steal its byte) */
                close(chld_pipe[0]);
                close(chld_pipe[1]);
                if (pipe2(chld_pipe, O_NONBLOCK | O_CLOEXEC)) _exit(2);
                one_at(hows[i], waits[j], sec * 1000, sec + 20.0);
                _exit(fails != 0);
            }
            if (p > 0) n++;
        }
    printf("KILLWAIT HOLDING %d case(s), killed in %d s\n", n, sec);
    fflush(stdout);
    for (int k = 0; k < n; k++) {
        int st = 0;
        pid_t r;
        do r = wait(&st); while (r < 0 && errno == EINTR);
        if (r < 0) { bad++; break; }
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) bad++;
    }
    return bad;
}

/* The child is in a background group of the parent's terminal session and reads the
   terminal: SIGTTIN stops it; the parent (waitpid(-1, WUNTRACED), as bash) sees the stop,
   waits again; the child is killed: the parent must see it. */
static void ttin(void) {
    int master, slave;
    if (openpty(&master, &slave, NULL, NULL, NULL)) { perror("openpty"); fails++; return; }
    double t0 = now();
    pid_t s = fork();
    if (s == 0) {
        /* a session on the pty, as a login shell's */
        setsid();
        ioctl(slave, TIOCSCTTY, 0);
        tcsetpgrp(slave, getpgrp());
        signal(SIGCHLD, SIG_DFL);
        pid_t c = fork();
        if (c == 0) {
            setpgid(0, 0); /* background */
            char ch;
            int fd = open("/dev/tty", O_RDONLY);
            for (;;) (void)!read(fd < 0 ? slave : fd, &ch, 1);
        }
        setpgid(c, c);
        int st = 0, stopped = 0;
        alarm(8);
        pid_t r = waitpid(-1, &st, WUNTRACED);
        if (r == c && WIFSTOPPED(st)) stopped = 1;
        kill(c, SIGKILL);
        r = waitpid(-1, &st, WUNTRACED);
        alarm(0);
        if (r == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL) _exit(stopped ? 0 : 2);
        printf("  ttin: second waitpid %d errno %d status %#x (stopped first: %d)\n", r, r < 0 ? errno : 0, st, stopped);
        _exit(1);
    }
    int status = 0;
    int ok = parent_wait(s, "wait4", 12.0, &status);
    if (ok && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        printf("  ttin   stopped, killed: ok (%.2f s)\n", now() - t0);
    } else {
        printf("  ttin   stopped, killed: FAIL (%s, status %#x)\n", ok ? "wrong status" : "not seen", status);
        fails++;
        kill(s, SIGKILL);
        waitpid(s, NULL, 0);
    }
    close(master);
    close(slave);
}

/* bash runs CHILD (reads its terminal) then echoes "after"; CHILD is killed: bash must go
   on. With `kill_bash`, bash itself is killed while it waits: its parent must see it. */
static void chain(int kill_bash, int sudo) {
    if (access("/bin/bash", X_OK)) {
        printf("  chain: skipped (no /bin/bash)\n");
        return;
    }
    if (sudo && (geteuid() != 0 || access("/usr/bin/sudo", X_OK))) {
        printf("  sudo chain: skipped (needs root and sudo)\n");
        return;
    }
    int master, slave;
    if (openpty(&master, &slave, NULL, NULL, NULL)) { perror("openpty"); fails++; return; }
    char marker[64];
    snprintf(marker, sizeof marker, "/tmp/killwait.%d", getpid());
    unlink(marker);
    double t0 = now();
    pid_t b = fork();
    if (b == 0) {
        setsid();
        ioctl(slave, TIOCSCTTY, 0);
        dup2(slave, 0);
        dup2(slave, 1);
        dup2(slave, 2);
        close(master);
        char cmd[256];
        /* the child reads the terminal (as mmd asking "overwrite?"); its pid in the marker */
        snprintf(cmd, sizeof cmd, "sh -c 'echo $$ > %s.c; exec head -c 1 /dev/tty'; echo after > %s", marker, marker);
        if (sudo) execl("/usr/bin/sudo", "sudo", "/bin/bash", "-c", cmd, (char *)NULL);
        else execl("/bin/bash", "bash", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    close(slave);
    char cpath[80];
    snprintf(cpath, sizeof cpath, "%s.c", marker);
    pid_t c = 0;
    /* (sudo: bash's pid is not b; it is the child's parent) */
    for (int i = 0; i < 200 && c <= 0; i++) {
        usleep(50 * 1000);
        FILE *f = fopen(cpath, "r");
        if (f) {
            if (fscanf(f, "%d", &c) != 1) c = 0;
            fclose(f);
        }
    }
    if (c <= 0) {
        printf("  chain: FAIL (the child never started)\n");
        fails++;
        kill(b, SIGKILL);
        waitpid(b, NULL, 0);
        close(master);
        return;
    }
    usleep(300 * 1000); /* in its read */
    pid_t inner = b; /* the bash that waits for the child */
    if (sudo) {
        char p[64], st[512];
        snprintf(p, sizeof p, "/proc/%d/stat", c);
        FILE *f = fopen(p, "r");
        if (f && fgets(st, sizeof st, f)) {
            char *rp = strrchr(st, ')');
            int ppid = 0;
            if (rp && sscanf(rp + 2, "%*c %d", &ppid) == 1) inner = ppid;
        }
        if (f) fclose(f);
    }
    kill(kill_bash ? inner : c, SIGKILL);
    int status = 0;
    int ok = parent_wait(b, "wait4", 8.0, &status);
    double dt = now() - t0;
    int after = access(marker, F_OK) == 0;
    const char *name = kill_bash ? "bash killed" : "child killed";
    const char *what = sudo ? "sudo chain" : "chain";
    /* (sudo answers a killed command with 128 + 9, or dies of the same signal) */
    int killed = ok && ((WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) || (sudo && WIFEXITED(status) && WEXITSTATUS(status) == 137));
    if (!kill_bash && ok && WIFEXITED(status) && after) {
        printf("  %-10s %-12s: ok (bash went on and exited %d, %.2f s)\n", what, name, WEXITSTATUS(status), dt);
    } else if (kill_bash && killed) {
        printf("  %-10s %-12s: ok (%.2f s)\n", what, name, dt);
    } else {
        char sb[512], sc[512], si[512];
        state_of(b, sb, sizeof sb);
        state_of(c, sc, sizeof sc);
        state_of(inner, si, sizeof si);
        printf("  %-10s %-12s: FAIL (%s, status %#x, after %d, %.2f s; top: %s; bash: %s; child: %s)\n", what, name, ok ? "wrong status" : "not seen", status, after, dt, sb, si, sc);
        fails++;
        kill(c, SIGKILL);
        kill(inner, SIGKILL);
        kill(b, SIGKILL);
        usleep(200 * 1000);
        waitpid(b, NULL, WNOHANG);
    }
    kill(c, SIGKILL);
    unlink(marker);
    unlink(cpath);
    close(master);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL);
    sa.sa_handler = on_chld;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sa, NULL);
    if (pipe2(chld_pipe, O_NONBLOCK | O_CLOEXEC)) perror("pipe2");
    const char *hows[] = {"pipe", "sock", "pty", "ctty", "sleep", "wait", "futex"};
    const char *waits[] = {"wait4", "any", "wait4-dfl", "any-dfl", "sigsuspend", "ppoll"};
    if (argc > 2 && !strcmp(argv[1], "hold")) {
        int bad = hold(atoi(argv[2]));
        if (bad) printf("KILLWAIT FAIL %d\n", bad);
        else printf("KILLWAIT PASS\n");
        return bad != 0;
    }
    int rounds = argc > 1 ? atoi(argv[1]) : 1;
    if (rounds < 1) rounds = 1;
    for (int r = 0; r < rounds; r++) {
        for (unsigned i = 0; i < sizeof hows / sizeof *hows; i++)
            for (unsigned j = 0; j < sizeof waits / sizeof *waits; j++) one(hows[i], waits[j]);
        chain(0, 0);
        chain(1, 0);
        chain(0, 1);
        chain(1, 1);
        ttin();
    }
    if (fails) printf("KILLWAIT FAIL %d\n", fails);
    else printf("KILLWAIT PASS\n");
    return fails != 0;
}
