// w30-k: signals must end (or interrupt) a read of a terminal, as on Linux.
// (wave 29: `timeout -s KILL 20 hydra-vpn openvpn forget ...` as uid 1000 hung for more than
// 6 minutes in sudo's "[sudo] password for hydra:" prompt, reading the console.)
//
// Each case forks a child that blocks reading a terminal (the console on fd 0 when it is a
// terminal, else skipped; a pty slave), then signals it from the parent:
//   fg-kill     the child, in the foreground group, reads; SIGKILL -> reaped within 1 s
//   bg-kill     the child, in a background group of the session, reads: stopped by SIGTTIN
//               (as Linux), then SIGKILL -> reaped within 1 s
//   bg-ign      the same with SIGTTIN ignored: the read fails with EIO at once
//   stop-kill   the child is stopped with SIGSTOP while it reads; SIGKILL -> reaped
//   eintr       a SIGUSR1 handler without SA_RESTART: the read returns EINTR within 1 s
//   restart     a SIGUSR1 handler with SA_RESTART: the handler runs, the read goes on
//               (the child is still blocked 300 ms later), SIGKILL ends it
//   term        SIGTERM at its default action ends the reader
//   pty-*       fg-kill, eintr and stop-kill on a pty slave the child has as its
//               controlling terminal
//   sudo        (/usr/bin/sudo and /usr/bin/timeout there, console on fd 0)
//               `timeout -s KILL 5 sudo -k -p P true` as uid UID (root) or as the caller (sudo's password prompt
//               reads the terminal from timeout's own process group, a background one):
//               ends within 8 s; then the same with `timeout --foreground`
// Last line: "TTYKILL PASS" or "TTYKILL FAIL n".
// usage: ttykill [UID for the sudo case, default 1000]
// Build: gcc -O1 -w -o ttykill ttykill_test.c -lutil
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static int fails;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void msleep(int ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&t, &t) < 0 && errno == EINTR) {
    }
}

// Waits up to `secs` for a state change of `pid` (WUNTRACED). Returns the status, or -1.
static int wait_for(pid_t pid, double secs, int flags) {
    double end = now() + secs;
    for (;;) {
        int st = 0;
        pid_t r = waitpid(pid, &st, WNOHANG | flags);
        if (r == pid) {
            return st;
        }
        if (r < 0) {
            return -2;
        }
        if (now() > end) {
            return -1;
        }
        msleep(10);
    }
}

static void result(const char *name, int ok, const char *what, double t) {
    printf("%s %s: %s (%.0f ms)\n", ok ? "ok  " : "FAIL", name, what, t * 1000);
    fflush(stdout);
    if (!ok) {
        fails++;
    }
}

// The child's end of a case: the read and what it gives back (exit code)
static volatile sig_atomic_t usr1;
static void on_usr1(int s) {
    (void)s;
    usr1++;
}

static int child_read(int fd) {
    char b[64];
    ssize_t n = read(fd, b, sizeof b);
    if (n < 0 && errno == EINTR) {
        _exit(usr1 ? 42 : 43);
    }
    if (n < 0 && errno == EIO) {
        _exit(44);
    }
    _exit(n >= 0 ? 45 : 46);
}

// Kills and reaps a leftover child (a failed case)
static void cleanup(pid_t pid) {
    kill(pid, SIGKILL);
    kill(pid, SIGCONT);
    wait_for(pid, 5, 0);
}

// Gives the foreground of `fd`'s terminal back to our group (SIGTTOU ignored meanwhile)
static void take_fg(int fd) {
    signal(SIGTTOU, SIG_IGN);
    tcsetpgrp(fd, getpgrp());
    signal(SIGTTOU, SIG_DFL);
}

// mode: 0 fg-kill, 1 bg-kill, 2 bg-ign, 3 stop-kill, 4 eintr, 5 restart, 6 term
static void tty_case(const char *name, int fd, int mode, int ctty_pty) {
    int sync[2];
    if (pipe(sync) < 0) {
        perror("pipe");
        fails++;
        return;
    }
    pid_t pid = fork();
    if (pid == 0) {
        close(sync[0]);
        if (ctty_pty) {
            // the pty slave as this child's controlling terminal, its group in the foreground
            setsid();
            ioctl(fd, TIOCSCTTY, 0);
            tcsetpgrp(fd, getpid());
        }
        if (mode == 1 || mode == 2) {
            setpgid(0, 0); // a background group of the session
        }
        if (mode == 2) {
            signal(SIGTTIN, SIG_IGN);
        }
        if (mode == 4 || mode == 5) {
            struct sigaction sa;
            memset(&sa, 0, sizeof sa);
            sa.sa_handler = on_usr1;
            sa.sa_flags = mode == 5 ? SA_RESTART : 0;
            sigaction(SIGUSR1, &sa, 0);
        }
        write(sync[1], "x", 1);
        close(sync[1]);
        child_read(fd);
    }
    close(sync[1]);
    char c;
    read(sync[0], &c, 1);
    close(sync[0]);
    msleep(300); // in its read
    double t0 = now();
    int st;
    switch (mode) {
    case 0:
    case 6:
        kill(pid, mode == 0 ? SIGKILL : SIGTERM);
        t0 = now();
        st = wait_for(pid, 1.0, 0);
        result(name, st >= 0 && WIFSIGNALED(st) && WTERMSIG(st) == (mode == 0 ? SIGKILL : SIGTERM), st == -1 ? "still there after 1 s" : "killed", now() - t0);
        break;
    case 1:
        st = wait_for(pid, 1.0, WUNTRACED);
        result(name, st >= 0 && WIFSTOPPED(st) && WSTOPSIG(st) == SIGTTIN, st == -1 ? "not stopped by SIGTTIN within 1 s" : "stopped by SIGTTIN", now() - t0);
        kill(pid, SIGKILL);
        t0 = now();
        st = wait_for(pid, 1.0, 0);
        result(name, st >= 0 && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, st == -1 ? "SIGKILL: still there after 1 s" : "SIGKILL: killed", now() - t0);
        break;
    case 2:
        st = wait_for(pid, 1.0, WUNTRACED);
        result(name, st >= 0 && WIFEXITED(st) && WEXITSTATUS(st) == 44, st == -1 ? "read not failed within 1 s" : "read failed (EIO wanted, exit 44)", now() - t0);
        if (st >= 0 && WIFEXITED(st)) {
            break;
        }
        cleanup(pid);
        pid = -1;
        break;
    case 3:
        kill(pid, SIGSTOP);
        st = wait_for(pid, 1.0, WUNTRACED);
        result(name, st >= 0 && WIFSTOPPED(st), st == -1 ? "not stopped within 1 s" : "stopped", now() - t0);
        kill(pid, SIGKILL);
        t0 = now();
        st = wait_for(pid, 1.0, 0);
        result(name, st >= 0 && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, st == -1 ? "SIGKILL: still there after 1 s" : "SIGKILL: killed", now() - t0);
        break;
    case 4:
        kill(pid, SIGUSR1);
        t0 = now();
        st = wait_for(pid, 1.0, 0);
        result(name, st >= 0 && WIFEXITED(st) && WEXITSTATUS(st) == 42, st == -1 ? "read not interrupted within 1 s" : "read gave EINTR (exit 42 wanted)", now() - t0);
        break;
    case 5:
        kill(pid, SIGUSR1);
        st = wait_for(pid, 0.3, 0);
        result(name, st == -1, st == -1 ? "read restarted after the handler" : "the read ended", now() - t0);
        kill(pid, SIGKILL);
        t0 = now();
        st = wait_for(pid, 1.0, 0);
        result(name, st >= 0 && WIFSIGNALED(st), st == -1 ? "SIGKILL: still there after 1 s" : "SIGKILL: killed", now() - t0);
        break;
    }
    if (pid > 0 && st == -1) {
        cleanup(pid);
    }
}

// The reported chain: timeout -s KILL around sudo's password prompt
static void sudo_case(const char *name, int uid, int fg) {
    double t0 = now();
    pid_t pid = fork();
    if (pid == 0) {
        if (getuid() == 0 && (setresgid(uid, uid, uid) < 0 || setresuid(uid, uid, uid) < 0)) {
            _exit(99);
        }
        if (fg) {
            execl("/usr/bin/timeout", "timeout", "--foreground", "-s", "KILL", "5", "/usr/bin/sudo", "-k", "-p", "TTYKILL-PROMPT: ", "true", (char *)0);
        } else {
            execl("/usr/bin/timeout", "timeout", "-s", "KILL", "5", "/usr/bin/sudo", "-k", "-p", "TTYKILL-PROMPT: ", "true", (char *)0);
        }
        _exit(98);
    }
    int st = wait_for(pid, 8.0, WUNTRACED);
    if (st >= 0 && WIFSTOPPED(st)) {
        // A timeout that leaves SIGTTIN at its default (uutils 0.8; GNU timeout ignores it)
        // is stopped with sudo when sudo reads the terminal from timeout's background
        // group: on Linux too (the timer never fires). What the kernel owes: once timeout
        // is gone, its group is orphaned with a stopped member: SIGHUP and SIGCONT, and
        // sudo ends (Linux kill_orphaned_pgrp)
        pid_t sudo = 0;
        char path[64], buf[256];
        for (int p = 2; p < 32768 && !sudo; p++) {
            snprintf(path, sizeof path, "/proc/%d/stat", p);
            FILE *f = fopen(path, "r");
            if (!f) {
                continue;
            }
            int ppid = 0;
            if (fgets(buf, sizeof buf, f)) {
                char *e = strrchr(buf, ')');
                if (e && sscanf(e + 2, "%*c %d", &ppid) == 1 && ppid == pid) {
                    sudo = p;
                }
            }
            fclose(f);
        }
        printf("note %s: timeout stopped by signal %d with its child (SIGTTIN left at its default), child %d\n", name, WSTOPSIG(st), (int)sudo);
        kill(pid, SIGKILL);
        wait_for(pid, 2, 0);
        t0 = now();
        int gone = 0;
        while (sudo > 0 && now() - t0 < 2.0) {
            snprintf(path, sizeof path, "/proc/%d/stat", (int)sudo);
            FILE *f = fopen(path, "r");
            if (!f) {
                gone = 1;
                break;
            }
            // (a zombie of init counts as gone)
            char state = 0;
            if (fgets(buf, sizeof buf, f)) {
                char *e = strrchr(buf, ')');
                if (e) {
                    state = e[2];
                }
            }
            fclose(f);
            if (state == 'Z' || state == 'X') {
                gone = 1;
                break;
            }
            msleep(20);
        }
        result(name, sudo > 0 && gone, sudo <= 0 ? "no child of timeout found" : gone ? "orphaned stopped group: sudo ended after timeout's death" : "orphaned stopped group: sudo still there 2 s after timeout's death", now() - t0);
        if (sudo > 0 && !gone) {
            system("ps -eo pid,ppid,pgid,sid,stat,cmd 2>/dev/null | grep -a sudo | grep -v grep | head");
            kill(sudo, SIGKILL);
        }
    } else {
        char what[96];
        snprintf(what, sizeof what, st == -1 ? "timeout still there after 8 s" : "timeout ended (status %#x)", st);
        result(name, st >= 0, what, now() - t0);
        if (st == -1) {
            system("ps -eo pid,ppid,pgid,sid,stat,cmd 2>/dev/null | grep -a -e sudo -e timeout | grep -v grep | head -20");
            kill(pid, SIGKILL);
            wait_for(pid, 2, 0);
            system("for p in $(ps -eo pid,cmd | grep -a sudo | grep -v grep | awk '{print $1}'); do kill -KILL $p; done");
        }
    }
    take_fg(0);
    // sudo turned echo off: on again
    struct termios tio;
    if (tcgetattr(0, &tio) == 0) {
        tio.c_lflag |= ECHO | ICANON;
        tcsetattr(0, TCSANOW, &tio);
    }
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "disp") == 0) {
        // the job-control dispositions this program got from its parent (exec keeps SIG_IGN)
        for (int sig = SIGTSTP; sig <= SIGTTOU; sig++) {
            struct sigaction sa;
            sigaction(sig, 0, &sa);
            printf("disp %d %s\n", sig, sa.sa_handler == SIG_IGN ? "ignored" : "default");
        }
        return 0;
    }
    int uid = argc > 1 ? atoi(argv[1]) : 1000;
    setvbuf(stdout, 0, _IOLBF, 0);
    if (isatty(0) && tcgetpgrp(0) == getpgrp()) {
        tty_case("console fg-kill", 0, 0, 0);
        tty_case("console bg-kill", 0, 1, 0);
        take_fg(0);
        tty_case("console bg-ign", 0, 2, 0);
        take_fg(0);
        tty_case("console stop-kill", 0, 3, 0);
        tty_case("console eintr", 0, 4, 0);
        tty_case("console restart", 0, 5, 0);
        tty_case("console term", 0, 6, 0);
        take_fg(0);
    } else {
        printf("skip console cases: fd 0 is not a terminal in our foreground\n");
    }
    int m, s;
    if (openpty(&m, &s, 0, 0, 0) == 0) {
        tty_case("pty fg-kill", s, 0, 1);
        tty_case("pty eintr", s, 4, 1);
        tty_case("pty stop-kill", s, 3, 1);
        tty_case("pty term", s, 6, 1);
        close(m);
        close(s);
    } else {
        perror("openpty");
        fails++;
    }
    if (access("/usr/bin/sudo", X_OK) == 0 && access("/usr/bin/timeout", X_OK) == 0 && isatty(0)) {
        sudo_case("sudo prompt under timeout -s KILL", uid, 0);
        sudo_case("sudo prompt under timeout --foreground -s KILL", uid, 1);
    } else {
        printf("skip sudo cases (sudo, timeout and a terminal on fd 0 needed: uid %d sudo %d timeout %d tty %d)\n", (int)getuid(),
               access("/usr/bin/sudo", X_OK), access("/usr/bin/timeout", X_OK), isatty(0));
    }
    if (fails) {
        printf("TTYKILL FAIL %d\n", fails);
        return 1;
    }
    printf("TTYKILL PASS\n");
    return 0;
}
