/*
 * cgdeleg: cgroup v2 delegation and the systemd user-manager stand-in (wave 13, Group SA).
 * Run as root in the Ubuntu chroot (the suite runs it from fbsdrun).
 *
 * Part 1, the kernel's rules (src/compat/linux/cgroup_rules.rs):
 *  - root gives a group to user 4242 (chown of the directory and its cgroup.procs: what
 *    hydra-logind does for user@UID.service) and starts a process of that user inside it;
 *  - the owner makes and removes groups below it, moves its own process between them
 *    (cgroup.procs), /proc/self/cgroup follows, cgroup.events "populated" changes;
 *  - refused (EACCES): writing a root-owned group's cgroup.procs, moving into the subtree a
 *    process of another user or one outside the subtree, moving out of the subtree, another
 *    user writing the owner's groups, mkdir in a root-owned group; a non-root chown (EPERM);
 *    cgroup.events and cgroup.controllers are read-only; subtree_control "+cpu" is ENOENT.
 * Part 2, hydra-systemd-user (userland/hydra-logind/hydra-systemd-user.c) on a private
 * session bus as user hydra (uid 1000), driven with busctl: Version, StartTransientUnit of
 * an app-*.scope with a PID (the scope's directory, the process in it), GetUnit,
 * GetUnitByPID, the unit's Id/Description/ControlGroup, an unknown method's error, and the
 * scope removed once its process is gone.
 *
 * Part 3 (review): the tree holds only group directories (symbolic links, files, device
 * nodes, hard links and renames refused: EPERM); a group that does not exist has no files
 * (ENOENT); rmdir of a populated group is EBUSY; a newline in a group name is EINVAL; a
 * root process that only set its effective uid to the user's is not the user's to move; a
 * root of its own user namespace owns none of root's groups; a caller in a PID namespace
 * sees only its namespace's processes in cgroup.procs and cannot move others (ESRCH).
 *
 * Prints "CGDELEG-DONE fails=N".
 */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define CG "/sys/fs/cgroup"
#define T CG "/cgdeleg-test"
#define D T "/deleg"
#define U 4242
#define V 4243

static int fails, checks;

static void check(const char *what, int ok, const char *detail) {
    checks++;
    if (!ok)
        fails++;
    printf("%s %s%s%s\n", ok ? "ok  " : "FAIL", what, detail && *detail ? ": " : "", detail ? detail : "");
    fflush(stdout);
}

/* Writes `text` to `path`: 0 or -errno. */
static int put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    ssize_t n = write(fd, text, strlen(text));
    int e = errno;
    close(fd);
    return n == (ssize_t)strlen(text) ? 0 : -(n < 0 ? e : EIO);
}

static int put_pid(const char *group, pid_t pid) {
    char f[256], t[32];
    snprintf(f, sizeof f, "%s/cgroup.procs", group);
    snprintf(t, sizeof t, "%d\n", (int)pid);
    return put(f, t);
}

/* The first line of `path` (empty on error). */
static void get(const char *path, char *out, size_t len) {
    out[0] = 0;
    FILE *f = fopen(path, "re");
    if (!f)
        return;
    size_t n = fread(out, 1, len - 1, f);
    out[n] = 0;
    fclose(f);
}

static int populated(const char *group) {
    char f[256], t[128];
    snprintf(f, sizeof f, "%s/cgroup.events", group);
    get(f, t, sizeof t);
    char *p = strstr(t, "populated ");
    return p ? atoi(p + 10) : -1;
}

/* Whether /proc/self/cgroup names group `g` (below /sys/fs/cgroup). */
static int self_in(const char *g) {
    char t[512], want[300];
    get("/proc/self/cgroup", t, sizeof t);
    snprintf(want, sizeof want, "0::%s\n", g + strlen(CG));
    return !strcmp(t, want);
}

static void as_user(uid_t uid) {
    if (setresgid(uid, uid, uid) < 0 || setresuid(uid, uid, uid) < 0) {
        printf("FAIL setresuid %u: %s\n", uid, strerror(errno));
        _exit(99);
    }
}

/* Part 1, in a child running as U inside D (placed there by root). Its own checks count in
 * its exit status (the number of failures). */
static int owner_part(pid_t root_pid) {
    as_user(U);
    char t[64];
    check("owner: in its delegated group", self_in(D), NULL);
    check("owner: mkdir below its group", mkdir(D "/a", 0755) == 0 && mkdir(D "/b", 0755) == 0, strerror(errno));
    struct stat st;
    check("owner: the new group's cgroup.procs is its own",
          stat(D "/a/cgroup.procs", &st) == 0 && st.st_uid == U && (st.st_mode & 0777) == 0644, NULL);
    check("owner: populated 0 before", populated(D "/a") == 0, NULL);
    int r = put_pid(D "/a", 0);
    check("owner: moves itself into a group below (pid 0)", r == 0 && self_in(D "/a"), strerror(-r));
    check("owner: populated 1 (the group and its parent)", populated(D "/a") == 1 && populated(D) == 1, NULL);
    r = put_pid(D "/b", getpid());
    check("owner: moves itself between sibling groups", r == 0 && self_in(D "/b") && populated(D "/a") == 0, strerror(-r));
    pid_t kid = fork();
    if (kid == 0) {
        pause();
        _exit(0);
    }
    usleep(100000);
    char kf[64];
    snprintf(kf, sizeof kf, "/proc/%d/cgroup", (int)kid);
    get(kf, t, sizeof t);
    check("owner: a child is born in its parent's group", strstr(t, "/deleg/b\n") != NULL, t);
    r = put_pid(D "/a", kid);
    check("owner: moves its child", r == 0, strerror(-r));
    kill(kid, SIGKILL);
    waitpid(kid, NULL, 0);
    usleep(100000);
    check("owner: populated 0 once the child is gone", populated(D "/a") == 0, NULL);
    check("owner: rmdir of an empty group", rmdir(D "/a") == 0, strerror(errno));
    r = put_pid(T, getpid());
    check("owner: refused moving out of its subtree (EACCES)", r == -EACCES, strerror(-r));
    r = put_pid(CG, getpid());
    check("owner: refused writing the root group (EACCES)", r == -EACCES, strerror(-r));
    r = put_pid(D "/b", root_pid);
    check("owner: refused moving root's process in (EACCES)", r == -EACCES, strerror(-r));
    check("owner: refused mkdir in root's group", mkdir(T "/x", 0755) < 0 && errno == EACCES, strerror(errno));
    check("owner: refused chown of cgroup.procs (EPERM)", chown(D "/b/cgroup.procs", V, V) < 0 && errno == EPERM, strerror(errno));
    check("owner: cgroup.events is read-only", open(D "/b/cgroup.events", O_WRONLY) < 0 && errno == EACCES, strerror(errno));
    get(D "/b/cgroup.controllers", t, sizeof t);
    check("owner: cgroup.controllers lists none", !strcmp(t, "\n"), t);
    r = put(D "/b/cgroup.subtree_control", "+cpu");
    check("owner: subtree_control +cpu is ENOENT (no controllers)", r == -ENOENT, strerror(-r));
    get(D "/b/cgroup.type", t, sizeof t);
    check("owner: cgroup.type", !strcmp(t, "domain\n"), t);
    r = put_pid(D, getpid());
    check("owner: moves itself back to its delegated group", r == 0 && self_in(D), strerror(-r));
    return fails;
}

/* Part 1, another user's process (V) in T: may not write the owner's groups. */
static int other_part(void) {
    as_user(V);
    int r = put_pid(D, getpid());
    check("other user: refused writing the owner's cgroup.procs (EACCES)", r == -EACCES, strerror(-r));
    check("other user: refused mkdir in the owner's group", mkdir(D "/z", 0755) < 0 && errno == EACCES, strerror(errno));
    return fails;
}

static int wait_child(pid_t p) {
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100;
}

static void part1(void) {
    mkdir(T, 0755);
    mkdir(D, 0755);
    char from[300];
    snprintf(from, sizeof from, "%s", CG); /* where this test runs: put back at the end */
    {
        char t[512];
        get("/proc/self/cgroup", t, sizeof t);
        if (!strncmp(t, "0::", 3)) {
            t[strcspn(t, "\n")] = 0;
            snprintf(from, sizeof from, CG "%s", strcmp(t + 3, "/") ? t + 3 : "");
        }
    }
    check("root: chown of the delegated directory and its cgroup.procs",
          chown(D, U, U) == 0 && chown(D "/cgroup.procs", U, U) == 0 && chown(D "/cgroup.subtree_control", U, U) == 0, strerror(errno));
    struct stat st;
    check("root: stat shows the new owner", stat(D "/cgroup.procs", &st) == 0 && st.st_uid == U, NULL);
    check("root: T's cgroup.procs stays root's", stat(T "/cgroup.procs", &st) == 0 && st.st_uid == 0, NULL);
    check("root: populated 0 in an empty group", populated(D) == 0, NULL);

    pid_t me = getpid();
    pid_t p = fork();
    if (p == 0) {
        /* root places the user's process in its group, as systemd starts user@UID */
        if (put_pid(D, 0) != 0) {
            printf("FAIL root could not place the owner's process\n");
            _exit(98);
        }
        _exit(owner_part(me));
    }
    int f1 = wait_child(p);
    check("owner's checks (see above)", f1 == 0, NULL);
    p = fork();
    if (p == 0) {
        put_pid(T, 0);
        _exit(other_part());
    }
    check("other user's checks (see above)", wait_child(p) == 0, NULL);
    check("root: populated 0 after", populated(T) == 0, NULL);
    rmdir(D "/b");
    rmdir(D "/a");
    check("root: rmdir of the test groups", rmdir(D) == 0 && rmdir(T) == 0, strerror(errno));
    put_pid(from, 0);
}

/* Part 2: the stand-in on a private session bus, as user 1000. */
static const char bus_script[] =
    "S=/usr/libexec/hydra-systemd-user\n"
    "[ -x $S ] || { echo 'FAIL no '$S; exit 1; }\n"
    "command -v busctl >/dev/null || { echo 'FAIL no busctl'; exit 1; }\n"
    "$S -v 2>/tmp/cgdeleg-sd.log &\n"
    "SD=$!\n"
    "for i in $(seq 1 50); do busctl --user --no-pager list 2>/dev/null | grep -q '^org.freedesktop.systemd1 ' && break; sleep 0.2; done\n"
    "B='busctl --user'; M='org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager'\n"
    "echo \"VERSION $($B get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager Version)\"\n"
    "sleep 60 & P=$!\n"
    "echo \"START $($B call $M StartTransientUnit 'ssa(sv)a(sa(sv))' app-cgdeleg-1.scope fail 3 Slice s app.slice "
    "Description s 'cgdeleg test' PIDs au 1 $P 0 2>&1)\"\n"
    "echo \"CGROUP $(cat /proc/$P/cgroup)\"\n"
    "echo \"GETUNIT $($B call $M GetUnit s app-cgdeleg-1.scope 2>&1)\"\n"
    "echo \"BYPID $($B call $M GetUnitByPID u $P 2>&1)\"\n"
    "U=/org/freedesktop/systemd1/unit/app_2dcgdeleg_2d1_2escope\n"
    "echo \"ID $($B get-property org.freedesktop.systemd1 $U org.freedesktop.systemd1.Unit Id 2>&1)\"\n"
    "echo \"DESC $($B get-property org.freedesktop.systemd1 $U org.freedesktop.systemd1.Unit Description 2>&1)\"\n"
    "echo \"CG $($B get-property org.freedesktop.systemd1 $U org.freedesktop.systemd1.Scope ControlGroup 2>&1)\"\n"
    "echo \"AGAIN $($B call $M StartTransientUnit 'ssa(sv)a(sa(sv))' app-cgdeleg-1.scope fail 1 PIDs au 1 $P 0 2>&1)\"\n"
    "echo \"UNKNOWN $($B call $M ListUnitsFiltered as 0 2>&1)\"\n"
    "echo \"LIST $($B call $M ListUnits 2>&1 | grep -c app-cgdeleg-1.scope)\"\n"
    "D=/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/app-cgdeleg-1.scope\n"
    "[ -d $D ] && echo DIR-THERE\n"
    "kill $P; wait $P 2>/dev/null\n"
    "for i in $(seq 1 60); do [ -d $D ] || break; sleep 0.2; done\n"
    "[ -d $D ] || echo DIR-GONE\n"
    "echo \"AFTER $($B call $M GetUnit s app-cgdeleg-1.scope 2>&1)\"\n"
    "kill $SD\n"
    "echo BUS-END\n";

static void part2(void) {
    const char *svc = CG "/user.slice/user-1000.slice/user@1000.service";
    char made = access(svc, F_OK) != 0;
    /* What hydra-logind does at login */
    char cmd[512];
    snprintf(cmd, sizeof cmd, "mkdir -p %s/app.slice/cgdeleg.service && chown 1000:1000 %s %s/app.slice %s/app.slice/cgdeleg.service "
             "%s/cgroup.procs %s/app.slice/cgroup.procs %s/app.slice/cgdeleg.service/cgroup.procs", svc, svc, svc, svc, svc, svc, svc);
    check("root: the user's delegated subtree", system(cmd) == 0, NULL);
    FILE *f = fopen("/tmp/cgdeleg-bus.sh", "we");
    if (!f) {
        check("write /tmp/cgdeleg-bus.sh", 0, strerror(errno));
        return;
    }
    fputs(bus_script, f);
    fclose(f);
    int pfd[2];
    if (pipe(pfd) < 0)
        return;
    pid_t p = fork();
    if (p == 0) {
        char g[300];
        snprintf(g, sizeof g, "%s/app.slice/cgdeleg.service", svc);
        put_pid(g, 0); /* inside the user's subtree, as its session bus is */
        dup2(pfd[1], 1);
        dup2(pfd[1], 2);
        close(pfd[0]);
        mkdir("/tmp/cgdeleg-rt", 0700);
        if (chown("/tmp/cgdeleg-rt", 1000, 1000) < 0) {}
        as_user(1000);
        setenv("XDG_RUNTIME_DIR", "/tmp/cgdeleg-rt", 1);
        setenv("HOME", "/tmp/cgdeleg-rt", 1);
        unsetenv("DBUS_SESSION_BUS_ADDRESS");
        execlp("timeout", "timeout", "60", "dbus-run-session", "--", "/bin/sh", "/tmp/cgdeleg-bus.sh", (char *)NULL);
        _exit(127);
    }
    close(pfd[1]);
    static char out[16384];
    size_t n = 0;
    ssize_t k;
    while (n < sizeof out - 1 && (k = read(pfd[0], out + n, sizeof out - 1 - n)) > 0)
        n += (size_t)k;
    out[n] = 0;
    close(pfd[0]);
    int st = wait_child(p);
    printf("---- session bus run (exit %d)\n%s----\n", st, out);
    check("stand-in: Version 249 (KDE asks for scopes)", strstr(out, "VERSION s \"249\"") != NULL, NULL);
    check("stand-in: StartTransientUnit answers a job", strstr(out, "START o \"/org/freedesktop/systemd1/job/") != NULL, NULL);
    check("stand-in: the process is in the scope's group",
          strstr(out, "CGROUP 0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-cgdeleg-1.scope") != NULL, NULL);
    check("stand-in: GetUnit", strstr(out, "GETUNIT o \"/org/freedesktop/systemd1/unit/app_2dcgdeleg_2d1_2escope\"") != NULL, NULL);
    check("stand-in: GetUnitByPID", strstr(out, "BYPID o \"/org/freedesktop/systemd1/unit/app_2dcgdeleg_2d1_2escope\"") != NULL, NULL);
    check("stand-in: unit Id", strstr(out, "ID s \"app-cgdeleg-1.scope\"") != NULL, NULL);
    check("stand-in: unit Description", strstr(out, "DESC s \"cgdeleg test\"") != NULL, NULL);
    check("stand-in: scope ControlGroup",
          strstr(out, "CG s \"/user.slice/user-1000.slice/user@1000.service/app.slice/app-cgdeleg-1.scope\"") != NULL, NULL);
    check("stand-in: a second scope of the same name: UnitExists", strstr(out, "AGAIN") && strstr(strstr(out, "AGAIN"), "already exists") != NULL, NULL);
    check("stand-in: unknown method: an error, not a hang", strstr(out, "UNKNOWN") && strstr(strstr(out, "UNKNOWN"), "does not provide") != NULL, NULL);
    check("stand-in: ListUnits lists the scope", strstr(out, "LIST 1") != NULL, NULL);
    check("stand-in: the scope's directory", strstr(out, "DIR-THERE") != NULL, NULL);
    check("stand-in: an emptied scope is removed", strstr(out, "DIR-GONE") != NULL && strstr(out, "AFTER") &&
          strstr(strstr(out, "AFTER"), "not loaded") != NULL, NULL);
    check("stand-in: the run ended", strstr(out, "BUS-END") != NULL, NULL);
    rmdir(CG "/user.slice/user-1000.slice/user@1000.service/app.slice/cgdeleg.service");
    if (made) {
        rmdir(CG "/user.slice/user-1000.slice/user@1000.service/app.slice");
        rmdir(CG "/user.slice/user-1000.slice/user@1000.service");
    }
    system("rm -rf /tmp/cgdeleg-rt /tmp/cgdeleg-bus.sh");
}

/* Part 3 (review fixes). */
static void part3(void) {
    mkdir(T, 0755);
    mkdir(D, 0755);
    if (chown(D, U, U) < 0 || chown(D "/cgroup.procs", U, U) < 0)
        check("root: delegate the test group", 0, strerror(errno));
    /* Only group directories in the tree, for anyone */
    errno = 0;
    check("symlink in the tree refused (EPERM)", symlink("/etc", D "/link") < 0 && errno == EPERM, strerror(errno));
    errno = 0;
    check("symlink in the root group refused (EPERM)", symlink("/home", CG "/link") < 0 && errno == EPERM, strerror(errno));
    errno = 0;
    int fd = open(D "/file", O_WRONLY | O_CREAT | O_EXCL, 0644);
    check("file creation in the tree refused (EPERM)", fd < 0 && errno == EPERM, strerror(errno));
    if (fd >= 0)
        close(fd);
    errno = 0;
    check("mknod (fifo) in the tree refused (EPERM)", mknod(D "/fifo", S_IFIFO | 0644, 0) < 0 && errno == EPERM, strerror(errno));
    mkdir(D "/r", 0755);
    errno = 0;
    check("rename within the tree refused (EPERM)", rename(D "/r", D "/r2") < 0 && errno == EPERM, strerror(errno));
    errno = 0;
    mkdir("/var/tmp/cgdeleg-out", 0755);
    check("rename into the tree refused (EPERM)", rename("/var/tmp/cgdeleg-out", D "/in") < 0 && errno == EPERM, strerror(errno));
    rmdir("/var/tmp/cgdeleg-out");
    errno = 0;
    check("rename out of the tree refused (EPERM)", rename(D "/r", "/var/tmp/cgdeleg-r") < 0 && errno == EPERM, strerror(errno));
    rmdir(D "/r");
    /* No files in a group that does not exist */
    errno = 0;
    fd = open(T "/nonexistent/cgroup.procs", O_WRONLY);
    check("cgroup.procs of a group that does not exist: ENOENT", fd < 0 && errno == ENOENT, strerror(errno));
    if (fd >= 0)
        close(fd);
    errno = 0;
    check("a newline in a group name: EINVAL", mkdir(D "/a\nb", 0755) < 0 && errno == EINVAL, strerror(errno));
    /* rmdir of a populated group: EBUSY (and the process stays in it) */
    mkdir(D "/busy", 0755);
    pid_t k = fork();
    if (k == 0) {
        put_pid(D "/busy", 0);
        pause();
        _exit(0);
    }
    usleep(200000);
    errno = 0;
    check("rmdir of a populated group: EBUSY", rmdir(D "/busy") < 0 && errno == EBUSY && populated(D "/busy") == 1, strerror(errno));
    kill(k, SIGKILL);
    waitpid(k, NULL, 0);
    usleep(100000);
    check("rmdir of the emptied group", rmdir(D "/busy") == 0, strerror(errno));
    /* A root process that set only its effective uid to the user's */
    pid_t r = fork();
    if (r == 0) {
        put_pid(D, 0);
        if (setresuid(0, U, 0) < 0)
            _exit(9);
        pause();
        _exit(0);
    }
    usleep(200000);
    mkdir(D "/x", 0755);
    if (chown(D "/x/cgroup.procs", U, U) < 0) {}
    pid_t o = fork();
    if (o == 0) {
        put_pid(D, 0);
        as_user(U);
        int e = put_pid(D "/x", r);
        _exit(e == -EACCES ? 0 : 1);
    }
    check("owner may not move a root process with euid = owner (EACCES)", wait_child(o) == 0, NULL);
    kill(r, SIGKILL);
    waitpid(r, NULL, 0);
    /* Root of its own user namespace (uid 0 mapped to 0): owns none of root's groups */
    int sync[2];
    if (pipe(sync) == 0) {
        pid_t u = fork();
        if (u == 0) {
            close(sync[1]);
            if (unshare(CLONE_NEWUSER) < 0)
                _exit(8);
            char c;
            if (read(sync[0], &c, 1) != 1)
                _exit(7);
            int e = put_pid(T, 0);
            _exit(e == -EACCES ? 0 : 10 + (e < 0 ? -e : e) % 100);
        }
        close(sync[0]);
        usleep(200000);
        char f[64];
        snprintf(f, sizeof f, "/proc/%d/setgroups", (int)u);
        put(f, "deny");
        snprintf(f, sizeof f, "/proc/%d/gid_map", (int)u);
        put(f, "0 0 1\n");
        snprintf(f, sizeof f, "/proc/%d/uid_map", (int)u);
        put(f, "0 0 1\n");
        if (write(sync[1], "x", 1) != 1) {}
        close(sync[1]);
        int st = wait_child(u);
        char d[32];
        snprintf(d, sizeof d, "exit %d", st);
        check("root of a user namespace may not move into root's group (EACCES)", st == 0, d);
    }
    /* A caller in a PID namespace: sees only its own in cgroup.procs, cannot move others */
    mkdir(D "/ns", 0755);
    put_pid(D "/ns", 0);
    pid_t outside = getpid();
    if (unshare(CLONE_NEWPID) == 0) {
        pid_t n = fork();
        if (n == 0) {
            /* pid 1 of the new namespace, in D/ns with its parent */
            char t[256], want[32];
            get(D "/ns/cgroup.procs", t, sizeof t);
            snprintf(want, sizeof want, "%d\n", (int)outside);
            int ok_list = strstr(t, "1\n") != NULL && strstr(t, want) == NULL;
            int e = put_pid(T, outside);
            if (!(ok_list && e == -ESRCH))
                printf("  (in the PID namespace: getpid %d, cgroup.procs [%s], write of %d: %d)\n", (int)getpid(), t, (int)outside, e);
            _exit(ok_list && e == -ESRCH ? 0 : 1);
        }
        check("PID namespace: cgroup.procs filtered, others not movable (ESRCH)", wait_child(n) == 0, NULL);
    } else {
        check("unshare(CLONE_NEWPID)", 0, strerror(errno));
    }
    put_pid(CG, 0);
    rmdir(D "/x");
    rmdir(D "/ns");
    check("root: rmdir of the test groups (part 3)", rmdir(D) == 0 && rmdir(T) == 0, strerror(errno));
}

/* Part 4: a /sys/fs/cgroup that a mount namespace of its own shows as another directory (a
 * bind of an ordinary pool directory) is an ordinary directory: files and links may be made
 * there, and nothing made there becomes a group of the real tree (no forged table entry). */
static void part4(void) {
    mkdir("/var/tmp/cgdeleg-fake", 0755);
    pid_t c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWNS) < 0)
            _exit(11);
        mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL);
        if (mount("/var/tmp/cgdeleg-fake", CG, NULL, MS_BIND, NULL) < 0)
            _exit(12);
        if (mkdir(CG "/forged", 0755) < 0)
            _exit(13);
        int fd = open(CG "/forged/file", O_WRONLY | O_CREAT, 0644);
        if (fd < 0)
            _exit(14);
        close(fd);
        unlink(CG "/forged/file");
        _exit(0);
    }
    int st = wait_child(c);
    char d[32];
    snprintf(d, sizeof d, "exit %d", st);
    check("own namespace: a bind at /sys/fs/cgroup is an ordinary directory", st == 0, d);
    errno = 0;
    int fd = open(CG "/forged/cgroup.procs", O_RDONLY);
    check("own namespace: what was made there is no group of the real tree (ENOENT)", fd < 0 && errno == ENOENT, strerror(errno));
    if (fd >= 0)
        close(fd);
    rmdir("/var/tmp/cgdeleg-fake/forged");
    rmdir("/var/tmp/cgdeleg-fake");
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (geteuid() != 0) {
        printf("FAIL run as root\nCGDELEG-DONE fails=1\n");
        return 1;
    }
    int only = argc > 1 ? atoi(argv[1]) : 0;
    if (only == 0 || only == 1)
        part1();
    if (only != 1 && only != 3)
        part2();
    if (only == 0 || only == 3)
        part3();
    if (only == 0 || only == 4)
        part4();
    printf("CGDELEG-DONE fails=%d (of %d)\n", fails, checks);
    return fails != 0;
}
