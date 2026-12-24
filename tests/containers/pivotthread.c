// w27-c: Moby's chrootarchive in small (overlay2 layer unpacking): one thread of a process
// with others unshares CLONE_FS|CLONE_NEWNS, makes "/" a slave, binds a directory onto
// itself, pivot_roots into it with put_old below it, chdirs to "/", detaches the old root,
// removes put_old and writes a file. The other threads must keep the old root, working
// directory and mounts. Lines "ok"/"FAIL"; the RESULT line counts them.
// Built in WSL: gcc -O1 -static -pthread -o tests/containers/bin/pivotthread tests/containers/pivotthread.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int ok, bad;
static const char *dir;
static void check(const char *what, int cond, int e) {
    if (cond) { ok++; printf("ok   %s\n", what); }
    else { bad++; printf("FAIL %s (errno %d %s)\n", what, e, strerror(e)); }
    fflush(stdout);
}

static void *worker(void *arg) {
    (void)arg;
    int r = unshare(CLONE_FS | CLONE_NEWNS);
    check("thread unshare(CLONE_FS|CLONE_NEWNS)", r == 0, errno);
    r = mount("", "/", "", MS_SLAVE | MS_REC, NULL);
    check("make / rslave", r == 0, errno);
    r = mount(dir, dir, "bind", MS_BIND | MS_REC, NULL);
    check("bind the dir onto itself", r == 0, errno);
    char tmpl[512];
    snprintf(tmpl, sizeof tmpl, "%s/.pivot_rootXXXXXX", dir);
    char *pd = mkdtemp(tmpl);
    check("mkdtemp put_old", pd != NULL, errno);
    r = syscall(SYS_pivot_root, dir, pd);
    check("pivot_root(dir, dir/.pivot_rootX)", r == 0, errno);
    r = chdir("/");
    check("chdir /", r == 0, errno);
    char old[512];
    snprintf(old, sizeof old, "/%s", strrchr(pd, '/') + 1);
    r = umount2(old, MNT_DETACH);
    check("umount2(/.pivot_rootX, MNT_DETACH)", r == 0, errno);
    r = rmdir(old);
    check("rmdir put_old", r == 0, errno);
    int fd = open("/hello", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    check("create /hello in the new root", fd >= 0, errno);
    if (fd >= 0) { (void)!write(fd, "hi\n", 3); close(fd); }
    struct stat st;
    check("thread does not see the old root's /etc", stat("/etc/passwd", &st) != 0, errno);
    return NULL;
}

static volatile int jail_ok;
static void *jailcheck(void *arg) {
    (void)arg;
    struct stat s;
    jail_ok = stat("/hello", &s) == 0 && stat("/etc/passwd", &s) != 0;
    return NULL;
}

// Moby's chrootarchive for `docker cp`: unshare(CLONE_FS|CLONE_NEWNS), rslave, chroot(dir),
// chdir("/"): the thread sees the dir as "/", the process keeps its root.
static void *chrooter(void *arg) {
    (void)arg;
    int r = unshare(CLONE_FS | CLONE_NEWNS);
    check("thread 2 unshare(CLONE_FS|CLONE_NEWNS)", r == 0, errno);
    r = mount("", "/", "", MS_SLAVE | MS_REC, NULL);
    check("thread 2 make / rslave", r == 0, errno);
    r = chroot(dir);
    check("thread 2 chroot(dir)", r == 0, errno);
    r = chdir("/");
    check("thread 2 chdir /", r == 0, errno);
    struct stat st;
    check("thread 2 sees /hello of the dir", stat("/hello", &st) == 0, errno);
    check("thread 2 does not see /etc/passwd", stat("/etc/passwd", &st) != 0, errno);
    // review 1 (K4): its own working directory inside the chroot
    r = mkdir("/sub", 0755);
    int fd = open("/sub/inner", O_CREAT | O_WRONLY, 0644);
    if (fd >= 0) close(fd);
    r = chdir("/sub");
    check("thread 2 chdir /sub", r == 0, errno);
    check("thread 2 relative open finds /sub/inner", stat("inner", &st) == 0, errno);
    check("thread 2 relative open does not find /hello", stat("hello", &st) != 0, errno);
    r = chdir("/");
    // review 1 (K1): a process it forks stays in the chroot
    pid_t c = fork();
    if (c == 0) {
        struct stat s2;
        int in_jail = stat("/hello", &s2) == 0 && stat("/etc/passwd", &s2) != 0;
        _exit(in_jail ? 0 : 1);
    }
    int st2 = 0;
    waitpid(c, &st2, 0);
    check("thread 2's child stays in the chroot", WIFEXITED(st2) && WEXITSTATUS(st2) == 0, st2);
    // ... and a thread it makes too
    pthread_t t2;
    pthread_create(&t2, NULL, jailcheck, NULL);
    pthread_join(t2, NULL);
    check("thread 2's thread stays in the chroot", jail_ok == 1, 0);
    return NULL;
}

int main(int argc, char **argv) {
    dir = argc > 1 ? argv[1] : "/var/tmp/w27c-pivot";
    char buf[512];
    snprintf(buf, sizeof buf, "rm -rf %s && mkdir -p %s", dir, dir);
    if (system(buf) != 0) return 1;
    if (chdir("/var/tmp") != 0) return 1;
    pthread_t t;
    pthread_create(&t, NULL, worker, NULL);
    pthread_join(t, NULL);
    pthread_create(&t, NULL, chrooter, NULL);
    pthread_join(t, NULL);
    struct stat st;
    check("process still sees /etc/passwd", stat("/etc/passwd", &st) == 0, errno);
    char cwd[512];
    check("process cwd unchanged", getcwd(cwd, sizeof cwd) && strcmp(cwd, "/var/tmp") == 0, errno);
    snprintf(buf, sizeof buf, "%s/hello", dir);
    check("the file is in the dir", stat(buf, &st) == 0 && st.st_size == 3, errno);
    snprintf(buf, sizeof buf, "grep -c ' %s ' /proc/self/mountinfo", dir);
    FILE *p = popen(buf, "r");
    int n = -1;
    if (p) { if (fscanf(p, "%d", &n) != 1) n = -1; pclose(p); }
    check("no bind mount left in the process's namespace", n == 0, n);
    printf("RESULT pivotthread: ok %d failed %d\n", ok, bad);
    return bad != 0;
}
