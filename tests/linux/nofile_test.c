/* w31-q: descriptors above 1024 once the soft RLIMIT_NOFILE is raised (Proton asks for a hard
 * limit of 524288 and raises the soft one; wineserver with ntsync holds a descriptor per
 * object). Each kind of descriptor a service installs for its caller is checked past 1024:
 * files opened through vfs-server, sockets (lx-ipc's objects), descriptors received with
 * SCM_RIGHTS, and ntsync objects. Last line "NOFILE PASS" or "NOFILE FAIL (n)".
 * Build: gcc -O1 -w -o nofile_test.elf nofile_test.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/ntsync.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (errno %d %s)\n", errno, strerror(errno)); } } while (0)

#define N 2100

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    printf("nofile soft %llu hard %llu\n", (unsigned long long)rl.rlim_cur, (unsigned long long)rl.rlim_max);
    CHECK(rl.rlim_max >= 524288, "hard limit %llu below Proton's 524288", (unsigned long long)rl.rlim_max);
    rl.rlim_cur = 4096;
    CHECK(setrlimit(RLIMIT_NOFILE, &rl) == 0, "raise the soft limit");
    /* fill the table up past 1024 with files opened through vfs-server */
    int last = -1, n;
    for (n = 0; n < N; n++) {
        int fd = open("/etc/hostname", O_RDONLY);
        if (fd < 0)
            break;
        last = fd;
    }
    CHECK(n == N && last > 2000, "open: %d files, last fd %d", n, last);
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && sv[0] > 2000, "socketpair past 1024: %d", sv[0]);
    /* SCM_RIGHTS */
    char c = 'x';
    int pass = 0;
    struct iovec io = { &c, 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf };
    struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &pass, sizeof(int));
    CHECK(sendmsg(sv[0], &m, 0) == 1, "sendmsg");
    memset(cbuf, 0, sizeof cbuf);
    m.msg_controllen = sizeof cbuf;
    int got = -1;
    if (recvmsg(sv[1], &m, 0) == 1 && (cm = CMSG_FIRSTHDR(&m)) && cm->cmsg_type == SCM_RIGHTS)
        memcpy(&got, CMSG_DATA(cm), sizeof(int));
    CHECK(got > 2000, "SCM_RIGHTS receive past 1024: fd %d", got);
    int dev = open("/dev/ntsync", O_RDWR);
    struct ntsync_event_args ea = { 0, 0 };
    int e = dev >= 0 ? ioctl(dev, NTSYNC_IOC_CREATE_EVENT, &ea) : -1;
    CHECK(e > 2000, "ntsync object past 1024: fd %d", e);
    /* and the soft limit still holds */
    rl.rlim_cur = last + 8;
    setrlimit(RLIMIT_NOFILE, &rl);
    int k = 0;
    while (open("/etc/hostname", O_RDONLY) >= 0)
        k++;
    CHECK(errno == EMFILE, "stops with EMFILE at the soft limit");
    int s2[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, s2) < 0 && errno == EMFILE, "socketpair at the limit");
    printf(fails ? "NOFILE FAIL (%d)\n" : "NOFILE PASS\n", fails);
    return fails != 0;
}
