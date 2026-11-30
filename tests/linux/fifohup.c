/*
 * fifohup (wave 13, Group FC): a FIFO read end opened while a writer is attached sees POLLHUP
 * when that writer leaves; one opened after the last writer left does not (Linux pipe_poll).
 *   fifohup [DIR]   prints FIFOHUP OK / FIFOHUP FAIL ...
 * Build: gcc -O1 -w -o fifohup.elf fifohup.c
 */
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    char p[256];
    snprintf(p, sizeof p, "%s/fifohup.fifo", argc > 1 ? argv[1] : "/tmp");
    unlink(p);
    mkfifo(p, 0600);
    int r1 = open(p, O_RDONLY | O_NONBLOCK);
    int w = open(p, O_WRONLY | O_NONBLOCK);
    int r2 = open(p, O_RDONLY | O_NONBLOCK);
    close(r1);
    close(w);
    usleep(100000);
    struct pollfd pf = { .fd = r2, .events = POLLIN };
    int n = poll(&pf, 1, 1000);
    int ok1 = n == 1 && (pf.revents & POLLHUP);
    int r3 = open(p, O_RDONLY | O_NONBLOCK);
    struct pollfd pf3 = { .fd = r3, .events = POLLIN };
    int n3 = poll(&pf3, 1, 0);
    int ok2 = n3 == 0;
    unlink(p);
    if (ok1 && ok2)
        printf("FIFOHUP OK\n");
    else
        printf("FIFOHUP FAIL writer-first poll %d revents %#x; late reader poll %d revents %#x\n", n, pf.revents, n3, pf3.revents);
    return !(ok1 && ok2);
}
