/*
 * fxvnet: VNET jails on Hydra (microkernel wave 13, Group FX; decision 46).
 *
*   fxvnet [MB] | setup | loop SECONDS | teardown     (as root inside the FreeBSD root; MB: size of the throughput run, default 8)
 *
 * Two VNET jails (jail_set vnet=new) joined by an epair (SIOCIFCREATE2, SIOCSIFVNET), each
 * end addressed from inside its jail (SIOCAIFADDR); a second epair from the host into jail A.
 * Checks: each jail sees only lo0 and its own ends (getifaddrs), the jail cannot reach the
 * host's network, ping and fetch from jail B to an HTTP server in jail A, the host fetches from
 * jail A over its epair, throughput jail-to-jail and host-to-jail. Prints "ok NAME" /
 * "FAIL NAME ..." and "rate NAME MB/s"; last line "FXVNET-DONE fails=N".
 */
#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <jail.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fails;
static int mb = 8;

static void check(const char *name, int ok, const char *detail)
{
    if (ok)
        printf("ok %s\n", name);
    else {
        printf("FAIL %s [%s] (errno %d)\n", name, detail ? detail : "", errno);
        fails++;
    }
    fflush(stdout);
}

static int ifcreate(char *out)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strcpy(ifr.ifr_name, "epair");
    int r = ioctl(s, SIOCIFCREATE2, &ifr);
    close(s);
    if (r == 0)
        strcpy(out, ifr.ifr_name);
    return r;
}

static int ifvnet(const char *name, int jid)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strcpy(ifr.ifr_name, name);
    ifr.ifr_jid = jid;
    int r = ioctl(s, SIOCSIFVNET, &ifr);
    close(s);
    return r;
}

static int ifaddr(const char *name, const char *ip, int prefix)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifaliasreq a;
    memset(&a, 0, sizeof a);
    strcpy(a.ifra_name, name);
    struct sockaddr_in *sin = (struct sockaddr_in *)&a.ifra_addr;
    sin->sin_len = sizeof *sin;
    sin->sin_family = AF_INET;
    inet_pton(AF_INET, ip, &sin->sin_addr);
    struct sockaddr_in *m = (struct sockaddr_in *)&a.ifra_mask;
    m->sin_len = sizeof *m;
    m->sin_family = AF_INET;
    m->sin_addr.s_addr = htonl(prefix ? 0xffffffffu << (32 - prefix) : 0);
    int r = ioctl(s, SIOCAIFADDR, &a);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strcpy(ifr.ifr_name, name);
    if (r == 0 && ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags |= IFF_UP;
        r = ioctl(s, SIOCSIFFLAGS, &ifr);
    }
    close(s);
    return r;
}

static int ifdestroy(const char *name)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strcpy(ifr.ifr_name, name);
    int r = ioctl(s, SIOCIFDESTROY, &ifr);
    close(s);
    return r;
}

/* The interface names getifaddrs shows, space-separated. */
static void ifnames(char *out, size_t cap)
{
    struct ifaddrs *ifa, *i;
    out[0] = 0;
    if (getifaddrs(&ifa) != 0)
        return;
    for (i = ifa; i; i = i->ifa_next) {
        if (!strstr(out, i->ifa_name) && strlen(out) + strlen(i->ifa_name) + 2 < cap) {
            strcat(out, i->ifa_name);
            strcat(out, " ");
        }
    }
    freeifaddrs(ifa);
}

static int vnet_jail(const char *name)
{
    char cmd[256];
    snprintf(cmd, sizeof cmd, "jail -r %s >/dev/null 2>&1", name);
    system(cmd);
    struct jailparam jp[5];
    int n = 0;
    jailparam_init(&jp[n], "name"); jailparam_import(&jp[n++], name);
    jailparam_init(&jp[n], "path"); jailparam_import(&jp[n++], "/");
    jailparam_init(&jp[n], "vnet"); jailparam_import(&jp[n++], "new");
    jailparam_init(&jp[n], "persist"); jailparam_import(&jp[n++], "true");
    jailparam_init(&jp[n], "allow.raw_sockets"); jailparam_import(&jp[n++], "true");
    int jid = jailparam_set(jp, n, JAIL_CREATE);
    jailparam_free(jp, n);
    return jid;
}

static double now(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec + tv.tv_usec / 1e6;
}

/* Jail A's server: HTTP answers with a marker ("GET /" ) or N MB ("GET /big"); 3 clients. */
static void server(int ready)
{
    int l = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons(8077) };
    if (bind(l, (struct sockaddr *)&a, sizeof a) != 0 || listen(l, 8) != 0) {
        write(ready, "E", 1);
        _exit(2);
    }
    write(ready, "R", 1);
    static char buf[65536];
    memset(buf, 'x', sizeof buf);
    for (int k = 0; k < 4; k++) {
        int c = accept(l, NULL, NULL);
        if (c < 0)
            continue;
        char req[512] = { 0 };
        read(c, req, sizeof req - 1);
        if (strstr(req, "GET /big")) {
            long total = (long)mb << 20;
            char h[128];
            snprintf(h, sizeof h, "HTTP/1.0 200 OK\r\nContent-Length: %ld\r\n\r\n", total);
            write(c, h, strlen(h));
            for (long sent = 0; sent < total;) {
                ssize_t w = write(c, buf, total - sent < (long)sizeof buf ? total - sent : sizeof buf);
                if (w <= 0)
                    break;
                sent += w;
            }
        } else {
            const char *r = "HTTP/1.0 200 OK\r\nContent-Length: 18\r\n\r\nhello from jail A\n";
            write(c, r, strlen(r));
        }
        close(c);
    }
    _exit(0);
}

/* Reads http://ip:8077/big; MB/s or -1. */
static double rate(const char *ip)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons(8077) };
    inet_pton(AF_INET, ip, &a.sin_addr);
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0)
        return -1;
    const char *req = "GET /big HTTP/1.0\r\n\r\n";
    write(s, req, strlen(req));
    static char buf[65536];
    long got = 0;
    double t0 = now();
    ssize_t r;
    while ((r = read(s, buf, sizeof buf)) > 0)
        got += r;
    double t = now() - t0;
    close(s);
    if (got < ((long)mb << 20))
        return -1;
    return t > 0 ? (got / 1048576.0) / t : 0;
}

/* ---- kill-test modes: `fxvnet setup`, `fxvnet loop SECONDS`, `fxvnet teardown` ----
 * setup: VNET jails fxka (10.80.0.1, a server answering forever) and fxkb (10.80.0.2) over an
 * epair; loop (run inside fxkb with jexec): connects to fxka every 200 ms for SECONDS, one line
 * a second "t=N ok=X err=Y"; teardown: removes both. */
static void forever_server(void)
{
    for (;;) {
        int l = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        struct sockaddr_in a = { .sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons(8080) };
        if (bind(l, (struct sockaddr *)&a, sizeof a) != 0 || listen(l, 8) != 0) {
            close(l);
            sleep(1);
            continue;
        }
        for (;;) {
            int c = accept(l, NULL, NULL);
            if (c < 0)
                break;
            write(c, "kt-ok\n", 6);
            close(c);
        }
        close(l);
        sleep(1);
    }
}

static int modes(int argc, char **argv)
{
    if (strcmp(argv[1], "setup") == 0) {
        char ea[IFNAMSIZ] = "", eb[IFNAMSIZ];
        int ja = vnet_jail("fxka"), jb = vnet_jail("fxkb");
        if (ja <= 0 || jb <= 0 || ifcreate(ea) != 0)
            return printf("SETUP-FAILED\n"), 1;
        strcpy(eb, ea);
        eb[strlen(eb) - 1] = 'b';
        if (ifvnet(ea, ja) != 0 || ifvnet(eb, jb) != 0)
            return printf("SETUP-FAILED vnet\n"), 1;
        int p[2];
        pipe(p);
        if (fork() == 0) {
            setsid();
            if (jail_attach(ja) != 0 || ifaddr(ea, "10.80.0.1", 24) != 0)
                _exit(write(p[1], "E", 1));
            write(p[1], "R", 1);
            close(0);
            close(1);
            close(2);
            forever_server();
        }
        char c = 0;
        read(p[0], &c, 1);
        if (fork() == 0) {
            if (jail_attach(jb) != 0 || ifaddr(eb, "10.80.0.2", 24) != 0)
                _exit(1);
            _exit(0);
        }
        int st = -1;
        wait(&st);
        printf("SETUP %s %s jails %d %d\n", c == 'R' && WIFEXITED(st) && WEXITSTATUS(st) == 0 ? "OK" : "FAILED", ea, ja, jb);
        return 0;
    }
    if (strcmp(argv[1], "loop") == 0) {
        int secs = argc > 2 ? atoi(argv[2]) : 60;
        long ok = 0, err = 0, sok = 0, serr = 0;
        double t0 = now(), next = t0 + 1;
        while (now() - t0 < secs) {
            int s = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in a = { .sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons(8080) };
            inet_pton(AF_INET, "10.80.0.1", &a.sin_addr);
            char b[8] = { 0 };
            struct timeval tv = { 2, 0 };
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            if (s >= 0 && connect(s, (struct sockaddr *)&a, sizeof a) == 0 && read(s, b, 6) == 6 && memcmp(b, "kt-ok", 5) == 0)
                ok++, sok++;
            else
                err++, serr++;
            if (s >= 0)
                close(s);
            if (now() >= next) {
                printf("t=%d ok=%ld err=%ld\n", (int)(now() - t0), sok, serr);
                fflush(stdout);
                sok = serr = 0;
                next += 1;
            }
            usleep(200000);
        }
        printf("LOOP-DONE ok=%ld err=%ld\n", ok, err);
        return 0;
    }
    if (strcmp(argv[1], "teardown") == 0)
        return system("jail -r fxka fxkb");
    return -1;
}

int main(int argc, char **argv)
{
    if (argc > 1 && (argv[1][0] < '0' || argv[1][0] > '9'))
        return modes(argc, argv);
    char e0a[IFNAMSIZ] = "", e1a[IFNAMSIZ] = "", e0b[IFNAMSIZ], e1b[IFNAMSIZ], names[512], out[256];
    if (argc > 1)
        mb = atoi(argv[1]);
    int ja = vnet_jail("fxva"), jb = vnet_jail("fxvb");
    check("two VNET jails (vnet=new)", ja > 0 && jb > 0, jail_errmsg);
    check("epair create (SIOCIFCREATE2)", ifcreate(e0a) == 0 && ifcreate(e1a) == 0, e0a);
    strcpy(e0b, e0a);
    e0b[strlen(e0b) - 1] = 'b';
    strcpy(e1b, e1a);
    e1b[strlen(e1b) - 1] = 'b';
    ifnames(names, sizeof names);
    check("host sees the new epairs", strstr(names, e0a) && strstr(names, e1b), names);
    check("SIOCSIFVNET a -> jail A, b -> jail B, second b -> jail A", ifvnet(e0a, ja) == 0 && ifvnet(e0b, jb) == 0 && ifvnet(e1b, ja) == 0, "");
    ifnames(names, sizeof names);
    check("the moved ends left the host", !strstr(names, e0a) && !strstr(names, e1b) && strstr(names, e1a), names);
    check("host addresses its end 10.78.0.1/24", ifaddr(e1a, "10.78.0.1", 24) == 0, e1a);

    int p[2];
    pipe(p);
    pid_t a = fork();
    if (a == 0) {
        close(p[0]);
        if (jail_attach(ja) != 0)
            _exit(3);
        if (ifaddr(e0a, "10.77.0.1", 24) != 0 || ifaddr(e1b, "10.78.0.2", 24) != 0)
            _exit(4);
        ifnames(names, sizeof names);
        printf("jail A interfaces: %s\n", names);
        fflush(stdout);
        if (strstr(names, "em0") || strstr(names, e0b))
            _exit(5);
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in h = { .sin_len = sizeof h, .sin_family = AF_INET, .sin_port = htons(80) };
        inet_pton(AF_INET, "10.0.2.2", &h.sin_addr);
        if (connect(s, (struct sockaddr *)&h, sizeof h) == 0 || errno != ENETUNREACH)
            _exit(6);
        close(s);
        server(p[1]);
    }
    close(p[1]);
    char c = 0;
    read(p[0], &c, 1);
    int st = -1;
    if (c != 'R') {
        waitpid(a, &st, 0);
        snprintf(out, sizeof out, "jail A child status %d", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        check("jail A: addresses, only its interfaces, no route to the host's network, server up", 0, out);
    } else {
        check("jail A: addresses, only its interfaces, no route to the host's network, server up", 1, "");
    }

    int q[2];
    pipe(q);
    pid_t b = fork();
    if (b == 0) {
        close(q[0]);
        dup2(q[1], 1);
        dup2(q[1], 2);
        if (jail_attach(jb) != 0 || ifaddr(e0b, "10.77.0.2", 24) != 0) {
            printf("B-SETUP-FAILED\n");
            _exit(3);
        }
        ifnames(names, sizeof names);
        printf("jail B interfaces: %s\n", names);
        fflush(stdout);
        int r1 = system("/sbin/ping -c 2 -t 10 10.77.0.1");
        printf("PING-RC %d\n", r1);
        fflush(stdout);
        int r2 = system("/usr/bin/fetch -T 20 -o - http://10.77.0.1:8077/");
        printf("FETCH-RC %d\n", r2);
        double v = rate("10.77.0.1");
        printf("RATE-JJ %.1f\n", v);
        fflush(stdout);
        _exit(0);
    }
    close(q[1]);
    static char bout[16384];
    size_t n = 0;
    ssize_t r;
    while ((r = read(q[0], bout + n, sizeof bout - 1 - n)) > 0)
        n += r;
    bout[n] = 0;
    waitpid(b, &st, 0);
    printf("%s", bout);
    check("jail B sees lo0 and its end only", strstr(bout, "jail B interfaces") && strstr(bout, e0b) && !strstr(bout, "em0 "), bout);
    check("ping from jail B to jail A over the epair", strstr(bout, "PING-RC 0") != NULL, "");
    check("fetch from jail B to the HTTP server in jail A", strstr(bout, "hello from jail A") && strstr(bout, "FETCH-RC 0"), "");
    char *rj = strstr(bout, "RATE-JJ ");
    double vjj = rj ? atof(rj + 8) : -1;
    check("throughput jail B -> jail A", vjj > 0, rj);
    printf("rate jail-to-jail %.1f MB/s (%d MB)\n", vjj, mb);
    /* the host reaches jail A over the second epair */
    FILE *f = popen("/usr/bin/fetch -T 20 -o - http://10.78.0.2:8077/ 2>&1", "r");
    n = f ? fread(bout, 1, sizeof bout - 1, f) : 0;
    bout[n] = 0;
    if (f)
        pclose(f);
    check("fetch from the host to jail A over an epair", strstr(bout, "hello from jail A") != NULL, bout);
    double vhj = rate("10.78.0.2");
    check("throughput host -> jail A", vhj > 0, "");
    printf("rate host-to-jail %.1f MB/s (%d MB)\n", vhj, mb);

    /* cleanup: the jails go (their processes with them), the pairs are destroyed */
    system("jail -r fxva fxvb");
    waitpid(a, &st, 0);
    check("epair destroy (SIOCIFDESTROY of the host's end)", ifdestroy(e1a) == 0, e1a);
    printf("FXVNET-DONE fails=%d\n", fails);
    return fails != 0;
}
