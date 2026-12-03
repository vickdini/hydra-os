/* nlprobe: what ksystemstats' network plugin (RtNetlinkBackend) sees through libnl.
 * Loads libnl-3 and libnl-route-3 at run time (dlopen), fills the link, address and route
 * caches as the plugin does, and prints each link with the plugin's filter (ARPHRD_ETHER,
 * no link type), its operstate, byte counters and IPv4/IPv6 addresses.
 * Exit 0 when at least one link passes the filter and every cache filled.
 * Build: gcc -O1 -w -pthread tests/linux/nlprobe.c -ldl -o esp/bin/nlprobe.elf */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

typedef void *P;
static P (*sock_alloc)(void);
static int (*nl_connect_)(P, int);
static int (*link_cache)(P, int, P *);
static int (*addr_cache)(P, P *);
static int (*route_cache)(P, int, int, P *);
static P (*first)(P);
static P (*next)(P);
static const char *(*geterror)(int);
static char *(*link_name)(P);
static unsigned (*link_arptype)(P);
static char *(*link_type)(P);
static uint8_t (*link_oper)(P);
static uint64_t (*link_stat)(P, int);
static int (*link_ifindex)(P);
static int (*addr_ifindex)(P);
static int (*addr_family)(P);
static P (*addr_local)(P);
static char *(*addr2str)(P, char *, size_t);
static int (*nitems)(P);

#define L(h, v, n) do { *(void **)&v = dlsym(h, n); if (!v) { printf("missing %s\n", n); return 2; } } while (0)

int main(void)
{
    void *h3 = dlopen("libnl-3.so.200", RTLD_NOW | RTLD_GLOBAL);
    void *hr = dlopen("libnl-route-3.so.200", RTLD_NOW | RTLD_GLOBAL);
    if (!h3 || !hr) { printf("dlopen: %s\n", dlerror()); return 2; }
    L(h3, sock_alloc, "nl_socket_alloc"); L(h3, nl_connect_, "nl_connect");
    L(h3, first, "nl_cache_get_first"); L(h3, next, "nl_cache_get_next");
    L(h3, geterror, "nl_geterror"); L(h3, addr2str, "nl_addr2str"); L(h3, nitems, "nl_cache_nitems");
    L(hr, link_cache, "rtnl_link_alloc_cache"); L(hr, addr_cache, "rtnl_addr_alloc_cache");
    L(hr, route_cache, "rtnl_route_alloc_cache");
    L(hr, link_name, "rtnl_link_get_name"); L(hr, link_arptype, "rtnl_link_get_arptype");
    L(hr, link_type, "rtnl_link_get_type"); L(hr, link_oper, "rtnl_link_get_operstate");
    L(hr, link_stat, "rtnl_link_get_stat"); L(hr, link_ifindex, "rtnl_link_get_ifindex");
    L(hr, addr_ifindex, "rtnl_addr_get_ifindex"); L(hr, addr_family, "rtnl_addr_get_family");
    L(hr, addr_local, "rtnl_addr_get_local");
    P s = sock_alloc();
    int e = nl_connect_(s, 0 /* NETLINK_ROUTE */);
    printf("nl_connect %d %s\n", e, e ? geterror(e) : "");
    P lc = 0, ac = 0, rc = 0;
    int el = link_cache(s, 0, &lc), ea = addr_cache(s, &ac), er = route_cache(s, 0, 0, &rc);
    printf("caches: link %d (%s) addr %d (%s) route %d (%s)\n", el, el ? geterror(el) : "ok", ea, ea ? geterror(ea) : "ok", er, er ? geterror(er) : "ok");
    if (el) return 1;
    printf("links %d addrs %d routes %d\n", nitems(lc), ac ? nitems(ac) : -1, rc ? nitems(rc) : -1);
    int kept = 0;
    for (P l = first(lc); l; l = next(l)) {
        char *t = link_type(l);
        int pass = link_arptype(l) == 1 && !(t && *t);
        kept += pass;
        printf("link %d %s arptype %u type '%s' oper %u rx %llu tx %llu %s\n", link_ifindex(l), link_name(l), link_arptype(l), t ? t : "",
               link_oper(l), (unsigned long long)link_stat(l, 2), (unsigned long long)link_stat(l, 3), pass ? "KEPT" : "skipped");
        if (ac)
            for (P a = first(ac); a; a = next(a))
                if (addr_ifindex(a) == link_ifindex(l)) {
                    char b[128];
                    printf("  addr family %d %s\n", addr_family(a), addr2str(addr_local(a), b, sizeof b));
                }
    }
    printf("NLPROBE kept=%d\n", kept);
    return kept && !ea && !er ? 0 : 1;
}
