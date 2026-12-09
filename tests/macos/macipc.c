/*
 * Hydra OS (wave 15 stage 2 step 2, Group O; wave15 GO): Mach IPC through mach-server.
 * Built for macOS x86_64 against Darling's SDK (tools/personality/build-mac-hello.sh, EXTRA).
 * Prints one line per check and "MACIPC PASS" when all passed.
 */
#include <mach/mach.h>
#include <mach/message.h>
#include <mach/notify.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...)                                                                              \
    do {                                                                                           \
        if (c) {                                                                                   \
            printf("ok   ");                                                                       \
        } else {                                                                                   \
            printf("FAIL ");                                                                       \
            fails++;                                                                               \
        }                                                                                          \
        printf(__VA_ARGS__);                                                                       \
        printf("\n");                                                                              \
        fflush(stdout);                                                                            \
    } while (0)

typedef struct {
    mach_msg_header_t h;
    char data[64];
} simple_msg;

typedef struct {
    mach_msg_header_t h;
    char data[64];
    mach_msg_trailer_t t;
} simple_rcv;

typedef struct {
    mach_msg_header_t h;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t port;
    mach_msg_ool_descriptor_t ool;
    int tag;
} complex_msg;

typedef struct {
    complex_msg m;
    mach_msg_audit_trailer_t t;
} complex_rcv;

typedef struct {
    mach_msg_header_t h;
    NDR_record_t ndr;
    mach_port_name_t name;
    mach_msg_trailer_t t;
} notify_rcv;

static mach_port_t new_port(void) {
    mach_port_t p = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_allocate: %d\n", kr);
        exit(2);
    }
    return p;
}

static kern_return_t send_simple(mach_port_t to, int id, const char *text, mach_msg_option_t opt, mach_msg_timeout_t to_ms) {
    simple_msg m;
    memset(&m, 0, sizeof m);
    m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    m.h.msgh_size = sizeof m;
    m.h.msgh_remote_port = to;
    m.h.msgh_id = id;
    strncpy(m.data, text, sizeof m.data - 1);
    return mach_msg(&m.h, MACH_SEND_MSG | opt, sizeof m, 0, MACH_PORT_NULL, to_ms, MACH_PORT_NULL);
}

static kern_return_t recv_simple(mach_port_t on, simple_rcv *r, mach_msg_option_t opt, mach_msg_timeout_t to_ms) {
    memset(r, 0, sizeof *r);
    return mach_msg(&r->h, MACH_RCV_MSG | opt, 0, sizeof *r, on, to_ms, MACH_PORT_NULL);
}

static mach_port_t waiter_port;
static void *receiver(void *arg) {
    simple_rcv r;
    kern_return_t kr = recv_simple(waiter_port, &r, 0, 0);
    *(int *)arg = (kr == KERN_SUCCESS && r.h.msgh_id == 77 && strcmp(r.data, "late") == 0) ? 1 : -1;
    return NULL;
}

static semaphore_t sem;
static void *sem_waiter(void *arg) {
    kern_return_t kr = semaphore_wait(sem);
    *(int *)arg = kr == KERN_SUCCESS ? 1 : -1;
    return NULL;
}

int main(void) {
    mach_port_t me = mach_task_self();
    kern_return_t kr;

    /* 1. a message to oneself */
    mach_port_t p = new_port();
    kr = mach_port_insert_right(me, p, p, MACH_MSG_TYPE_MAKE_SEND);
    CHECK(kr == KERN_SUCCESS, "insert_right make_send: %d", kr);
    mach_port_type_t t = 0;
    kr = mach_port_type(me, p, &t);
    CHECK(kr == KERN_SUCCESS && (t & MACH_PORT_TYPE_SEND_RECEIVE) == MACH_PORT_TYPE_SEND_RECEIVE, "type send+receive: %d %#x", kr, t);
    kr = send_simple(p, 1234, "hello port", 0, 0);
    CHECK(kr == KERN_SUCCESS, "send: %#x", kr);
    simple_rcv r;
    kr = recv_simple(p, &r, 0, 0);
    CHECK(kr == KERN_SUCCESS && r.h.msgh_id == 1234 && strcmp(r.data, "hello port") == 0 && r.h.msgh_local_port == p && r.h.msgh_size == sizeof(simple_msg),
          "receive: %#x id %d '%s' local %#x size %u", kr, r.h.msgh_id, r.data, r.h.msgh_local_port, r.h.msgh_size);

    /* 2. an empty port times out */
    kr = recv_simple(p, &r, MACH_RCV_TIMEOUT, 50);
    CHECK(kr == MACH_RCV_TIMED_OUT, "receive timeout: %#x", kr);

    /* 3. a bad name */
    kr = recv_simple(0x12345b, &r, MACH_RCV_TIMEOUT, 0);
    CHECK(kr == MACH_RCV_INVALID_NAME, "receive on a name not held: %#x", kr);
    kr = send_simple(0x7700b, 1, "x", 0, 0);
    CHECK(kr == MACH_SEND_INVALID_DEST, "send to a name not held: %#x", kr);

    /* 4. a complex message: a port right and 64 KiB out of line */
    mach_port_t q = new_port();
    size_t len = 65536 + 100;
    unsigned char *buf = malloc(len);
    for (size_t i = 0; i < len; i++) buf[i] = (unsigned char)(i * 7 + 3);
    complex_msg cm;
    memset(&cm, 0, sizeof cm);
    cm.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
    cm.h.msgh_size = sizeof cm;
    cm.h.msgh_remote_port = p;
    cm.h.msgh_id = 4321;
    cm.body.msgh_descriptor_count = 2;
    cm.port.name = q;
    cm.port.disposition = MACH_MSG_TYPE_MAKE_SEND;
    cm.port.type = MACH_MSG_PORT_DESCRIPTOR;
    cm.ool.address = buf;
    cm.ool.size = (mach_msg_size_t)len;
    cm.ool.deallocate = 0;
    cm.ool.copy = MACH_MSG_VIRTUAL_COPY;
    cm.ool.type = MACH_MSG_OOL_DESCRIPTOR;
    cm.tag = 99;
    kr = mach_msg(&cm.h, MACH_SEND_MSG, sizeof cm, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
    CHECK(kr == KERN_SUCCESS, "send complex: %#x", kr);
    complex_rcv cr;
    memset(&cr, 0, sizeof cr);
    kr = mach_msg(&cr.m.h, MACH_RCV_MSG | MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT), 0, sizeof cr, p, 0, MACH_PORT_NULL);
    int same = kr == KERN_SUCCESS && cr.m.ool.size == len && cr.m.ool.address != NULL && memcmp(cr.m.ool.address, buf, len) == 0;
    CHECK(same, "receive complex: %#x, %u bytes out of line at %p, equal %d", kr, cr.m.ool.size, cr.m.ool.address, same);
    CHECK(kr == KERN_SUCCESS && cr.m.port.name == q && cr.m.port.disposition == MACH_MSG_TYPE_PORT_SEND && cr.m.tag == 99,
          "port descriptor: name %#x (want %#x) disposition %d tag %d", cr.m.port.name, q, cr.m.port.disposition, cr.m.tag);
    CHECK(cr.t.msgh_trailer_size == sizeof(mach_msg_audit_trailer_t) && cr.t.msgh_audit.val[5] == (unsigned)getpid(),
          "audit trailer: size %u pid %u", cr.t.msgh_trailer_size, cr.t.msgh_audit.val[5]);
    if (kr == KERN_SUCCESS && cr.m.ool.address)
        vm_deallocate(me, (vm_address_t)cr.m.ool.address, cr.m.ool.size);

    /* 5. a port set */
    mach_port_t set = MACH_PORT_NULL;
    kr = mach_port_allocate(me, MACH_PORT_RIGHT_PORT_SET, &set);
    CHECK(kr == KERN_SUCCESS, "allocate port set: %d", kr);
    mach_port_t a = new_port(), b = new_port();
    mach_port_insert_right(me, b, b, MACH_MSG_TYPE_MAKE_SEND);
    kr = mach_port_insert_member(me, a, set);
    kr |= mach_port_insert_member(me, b, set);
    CHECK(kr == KERN_SUCCESS, "insert members: %d", kr);
    send_simple(b, 55, "via set", 0, 0);
    kr = recv_simple(set, &r, MACH_RCV_TIMEOUT, 1000);
    CHECK(kr == KERN_SUCCESS && r.h.msgh_id == 55 && r.h.msgh_local_port == b, "receive on the set: %#x id %d local %#x (b %#x)", kr, r.h.msgh_id, r.h.msgh_local_port, b);

    /* 6. a receiver that waits, woken by a later send */
    waiter_port = new_port();
    mach_port_insert_right(me, waiter_port, waiter_port, MACH_MSG_TYPE_MAKE_SEND);
    int got = 0;
    pthread_t th;
    pthread_create(&th, NULL, receiver, &got);
    usleep(100000);
    kr = send_simple(waiter_port, 77, "late", 0, 0);
    pthread_join(th, NULL);
    CHECK(kr == KERN_SUCCESS && got == 1, "waiting receiver woken: send %#x got %d", kr, got);

    /* 7. queue limit: one message, the second send times out */
    mach_port_t lim = new_port();
    mach_port_insert_right(me, lim, lim, MACH_MSG_TYPE_MAKE_SEND);
    mach_port_limits_t l = {.mpl_qlimit = 1};
    kr = mach_port_set_attributes(me, lim, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&l, MACH_PORT_LIMITS_INFO_COUNT);
    CHECK(kr == KERN_SUCCESS, "set qlimit 1: %d", kr);
    send_simple(lim, 1, "one", 0, 0);
    kr = send_simple(lim, 2, "two", MACH_SEND_TIMEOUT, 0);
    CHECK(kr == MACH_SEND_TIMED_OUT, "second send to a full queue: %#x", kr);
    mach_port_status_t st;
    mach_msg_type_number_t cnt = MACH_PORT_RECEIVE_STATUS_COUNT;
    kr = mach_port_get_attributes(me, lim, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)&st, &cnt);
    CHECK(kr == KERN_SUCCESS && st.mps_msgcount == 1 && st.mps_qlimit == 1, "receive status: %d count %u qlimit %u", kr, st.mps_msgcount, st.mps_qlimit);

    /* 8. dead-name notification */
    mach_port_t notify = new_port();
    mach_port_t victim = new_port();
    mach_port_insert_right(me, victim, victim, MACH_MSG_TYPE_MAKE_SEND);
    mach_port_t prev = MACH_PORT_NULL;
    kr = mach_port_request_notification(me, victim, MACH_NOTIFY_DEAD_NAME, 0, notify, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
    CHECK(kr == KERN_SUCCESS && prev == MACH_PORT_NULL, "request dead-name: %d", kr);
    kr = mach_port_mod_refs(me, victim, MACH_PORT_RIGHT_RECEIVE, -1);
    CHECK(kr == KERN_SUCCESS, "drop the receive right: %d", kr);
    notify_rcv nr;
    memset(&nr, 0, sizeof nr);
    kr = mach_msg(&nr.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof nr, notify, 1000, MACH_PORT_NULL);
    CHECK(kr == KERN_SUCCESS && nr.h.msgh_id == MACH_NOTIFY_DEAD_NAME && nr.name == victim, "dead-name notification: %#x id %d name %#x", kr, nr.h.msgh_id, nr.name);
    kr = mach_port_type(me, victim, &t);
    CHECK(kr == KERN_SUCCESS && (t & MACH_PORT_TYPE_DEAD_NAME), "now a dead name: %d %#x", kr, t);
    kr = send_simple(victim, 1, "x", 0, 0);
    CHECK(kr == MACH_SEND_INVALID_DEST, "send to a dead name: %#x", kr);

    /* 9. no-senders notification */
    mach_port_t ns = new_port();
    kr = mach_port_request_notification(me, ns, MACH_NOTIFY_NO_SENDERS, 1, notify, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
    CHECK(kr == KERN_SUCCESS, "request no-senders: %d", kr);
    mach_port_insert_right(me, ns, ns, MACH_MSG_TYPE_MAKE_SEND);
    mach_port_deallocate(me, ns);
    memset(&nr, 0, sizeof nr);
    kr = mach_msg(&nr.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof nr, notify, 1000, MACH_PORT_NULL);
    CHECK(kr == KERN_SUCCESS && nr.h.msgh_id == MACH_NOTIFY_NO_SENDERS && nr.name == 1, "no-senders notification: %#x id %d mscount %u", kr, nr.h.msgh_id, nr.name);

    /* 10. semaphores */
    kr = semaphore_create(me, &sem, SYNC_POLICY_FIFO, 0);
    CHECK(kr == KERN_SUCCESS, "semaphore_create: %d", kr);
    mach_timespec_t ts = {0, 50 * 1000 * 1000};
    kr = semaphore_timedwait(sem, ts);
    CHECK(kr == KERN_OPERATION_TIMED_OUT, "semaphore_timedwait times out: %d", kr);
    int sg = 0;
    pthread_create(&th, NULL, sem_waiter, &sg);
    usleep(100000);
    kr = semaphore_signal(sem);
    pthread_join(th, NULL);
    CHECK(kr == KERN_SUCCESS && sg == 1, "semaphore_signal wakes the waiter: %d %d", kr, sg);
    semaphore_signal(sem);
    kr = semaphore_wait(sem);
    CHECK(kr == KERN_SUCCESS, "a signal before the wait counts: %d", kr);
    kr = semaphore_destroy(me, sem);
    CHECK(kr == KERN_SUCCESS, "semaphore_destroy: %d", kr);
    kr = semaphore_signal(sem);
    CHECK(kr != KERN_SUCCESS, "signal after destroy fails: %d", kr);

    /* 11. special ports and another process */
    mach_port_t boot = MACH_PORT_NULL;
    kr = task_get_special_port(me, TASK_BOOTSTRAP_PORT, &boot);
    CHECK(kr == KERN_SUCCESS, "bootstrap port: %d %#x", kr, boot);
    mach_port_t home = new_port();
    mach_port_insert_right(me, home, home, MACH_MSG_TYPE_MAKE_SEND);
    kr = task_set_special_port(me, TASK_BOOTSTRAP_PORT, home);
    CHECK(kr == KERN_SUCCESS, "set bootstrap port: %d", kr);
    mach_port_t back = MACH_PORT_NULL;
    kr = task_get_special_port(me, TASK_BOOTSTRAP_PORT, &back);
    CHECK(kr == KERN_SUCCESS && back == home, "get it back: %d %#x (%#x)", kr, back, home);
    pid_t child = fork();
    if (child == 0) {
        mach_port_t cb = MACH_PORT_NULL;
        if (task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &cb) != KERN_SUCCESS || cb == MACH_PORT_NULL)
            _exit(3);
        /* a port of the child's own, its send right to the parent, then the child ends */
        mach_port_t mine = new_port();
        complex_msg c2;
        memset(&c2, 0, sizeof c2);
        c2.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
        c2.h.msgh_size = sizeof c2;
        c2.h.msgh_remote_port = cb;
        c2.h.msgh_id = 900;
        c2.body.msgh_descriptor_count = 2;
        c2.port.name = mine;
        c2.port.disposition = MACH_MSG_TYPE_MAKE_SEND;
        c2.port.type = MACH_MSG_PORT_DESCRIPTOR;
        c2.ool.address = "from the child";
        c2.ool.size = 15;
        c2.ool.copy = MACH_MSG_PHYSICAL_COPY;
        c2.ool.type = MACH_MSG_OOL_DESCRIPTOR;
        c2.tag = 7;
        if (mach_msg(&c2.h, MACH_SEND_MSG, sizeof c2, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL) != KERN_SUCCESS)
            _exit(4);
        usleep(300000);
        _exit(0);
    }
    memset(&cr, 0, sizeof cr);
    kr = mach_msg(&cr.m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT), 0, sizeof cr, home, 5000, MACH_PORT_NULL);
    CHECK(kr == KERN_SUCCESS && cr.m.h.msgh_id == 900 && cr.t.msgh_audit.val[5] == (unsigned)child && cr.m.ool.size == 15 && strcmp(cr.m.ool.address, "from the child") == 0,
          "message from the child: %#x id %d sender %u", kr, cr.m.h.msgh_id, cr.t.msgh_audit.val[5]);
    mach_port_t theirs = cr.m.port.name;
    kr = mach_port_request_notification(me, theirs, MACH_NOTIFY_DEAD_NAME, 0, notify, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
    CHECK(kr == KERN_SUCCESS, "dead-name request on the child's port: %d", kr);
    int status = 0;
    waitpid(child, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "child status %#x", status);
    memset(&nr, 0, sizeof nr);
    kr = mach_msg(&nr.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof nr, notify, 2000, MACH_PORT_NULL);
    CHECK(kr == KERN_SUCCESS && nr.h.msgh_id == MACH_NOTIFY_DEAD_NAME && nr.name == theirs, "the child's exit made its port dead: %#x id %d", kr, nr.h.msgh_id);

    /* 12. a right never sent cannot be used: the child's name in our space is dead, and a
     * guessed name fails */
    kr = mach_port_mod_refs(me, 0x4242b, MACH_PORT_RIGHT_SEND, 1);
    CHECK(kr == KERN_INVALID_NAME, "a guessed name: %d", kr);

    if (fails == 0)
        printf("MACIPC PASS\n");
    else
        printf("MACIPC FAIL (%d)\n", fails);
    return fails ? 1 : 0;
}
