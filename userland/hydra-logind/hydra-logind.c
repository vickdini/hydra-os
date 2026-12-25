/*
 * hydra-logind: the part of systemd-logind's D-Bus API that display managers, PAM and
 * Wayland compositors use.
 *
 * Sessions are created by pam_systemd (CreateSession) when a display manager (SDDM) logs
 * in its greeter or a user; a session ends when the process that created it exits (the
 * session's pipe closes) or ReleaseSession is called. Hydra has one seat, seat0, on which
 * one graphical session is active at a time: the newest, or the one activated
 * (ActivateSession, SwitchTo). A session's compositor becomes its controller
 * (TakeControl) and opens the DRM and input devices through TakeDevice; when another
 * session becomes active, its DRM master is dropped and its input devices revoked
 * (PauseDevice), and the newly active one gets fresh descriptors (ResumeDevice).
 *
 * Devices that go and come back (wave 8: a device service restarted after its objects
 * failed, announced on the uevent netlink socket) are handled as systemd-logind handles
 * hot-plug: on "remove" a session's descriptor of the device is closed, its controller gets
 * PauseDevice(major, minor, "gone") and the device is dropped; on "add" the seat's nodes are
 * given to the active session's user again. The compositor (libinput) opens an added device
 * itself with TakeDevice.
 *
 * It also answers for systemd-localed (org.freedesktop.locale1, read-only).
 *
 * With --uid N it starts with session 1 for user N, active (a desktop started without a
 * display manager, by hydra-session).
 *
 * Build: gcc -O2 -o hydra-logind hydra-logind.c -I/usr/include/dbus-1.0
 *            -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
 */
#define _GNU_SOURCE
#include <dbus/dbus.h>
#include <ctype.h> /* wave13 GSA */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/input.h>
#include <linux/netlink.h> /* wave8 GH */
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/syscall.h> /* wave15 GQ */
#include <ftw.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#define BUS_NAME "org.freedesktop.login1"
#define ROOT_PATH "/org/freedesktop/login1"
#define SEAT_PATH ROOT_PATH "/seat/seat0"
#define MANAGER_IFACE "org.freedesktop.login1.Manager"
#define SESSION_IFACE "org.freedesktop.login1.Session"
#define SEAT_IFACE "org.freedesktop.login1.Seat"
#define USER_IFACE "org.freedesktop.login1.User"
#define PROPS_IFACE "org.freedesktop.DBus.Properties"

#define DRM_IOCTL_DROP_MASTER 0x641f
#define DRM_IOCTL_SET_MASTER 0x641e
#define DRM_MAJOR 226
#define INPUT_MAJOR 13

#define MAX_SESSIONS 16
#define MAX_DEVICES 32

static int verbose;
static DBusConnection *bus;

/* wave8 GB: Hydra runs as a live session from its USB stick (/run/hydra/live, read once at
 * start: once the stick is pulled, files may be unreadable) */
static int live_session;

static void logmsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void logmsg(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "hydra-logind: ");
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

#define PROG "logind"
/* wave13 GSA: timing trace (only when /etc/hydra/cgtrace exists): monotonic ms per event,
 * appended to /tmp/cgtrace.log (the login budget's measurements) */
static int cg_tracing = -1;
static void cgtrace(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void cgtrace(const char *fmt, ...) {
    if (cg_tracing <= 0) /* (looked at again until found: it may appear after start) */
        cg_tracing = access("/etc/hydra/cgtrace", F_OK) == 0;
    if (!cg_tracing)
        return;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    FILE *f = fopen("/tmp/cgtrace.log", "ae");
    if (!f)
        return;
    fprintf(f, "%llu.%03llu %s[%d] ", (unsigned long long)ts.tv_sec, (unsigned long long)ts.tv_nsec / 1000000, PROG, (int)getpid());
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

/* ---------- sessions ---------- */

struct device {
    unsigned major, minor;
    int fd; /* -1 while revoked (the session is not active) */
};

struct session {
    int used;
    char id[16];
    char path[96];
    unsigned uid, gid;
    char user[64];
    pid_t leader;
    char service[32], type[16], klass[16], desktop[32], tty[32], display[32], remote_host[64], remote_user[64];
    int remote;
    unsigned vtnr;
    int on_seat; /* on seat0 */
    int fifo;    /* read end of the session's pipe (-1: none) */
    unsigned long long timestamp;
    char controller[256];
    struct device dev[MAX_DEVICES];
    int ndev;
    int idle_hint, locked_hint;
};

static struct session sessions[MAX_SESSIONS];
static int active = -1;
static unsigned next_id = 1;

#define STATE_DIR "/run/systemd"
static void save_state(void);
/* wave13 GSA: the control-group tree (below) */
#define CG "/sys/fs/cgroup"
static void cg_prune(const char *dir, int keep_top, int depth);
static int cg_kill_tree(const char *dir, int sig, int depth);
static void sweep_later(unsigned uid);

static unsigned long long now_usec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (unsigned long long)ts.tv_sec * 1000000ull + ts.tv_nsec / 1000;
}

/* D-Bus object path element for `id` (sd_bus_path_encode: a leading digit and anything
 * but letters and digits become _XX). */
static void path_encode(const char *prefix, const char *id, char *out, size_t len) {
    size_t n = snprintf(out, len, "%s/", prefix);
    for (const char *p = id; *p && n + 4 < len; p++) {
        int ok = (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9' && p != id);
        if (ok)
            out[n++] = *p;
        else
            n += snprintf(out + n, len - n, "_%02x", (unsigned char)*p);
    }
    out[n] = 0;
}

static void user_path(unsigned uid, char *out, size_t len) {
    snprintf(out, len, ROOT_PATH "/user/_%u", uid);
}

static int session_by_id(const char *id) {
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (sessions[i].used && !strcmp(sessions[i].id, id))
            return i;
    return -1;
}

static int session_by_path(const char *path) {
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (sessions[i].used && !strcmp(sessions[i].path, path))
            return i;
    return -1;
}

static int user_has_sessions(unsigned uid) {
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (sessions[i].used && sessions[i].uid == uid)
            return 1;
    return 0;
}

/* Parent and real uid of a process, from /proc/<pid>/status. */
static int proc_status(pid_t pid, pid_t *ppid, unsigned *uid) {
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    FILE *f = fopen(path, "re");
    if (!f)
        return -1;
    *ppid = 0;
    *uid = (unsigned)-1;
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "PPid:", 5))
            *ppid = atoi(line + 5);
        else if (!strncmp(line, "Uid:", 4))
            *uid = (unsigned)strtoul(line + 4, NULL, 10);
    }
    fclose(f);
    return 0;
}

/* Session whose scope holds process `pid` (its cgroup ends in /session-<id>.scope), or -1. */
static int session_of_cgroup(pid_t pid) {
    char path[64], line[512];
    snprintf(path, sizeof path, "/proc/%d/cgroup", pid);
    FILE *f = fopen(path, "re");
    if (!f)
        return -1;
    int found = -1;
    if (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        const char *scope = strstr(line, "/session-");
        if (scope && strlen(scope) > 15 && !strcmp(scope + strlen(scope) - 6, ".scope")) {
            char id[16];
            snprintf(id, sizeof id, "%.*s", (int)(strlen(scope) - 15), scope + 9);
            found = session_by_id(id);
        }
    }
    fclose(f);
    return found;
}

/* Session of process `pid`: the session whose scope holds it, else the one whose leader
 * it descends from; failing that, the active session of its user, or any of its user's. */
static int session_of_pid(pid_t pid) {
    int by_cgroup = session_of_cgroup(pid);
    if (by_cgroup >= 0)
        return by_cgroup;
    unsigned uid = (unsigned)-1, u;
    pid_t p = pid, parent;
    for (int depth = 0; p > 1 && depth < 64; depth++) {
        for (int i = 0; i < MAX_SESSIONS; i++)
            if (sessions[i].used && sessions[i].leader == p)
                return i;
        if (proc_status(p, &parent, &u) < 0)
            break;
        if (uid == (unsigned)-1)
            uid = u;
        p = parent;
    }
    if (active >= 0 && sessions[active].uid == uid)
        return active;
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (sessions[i].used && sessions[i].uid == uid)
            return i;
    return -1;
}

/* Process id and uid of the sender of `m`, from the bus daemon. */
static int sender_creds(DBusMessage *m, pid_t *pid, unsigned *uid) {
    /* wave13 GSA: one round trip to the bus (GetConnectionCredentials) instead of two */
    const char *sender = dbus_message_get_sender(m);
    DBusMessage *q = dbus_message_new_method_call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                                  "GetConnectionCredentials");
    dbus_message_append_args(q, DBUS_TYPE_STRING, &sender, DBUS_TYPE_INVALID);
    DBusMessage *r = dbus_connection_send_with_reply_and_block(bus, q, 2000, NULL);
    dbus_message_unref(q);
    if (!r)
        return -1;
    int have = 0;
    DBusMessageIter it, dict, entry, var;
    if (dbus_message_iter_init(r, &it) && dbus_message_iter_get_arg_type(&it) == DBUS_TYPE_ARRAY) {
        dbus_message_iter_recurse(&it, &dict);
        for (; dbus_message_iter_get_arg_type(&dict) == DBUS_TYPE_DICT_ENTRY; dbus_message_iter_next(&dict)) {
            const char *key;
            dbus_message_iter_recurse(&dict, &entry);
            dbus_message_iter_get_basic(&entry, &key);
            dbus_message_iter_next(&entry);
            dbus_message_iter_recurse(&entry, &var);
            if (dbus_message_iter_get_arg_type(&var) != DBUS_TYPE_UINT32)
                continue;
            dbus_uint32_t v;
            dbus_message_iter_get_basic(&var, &v);
            if (!strcmp(key, "UnixUserID")) {
                *uid = v;
                have |= 1;
            } else if (!strcmp(key, "ProcessID")) {
                *pid = (pid_t)v;
                have |= 2;
            }
        }
    }
    dbus_message_unref(r);
    return have == 3 ? 0 : -1;
}

static int caller_session(DBusMessage *m) {
    pid_t pid;
    unsigned uid;
    if (sender_creds(m, &pid, &uid) < 0)
        return -1;
    return session_of_pid(pid);
}

/* ---------- signals ---------- */

static void emit(DBusMessage *sig) {
    dbus_connection_send(bus, sig, NULL);
    dbus_message_unref(sig);
}

/* w26-p begin: inhibitor locks (Inhibit, ListInhibitors) and the sleep (Suspend), as
 * systemd-logind: docs/sleep-power.md */
#define MAX_INHIBITORS 64
/* Review 1: no user can take every slot (the screen locker's delay lock must always find
 * one): at most INHIBIT_PER_UID locks per user (INHIBIT_PER_PRIV for root and the active
 * session's user), and the last INHIBIT_RESERVED slots only for those two. */
#define INHIBIT_PER_UID 8
#define INHIBIT_PER_PRIV 16
#define INHIBIT_RESERVED 32
static struct inhibitor {
    int used;
    int fd; /* our end of the pipe: its hang-up is the lock's release */
    char what[128], who[128], why[192], mode[16];
    unsigned uid;
    pid_t pid;
} inhibitors[MAX_INHIBITORS];
static int preparing_sleep;      /* PrepareForSleep(true) sent, the sleep not entered yet */
static long long sleep_quiet_until; /* review 1: now_ms() until which no new sleep starts (2 s after a wake) */
static long long sleep_deadline; /* now_ms() when the delay locks are waited for no more */
static long long now_ms(void);

/* Whether the colon list `list` has `word`. */
static int has_word(const char *list, const char *word) {
    size_t n = strlen(word);
    for (const char *c = list; *c;) {
        const char *end = strchr(c, ':');
        size_t len = end ? (size_t)(end - c) : strlen(c);
        if (len == n && !strncmp(c, word, n))
            return 1;
        if (!end)
            break;
        c = end + 1;
    }
    return 0;
}

/* Whether a lock of `mode` ("block", "delay") on `what` is held, by anyone but `except_uid`
 * (-1: anyone). */
static int inhibited(const char *what, const char *mode, long except_uid) {
    for (int i = 0; i < MAX_INHIBITORS; i++)
        if (inhibitors[i].used && !strcmp(inhibitors[i].mode, mode) && has_word(inhibitors[i].what, what) &&
            (except_uid < 0 || inhibitors[i].uid != (unsigned)except_uid))
            return 1;
    return 0;
}

/* Whether `uid` holds a lock of `mode` on `what`. */
static int inhibited_by(const char *what, const char *mode, unsigned uid) {
    for (int i = 0; i < MAX_INHIBITORS; i++)
        if (inhibitors[i].used && inhibitors[i].uid == uid && !strcmp(inhibitors[i].mode, mode) && has_word(inhibitors[i].what, what))
            return 1;
    return 0;
}

/* Review 2: whether `uid` holds the screen locker's own sleep delay lock (KDE's
 * kscreenlocker takes it as "Screen Locker"; also by its program: ksmserver, kwin, the
 * locker's greeter), not just any delay lock of the user (powerdevil's, an app's). */
static int locker_lock_held(unsigned uid) {
    for (int i = 0; i < MAX_INHIBITORS; i++) {
        struct inhibitor *in = &inhibitors[i];
        if (!in->used || in->uid != uid || strcmp(in->mode, "delay") || !has_word(in->what, "sleep"))
            continue;
        if (!strcasecmp(in->who, "Screen Locker"))
            return 1;
        char p[64], comm[32] = "";
        snprintf(p, sizeof p, "/proc/%d/comm", (int)in->pid);
        FILE *f = in->pid > 0 ? fopen(p, "r") : NULL;
        if (f) {
            if (!fgets(comm, sizeof comm, f))
                comm[0] = 0;
            fclose(f);
        }
        comm[strcspn(comm, "\n")] = 0;
        if (!strcmp(comm, "ksmserver") || !strcmp(comm, "kwin_wayland") || !strcmp(comm, "kscreenlocker_g"))
            return 1;
    }
    return 0;
}

/* The kinds locked in `mode`, colon-separated (BlockInhibited, DelayInhibited). */
static void inhibited_list(const char *mode, char *out, size_t len) {
    static const char *const kinds[] = {"shutdown", "sleep", "idle", "handle-power-key", "handle-suspend-key", "handle-hibernate-key",
                                        "handle-lid-switch", "handle-reboot-key", NULL};
    out[0] = 0;
    for (int k = 0; kinds[k]; k++)
        if (inhibited(kinds[k], mode, -1))
            snprintf(out + strlen(out), len - strlen(out), "%s%s", out[0] ? ":" : "", kinds[k]);
}

/* Review 1: whether `uid` may take one more lock (`active_uid`: the active session's user,
 * -1 none): 0 yes, else the reason. */
static const char *inhibit_refused(unsigned uid, long active_uid) {
    int mine = 0, all = 0;
    for (int i = 0; i < MAX_INHIBITORS; i++)
        if (inhibitors[i].used) {
            all++;
            if (inhibitors[i].uid == uid)
                mine++;
        }
    int priv = uid == 0 || (active_uid >= 0 && uid == (unsigned)active_uid);
    if (all >= MAX_INHIBITORS)
        return "Too many inhibitors";
    if (mine >= (priv ? INHIBIT_PER_PRIV : INHIBIT_PER_UID))
        return "Too many inhibitors for this user";
    if (!priv && all >= MAX_INHIBITORS - INHIBIT_RESERVED)
        return "Too many inhibitors (the rest are kept for the active session and root)";
    return 0;
}

static void inhibitor_drop(int i) {
    logmsg("inhibitor released: %s (%s) by %s, uid %u", inhibitors[i].what, inhibitors[i].mode, inhibitors[i].who, inhibitors[i].uid);
    close(inhibitors[i].fd);
    inhibitors[i].used = 0;
}
/* w26-p end */

static void variant_basic(DBusMessageIter *it, int type, const void *value) {
    char sig[2] = {(char)type, 0};
    DBusMessageIter v;
    dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, sig, &v);
    dbus_message_iter_append_basic(&v, type, value);
    dbus_message_iter_close_container(it, &v);
}

/* A (so) or (uo) structure, optionally wrapped in a variant. */
static void struct_xo(DBusMessageIter *it, int first_type, const void *first, const char *path, int in_variant) {
    DBusMessageIter v, s;
    DBusMessageIter *outer = it;
    if (in_variant) {
        dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, first_type == DBUS_TYPE_STRING ? "(so)" : "(uo)", &v);
        outer = &v;
    }
    dbus_message_iter_open_container(outer, DBUS_TYPE_STRUCT, NULL, &s);
    dbus_message_iter_append_basic(&s, first_type, first);
    dbus_message_iter_append_basic(&s, DBUS_TYPE_OBJECT_PATH, &path);
    dbus_message_iter_close_container(outer, &s);
    if (in_variant)
        dbus_message_iter_close_container(it, &v);
}

static void dict_entry_start(DBusMessageIter *dict, DBusMessageIter *entry, const char *name) {
    dbus_message_iter_open_container(dict, DBUS_TYPE_DICT_ENTRY, NULL, entry);
    dbus_message_iter_append_basic(entry, DBUS_TYPE_STRING, &name);
}

static int append_property(DBusMessageIter *it, const char *iface, int s, const char *name);

/* PropertiesChanged for `names` of object `path` (the values as they are now). */
static void properties_changed(const char *path, const char *iface, int s, const char *const *names) {
    DBusMessage *sig = dbus_message_new_signal(path, PROPS_IFACE, "PropertiesChanged");
    DBusMessageIter it, dict, entry, inval;
    dbus_message_iter_init_append(sig, &it);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &iface);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &dict);
    for (int i = 0; names[i]; i++) {
        dict_entry_start(&dict, &entry, names[i]);
        append_property(&entry, iface, s, names[i]);
        dbus_message_iter_close_container(&dict, &entry);
    }
    dbus_message_iter_close_container(&it, &dict);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "s", &inval);
    dbus_message_iter_close_container(&it, &inval);
    emit(sig);
}

/* A signal to the controller of session `s` only (PauseDevice, ResumeDevice). */
static DBusMessage *controller_signal(int s, const char *member) {
    DBusMessage *sig = dbus_message_new_signal(sessions[s].path, SESSION_IFACE, member);
    dbus_message_set_destination(sig, sessions[s].controller);
    return sig;
}

/* ---------- devices ---------- */

/* /dev path of a character device, from its sysfs uevent (DEVNAME=...). */
static int device_path(unsigned major, unsigned minor, char *out, size_t len) {
    char path[128], line[256];
    snprintf(path, sizeof path, "/sys/dev/char/%u:%u/uevent", major, minor);
    FILE *f = fopen(path, "re");
    if (!f)
        return -1;
    int found = -1;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "DEVNAME=", 8) == 0) {
            line[strcspn(line, "\n")] = 0;
            snprintf(out, len, "/dev/%s", line + 8);
            found = 0;
        }
    }
    fclose(f);
    return found;
}

/* Gives the user of the active session the seat's devices tagged "uaccess" in the udev
 * database (the display, keyboard and mouse), as systemd-logind does with an ACL: the
 * nodes become theirs (mode 0660 lets the owner read and write). uid 0 takes them back. */
static void grant_seat_devices(uid_t uid) {
    DIR *d = opendir("/run/udev/data");
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d))) {
        unsigned major, minor;
        if (sscanf(e->d_name, "c%u:%u", &major, &minor) != 2)
            continue;
        char path[300], line[256];
        snprintf(path, sizeof path, "/run/udev/data/%s", e->d_name);
        FILE *f = fopen(path, "re");
        if (!f)
            continue;
        int uaccess = 0;
        while (fgets(line, sizeof line, f))
            if (!strcmp(line, "G:uaccess\n"))
                uaccess = 1;
        fclose(f);
        if (uaccess && device_path(major, minor, path, sizeof path) == 0 && chown(path, uid, (gid_t)-1) < 0)
            logmsg("cannot give %s to uid %u: %s", path, (unsigned)uid, strerror(errno));
    }
    closedir(d);
}

static int open_device(unsigned major, unsigned minor, int as_active) {
    char path[160];
    if (device_path(major, minor, path, sizeof path) < 0)
        return -ENODEV;
    int fd = open(path, O_RDWR | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
    if (fd < 0)
        return -errno;
    if (major == DRM_MAJOR)
        ioctl(fd, as_active ? DRM_IOCTL_SET_MASTER : DRM_IOCTL_DROP_MASTER, 0);
    return fd;
}

/* Stops session `s`'s access to its devices: DRM master dropped, input revoked. */
static void pause_devices(int s) {
    struct session *se = &sessions[s];
    for (int i = 0; i < se->ndev; i++) {
        struct device *d = &se->dev[i];
        if (d->fd < 0)
            continue;
        if (d->major == DRM_MAJOR) {
            ioctl(d->fd, DRM_IOCTL_DROP_MASTER, 0);
        } else {
            ioctl(d->fd, EVIOCREVOKE, 0);
            close(d->fd);
            d->fd = -1;
        }
        if (*se->controller) {
            const char *how = "force";
            DBusMessage *sig = controller_signal(s, "PauseDevice");
            dbus_message_append_args(sig, DBUS_TYPE_UINT32, &d->major, DBUS_TYPE_UINT32, &d->minor, DBUS_TYPE_STRING, &how, DBUS_TYPE_INVALID);
            emit(sig);
        }
    }
}

/* Gives session `s` its devices back: DRM master, fresh input descriptors. */
static void resume_devices(int s) {
    struct session *se = &sessions[s];
    for (int i = 0; i < se->ndev; i++) {
        struct device *d = &se->dev[i];
        if (d->fd < 0) {
            d->fd = open_device(d->major, d->minor, 1);
            if (d->fd < 0)
                continue;
        } else if (d->major == DRM_MAJOR) {
            ioctl(d->fd, DRM_IOCTL_SET_MASTER, 0);
        }
        if (*se->controller) {
            DBusMessage *sig = controller_signal(s, "ResumeDevice");
            dbus_message_append_args(sig, DBUS_TYPE_UINT32, &d->major, DBUS_TYPE_UINT32, &d->minor, DBUS_TYPE_UNIX_FD, &d->fd, DBUS_TYPE_INVALID);
            emit(sig);
        }
    }
}

static void release_device(int s, unsigned major, unsigned minor) {
    struct session *se = &sessions[s];
    for (int i = 0; i < se->ndev; i++) {
        struct device *d = &se->dev[i];
        if (d->major == major && d->minor == minor) {
            if (d->fd >= 0) {
                if (major == INPUT_MAJOR)
                    ioctl(d->fd, EVIOCREVOKE, 0);
                else if (major == DRM_MAJOR)
                    ioctl(d->fd, DRM_IOCTL_DROP_MASTER, 0);
                close(d->fd);
            }
            se->dev[i] = se->dev[--se->ndev];
            return;
        }
    }
}

static void release_all(int s) {
    while (sessions[s].ndev > 0)
        release_device(s, sessions[s].dev[0].major, sessions[s].dev[0].minor);
}

/* ---------- wave8 GH begin: devices that go and come back (uevents) ---------- */

/* The kernel's uevent socket (group 1, the kernel's format), or -1. */
static int uevent_open(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_KOBJECT_UEVENT);
    if (fd < 0)
        return -1;
    struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = 1};
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Value of KEY in a kernel uevent (`ACTION@DEVPATH\0KEY=value\0...`), or NULL. */
static const char *uevent_value(const char *buf, int n, const char *key) {
    size_t kl = strlen(key);
    for (int i = strlen(buf) + 1; i < n; i += strlen(buf + i) + 1)
        if (!strncmp(buf + i, key, kl) && buf[i + kl] == '=')
            return buf + i + kl + 1;
    return NULL;
}

/* Device MAJOR:MINOR went away: every session holding it loses it, its controller is told
 * ("gone"). */
static void uevent_removed(unsigned major, unsigned minor) {
    for (int s = 0; s < MAX_SESSIONS; s++) {
        struct session *se = &sessions[s];
        if (!se->used)
            continue;
        for (int i = 0; i < se->ndev; i++) {
            struct device *d = &se->dev[i];
            if (d->major != major || d->minor != minor)
                continue;
            if (d->fd >= 0)
                close(d->fd);
            logmsg("session %s: device %u:%u removed", se->id, major, minor);
            if (*se->controller) {
                const char *how = "gone";
                DBusMessage *sig = controller_signal(s, "PauseDevice");
                dbus_message_append_args(sig, DBUS_TYPE_UINT32, &major, DBUS_TYPE_UINT32, &minor, DBUS_TYPE_STRING, &how, DBUS_TYPE_INVALID);
                emit(sig);
            }
            se->dev[i] = se->dev[--se->ndev];
            break;
        }
    }
}

/* Reads the waiting uevents. */
static void uevent_read(int fd) {
    char buf[8192];
    int n;
    while ((n = recv(fd, buf, sizeof buf - 1, 0)) > 0) {
        buf[n] = 0;
        const char *action = uevent_value(buf, n, "ACTION"), *maj = uevent_value(buf, n, "MAJOR"), *min = uevent_value(buf, n, "MINOR");
        if (!action || !maj || !min)
            continue;
        unsigned major = atoi(maj), minor = atoi(min);
        if (verbose)
            logmsg("uevent %s %u:%u", action, major, minor);
        if (!strcmp(action, "remove"))
            uevent_removed(major, minor);
        else if (!strcmp(action, "add") && active >= 0 && sessions[active].on_seat)
            grant_seat_devices(sessions[active].uid);
    }
}
/* ---------- wave8 GH end ---------- */

/* ---------- activation ---------- */

static const char *const session_active_props[] = {"Active", "State", NULL};
static const char *const seat_active_props[] = {"ActiveSession", NULL};

/* Makes session `s` the one on the display (-1: none). */
static void activate(int s) {
    if (s == active)
        return;
    int old = active;
    if (old >= 0) {
        pause_devices(old);
        active = -1;
        properties_changed(sessions[old].path, SESSION_IFACE, old, session_active_props);
    }
    active = s;
    grant_seat_devices(s >= 0 ? sessions[s].uid : 0);
    if (s >= 0) {
        resume_devices(s);
        properties_changed(sessions[s].path, SESSION_IFACE, s, session_active_props);
        logmsg("session %s (%s, %s) is active", sessions[s].id, sessions[s].user, sessions[s].klass);
    }
    save_state();
    properties_changed(SEAT_PATH, SEAT_IFACE, -1, seat_active_props);
}

/* The session to show when the active one goes away: the newest graphical one. */
static int next_graphical(void) {
    int best = -1;
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (sessions[i].used && sessions[i].on_seat && (best < 0 || sessions[i].timestamp > sessions[best].timestamp))
            best = i;
    return best;
}

static void remove_session(int s) {
    struct session *se = &sessions[s];
    logmsg("session %s (%s) ended", se->id, se->user);
    release_all(s);
    if (se->fifo >= 0)
        close(se->fifo);
    se->fifo = -1;
    int was_active = (s == active);
    if (was_active) {
        active = -1;
        grant_seat_devices(0);
        properties_changed(SEAT_PATH, SEAT_IFACE, -1, seat_active_props);
    }
    se->used = 0;
    char file[128];
    snprintf(file, sizeof file, STATE_DIR "/sessions/%s", se->id);
    unlink(file);
    if (!user_has_sessions(se->uid)) {
        snprintf(file, sizeof file, STATE_DIR "/users/%u", se->uid);
        unlink(file);
        /* The user's last session is over: what it left running (the sound server and
         * other per-user services, which systemd's user manager would stop) is ended */
        snprintf(file, sizeof file, "/sys/fs/cgroup/user.slice/user-%u.slice/session-%s.scope/cgroup.procs", se->uid, se->id);
        FILE *f = fopen(file, "re");
        if (f) {
            int pid, n = 0;
            while (fscanf(f, "%d", &pid) == 1)
                if (pid > 1 && kill(pid, SIGTERM) == 0)
                    n++;
            fclose(f);
            if (n)
                logmsg("ended %d process(es) left by %s", n, se->user);
        }
        /* wave13 GSA: and the applications the desktop started in scopes of their own in
         * the user's manager (its session bus stays, as before). w22-s: not the user's
         * systemd units (groups NAME.service): their manager (hydra-systemd-user) stops them
         * itself now, with their ExecStop= and stop signal; what is left of them 15 s later
         * is killed (sweep_later) */
        snprintf(file, sizeof file, CG "/user.slice/user-%u.slice/user@%u.service", se->uid, se->uid);
        int m = cg_kill_tree(file, SIGTERM, 0);
        if (m)
            logmsg("ended %d application process(es) of %s", m, se->user);
        sweep_later(se->uid);
    }
    /* wave13 GSA: the session's scope goes once empty (later sessions' ends retry) */
    cg_prune(CG "/user.slice", 1, 0);
    save_state();
    const char *id = se->id;
    const char *path = se->path;
    DBusMessage *sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, "SessionRemoved");
    dbus_message_append_args(sig, DBUS_TYPE_STRING, &id, DBUS_TYPE_OBJECT_PATH, &path, DBUS_TYPE_INVALID);
    emit(sig);
    if (!user_has_sessions(se->uid)) {
        char upath[64];
        const char *up = upath;
        user_path(se->uid, upath, sizeof upath);
        dbus_uint32_t uid = se->uid;
        sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, "UserRemoved");
        dbus_message_append_args(sig, DBUS_TYPE_UINT32, &uid, DBUS_TYPE_OBJECT_PATH, &up, DBUS_TYPE_INVALID);
        emit(sig);
    }
    if (was_active)
        activate(next_graphical());
}

/* ---------- state files ---------- */

/* sd-login (libsystemd, which polkit, pam_systemd and KDE use) does not ask logind over
 * the bus: it reads logind's state files in /run/systemd, and finds a process's session
 * from its cgroup (.../session-<id>.scope). These are kept as systemd-logind writes them. */

/* Writes `text` to `path` atomically (readers never see a partial file). */
static void write_state(const char *path, const char *text) {
    char tmp[160];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "we");
    if (!f) {
        logmsg("cannot write %s: %s", path, strerror(errno));
        return;
    }
    fputs("# This is private data. Do not parse.\n", f);
    fputs(text, f);
    fclose(f);
    chmod(tmp, 0644);
    if (rename(tmp, path) < 0)
        logmsg("cannot write %s: %s", path, strerror(errno));
}

/* Appends `fmt` to buffer `b` (capacity `cap`, used `*n`). */
static void addf(char *b, size_t cap, size_t *n, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static void addf(char *b, size_t cap, size_t *n, const char *fmt, ...) {
    if (*n >= cap)
        return;
    va_list ap;
    va_start(ap, fmt);
    int k = vsnprintf(b + *n, cap - *n, fmt, ap);
    va_end(ap);
    if (k > 0)
        *n = *n + (size_t)k < cap ? *n + (size_t)k : cap;
}

static unsigned long long monotonic_usec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000000ull + ts.tv_nsec / 1000;
}

/* wave16 GP: removes the plain files in state directory `dir` (nothing below it). */
static void clear_state_dir(const char *dir) {
    DIR *d = opendir(dir);
    if (!d)
        return;
    struct dirent *e;
    char f[300];
    while ((e = readdir(d)))
        if (e->d_name[0] != '.') {
            snprintf(f, sizeof f, "%s/%s", dir, e->d_name);
            struct stat st;
            if (lstat(f, &st) == 0 && !S_ISDIR(st.st_mode))
                unlink(f);
        }
    closedir(d);
}

/* Rewrites the files of every session and user, and seat0's. */
static void save_state(void) {
    char path[128], b[2048];
    size_t n;
    mkdir(STATE_DIR, 0755);
    mkdir(STATE_DIR "/sessions", 0755);
    mkdir(STATE_DIR "/users", 0755);
    mkdir(STATE_DIR "/seats", 0755);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        struct session *se = &sessions[i];
        if (!se->used)
            continue;
        n = 0;
        addf(b, sizeof b, &n, "UID=%u\nUSER=%s\nACTIVE=%d\nIS_DISPLAY=%d\nSTATE=%s\nREMOTE=%d\n", se->uid, se->user, i == active,
             se->on_seat, i == active ? "active" : "online", se->remote);
        addf(b, sizeof b, &n, "TYPE=%s\nORIGINAL_TYPE=%s\nCLASS=%s\nSCOPE=session-%s.scope\nSERVICE=%s\n", se->type, se->type, se->klass,
             se->id, se->service);
        if (*se->desktop)
            addf(b, sizeof b, &n, "DESKTOP=%s\n", se->desktop);
        if (se->on_seat)
            addf(b, sizeof b, &n, "SEAT=seat0\nVTNR=%u\n", se->vtnr);
        if (*se->tty)
            addf(b, sizeof b, &n, "TTY=%s\n", se->tty);
        if (*se->display)
            addf(b, sizeof b, &n, "DISPLAY=%s\n", se->display);
        if (*se->remote_host)
            addf(b, sizeof b, &n, "REMOTE_HOST=%s\n", se->remote_host);
        if (*se->remote_user)
            addf(b, sizeof b, &n, "REMOTE_USER=%s\n", se->remote_user);
        if (*se->controller)
            addf(b, sizeof b, &n, "CONTROLLER=%s\n", se->controller);
        addf(b, sizeof b, &n, "LEADER=%d\nREALTIME=%llu\nMONOTONIC=%llu\n", (int)se->leader, se->timestamp, monotonic_usec());
        snprintf(path, sizeof path, STATE_DIR "/sessions/%s", se->id);
        write_state(path, b);
    }

    /* Users: one file per user with sessions */
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!sessions[i].used)
            continue;
        unsigned uid = sessions[i].uid;
        int first = 1;
        for (int j = 0; j < i; j++)
            if (sessions[j].used && sessions[j].uid == uid)
                first = 0;
        if (!first)
            continue;
        int has_active = active >= 0 && sessions[active].uid == uid;
        int display = has_active ? active : -1;
        char all[256] = "", seated[256] = "";
        for (int j = 0; j < MAX_SESSIONS; j++) {
            if (!sessions[j].used || sessions[j].uid != uid)
                continue;
            if (display < 0 && sessions[j].on_seat)
                display = j;
            snprintf(all + strlen(all), sizeof all - strlen(all), "%s%s", *all ? " " : "", sessions[j].id);
            if (sessions[j].on_seat && !*seated)
                strcpy(seated, "seat0");
        }
        n = 0;
        addf(b, sizeof b, &n, "NAME=%s\nSTATE=%s\nSTOPPING=no\nRUNTIME=/run/user/%u\n", sessions[i].user, has_active ? "active" : "online",
             uid);
        if (display >= 0)
            addf(b, sizeof b, &n, "DISPLAY=%s\n", sessions[display].id);
        addf(b, sizeof b, &n, "REALTIME=%llu\nMONOTONIC=%llu\nSESSIONS=%s\nSEATS=%s\nACTIVE_SESSIONS=%s\nONLINE_SESSIONS=%s\n",
             sessions[i].timestamp, monotonic_usec(), all, seated, has_active ? sessions[active].id : "", all);
        addf(b, sizeof b, &n, "ACTIVE_SEATS=%s\nONLINE_SEATS=%s\n", has_active && sessions[active].on_seat ? "seat0" : "", seated);
        snprintf(path, sizeof path, STATE_DIR "/users/%u", uid);
        write_state(path, b);
    }

    /* seat0 */
    char ids[256] = "", uids[256] = "";
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!sessions[i].used || !sessions[i].on_seat)
            continue;
        snprintf(ids + strlen(ids), sizeof ids - strlen(ids), "%s%s", *ids ? " " : "", sessions[i].id);
        snprintf(uids + strlen(uids), sizeof uids - strlen(uids), "%s%u", *uids ? " " : "", sessions[i].uid);
    }
    n = 0;
    addf(b, sizeof b, &n, "IS_SEAT0=1\nCAN_MULTI_SESSION=1\nCAN_TTY=1\nCAN_GRAPHICAL=1\n");
    if (active >= 0)
        addf(b, sizeof b, &n, "ACTIVE=%s\nACTIVE_UID=%u\n", sessions[active].id, sessions[active].uid);
    addf(b, sizeof b, &n, "SESSIONS=%s\nUIDS=%s\n", ids, uids);
    write_state(STATE_DIR "/seats/seat0", b);
}

/* wave13 GSA begin: the control-group tree, as systemd makes it. The groups are pool
 * directories under /sys/fs/cgroup; their cgroup.* files are the kernel's (a chown of them
 * by root gives the group to a user: delegation). vfs-server refuses symbolic links, other
 * files and renames in that tree, so a path checked here (every part a real directory,
 * lstat) stays what it was; root's own steps never follow a link (O_NOFOLLOW, lchown) and
 * stop at anything that is not a plain directory (review: a user who owns a group must not
 * steer root's mkdir/chown/write elsewhere). */

/* Whether every part of `path` below /sys/fs/cgroup is a real directory (lstat). */
static int cg_plain(const char *path) {
    char p[512];
    struct stat st;
    snprintf(p, sizeof p, "%s", path);
    if (strncmp(p, CG "/", strlen(CG) + 1) != 0)
        return 0;
    for (char *c = p + strlen(CG) + 1;; c++) {
        if (*c == '/' || !*c) {
            char was = *c;
            *c = 0;
            if (lstat(p, &st) < 0 || !S_ISDIR(st.st_mode))
                return 0;
            if (!was)
                return 1;
            *c = was;
        }
    }
}

/* Makes directory `path` and its parents below /sys/fs/cgroup (mode 0755, root's); 0, or
 * -1 when a part is not a plain directory. */
static int cg_mkdirs(const char *path) {
    char p[512];
    struct stat st;
    snprintf(p, sizeof p, "%s", path);
    for (char *c = p + strlen(CG) + 1;; c++) {
        if (*c == '/' || !*c) {
            char was = *c;
            *c = 0;
            if (lstat(p, &st) < 0 && mkdir(p, 0755) < 0 && errno != EEXIST)
                return -1;
            if (lstat(p, &st) < 0 || !S_ISDIR(st.st_mode)) {
                logmsg("%s is not a plain directory: left alone", p);
                return -1;
            }
            if (!was)
                return 0;
            *c = was;
        }
    }
}

/* Makes group `dir` (below a path root made) and gives it and its files to `uid`:`gid`
 * (systemd's Delegate=yes): only a plain directory, never through a link. */
static void cg_delegate(const char *dir, unsigned uid, unsigned gid) {
    static const char *const files[] = {"cgroup.procs", "cgroup.subtree_control", "cgroup.threads"};
    char f[600];
    if (cg_mkdirs(dir) < 0 || !cg_plain(dir))
        return;
    if (lchown(dir, uid, gid) < 0)
        logmsg("chown %s: %s", dir, strerror(errno));
    for (unsigned i = 0; i < sizeof files / sizeof *files; i++) {
        snprintf(f, sizeof f, "%s/%s", dir, files[i]);
        if (lchown(f, uid, gid) < 0)
            logmsg("chown %s: %s", f, strerror(errno));
    }
}

/* The user's slice and its manager's delegated subtree (user@UID.service with app.slice and
 * the session bus's dbus.service, all the user's), made at the user's first session as
 * systemd starts user@UID.service. */
static void cg_user_tree(unsigned uid, unsigned gid) {
    char svc[160], sub[220];
    snprintf(svc, sizeof svc, CG "/user.slice/user-%u.slice/user@%u.service", uid, uid);
    cg_delegate(svc, uid, gid);
    snprintf(sub, sizeof sub, "%s/app.slice", svc);
    cg_delegate(sub, uid, gid);
    snprintf(sub, sizeof sub, "%s/app.slice/dbus.service", svc);
    cg_delegate(sub, uid, gid);
}

/* Writes `pid` to group `dir`'s cgroup.procs as root: only a plain group directory, never
 * through a link. 0 or an errno. */
static int cg_put(const char *dir, pid_t pid) {
    char f[600], text[16];
    if (!cg_plain(dir))
        return ENOTDIR;
    snprintf(f, sizeof f, "%s/cgroup.procs", dir);
    int len = snprintf(text, sizeof text, "%d\n", (int)pid);
    int fd = open(f, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    int ok = fd >= 0 && write(fd, text, len) == len;
    int e = ok ? 0 : errno;
    if (fd >= 0)
        close(fd);
    return e;
}

/* Whether group directory `dir` has a live process in it or below it (cgroup.events). */
static int cg_populated(const char *dir) {
    char f[600], line[64];
    snprintf(f, sizeof f, "%s/cgroup.events", dir);
    int fd = open(f, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    /* wave16 GP: no interface files at all: a directory the kernel's table of groups does not
     * have (left by an earlier boot: the pool keeps directories, the table starts empty), so
     * no process can be in it. It was kept for ever before, and a group of the same name
     * made again in this boot (session-1.scope, user@UID.service: autologin's every boot)
     * then stayed a plain directory: the session bus could not be moved into the user's
     * slice, polkit saw KDE's plasma-shutdown outside any session, and Restart needed an
     * administrator's password that nothing could ask for (the NUC, 2026-12-15) */
    if (fd < 0 && errno == ENOENT)
        return 0;
    FILE *e = fd >= 0 ? fdopen(fd, "r") : NULL;
    if (!e) {
        if (fd >= 0)
            close(fd);
        return 1;
    }
    int pop = 1;
    while (fgets(line, sizeof line, e))
        if (!strncmp(line, "populated ", 10))
            pop = atoi(line + 10) != 0;
    fclose(e);
    return pop;
}

/* The groups a sweep looks at, at most (a user's tree may be large: logind stays
 * responsive; the rest waits for the next sweep). */
#define CG_SWEEP_MAX 512
static int cg_swept, cg_sweep_max = CG_SWEEP_MAX, cg_min_age = 10;

/* Removes the empty groups at and below `dir` (depth first, 16 levels, CG_SWEEP_MAX groups
 * a sweep); `keep_top`: not `dir` itself. A group younger than 10 s stays (the user manager
 * may be about to move a process into a scope it just made). */
static void cg_prune_dir(const char *dir, int keep_top, int depth) {
    if (depth > 16 || cg_swept++ >= cg_sweep_max)
        return;
    struct stat st;
    if (lstat(dir, &st) < 0 || !S_ISDIR(st.st_mode))
        return;
    DIR *d = opendir(dir);
    if (!d)
        return;
    struct dirent *e;
    char sub[600];
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.' || e->d_type != DT_DIR)
            continue;
        snprintf(sub, sizeof sub, "%s/%s", dir, e->d_name);
        cg_prune_dir(sub, 0, depth + 1);
    }
    closedir(d);
    if (!keep_top && time(NULL) - st.st_mtime >= cg_min_age && !cg_populated(dir))
        rmdir(dir);
}

static void cg_prune(const char *dir, int keep_top, int depth) {
    cg_swept = 0;
    cgtrace("prune %s: begin", dir);
    cg_prune_dir(dir, keep_top, depth);
    cgtrace("prune %s: end (%d groups)", dir, cg_swept);
}

/* Sends SIGTERM to every process in group `dir` and below it, except in groups named
 * `skip`. The number signalled. */
/* Sends `sig` to every process in group `dir` and the groups below it, except those of
 * services (`*.service`: the session bus's dbus.service, and since w22-s the user's
 * systemd units, which their manager stops). The number signalled. */
static int cg_kill_tree(const char *dir, int sig, int depth) {
    char f[600];
    int n = 0, pid;
    struct stat st;
    if (depth > 16 || lstat(dir, &st) < 0 || !S_ISDIR(st.st_mode))
        return 0;
    snprintf(f, sizeof f, "%s/cgroup.procs", dir);
    int fd = open(f, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    FILE *p = fd >= 0 ? fdopen(fd, "r") : NULL;
    if (p) {
        while (fscanf(p, "%d", &pid) == 1)
            if (pid > 1 && kill(pid, sig) == 0)
                n++;
        fclose(p);
    } else if (fd >= 0) {
        close(fd);
    }
    DIR *d = opendir(dir);
    if (!d)
        return n;
    struct dirent *e;
    while ((e = readdir(d))) {
        size_t l = strlen(e->d_name);
        if (e->d_name[0] == '.' || e->d_type != DT_DIR || (l > 8 && !strcmp(e->d_name + l - 8, ".service")))
            continue;
        snprintf(f, sizeof f, "%s/%s", dir, e->d_name);
        n += cg_kill_tree(f, sig, depth + 1);
    }
    closedir(d);
    return n;
}

/* w22-s: the user's systemd units still running some seconds after their last session
 * ended (their manager did not stop them: hung, or gone) are killed. */
/* (one entry a user waiting for its sweep; the table grows, nobody's sweep is dropped) */
static struct sweep {
    unsigned uid;
    time_t at; /* 0: free */
} *sweeps;
static int nsweeps;

static void sweep_later(unsigned uid) {
    int free_slot = -1;
    for (int i = 0; i < nsweeps; i++) {
        if (sweeps[i].at && sweeps[i].uid == uid) {
            free_slot = i;
            break;
        }
        if (!sweeps[i].at && free_slot < 0)
            free_slot = i;
    }
    if (free_slot < 0) {
        int n = nsweeps ? nsweeps * 2 : 8;
        struct sweep *g = realloc(sweeps, (size_t)n * sizeof *g);
        if (!g) {
            logmsg("no memory for user %u's unit sweep", uid);
            return;
        }
        memset(g + nsweeps, 0, (size_t)(n - nsweeps) * sizeof *g);
        free_slot = nsweeps;
        sweeps = g;
        nsweeps = n;
    }
    sweeps[free_slot].uid = uid;
    sweeps[free_slot].at = time(NULL) + 15;
}

/* SIGKILLs the processes of group `dir` and of the groups below it. The number killed. */
static int kill_procs_tree(const char *dir, int depth) {
    if (depth > 16)
        return 0;
    char f[1024];
    int n = 0, pid;
    snprintf(f, sizeof f, "%s/cgroup.procs", dir);
    FILE *p = fopen(f, "re");
    while (p && fscanf(p, "%d", &pid) == 1)
        if (pid > 1 && kill(pid, SIGKILL) == 0)
            n++;
    if (p)
        fclose(p);
    DIR *d = opendir(dir);
    if (!d)
        return n;
    struct dirent *e;
    while ((e = readdir(d)))
        if (e->d_type == DT_DIR && e->d_name[0] != '.') {
            snprintf(f, sizeof f, "%s/%s", dir, e->d_name);
            n += kill_procs_tree(f, depth + 1);
        }
    closedir(d);
    return n;
}

/* Kills what is left in the groups of user `uid`'s units (app.slice/NAME.service and the
 * groups below them); not when the user has logged in again meanwhile. */
static void sweep_units(unsigned uid) {
    if (user_has_sessions(uid))
        return;
    char dir[160], f[600];
    snprintf(dir, sizeof dir, CG "/user.slice/user-%u.slice/user@%u.service/app.slice", uid, uid);
    DIR *d = opendir(dir);
    if (!d)
        return;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        size_t l = strlen(e->d_name);
        if (e->d_type != DT_DIR || l <= 8 || strcmp(e->d_name + l - 8, ".service") || !strcmp(e->d_name, "dbus.service"))
            continue;
        snprintf(f, sizeof f, "%s/%s", dir, e->d_name);
        n += kill_procs_tree(f, 0);
    }
    closedir(d);
    if (n)
        logmsg("killed %d process(es) of user %u's units still running after the logout", n, uid);
}

/* Runs the sweeps that are due; milliseconds until the next one (at most `limit`). */
static int run_sweeps(int limit) {
    time_t now = time(NULL);
    for (int i = 0; i < nsweeps; i++)
        if (sweeps[i].at && sweeps[i].at <= now) {
            sweeps[i].at = 0;
            sweep_units(sweeps[i].uid);
        }
    for (int i = 0; i < nsweeps; i++)
        if (sweeps[i].at && (sweeps[i].at - now) * 1000 < limit)
            limit = (int)((sweeps[i].at - now) * 1000);
    return limit < 0 ? 0 : limit;
}

/* Whether `g` is a relative group path of plain names (no empty, "." or ".." parts). */
static int cg_name_ok(const char *g) {
    if (!*g || strlen(g) > 200)
        return 0;
    for (const char *c = g; *c; c++)
        if (!(isalnum((unsigned char)*c) || strchr("_.@:-\\/()", *c)))
            return 0;
    const char *c = g;
    for (;;) {
        const char *end = strchr(c, '/');
        size_t n = end ? (size_t)(end - c) : strlen(c);
        if (n == 0 || (n == 1 && c[0] == '.') || (n == 2 && c[0] == '.' && c[1] == '.'))
            return 0;
        if (!end)
            return 1;
        c = end + 1;
    }
}

/* Real and saved uid of process `pid` (the kernel's rule: a process is a user's when its
 * real or saved uid is the user's, not merely its effective one). */
static int pid_uids(pid_t pid, unsigned *ruid, unsigned *suid) {
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    FILE *f = fopen(path, "re");
    if (!f)
        return -1;
    int ok = -1;
    unsigned eu;
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, "Uid:", 4) && sscanf(line + 4, "%u %u %u", ruid, &eu, suid) == 3)
            ok = 0;
    fclose(f);
    return ok;
}

/* Whether process `pid` is the user's (real or saved uid) and in its slice. */
static int pid_of_user(pid_t pid, unsigned uid) {
    char path[64], line[512], want[64];
    unsigned ru, su;
    if (pid <= 1 || pid_uids(pid, &ru, &su) < 0 || (ru != uid && su != uid))
        return 0;
    snprintf(path, sizeof path, "/proc/%d/cgroup", pid);
    snprintf(want, sizeof want, "0::/user.slice/user-%u.slice/", uid);
    FILE *f = fopen(path, "re");
    if (!f)
        return 0;
    int in = 0;
    while (fgets(line, sizeof line, f))
        in |= !strncmp(line, want, strlen(want));
    fclose(f);
    return in;
}

static DBusMessage *error(DBusMessage *m, const char *name, const char *text);

/* At most this many PIDs a call (the user manager sends one per program it starts). */
#define ATTACH_MAX 16

/* HydraAttachToUserGroup(s group, au pids): hydra-systemd-user (the user's manager on the
 * session bus) asks this, as systemd's user manager asks PID 1, to move processes of the
 * caller's that sit in a group it does not own (its session's scope) into `group` below the
 * caller's user@UID.service. Each must be the caller's (real or saved uid) and in its
 * user-UID.slice, checked again right before the write; the group must be a plain
 * directory the caller owns, reached through plain directories. */
static DBusMessage *attach_to_user_group_(DBusMessage *m);
static DBusMessage *attach_to_user_group(DBusMessage *m) {
    cgtrace("attach: begin");
    DBusMessage *r = attach_to_user_group_(m);
    cgtrace("attach: end");
    return r;
}
static DBusMessage *attach_to_user_group_(DBusMessage *m) {
    pid_t cpid;
    unsigned uid;
    const char *group = NULL;
    dbus_uint32_t *pids = NULL;
    int npids = 0;
    if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &group, DBUS_TYPE_ARRAY, DBUS_TYPE_UINT32, &pids, &npids, DBUS_TYPE_INVALID))
        return error(m, DBUS_ERROR_INVALID_ARGS, "expected (s group, au pids)");
    if (npids < 1 || npids > ATTACH_MAX)
        return error(m, DBUS_ERROR_LIMITS_EXCEEDED, "1 to 16 processes a call");
    if (sender_creds(m, &cpid, &uid) < 0)
        return error(m, DBUS_ERROR_ACCESS_DENIED, "who is calling?");
    if (!cg_name_ok(group))
        return error(m, DBUS_ERROR_INVALID_ARGS, "bad group name");
    char dir[400], file[440];
    snprintf(dir, sizeof dir, CG "/user.slice/user-%u.slice/user@%u.service/%s", uid, uid, group);
    struct stat st;
    if (!cg_plain(dir) || lstat(dir, &st) < 0 || !S_ISDIR(st.st_mode) || st.st_uid != uid)
        return error(m, DBUS_ERROR_ACCESS_DENIED, "not a group of the caller's");
    snprintf(file, sizeof file, "%s/cgroup.procs", dir);
    for (int i = 0; i < npids; i++) {
        pid_t p = (pid_t)pids[i];
        if (!pid_of_user(p, uid))
            return error(m, DBUS_ERROR_ACCESS_DENIED, "not the caller's process");
        int fd = open(file, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        char text[16];
        int len = snprintf(text, sizeof text, "%d\n", (int)p);
        /* (again right before the write: the PID may have been reused since) */
        int ok = fd >= 0 && pid_of_user(p, uid) && write(fd, text, len) == len;
        int e = errno;
        if (fd >= 0)
            close(fd);
        if (!ok)
            return error(m, DBUS_ERROR_FAILED, e ? strerror(e) : "not the caller's process");
    }
    if (verbose)
        logmsg("moved %d process(es) of uid %u into %s", npids, uid, group);
    return dbus_message_new_method_return(m);
}
/* wave13 GSA end */

/* Moves process `pid` into session `s`'s scope; its children are born there. */
static void place_in_scope(int s, pid_t pid) {
    char path[160];
    char text[16];
    /* wave13 GSA: the user's tree and the scope's directory (root's, as systemd's) */
    cgtrace("place_in_scope %s: begin", sessions[s].id);
    cg_user_tree(sessions[s].uid, sessions[s].gid);
    cgtrace("place_in_scope %s: user tree done", sessions[s].id);
    snprintf(path, sizeof path, CG "/user.slice/user-%u.slice/session-%s.scope", sessions[s].uid, sessions[s].id);
    (void)text;
    int e = cg_mkdirs(path) < 0 ? ENOTDIR : cg_put(path, pid);
    if (e)
        logmsg("cannot move %d into session %s's scope: %s", (int)pid, sessions[s].id, strerror(e));
    cgtrace("place_in_scope %s: end", sessions[s].id);
}

/* Whether a D-Bus daemon accepts connections at socket `path`. */
static int bus_alive(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
    int ok = connect(fd, (struct sockaddr *)&a, sizeof a) == 0;
    close(fd);
    return ok;
}

static int remove_entry(const char *p, const struct stat *st, int type, struct FTW *f) {
    (void)st;
    (void)type;
    if (f->level > 0 && remove(p) < 0)
        logmsg("cannot remove %s: %s", p, strerror(errno));
    return 0;
}

/* Starts user `uid`'s session bus at <runtime>/bus, as systemd's user dbus.socket does
 * (pam_systemd then gives sessions DBUS_SESSION_BUS_ADDRESS, so every program of the
 * user, in or outside the desktop, reaches the same bus). */
struct session;
static void attach_access(const struct session *se, pid_t leader);

static void start_user_bus(const struct session *se, unsigned uid, unsigned gid, const char *runtime) {
    char bus[96], addr[128];
    snprintf(bus, sizeof bus, "%s/bus", runtime);
    if (bus_alive(bus))
        return;
    unlink(bus);
    snprintf(addr, sizeof addr, "--address=unix:path=%s", bus);
    struct passwd *pw = getpwuid(uid);
    pid_t c = fork();
    if (c == 0) {
        /* Detached from the login manager: a grandchild runs the daemon */
        if (fork() != 0)
            _exit(0);
        setsid();
        /* In the user's slice, where systemd runs it (user@UID.service): programs the bus
         * starts inherit the group, and polkit gives a process outside any session the
         * user's graphical session only when its group is under user-UID.slice (without
         * it, plasma-shutdown's PowerOff waited forever for a password) */
        /* wave13 GSA: its directory, the user's (the user's manager makes it under systemd),
         * written without following links */
        cg_user_tree(uid, gid);
        char gdir[160];
        snprintf(gdir, sizeof gdir, CG "/user.slice/user-%u.slice/user@%u.service/app.slice/dbus.service", uid, uid);
        if (cg_put(gdir, getpid()))
            logmsg("cannot move the session bus into %s", gdir);
        /* The user's access attributes: apps the bus starts are the user's too */
        if (se)
            attach_access(se, getpid());
        if (pw)
            initgroups(pw->pw_name, gid);
        if (setgid(gid) < 0 || setuid(uid) < 0)
            _exit(1);
        setenv("XDG_RUNTIME_DIR", runtime, 1);
        if (pw) {
            setenv("HOME", pw->pw_dir, 1);
            setenv("USER", pw->pw_name, 1);
            setenv("LOGNAME", pw->pw_name, 1);
        }
        int null = open("/dev/null", O_RDWR);
        if (null >= 0) {
            dup2(null, 0);
            dup2(null, 1);
            dup2(null, 2);
        }
        execlp("dbus-daemon", "dbus-daemon", "--session", addr, "--nofork", "--nopidfile", "--syslog-only", (char *)NULL);
        _exit(127);
    }
    if (c > 0)
        waitpid(c, NULL, 0);
    /* Sessions look for the socket right after CreateSession returns */
    for (int i = 0; i < 100 && !bus_alive(bus); i++)
        usleep(20000);
    logmsg("user %u's session bus %s", uid, bus_alive(bus) ? "is up" : "did not start");
    /* wave13 GSA: the user's manager (hydra-systemd-user) starts now, beside the session's
     * own start, rather than when the desktop first asks for it */
    if (bus_alive(bus) && se && !strcmp(se->klass, "user") && access("/usr/libexec/hydra-systemd-user", X_OK) == 0) {
        pid_t k = fork();
        if (k == 0) {
            if (fork() != 0)
                _exit(0);
            setsid();
            if (pw)
                initgroups(pw->pw_name, gid);
            if (setgid(gid) < 0 || setuid(uid) < 0)
                _exit(1);
            char env[160];
            snprintf(env, sizeof env, "unix:path=%s", bus);
            setenv("DBUS_SESSION_BUS_ADDRESS", env, 1);
            setenv("XDG_RUNTIME_DIR", runtime, 1);
            int null = open("/dev/null", O_RDWR);
            if (null >= 0) {
                dup2(null, 0);
                dup2(null, 1);
                dup2(null, 2);
            }
            execlp("dbus-send", "dbus-send", "--session", "--type=method_call", "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus",
                   "org.freedesktop.DBus.StartServiceByName", "string:org.freedesktop.systemd1", "uint32:0", (char *)NULL);
            _exit(127);
        }
        if (k > 0)
            waitpid(k, NULL, 0);
    }
}

/* Creates /run/user/<uid> for a user's session and its session bus. A user's first session
 * starts from an empty directory, as from the tmpfs systemd mounts there (files of an
 * earlier boot are removed). */
static void make_runtime_dir(const struct session *se, unsigned uid, unsigned gid, char *out, size_t len) {
    snprintf(out, len, "/run/user/%u", uid);
    mkdir("/run/user", 0755);
    mkdir(out, 0700);
    if (chown(out, uid, gid) < 0)
        logmsg("chown %s: %s", out, strerror(errno));
    chmod(out, 0700);
    int others = 0;
    for (int i = 0; i < MAX_SESSIONS; i++)
        others += sessions[i].used && sessions[i].uid == uid;
    char bus[96];
    snprintf(bus, sizeof bus, "%s/bus", out);
    if (others <= 1 && !bus_alive(bus))
        nftw(out, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
    start_user_bus(se, uid, gid, out);
}

/* ---------- access control (Hydra ABAC, see src/compat/linux/abac.rs) ---------- */

#define PR_HYDRA_ACCESS 0x48594401
#define ACCESS_SET_SUBJECT 2
#define ACCESS_EVALUATE 5
#define SUBJECTS_DIR "/etc/hydra/access/subjects/"

/* The attributes of `se`'s user, as the kernel takes them (key=value lines): who it is
 * (name, uid, groups), the session (class, local or remote), then what the administrator
 * set (/etc/hydra/access/subjects/<user>, written by hydra-access). */
static int session_attrs(const struct session *se, char *buf, size_t len) {
    int n = snprintf(buf, len, "name=%s\nuid=%u\nsession.class=%s\nsession.remote=%d\n", se->user, se->uid, se->klass, se->remote ? 1 : 0);
    gid_t groups[64];
    int ng = 64;
    if (getgrouplist(se->user, se->gid, groups, &ng) > 0 && ng > 0) {
        n += snprintf(buf + n, len - n, "groups=");
        for (int i = 0; i < ng && n < (int)len - 64; i++) {
            struct group *g = getgrgid(groups[i]);
            if (g)
                n += snprintf(buf + n, len - n, "%s%s", i ? "," : "", g->gr_name);
        }
        n += snprintf(buf + n, len - n, "\n");
    }
    char path[300];
    snprintf(path, sizeof path, SUBJECTS_DIR "%s", se->user);
    FILE *f = fopen(path, "r");
    if (f) {
        size_t r = fread(buf + n, 1, len - n - 1, f);
        n += (int)r;
        fclose(f);
    }
    buf[n] = 0;
    return n;
}

/* Gives the session leader (and so every process of the session) its user's attributes. */
static void attach_access(const struct session *se, pid_t leader) {
    if (leader <= 1)
        return;
    char buf[8192];
    int n = session_attrs(se, buf, sizeof buf);
    if (prctl(PR_HYDRA_ACCESS, ACCESS_SET_SUBJECT, (unsigned long)leader, (unsigned long)buf, (unsigned long)n) < 0)
        logmsg("session %s: cannot set access attributes: %s", se->id, strerror(errno));
}

/* Whether the access policy lets `se`'s user keep a session now (the "session" action:
 * Family screen time, Enterprise sign-in hours). 1 yes, 0 no. */
static int session_allowed(const struct session *se) {
    char q[9000], out[512];
    int n = session_attrs(se, q, sizeof q - 64);
    n += snprintf(q + n, sizeof q - n, "\n--\naction=session\ncategory=session\n");
    long r = prctl(PR_HYDRA_ACCESS, ACCESS_EVALUATE, (unsigned long)q, (unsigned long)n | (unsigned long)(sizeof out - 1) << 32, (unsigned long)out);
    if (r <= 0)
        return 1; /* no policy */
    out[r] = 0;
    /* enforced=<actions> ...: `x` = may use the computer */
    const char *e = strstr(out, "enforced=");
    const char *sp = e ? strchr(e, ' ') : NULL;
    if (!e || !sp)
        return 1;
    for (const char *c = e + 9; c < sp; c++)
        if (*c == 'x')
            return 1;
    return 0;
}

/* Moves the kernel's access audit records (denials, staged-rule differences) to
 * /var/log/hydra/access.log, where Hydra Access Center reads them. */
#define ACCESS_READ_AUDIT 4
static void drain_access_audit(void) {
    static char buf[65536];
    long n = prctl(PR_HYDRA_ACCESS, ACCESS_READ_AUDIT, 0UL, (unsigned long)buf, (unsigned long)sizeof buf);
    if (n <= 0)
        return;
    mkdir("/var/log/hydra", 0755);
    int fd = open("/var/log/hydra/access.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    if (fd < 0)
        return;
    /* Administrators (sudo group) read it */
    struct group *g = getgrnam("sudo");
    if (g)
        if (fchown(fd, 0, g->gr_gid) < 0) {}
    if (write(fd, buf, (size_t)n) < 0) {}
    close(fd);
}

static int add_session(unsigned uid, pid_t leader, const char *service, const char *type, const char *klass, const char *desktop,
                       const char *seat, unsigned vtnr, const char *tty, const char *display, int remote, const char *remote_user,
                       const char *remote_host) {
    int s = -1;
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (!sessions[i].used) {
            s = i;
            break;
        }
    if (s < 0)
        return -1;
    int first_of_user = !user_has_sessions(uid);
    struct session *se = &sessions[s];
    memset(se, 0, sizeof *se);
    se->used = 1;
    se->fifo = -1;
    snprintf(se->id, sizeof se->id, "%u", next_id++);
    path_encode(ROOT_PATH "/session", se->id, se->path, sizeof se->path);
    se->uid = uid;
    struct passwd *pw = getpwuid(uid);
    se->gid = pw ? pw->pw_gid : uid;
    snprintf(se->user, sizeof se->user, "%s", pw ? pw->pw_name : "unknown");
    se->leader = leader;
    snprintf(se->service, sizeof se->service, "%s", service);
    snprintf(se->type, sizeof se->type, "%s", *type ? type : "unspecified");
    snprintf(se->klass, sizeof se->klass, "%s", *klass ? klass : "user");
    snprintf(se->desktop, sizeof se->desktop, "%s", desktop);
    snprintf(se->tty, sizeof se->tty, "%s", tty);
    snprintf(se->display, sizeof se->display, "%s", display);
    snprintf(se->remote_user, sizeof se->remote_user, "%s", remote_user);
    snprintf(se->remote_host, sizeof se->remote_host, "%s", remote_host);
    se->remote = remote;
    /* wave16 GP: without a seat named, only a session on a virtual terminal or a graphical one
     * is the seat's (as pam_systemd assigns seat0 only for those): `su -l` in a terminal (a
     * pseudo-terminal, no seat) took the seat over and made the desktop's session inactive.
     * A VT number alone is not enough either: `su -l` without any terminal inherits XDG_VTNR
     * (and XDG_SEAT) from its caller, the desktop's, took the seat the same way and the
     * desktop's restart then needed a password. So a seat session is a graphical one or one on
     * a virtual terminal (ttyN), even with seat0 named. Background classes ("background",
     * "background-light") never. Review 1: SDDM's own sessions (PAM services sddm,
     * sddm-greeter, sddm-autologin; greeter or user class) are the seat's even if no session
     * type reached PAM (they get "wayland" here today). */
    int graphical = !strcmp(se->type, "wayland") || !strcmp(se->type, "x11") || !strcmp(se->type, "mir");
    const char *vt_tty = !strncmp(tty, "/dev/", 5) ? tty + 5 : tty;
    int on_vt = !strncmp(vt_tty, "tty", 3) && vt_tty[3] >= '1' && vt_tty[3] <= '9';
    int from_sddm = !strncmp(service, "sddm", 4) && (!strcmp(se->klass, "greeter") || !strcmp(se->klass, "user"));
    se->on_seat = !remote && strncmp(se->klass, "background", 10) != 0 && (!strcmp(seat, "seat0") || !*seat) &&
                  (graphical || on_vt || from_sddm);
    se->vtnr = se->on_seat ? (vtnr ? vtnr : 2) : 0;
    se->timestamp = now_usec();

    const char *id = se->id;
    const char *path = se->path;
    DBusMessage *sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, "SessionNew");
    dbus_message_append_args(sig, DBUS_TYPE_STRING, &id, DBUS_TYPE_OBJECT_PATH, &path, DBUS_TYPE_INVALID);
    emit(sig);
    if (first_of_user) {
        char upath[64];
        const char *up = upath;
        user_path(uid, upath, sizeof upath);
        dbus_uint32_t u = uid;
        sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, "UserNew");
        dbus_message_append_args(sig, DBUS_TYPE_UINT32, &u, DBUS_TYPE_OBJECT_PATH, &up, DBUS_TYPE_INVALID);
        emit(sig);
    }
    logmsg("session %s for %s (uid %u, %s, %s, vt %u, asked seat '%s' vt %u tty '%s'%s)", se->id, se->user, uid, se->klass, se->type, se->vtnr,
           seat, vtnr, tty, se->on_seat ? ", on the seat" : "");
    place_in_scope(s, leader);
    attach_access(se, leader);
    save_state();
    /* A new graphical session takes the display, as a VT switch to it would */
    if (se->on_seat && (!strcmp(se->klass, "user") || !strcmp(se->klass, "greeter")))
        activate(s);
    return s;
}

/* ---------- properties ---------- */

static int append_property(DBusMessageIter *it, const char *iface, int s, const char *name) {
    const char *str;
    dbus_bool_t b;
    dbus_uint32_t u;
    dbus_uint64_t t;
    const char *seat = "seat0";
    if (!strcmp(iface, SESSION_IFACE) && s >= 0) {
        struct session *se = &sessions[s];
        if (!strcmp(name, "Id")) { str = se->id; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "User")) {
            char up[64];
            user_path(se->uid, up, sizeof up);
            u = se->uid;
            struct_xo(it, DBUS_TYPE_UINT32, &u, up, 1);
            return 1;
        }
        if (!strcmp(name, "Name")) { str = se->user; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "Timestamp") || !strcmp(name, "TimestampMonotonic")) { t = se->timestamp; variant_basic(it, DBUS_TYPE_UINT64, &t); return 1; }
        if (!strcmp(name, "VTNr")) { u = se->vtnr; variant_basic(it, DBUS_TYPE_UINT32, &u); return 1; }
        if (!strcmp(name, "Seat")) {
            const char *sid = se->on_seat ? "seat0" : "";
            struct_xo(it, DBUS_TYPE_STRING, &sid, se->on_seat ? SEAT_PATH : "/", 1);
            return 1;
        }
        if (!strcmp(name, "TTY")) { str = se->tty; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "Display")) { str = se->display; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "RemoteHost")) { str = se->remote_host; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "RemoteUser")) { str = se->remote_user; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "Desktop")) { str = se->desktop; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "Service")) { str = se->service; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "Scope")) {
            static char scope[48];
            snprintf(scope, sizeof scope, "session-%s.scope", se->id);
            str = scope;
            variant_basic(it, DBUS_TYPE_STRING, &str);
            return 1;
        }
        if (!strcmp(name, "Type")) { str = se->type; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "Class")) { str = se->klass; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "State")) { str = s == active ? "active" : "online"; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "Active")) { b = s == active; variant_basic(it, DBUS_TYPE_BOOLEAN, &b); return 1; }
        if (!strcmp(name, "Remote")) { b = se->remote; variant_basic(it, DBUS_TYPE_BOOLEAN, &b); return 1; }
        if (!strcmp(name, "IdleHint")) { b = se->idle_hint; variant_basic(it, DBUS_TYPE_BOOLEAN, &b); return 1; }
        if (!strcmp(name, "LockedHint")) { b = se->locked_hint; variant_basic(it, DBUS_TYPE_BOOLEAN, &b); return 1; }
        if (!strcmp(name, "CanIdle") || !strcmp(name, "CanLock")) { b = se->on_seat; variant_basic(it, DBUS_TYPE_BOOLEAN, &b); return 1; }
        if (!strcmp(name, "Leader")) { u = se->leader; variant_basic(it, DBUS_TYPE_UINT32, &u); return 1; }
        if (!strcmp(name, "Audit")) { u = 0; variant_basic(it, DBUS_TYPE_UINT32, &u); return 1; }
        if (!strcmp(name, "IdleSinceHint") || !strcmp(name, "IdleSinceHintMonotonic")) { t = 0; variant_basic(it, DBUS_TYPE_UINT64, &t); return 1; }
    } else if (!strcmp(iface, SEAT_IFACE)) {
        if (!strcmp(name, "Id")) { variant_basic(it, DBUS_TYPE_STRING, &seat); return 1; }
        if (!strcmp(name, "ActiveSession")) {
            const char *sid = active >= 0 ? sessions[active].id : "";
            struct_xo(it, DBUS_TYPE_STRING, &sid, active >= 0 ? sessions[active].path : "/", 1);
            return 1;
        }
        if (!strcmp(name, "CanTTY") || !strcmp(name, "CanGraphical") || !strcmp(name, "CanMultiSession")) { b = TRUE; variant_basic(it, DBUS_TYPE_BOOLEAN, &b); return 1; }
        if (!strcmp(name, "IdleHint")) { b = FALSE; variant_basic(it, DBUS_TYPE_BOOLEAN, &b); return 1; }
        if (!strcmp(name, "IdleSinceHint") || !strcmp(name, "IdleSinceHintMonotonic")) { t = 0; variant_basic(it, DBUS_TYPE_UINT64, &t); return 1; }
        if (!strcmp(name, "Sessions")) {
            DBusMessageIter v, a;
            dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "a(so)", &v);
            dbus_message_iter_open_container(&v, DBUS_TYPE_ARRAY, "(so)", &a);
            for (int i = 0; i < MAX_SESSIONS; i++)
                if (sessions[i].used && sessions[i].on_seat) {
                    const char *sid = sessions[i].id;
                    struct_xo(&a, DBUS_TYPE_STRING, &sid, sessions[i].path, 0);
                }
            dbus_message_iter_close_container(&v, &a);
            dbus_message_iter_close_container(it, &v);
            return 1;
        }
    } else if (!strcmp(iface, MANAGER_IFACE)) {
        if (!strcmp(name, "NAutoVTs")) { u = 6; variant_basic(it, DBUS_TYPE_UINT32, &u); return 1; }
        if (!strcmp(name, "PreparingForSleep")) { /* w26-p */
            b = preparing_sleep ? TRUE : FALSE;
            variant_basic(it, DBUS_TYPE_BOOLEAN, &b);
            return 1;
        }
        if (!strcmp(name, "BlockInhibited") || !strcmp(name, "DelayInhibited")) { /* w26-p */
            static char list[256];
            inhibited_list(!strcmp(name, "BlockInhibited") ? "block" : "delay", list, sizeof list);
            str = list;
            variant_basic(it, DBUS_TYPE_STRING, &str);
            return 1;
        }
        if (!strcmp(name, "IdleHint") || !strcmp(name, "PreparingForShutdown") || !strcmp(name, "Docked") ||
            !strcmp(name, "LidClosed") || !strcmp(name, "KillUserProcesses")) {
            b = FALSE;
            variant_basic(it, DBUS_TYPE_BOOLEAN, &b);
            return 1;
        }
        if (!strcmp(name, "BlockInhibited") || !strcmp(name, "DelayInhibited") || !strcmp(name, "HandleLidSwitch") || !strcmp(name, "HandlePowerKey")) {
            str = !strncmp(name, "Handle", 6) ? "ignore" : "";
            variant_basic(it, DBUS_TYPE_STRING, &str);
            return 1;
        }
        if (!strcmp(name, "InhibitDelayMaxUSec")) { t = 5000000; variant_basic(it, DBUS_TYPE_UINT64, &t); return 1; }
    } else if (!strcmp(iface, USER_IFACE)) {
        /* `s` is the uid here */
        unsigned uid = (unsigned)s;
        int primary = -1, n = 0;
        for (int i = 0; i < MAX_SESSIONS; i++)
            if (sessions[i].used && sessions[i].uid == uid) {
                n++;
                if (primary < 0 || i == active)
                    primary = i;
            }
        if (!strcmp(name, "UID")) { u = uid; variant_basic(it, DBUS_TYPE_UINT32, &u); return 1; }
        if (!strcmp(name, "GID")) { u = primary >= 0 ? sessions[primary].gid : uid; variant_basic(it, DBUS_TYPE_UINT32, &u); return 1; }
        if (!strcmp(name, "Name")) { str = primary >= 0 ? sessions[primary].user : ""; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "State")) { str = n == 0 ? "offline" : (active >= 0 && sessions[active].uid == uid) ? "active" : "online"; variant_basic(it, DBUS_TYPE_STRING, &str); return 1; }
        if (!strcmp(name, "RuntimePath")) {
            static char rp[64];
            snprintf(rp, sizeof rp, "/run/user/%u", uid);
            str = rp;
            variant_basic(it, DBUS_TYPE_STRING, &str);
            return 1;
        }
        if (!strcmp(name, "Linger") || !strcmp(name, "IdleHint")) { b = FALSE; variant_basic(it, DBUS_TYPE_BOOLEAN, &b); return 1; }
        if (!strcmp(name, "Timestamp") || !strcmp(name, "TimestampMonotonic")) { t = primary >= 0 ? sessions[primary].timestamp : 0; variant_basic(it, DBUS_TYPE_UINT64, &t); return 1; }
        if (!strcmp(name, "Display")) {
            const char *sid = primary >= 0 ? sessions[primary].id : "";
            struct_xo(it, DBUS_TYPE_STRING, &sid, primary >= 0 ? sessions[primary].path : "/", 1);
            return 1;
        }
        if (!strcmp(name, "Sessions")) {
            DBusMessageIter v, a;
            dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "a(so)", &v);
            dbus_message_iter_open_container(&v, DBUS_TYPE_ARRAY, "(so)", &a);
            for (int i = 0; i < MAX_SESSIONS; i++)
                if (sessions[i].used && sessions[i].uid == uid) {
                    const char *sid = sessions[i].id;
                    struct_xo(&a, DBUS_TYPE_STRING, &sid, sessions[i].path, 0);
                }
            dbus_message_iter_close_container(&v, &a);
            dbus_message_iter_close_container(it, &v);
            return 1;
        }
    }
    return 0;
}

static const char *const session_props[] = {"Id", "User", "Name", "Timestamp", "TimestampMonotonic", "VTNr", "Seat", "TTY", "Display", "Remote",
    "RemoteHost", "RemoteUser", "Service", "Desktop", "Scope", "Leader", "Audit", "Type", "Class", "Active", "State", "IdleHint",
    "IdleSinceHint", "IdleSinceHintMonotonic", "LockedHint", "CanIdle", "CanLock", NULL};
static const char *const seat_props[] = {"Id", "ActiveSession", "CanTTY", "CanGraphical", "CanMultiSession", "Sessions", "IdleHint",
    "IdleSinceHint", "IdleSinceHintMonotonic", NULL};
static const char *const manager_props[] = {"NAutoVTs", "IdleHint", "PreparingForSleep", "PreparingForShutdown", "Docked", "LidClosed",
    "KillUserProcesses", "BlockInhibited", "DelayInhibited", "HandleLidSwitch", "HandlePowerKey", "InhibitDelayMaxUSec", NULL};
static const char *const user_props[] = {"UID", "GID", "Name", "State", "RuntimePath", "Linger", "IdleHint", "Timestamp",
    "TimestampMonotonic", "Display", "Sessions", NULL};

/* ---------- objects ---------- */

enum object_kind { OBJ_NONE, OBJ_MANAGER, OBJ_SESSION, OBJ_SEAT, OBJ_USER };

/* What `path` names; `*index` is a session index or a uid. */
static enum object_kind object_of_path(DBusMessage *m, const char *path, int *index) {
    *index = -1;
    if (!strcmp(path, ROOT_PATH))
        return OBJ_MANAGER;
    if (!strcmp(path, SEAT_PATH) || !strcmp(path, ROOT_PATH "/seat/auto") || !strcmp(path, ROOT_PATH "/seat/self"))
        return OBJ_SEAT;
    if (!strcmp(path, ROOT_PATH "/session/auto") || !strcmp(path, ROOT_PATH "/session/self")) {
        *index = caller_session(m);
        if (*index < 0 && !strcmp(path, ROOT_PATH "/session/auto"))
            *index = active;
        return *index >= 0 ? OBJ_SESSION : OBJ_NONE;
    }
    int s = session_by_path(path);
    if (s >= 0) {
        *index = s;
        return OBJ_SESSION;
    }
    if (!strcmp(path, ROOT_PATH "/user/self")) {
        pid_t pid;
        unsigned uid;
        if (sender_creds(m, &pid, &uid) < 0)
            return OBJ_NONE;
        *index = (int)uid;
        return OBJ_USER;
    }
    if (!strncmp(path, ROOT_PATH "/user/_", strlen(ROOT_PATH "/user/_"))) {
        unsigned uid = (unsigned)strtoul(path + strlen(ROOT_PATH "/user/_"), NULL, 10);
        if (!user_has_sessions(uid))
            return OBJ_NONE;
        *index = (int)uid;
        return OBJ_USER;
    }
    return OBJ_NONE;
}

static const char *iface_of(enum object_kind k) {
    switch (k) {
    case OBJ_MANAGER: return MANAGER_IFACE;
    case OBJ_SESSION: return SESSION_IFACE;
    case OBJ_SEAT: return SEAT_IFACE;
    case OBJ_USER: return USER_IFACE;
    default: return NULL;
    }
}

static DBusMessage *error(DBusMessage *m, const char *name, const char *text) {
    return dbus_message_new_error(m, name, text);
}

static DBusMessage *reply_path(DBusMessage *m, const char *path) {
    DBusMessage *r = dbus_message_new_method_return(m);
    dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &path, DBUS_TYPE_INVALID);
    return r;
}

static DBusMessage *reply_string(DBusMessage *m, const char *s) {
    DBusMessage *r = dbus_message_new_method_return(m);
    dbus_message_append_args(r, DBUS_TYPE_STRING, &s, DBUS_TYPE_INVALID);
    return r;
}

static const char introspect_xml[] =
    "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\" "
    "\"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n"
    "<node><interface name=\"org.freedesktop.DBus.Introspectable\"><method name=\"Introspect\"><arg name=\"xml\" type=\"s\" direction=\"out\"/></method></interface>"
    "<interface name=\"org.freedesktop.DBus.Properties\"><method name=\"Get\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"v\" direction=\"out\"/></method>"
    "<method name=\"GetAll\"><arg type=\"s\" direction=\"in\"/><arg type=\"a{sv}\" direction=\"out\"/></method></interface></node>\n";

static DBusMessage *handle_properties(DBusMessage *m, enum object_kind kind, int index, const char *member) {
    const char *obj_iface = iface_of(kind);
    const char *iface = NULL, *name = NULL;
    if (!strcmp(member, "Get")) {
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &iface, DBUS_TYPE_STRING, &name, DBUS_TYPE_INVALID))
            return error(m, DBUS_ERROR_INVALID_ARGS, "Get(ss)");
        DBusMessage *r = dbus_message_new_method_return(m);
        DBusMessageIter it;
        dbus_message_iter_init_append(r, &it);
        if ((*iface && strcmp(iface, obj_iface)) || !append_property(&it, obj_iface, index, name)) {
            dbus_message_unref(r);
            return error(m, DBUS_ERROR_UNKNOWN_PROPERTY, name);
        }
        return r;
    }
    if (!strcmp(member, "GetAll")) {
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &iface, DBUS_TYPE_INVALID))
            return error(m, DBUS_ERROR_INVALID_ARGS, "GetAll(s)");
        const char *const *list = kind == OBJ_SESSION ? session_props : kind == OBJ_SEAT ? seat_props : kind == OBJ_USER ? user_props : manager_props;
        DBusMessage *r = dbus_message_new_method_return(m);
        DBusMessageIter it, dict, entry;
        dbus_message_iter_init_append(r, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &dict);
        if (!*iface || !strcmp(iface, obj_iface)) {
            for (int i = 0; list[i]; i++) {
                dict_entry_start(&dict, &entry, list[i]);
                append_property(&entry, obj_iface, index, list[i]);
                dbus_message_iter_close_container(&dict, &entry);
            }
        }
        dbus_message_iter_close_container(&it, &dict);
        return r;
    }
    if (!strcmp(member, "Set"))
        return error(m, DBUS_ERROR_PROPERTY_READ_ONLY, "read-only");
    return error(m, DBUS_ERROR_UNKNOWN_METHOD, member);
}

/* ---------- manager ---------- */

static int session_arg(DBusMessage *m, const char *id) {
    if (!id || !*id || !strcmp(id, "self") || !strcmp(id, "auto")) {
        int s = caller_session(m);
        return (s < 0 && id && !strcmp(id, "auto")) ? active : s;
    }
    return session_by_id(id);
}

static DBusMessage *session_list(DBusMessage *m) {
    DBusMessage *r = dbus_message_new_method_return(m);
    DBusMessageIter it, a, s;
    dbus_message_iter_init_append(r, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "(susso)", &a);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!sessions[i].used)
            continue;
        const char *id = sessions[i].id, *name = sessions[i].user, *seat = sessions[i].on_seat ? "seat0" : "", *path = sessions[i].path;
        dbus_uint32_t uid = sessions[i].uid;
        dbus_message_iter_open_container(&a, DBUS_TYPE_STRUCT, NULL, &s);
        dbus_message_iter_append_basic(&s, DBUS_TYPE_STRING, &id);
        dbus_message_iter_append_basic(&s, DBUS_TYPE_UINT32, &uid);
        dbus_message_iter_append_basic(&s, DBUS_TYPE_STRING, &name);
        dbus_message_iter_append_basic(&s, DBUS_TYPE_STRING, &seat);
        dbus_message_iter_append_basic(&s, DBUS_TYPE_OBJECT_PATH, &path);
        dbus_message_iter_close_container(&a, &s);
    }
    dbus_message_iter_close_container(&it, &a);
    return r;
}

static DBusMessage *user_list(DBusMessage *m) {
    DBusMessage *r = dbus_message_new_method_return(m);
    DBusMessageIter it, a, s;
    dbus_message_iter_init_append(r, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "(uso)", &a);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!sessions[i].used)
            continue;
        int seen = 0;
        for (int j = 0; j < i; j++)
            if (sessions[j].used && sessions[j].uid == sessions[i].uid)
                seen = 1;
        if (seen)
            continue;
        char up[64];
        user_path(sessions[i].uid, up, sizeof up);
        const char *name = sessions[i].user, *path = up;
        dbus_uint32_t uid = sessions[i].uid;
        dbus_message_iter_open_container(&a, DBUS_TYPE_STRUCT, NULL, &s);
        dbus_message_iter_append_basic(&s, DBUS_TYPE_UINT32, &uid);
        dbus_message_iter_append_basic(&s, DBUS_TYPE_STRING, &name);
        dbus_message_iter_append_basic(&s, DBUS_TYPE_OBJECT_PATH, &path);
        dbus_message_iter_close_container(&a, &s);
    }
    dbus_message_iter_close_container(&it, &a);
    return r;
}

/* CreateSession(uid, pid, service, type, class, desktop, seat, vtnr, tty, display, remote,
 * remote_user, remote_host, properties) -> (id, path, runtime_path, fifo, uid, seat, vtnr,
 * existing): what pam_systemd calls when a user (or a greeter) logs in. */
static DBusMessage *create_session(DBusMessage *m) {
    dbus_uint32_t uid, pid, vtnr;
    const char *service, *type, *klass, *desktop, *seat, *tty, *display, *ruser, *rhost;
    dbus_bool_t remote;
    DBusMessageIter it;
    dbus_message_iter_init(m, &it);
#define NEXT(t, v) do { if (dbus_message_iter_get_arg_type(&it) != (t)) return error(m, DBUS_ERROR_INVALID_ARGS, "CreateSession(uusssssussbssa(sv))"); dbus_message_iter_get_basic(&it, (v)); dbus_message_iter_next(&it); } while (0)
    NEXT(DBUS_TYPE_UINT32, &uid);
    NEXT(DBUS_TYPE_UINT32, &pid);
    NEXT(DBUS_TYPE_STRING, &service);
    NEXT(DBUS_TYPE_STRING, &type);
    NEXT(DBUS_TYPE_STRING, &klass);
    NEXT(DBUS_TYPE_STRING, &desktop);
    NEXT(DBUS_TYPE_STRING, &seat);
    NEXT(DBUS_TYPE_UINT32, &vtnr);
    NEXT(DBUS_TYPE_STRING, &tty);
    NEXT(DBUS_TYPE_STRING, &display);
    NEXT(DBUS_TYPE_BOOLEAN, &remote);
    NEXT(DBUS_TYPE_STRING, &ruser);
    NEXT(DBUS_TYPE_STRING, &rhost);
#undef NEXT
    pid_t caller_pid;
    unsigned caller_uid;
    if (sender_creds(m, &caller_pid, &caller_uid) < 0 || caller_uid != 0)
        return error(m, DBUS_ERROR_ACCESS_DENIED, "only root creates sessions");
    if (pid == 0)
        pid = caller_pid;
    int s = add_session(uid, pid, service, type, klass, desktop, seat, vtnr, tty, display, remote, ruser, rhost);
    if (s < 0)
        return error(m, DBUS_ERROR_LIMITS_EXCEEDED, "too many sessions");
    struct session *se = &sessions[s];
    char runtime[64];
    make_runtime_dir(se, se->uid, se->gid, runtime, sizeof runtime);
    int p[2];
    if (pipe2(p, O_CLOEXEC) < 0) {
        remove_session(s);
        return error(m, DBUS_ERROR_FAILED, strerror(errno));
    }
    se->fifo = p[0];
    DBusMessage *r = dbus_message_new_method_return(m);
    const char *id = se->id, *path = se->path, *rp = runtime, *sid = se->on_seat ? "seat0" : "";
    dbus_uint32_t ruid = se->uid, rvt = se->vtnr;
    dbus_bool_t existing = FALSE;
    dbus_message_append_args(r, DBUS_TYPE_STRING, &id, DBUS_TYPE_OBJECT_PATH, &path, DBUS_TYPE_STRING, &rp, DBUS_TYPE_UNIX_FD, &p[1],
                             DBUS_TYPE_UINT32, &ruid, DBUS_TYPE_STRING, &sid, DBUS_TYPE_UINT32, &rvt, DBUS_TYPE_BOOLEAN, &existing, DBUS_TYPE_INVALID);
    close(p[1]);
    return r;
}

/* ---------- power ---------- */

/* Who may power off, restart or halt is polkit's decision (the actions logind declares,
 * org.freedesktop.login1.power-off and so on, with "-multiple-sessions" variants when
 * other users are logged in). Carrying it out is the kernel's: reboot(2), after every
 * process has been asked to end. */

#define POLKIT_NAME "org.freedesktop.PolicyKit1"

/* wave16 GP: whether session `se` of another user makes a power action a
 * "-multiple-sessions" one: a login session of class user* whose leader still runs. */
static int other_counts(const struct session *se) {
    if (strncmp(se->klass, "user", 4) != 0)
        return 0;
    if (se->leader > 1 && kill(se->leader, 0) < 0 && errno == ESRCH)
        return 0;
    return 1;
}

/* polkit action for `what` ("power-off", "reboot", "halt") requested by the sender of `m`. */
static void power_action(DBusMessage *m, const char *what, char *out, size_t len) {
    pid_t pid = 0;
    unsigned uid = 0;
    int others = 0;
    int creds_rc = sender_creds(m, &pid, &uid);
    if (creds_rc == 0) {
        for (int i = 0; i < MAX_SESSIONS; i++) {
            /* wave16 GP: as systemd-logind (have_multiple_sessions): only other users' login
             * sessions count ("user", "user-early", ...), not the greeter's nor "background"
             * ones (su, cron), and not one whose leader is gone */
            if (sessions[i].used && sessions[i].uid != uid && other_counts(&sessions[i])) {
                others = 1;
                logmsg("power_action: other active session [%d] id=%s uid=%u klass=%s (caller uid=%u)",
                       i, sessions[i].id, sessions[i].uid, sessions[i].klass, uid);
            }
        }
    } else {
        logmsg("power_action: sender_creds failed for sender %s", dbus_message_get_sender(m));
    }
    snprintf(out, len, "org.freedesktop.login1.%s%s", what, others ? "-multiple-sessions" : "");
}

/* A CheckAuthorization call to polkit for the sender of `m` and `action`. */
static DBusMessage *polkit_check(DBusMessage *m, const char *action, int interactive) {
    DBusMessage *q = dbus_message_new_method_call(POLKIT_NAME, "/org/freedesktop/PolicyKit1/Authority",
                                                  "org.freedesktop.PolicyKit1.Authority", "CheckAuthorization");
    DBusMessageIter it, st, dict, entry, var, details;
    const char *kind = "system-bus-name", *key = "name", *sender = dbus_message_get_sender(m), *cancel = "";
    dbus_uint32_t flags = interactive ? 1 : 0; /* AllowUserInteraction */
    dbus_message_iter_init_append(q, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_STRUCT, NULL, &st);
    dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &kind);
    dbus_message_iter_open_container(&st, DBUS_TYPE_ARRAY, "{sv}", &dict);
    dbus_message_iter_open_container(&dict, DBUS_TYPE_DICT_ENTRY, NULL, &entry);
    dbus_message_iter_append_basic(&entry, DBUS_TYPE_STRING, &key);
    dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "s", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &sender);
    dbus_message_iter_close_container(&entry, &var);
    dbus_message_iter_close_container(&dict, &entry);
    dbus_message_iter_close_container(&st, &dict);
    dbus_message_iter_close_container(&it, &st);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &action);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{ss}", &details);
    dbus_message_iter_close_container(&it, &details);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_UINT32, &flags);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &cancel);
    return q;
}

/* polkit's answer: 1 authorized, 0 not; *challenge: authorization possible with a password. */
static int polkit_result(DBusMessage *r, int *challenge) {
    DBusMessageIter it, st;
    dbus_bool_t authorized = FALSE, chal = FALSE;
    *challenge = 0;
    if (!r || dbus_message_get_type(r) != DBUS_MESSAGE_TYPE_METHOD_RETURN || !dbus_message_iter_init(r, &it) ||
        dbus_message_iter_get_arg_type(&it) != DBUS_TYPE_STRUCT)
        return 0;
    dbus_message_iter_recurse(&it, &st);
    if (dbus_message_iter_get_arg_type(&st) == DBUS_TYPE_BOOLEAN)
        dbus_message_iter_get_basic(&st, &authorized);
    if (dbus_message_iter_next(&st) && dbus_message_iter_get_arg_type(&st) == DBUS_TYPE_BOOLEAN)
        dbus_message_iter_get_basic(&st, &chal);
    *challenge = chal;
    return authorized;
}

/* CanPowerOff and friends: "yes", "challenge" (with a password) or "no". */
static DBusMessage *can_power(DBusMessage *m, const char *what) {
    char action[96];
    power_action(m, what, action, sizeof action);
    logmsg("can_power: what='%s' action='%s' sender='%s'", what, action, dbus_message_get_sender(m));
    /* wave 11, Group G: polkit may be slow to answer at the start of a session (the NUC
     * on one CPU: NoReply after 5 s, and the desktop then hid Restart): one more try with
     * a longer wait, and without an answer "challenge" (the action stays offered; the
     * PowerOff call itself is checked again) instead of "no". */
    DBusMessage *r = NULL;
    DBusError err;
    int failed = 0;
    for (int attempt = 0; attempt < 2 && !r; attempt++) {
        DBusMessage *q = polkit_check(m, action, 0);
        dbus_error_init(&err);
        r = dbus_connection_send_with_reply_and_block(bus, q, attempt ? 15000 : 5000, &err);
        dbus_message_unref(q);
        if (!r) {
            logmsg("can_power: polkit error (try %d): %s: %s", attempt + 1, err.name ? err.name : "?", err.message ? err.message : "?");
            dbus_error_free(&err);
            failed = 1;
        }
    }
    int challenge = 0;
    int ok = 0;
    if (!r) {
        challenge = failed;
    } else {
        ok = polkit_result(r, &challenge);
        logmsg("can_power: polkit reply ok=%d challenge=%d", ok, challenge);
        dbus_message_unref(r);
    }
    const char *ans = ok ? "yes" : challenge ? "challenge" : "no";
    logmsg("can_power: returning '%s'", ans);
    return reply_string(m, ans);
}

/* Ends every process, commits the file systems and powers off / restarts / halts. */
static void shut_down(int how) {
    logmsg("%s", how == RB_AUTOBOOT ? "restarting" : "powering off");
    dbus_bool_t start = TRUE;
    DBusMessage *sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, "PrepareForShutdown");
    dbus_message_append_args(sig, DBUS_TYPE_BOOLEAN, &start, DBUS_TYPE_INVALID);
    emit(sig);
    dbus_connection_flush(bus);
    /* wave15 GQ: Hydra shows its shutdown screen (the logo) now, before the desktop ends
     * (Hydra's own reboot(2) command; elsewhere EINVAL, ignored) */
    syscall(SYS_reboot, 0xfee1deadu, 672274793, how == RB_AUTOBOOT ? 0x48594401u : 0x48594400u, NULL);
    sleep(1);
    kill(-1, SIGTERM);
    sleep(3);
    kill(-1, SIGKILL);
    /* sync() may never return when the system's disk is gone (the live stick pulled: wave 7,
     * Group B): it runs in a child, waited for at most 10 s; Hydra's reboot(2) commits the
     * pool itself (with its own time limit) */
    pid_t c = fork();
    if (c == 0) {
        sync();
        _exit(0);
    }
    if (c < 0)
        logmsg("shut_down: fork for sync failed (%s): the kernel commits the pool itself", strerror(errno));
    for (int i = 0; c > 0 && i < 100 && waitpid(c, NULL, WNOHANG) == 0; i++)
        usleep(100000);
    reboot(how);
    logmsg("reboot: %s", strerror(errno));
}

/* w26-p begin: the sleep */
#define HOW_SUSPEND 0x53555350 /* not a reboot(2) command: power()'s "suspend" */
#define HYDRA_SUSPEND 0x48595300u /* Hydra's reboot(2) command: suspend to RAM (arg: test words) */

/* Whether the kernel can suspend to RAM (Hydra's reboot(2) suspend with the word "probe"). */
static int kernel_can_sleep(void) {
    return syscall(SYS_reboot, 0xfee1deadu, 672274793, HYDRA_SUSPEND, "probe") == 0;
}

static void prepare_for_sleep(dbus_bool_t start) {
    DBusMessage *sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, "PrepareForSleep");
    dbus_message_append_args(sig, DBUS_TYPE_BOOLEAN, &start, DBUS_TYPE_INVALID);
    emit(sig);
    dbus_connection_flush(bus);
}

/* Authorized: PrepareForSleep(true) (the desktop locks its screen, holding a delay lock
 * meanwhile); the main loop enters the sleep when no delay lock on "sleep" is left, at most
 * InhibitDelayMaxUSec (5 s) later. */
static void start_sleep(void) {
    if (preparing_sleep)
        return;
    logmsg("sleep: PrepareForSleep(true)");
    preparing_sleep = 1;
    sleep_deadline = now_ms() + 5000;
    prepare_for_sleep(TRUE);
}

/* The test words for the kernel: /run/hydra/sleep-words when root's and not writable by
 * others (tests: "fail=ahci_driver", "nos3"). w27-a review 1: used once (deleted after
 * the read): words left behind by a test that was stopped must not reach the next
 * ordinary sleep. */
static void sleep_words(char *out, size_t len) {
    out[0] = 0;
    struct stat st;
    int fd = open("/run/hydra/sleep-words", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 022)) {
        ssize_t n = read(fd, out, len - 1);
        out[n > 0 ? n : 0] = 0;
        for (char *c = out; *c; c++)
            if (*c == '\n' || *c == '\r')
                *c = ' ';
    }
    close(fd);
    unlink("/run/hydra/sleep-words");
}

/* The sleep itself: the files committed, then the kernel's suspend (returns after the
 * wake), then PrepareForSleep(false). */
static void enter_sleep(void) {
    preparing_sleep = 0;
    char left[256];
    inhibited_list("delay", left, sizeof left);
    if (has_word(left, "sleep"))
        logmsg("sleep: delay locks still held after 5 s: entering the sleep anyway");
    /* Review 1: the active session's screen locker's delay lock not released: the screen
     * may not be locked; the kernel keeps it black after the wake until the session draws
     * again, 5 s at most ("unlocked"). Review 2: the locker's own lock only */
    int unlocked = active >= 0 && locker_lock_held(sessions[active].uid);
    pid_t c = fork();
    if (c == 0) {
        sync();
        _exit(0);
    }
    for (int i = 0; c > 0 && i < 50 && waitpid(c, NULL, WNOHANG) == 0; i++)
        usleep(100000);
    char words[160];
    sleep_words(words, sizeof words - 10);
    if (unlocked) {
        logmsg("sleep: the screen locker's delay lock is still held: the screen may not be locked");
        snprintf(words + strlen(words), sizeof words - strlen(words), "%sunlocked", words[0] ? " " : "");
    }
    long long t0 = now_ms();
    logmsg("sleep: suspending to RAM%s%s", words[0] ? ", test words: " : "", words);
    long rc = syscall(SYS_reboot, 0xfee1deadu, 672274793, HYDRA_SUSPEND, words);
    int e = errno;
    logmsg("sleep: %s after %lld ms", rc == 0 ? "back" : strerror(e), now_ms() - t0);
    /* Review 1: Suspend calls queued during the sleep (or arriving just after it) do not
     * put the machine straight back to sleep. Review 2: only after a sleep (a refused or
     * failed one leaves a new request free) */
    if (rc == 0)
        sleep_quiet_until = now_ms() + 2000;
    prepare_for_sleep(FALSE);
}

/* Review 1: whether a sleep is in progress or has just ended (2 s). */
static int sleep_busy(void) {
    return preparing_sleep || now_ms() < sleep_quiet_until;
}

/* The main loop's look: the sleep is entered once the delay locks are gone or waited for. */
static int sleep_check(void) {
    if (!preparing_sleep)
        return 30000;
    long long left = sleep_deadline - now_ms();
    if (!inhibited("sleep", "delay", -1) || left <= 0) {
        enter_sleep();
        return 30000;
    }
    return (int)left;
}

/* Inhibit(what, who, why, mode): the lock is held until the caller closes the descriptor. */
static DBusMessage *inhibit(DBusMessage *m) {
    const char *what = NULL, *who = NULL, *why = NULL, *mode = NULL;
    if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &what, DBUS_TYPE_STRING, &who, DBUS_TYPE_STRING, &why, DBUS_TYPE_STRING, &mode,
                               DBUS_TYPE_INVALID))
        return error(m, DBUS_ERROR_INVALID_ARGS, "Inhibit takes (what, who, why, mode)");
    int delay = !strcmp(mode, "delay");
    if (!delay && strcmp(mode, "block") && strcmp(mode, "block-weak"))
        return error(m, DBUS_ERROR_INVALID_ARGS, "Invalid mode specification");
    static const char *const kinds[] = {"shutdown", "sleep", "idle", "handle-power-key", "handle-suspend-key", "handle-hibernate-key",
                                        "handle-lid-switch", "handle-reboot-key", NULL};
    if (!*what || strlen(what) >= sizeof inhibitors[0].what)
        return error(m, DBUS_ERROR_INVALID_ARGS, "Invalid what specification");
    for (const char *c = what; *c;) {
        const char *end = strchr(c, ':');
        size_t len = end ? (size_t)(end - c) : strlen(c);
        int known = 0;
        for (int k = 0; kinds[k]; k++)
            if (strlen(kinds[k]) == len && !strncmp(c, kinds[k], len))
                known = 1 + (k < 2); /* 2: shutdown or sleep */
        if (!known || (delay && known != 2))
            return error(m, DBUS_ERROR_INVALID_ARGS, delay ? "Delay inhibitors only supported for shutdown and sleep" : "Invalid what specification");
        if (!end)
            break;
        c = end + 1;
    }
    pid_t pid = 0;
    unsigned uid = (unsigned)-1;
    if (sender_creds(m, &pid, &uid) < 0)
        return error(m, DBUS_ERROR_FAILED, "Cannot identify the caller");
    const char *why_not = inhibit_refused(uid, active >= 0 ? (long)sessions[active].uid : -1);
    if (why_not) {
        logmsg("inhibitor refused: %s (%s) by %s, uid %u: %s", what, mode, who, uid, why_not);
        return error(m, DBUS_ERROR_LIMITS_EXCEEDED, why_not);
    }
    int slot = -1;
    for (int i = 0; i < MAX_INHIBITORS && slot < 0; i++)
        if (!inhibitors[i].used)
            slot = i;
    int p[2];
    if (pipe2(p, O_CLOEXEC | O_NONBLOCK) < 0)
        return error(m, DBUS_ERROR_FAILED, strerror(errno));
    struct inhibitor *in = &inhibitors[slot];
    in->used = 1;
    in->fd = p[0];
    snprintf(in->what, sizeof in->what, "%s", what);
    snprintf(in->who, sizeof in->who, "%s", who);
    snprintf(in->why, sizeof in->why, "%s", why);
    snprintf(in->mode, sizeof in->mode, "%s", mode);
    in->uid = uid;
    in->pid = pid;
    logmsg("inhibitor taken: %s (%s) by %s, uid %u pid %d: %s", what, mode, who, uid, (int)pid, why);
    DBusMessage *r = dbus_message_new_method_return(m);
    dbus_message_append_args(r, DBUS_TYPE_UNIX_FD, &p[1], DBUS_TYPE_INVALID);
    close(p[1]);
    return r;
}

static DBusMessage *list_inhibitors(DBusMessage *m) {
    DBusMessage *r = dbus_message_new_method_return(m);
    DBusMessageIter it, a, st;
    dbus_message_iter_init_append(r, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "(ssssuu)", &a);
    for (int i = 0; i < MAX_INHIBITORS; i++) {
        if (!inhibitors[i].used)
            continue;
        const char *w = inhibitors[i].what, *o = inhibitors[i].who, *y = inhibitors[i].why, *d = inhibitors[i].mode;
        dbus_uint32_t u = inhibitors[i].uid, p = (dbus_uint32_t)inhibitors[i].pid;
        dbus_message_iter_open_container(&a, DBUS_TYPE_STRUCT, NULL, &st);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &w);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &o);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &y);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &d);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_UINT32, &u);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_UINT32, &p);
        dbus_message_iter_close_container(&a, &st);
    }
    dbus_message_iter_close_container(&it, &a);
    return r;
}
/* w26-p end */

struct power_request {
    DBusMessage *call;
    int how;
    int creds_ok;  /* uid and pid are the caller's */
    unsigned uid;
    pid_t pid;
    int others;    /* other users have sessions (the "-multiple-sessions" action) */
};

/* The session process `pid` runs in, by its cgroup or its ancestors only (not the
 * "same user as the active session" guess of session_of_pid), -1 if none. */
static int strict_session_of_pid(pid_t pid) {
    int s = session_of_cgroup(pid);
    if (s >= 0)
        return s;
    pid_t p = pid, parent;
    unsigned u;
    for (int depth = 0; p > 1 && depth < 64; depth++) {
        for (int i = 0; i < MAX_SESSIONS; i++)
            if (sessions[i].used && sessions[i].leader == p)
                return i;
        if (proc_status(p, &parent, &u) < 0)
            break;
        p = parent;
    }
    return -1;
}

/* Whether a power request polkit could not answer may go ahead anyway: what polkit's
 * default policy grants without asking: root, or a process of the active local session
 * on seat0 when no other user has a session (login1's power actions: allow_active=yes;
 * with other sessions it asks for an administrator, so then no). */
static int allowed_without_polkit(const struct power_request *pr) {
    if (!pr->creds_ok)
        return 0;
    if (pr->uid == 0)
        return 1;
    return !pr->others && active >= 0 && sessions[active].used && sessions[active].uid == pr->uid && sessions[active].on_seat &&
           !sessions[active].remote && strict_session_of_pid(pr->pid) == active;
}

/* libdbus's timeouts (a pending call's reply timeout): this program polls the bus itself,
 * so it must run them, or a call that is never answered waits for ever (wave 6, G25: the
 * 120 s polkit timeout of Reboot never fired). */
#define MAX_TIMEOUTS 32
static struct {
    DBusTimeout *t;
    long long due;
} timeouts[MAX_TIMEOUTS];

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static dbus_bool_t add_timeout(DBusTimeout *t, void *data) {
    (void)data;
    for (int i = 0; i < MAX_TIMEOUTS; i++)
        if (!timeouts[i].t) {
            timeouts[i].t = t;
            timeouts[i].due = now_ms() + dbus_timeout_get_interval(t);
            return TRUE;
        }
    logmsg("too many D-Bus timeouts");
    return FALSE;
}

static void remove_timeout(DBusTimeout *t, void *data) {
    (void)data;
    for (int i = 0; i < MAX_TIMEOUTS; i++)
        if (timeouts[i].t == t)
            timeouts[i].t = NULL;
}

static void toggle_timeout(DBusTimeout *t, void *data) {
    (void)data;
    for (int i = 0; i < MAX_TIMEOUTS; i++)
        if (timeouts[i].t == t)
            timeouts[i].due = now_ms() + dbus_timeout_get_interval(t);
}

/* Milliseconds until the next enabled timeout, at most `limit`. */
static int next_timeout(int limit) {
    long long now = now_ms();
    for (int i = 0; i < MAX_TIMEOUTS; i++)
        if (timeouts[i].t && dbus_timeout_get_enabled(timeouts[i].t)) {
            long long left = timeouts[i].due - now;
            if (left < limit)
                limit = left < 0 ? 0 : (int)left;
        }
    return limit;
}

/* Runs the timeouts that are due (a pending call then gets its "no reply" error). */
static void run_timeouts(void) {
    long long now = now_ms();
    for (int i = 0; i < MAX_TIMEOUTS; i++) {
        DBusTimeout *t = timeouts[i].t;
        if (t && dbus_timeout_get_enabled(t) && timeouts[i].due <= now) {
            timeouts[i].due = now + dbus_timeout_get_interval(t);
            dbus_timeout_handle(t);
        }
    }
}

/* wave16 GP: a power request from KDE's logout (plasma-shutdown) that polkit refused or did
 * not answer. Plasma asks only after its desktop has ended, so no password dialog can come any
 * more, and plasma-shutdown then waits for ever: the screen stays on the text console (the
 * NUC, 2026-12-15). The caller's desktop session ends instead, and the display manager shows
 * the login screen again. Other callers just get the error. */
static void after_refusal(const struct power_request *pr) {
    if (!pr->creds_ok || pr->pid <= 1)
        return;
    char p[64], comm[32] = "";
    snprintf(p, sizeof p, "/proc/%d/comm", (int)pr->pid);
    FILE *f = fopen(p, "re");
    if (!f)
        return;
    if (!fgets(comm, sizeof comm, f))
        comm[0] = 0;
    fclose(f);
    comm[strcspn(comm, "\n")] = 0;
    if (strcmp(comm, "plasma-shutdown") != 0)
        return;
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (sessions[i].used && sessions[i].uid == pr->uid && sessions[i].on_seat && !strcmp(sessions[i].klass, "user") &&
            sessions[i].leader > 1) {
            logmsg("power: refused after the desktop ended: ending session %s (leader %d), the login screen comes back",
                   sessions[i].id, (int)sessions[i].leader);
            kill(sessions[i].leader, SIGTERM);
        }
    kill(pr->pid, SIGTERM);
}

/* polkit has decided on a PowerOff/Reboot/Halt request. */
static void power_decided(DBusPendingCall *pc, void *data) {
    struct power_request *pr = data;
    DBusMessage *r = dbus_pending_call_steal_reply(pc);
    int challenge;
    int ok = polkit_result(r, &challenge);
    /* No reply at all (polkit stuck, e.g. its files unreadable): say so instead of "denied" */
    int no_answer = !r || dbus_message_is_error(r, DBUS_ERROR_NO_REPLY) || dbus_message_is_error(r, DBUS_ERROR_TIMEOUT) ||
                    dbus_message_is_error(r, DBUS_ERROR_TIMED_OUT) || dbus_message_is_error(r, DBUS_ERROR_SERVICE_UNKNOWN) ||
                    dbus_message_is_error(r, DBUS_ERROR_NAME_HAS_NO_OWNER) || dbus_message_is_error(r, DBUS_ERROR_SPAWN_EXEC_FAILED) ||
                    dbus_message_is_error(r, DBUS_ERROR_SPAWN_CHILD_EXITED) || dbus_message_is_error(r, DBUS_ERROR_SPAWN_CHILD_SIGNALED) ||
                    dbus_message_is_error(r, DBUS_ERROR_SPAWN_FAILED);
    if (no_answer)
        logmsg("power: polkit did not answer");
    /* polkit cannot decide (wave 7, Group B: the live stick pulled, its files unreadable):
     * the caller owning the active local session gets what polkit's default policy gives
     * it there, or the system could never be restarted */
    if (no_answer && !ok && allowed_without_polkit(pr)) {
        logmsg("power: allowed for uid %u (pid %d) without polkit, as its default policy would", pr->uid, (int)pr->pid);
        ok = 1;
    }
    if (r)
        dbus_message_unref(r);
    /* wave16 GP: the decision in the log (a silent refusal left KDE's Restart hanging) */
    logmsg("power: %s for uid %u (pid %d)%s", ok ? "authorized" : no_answer ? "no answer from polkit" : "refused by polkit", pr->uid,
           (int)pr->pid, !ok && challenge ? " (it needs a password, and nothing can ask for one now)" : "");
    /* w26-p review 1: a sleep that began (or ended) while polkit decided: no second one */
    if (ok && pr->how == HOW_SUSPEND && sleep_busy()) {
        logmsg("sleep: a second Suspend while a sleep is in progress or just ended: refused");
        DBusMessage *busy = error(pr->call, "org.freedesktop.login1.OperationInProgress", "The system is already going to sleep, or has just woken");
        dbus_connection_send(bus, busy, NULL);
        dbus_message_unref(busy);
        dbus_message_unref(pr->call);
        free(pr);
        return;
    }
    DBusMessage *reply = ok         ? dbus_message_new_method_return(pr->call)
                         : no_answer ? error(pr->call, DBUS_ERROR_FAILED, "polkit did not answer")
                                     : error(pr->call, DBUS_ERROR_ACCESS_DENIED, pr->how == HOW_SUSPEND ? "Not authorized to suspend the system" : "Not authorized to shut down the system");
    dbus_connection_send(bus, reply, NULL);
    dbus_message_unref(reply);
    dbus_message_unref(pr->call);
    int how = pr->how;
    if (!ok)
        after_refusal(pr);
    free(pr);
    if (ok && how == HOW_SUSPEND)
        start_sleep(); /* w26-p */
    else if (ok)
        shut_down(how);
}

/* PowerOff(b interactive), Reboot(b), Halt(b) and their *WithFlags(t) forms: asks polkit
 * without blocking (the answer may wait for a password dialog), then acts. */
static DBusMessage *power(DBusMessage *m, const char *what, int how) {
    dbus_bool_t interactive = TRUE;
    if (dbus_message_has_signature(m, "b"))
        dbus_message_get_args(m, NULL, DBUS_TYPE_BOOLEAN, &interactive, DBUS_TYPE_INVALID);
    char action[96];
    /* w26-p begin */
    if (how == HOW_SUSPEND) {
        if (!kernel_can_sleep())
            return error(m, "org.freedesktop.login1.SleepVerbNotSupported", "Sleep verb 'suspend' is not supported");
        if (sleep_busy())
            return error(m, "org.freedesktop.login1.OperationInProgress", "The system is already going to sleep, or has just woken");
        pid_t cp = 0;
        unsigned cu = (unsigned)-1;
        if (sender_creds(m, &cp, &cu) == 0 && cu != 0 && inhibited("sleep", "block", cu))
            return error(m, DBUS_ERROR_ACCESS_DENIED, "Operation inhibited by another user's block lock on sleep");
    }
    /* w26-p end */
    power_action(m, what, action, sizeof action);
    DBusMessage *q = polkit_check(m, action, interactive);
    DBusPendingCall *pc = NULL;
    /* Never wait forever: a polkit that cannot answer (G13: its files unreadable after the
     * install stick is pulled) left Reboot hanging. Interactive checks may wait for a
     * password dialog, so they get longer. */
    int timeout_ms = interactive ? 120000 : 25000;
    /* wave8 GB: in the live session there is no password to wait for (its user may restart,
     * as polkit's default policy says), but polkit may never answer once the stick is
     * pulled (its files are gone): a short wait, then allowed_without_polkit() decides */
    if (live_session && timeout_ms > 8000)
        timeout_ms = 8000;
    /* The caller's identity first: sender_creds() talks to the bus synchronously, which
     * must not happen between sending the polkit call and attaching its notify function
     * (the reply could complete the pending call first) */
    struct power_request *pr = malloc(sizeof *pr);
    pr->pid = 0;
    pr->uid = (unsigned)-1;
    pr->creds_ok = sender_creds(m, &pr->pid, &pr->uid) == 0;
    pr->others = strstr(action, "-multiple-sessions") != NULL;
    pr->how = how;
    if (!dbus_connection_send_with_reply(bus, q, &pc, timeout_ms) || !pc) {
        dbus_message_unref(q);
        free(pr);
        return error(m, DBUS_ERROR_FAILED, "polkit is not available");
    }
    dbus_message_unref(q);
    pr->call = dbus_message_ref(m);
    dbus_pending_call_set_notify(pc, power_decided, pr, NULL);
    dbus_pending_call_unref(pc);
    return NULL; /* answered when polkit has decided */
}

static DBusMessage *handle_manager(DBusMessage *m, const char *member) {
    const char *id = NULL;
    logmsg("handle_manager: member='%s' sender='%s'", member, dbus_message_get_sender(m));
    if (!strcmp(member, "CanPowerOff"))
        return can_power(m, "power-off");
    if (!strcmp(member, "CanReboot"))
        return can_power(m, "reboot");
    if (!strcmp(member, "CanHalt"))
        return can_power(m, "halt");
    /* w26-p: suspend to RAM ("Sleep" is systemd 256's verb that picks the sleep state) */
    if (!strcmp(member, "CanSuspend") || !strcmp(member, "CanSleep"))
        return kernel_can_sleep() ? can_power(m, "suspend") : reply_string(m, "na");
    if (!strcmp(member, "Suspend") || !strcmp(member, "SuspendWithFlags") || !strcmp(member, "Sleep"))
        return power(m, "suspend", HOW_SUSPEND);
    if (!strcmp(member, "PowerOff") || !strcmp(member, "PowerOffWithFlags"))
        return power(m, "power-off", RB_POWER_OFF);
    if (!strcmp(member, "Reboot") || !strcmp(member, "RebootWithFlags"))
        return power(m, "reboot", RB_AUTOBOOT);
    if (!strcmp(member, "Halt") || !strcmp(member, "HaltWithFlags"))
        return power(m, "halt", RB_HALT_SYSTEM);
    if (!strcmp(member, "CreateSession"))
        return create_session(m);
    if (!strcmp(member, "HydraAttachToUserGroup")) /* wave13 GSA */
        return attach_to_user_group(m);
    if (!strcmp(member, "CreateSessionWithPIDFD"))
        return error(m, DBUS_ERROR_UNKNOWN_METHOD, member); /* pam_systemd falls back to CreateSession */
    if (!strcmp(member, "ReleaseSession")) {
        dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &id, DBUS_TYPE_INVALID);
        int s = session_by_id(id ? id : "");
        if (s >= 0) {
            logmsg("session %s released by %s", sessions[s].id, dbus_message_get_sender(m));
            remove_session(s);
        }
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "GetSession")) {
        dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &id, DBUS_TYPE_INVALID);
        int s = session_arg(m, id);
        return s >= 0 ? reply_path(m, sessions[s].path) : error(m, "org.freedesktop.login1.NoSuchSession", "No such session");
    }
    if (!strcmp(member, "GetSessionByPID")) {
        dbus_uint32_t pid = 0;
        dbus_message_get_args(m, NULL, DBUS_TYPE_UINT32, &pid, DBUS_TYPE_INVALID);
        int s = pid ? session_of_pid(pid) : caller_session(m);
        return s >= 0 ? reply_path(m, sessions[s].path) : error(m, "org.freedesktop.login1.NoSessionForPID", "PID does not belong to any known session");
    }
    if (!strcmp(member, "GetSeat"))
        return reply_path(m, SEAT_PATH);
    if (!strcmp(member, "GetUser") || !strcmp(member, "GetUserByPID")) {
        dbus_uint32_t v = 0;
        dbus_message_get_args(m, NULL, DBUS_TYPE_UINT32, &v, DBUS_TYPE_INVALID);
        unsigned uid = v;
        if (!strcmp(member, "GetUserByPID")) {
            int s = v ? session_of_pid(v) : caller_session(m);
            if (s < 0)
                return error(m, "org.freedesktop.login1.NoUserForPID", "PID does not belong to any logged in user");
            uid = sessions[s].uid;
        }
        if (!user_has_sessions(uid))
            return error(m, "org.freedesktop.login1.NoSuchUser", "User not logged in");
        char up[64];
        user_path(uid, up, sizeof up);
        return reply_path(m, up);
    }
    if (!strcmp(member, "ListSessions"))
        return session_list(m);
    if (!strcmp(member, "ListUsers"))
        return user_list(m);
    if (!strcmp(member, "ListSeats")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        DBusMessageIter it, a;
        const char *seat = "seat0";
        dbus_message_iter_init_append(r, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "(so)", &a);
        struct_xo(&a, DBUS_TYPE_STRING, &seat, SEAT_PATH, 0);
        dbus_message_iter_close_container(&it, &a);
        return r;
    }
    if (!strcmp(member, "ListInhibitors"))
        return list_inhibitors(m); /* w26-p */
    if (!strcmp(member, "ActivateSession") || !strcmp(member, "ActivateSessionOnSeat")) {
        dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &id, DBUS_TYPE_INVALID);
        int s = session_by_id(id ? id : "");
        if (s < 0)
            return error(m, "org.freedesktop.login1.NoSuchSession", "No such session");
        activate(s);
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "LockSession") || !strcmp(member, "UnlockSession") || !strcmp(member, "LockSessions") || !strcmp(member, "UnlockSessions")) {
        int all = !strcmp(member, "LockSessions") || !strcmp(member, "UnlockSessions");
        int lock = !strncmp(member, "Lock", 4);
        int only = -1;
        if (!all) {
            dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &id, DBUS_TYPE_INVALID);
            only = session_by_id(id ? id : "");
            if (only < 0)
                return error(m, "org.freedesktop.login1.NoSuchSession", "No such session");
        }
        for (int i = 0; i < MAX_SESSIONS; i++)
            if (sessions[i].used && (all || i == only))
                emit(dbus_message_new_signal(sessions[i].path, SESSION_IFACE, lock ? "Lock" : "Unlock"));
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "TerminateSession") || !strcmp(member, "KillSession")) {
        dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &id, DBUS_TYPE_INVALID);
        int s = session_by_id(id ? id : "");
        if (s < 0)
            return error(m, "org.freedesktop.login1.NoSuchSession", "No such session");
        if (sessions[s].leader > 1)
            kill(sessions[s].leader, SIGTERM);
        return dbus_message_new_method_return(m);
    }
    if (!strncmp(member, "Can", 3))
        return reply_string(m, "na");
    if (!strcmp(member, "Inhibit"))
        return inhibit(m); /* w26-p: the caller holds the lock until it closes the descriptor */
    return error(m, DBUS_ERROR_UNKNOWN_METHOD, member);
}

/* ---------- seat and session ---------- */

static DBusMessage *handle_seat(DBusMessage *m, const char *member) {
    if (!strcmp(member, "SwitchTo")) {
        dbus_uint32_t vt = 0;
        dbus_message_get_args(m, NULL, DBUS_TYPE_UINT32, &vt, DBUS_TYPE_INVALID);
        for (int i = 0; i < MAX_SESSIONS; i++)
            if (sessions[i].used && sessions[i].on_seat && sessions[i].vtnr == vt)
                activate(i);
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "SwitchToNext") || !strcmp(member, "SwitchToPrevious")) {
        int step = !strcmp(member, "SwitchToNext") ? 1 : MAX_SESSIONS - 1;
        for (int k = 1; k < MAX_SESSIONS; k++) {
            int i = ((active < 0 ? 0 : active) + k * step) % MAX_SESSIONS;
            if (sessions[i].used && sessions[i].on_seat) {
                activate(i);
                break;
            }
        }
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "ActivateSession")) {
        const char *id = NULL;
        dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &id, DBUS_TYPE_INVALID);
        int s = session_by_id(id ? id : "");
        if (s >= 0)
            activate(s);
        return dbus_message_new_method_return(m);
    }
    return error(m, DBUS_ERROR_UNKNOWN_METHOD, member);
}

static DBusMessage *handle_session(DBusMessage *m, int s, const char *member) {
    struct session *se = &sessions[s];
    const char *sender = dbus_message_get_sender(m);
    if (!strcmp(member, "TakeControl")) {
        dbus_bool_t force = FALSE;
        dbus_message_get_args(m, NULL, DBUS_TYPE_BOOLEAN, &force, DBUS_TYPE_INVALID);
        pid_t pid;
        unsigned uid;
        if (sender_creds(m, &pid, &uid) < 0 || (uid != se->uid && uid != 0))
            return error(m, DBUS_ERROR_ACCESS_DENIED, "not this session's user");
        if (*se->controller && strcmp(se->controller, sender) && !force)
            return error(m, "org.freedesktop.login1.DeviceIsTaken", "Session already has a controller");
        if (*se->controller && strcmp(se->controller, sender))
            release_all(s);
        snprintf(se->controller, sizeof se->controller, "%s", sender);
        logmsg("session %s controller is %s", se->id, sender);
        save_state();
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "ReleaseControl")) {
        if (!strcmp(se->controller, sender)) {
            release_all(s);
            se->controller[0] = 0;
        }
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "TakeDevice") || !strcmp(member, "ReleaseDevice") || !strcmp(member, "PauseDeviceComplete")) {
        dbus_uint32_t major = 0, minor = 0;
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_UINT32, &major, DBUS_TYPE_UINT32, &minor, DBUS_TYPE_INVALID))
            return error(m, DBUS_ERROR_INVALID_ARGS, "(uu)");
        if (strcmp(se->controller, sender))
            return error(m, "org.freedesktop.login1.NotInControl", "You are not in control of this session");
        if (!strcmp(member, "ReleaseDevice")) {
            release_device(s, major, minor);
            return dbus_message_new_method_return(m);
        }
        if (!strcmp(member, "PauseDeviceComplete"))
            return dbus_message_new_method_return(m);
        if (se->ndev >= MAX_DEVICES)
            return error(m, DBUS_ERROR_LIMITS_EXCEEDED, "too many devices");
        int is_active = (s == active);
        int fd = open_device(major, minor, is_active);
        if (fd < 0)
            return error(m, "org.freedesktop.login1.DeviceNotFound", strerror(-fd));
        se->dev[se->ndev++] = (struct device){major, minor, fd};
        if (verbose)
            logmsg("session %s TakeDevice %u:%u%s", se->id, major, minor, is_active ? "" : " (inactive)");
        dbus_bool_t inactive = !is_active;
        DBusMessage *r = dbus_message_new_method_return(m);
        dbus_message_append_args(r, DBUS_TYPE_UNIX_FD, &fd, DBUS_TYPE_BOOLEAN, &inactive, DBUS_TYPE_INVALID);
        return r;
    }
    if (!strcmp(member, "Activate")) {
        activate(s);
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "Lock") || !strcmp(member, "Unlock")) {
        emit(dbus_message_new_signal(se->path, SESSION_IFACE, member));
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "SetIdleHint") || !strcmp(member, "SetLockedHint")) {
        dbus_bool_t b = FALSE;
        dbus_message_get_args(m, NULL, DBUS_TYPE_BOOLEAN, &b, DBUS_TYPE_INVALID);
        if (!strcmp(member, "SetIdleHint"))
            se->idle_hint = b;
        else
            se->locked_hint = b;
        static const char *const idle[] = {"IdleHint", NULL}, *const locked[] = {"LockedHint", NULL};
        properties_changed(se->path, SESSION_IFACE, s, !strcmp(member, "SetIdleHint") ? idle : locked);
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "SetType") || !strcmp(member, "SetClass") || !strcmp(member, "SetDisplay") || !strcmp(member, "SetTTY")) {
        const char *v = NULL;
        dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &v, DBUS_TYPE_INVALID);
        if (v) {
            if (!strcmp(member, "SetType"))
                snprintf(se->type, sizeof se->type, "%s", v);
            else if (!strcmp(member, "SetClass"))
                snprintf(se->klass, sizeof se->klass, "%s", v);
            else if (!strcmp(member, "SetDisplay"))
                snprintf(se->display, sizeof se->display, "%s", v);
        }
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "SetBrightness"))
        return dbus_message_new_method_return(m);
    if (!strcmp(member, "Terminate") || !strcmp(member, "Kill")) {
        if (se->leader > 1)
            kill(se->leader, SIGTERM);
        return dbus_message_new_method_return(m);
    }
    return error(m, DBUS_ERROR_UNKNOWN_METHOD, member);
}

static DBusHandlerResult on_message(DBusConnection *c, DBusMessage *m, void *data) {
    (void)data;
    if (dbus_message_get_type(m) != DBUS_MESSAGE_TYPE_METHOD_CALL)
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    const char *path = dbus_message_get_path(m), *iface = dbus_message_get_interface(m), *member = dbus_message_get_member(m);
    if (!path || !member)
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    if (verbose)
        logmsg("%s %s.%s from %s", path, iface ? iface : "?", member, dbus_message_get_sender(m));
    DBusMessage *r = NULL;
    int index;
    enum object_kind kind = object_of_path(m, path, &index);
    if (iface && !strcmp(iface, DBUS_INTERFACE_INTROSPECTABLE))
        r = reply_string(m, introspect_xml);
    else if (kind == OBJ_NONE)
        r = error(m, DBUS_ERROR_UNKNOWN_OBJECT, path);
    else if (iface && !strcmp(iface, PROPS_IFACE))
        r = handle_properties(m, kind, index, member);
    else if (kind == OBJ_MANAGER)
        r = handle_manager(m, member);
    else if (kind == OBJ_SESSION)
        r = handle_session(m, index, member);
    else if (kind == OBJ_SEAT)
        r = handle_seat(m, member);
    else
        r = error(m, DBUS_ERROR_UNKNOWN_METHOD, member);
    if (r) {
        dbus_connection_send(c, r, NULL);
        dbus_message_unref(r);
    }
    return DBUS_HANDLER_RESULT_HANDLED;
}

/* Forget a controller (and close its devices) when it leaves the bus. */
static DBusHandlerResult on_signal(DBusConnection *c, DBusMessage *m, void *data) {
    (void)c;
    (void)data;
    if (dbus_message_is_signal(m, DBUS_INTERFACE_DBUS, "NameOwnerChanged")) {
        const char *name, *old, *new_owner;
        if (dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &name, DBUS_TYPE_STRING, &old, DBUS_TYPE_STRING, &new_owner, DBUS_TYPE_INVALID) && !*new_owner) {
            for (int i = 0; i < MAX_SESSIONS; i++)
                if (sessions[i].used && *sessions[i].controller && !strcmp(name, sessions[i].controller)) {
                    logmsg("session %s controller %s left", sessions[i].id, name);
                    release_all(i);
                    sessions[i].controller[0] = 0;
                }
        }
    }
    return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
}


/*
 * org.freedesktop.locale1: systemd-localed's read side. startplasma takes the keyboard
 * layout of a new user from it; without systemd its activation file only runs /bin/false.
 * The settings come from the files localed reads on Debian and Ubuntu.
 */
#define LOCALE_NAME "org.freedesktop.locale1"
#define LOCALE_PATH "/org/freedesktop/locale1"

static char locale_vars[16][160];
static int nlocale_vars;
static char x11_layout[64], x11_model[64], x11_variant[64], x11_options[160], vc_keymap[64], vc_toggle[64];

/* Calls `fn` for each KEY=value line of `file` (quotes around the value removed). */
static void read_env_file(const char *file, void (*fn)(const char *key, const char *value)) {
    FILE *f = fopen(file, "r");
    char line[256];
    if (!f)
        return;
    while (fgets(line, sizeof line, f)) {
        char *key = line + strspn(line, " \t"), *eq = strchr(key, '=');
        if (*key == '#' || !eq)
            continue;
        *eq = 0;
        char *v = eq + 1;
        v[strcspn(v, "\r\n")] = 0;
        size_t n = strlen(v);
        if (n >= 2 && (v[0] == '"' || v[0] == '\'') && v[n - 1] == v[0]) {
            v[n - 1] = 0;
            v++;
        }
        fn(key, v);
    }
    fclose(f);
}

static void locale_var(const char *key, const char *value) {
    if (strcmp(key, "LANG") && strcmp(key, "LANGUAGE") && strncmp(key, "LC_", 3))
        return;
    for (int i = 0; i < nlocale_vars; i++)
        if (!strncmp(locale_vars[i], key, strlen(key)) && locale_vars[i][strlen(key)] == '=')
            return; /* the first file that sets a variable wins */
    if (nlocale_vars < 16)
        snprintf(locale_vars[nlocale_vars++], sizeof locale_vars[0], "%s=%s", key, value);
}

static void keyboard_var(const char *key, const char *value) {
    if (!strcmp(key, "XKBLAYOUT")) snprintf(x11_layout, sizeof x11_layout, "%s", value);
    else if (!strcmp(key, "XKBMODEL")) snprintf(x11_model, sizeof x11_model, "%s", value);
    else if (!strcmp(key, "XKBVARIANT")) snprintf(x11_variant, sizeof x11_variant, "%s", value);
    else if (!strcmp(key, "XKBOPTIONS")) snprintf(x11_options, sizeof x11_options, "%s", value);
    else if (!strcmp(key, "KEYMAP")) snprintf(vc_keymap, sizeof vc_keymap, "%s", value);
    else if (!strcmp(key, "KEYMAP_TOGGLE")) snprintf(vc_toggle, sizeof vc_toggle, "%s", value);
}

/* Rereads the settings, as localed does when they change on disk. */
static void load_locale(void) {
    nlocale_vars = 0;
    x11_layout[0] = x11_model[0] = x11_variant[0] = x11_options[0] = vc_keymap[0] = vc_toggle[0] = 0;
    read_env_file("/etc/locale.conf", locale_var);
    read_env_file("/etc/default/locale", locale_var);
    read_env_file("/etc/default/keyboard", keyboard_var);
    read_env_file("/etc/vconsole.conf", keyboard_var);
}

static const char *const locale_props[] = {"Locale", "VConsoleKeymap", "VConsoleKeymapToggle", "X11Layout", "X11Model", "X11Variant",
    "X11Options", NULL};

static int append_locale_property(DBusMessageIter *it, const char *name) {
    const char *s = !strcmp(name, "VConsoleKeymap") ? vc_keymap
                  : !strcmp(name, "VConsoleKeymapToggle") ? vc_toggle
                  : !strcmp(name, "X11Layout") ? x11_layout
                  : !strcmp(name, "X11Model") ? x11_model
                  : !strcmp(name, "X11Variant") ? x11_variant
                  : !strcmp(name, "X11Options") ? x11_options : NULL;
    if (s) {
        variant_basic(it, DBUS_TYPE_STRING, &s);
        return 1;
    }
    if (strcmp(name, "Locale"))
        return 0;
    DBusMessageIter v, a;
    dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "as", &v);
    dbus_message_iter_open_container(&v, DBUS_TYPE_ARRAY, "s", &a);
    for (int i = 0; i < nlocale_vars; i++) {
        const char *var = locale_vars[i];
        dbus_message_iter_append_basic(&a, DBUS_TYPE_STRING, &var);
    }
    dbus_message_iter_close_container(&v, &a);
    dbus_message_iter_close_container(it, &v);
    return 1;
}

static DBusHandlerResult on_locale_message(DBusConnection *c, DBusMessage *m, void *data) {
    (void)data;
    if (dbus_message_get_type(m) != DBUS_MESSAGE_TYPE_METHOD_CALL)
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    const char *iface = dbus_message_get_interface(m), *member = dbus_message_get_member(m), *pi = NULL, *name = NULL;
    if (!member)
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    if (verbose)
        logmsg("%s %s.%s from %s", LOCALE_PATH, iface ? iface : "?", member, dbus_message_get_sender(m));
    load_locale();
    DBusMessage *r;
    DBusMessageIter it, dict, entry;
    if (iface && !strcmp(iface, DBUS_INTERFACE_INTROSPECTABLE)) {
        r = reply_string(m, introspect_xml);
    } else if (iface && !strcmp(iface, PROPS_IFACE) && !strcmp(member, "Get")) {
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &pi, DBUS_TYPE_STRING, &name, DBUS_TYPE_INVALID)) {
            r = error(m, DBUS_ERROR_INVALID_ARGS, "Get(ss)");
        } else {
            r = dbus_message_new_method_return(m);
            dbus_message_iter_init_append(r, &it);
            if ((*pi && strcmp(pi, LOCALE_NAME)) || !append_locale_property(&it, name)) {
                dbus_message_unref(r);
                r = error(m, DBUS_ERROR_UNKNOWN_PROPERTY, name);
            }
        }
    } else if (iface && !strcmp(iface, PROPS_IFACE) && !strcmp(member, "GetAll")) {
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &pi, DBUS_TYPE_INVALID)) {
            r = error(m, DBUS_ERROR_INVALID_ARGS, "GetAll(s)");
        } else {
            r = dbus_message_new_method_return(m);
            dbus_message_iter_init_append(r, &it);
            dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &dict);
            for (int i = 0; (!*pi || !strcmp(pi, LOCALE_NAME)) && locale_props[i]; i++) {
                dict_entry_start(&dict, &entry, locale_props[i]);
                append_locale_property(&entry, locale_props[i]);
                dbus_message_iter_close_container(&dict, &entry);
            }
            dbus_message_iter_close_container(&it, &dict);
        }
    } else if (iface && !strcmp(iface, PROPS_IFACE) && !strcmp(member, "Set")) {
        r = error(m, DBUS_ERROR_PROPERTY_READ_ONLY, "read-only");
    } else if (!strncmp(member, "Set", 3)) {
        /* SetLocale, SetVConsoleKeyboard, SetX11Keyboard */
        r = error(m, DBUS_ERROR_NOT_SUPPORTED, "the system locale is set by editing /etc/default/locale and /etc/default/keyboard");
    } else {
        r = error(m, DBUS_ERROR_UNKNOWN_METHOD, member);
    }
    dbus_connection_send(c, r, NULL);
    dbus_message_unref(r);
    return DBUS_HANDLER_RESULT_HANDLED;
}


int main(int argc, char **argv) {
    long initial_uid = -1;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--uid") && i + 1 < argc)
            initial_uid = atol(argv[++i]);
        else if (!strcmp(argv[i], "-v"))
            verbose = 1;
    }
    signal(SIGPIPE, SIG_IGN);

    DBusError err;
    dbus_error_init(&err);
    bus = dbus_bus_get(DBUS_BUS_SYSTEM, &err);
    if (!bus) {
        logmsg("cannot connect to the system bus: %s", err.message);
        return 1;
    }
    dbus_connection_set_timeout_functions(bus, add_timeout, remove_timeout, toggle_timeout, NULL, NULL);
    int r = dbus_bus_request_name(bus, BUS_NAME, DBUS_NAME_FLAG_DO_NOT_QUEUE, &err);
    if (r != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER) {
        logmsg("cannot own %s: %s", BUS_NAME, dbus_error_is_set(&err) ? err.message : "name taken");
        return 1;
    }
    static const DBusObjectPathVTable vtable = {.message_function = on_message};
    dbus_connection_register_fallback(bus, ROOT_PATH, &vtable, NULL);
    dbus_bus_add_match(bus, "type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged'", NULL);
    dbus_connection_add_filter(bus, on_signal, NULL, NULL);
    /* A missing locale service is not worth losing the login manager over */
    if (dbus_bus_request_name(bus, LOCALE_NAME, DBUS_NAME_FLAG_DO_NOT_QUEUE, NULL) == DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER) {
        static const DBusObjectPathVTable locale_vtable = {.message_function = on_locale_message};
        dbus_connection_register_object_path(bus, LOCALE_PATH, &locale_vtable, NULL);
    } else {
        logmsg("cannot own %s", LOCALE_NAME);
    }

    /* A desktop started without a display manager: session 1, for --uid, active */
    /* wave16 GP: the session, user and seat files of an earlier boot go (Linux's /run is a
     * fresh tmpfs; Hydra's keeps them): sd-login readers such as polkit took a stale session
     * of the user for theirs */
    clear_state_dir(STATE_DIR "/sessions");
    clear_state_dir(STATE_DIR "/users");
    clear_state_dir(STATE_DIR "/seats");
    if (initial_uid >= 0) {
        int s = add_session((unsigned)initial_uid, 0, "hydra", "wayland", "user", "KDE", "seat0", 2, "tty2", "", 0, "", "");
        char runtime[64];
        if (s >= 0)
            make_runtime_dir(&sessions[s], sessions[s].uid, sessions[s].gid, runtime, sizeof runtime);
    }
    /* wave13 GSA: groups an earlier boot left (the pool keeps directories) go, all of them
     * (nothing runs in them yet; the kernel's table of groups starts empty at boot, so the
     * tree and the table agree again) */
    cg_sweep_max = 1 << 20;
    cg_min_age = 0;
    cg_prune(CG, 1, 0);
    cg_sweep_max = CG_SWEEP_MAX;
    cg_min_age = 10;
    logmsg("seat0 ready on %s", BUS_NAME);

    /* wave8 GB begin: what restarting needs must not depend on the disk staying there (the
     * live stick pulled before "Restart now": a code page read for the first time then
     * kills this program with SIGBUS, and nothing restarts). The name service modules are
     * loaded first, then every mapped page is read in and kept (mlockall does both on
     * Hydra, as on Linux). */
    live_session = access("/run/hydra/live", F_OK) == 0;
    (void)getpwuid(0);
    (void)getgrnam("sudo");
    if (mlockall(MCL_CURRENT) != 0)
        logmsg("mlockall: %s", strerror(errno));
    /* wave8 GB end */

    /* The bus, and the pipes whose closing ends sessions */
    int busfd = -1;
    dbus_connection_get_unix_fd(bus, &busfd);
    int ufd = uevent_open(); /* wave8 GH: devices that go and come back */
    for (;;) {
        while (dbus_connection_dispatch(bus) == DBUS_DISPATCH_DATA_REMAINS)
            ;
        dbus_connection_flush(bus);
        struct pollfd p[2 + MAX_SESSIONS + MAX_INHIBITORS];
        int owner[2 + MAX_SESSIONS + MAX_INHIBITORS];
        int n = 0;
        p[n].fd = busfd;
        p[n].events = POLLIN;
        owner[n++] = -1;
        if (ufd >= 0) { /* wave8 GH */
            p[n].fd = ufd;
            p[n].events = POLLIN;
            owner[n++] = -2;
        }
        for (int i = 0; i < MAX_SESSIONS; i++)
            if (sessions[i].used && sessions[i].fifo >= 0) {
                p[n].fd = sessions[i].fifo;
                p[n].events = POLLIN;
                owner[n++] = i;
            }
        for (int i = 0; i < MAX_INHIBITORS; i++) /* w26-p: locks released by closing */
            if (inhibitors[i].used) {
                p[n].fd = inhibitors[i].fd;
                p[n].events = POLLIN;
                owner[n++] = -3 - i;
            }
        /* Every 30 s: sessions outside their allowed hours end */
        if (poll(p, n, run_sweeps(next_timeout(sleep_check()))) < 0 && errno != EINTR)
            break;
        run_timeouts();
        run_sweeps(0); /* w22-s */
        static time_t last_check;
        time_t t = time(NULL);
        if (t - last_check >= 30) {
            last_check = t;
            drain_access_audit();
            cg_prune(CG "/user.slice", 1, 0); /* wave13 GSA: scopes emptied since */
            for (int i = 0; i < MAX_SESSIONS; i++)
                if (sessions[i].used && strcmp(sessions[i].klass, "user") == 0 && !session_allowed(&sessions[i])) {
                    logmsg("session %s of %s: outside its allowed hours, ending it", sessions[i].id, sessions[i].user);
                    if (sessions[i].leader > 1)
                        kill(sessions[i].leader, SIGTERM);
                }
        }
        for (int k = 1; k < n; k++) {
            if (!p[k].revents)
                continue;
            if (owner[k] == -2) { /* wave8 GH */
                uevent_read(p[k].fd);
                continue;
            }
            if (owner[k] <= -3) { /* w26-p: an inhibitor's descriptor closed */
                int i = -3 - owner[k];
                char junk[16];
                if (inhibitors[i].used && (read(p[k].fd, junk, sizeof junk) == 0 || (p[k].revents & (POLLHUP | POLLERR))))
                    inhibitor_drop(i);
                continue;
            }
            char c;
            if (read(p[k].fd, &c, 1) <= 0) {
                logmsg("session %s: its leader closed the session (revents %#x)", sessions[owner[k]].id, p[k].revents);
                remove_session(owner[k]);
            }
        }
        if (p[0].revents & (POLLHUP | POLLERR))
            break;
        if (p[0].revents)
            dbus_connection_read_write(bus, 0);
        (void)sleep_check(); /* w26-p */
    }
    return 0;
}
