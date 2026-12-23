/*
 * hydra-systemd-user: Hydra's stand-in for systemd's user manager (org.freedesktop.systemd1
 * on the user's session bus, and systemctl's private socket $XDG_RUNTIME_DIR/systemd/private).
 *
 * 1. Application scopes (wave 13, Group SA; docs/system-monitor-applications.md, option A).
 *    KDE's launcher (KIO's KProcessRunner) asks the manager's Version: below 250 it starts a
 *    program itself and asks for a transient scope holding its PID
 *    (StartTransientUnit("app-<desktop id>-<random>.scope", "fail", [Slice, Description,
 *    SourcePath, PIDs], [])). This program makes the group directory below the user's
 *    delegated subtree /sys/fs/cgroup/user.slice/user-UID.slice/user@UID.service (hydra-logind
 *    makes it at login and gives it to the user), moves the PIDs there (writing cgroup.procs;
 *    a process still in root's session scope is moved by hydra-logind's
 *    HydraAttachToUserGroup, as systemd's user manager asks PID 1), and answers with a job
 *    that ends when the move is done (JobRemoved). A scope whose group has emptied is removed.
 *
 * 2. User units (wave 22, group 22-S; docs/systemd-user-units.md). The user's unit files
 *    (~/.config/systemd/user, /etc/systemd/user, /usr/lib/systemd/user and the rest of
 *    systemd's user search path, with drop-ins, templates and the NAME.wants and NAME.requires links):
 *    services (Type=simple/exec/forking/oneshot/notify, ExecStartPre/ExecStart/
 *    ExecStartPost/ExecStop/ExecStopPost/ExecReload, Environment/EnvironmentFile,
 *    WorkingDirectory, Restart= with RestartSec and the start limit, timeouts, KillMode) and
 *    targets, ordered by After/Before, pulled in by Wants/Requires/BindsTo. default.target
 *    starts when the user logs in (hydra-logind's /run/systemd/users/UID appears; the manager
 *    starts with the user's first session) and every unit stops when the user's last session
 *    ends; graphical-session.target starts with the KDE session (its autostart entry runs
 *    `hydra-systemd-user --graphical`) and stops at its end. Each service runs in its own
 *    group app.slice/NAME below user@UID.service, its output goes to
 *    $XDG_RUNTIME_DIR/hydra-systemd/log/NAME.log (Hydra's journalctl wrapper shows it).
 *    systemctl --user start/stop/restart/reload/status/is-active/list-units/daemon-reload/
 *    reset-failed/kill talk to this program (enable/disable/is-enabled are systemctl's own
 *    work on the files, since there is no /run/systemd/system).
 *
 * Started by D-Bus activation on the session bus
 * (/usr/share/dbus-1/services/org.freedesktop.systemd1.service, written by hydra-session;
 * hydra-logind activates it at each user's first session). A restarted copy takes over the
 * scopes it finds below app.slice (their descriptions are kept in
 * $XDG_RUNTIME_DIR/hydra-systemd/) and the services' groups still holding processes.
 *
 * 3. System units (wave 25, group 25-S; docs/systemd-system-units.md): with --system, the
 *    same program is the system's manager (org.freedesktop.systemd1 on the system bus,
 *    /run/systemd/private, /run/systemd/notify), started by hydra-session before SDDM. It
 *    runs the system units packages enable (services, sockets, targets) with User=, the
 *    unit directories, capabilities and the sandbox it can enforce (the rest is logged at
 *    every start), answers the install calls (enable/disable: systemctl in offline mode),
 *    and asks polkit for callers that are not root. sdsystem.h has that part.
 *
 *   hydra-systemd-user [-v]            the manager
 *   hydra-systemd-user --system [-v]   the system's manager (root); leaves at once (0) when
 *                                      no enabled unit is for it to start
 *   hydra-systemd-user --record-baseline  (root) only writes the baseline if there is none
 *   hydra-systemd-user --graphical     (client) the graphical session has started
 *   hydra-systemd-user --graphical-end (client) it is ending
 *
 * Build: gcc -O2 -o hydra-systemd-user hydra-systemd-user.c -I/usr/include/dbus-1.0
 *            -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
 */
#define _GNU_SOURCE
#include <dbus/dbus.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <poll.h>
#include <pwd.h>
#include <grp.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sched.h>
#include <stddef.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "sdunit.h"

#define BUS_NAME "org.freedesktop.systemd1"
#define ROOT_PATH "/org/freedesktop/systemd1"
#define UNIT_PREFIX ROOT_PATH "/unit/"
#define MANAGER_IFACE "org.freedesktop.systemd1.Manager"
#define UNIT_IFACE "org.freedesktop.systemd1.Unit"
#define SCOPE_IFACE "org.freedesktop.systemd1.Scope"
#define SERVICE_IFACE "org.freedesktop.systemd1.Service"
#define TARGET_IFACE "org.freedesktop.systemd1.Target"
#define PROPS_IFACE "org.freedesktop.DBus.Properties"
#define CG "/sys/fs/cgroup"
/* Below 250: KDE starts programs itself and asks for scopes (not services it would have to
 * run) */
#define VERSION "249"
#define MAX_UNITS 512
#define MAX_ENV 256
#define MAX_PRIV 16
#define LOG_MAX (1024 * 1024)
#define START_LOG 64 /* starts remembered for StartLimitBurst= */
#define PIDFILE_TRIES 10 /* PIDFile= looked for again once a second while running (10 s) */
/* At the end of the user's last session no stop waits longer than this */
#define LOGOUT_STOP_US 8000000ULL
#define USERS_DIR "/run/systemd/users"

static int verbose;
static DBusConnection *bus;
static DBusConnection *cur_conn; /* the connection of the call being handled */
static unsigned my_uid;
static char base_rel[128]; /* /user.slice/user-UID.slice/user@UID.service */
static char base_abs[160]; /* /sys/fs/cgroup + base_rel */
static char state_dir[160];
static char log_dir[200];
static char runtime_dir[160];
static unsigned next_job = 1;
static int own_tree; /* the manager runs below user@UID.service: it moves its children itself */

static void logmsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void logmsg(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "hydra-systemd-user: ");
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

#define PROG "sd-user"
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
    char tf[64];
    snprintf(tf, sizeof tf, "/tmp/cgtrace-%s-%u.log", PROG, (unsigned)getuid());
    FILE *f = fopen(tf, "ae");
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

static unsigned long long mono_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static unsigned long long real_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (unsigned long long)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static unsigned long long mono_ms(void) {
    return mono_us() / 1000;
}

/* ---------- units ---------- */

enum { K_SCOPE, K_SERVICE, K_TARGET, K_OTHER, K_SOCKET };
#define MAX_SOCK_FDS 16
#define HC_NORMAL 0   /* unit classes (system mode): run as written */
#define HC_PROVIDED 1 /* Hydra does its work (shown running) */
#define HC_NOTRUN 2   /* does not run on Hydra */
static int sysmode; /* --system: the system's manager (wave 25, 25-S) */
static unsigned long long stop_budget_us = 8000000ULL; /* every stop at the end: at most this */
enum { L_LOADED, L_NOT_FOUND, L_MASKED, L_BAD };
static const char *const load_names[] = {"loaded", "not-found", "masked", "bad-setting"};
enum { S_INACTIVE, S_ACTIVATING, S_ACTIVE, S_DEACTIVATING, S_FAILED, S_RELOADING };
static const char *const active_names[] = {"inactive", "activating", "active", "deactivating", "failed", "reloading"};
enum { J_NONE, J_START, J_STOP, J_RESTART, J_RELOAD };
static const char *const job_names[] = {"", "start", "stop", "restart", "reload"};
/* What a service is doing */
enum { P_NONE, P_PRE, P_MAIN, P_POST, P_RUNNING, P_RELOAD, P_STOP, P_SIGTERM, P_SIGKILL, P_STOPPOST, P_AUTORESTART };
/* Command lists, for their last run's record */
enum { C_PRE, C_START, C_POST, C_STOP, C_STOPPOST, C_RELOAD, C_N };
static const char *const cmd_names[] = {"ExecStartPre", "ExecStart", "ExecStartPost", "ExecStop", "ExecStopPost", "ExecReload"};

struct execrec {
    int ran;
    int idx; /* which command of its list */
    unsigned pid;
    unsigned long long start_rt, start_mono, exit_rt, exit_mono;
    int code, status;
};

struct unit {
    int used;
    char name[256];
    char desc[256];
    char source[256];
    char slice[128];
    char rel[400];  /* group below base_abs (e.g. app.slice/app-firefox-1.scope) */
    char path[400]; /* object path */
    int scope;      /* a scope made here (removed when empty) */
    int pending;    /* its processes are still being moved (hydra-logind): not collected */
    int kind;
    /* unit files */
    int load;
    char fragment[512];
    struct strv dropins;
    struct unitcfg cfg;
    int has_cfg;
    struct strv dir_wants, dir_requires; /* from NAME.wants/ and NAME.requires/ */
    time_t mtime;
    char load_error[300];
    /* state */
    int state;
    int phase;
    int cmd_list, cmd_idx; /* the control command running */
    char result[32];
    pid_t main_pid, control_pid;
    int reached_running;   /* the start got as far as running (ExecStop applies) */
    int pidfile_tries;     /* PIDFile= reads left from tick() while no main process is known */
    int priv_kept;         /* system mode: PrivateTmp='s directories kept for a restart */
    int exec_failed_errno; /* the main program's exec failed */
    unsigned long long deadline; /* monotonic µs (0: none) */
    unsigned n_restarts;
    unsigned long long starts[START_LOG];
    int nstarts;
    struct execrec rec[C_N];
    struct execrec main_rec;
    unsigned long long ts_state, ts_active_enter, ts_active_exit, ts_inactive_enter, ts_inactive_exit; /* realtime µs */
    unsigned long long tm_state, tm_active_enter, tm_active_exit, tm_inactive_enter, tm_inactive_exit; /* monotonic */
    char status_text[256];
    int condition_result;
    unsigned long long condition_ts;
    char invocation[33];
    /* the job */
    int job;
    unsigned job_id;
    int job_waiting;    /* not begun yet (ordering) */
    unsigned txn;       /* the transaction it is part of */
    int txn_failed;     /* its job in transaction `txn` failed */
    int manual;         /* the job was asked for by name (not pulled in) */
    int stop_after;     /* J_RESTART: the stop half is done, start next */
    /* wave25 25-S: the system mode */
    int hclass;              /* HC_NORMAL, HC_PROVIDED (Hydra does its work), HC_NOTRUN */
    char provided_by[128];
    int sock_fd[MAX_SOCK_FDS]; /* a socket unit's listening sockets */
    int nsock;
    int dbus_wait;           /* Type=dbus: the start waits for BusName= */
    int nunenforced;         /* sandboxing directives not enforced at its last start */
};

static struct unit units[MAX_UNITS];
static char *env[MAX_ENV + 1];
static int nenv;
static unsigned next_txn = 1;
static int logged_in = -1;      /* the user has a session (hydra-logind's users file) */
static int logging_out;         /* the last session ended: everything stops */
static unsigned long long logout_deadline;
static struct strv login_skip;  /* more patterns from /etc/hydra/systemd-user.skip */
static int notify_fd = -1;
static char notify_path[200];
static int sigchld_pipe[2] = {-1, -1};

/* systemd's object path of unit `name` (bus_label_escape). */
static void unit_path(const char *name, char *out, size_t len) {
    size_t n = snprintf(out, len, "%s", UNIT_PREFIX);
    for (const char *c = name; *c && n + 4 < len; c++) {
        int plain = (*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9' && c != name);
        if (plain)
            out[n++] = *c;
        else
            n += snprintf(out + n, len - n, "_%02x", (unsigned char)*c);
    }
    out[n] = 0;
}

/* The unit name of object path element `label` (bus_label_unescape): 0, or -1. */
static int path_unit_name(const char *label, char *out, size_t len) {
    size_t o = 0;
    for (const char *c = label; *c; c++) {
        if (o + 1 >= len)
            return -1;
        if (*c == '_' && isxdigit((unsigned char)c[1]) && isxdigit((unsigned char)c[2])) {
            char h[3] = {c[1], c[2], 0};
            out[o++] = (char)strtol(h, NULL, 16);
            c += 2;
        } else
            out[o++] = *c;
    }
    out[o] = 0;
    return 0;
}

static int unit_by_name(const char *name) {
    for (int i = 0; i < MAX_UNITS; i++)
        if (units[i].used && !strcmp(units[i].name, name))
            return i;
    return -1;
}

static int unit_by_path(const char *path) {
    for (int i = 0; i < MAX_UNITS; i++)
        if (units[i].used && !strcmp(units[i].path, path))
            return i;
    return -1;
}

/* Whether unit `name` has a name systemd accepts for a unit of type `suffix`. */
static int name_ok(const char *name, const char *suffix) {
    size_t n = strlen(name), s = strlen(suffix);
    if (n <= s || n > 250 || strcmp(name + n - s, suffix))
        return 0;
    for (const char *c = name; *c; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || strchr(":-_.\\@", *c)))
            return 0;
    return name[0] != '.' && name[0] != '-';
}

/* The directory of slice `slice` below the manager's group: "app-x.slice" is
 * app.slice/app-x.slice (systemd's slice nesting by dashes); "-.slice" or "" is the top. */
static int slice_rel(const char *slice, char *out, size_t len) {
    out[0] = 0;
    if (!*slice || !strcmp(slice, "-.slice"))
        return 0;
    if (!name_ok(slice, ".slice"))
        return -1;
    size_t n = strlen(slice) - 6, o = 0;
    for (size_t i = 0; i <= n; i++) {
        if (i == n || (slice[i] == '-' && i > 0)) {
            o += snprintf(out + o, len - o, "%s%.*s.slice", o ? "/" : "", (int)i, slice);
            if (o >= len)
                return -1;
        }
    }
    return 0;
}

/* Saves (or with `gone` removes) the description of unit `u` for a restarted copy. */
static void save_unit(const struct unit *u, int gone) {
    char f[512];
    snprintf(f, sizeof f, "%s/%s", state_dir, u->name);
    if (gone) {
        unlink(f);
        return;
    }
    mkdir(state_dir, 0700);
    FILE *o = fopen(f, "we");
    if (!o)
        return;
    fprintf(o, "%s\n%s\n%s\n", u->desc, u->source, u->slice);
    fclose(o);
}

static int kind_of(const char *name) {
    const char *s = sd_suffix(name);
    return !strcmp(s, "scope") ? K_SCOPE : !strcmp(s, "service") ? K_SERVICE : !strcmp(s, "target") ? K_TARGET : !strcmp(s, "socket") ? K_SOCKET : K_OTHER;
}

static void set_state(struct unit *u, int state);

static int add_unit(const char *name, const char *desc, const char *source, const char *slice, const char *rel, int scope) {
    int s = -1;
    for (int i = 0; i < MAX_UNITS; i++)
        if (!units[i].used) {
            s = i;
            break;
        }
    if (s < 0) {
        /* (full: units that are inactive, with no job and no file of interest, go) */
        for (int i = 0; i < MAX_UNITS && s < 0; i++) {
            struct unit *v = &units[i];
            if (!v->scope && v->kind != K_SCOPE && v->state == S_INACTIVE && v->job == J_NONE) {
                if (v->has_cfg)
                    sd_cfg_free(&v->cfg);
                sv_free(&v->dropins);
                sv_free(&v->dir_wants);
                sv_free(&v->dir_requires);
                v->used = 0;
                s = i;
            }
        }
        if (s < 0)
            return -1;
    }
    struct unit *u = &units[s];
    memset(u, 0, sizeof *u);
    u->used = 1;
    u->scope = scope;
    u->kind = kind_of(name);
    snprintf(u->name, sizeof u->name, "%s", name);
    snprintf(u->desc, sizeof u->desc, "%s", desc && *desc ? desc : name);
    sd_utf8_cut(u->desc);
    snprintf(u->source, sizeof u->source, "%s", source ? source : "");
    snprintf(u->slice, sizeof u->slice, "%s", slice ? slice : "");
    snprintf(u->rel, sizeof u->rel, "%s", rel);
    unit_path(name, u->path, sizeof u->path);
    u->state = scope ? S_ACTIVE : S_INACTIVE;
    snprintf(u->result, sizeof u->result, "success");
    u->ts_state = real_us();
    u->tm_state = mono_us();
    if (scope) {
        u->ts_active_enter = u->ts_state;
        u->tm_active_enter = u->tm_state;
    }
    u->condition_result = 1;
    return s;
}

/* ---------- connections, signals and replies ---------- */

static DBusConnection *priv[MAX_PRIV]; /* systemctl's connections on the private socket */
static int npriv;

/* Sends signal `sig` on the session bus and to every private connection. */
static void emit(DBusMessage *sig) {
    if (bus && dbus_connection_get_is_connected(bus))
        dbus_connection_send(bus, sig, NULL);
    for (int i = 0; i < npriv; i++)
        if (dbus_connection_get_is_connected(priv[i]))
            dbus_connection_send(priv[i], sig, NULL);
    dbus_message_unref(sig);
}

static int quiet_units; /* UnitNew/UnitRemoved held back (GetUnit looking at a name) */

static void unit_signal(const char *member, const struct unit *u) {
    if (quiet_units && (!strcmp(member, "UnitNew") || !strcmp(member, "UnitRemoved")))
        return;
    DBusMessage *sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, member);
    const char *name = u->name, *path = u->path;
    dbus_message_append_args(sig, DBUS_TYPE_STRING, &name, DBUS_TYPE_OBJECT_PATH, &path, DBUS_TYPE_INVALID);
    emit(sig);
}

static void props_changed_signal(const struct unit *u);

static DBusMessage *error(DBusMessage *m, const char *name, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static DBusMessage *error(DBusMessage *m, const char *name, const char *fmt, ...) {
    char text[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    return dbus_message_new_error(m, name, text);
}

/* Sends reply `r` (if any) to the caller, on the connection the call came on. */
static void send_reply(DBusMessage *r) {
    if (r) {
        dbus_connection_send(cur_conn ? cur_conn : bus, r, NULL);
        dbus_message_unref(r);
    }
}

static void job_path(unsigned id, char *out, size_t len) {
    snprintf(out, len, ROOT_PATH "/job/%u", id);
}

/* JobNew for job `id` of `unit`. */
static void job_new_signal(unsigned id, const char *unit) {
    char job[96];
    job_path(id, job, sizeof job);
    const char *j = job;
    dbus_uint32_t i = id;
    DBusMessage *sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, "JobNew");
    dbus_message_append_args(sig, DBUS_TYPE_UINT32, &i, DBUS_TYPE_OBJECT_PATH, &j, DBUS_TYPE_STRING, &unit, DBUS_TYPE_INVALID);
    emit(sig);
}

/* The end of job `id` of `unit` (`result`: "done", "failed", "canceled", "dependency",
 * "timeout", "skipped"). */
static void job_done(unsigned id, const char *unit, const char *result) {
    char job[96];
    job_path(id, job, sizeof job);
    const char *j = job;
    dbus_uint32_t i = id;
    DBusMessage *sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, "JobRemoved");
    dbus_message_append_args(sig, DBUS_TYPE_UINT32, &i, DBUS_TYPE_OBJECT_PATH, &j, DBUS_TYPE_STRING, &unit, DBUS_TYPE_STRING, &result,
                             DBUS_TYPE_INVALID);
    emit(sig);
}

/* A job answered at once whose work goes on (JobNew now, JobRemoved by `job_done`). */
static unsigned reply_job_started(DBusMessage *m, const char *unit) {
    unsigned id = next_job++;
    char job[96];
    job_path(id, job, sizeof job);
    const char *j = job;
    DBusMessage *r = dbus_message_new_method_return(m);
    dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &j, DBUS_TYPE_INVALID);
    send_reply(r);
    job_new_signal(id, unit);
    return id;
}

/* A job that is done at once: its path as the reply, then JobNew/JobRemoved. */
static void reply_job(DBusMessage *m, const char *unit) {
    unsigned id = reply_job_started(m, unit);
    job_done(id, unit, "done");
}

static DBusMessage *reply_path(DBusMessage *m, const char *path) {
    DBusMessage *r = dbus_message_new_method_return(m);
    dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &path, DBUS_TYPE_INVALID);
    return r;
}

/* The PID of the caller of `m` (0 when unknown). */
static unsigned sender_pid(DBusMessage *m) {
    if (cur_conn && cur_conn != bus) {
        unsigned long pid = 0;
        return dbus_connection_get_unix_process_id(cur_conn, &pid) ? (unsigned)pid : 0;
    }
    const char *sender = dbus_message_get_sender(m);
    if (!sender)
        return 0;
    DBusMessage *q = dbus_message_new_method_call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetConnectionUnixProcessID");
    dbus_message_append_args(q, DBUS_TYPE_STRING, &sender, DBUS_TYPE_INVALID);
    DBusMessage *r = dbus_connection_send_with_reply_and_block(bus, q, 2000, NULL);
    dbus_message_unref(q);
    dbus_uint32_t v = 0;
    if (r) {
        dbus_message_get_args(r, NULL, DBUS_TYPE_UINT32, &v, DBUS_TYPE_INVALID);
        dbus_message_unref(r);
    }
    return v;
}

/* ---------- control groups ---------- */

/* Makes the directories of `rel` below the manager's group. */
static void mkdirs_rel(const char *rel) {
    char p[600];
    int n = snprintf(p, sizeof p, "%s/%s", base_abs, rel);
    for (int i = (int)strlen(base_abs) + 1; i < n; i++)
        if (p[i] == '/') {
            p[i] = 0;
            mkdir(p, 0755);
            p[i] = '/';
        }
    mkdir(p, 0755);
}

/* Whether process `pid` is in the manager's own subtree (then it moves it itself: the
 * user owns both groups and their common ancestor); else it is still in root's session
 * scope and hydra-logind moves it. */
static int in_own_tree(unsigned pid) {
    char f[64], line[700];
    snprintf(f, sizeof f, "/proc/%u/cgroup", pid);
    FILE *c = fopen(f, "re");
    if (!c)
        return 0;
    int in = 0;
    size_t bl = strlen(base_rel);
    while (fgets(line, sizeof line, c))
        in |= !strncmp(line, "0::", 3) && !strncmp(line + 3, base_rel, bl) && (line[3 + bl] == '/' || line[3 + bl] == '\n');
    fclose(c);
    return in;
}

/* Writes `pid` to group `rel`'s cgroup.procs. 0 or an errno. */
static int write_pid(unsigned pid, const char *rel) {
    char f[600], text[16];
    snprintf(f, sizeof f, "%s/%s/cgroup.procs", base_abs, rel);
    int len = snprintf(text, sizeof text, "%u\n", pid);
    int fd = open(f, O_WRONLY | O_CLOEXEC);
    int ok = fd >= 0 && write(fd, text, len) == len;
    int e = ok ? 0 : errno;
    if (fd >= 0)
        close(fd);
    return e;
}

/* The system bus (hydra-logind), connected on first use and polled with the session bus. */
static DBusConnection *sysbus;

static DBusConnection *system_bus(void) {
    if (!sysbus) {
        DBusError err;
        dbus_error_init(&err);
        sysbus = dbus_bus_get(DBUS_BUS_SYSTEM, &err);
        if (!sysbus) {
            dbus_error_free(&err);
            return NULL;
        }
        dbus_connection_set_exit_on_disconnect(sysbus, FALSE);
    }
    return sysbus;
}

/* A move hydra-logind is doing for a unit whose job was answered already. */
struct pending_move {
    char name[256];
    unsigned job;
    unsigned long long t0;
};

static void drop_unit(int s);

/* hydra-logind's answer: the job is done, or the unit goes (its processes stayed where they
 * were: the program runs on, outside a scope of its own). */
static void moved_by_logind(DBusPendingCall *pc, void *data) {
    struct pending_move *pm = data;
    DBusMessage *r = dbus_pending_call_steal_reply(pc);
    int ok = r && dbus_message_get_type(r) == DBUS_MESSAGE_TYPE_METHOD_RETURN;
    int s = unit_by_name(pm->name);
    cgtrace("attach by logind %s: %s after %llu ms", pm->name, ok ? "done" : "failed", mono_ms() - pm->t0);
    if (!ok) {
        const char *msg = NULL;
        if (r)
            dbus_message_get_args(r, NULL, DBUS_TYPE_STRING, &msg, DBUS_TYPE_INVALID);
        logmsg("hydra-logind did not move the processes of %s: %s", pm->name, msg ? msg : "no answer");
    }
    if (s >= 0) {
        units[s].pending = 0;
        if (!ok)
            drop_unit(s);
    }
    job_done(pm->job, pm->name, ok ? "done" : "failed");
    if (r)
        dbus_message_unref(r);
    dbus_pending_call_unref(pc);
}

/* Asks hydra-logind (without waiting) to move `n` processes `pids` (at most 16) of this
 * user from its session scope into group `rel` of unit `unit`, whose job `job` was answered;
 * the job ends when it answers. 0, or an errno when the call could not be sent. */
static int attach_by_logind(const unsigned *pids, int n, const char *rel, const char *unit, unsigned job) {
    DBusConnection *sys = system_bus();
    if (!sys)
        return EACCES;
    DBusMessage *q = dbus_message_new_method_call("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
                                                  "HydraAttachToUserGroup");
    dbus_uint32_t p[16];
    for (int i = 0; i < n; i++)
        p[i] = pids[i];
    const dbus_uint32_t *pp = p;
    dbus_message_append_args(q, DBUS_TYPE_STRING, &rel, DBUS_TYPE_ARRAY, DBUS_TYPE_UINT32, &pp, n, DBUS_TYPE_INVALID);
    DBusPendingCall *pc = NULL;
    int ok = dbus_connection_send_with_reply(sys, q, &pc, 5000) && pc;
    dbus_message_unref(q);
    if (!ok)
        return EACCES;
    struct pending_move *pm = calloc(1, sizeof *pm);
    snprintf(pm->name, sizeof pm->name, "%s", unit);
    pm->job = job;
    pm->t0 = mono_ms();
    dbus_pending_call_set_notify(pc, moved_by_logind, pm, free);
    dbus_connection_flush(sys);
    return 0;
}

/* Asks hydra-logind to move process `pid` into group `rel`, waiting for the answer (at
 * most 3 s). 0 or -1. */
static int attach_by_logind_sync(unsigned pid, const char *rel) {
    DBusConnection *sys = system_bus();
    if (!sys)
        return -1;
    DBusMessage *q = dbus_message_new_method_call("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
                                                  "HydraAttachToUserGroup");
    dbus_uint32_t p = pid;
    const dbus_uint32_t *pp = &p;
    dbus_message_append_args(q, DBUS_TYPE_STRING, &rel, DBUS_TYPE_ARRAY, DBUS_TYPE_UINT32, &pp, 1, DBUS_TYPE_INVALID);
    DBusError err;
    dbus_error_init(&err);
    DBusMessage *r = dbus_connection_send_with_reply_and_block(sys, q, 3000, &err);
    dbus_message_unref(q);
    if (!r) {
        if (verbose)
            logmsg("hydra-logind did not move %u into %s: %s", pid, rel, err.message);
        dbus_error_free(&err);
        return -1;
    }
    dbus_message_unref(r);
    return 0;
}

/* Moves the processes of `pids` already in the manager's subtree into group `rel` itself
 * (cgroup v2 delegation); the others (still in the session's scope) are listed in `other`
 * (`*no` of them) for hydra-logind. 0 or an errno (`*bad`: the PID). */
static int move_own(unsigned *pids, int n, const char *rel, unsigned *other, int *no, unsigned *bad) {
    *no = 0;
    for (int i = 0; i < n; i++) {
        if (in_own_tree(pids[i])) {
            int e = write_pid(pids[i], rel);
            if (e == ENOENT) { /* (its directory went meanwhile: made again) */
                mkdirs_rel(rel);
                e = write_pid(pids[i], rel);
            }
            if (e) {
                *bad = pids[i];
                return e;
            }
        } else {
            if (kill((pid_t)pids[i], 0) < 0 && errno == ESRCH) {
                *bad = pids[i];
                return ESRCH;
            }
            other[(*no)++] = pids[i];
        }
    }
    return 0;
}

/* Whether group `rel` has a live process in it or below it (cgroup.events): 1, 0, or -1
 * when there is no such group. */
static int populated(const char *rel) {
    char f[600], line[64];
    snprintf(f, sizeof f, "%s/%s/cgroup.events", base_abs, rel);
    FILE *e = fopen(f, "re");
    if (!e)
        return -1;
    int pop = 1;
    while (fgets(line, sizeof line, e))
        if (!strncmp(line, "populated ", 10))
            pop = atoi(line + 10) != 0;
    fclose(e);
    return pop;
}

/* Sends `sig` to every process of group `rel` (not below it: a scope has no subgroups
 * here). The number signalled. */
static int kill_group(const char *rel, int sig) {
    char f[600];
    snprintf(f, sizeof f, "%s/%s/cgroup.procs", base_abs, rel);
    FILE *p = fopen(f, "re");
    if (!p)
        return 0;
    int pid, n = 0;
    while (fscanf(p, "%d", &pid) == 1)
        if (pid > 1 && pid != getpid() && kill(pid, sig) == 0)
            n++;
    fclose(p);
    return n;
}

/* Removes unit `s` (its group too when it is a scope made here and empty). */
static void drop_unit(int s) {
    struct unit *u = &units[s];
    if (u->scope) {
        char d[600];
        snprintf(d, sizeof d, "%s/%s", base_abs, u->rel);
        if (rmdir(d) < 0 && errno != ENOENT && verbose)
            logmsg("rmdir %s: %s", d, strerror(errno));
    }
    if (verbose)
        logmsg("%s is gone", u->name);
    unit_signal("UnitRemoved", u);
    save_unit(u, 1);
    if (u->has_cfg)
        sd_cfg_free(&u->cfg);
    sv_free(&u->dropins);
    sv_free(&u->dir_wants);
    sv_free(&u->dir_requires);
    u->used = 0;
}

/* Scopes whose processes have all exited go (systemd: an exited scope is collected). */
static void collect(void) {
    for (int i = 0; i < MAX_UNITS; i++)
        if (units[i].used && units[i].scope && !units[i].pending && populated(units[i].rel) != 1)
            drop_unit(i);
}

static int load_unit(const char *name);

/* Takes over the scopes and services found below `rel` (a restarted copy; depth: slices). */
static void adopt(const char *rel, int depth) {
    char d[600];
    snprintf(d, sizeof d, "%s%s%s", base_abs, *rel ? "/" : "", rel);
    DIR *dir = depth > 4 ? NULL : opendir(d);
    if (!dir)
        return;
    struct dirent *e;
    while ((e = readdir(dir))) {
        if (e->d_name[0] == '.' || e->d_type != DT_DIR)
            continue;
        char sub[600];
        snprintf(sub, sizeof sub, "%s%s%s", rel, *rel ? "/" : "", e->d_name);
        size_t n = strlen(e->d_name);
        if (n > 6 && !strcmp(e->d_name + n - 6, ".slice")) {
            adopt(sub, depth + 1);
            continue;
        }
        int scope = name_ok(e->d_name, ".scope");
        if ((!scope && !name_ok(e->d_name, ".service")) || unit_by_name(e->d_name) >= 0)
            continue;
        if (!scope) {
            /* wave22 22-S: a service an earlier copy started: running on, as far as its group
             * holds processes (the session bus' own group is not one of the manager's) */
            if (!strcmp(e->d_name, "dbus.service") || populated(sub) != 1)
                continue;
            int s = load_unit(e->d_name);
            if (s < 0)
                continue;
            snprintf(units[s].rel, sizeof units[s].rel, "%s", sub);
            if (units[s].kind == K_SERVICE && units[s].load == L_LOADED) {
                units[s].phase = P_RUNNING;
                units[s].reached_running = 1;
                set_state(&units[s], S_ACTIVE);
                logmsg("%s: taken over (its processes run on)", e->d_name);
            }
            continue;
        }
        char desc[256] = "", source[256] = "", slice[128] = "", f[512];
        snprintf(f, sizeof f, "%s/%s", state_dir, e->d_name);
        FILE *s = fopen(f, "re");
        if (s) {
            if (fgets(desc, sizeof desc, s))
                desc[strcspn(desc, "\n")] = 0;
            if (fgets(source, sizeof source, s))
                source[strcspn(source, "\n")] = 0;
            if (fgets(slice, sizeof slice, s))
                slice[strcspn(slice, "\n")] = 0;
            fclose(s);
        }
        if (!*slice) {
            const char *last = strrchr(rel, '/');
            snprintf(slice, sizeof slice, "%s", last ? last + 1 : *rel ? rel : "-.slice");
        }
        add_unit(e->d_name, desc, source, slice, sub, 1);
    }
    closedir(dir);
}

/* ---------- StartTransientUnit ---------- */

static DBusMessage *start_transient(DBusMessage *m) {
    DBusMessageIter it, arr, st, var, a2;
    const char *name = NULL, *mode = NULL;
    if (!dbus_message_iter_init(m, &it) || dbus_message_iter_get_arg_type(&it) != DBUS_TYPE_STRING)
        return error(m, DBUS_ERROR_INVALID_ARGS, "expected (ssa(sv)a(sa(sv)))");
    dbus_message_iter_get_basic(&it, &name);
    if (!dbus_message_iter_next(&it) || dbus_message_iter_get_arg_type(&it) != DBUS_TYPE_STRING)
        return error(m, DBUS_ERROR_INVALID_ARGS, "expected (ssa(sv)a(sa(sv)))");
    dbus_message_iter_get_basic(&it, &mode);
    if (!dbus_message_iter_next(&it) || dbus_message_iter_get_arg_type(&it) != DBUS_TYPE_ARRAY)
        return error(m, DBUS_ERROR_INVALID_ARGS, "expected (ssa(sv)a(sa(sv)))");
    if (name_ok(name, ".service"))
        return error(m, "org.freedesktop.DBus.Error.NotSupported", "Hydra's user manager makes scopes only (Version " VERSION ")");
    if (!name_ok(name, ".scope"))
        return error(m, DBUS_ERROR_INVALID_ARGS, "Invalid unit name or type: %s", name);
    if (unit_by_name(name) >= 0)
        return error(m, "org.freedesktop.systemd1.UnitExists", "Unit %s already exists.", name);
    const char *desc = "", *source = "", *slice = "";
    unsigned pids[16];
    int npids = 0;
    dbus_message_iter_recurse(&it, &arr);
    for (; dbus_message_iter_get_arg_type(&arr) == DBUS_TYPE_STRUCT; dbus_message_iter_next(&arr)) {
        const char *key;
        dbus_message_iter_recurse(&arr, &st);
        if (dbus_message_iter_get_arg_type(&st) != DBUS_TYPE_STRING)
            continue;
        dbus_message_iter_get_basic(&st, &key);
        dbus_message_iter_next(&st);
        if (dbus_message_iter_get_arg_type(&st) != DBUS_TYPE_VARIANT)
            continue;
        dbus_message_iter_recurse(&st, &var);
        int t = dbus_message_iter_get_arg_type(&var);
        if (t == DBUS_TYPE_STRING && !strcmp(key, "Description"))
            dbus_message_iter_get_basic(&var, &desc);
        else if (t == DBUS_TYPE_STRING && !strcmp(key, "SourcePath"))
            dbus_message_iter_get_basic(&var, &source);
        else if (t == DBUS_TYPE_STRING && !strcmp(key, "Slice"))
            dbus_message_iter_get_basic(&var, &slice);
        else if (t == DBUS_TYPE_ARRAY && !strcmp(key, "PIDs")) {
            dbus_message_iter_recurse(&var, &a2);
            for (; dbus_message_iter_get_arg_type(&a2) == DBUS_TYPE_UINT32 && npids < 16; dbus_message_iter_next(&a2)) {
                dbus_uint32_t p;
                dbus_message_iter_get_basic(&a2, &p);
                pids[npids++] = p;
            }
        } else if (verbose)
            logmsg("%s: property %s ignored", name, key);
    }
    if (npids == 0)
        return error(m, DBUS_ERROR_INVALID_ARGS, "Scope %s has no PIDs.", name);
    char srel[256], rel[400];
    if (slice_rel(slice, srel, sizeof srel) < 0)
        return error(m, DBUS_ERROR_INVALID_ARGS, "Invalid slice: %s", slice);
    snprintf(rel, sizeof rel, "%s%s%s", srel, *srel ? "/" : "", name);
    mkdirs_rel(rel);
    for (int i = 0; i < npids; i++)
        if (!pids[i] && !(pids[i] = sender_pid(m)))
            return error(m, "org.freedesktop.DBus.Error.UnixProcessIdUnknown", "Unknown caller for scope %s", name);
    unsigned bad = 0, other[16];
    int no = 0;
    cgtrace("scope %s: moving %d", name, npids);
    int e = move_own(pids, npids, rel, other, &no, &bad);
    cgtrace("scope %s: own moved (%d), %d for logind", name, e, no);
    if (e) {
        char d[600];
        snprintf(d, sizeof d, "%s/%s", base_abs, rel);
        rmdir(d);
        return error(m, e == ESRCH ? "org.freedesktop.DBus.Error.UnixProcessIdUnknown" : DBUS_ERROR_ACCESS_DENIED,
                     "Failed to add PID %u to scope %s: %s", bad, name, strerror(e));
    }
    int s = add_unit(name, desc, source, slice, rel, 1);
    if (s < 0)
        return error(m, DBUS_ERROR_LIMITS_EXCEEDED, "too many units");
    save_unit(&units[s], 0);
    if (verbose)
        logmsg("%s (%s): %d process(es), mode %s", name, units[s].desc, npids, mode);
    unit_signal("UnitNew", &units[s]);
    /* Answered at once (the caller's new process waits for this answer); the processes
     * still in the session's scope are moved by hydra-logind meanwhile, and the job ends when
     * that is done (JobRemoved) */
    unsigned job = reply_job_started(m, name);
    cgtrace("scope %s: answered", name);
    if (!no) {
        job_done(job, name, "done");
    } else {
        units[s].pending = 1;
        if (attach_by_logind(other, no, rel, name, job) != 0) {
            logmsg("cannot ask hydra-logind to move the processes of %s", name);
            units[s].pending = 0;
            drop_unit(s);
            job_done(job, name, "failed");
        }
    }
    return NULL;
}

/* =========================================================================================
 * wave22 22-S: user units
 * ========================================================================================= */

static const char *home_dir(void) {
    if (sysmode)
        return "/root";
    const char *h = getenv("HOME");
    if (h && *h)
        return h;
    struct passwd *pw = getpwuid(my_uid);
    return pw ? pw->pw_dir : "/";
}

/* systemd's user unit search path, highest priority first. */
static int search_path(char dirs[][300], int max) {
    if (sysmode) {
        /* (systemd's system search path) */
        static const char *const sys[] = {"/etc/systemd/system.control", "/run/systemd/transient", "/run/systemd/generator.early",
                                          "/etc/systemd/system", "/etc/systemd/system.attached", "/run/systemd/system",
                                          "/run/systemd/system.attached", "/run/systemd/generator", "/usr/local/lib/systemd/system",
                                          "/usr/lib/systemd/system", "/run/systemd/generator.late", NULL};
        int n = 0;
        for (int i = 0; sys[i] && n < max; i++)
            snprintf(dirs[n++], 300, "%s", sys[i]);
        /* (/lib is /usr/lib on Ubuntu; a separate /lib counts too) */
        char t[PATH_MAX];
        if (n < max && realpath("/lib/systemd/system", t) && strcmp(t, "/usr/lib/systemd/system"))
            snprintf(dirs[n++], 300, "/lib/systemd/system");
        return n;
    }
    const char *home = home_dir();
    const char *xc = getenv("XDG_CONFIG_HOME"), *xd = getenv("XDG_DATA_HOME");
    char cfg[260], data[260];
    snprintf(cfg, sizeof cfg, "%s", xc && *xc ? xc : "");
    if (!*cfg)
        snprintf(cfg, sizeof cfg, "%s/.config", home);
    snprintf(data, sizeof data, "%s", xd && *xd ? xd : "");
    if (!*data)
        snprintf(data, sizeof data, "%s/.local/share", home);
    int n = 0;
#define ADD(...)                                          \
    do {                                                  \
        if (n < max)                                      \
            snprintf(dirs[n++], 300, __VA_ARGS__);        \
    } while (0)
    ADD("%s/systemd/user.control", cfg);
    ADD("%s/systemd/user.control", runtime_dir);
    ADD("%s/systemd/transient", runtime_dir);
    ADD("%s/systemd/user", cfg);
    const char *xcd = getenv("XDG_CONFIG_DIRS");
    char tmp[1024];
    snprintf(tmp, sizeof tmp, "%s", xcd && *xcd ? xcd : "/etc/xdg");
    for (char *t = strtok(tmp, ":"); t; t = strtok(NULL, ":"))
        ADD("%s/systemd/user", t);
    ADD("/etc/systemd/user");
    ADD("%s/systemd/user", runtime_dir);
    ADD("/run/systemd/user");
    ADD("%s/systemd/user", data);
    const char *xdd = getenv("XDG_DATA_DIRS");
    snprintf(tmp, sizeof tmp, "%s", xdd && *xdd ? xdd : "/usr/local/share:/usr/share");
    for (char *t = strtok(tmp, ":"); t; t = strtok(NULL, ":"))
        ADD("%s/systemd/user", t);
    ADD("/usr/local/lib/systemd/user");
    ADD("/usr/lib/systemd/user");
#undef ADD
    /* (a directory named twice counts once, at its first place) */
    for (int i = 1; i < n; i++)
        for (int j = 0; j < i; j++)
            if (!strcmp(dirs[i], dirs[j])) {
                memmove(dirs[i], dirs[i + 1], sizeof dirs[0] * (n - i - 1));
                n--;
                i--;
                break;
            }
    return n;
}

static char *read_file(const char *path, size_t max) {
    FILE *f = fopen(path, "re");
    if (!f)
        return NULL;
    char *buf = malloc(max + 1);
    size_t n = fread(buf, 1, max, f);
    fclose(f);
    buf[n] = 0;
    return buf;
}

static void spec_ctx(const struct unit *u, struct sd_spec *sp, char *bufs, size_t blen) {
    /* (strings in `bufs`: uid, gid, group, host, machine id, boot id, kernel, config, state,
     * cache; 10 parts of blen/10) */
    size_t part = blen / 10;
    char *b[10];
    for (int i = 0; i < 10; i++)
        b[i] = bufs + i * part;
    struct passwd *pw = getpwuid(my_uid);
    snprintf(b[0], part, "%u", my_uid);
    snprintf(b[1], part, "%u", pw ? (unsigned)pw->pw_gid : my_uid);
    struct group *gr = pw ? getgrgid(pw->pw_gid) : NULL;
    snprintf(b[2], part, "%s", gr ? gr->gr_name : "");
    if (gethostname(b[3], part) < 0)
        b[3][0] = 0;
    char *id = read_file("/etc/machine-id", 64);
    snprintf(b[4], part, "%.32s", id ? id : "");
    free(id);
    id = read_file("/proc/sys/kernel/random/boot_id", 64);
    b[5][0] = 0;
    for (size_t i = 0, o = 0; id && id[i] && o + 1 < part; i++)
        if (isxdigit((unsigned char)id[i]))
            b[5][o++] = id[i], b[5][o] = 0;
    free(id);
    struct utsname un;
    snprintf(b[6], part, "%s", uname(&un) == 0 ? un.release : "");
    const char *home = home_dir();
    const char *x = getenv("XDG_CONFIG_HOME");
    if (x && *x)
        snprintf(b[7], part, "%s", x);
    else
        snprintf(b[7], part, "%s/.config", home);
    x = getenv("XDG_STATE_HOME");
    if (x && *x)
        snprintf(b[8], part, "%s", x);
    else
        snprintf(b[8], part, "%s/.local/state", home);
    x = getenv("XDG_CACHE_HOME");
    if (x && *x)
        snprintf(b[9], part, "%s", x);
    else
        snprintf(b[9], part, "%s/.cache", home);
    if (sysmode) {
        snprintf(b[7], part, "/etc");
        snprintf(b[8], part, "/var/lib");
        snprintf(b[9], part, "/var/cache");
    }
    memset(sp, 0, sizeof *sp);
    sp->name = u->name;
    sp->home = home;
    sp->user = pw ? pw->pw_name : b[0];
    sp->uid = b[0];
    sp->gid = b[1];
    sp->group = b[2];
    sp->shell = pw ? pw->pw_shell : "/bin/sh";
    sp->runtime = runtime_dir;
    sp->config = b[7];
    sp->state = b[8];
    sp->cache = b[9];
    sp->host = b[3];
    sp->machine_id = b[4];
    sp->boot_id = b[5];
    sp->kernel = b[6];
    sp->fragment = u->fragment;
}

static int cmp_str(const void *a, const void *b) {
    const char *const *x = a, *const *y = b;
    const char *xb = strrchr(*x, '/'), *yb = strrchr(*y, '/');
    return strcmp(xb ? xb + 1 : *x, yb ? yb + 1 : *y);
}

/* Adds the names in directory `d` (links or files of valid unit names) to `l`. */
static void dir_names(const char *d, struct strv *l) {
    DIR *dir = opendir(d);
    if (!dir)
        return;
    struct dirent *e;
    while ((e = readdir(dir)))
        if (e->d_name[0] != '.' && sd_name_valid(e->d_name))
            sv_add_unique(l, e->d_name);
    closedir(dir);
}

static void user_unsupported(struct unitcfg *c);
static void alias_of(const char *name, char *out, size_t len);
static void unit_rel(struct unit *u);
/* (sdsystem.h, wave 25) */
static void classify(struct unit *u);
static int sys_boot_skipped(const char *name);
static int sys_condition(const char *k, const char *v);
static void read_strv_arg(DBusMessageIter *it, struct strv *out);

/* Finds and reads unit `u`'s files (fragment, drop-ins, .wants/.requires) into its
 * settings, replacing what it had. */
static void read_unit_files(struct unit *u) {
    char dirs[32][300];
    int nd = search_path(dirs, 32);
    char tmpl[256], inst[256];
    int is_inst = sd_instance_of(u->name, tmpl, sizeof tmpl, inst, sizeof inst);
    if (u->has_cfg)
        sd_cfg_free(&u->cfg);
    sd_cfg_init(&u->cfg);
    u->has_cfg = 1;
    sv_free(&u->dropins);
    sv_free(&u->dir_wants);
    sv_free(&u->dir_requires);
    u->fragment[0] = 0;
    u->load_error[0] = 0;
    u->load = L_NOT_FOUND;
    u->mtime = 0;
    /* the fragment: the first file of the name (or the template's) */
    const char *names[2] = {u->name, is_inst ? tmpl : NULL};
    for (int k = 0; k < 2 && u->load == L_NOT_FOUND && names[k]; k++)
        for (int i = 0; i < nd; i++) {
            char f[600];
            struct stat st;
            snprintf(f, sizeof f, "%s/%s", dirs[i], names[k]);
            if (lstat(f, &st) < 0)
                continue;
            char target[600];
            ssize_t tl = S_ISLNK(st.st_mode) ? readlink(f, target, sizeof target - 1) : -1;
            if (tl >= 0) {
                target[tl] = 0;
                if (!strcmp(target, "/dev/null")) {
                    u->load = L_MASKED;
                    snprintf(u->fragment, sizeof u->fragment, "%s", f);
                    break;
                }
            }
            if (stat(f, &st) < 0 || !S_ISREG(st.st_mode))
                continue;
            snprintf(u->fragment, sizeof u->fragment, "%s", f);
            u->mtime = st.st_mtime;
            u->load = L_LOADED;
            break;
        }
    if (u->load != L_LOADED) {
        /* (a target with no file of its own is still a target, as systemd's built-in ones) */
        return;
    }
    /* drop-ins: NAME.d/ (and the template's, and the type's: service.d/), each file name
     * once (the first directory's), applied in name order */
    struct strv files = {0}, seen = {0};
    char typed[64];
    snprintf(typed, sizeof typed, "%s.d", sd_suffix(u->name));
    const char *dnames[3] = {u->name, is_inst ? tmpl : NULL, NULL};
    for (int i = 0; i < nd; i++) {
        for (int k = 0; k < 3; k++) {
            char d[600];
            if (k == 2)
                snprintf(d, sizeof d, "%s/%s", dirs[i], typed);
            else if (dnames[k])
                snprintf(d, sizeof d, "%s/%s.d", dirs[i], dnames[k]);
            else
                continue;
            DIR *dir = opendir(d);
            if (!dir)
                continue;
            struct dirent *e;
            while ((e = readdir(dir))) {
                size_t n = strlen(e->d_name);
                if (n < 6 || strcmp(e->d_name + n - 5, ".conf") || sv_has(&seen, e->d_name) || !sd_utf8_valid(e->d_name))
                    continue;
                sv_add(&seen, e->d_name);
                char f[900];
                snprintf(f, sizeof f, "%s/%s", d, e->d_name);
                sv_add(&files, f);
            }
            closedir(dir);
        }
    }
    sv_free(&seen);
    if (files.n > 1)
        qsort(files.v, files.n, sizeof(char *), cmp_str);
    struct sd_spec sp;
    char bufs[2000];
    spec_ctx(u, &sp, bufs, sizeof bufs);
    char err[300];
    char *text = read_file(u->fragment, 1 << 20);
    if (text && sd_parse_text(&u->cfg, text, &sp, err, sizeof err) > 0)
        snprintf(u->load_error, sizeof u->load_error, "%s: %s", u->fragment, err);
    free(text);
    for (int i = 0; i < files.n; i++) {
        text = read_file(files.v[i], 1 << 20);
        if (text && sd_parse_text(&u->cfg, text, &sp, err, sizeof err) > 0 && !u->load_error[0])
            snprintf(u->load_error, sizeof u->load_error, "%s: %s", files.v[i], err);
        free(text);
        sv_add(&u->dropins, files.v[i]);
    }
    sv_free(&files);
    sd_utf8_cut(u->load_error); /* (its quoted value may have been cut short) */
    for (int i = 0; i < nd; i++) {
        char d[600];
        for (int k = 0; k < 2; k++) {
            if (!names[k])
                continue;
            snprintf(d, sizeof d, "%s/%s.wants", dirs[i], names[k]);
            dir_names(d, &u->dir_wants);
            snprintf(d, sizeof d, "%s/%s.requires", dirs[i], names[k]);
            dir_names(d, &u->dir_requires);
        }
    }
    if (u->cfg.description) {
        snprintf(u->desc, sizeof u->desc, "%s", u->cfg.description);
        sd_utf8_cut(u->desc);
    }
    if (u->load_error[0])
        logmsg("%s", u->load_error);
    if (u->kind == K_SERVICE && u->cfg.exec_start.n == 0 && !(u->cfg.type == SD_ONESHOT)) {
        snprintf(u->load_error, sizeof u->load_error, "%s has no ExecStart= setting", u->name);
        u->load = L_BAD;
    }
    if (sysmode && u->kind == K_SOCKET && u->cfg.listen.n == 0) {
        snprintf(u->load_error, sizeof u->load_error, "%s has no Listen setting (ListenStream=, ...)", u->name);
        u->load = L_BAD;
    }
    if (!sysmode)
        user_unsupported(&u->cfg);
}

/* wave25 25-S: the system unit settings the user manager does not apply are logged at each
 * start as ignored (as before this wave, when the parser did not know them). */
static void user_unsupported(struct unitcfg *c) {
    struct {
        const char *k;
        int set;
    } l[] = {{"User", c->user != NULL}, {"Group", c->group != NULL}, {"SupplementaryGroups", c->supplementary_groups.n > 0},
             {"DynamicUser", c->dynamic_user}, {"PrivateTmp", c->private_tmp}, {"ProtectSystem", c->protect_system},
             {"ProtectHome", c->protect_home}, {"ReadOnlyPaths", c->read_only_paths.n > 0},
             {"ReadWritePaths", c->read_write_paths.n > 0}, {"InaccessiblePaths", c->inaccessible_paths.n > 0},
             {"CapabilityBoundingSet", c->cap_bounding_set}, {"AmbientCapabilities", c->cap_ambient != 0},
             {"OOMScoreAdjust", c->oom_set}, {"RuntimeDirectory", c->dirs[0].n > 0}, {"StateDirectory", c->dirs[1].n > 0},
             {"CacheDirectory", c->dirs[2].n > 0}, {"LogsDirectory", c->dirs[3].n > 0},
             {"ConfigurationDirectory", c->dirs[4].n > 0}, {"PassEnvironment", c->pass_environment.n > 0},
             {"UnsetEnvironment", c->unset_environment.n > 0}};
    for (size_t i = 0; i < sizeof l / sizeof *l; i++)
        if (l[i].set)
            sv_add_unique(&c->ignored, l[i].k);
    for (int i = 0; i < c->unenforced.n; i++)
        sv_add_unique(&c->ignored, c->unenforced.v[i]);
    for (int i = 0; i < SD_NLIMITS; i++)
        if (c->limits[i].set) {
            char k[32];
            snprintf(k, sizeof k, "Limit%s", sd_limit_names[i]);
            sv_add_unique(&c->ignored, k);
        }
}

/* wave25 25-S (system mode): the unit an alias names (a link whose file has another unit
 * name: default.target -> graphical.target, display-manager.service -> sddm.service), into
 * `out`; `name` itself if it is none. */
static void alias_of(const char *name, char *out, size_t len) {
    char cur[256];
    snprintf(cur, sizeof cur, "%s", name);
    char dirs[32][300];
    int nd = search_path(dirs, 32);
    for (int depth = 0; depth < 4; depth++) {
        int moved = 0;
        for (int i = 0; i < nd; i++) {
            char f[600], t[600];
            struct stat st;
            snprintf(f, sizeof f, "%s/%s", dirs[i], cur);
            if (lstat(f, &st) < 0)
                continue;
            ssize_t n = S_ISLNK(st.st_mode) ? readlink(f, t, sizeof t - 1) : -1;
            if (n > 0) {
                t[n] = 0;
                const char *b = strrchr(t, '/');
                b = b ? b + 1 : t;
                /* (a template behind an instance's link is no alias; nor /dev/null: masked) */
                if (strcmp(b, cur) && strcmp(t, "/dev/null") && sd_name_valid(b) && !strcmp(sd_suffix(b), sd_suffix(cur)) &&
                    !strstr(b, "@.")) {
                    snprintf(cur, sizeof cur, "%s", b);
                    moved = 1;
                }
            }
            break;
        }
        if (!moved)
            break;
    }
    snprintf(out, len, "%s", cur);
}

/* The group of unit `u`: app.slice/NAME (user), SLICE/NAME with Slice= or system.slice
 * (system). */
static void unit_rel(struct unit *u) {
    if (!sysmode || u->kind == K_SCOPE || u->scope)
        return;
    char sl[300] = "";
    const char *slice = u->has_cfg && u->cfg.slice ? u->cfg.slice : "system.slice";
    if (slice_rel(slice, sl, sizeof sl) < 0 || !*sl)
        snprintf(sl, sizeof sl, "system.slice");
    snprintf(u->slice, sizeof u->slice, "%s", slice);
    snprintf(u->rel, sizeof u->rel, "%s/%s", sl, u->name);
}

/* Finds unit `name`, reading its files the first time (and again when they changed while it
 * is not running). Its index, or -1 for a bad name or a full table. */
static int test_no_reread; /* (tests/hydra-systemd-system: units made from text stay as made) */

static int load_unit(const char *name) {
    if (!sd_name_valid(name))
        return -1;
    char canon[256];
    if (sysmode) {
        alias_of(name, canon, sizeof canon);
        name = canon;
    }
    int s = unit_by_name(name);
    if (s >= 0) {
        struct unit *u = &units[s];
        if (u->kind == K_SCOPE)
            return s;
        /* (read again while idle: no daemon-reload is needed after an edit, since
         * systemctl's enable and edit ran without a manager to tell) */
        if ((u->state == S_INACTIVE || u->state == S_FAILED) && u->job == J_NONE && u->phase == P_NONE && !test_no_reread)
            read_unit_files(u);
        return s;
    }
    s = add_unit(name, name, "", "app.slice", "", 0);
    if (s < 0)
        return -1;
    struct unit *u = &units[s];
    char rel[400];
    snprintf(rel, sizeof rel, "app.slice/%s", name);
    snprintf(u->rel, sizeof u->rel, "%s", rel);
    if (u->kind != K_SCOPE)
        read_unit_files(u);
    if (sysmode) {
        unit_rel(u);
        classify(u);
    }
    unit_signal("UnitNew", u);
    return s;
}

/* "enabled", "disabled", "static", "masked", "linked", "generated" or "" for unit `u`. */
static void unit_file_state(const struct unit *u, char *out, size_t len) {
    if (u->load == L_MASKED) {
        snprintf(out, len, "masked");
        return;
    }
    if (u->load != L_LOADED) {
        snprintf(out, len, "%s", "");
        return;
    }
    char dirs[32][300];
    int nd = search_path(dirs, 32);
    struct strv *targets[2] = {(struct strv *)&u->cfg.wantedby, (struct strv *)&u->cfg.requiredby};
    for (int t = 0; t < 2; t++)
        for (int i = 0; i < targets[t]->n; i++)
            for (int d = 0; d < nd; d++) {
                char f[900];
                struct stat st;
                snprintf(f, sizeof f, "%s/%s.%s/%s", dirs[d], targets[t]->v[i], t ? "requires" : "wants", u->name);
                if (lstat(f, &st) == 0) {
                    snprintf(out, len, "enabled");
                    return;
                }
            }
    /* (a link in a .wants of a target not named in [Install] still makes it enabled) */
    snprintf(out, len, "%s", u->cfg.has_install && (u->cfg.wantedby.n || u->cfg.requiredby.n || u->cfg.alias.n) ? "disabled" : "static");
}

/* ---------- the unit's log ---------- */

/* The unit's log file (made and kept under LOG_MAX: the older half goes to NAME.log.old). */
static void log_file(const struct unit *u, char *out, size_t len) {
    snprintf(out, len, "%s/%s.log", log_dir, u->name);
}

static void ulog(const struct unit *u, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void ulog(const struct unit *u, const char *fmt, ...) {
    char f[600], msg[700], when[64], host[128] = "";
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(when, sizeof when, "%b %d %H:%M:%S", &tm);
    gethostname(host, sizeof host - 1);
    log_file(u, f, sizeof f);
    mkdir(log_dir, 0700);
    FILE *o = fopen(f, "ae");
    if (o) {
        fprintf(o, "%s %s systemd[%d]: %s\n", when, host, (int)getpid(), msg);
        fclose(o);
    }
    if (verbose)
        logmsg("%s: %s", u->name, msg);
}

static void rotate_log(const struct unit *u) {
    char f[600], old[620];
    struct stat st;
    log_file(u, f, sizeof f);
    if (stat(f, &st) == 0 && st.st_size > LOG_MAX) {
        snprintf(old, sizeof old, "%s.old", f);
        rename(f, old);
    }
}

/* The log of a unit whose processes run (they write to it with O_APPEND): over LOG_MAX, its
 * last LOG_MAX bytes go to NAME.log.old and the file is emptied in place, so the writers go
 * on at its new end (a copy and truncate; lines written in between may be lost). Looked at
 * from tick(), every 2 s at most. */
static void rotate_running_log(const struct unit *u) {
    char f[600], old[620], tmp[630];
    struct stat st;
    log_file(u, f, sizeof f);
    if (stat(f, &st) < 0 || st.st_size <= LOG_MAX)
        return;
    snprintf(old, sizeof old, "%s.old", f);
    snprintf(tmp, sizeof tmp, "%s.old.tmp", f);
    int in = open(f, O_RDONLY | O_CLOEXEC);
    int out = in < 0 ? -1 : open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (in >= 0 && out >= 0 && lseek(in, st.st_size - LOG_MAX, SEEK_SET) >= 0) {
        char buf[65536];
        ssize_t n;
        off_t left = LOG_MAX;
        while (left > 0 && (n = read(in, buf, left < (off_t)sizeof buf ? (size_t)left : sizeof buf)) > 0) {
            if (write(out, buf, (size_t)n) != n)
                break;
            left -= n;
        }
        if (rename(tmp, old) == 0 && truncate(f, 0) < 0 && verbose)
            logmsg("truncate %s: %s", f, strerror(errno));
    }
    if (in >= 0)
        close(in);
    if (out >= 0)
        close(out);
    unlink(tmp);
}

/* ---------- state ---------- */

static const char *sub_state(const struct unit *u) {
    if (u->kind == K_SCOPE)
        return "running";
    if (u->hclass == HC_PROVIDED && u->state == S_ACTIVE)
        return u->kind == K_SERVICE ? "running" : u->kind == K_SOCKET ? "listening" : "active";
    if (u->kind == K_SOCKET)
        return u->state == S_ACTIVE ? (u->nsock ? "listening" : "active") : u->state == S_FAILED ? "failed" : "dead";
    if (u->kind != K_SERVICE)
        return u->state == S_ACTIVE ? "active" : u->state == S_FAILED ? "failed" : "dead";
    switch (u->phase) {
    case P_PRE: return "start-pre";
    case P_MAIN: return "start";
    case P_POST: return "start-post";
    case P_RUNNING:
        return u->main_pid || (u->cfg.type == SD_FORKING && populated(u->rel) == 1) ? "running" : "exited";
    case P_RELOAD: return "reload";
    case P_STOP: return "stop";
    case P_SIGTERM: return u->job == J_STOP || u->job == J_RESTART ? "stop-sigterm" : "final-sigterm";
    case P_SIGKILL: return u->job == J_STOP || u->job == J_RESTART ? "stop-sigkill" : "final-sigkill";
    case P_STOPPOST: return "stop-post";
    case P_AUTORESTART: return "auto-restart";
    default: return u->state == S_FAILED ? "failed" : "dead";
    }
}

static void set_state(struct unit *u, int state) {
    if (u->state == state) {
        props_changed_signal(u);
        return;
    }
    unsigned long long rt = real_us(), mo = mono_us();
    int was_active = u->state == S_ACTIVE || u->state == S_RELOADING, now_active = state == S_ACTIVE || state == S_RELOADING;
    int was_inactive = u->state == S_INACTIVE || u->state == S_FAILED, now_inactive = state == S_INACTIVE || state == S_FAILED;
    if (!was_active && now_active)
        u->ts_active_enter = rt, u->tm_active_enter = mo;
    if (was_active && !now_active)
        u->ts_active_exit = rt, u->tm_active_exit = mo;
    if (!was_inactive && now_inactive)
        u->ts_inactive_enter = rt, u->tm_inactive_enter = mo;
    if (was_inactive && !now_inactive)
        u->ts_inactive_exit = rt, u->tm_inactive_exit = mo;
    u->ts_state = rt;
    u->tm_state = mo;
    u->state = state;
    props_changed_signal(u);
}

/* ---------- jobs ---------- */

static void finish_job(struct unit *u, const char *result) {
    if (u->job == J_NONE)
        return;
    unsigned id = u->job_id;
    int failed = strcmp(result, "done") && strcmp(result, "skipped");
    u->job = J_NONE;
    u->job_waiting = 0;
    u->stop_after = 0;
    if (failed)
        u->txn_failed = 1;
    if (verbose)
        logmsg("job %u %s: %s", id, u->name, result);
    job_done(id, u->name, result);
}

/* Gives unit `u` job `type` in transaction `txn` (a job it had is replaced: canceled). The
 * job's id. */
static unsigned add_job(struct unit *u, int type, unsigned txn, int manual) {
    if (u->job != J_NONE && u->job != type && !u->job_waiting && (type == J_START || type == J_RELOAD)) {
        /* A job that has begun is never overwritten by a start or reload (its JobRemoved
         * would be lost and the old processes orphaned). A start meeting a stop under way
         * becomes a restart once the stop is done: the stop job is canceled (JobRemoved), and
         * the restart job finishes when the unit runs again. Otherwise the start (or reload)
         * merges into the job under way, as in systemd. */
        if (type == J_START && u->job == J_STOP) {
            finish_job(u, "canceled");
            u->job = J_RESTART;
            u->job_id = next_job++;
            u->job_waiting = 0; /* (its stop half is the stop already running) */
            u->stop_after = 0;
            u->txn = txn;
            u->txn_failed = 0;
            u->manual = manual;
            job_new_signal(u->job_id, u->name);
        }
        return u->job_id;
    }
    if (u->job != J_NONE && u->job != type) {
        /* (a stop meets a start that has not finished: the start is canceled) */
        if (u->job_waiting || type == J_STOP || type == J_RESTART)
            finish_job(u, "canceled");
    }
    if (u->job == type && u->job_waiting) {
        u->txn = txn;
        return u->job_id;
    }
    if (u->job == type)
        return u->job_id;
    u->job = type;
    u->job_id = next_job++;
    u->job_waiting = 1;
    u->txn = txn;
    u->txn_failed = 0;
    u->manual = manual;
    u->stop_after = 0;
    job_new_signal(u->job_id, u->name);
    return u->job_id;
}

/* The names unit `u` pulls in when it starts: (requires 1) Requires, BindsTo, Requisite,
 * NAME.requires/; (requires 0) Wants, NAME.wants/. */
static void pulled(const struct unit *u, int requires, struct strv *out) {
    if (!u->has_cfg)
        return;
    const struct strv *ls[3];
    int n = 0;
    if (requires) {
        ls[n++] = &u->cfg.requires;
        ls[n++] = &u->cfg.bindsto;
        ls[n++] = &u->dir_requires;
    } else {
        ls[n++] = &u->cfg.wants;
        ls[n++] = &u->dir_wants;
    }
    for (int i = 0; i < n; i++)
        for (int k = 0; k < ls[i]->n; k++)
            sv_add_unique(out, ls[i]->v[k]);
}

/* Adds start jobs for unit `s` and what it pulls in (recursively). `login`: the login's
 * start, which leaves the units the session starts otherwise alone. -1 with `err` if a
 * required unit cannot be found. */
static int add_start_jobs(int s, unsigned txn, int login, int depth, int manual, char *err, size_t errlen) {
    struct unit *u = &units[s];
    if (depth > 32)
        return 0;
    if (u->job != J_NONE && u->txn == txn)
        return 0;
    if (u->load == L_MASKED) {
        if (manual) {
            snprintf(err, errlen, "Unit %s is masked.", u->name);
            return -1;
        }
        return 0;
    }
    if (u->load == L_NOT_FOUND) {
        snprintf(err, errlen, "Unit %s not found.", u->name);
        return -1;
    }
    if (u->load == L_BAD) {
        snprintf(err, errlen, "Unit %s has a bad unit file setting.", u->name);
        return -1;
    }
    int active = u->state == S_ACTIVE || u->state == S_RELOADING;
    if (active && u->job == J_NONE && !manual && depth > 0)
        return 0; /* (running already: nothing to do; its own deps were pulled in then) */
    add_job(u, J_START, txn, manual);
    for (int req = 1; req >= 0; req--) {
        struct strv l = {0};
        pulled(u, req, &l);
        for (int i = 0; i < l.n; i++) {
            if (!sd_name_valid(l.v[i]) || (login && (sysmode ? sys_boot_skipped(l.v[i]) : sd_login_skipped(l.v[i], &login_skip))))
                continue;
            int d = load_unit(l.v[i]);
            if (d < 0)
                continue;
            char e2[300];
            if (add_start_jobs(d, txn, login, depth + 1, 0, e2, sizeof e2) < 0 && req) {
                /* (a Wants= that is missing is fine; a Requires= is not) */
                snprintf(err, errlen, "%s", e2);
                sv_free(&l);
                return -1;
            }
        }
        sv_free(&l);
    }
    return 0;
}

/* Adds stop jobs for unit `s` and the units that need it (Requires=, BindsTo=, PartOf=
 * naming it, or its .requires links). */
static void add_stop_jobs(int s, unsigned txn, int depth, int manual) {
    struct unit *u = &units[s];
    if (depth > 32 || (u->job == J_STOP && u->txn == txn))
        return;
    add_job(u, J_STOP, txn, manual);
    if (u->hclass == HC_PROVIDED)
        return; /* (nothing stops: what needs it goes on) */
    for (int i = 0; i < MAX_UNITS; i++) {
        struct unit *v = &units[i];
        if (!v->used || i == s || !v->has_cfg || (v->state == S_INACTIVE || v->state == S_FAILED))
            continue;
        if (sv_has(&v->cfg.requires, u->name) || sv_has(&v->cfg.bindsto, u->name) || sv_has(&v->cfg.partof, u->name) ||
            sv_has(&v->dir_requires, u->name))
            add_stop_jobs(i, txn, depth + 1, 0);
    }
}

static void begin_start(struct unit *u);
static void begin_stop(struct unit *u, const char *result);
static void begin_reload(struct unit *u);

/* Whether unit `u`'s waiting job may begin: no unit it is ordered after has a start job still
 * to finish (a start), no unit ordered after it has a stop job still to finish (a stop). */
/* Whether unit `a` is ordered after unit `b`: After=/Before=, and (system mode) a service
 * after the socket units that activate it, as systemd adds. */
static int ordered_after(const struct unit *a, const struct unit *b) {
    if (sd_after(a->has_cfg ? &a->cfg : NULL, a->name, b->has_cfg ? &b->cfg : NULL, b->name))
        return 1;
    if (sysmode && b->kind == K_SOCKET && a->kind == K_SERVICE) {
        if (b->has_cfg && b->cfg.service)
            return !strcmp(b->cfg.service, a->name);
        size_t n = strlen(b->name) - 7, m = strlen(a->name) - 8;
        return n == m && !strncmp(a->name, b->name, n);
    }
    return 0;
}

static int job_ready(const struct unit *u) {
    for (int i = 0; i < MAX_UNITS; i++) {
        const struct unit *v = &units[i];
        if (!v->used || v == u || v->job == J_NONE)
            continue;
        if ((u->job == J_START || (u->job == J_RESTART && u->stop_after)) && (v->job == J_START || v->job == J_RESTART) &&
            ordered_after(u, v))
            return 0;
        if ((u->job == J_STOP || (u->job == J_RESTART && !u->stop_after)) && (v->job == J_STOP || v->job == J_RESTART) &&
            ordered_after(v, u))
            return 0;
    }
    return 1;
}

/* Begins every waiting job whose turn it is. */
static void run_jobs(void) {
    for (int pass = 0; pass < 4; pass++) {
        int begun = 0, waiting = 0, running = 0;
        for (int i = 0; i < MAX_UNITS; i++) {
            struct unit *u = &units[i];
            if (!u->used || u->job == J_NONE)
                continue;
            if (!u->job_waiting || (u->job == J_START && u->phase >= P_STOP && u->phase <= P_STOPPOST)) {
                /* (a start waiting for its unit's stop to end counts as running) */
                running++;
                continue;
            }
            waiting++;
            if (!job_ready(u))
                continue;
            u->job_waiting = 0;
            begun++;
            if (u->job == J_START) {
                /* (a required unit of the same transaction failed: this one does not start) */
                struct strv l = {0};
                pulled(u, 1, &l);
                if (u->has_cfg)
                    for (int k = 0; k < u->cfg.requisite.n; k++)
                        sv_add_unique(&l, u->cfg.requisite.v[k]);
                int dep_failed = 0;
                for (int k = 0; k < l.n && !dep_failed; k++) {
                    int d = unit_by_name(l.v[k]);
                    if (d < 0)
                        continue;
                    struct unit *v = &units[d];
                    int ordered = sd_after(u->has_cfg ? &u->cfg : NULL, u->name, v->has_cfg ? &v->cfg : NULL, v->name);
                    if (ordered && v->txn == u->txn && v->txn_failed)
                        dep_failed = 1;
                    if (u->has_cfg && sv_has(&u->cfg.requisite, v->name) && v->state != S_ACTIVE)
                        dep_failed = 1;
                }
                sv_free(&l);
                if (dep_failed) {
                    ulog(u, "Dependency failed for %s.", u->desc);
                    finish_job(u, "dependency");
                    continue;
                }
                if (u->state == S_ACTIVE || u->state == S_RELOADING) {
                    finish_job(u, "done");
                    continue;
                }
                begin_start(u);
            } else if (u->job == J_STOP) {
                if (u->state == S_INACTIVE || u->state == S_FAILED) {
                    finish_job(u, "done");
                    continue;
                }
                begin_stop(u, NULL);
            } else if (u->job == J_RESTART) {
                if (u->stop_after || u->state == S_INACTIVE || u->state == S_FAILED) {
                    u->stop_after = 1;
                    begin_start(u);
                } else
                    begin_stop(u, NULL);
            } else if (u->job == J_RELOAD)
                begin_reload(u);
        }
        if (!begun) {
            /* (an ordering cycle: every waiting job waits for another waiting one; the
             * first goes, as systemd breaks a cycle by dropping a job's ordering) */
            if (waiting && !running) {
                for (int i = 0; i < MAX_UNITS; i++)
                    if (units[i].used && units[i].job != J_NONE && units[i].job_waiting) {
                        logmsg("ordering cycle around %s: started without waiting", units[i].name);
                        units[i].job_waiting = 0;
                        if (units[i].job == J_STOP)
                            begin_stop(&units[i], NULL);
                        else
                            begin_start(&units[i]);
                        break;
                    }
            }
            break;
        }
    }
}

#include "sdsystem.h"

/* ---------- processes ---------- */

/* Sets `kv` (NAME=value) in `out`, replacing NAME's value. */
static void env_put(struct strv *out, const char *kv) {
    const char *eq = strchr(kv, '=');
    if (!eq)
        return;
    size_t kl = eq - kv + 1;
    for (int k = 0; k < out->n; k++)
        if (!strncmp(out->v[k], kv, kl)) {
            free(out->v[k]);
            out->v[k] = strdup(kv);
            return;
        }
    sv_add(out, kv);
}

static void build_env(struct unit *u, struct strv *out, int with_mainpid, const struct sys_exec *x) {
    struct passwd *pw = getpwuid(my_uid);
    const char *base[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL};
    for (int i = 0; base[i]; i++)
        sv_add(out, base[i]);
    char kv[1200];
    struct {
        const char *k, *v;
    } own[] = {{"HOME", home_dir()}, {"USER", pw ? pw->pw_name : ""}, {"LOGNAME", pw ? pw->pw_name : ""},
               {"SHELL", pw ? pw->pw_shell : "/bin/sh"}, {"XDG_RUNTIME_DIR", runtime_dir}, {"LANG", getenv("LANG")},
               {"DBUS_SESSION_BUS_ADDRESS", getenv("DBUS_SESSION_BUS_ADDRESS")}};
    if (sysmode) {
        /* (system services: HOME, USER and the rest only with User=, as systemd) */
        int named = x && x->set_ids && u->cfg.user;
        own[0].v = named ? x->home : NULL;
        own[1].v = own[2].v = named ? x->user : NULL;
        own[3].v = named ? x->shell : NULL;
        own[4].v = own[6].v = NULL;
        for (int i = 0; i < u->cfg.pass_environment.n; i++) {
            const char *v = getenv(u->cfg.pass_environment.v[i]);
            if (v) {
                snprintf(kv, sizeof kv, "%s=%s", u->cfg.pass_environment.v[i], v);
                sv_add(out, kv);
            }
        }
        for (int k = 0; k < SD_NDIRS; k++) {
            if (!u->cfg.dirs[k].n)
                continue;
            size_t o = (size_t)snprintf(kv, sizeof kv, "%s=", sd_dir_envs[k]);
            for (int i = 0; i < u->cfg.dirs[k].n && o < sizeof kv; i++)
                o += (size_t)snprintf(kv + o, sizeof kv - o, "%s%s/%s", i ? ":" : "", sd_dir_roots[k], u->cfg.dirs[k].v[i]);
            sv_add(out, kv);
        }
    }
    for (size_t i = 0; i < sizeof own / sizeof *own; i++)
        if (own[i].v && *own[i].v) {
            snprintf(kv, sizeof kv, "%s=%s", own[i].k, own[i].v);
            int found = 0;
            for (int k = 0; k < out->n; k++)
                if (!strncmp(out->v[k], own[i].k, strlen(own[i].k)) && out->v[k][strlen(own[i].k)] == '=') {
                    free(out->v[k]);
                    out->v[k] = strdup(kv);
                    found = 1;
                }
            if (!found)
                sv_add(out, kv);
        }
    /* the activation environment (KDE's dbus-update-activation-environment --systemd) */
    struct strv extra = {0};
    for (int i = 0; i < nenv; i++)
        sv_add(&extra, env[i]);
    snprintf(kv, sizeof kv, "MANAGERPID=%d", (int)getpid());
    sv_add(&extra, kv);
    snprintf(kv, sizeof kv, "INVOCATION_ID=%s", u->invocation);
    sv_add(&extra, kv);
    if (with_mainpid && u->main_pid > 0) {
        snprintf(kv, sizeof kv, "MAINPID=%d", (int)u->main_pid);
        sv_add(&extra, kv);
    }
    if (u->cfg.type == SD_NOTIFY && notify_fd >= 0) {
        snprintf(kv, sizeof kv, "NOTIFY_SOCKET=%s", notify_path);
        sv_add(&extra, kv);
    }
    /* Environment=, then EnvironmentFile= (whose values win, as systemd's) */
    for (int i = 0; i < u->cfg.environment.n; i++)
        sv_add(&extra, u->cfg.environment.v[i]);
    for (int i = 0; i < u->cfg.environment_files.n; i++) {
        const char *f = u->cfg.environment_files.v[i];
        int opt = f[0] == '-';
        char *text = read_file(f + opt, 1 << 20);
        if (!text) {
            if (!opt)
                ulog(u, "Failed to load environment file %s: %s", f, strerror(errno));
            continue;
        }
        sd_env_file_text(text, &extra);
        free(text);
    }
    for (int i = 0; i < extra.n; i++) {
        const char *eq = strchr(extra.v[i], '=');
        if (!eq)
            continue;
        size_t kl = eq - extra.v[i] + 1;
        int found = 0;
        for (int k = 0; k < out->n; k++)
            if (!strncmp(out->v[k], extra.v[i], kl)) {
                free(out->v[k]);
                out->v[k] = strdup(extra.v[i]);
                found = 1;
            }
        if (!found)
            sv_add(out, extra.v[i]);
    }
    sv_free(&extra);
    /* UnsetEnvironment=: NAME or NAME=value */
    for (int i = 0; i < u->cfg.unset_environment.n; i++) {
        const char *x2 = u->cfg.unset_environment.v[i];
        int exact = strchr(x2, '=') != NULL;
        size_t n = strlen(x2);
        for (int k = 0; k < out->n; k++)
            if (exact ? !strcmp(out->v[k], x2) : !strncmp(out->v[k], x2, n) && out->v[k][n] == '=') {
                free(out->v[k]);
                out->v[k] = out->v[--out->n];
                out->v[out->n] = NULL;
                k--;
            }
    }
}

/* Starts command `line` of unit `u` (list `list`); `main` marks the main process. Its PID,
 * or -1 (the reason in the unit's log; `*exec_errno` the exec's errno when it failed). */
static pid_t spawn(struct unit *u, const char *line, int list, int *exec_errno) {
    struct strv e = {0};
    struct sys_exec x;
    memset(&x, 0, sizeof x);
    *exec_errno = 0;
    if (sysmode) {
        if (sys_ids(u, &x) < 0) {
            *exec_errno = ESRCH;
            return -1;
        }
        /* (review 2: the private /tmp's checks keep a start from running; ExecStop= and
         * ExecStopPost= run anyway, without it) */
        if (sys_make_dirs(u, &x) < 0) {
            if (list != C_STOP && list != C_STOPPOST) {
                *exec_errno = EPERM;
                return -1;
            }
            x.no_private_tmp = 1;
        }
    }
    build_env(u, &e, list == C_STOP || list == C_STOPPOST || list == C_RELOAD, &x);
    /* (system mode: the listening sockets of the socket units that activate it) */
    int sfds[MAX_SOCK_FDS], nsfd = 0;
    char snames[MAX_SOCK_FDS][64];
    if (sysmode && u->kind == K_SERVICE)
        nsfd = service_sockets(u, sfds, snames, MAX_SOCK_FDS);
    if (nsfd) {
        char kv[1200];
        size_t o = (size_t)snprintf(kv, sizeof kv, "LISTEN_FDNAMES=");
        for (int i = 0; i < nsfd && o < sizeof kv; i++)
            o += (size_t)snprintf(kv + o, sizeof kv - o, "%s%s", i ? ":" : "", snames[i]);
        env_put(&e, kv);
        snprintf(kv, sizeof kv, "LISTEN_FDS=%d", nsfd);
        env_put(&e, kv);
        env_put(&e, "LISTEN_PID=0000000000");
    }
    const char *path = sd_getenv(e.v, "PATH", 4);
    struct sd_cmd cmd;
    char err[300];
    if (sd_parse_cmd(line, e.v, path, &cmd, err, sizeof err) < 0) {
        ulog(u, "%s=%s: %s", cmd_names[list], line, err);
        sv_free(&e);
        *exec_errno = ENOENT;
        return -1;
    }
    char wd[600] = "";
    int wd_opt = 0;
    const char *w = u->cfg.working_directory;
    if (w && *w == '-')
        wd_opt = 1, w++;
    if (sysmode && (!w || !*w))
        snprintf(wd, sizeof wd, "/");
    else if (sysmode && !strcmp(w, "~"))
        snprintf(wd, sizeof wd, "%s", x.home);
    else if (!w || !*w || !strcmp(w, "~"))
        snprintf(wd, sizeof wd, "%s", home_dir());
    else
        snprintf(wd, sizeof wd, "%s", w);
    char lf[600];
    log_file(u, lf, sizeof lf);
    mkdir(log_dir, 0700);
    /* StandardOutput=/StandardError= (null, file:, append:, truncate:; the rest: the log) */
    char outp[2][600] = {"", ""};
    int outfl[2] = {0, 0}, outnull[2] = {0, 0};
    const char *so[2] = {u->cfg.std_output, u->cfg.std_error};
    for (int k = 0; k < 2; k++) {
        const char *v = so[k];
        if (!v || (k == 1 && !strcmp(v, "inherit")))
            continue;
        if (!strcmp(v, "null"))
            outnull[k] = 1;
        else if (!strncmp(v, "file:", 5))
            snprintf(outp[k], sizeof outp[k], "%s", v + 5), outfl[k] = O_WRONLY | O_CREAT;
        else if (!strncmp(v, "append:", 7))
            snprintf(outp[k], sizeof outp[k], "%s", v + 7), outfl[k] = O_WRONLY | O_CREAT | O_APPEND;
        else if (!strncmp(v, "truncate:", 9))
            snprintf(outp[k], sizeof outp[k], "%s", v + 9), outfl[k] = O_WRONLY | O_CREAT | O_TRUNC;
    }
    /* (StandardError= unset or inherit: as StandardOutput=) */
    if (!u->cfg.std_error || !strcmp(u->cfg.std_error, "inherit")) {
        snprintf(outp[1], sizeof outp[1], "%s", outp[0]);
        outfl[1] = outfl[0] & ~O_TRUNC;
        outnull[1] = outnull[0];
    }
    int rel_pipe[2], st_pipe[2];
    if (pipe2(rel_pipe, O_CLOEXEC) < 0 || pipe2(st_pipe, O_CLOEXEC) < 0) {
        ulog(u, "pipe: %s", strerror(errno));
        sd_cmd_free(&cmd);
        sv_free(&e);
        return -1;
    }
    pid_t pid = fork();
    if (pid == 0) {
        sigset_t all;
        sigemptyset(&all);
        sigprocmask(SIG_SETMASK, &all, NULL);
        for (int sig = 1; sig < 32; sig++)
            if (sig != SIGKILL && sig != SIGSTOP)
                signal(sig, SIG_DFL);
        setsid();
        char b;
        if (read(rel_pipe[0], &b, 1) < 0) {
        }
        int null = open("/dev/null", O_RDONLY);
        int out = open(lf, O_WRONLY | O_APPEND | O_CREAT, 0600);
        if (null >= 0)
            dup2(null, 0);
        if (out >= 0) {
            dup2(out, 1);
            dup2(out, 2);
        }
        for (int k = 0; k < 2; k++) {
            int fd = outnull[k] ? open("/dev/null", O_WRONLY) : outp[k][0] ? open(outp[k], outfl[k] | O_NOCTTY, 0644) : -1;
            if (outp[k][0] && fd < 0)
                dprintf(2, "hydra-systemd: %s: %s: %s\n", u->name, outp[k], strerror(errno));
            if (fd >= 0) {
                dup2(fd, k + 1);
                close(fd);
            }
        }
        /* (the status pipe and the sockets go up out of the way, then the sockets to 3...) */
        int keep = fcntl(st_pipe[1], F_DUPFD_CLOEXEC, 900);
        int hi[MAX_SOCK_FDS];
        for (int i = 0; i < nsfd; i++)
            hi[i] = fcntl(sfds[i], F_DUPFD_CLOEXEC, 901 + i);
        for (int fd = 3; fd < 1024; fd++) {
            int mine = fd == keep;
            for (int i = 0; i < nsfd; i++)
                mine |= fd == hi[i];
            if (!mine)
                close(fd);
        }
        for (int i = 0; i < nsfd; i++) {
            dup2(hi[i], 3 + i);
            close(hi[i]);
        }
        for (int i = 0; nsfd && i < e.n; i++)
            if (!strncmp(e.v[i], "LISTEN_PID=", 11))
                snprintf(e.v[i], 22, "LISTEN_PID=%d", (int)getpid());
        int code = 200; /* EXIT_CHDIR */
        if (chdir(wd) < 0 && !wd_opt)
            goto fail;
        umask(u->cfg.umask >= 0 ? (mode_t)u->cfg.umask : 022);
        if (sysmode) {
            int c2 = sys_child_setup(u, &x, cmd.flags);
            if (c2) {
                code = c2;
                errno = EPERM;
                goto fail;
            }
            /* (a WorkingDirectory= the new user may enter now) */
            if (chdir(wd) < 0 && !wd_opt) {
                code = 200;
                goto fail;
            }
        } else {
            if (u->cfg.nice_set && setpriority(PRIO_PROCESS, 0, u->cfg.nice) < 0)
                dprintf(2, "hydra-systemd-user: %s: Nice=%d: %s\n", u->name, u->cfg.nice, strerror(errno));
            if (u->cfg.no_new_privileges)
                prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        }
        code = 203; /* EXIT_EXEC */
        execve(cmd.path, cmd.argv, e.v);
    fail:;
        int en = errno;
        if (write(keep, &en, sizeof en) < 0) {
        }
        if (code == 200 || code == 203)
            fprintf(stderr, "hydra-systemd-user: %s: %s: %s\n", u->name, code == 200 ? wd : cmd.path, strerror(en));
        _exit(code);
    }
    close(rel_pipe[0]);
    close(st_pipe[1]);
    if (pid < 0) {
        ulog(u, "fork: %s", strerror(errno));
        close(rel_pipe[1]);
        close(st_pipe[0]);
        sd_cmd_free(&cmd);
        sv_free(&e);
        return -1;
    }
    /* Its group: app.slice/NAME (moved by the manager when it runs below user@UID.service,
     * else by hydra-logind); a manager without groups (no delegated tree) runs it where it is */
    struct stat st;
    if (stat(base_abs, &st) == 0) {
        mkdirs_rel(u->rel);
        if (!(own_tree && write_pid(pid, u->rel) == 0))
            attach_by_logind_sync(pid, u->rel);
    }
    if (write(rel_pipe[1], "x", 1) < 0) {
    }
    close(rel_pipe[1]);
    int en = 0;
    ssize_t r = read(st_pipe[0], &en, sizeof en);
    close(st_pipe[0]);
    if (r == (ssize_t)sizeof en)
        *exec_errno = en;
    struct execrec *rec = &u->rec[list];
    memset(rec, 0, sizeof *rec);
    rec->ran = 1;
    rec->pid = pid;
    rec->start_rt = real_us();
    rec->start_mono = mono_us();
    if (verbose)
        logmsg("%s: %s %s (pid %d)%s", u->name, cmd_names[list], cmd.path, (int)pid, *exec_errno ? " exec failed" : "");
    sd_cmd_free(&cmd);
    sv_free(&e);
    return pid;
}

static int alive(pid_t p) {
    return p > 0 && (kill(p, 0) == 0 || errno == EPERM);
}

/* Whether unit `u` still has processes (its group, or without one its main and control
 * processes and their process groups). */
static int has_processes(const struct unit *u) {
    if (populated(u->rel) == 1)
        return 1;
    if (alive(u->main_pid) || alive(u->control_pid))
        return 1;
    if (u->main_pid > 0 && kill(-u->main_pid, 0) == 0)
        return 1;
    return 0;
}

/* Sends `sig` to unit `u`'s processes as KillMode= says (`all`: every process whatever the
 * mode, for the final SIGKILL of control-group and mixed). */
static void kill_unit(struct unit *u, int sig, int all) {
    int mode = u->cfg.kill_mode;
    if (mode == SD_K_NONE && !all)
        return;
    if (u->main_pid > 0) {
        kill(u->main_pid, sig);
        if (sig != SIGKILL && sig != SIGCONT)
            kill(u->main_pid, SIGCONT);
    }
    if (u->control_pid > 0)
        kill(u->control_pid, sig);
    if (mode == SD_K_PROCESS && !all)
        return;
    if (mode == SD_K_MIXED && sig != SIGKILL)
        return;
    if (populated(u->rel) >= 0)
        kill_group(u->rel, sig);
    /* (and their process groups: each started in a session of its own) */
    if (u->main_pid > 0)
        kill(-u->main_pid, sig);
    if (u->control_pid > 0)
        kill(-u->control_pid, sig);
}

static void enter_running(struct unit *u);
static void run_next_control(struct unit *u);
static void finish_stop(struct unit *u);

static unsigned long long timeout_of(unsigned long long us) {
    if (logging_out)
        return stop_budget_us < us ? stop_budget_us : us;
    return us;
}

static void set_deadline(struct unit *u, unsigned long long us) {
    u->deadline = us == SD_INFINITY ? 0 : mono_us() + us;
}

/* Whether ConditionPathExists= and friends hold (others are taken as true). */
static int conditions_hold(struct unit *u) {
    int ntrig = 0, trig_ok = 0;
    const char *trig_first = NULL;
    for (int i = 0; i < u->cfg.conditions.n; i++) {
        const char *c = u->cfg.conditions.v[i];
        const char *eq = strchr(c, '=');
        if (!eq)
            continue;
        char key[64];
        snprintf(key, sizeof key, "%.*s", (int)(eq - c), c);
        const char *v = eq + 1;
        int assert = !strncmp(key, "Assert", 6);
        const char *k = key + (assert ? 6 : 9);
        int trig = 0, neg = 0;
        if (*v == '|')
            trig = 1, v++;
        if (*v == '!')
            neg = 1, v++;
        struct stat st;
        int r = -1;
        if (!strcmp(k, "PathExists"))
            r = stat(v, &st) == 0;
        else if (!strcmp(k, "PathIsDirectory"))
            r = stat(v, &st) == 0 && S_ISDIR(st.st_mode);
        else if (!strcmp(k, "FileNotEmpty"))
            r = stat(v, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0;
        else if (!strcmp(k, "FileIsExecutable"))
            r = stat(v, &st) == 0 && S_ISREG(st.st_mode) && access(v, X_OK) == 0;
        else if (!strcmp(k, "PathIsSymbolicLink"))
            r = lstat(v, &st) == 0 && S_ISLNK(st.st_mode);
        else if (!strcmp(k, "DirectoryNotEmpty")) {
            DIR *d = opendir(v);
            r = 0;
            if (d) {
                struct dirent *e;
                while ((e = readdir(d)))
                    if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
                        r = 1;
                closedir(d);
            }
        } else if (!strcmp(k, "User"))
            r = (unsigned)atoi(v) == my_uid || (getpwuid(my_uid) && !strcmp(getpwuid(my_uid)->pw_name, v));
        else if (!strcmp(k, "Environment")) {
            const char *eqv = strchr(v, '=');
            const char *val = sd_getenv(env, v, eqv ? (size_t)(eqv - v) : strlen(v));
            r = eqv ? val && !strcmp(val, eqv + 1) : val != NULL;
        }
        if (r < 0 && sysmode)
            r = sys_condition(k, v);
        if (r < 0) {
            if (trig)
                ntrig++, trig_ok = 1; /* (unknown: taken as true) */
            continue;
        }
        if (neg)
            r = !r;
        if (trig) {
            /* (triggering conditions: one of them is enough) */
            ntrig++;
            trig_ok |= r;
            if (!trig_first)
                trig_first = c;
            continue;
        }
        if (!r) {
            ulog(u, "%s was skipped because of an unmet condition check (%s).", u->desc, c);
            return 0;
        }
    }
    if (ntrig && !trig_ok) {
        ulog(u, "%s was skipped because no trigger condition checks were met (%s ...).", u->desc, trig_first ? trig_first : "");
        return 0;
    }
    return 1;
}

static void begin_start(struct unit *u) {
    if (sysmode && u->hclass == HC_PROVIDED) {
        logmsg("%s: provided by Hydra (%s): nothing to start", u->name, u->provided_by);
        if (u->state != S_ACTIVE)
            set_state(u, S_ACTIVE);
        finish_job(u, "done");
        return;
    }
    if (sysmode && u->hclass == HC_NOTRUN && u->kind != K_TARGET) {
        ulog(u, "%s: not run on Hydra (%s)", u->name, u->provided_by);
        logmsg("%s: not run on Hydra (%s)", u->name, u->provided_by);
        finish_job(u, "done");
        return;
    }
    if (sysmode && u->kind == K_SOCKET) {
        if (u->state == S_ACTIVE) {
            finish_job(u, "done");
            return;
        }
        u->condition_ts = real_us();
        if (!conditions_hold(u)) {
            u->condition_result = 0;
            finish_job(u, "done");
            return;
        }
        u->condition_result = 1;
        start_socket(u);
        return;
    }
    if (u->kind == K_TARGET || u->kind == K_OTHER || u->kind == K_SOCKET) {
        if (u->kind == K_TARGET) {
            set_state(u, S_ACTIVE);
            ulog(u, "Reached target %s.", u->desc);
            finish_job(u, "done");
        } else {
            ulog(u, "%s: units of this type are not run by Hydra's user manager", u->name);
            finish_job(u, "skipped");
        }
        return;
    }
    if (u->kind != K_SERVICE) {
        finish_job(u, "done");
        return;
    }
    if (u->phase >= P_STOP && u->phase <= P_STOPPOST) {
        /* (still stopping: the start waits until the old processes are gone; finish_stop
         * runs the jobs again) */
        u->job_waiting = 1;
        return;
    }
    u->condition_ts = real_us();
    if (!conditions_hold(u)) {
        u->condition_result = 0;
        /* (an automatic restart left it activating: it goes inactive, as in systemd) */
        u->phase = P_NONE;
        u->deadline = 0;
        if (u->state == S_ACTIVATING)
            set_state(u, S_INACTIVE);
        finish_job(u, "done");
        return;
    }
    u->condition_result = 1;
    /* the start limit */
    unsigned long long now = mono_us();
    int k = 0;
    for (int i = 0; i < u->nstarts; i++)
        if (u->cfg.start_limit_interval_us == 0 || now - u->starts[i] < u->cfg.start_limit_interval_us)
            u->starts[k++] = u->starts[i];
    u->nstarts = k;
    /* (the last START_LOG starts are kept: a StartLimitBurst= above that counts as START_LOG) */
    int burst = u->cfg.start_limit_burst > START_LOG ? START_LOG : (int)u->cfg.start_limit_burst;
    if (burst > 0 && u->cfg.start_limit_interval_us > 0 && u->nstarts >= burst) {
        ulog(u, "Start request repeated too quickly.");
        ulog(u, "Failed to start %s.", u->desc);
        snprintf(u->result, sizeof u->result, "start-limit-hit");
        u->phase = P_NONE;
        set_state(u, S_FAILED);
        finish_job(u, "failed");
        return;
    }
    if (u->nstarts == START_LOG) {
        memmove(u->starts, u->starts + 1, (START_LOG - 1) * sizeof *u->starts);
        u->nstarts--;
    }
    u->starts[u->nstarts++] = now;
    rotate_log(u);
    for (int i = 0; i < 32; i++)
        u->invocation[i] = "0123456789abcdef"[rand() & 15];
    u->invocation[32] = 0;
    snprintf(u->result, sizeof u->result, "success");
    u->reached_running = 0;
    u->pidfile_tries = 0;
    u->main_pid = u->control_pid = 0;
    u->exec_failed_errno = 0;
    u->status_text[0] = 0;
    memset(&u->main_rec, 0, sizeof u->main_rec);
    for (int i = 0; i < u->cfg.ignored.n; i++)
        ulog(u, "%s=: not supported by Hydra's %s manager, ignored", u->cfg.ignored.v[i], sysmode ? "system" : "user");
    if (u->cfg.type == SD_NOTIFY && notify_fd < 0)
        ulog(u, "Type=notify: no notification socket, started as Type=simple");
    if (sysmode) {
        unit_rel(u);
        /* (a D-Bus service whose name is owned already: its program runs, started by the
         * bus or by Hydra) */
        if (u->cfg.type == SD_DBUS && u->cfg.bus_name && !u->reached_running && dbus_bus_name_has_owner(bus, u->cfg.bus_name, NULL)) {
            logmsg("%s: %s is owned already: taken as running (provided)", u->name, u->cfg.bus_name);
            u->hclass = HC_PROVIDED;
            snprintf(u->provided_by, sizeof u->provided_by, "the program that owns %s", u->cfg.bus_name);
            snprintf(u->status_text, sizeof u->status_text, "provided by Hydra: %s", u->provided_by);
            u->phase = P_NONE;
            set_state(u, S_ACTIVE);
            finish_job(u, "done");
            return;
        }
        /* the sandbox: what is not enforced is said, every start */
        struct strv un = {0};
        sys_unenforced(u, &un);
        u->nunenforced = un.n;
        if (un.n) {
            char list[1500];
            size_t o = 0;
            int refused = 0;
            for (int i = 0; i < un.n && o < sizeof list; i++) {
                o += (size_t)snprintf(list + o, sizeof list - o, "%s%s=", i ? ", " : "", un.v[i]);
                refused |= sandbox_strict && !sv_has(&sandbox_allow, un.v[i]);
            }
            ulog(u, "Sandboxing not enforced by Hydra: %s (the service runs with less isolation than its unit asks for)", list);
            logmsg("%s: sandboxing not enforced: %s", u->name, list);
            /* (systemctl status shows it until the daemon sends a STATUS= of its own) */
            snprintf(u->status_text, sizeof u->status_text, "sandbox: %d directive%s not enforced (systemctl show -p HydraSandboxNotEnforced)", un.n,
                     un.n == 1 ? "" : "s");
            if (refused) {
                ulog(u, "Sandboxing=strict (/etc/hydra/systemd-system.conf): not started");
                snprintf(u->result, sizeof u->result, "resources");
                u->phase = P_NONE;
                set_state(u, S_FAILED);
                finish_job(u, "failed");
                sv_free(&un);
                return;
            }
        }
        sv_free(&un);
    }
    /* (system mode, review 2: a private /tmp not kept for this restart is a fresh one) */
    if (sysmode && u->cfg.private_tmp && !u->priv_kept)
        sys_drop_private_tmp(u);
    u->priv_kept = 0;
    ulog(u, "Starting %s...", u->desc);
    set_state(u, S_ACTIVATING);
    /* (a oneshot has no start time-out unless one is set, as systemd's) */
    set_deadline(u, u->cfg.type == SD_ONESHOT && !u->cfg.timeout_start_set ? SD_INFINITY : u->cfg.timeout_start_us);
    u->phase = P_PRE;
    u->cmd_list = C_PRE;
    u->cmd_idx = 0;
    run_next_control(u);
}

/* Starts the main process (the ExecStart= command `u->cmd_idx`). */
static void start_main(struct unit *u) {
    u->phase = P_MAIN;
    if (u->cfg.exec_start.n == 0) {
        /* (a oneshot with no ExecStart=) */
        enter_running(u);
        return;
    }
    int en;
    pid_t p = spawn(u, u->cfg.exec_start.v[u->cmd_idx], C_START, &en);
    if (p < 0) {
        snprintf(u->result, sizeof u->result, "resources");
        ulog(u, "Failed to start %s.", u->desc);
        begin_stop(u, "resources");
        return;
    }
    u->main_pid = p;
    u->rec[C_START].idx = u->cmd_idx;
    u->main_rec = u->rec[C_START];
    if (en) {
        u->exec_failed_errno = en;
        ulog(u, "Failed to execute %s: %s", u->cfg.exec_start.v[u->cmd_idx], strerror(en));
        /* (its exit, status 203, ends the start through the child handler) */
        return;
    }
    int t = u->cfg.type;
    if (sysmode && t == SD_DBUS && u->cfg.bus_name) {
        u->dbus_wait = 1; /* (running once the name has an owner: tick) */
        return;
    }
    if (t == SD_SIMPLE || t == SD_EXEC || t == SD_IDLE || t == SD_DBUS || (t == SD_NOTIFY && notify_fd < 0))
        enter_running(u);
    /* forking: when the first process exits; oneshot: when each exits; notify: READY=1 */
}

/* Runs the next control command of the current list, or moves on to the next phase. */
static void run_next_control(struct unit *u) {
    struct strv *lists[C_N] = {&u->cfg.exec_start_pre, &u->cfg.exec_start, &u->cfg.exec_start_post, &u->cfg.exec_stop,
                               &u->cfg.exec_stop_post, &u->cfg.exec_reload};
    struct strv *l = lists[u->cmd_list];
    while (u->cmd_idx < l->n) {
        int en;
        pid_t p = spawn(u, l->v[u->cmd_idx], u->cmd_list, &en);
        if (p > 0) {
            u->control_pid = p;
            u->rec[u->cmd_list].idx = u->cmd_idx;
            return;
        }
        /* (it could not start: a failure unless the line starts with -) */
        if (l->v[u->cmd_idx][0] != '-') {
            u->control_pid = 0;
            if (u->cmd_list == C_PRE || u->cmd_list == C_POST) {
                begin_stop(u, "resources");
                return;
            }
        }
        u->cmd_idx++;
    }
    u->control_pid = 0;
    switch (u->cmd_list) {
    case C_PRE:
        u->cmd_idx = 0;
        start_main(u);
        break;
    case C_POST:
        u->phase = P_RUNNING;
        u->reached_running = 1;
        set_deadline(u, SD_INFINITY);
        if (u->cfg.type == SD_ONESHOT && !u->cfg.remain_after_exit && !alive(u->main_pid)) {
            /* (a oneshot without RemainAfterExit= is done: it goes inactive) */
            set_state(u, S_ACTIVE);
            ulog(u, "Finished %s.", u->desc);
            finish_job(u, "done");
            begin_stop(u, NULL);
            return;
        }
        set_state(u, S_ACTIVE);
        ulog(u, "%s %s.", u->cfg.type == SD_ONESHOT ? "Finished" : "Started", u->desc);
        if (u->job == J_START || u->job == J_RESTART)
            finish_job(u, "done");
        run_jobs();
        break;
    case C_RELOAD:
        u->phase = P_RUNNING;
        set_deadline(u, SD_INFINITY);
        set_state(u, S_ACTIVE);
        ulog(u, "Reloaded %s.", u->desc);
        if (u->job == J_RELOAD)
            finish_job(u, "done");
        break;
    case C_STOP:
        u->phase = P_SIGTERM;
        if (!has_processes(u)) {
            u->phase = P_STOPPOST;
            u->cmd_list = C_STOPPOST;
            u->cmd_idx = 0;
            run_next_control(u);
            return;
        }
        kill_unit(u, u->cfg.kill_signal, 0);
        set_deadline(u, timeout_of(u->cfg.timeout_stop_us));
        break;
    case C_STOPPOST:
        finish_stop(u);
        break;
    }
}

/* The service is up (its start job is done once ExecStartPost= has run). */
static void enter_running(struct unit *u) {
    u->phase = P_POST;
    u->cmd_list = C_POST;
    u->cmd_idx = 0;
    run_next_control(u);
}

/* Stops unit `u`: ExecStop= (if it got as far as running), its processes by KillSignal=,
 * SIGKILL after TimeoutStopSec=, ExecStopPost=. `result`: why (NULL: asked for). */
static void begin_stop(struct unit *u, const char *result) {
    if (result && !strcmp(u->result, "success"))
        snprintf(u->result, sizeof u->result, "%s", result);
    u->dbus_wait = 0;
    if (sysmode && u->hclass == HC_PROVIDED) {
        logmsg("%s: provided by Hydra (%s): not stopped", u->name, u->provided_by);
        if (u->job == J_STOP)
            finish_job(u, "done");
        else if (u->job == J_RESTART) {
            u->stop_after = 1;
            u->job_waiting = 1;
        }
        return;
    }
    if (sysmode && u->kind == K_SOCKET) {
        stop_socket(u);
        return;
    }
    if (u->kind != K_SERVICE) {
        set_state(u, S_INACTIVE);
        if (u->kind == K_TARGET)
            ulog(u, "Stopped target %s.", u->desc);
        if (u->job == J_STOP)
            finish_job(u, "done");
        else if (u->job == J_RESTART) {
            u->stop_after = 1;
            u->job_waiting = 1;
        }
        return;
    }
    if (u->phase == P_AUTORESTART || u->phase == P_NONE) {
        u->phase = P_NONE;
        u->deadline = 0;
        finish_stop(u);
        return;
    }
    if (u->phase >= P_STOP && u->phase <= P_STOPPOST)
        return; /* (stopping already) */
    if (u->control_pid > 0)
        kill(u->control_pid, SIGTERM);
    u->control_pid = 0;
    if (!result)
        ulog(u, "Stopping %s...", u->desc);
    set_state(u, S_DEACTIVATING);
    u->phase = P_STOP;
    u->cmd_list = C_STOP;
    u->cmd_idx = 0;
    set_deadline(u, timeout_of(u->cfg.timeout_stop_us));
    if (!u->reached_running) {
        /* (ExecStop= runs only for a service that started) */
        u->cmd_idx = u->cfg.exec_stop.n;
    }
    run_next_control(u);
}

static void begin_reload(struct unit *u) {
    if (u->state != S_ACTIVE) {
        finish_job(u, "done");
        return;
    }
    if (u->cfg.exec_reload.n == 0) {
        finish_job(u, "done");
        return;
    }
    set_state(u, S_RELOADING);
    u->phase = P_RELOAD;
    u->cmd_list = C_RELOAD;
    u->cmd_idx = 0;
    set_deadline(u, u->cfg.timeout_start_us);
    run_next_control(u);
}


/* Everything has stopped: inactive, failed, or (Restart=) a restart planned. */
static void finish_stop(struct unit *u) {
    if (sysmode)
        sys_remove_dirs(u, u->job == J_RESTART || (!logging_out && u->job != J_STOP && sd_should_restart(&u->cfg, u->result, u->main_rec.code, u->main_rec.status)));
    u->dbus_wait = 0;
    u->pidfile_tries = 0;
    u->control_pid = 0;
    u->main_pid = 0;
    u->deadline = 0;
    /* (a start waiting for this stop to end counts as asked for: no automatic restart) */
    int start_waits = u->job == J_START && u->job_waiting;
    /* (a restart's start half that ended here failed as a start does: no new start) */
    int restart_start = u->job == J_RESTART && u->stop_after;
    int asked = u->job == J_STOP || (u->job == J_RESTART && !restart_start) || start_waits;
    int starting = (u->job == J_START && !start_waits) || restart_start;
    int ok = !strcmp(u->result, "success");
    if (!asked && !logging_out && strcmp(u->result, "start-limit-hit") &&
        sd_should_restart(&u->cfg, u->result, u->main_rec.code, u->main_rec.status)) {
        u->phase = P_AUTORESTART;
        set_state(u, S_ACTIVATING);
        set_deadline(u, u->cfg.restart_us);
        ulog(u, "Scheduled restart job, restart counter is at %u.", u->n_restarts + 1);
        if (starting)
            finish_job(u, ok ? "done" : "failed");
        return;
    }
    u->phase = P_NONE;
    if (ok || asked) {
        set_state(u, S_INACTIVE);
        if (asked)
            ulog(u, "Stopped %s.", u->desc);
        else
            ulog(u, "Deactivated successfully.");
    } else {
        set_state(u, S_FAILED);
        ulog(u, "Failed with result '%s'.", u->result);
        if (!u->reached_running)
            ulog(u, "Failed to start %s.", u->desc);
    }
    if (u->job == J_STOP)
        finish_job(u, "done");
    else if (starting)
        finish_job(u, ok ? "done" : "failed");
    else if (u->job == J_RESTART) {
        u->stop_after = 1;
        u->job_waiting = 1;
    }
    run_jobs();
}

/* Whether process `pid` is in unit `u`'s group (or below it), as systemd checks a PIDFile=
 * or MAINPID= before taking it as the main process. */
static int pid_in_unit(const struct unit *u, pid_t pid) {
    if (pid <= 1 || pid == getpid())
        return 0;
    char f[64], line[700], want[600];
    snprintf(want, sizeof want, "%s/%s", base_abs, u->rel);
    struct stat st;
    if (stat(want, &st) < 0) {
        /* (no group for the unit, as where cgroups cannot be made: one of the manager's
         * own children then, which a daemon is once its parent exited: subreaper) */
        snprintf(f, sizeof f, "/proc/%d/stat", (int)pid);
        char *t = read_file(f, 1024), *e = t ? strrchr(t, ')') : NULL;
        int ppid = 0;
        if (e)
            sscanf(e + 1, " %*c %d", &ppid);
        free(t);
        return ppid == getpid();
    }
    snprintf(f, sizeof f, "/proc/%d/cgroup", (int)pid);
    snprintf(want, sizeof want, "0::%s/%s", base_rel, u->rel);
    FILE *c = fopen(f, "re");
    if (!c)
        return 0;
    size_t wl = strlen(want);
    int in = 0;
    while (fgets(line, sizeof line, c)) {
        line[strcspn(line, "\n")] = 0;
        in |= !strncmp(line, want, wl) && (line[wl] == 0 || line[wl] == '/');
    }
    fclose(c);
    return in;
}

/* The main process named by unit `u`'s PIDFile=, if it is in the unit's group; 0 if none
 * (yet). `say`: log why not. */
static pid_t read_pid_file(struct unit *u, int say) {
    char *t = read_file(u->cfg.pid_file, 64);
    pid_t m = t ? atoi(t) : 0;
    free(t);
    if (!m) {
        if (say)
            ulog(u, "Can't open PID file %s (yet?) after start: looked for again for 10 s", u->cfg.pid_file);
        return 0;
    }
    if (!pid_in_unit(u, m)) {
        ulog(u, "New main PID %d does not belong to service, refusing.", (int)m);
        return 0;
    }
    return m;
}

/* Process `pid` of unit `u` exited with (code, status). */
static void child_exited(struct unit *u, pid_t pid, int code, int status) {
    int is_main = pid == u->main_pid;
    struct execrec *rec = is_main ? &u->main_rec : &u->rec[u->cmd_list];
    rec->exit_rt = real_us();
    rec->exit_mono = mono_us();
    rec->code = code;
    rec->status = status;
    if (is_main) {
        u->rec[C_START] = *rec;
        u->main_pid = 0;
        int clean = sd_exit_clean(&u->cfg, code, status);
        if (code == CLD_EXITED)
            ulog(u, "Main process exited, code=exited, status=%d/%s", status, status == 0 ? "SUCCESS" : status == 203 ? "EXEC" : "FAILURE");
        else
            ulog(u, "Main process exited, code=%s, status=%d/%s", code == CLD_DUMPED ? "dumped" : "killed", status, strsignal(status));
        if (u->phase == P_MAIN && u->cfg.type == SD_FORKING) {
            if (!clean) {
                begin_stop(u, sd_exit_result(&u->cfg, code, status));
                return;
            }
            /* the daemon: PIDFile=, or the one process left in its group */
            pid_t m = 0;
            if (u->cfg.pid_file) {
                /* (read now without waiting; a daemon that writes it later, after a second
                 * fork, is looked for again from tick()) */
                m = read_pid_file(u, 1);
                if (!m)
                    u->pidfile_tries = PIDFILE_TRIES;
            } else if (u->cfg.guess_main_pid) {
                char f[600];
                snprintf(f, sizeof f, "%s/%s/cgroup.procs", base_abs, u->rel);
                FILE *p = fopen(f, "re");
                int x, n = 0;
                while (p && fscanf(p, "%d", &x) == 1)
                    if (n++ == 0)
                        m = x;
                if (p)
                    fclose(p);
                if (n != 1)
                    m = 0;
            }
            u->main_pid = m;
            if (m)
                u->main_rec.pid = m;
            enter_running(u);
            return;
        }
        if (u->cfg.type == SD_ONESHOT && (u->phase == P_MAIN)) {
            if (!clean && u->cfg.exec_start.v[u->cmd_idx][0] != '-') {
                begin_stop(u, sd_exit_result(&u->cfg, code, status));
                return;
            }
            if (++u->cmd_idx < u->cfg.exec_start.n) {
                start_main(u);
                return;
            }
            enter_running(u);
            return;
        }
        if (u->phase == P_MAIN || u->phase == P_POST || u->phase == P_RUNNING || u->phase == P_RELOAD) {
            const char *r = u->exec_failed_errno ? "exit-code" : sd_exit_result(&u->cfg, code, status);
            if (u->phase == P_MAIN && u->cfg.type == SD_NOTIFY)
                r = clean ? "protocol" : r;
            if (u->phase == P_RUNNING && u->cfg.type == SD_ONESHOT && u->cfg.remain_after_exit)
                return;
            begin_stop(u, r);
            return;
        }
        /* stopping: the main process went; is anything left? */
        if (u->phase == P_SIGTERM || u->phase == P_SIGKILL) {
            if (!has_processes(u)) {
                u->phase = P_STOPPOST;
                u->cmd_list = C_STOPPOST;
                u->cmd_idx = 0;
                run_next_control(u);
            }
        }
        return;
    }
    /* a control process */
    u->control_pid = 0;
    struct strv *lists[C_N] = {&u->cfg.exec_start_pre, &u->cfg.exec_start, &u->cfg.exec_start_post, &u->cfg.exec_stop,
                               &u->cfg.exec_stop_post, &u->cfg.exec_reload};
    struct strv *l = lists[u->cmd_list];
    int ignore = u->cmd_idx < l->n && l->v[u->cmd_idx][0] == '-';
    int clean = code == CLD_EXITED && status == 0;
    if (!clean && !ignore) {
        ulog(u, "Control process exited, code=%s, status=%d", code == CLD_EXITED ? "exited" : "killed", status);
        if (u->cmd_list == C_PRE || u->cmd_list == C_POST) {
            begin_stop(u, code == CLD_EXITED ? "exit-code" : "signal");
            return;
        }
        if (u->cmd_list == C_RELOAD) {
            u->phase = P_RUNNING;
            set_state(u, S_ACTIVE);
            if (u->job == J_RELOAD)
                finish_job(u, "failed");
            return;
        }
        /* (a failed ExecStop=: the processes are killed next; ExecStopPost= goes on) */
        if (u->cmd_list == C_STOP)
            u->cmd_idx = l->n;
    } else
        u->cmd_idx++;
    run_next_control(u);
}

/* ---------- time-outs and timers ---------- */

static void tick(void) {
    unsigned long long now = mono_us();
    static unsigned long long last_rot;
    int rot = now - last_rot >= 2000000ULL;
    if (rot)
        last_rot = now;
    static unsigned long long last_pid_try;
    int pid_try = now - last_pid_try >= 1000000ULL;
    if (pid_try)
        last_pid_try = now;
    for (int i = 0; i < MAX_UNITS; i++) {
        struct unit *u = &units[i];
        if (!u->used || u->kind != K_SERVICE)
            continue;
        if (rot && u->phase != P_NONE)
            rotate_running_log(u);
        /* Type=dbus: running once its name has an owner */
        if (u->dbus_wait && u->phase == P_MAIN && u->cfg.bus_name && dbus_bus_name_has_owner(bus, u->cfg.bus_name, NULL)) {
            u->dbus_wait = 0;
            enter_running(u);
            continue;
        }
        /* a PID file not there when the starting process exited (a daemon that forks
         * twice writes it later): looked for once a second, PIDFILE_TRIES times */
        if (u->pidfile_tries > 0 && u->main_pid == 0 && (u->phase == P_POST || u->phase == P_RUNNING) && u->cfg.pid_file) {
            if (pid_try) {
                u->pidfile_tries--;
                pid_t m = read_pid_file(u, 0);
                if (m) {
                    u->main_pid = m;
                    u->main_rec.pid = m;
                    u->pidfile_tries = 0;
                    props_changed_signal(u);
                } else if (!u->pidfile_tries)
                    ulog(u, "PID file %s not written: no main process known", u->cfg.pid_file);
            }
        }
        /* stopping: done as soon as nothing is left */
        if ((u->phase == P_SIGTERM || u->phase == P_SIGKILL) && !has_processes(u)) {
            u->phase = P_STOPPOST;
            u->cmd_list = C_STOPPOST;
            u->cmd_idx = 0;
            u->main_pid = 0;
            run_next_control(u);
            continue;
        }
        if (!u->deadline || now < u->deadline)
            continue;
        u->deadline = 0;
        switch (u->phase) {
        case P_PRE:
        case P_MAIN:
        case P_POST:
            ulog(u, "%s operation timed out. Terminating.", u->phase == P_PRE ? "start-pre" : u->phase == P_POST ? "start-post" : "start");
            begin_stop(u, "timeout");
            break;
        case P_RELOAD:
            if (u->control_pid > 0)
                kill(u->control_pid, SIGKILL);
            break;
        case P_STOP:
            ulog(u, "Stopping timed out. Terminating.");
            if (u->control_pid > 0)
                kill(u->control_pid, SIGKILL);
            u->control_pid = 0;
            u->cmd_idx = u->cfg.exec_stop.n;
            run_next_control(u);
            break;
        case P_SIGTERM:
            ulog(u, "State 'stop-sigterm' timed out. Killing.");
            kill_unit(u, SIGKILL, 1);
            u->phase = P_SIGKILL;
            set_deadline(u, 5000000ULL);
            if (!strcmp(u->result, "success") && u->job != J_STOP)
                snprintf(u->result, sizeof u->result, "timeout");
            break;
        case P_SIGKILL:
            ulog(u, "Processes still around after SIGKILL. Ignoring.");
            u->phase = P_STOPPOST;
            u->cmd_list = C_STOPPOST;
            u->cmd_idx = 0;
            run_next_control(u);
            break;
        case P_STOPPOST:
            if (u->control_pid > 0)
                kill(u->control_pid, SIGKILL);
            finish_stop(u);
            break;
        case P_AUTORESTART:
            u->n_restarts++;
            u->phase = P_NONE;
            if (u->job == J_NONE) {
                add_job(u, J_START, next_txn++, 0);
                u->job_waiting = 0;
            }
            begin_start(u);
            break;
        default:
            break;
        }
    }
}

/* The poll time-out (ms) until the next deadline; -1 for none. */
static int next_timeout(void) {
    unsigned long long now = mono_us(), best = 0;
    int stopping = 0;
    for (int i = 0; i < MAX_UNITS; i++) {
        const struct unit *u = &units[i];
        if (!u->used)
            continue;
        if (u->phase == P_SIGTERM || u->phase == P_SIGKILL || u->pidfile_tries > 0 || u->dbus_wait)
            stopping = 1; /* (also: a PID file still looked for, once a second; a bus name) */
        if (u->deadline && (!best || u->deadline < best))
            best = u->deadline;
    }
    int t = -1;
    if (best)
        t = best <= now ? 0 : (int)((best - now) / 1000 + 1);
    if (stopping && (t < 0 || t > 200))
        t = 200;
    return t;
}

static void reap(void) {
    int status;
    pid_t pid;
    while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
        int code = WIFEXITED(status) ? CLD_EXITED : WCOREDUMP(status) ? CLD_DUMPED : CLD_KILLED;
        int st = WIFEXITED(status) ? WEXITSTATUS(status) : WTERMSIG(status);
        for (int i = 0; i < MAX_UNITS; i++) {
            struct unit *u = &units[i];
            if (u->used && u->kind == K_SERVICE && (u->main_pid == pid || u->control_pid == pid)) {
                child_exited(u, pid, code, st);
                break;
            }
        }
    }
    /* a forking service's daemon is not our child unless we are its subreaper: watched */
    for (int i = 0; i < MAX_UNITS; i++) {
        struct unit *u = &units[i];
        if (u->used && u->kind == K_SERVICE && u->phase == P_RUNNING && u->main_pid > 0 && !alive(u->main_pid))
            child_exited(u, u->main_pid, CLD_EXITED, 0);
    }
}

/* ---------- notifications (sd_notify) ---------- */

/* Whether `pid` is a child (grandchild ...) of `anc` */
static int descends_from(pid_t pid, pid_t anc) {
    for (int depth = 0; anc > 1 && pid > 1 && depth < 32; depth++) {
        char f[64];
        snprintf(f, sizeof f, "/proc/%d/stat", (int)pid);
        char *t = read_file(f, 1024), *e = t ? strrchr(t, ')') : NULL;
        int pp = 0;
        if (e)
            sscanf(e + 1, " %*c %d", &pp);
        free(t);
        if (pp == anc)
            return 1;
        pid = pp;
    }
    return 0;
}

static void read_notify(void) {
    char buf[4097];
    char cbuf[CMSG_SPACE(sizeof(struct ucred))];
    struct iovec iov = {buf, sizeof buf - 1};
    struct msghdr mh = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
    ssize_t n = recvmsg(notify_fd, &mh, MSG_DONTWAIT);
    if (n <= 0)
        return;
    buf[n] = 0;
    pid_t from = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS) {
            struct ucred cr;
            memcpy(&cr, CMSG_DATA(c), sizeof cr);
            from = cr.pid;
        }
    /* (review 1: a datagram counts only for the service its sender belongs to: its main or
     * control process, or a process in its group (NotifyAccess=all); from anyone else, or
     * without credentials, it is dropped: the socket is open to every user, as systemd's) */
    struct unit *u = NULL;
    for (int i = 0; i < MAX_UNITS && from > 0 && !u; i++) {
        struct unit *v = &units[i];
        if (!v->used || v->kind != K_SERVICE || v->cfg.type != SD_NOTIFY || v->phase == P_NONE)
            continue;
        if (v->main_pid == from || v->control_pid == from || descends_from(from, v->main_pid) || descends_from(from, v->control_pid) ||
            pid_in_unit(v, from))
            u = v;
    }
    /* (review 2: a sender already gone (systemd-notify --ready from a script, which exits)
     * cannot be placed; it counts for the one notify service waiting for its start, if
     * there is exactly one, else it is dropped) */
    if (!u && from > 0) {
        char f[64];
        snprintf(f, sizeof f, "/proc/%d", (int)from);
        struct stat st;
        if (stat(f, &st) < 0 && errno == ENOENT) {
            int n = 0;
            struct unit *w = NULL;
            for (int i = 0; i < MAX_UNITS; i++) {
                struct unit *v = &units[i];
                if (v->used && v->kind == K_SERVICE && v->cfg.type == SD_NOTIFY && (v->phase == P_PRE || v->phase == P_MAIN))
                    n++, w = v;
            }
            if (n == 1)
                u = w;
        }
    }
    if (!u) {
        if (verbose)
            logmsg("a notification from pid %d, of no service: dropped", (int)from);
        return;
    }
    for (char *l = strtok(buf, "\n"); l; l = strtok(NULL, "\n")) {
        if (!strcmp(l, "READY=1") && u->phase == P_MAIN)
            enter_running(u);
        else if (!strncmp(l, "STATUS=", 7) && sd_utf8_valid(l + 7)) {
            snprintf(u->status_text, sizeof u->status_text, "%s", l + 7);
            sd_utf8_cut(u->status_text);
        }
        else if (!strncmp(l, "MAINPID=", 8) && atoi(l + 8) > 0) {
            pid_t m = atoi(l + 8);
            if (pid_in_unit(u, m))
                u->main_pid = m;
            else
                ulog(u, "New main PID %d does not belong to service, refusing.", (int)m);
        }
    }
    props_changed_signal(u);
}

static void open_notify_socket(void) {
    char d[200];
    snprintf(d, sizeof d, "%s/systemd", runtime_dir);
    mkdir(d, 0755);
    snprintf(notify_path, sizeof notify_path, "%s/notify", d);
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", notify_path);
    unlink(notify_path);
    int one = 1;
    if (fd < 0 || bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        if (verbose)
            logmsg("no notification socket (%s): Type=notify services start as simple ones", strerror(errno));
        if (fd >= 0)
            close(fd);
        return;
    }
    setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    /* wave25 25-S: a datagram sent to it must arrive (Hydra's Unix sockets had no unconnected
     * datagrams before w26-n, docs/unix-dgram.md; the check stays for an lx-ipc without
     * them); else Type=notify services start as Type=simple, said once here and at each
     * start, instead of hanging until their start time-out */
    int t = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int sent = t >= 0 && sendto(t, "X_HYDRA_SELFTEST=1", 18, MSG_NOSIGNAL, (struct sockaddr *)&sa, sizeof sa) == 18;
    int en = errno;
    char b[64];
    int got = sent && recv(fd, b, sizeof b, MSG_DONTWAIT) == 18;
    if (t >= 0)
        close(t);
    if (!got) {
        logmsg("the notification socket %s takes no datagrams (%s): Type=notify services start as Type=simple", notify_path,
               sent ? "nothing arrived" : strerror(en));
        close(fd);
        unlink(notify_path);
        return;
    }
    if (sysmode)
        chmod(notify_path, 0777); /* (services running as other users notify too) */
    notify_fd = fd;
}

/* ---------- login and logout ---------- */

/* Whether the user has a session (hydra-logind's /run/systemd/users/UID); without
 * hydra-logind's directory (a test outside Hydra) always. */
static int user_logged_in(void) {
    /* (HYDRA_SYSTEMD_USER_USERS_DIR: another directory, for tests/hydra-systemd-user) */
    const char *d = getenv("HYDRA_SYSTEMD_USER_USERS_DIR");
    if (!d || !*d)
        d = USERS_DIR;
    struct stat st;
    if (stat(d, &st) < 0)
        return 1;
    char f[300];
    snprintf(f, sizeof f, "%s/%u", d, my_uid);
    return access(f, F_OK) == 0;
}

/* Starts unit `name` as the login does (the units the session starts otherwise are left
 * alone; RefuseManualStart= does not apply). */
static void login_start(const char *name) {
    int s = load_unit(name);
    if (s < 0)
        return;
    char err[300];
    unsigned txn = next_txn++;
    if (add_start_jobs(s, txn, 1, 0, 0, err, sizeof err) < 0)
        logmsg("%s: %s", name, err);
    run_jobs();
}

/* Stops every unit that runs (or `only`: the units that need `only`, and it). */
static void stop_all(const char *only) {
    unsigned txn = next_txn++;
    if (only) {
        int s = unit_by_name(only);
        if (s >= 0 && units[s].state != S_INACTIVE)
            add_stop_jobs(s, txn, 0, 0);
    } else
        for (int i = 0; i < MAX_UNITS; i++) {
            struct unit *u = &units[i];
            if (u->used && !u->scope && u->kind != K_SCOPE && (u->state != S_INACTIVE || u->phase == P_AUTORESTART))
                add_job(u, J_STOP, txn, 0);
        }
    run_jobs();
}

/* Looks at the user's sessions: the first one starts default.target, the end of the last
 * stops everything. */
/* Whether the user is a system account that cannot log in (a nologin or false shell: the
 * login screen's sddm): no units start for it at login (the packages' globally enabled
 * units, OneDrive's for one, are meant for people). */
static int no_login_shell(void) {
    struct passwd *pw = getpwuid(my_uid);
    const char *sh = pw && pw->pw_shell ? pw->pw_shell : "";
    const char *b = strrchr(sh, '/');
    b = b ? b + 1 : sh;
    return !strcmp(b, "nologin") || !strcmp(b, "false");
}

static void check_login(void) {
    int now = user_logged_in();
    if (now == logged_in)
        return;
    int first = logged_in < 0;
    logged_in = now;
    if (now && no_login_shell()) {
        if (verbose)
            logmsg("a system account (no login shell): no units start at login");
        return;
    }
    if (now) {
        logging_out = 0;
        if (verbose || !first)
            logmsg("the user logged in: default.target starts");
        login_start("default.target");
    } else if (!first) {
        logmsg("the user's last session ended: every unit stops");
        logging_out = 1;
        logout_deadline = mono_us() + LOGOUT_STOP_US + 2000000ULL;
        stop_all(NULL);
    }
}

/* ---------- properties ---------- */

static void variant_string(DBusMessageIter *it, const char *v) {
    DBusMessageIter var;
    if (!v)
        v = "";
    dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "s", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &v);
    dbus_message_iter_close_container(it, &var);
}

static void variant_bool(DBusMessageIter *it, int b) {
    DBusMessageIter var;
    dbus_bool_t v = b;
    dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "b", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_BOOLEAN, &v);
    dbus_message_iter_close_container(it, &var);
}

static void variant_u32(DBusMessageIter *it, unsigned x) {
    DBusMessageIter var;
    dbus_uint32_t v = x;
    dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "u", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_UINT32, &v);
    dbus_message_iter_close_container(it, &var);
}

static void variant_i32(DBusMessageIter *it, int x) {
    DBusMessageIter var;
    dbus_int32_t v = x;
    dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "i", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_INT32, &v);
    dbus_message_iter_close_container(it, &var);
}

static void variant_u64(DBusMessageIter *it, unsigned long long x) {
    DBusMessageIter var;
    dbus_uint64_t v = x;
    dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "t", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_UINT64, &v);
    dbus_message_iter_close_container(it, &var);
}

static void variant_strings(DBusMessageIter *it, char *const *v, int n) {
    DBusMessageIter var, arr;
    dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "as", &var);
    dbus_message_iter_open_container(&var, DBUS_TYPE_ARRAY, "s", &arr);
    for (int i = 0; i < n; i++)
        dbus_message_iter_append_basic(&arr, DBUS_TYPE_STRING, &v[i]);
    dbus_message_iter_close_container(&var, &arr);
    dbus_message_iter_close_container(it, &var);
}

static void variant_strv(DBusMessageIter *it, const struct strv *s) {
    variant_strings(it, s->v, s->n);
}

/* ExecStart= and friends: a(sasbttttuii) (path, argv, ignore errors, start/exit times,
 * PID, code, status) for each command, the last run's record on the command it was. */
static void variant_exec(DBusMessageIter *it, const struct unit *u, int list) {
    const struct strv *lists[C_N] = {&u->cfg.exec_start_pre, &u->cfg.exec_start, &u->cfg.exec_start_post, &u->cfg.exec_stop,
                                     &u->cfg.exec_stop_post, &u->cfg.exec_reload};
    const struct strv *l = lists[list];
    DBusMessageIter var, arr, st, av;
    dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "a(sasbttttuii)", &var);
    dbus_message_iter_open_container(&var, DBUS_TYPE_ARRAY, "(sasbttttuii)", &arr);
    for (int i = 0; u->has_cfg && i < l->n; i++) {
        const char *line = l->v[i];
        int ign = 0;
        while (*line == '-' || *line == '@' || *line == ':' || *line == '+' || *line == '!')
            ign |= *line++ == '-';
        char w[1024];
        const char *p = line;
        dbus_message_iter_open_container(&arr, DBUS_TYPE_STRUCT, NULL, &st);
        char first[1024] = "";
        if (sd_word(&p, first, sizeof first, NULL) <= 0)
            first[0] = 0;
        const char *fp = first;
        dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &fp);
        dbus_message_iter_open_container(&st, DBUS_TYPE_ARRAY, "s", &av);
        p = line;
        while (sd_word(&p, w, sizeof w, NULL) > 0) {
            const char *wp = w;
            dbus_message_iter_append_basic(&av, DBUS_TYPE_STRING, &wp);
        }
        dbus_message_iter_close_container(&st, &av);
        dbus_bool_t b = ign;
        dbus_message_iter_append_basic(&st, DBUS_TYPE_BOOLEAN, &b);
        const struct execrec *r = list == C_START && u->main_rec.ran ? &u->main_rec : &u->rec[list];
        int mine = r->ran && r->idx == i;
        dbus_uint64_t t[4] = {mine ? r->start_rt : 0, mine ? r->start_mono : 0, mine ? r->exit_rt : 0, mine ? r->exit_mono : 0};
        for (int k = 0; k < 4; k++)
            dbus_message_iter_append_basic(&st, DBUS_TYPE_UINT64, &t[k]);
        dbus_uint32_t pid = mine ? r->pid : 0;
        dbus_int32_t code = mine ? r->code : 0, status = mine ? r->status : 0;
        dbus_message_iter_append_basic(&st, DBUS_TYPE_UINT32, &pid);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_INT32, &code);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_INT32, &status);
        dbus_message_iter_close_container(&arr, &st);
    }
    dbus_message_iter_close_container(&var, &arr);
    dbus_message_iter_close_container(it, &var);
}

static unsigned n_failed(void) {
    unsigned n = 0;
    for (int i = 0; i < MAX_UNITS; i++)
        n += units[i].used && units[i].state == S_FAILED;
    return n;
}

static unsigned n_jobs(void) {
    unsigned n = 0;
    for (int i = 0; i < MAX_UNITS; i++)
        n += units[i].used && units[i].job != J_NONE;
    return n;
}

static unsigned long long start_rt, start_mono;

static const char *const manager_props[] = {"Version", "Features", "Architecture", "Virtualization", "Environment", "ControlGroup",
                                            "SystemState", "NNames", "NFailedUnits", "NJobs", "UserspaceTimestamp",
                                            "UserspaceTimestampMonotonic", "FinishTimestamp", "FinishTimestampMonotonic", "Tainted",
                                            "UnitPath", NULL};
static const char *const unit_props[] = {"Id", "Names", "Following", "Requires", "Requisite", "Wants", "BindsTo", "PartOf",
                                         "Conflicts", "Before", "After", "WantedBy", "RequiredBy", "Triggers", "TriggeredBy",
                                         "Documentation", "Description", "LoadState", "ActiveState", "FreezerState", "SubState",
                                         "FragmentPath", "SourcePath", "DropInPaths", "UnitFileState", "UnitFilePreset",
                                         "StateChangeTimestamp", "StateChangeTimestampMonotonic", "ActiveEnterTimestamp",
                                         "ActiveEnterTimestampMonotonic", "ActiveExitTimestamp", "ActiveExitTimestampMonotonic",
                                         "InactiveEnterTimestamp", "InactiveEnterTimestampMonotonic", "InactiveExitTimestamp",
                                         "InactiveExitTimestampMonotonic", "CanStart", "CanStop", "CanReload", "CanIsolate",
                                         "Transient", "NeedDaemonReload", "ConditionResult", "AssertResult", "ConditionTimestamp",
                                         "AssertTimestamp", "RefuseManualStart", "RefuseManualStop", "StopWhenUnneeded",
                                         "LoadError", "Job", NULL};
static const char *const scope_props[] = {"ControlGroup", "Slice", "Result", NULL};
static const char *const service_props[] = {"Type", "Restart", "PIDFile", "RestartUSec", "TimeoutStartUSec", "TimeoutStopUSec",
                                            "RemainAfterExit", "GuessMainPID", "MainPID", "ControlPID", "StatusText", "StatusErrno",
                                            "Result", "NRestarts", "ExecMainStartTimestamp", "ExecMainStartTimestampMonotonic",
                                            "ExecMainExitTimestamp", "ExecMainExitTimestampMonotonic", "ExecMainPID", "ExecMainCode",
                                            "ExecMainStatus", "ExecStartPre", "ExecStart", "ExecStartPost", "ExecStop", "ExecStopPost",
                                            "ExecReload", "Slice", "ControlGroup", "Environment", "WorkingDirectory", "KillMode",
                                            "KillSignal", "BusName", "User", "Group", "HydraSandboxNotEnforced", NULL};

/* Appends property `name` of `iface` (unit `s`, or -1 for the manager) as a variant; 0 if
 * there is no such property. */
static int append_property(DBusMessageIter *it, const char *iface, int s, const char *name) {
    if (s < 0) {
        if (strcmp(iface, MANAGER_IFACE))
            return 0;
        if (!strcmp(name, "Version"))
            variant_string(it, sysmode ? "255" : VERSION);
        else if (!strcmp(name, "Features") || !strcmp(name, "Virtualization") || !strcmp(name, "Tainted"))
            variant_string(it, "");
        else if (!strcmp(name, "Architecture"))
            variant_string(it, "x86-64");
        else if (!strcmp(name, "SystemState"))
            variant_string(it, logging_out ? "stopping" : n_failed() ? "degraded" : "running");
        else if (!strcmp(name, "ControlGroup"))
            variant_string(it, sysmode ? "/" : base_rel);
        else if (!strcmp(name, "Environment"))
            variant_strings(it, env, nenv);
        else if (!strcmp(name, "NNames")) {
            unsigned n = 0;
            for (int i = 0; i < MAX_UNITS; i++)
                n += units[i].used;
            variant_u32(it, n);
        } else if (!strcmp(name, "NFailedUnits"))
            variant_u32(it, n_failed());
        else if (!strcmp(name, "NJobs"))
            variant_u32(it, n_jobs());
        else if (!strcmp(name, "UserspaceTimestamp") || !strcmp(name, "FinishTimestamp"))
            variant_u64(it, start_rt);
        else if (!strcmp(name, "UserspaceTimestampMonotonic") || !strcmp(name, "FinishTimestampMonotonic"))
            variant_u64(it, start_mono);
        else if (!strcmp(name, "UnitPath")) {
            char dirs[32][300];
            int nd = search_path(dirs, 32);
            char *p[32];
            for (int i = 0; i < nd; i++)
                p[i] = dirs[i];
            variant_strings(it, p, nd);
        } else
            return 0;
        return 1;
    }
    const struct unit *u = &units[s];
    static const struct strv none;
    const struct unitcfg *c = u->has_cfg ? &u->cfg : NULL;
    if (!strcmp(iface, UNIT_IFACE)) {
        if (!strcmp(name, "Id"))
            variant_string(it, u->name);
        else if (!strcmp(name, "Names")) {
            char *n = (char *)u->name;
            variant_strings(it, &n, 1);
        } else if (!strcmp(name, "Following") || !strcmp(name, "UnitFilePreset"))
            variant_string(it, "");
        else if (!strcmp(name, "Requires")) {
            struct strv l = {0};
            pulled(u, 1, &l);
            variant_strv(it, &l);
            sv_free(&l);
        } else if (!strcmp(name, "Wants")) {
            struct strv l = {0};
            pulled(u, 0, &l);
            variant_strv(it, &l);
            sv_free(&l);
        } else if (!strcmp(name, "Requisite"))
            variant_strv(it, c ? &c->requisite : &none);
        else if (!strcmp(name, "BindsTo"))
            variant_strv(it, c ? &c->bindsto : &none);
        else if (!strcmp(name, "PartOf"))
            variant_strv(it, c ? &c->partof : &none);
        else if (!strcmp(name, "Conflicts"))
            variant_strv(it, c ? &c->conflicts : &none);
        else if (!strcmp(name, "Before"))
            variant_strv(it, c ? &c->before : &none);
        else if (!strcmp(name, "After"))
            variant_strv(it, c ? &c->after : &none);
        else if (!strcmp(name, "WantedBy") || !strcmp(name, "RequiredBy")) {
            /* (the units whose .wants/.requires or Wants=/Requires= name this one) */
            struct strv l = {0};
            int req = name[0] == 'R';
            for (int i = 0; i < MAX_UNITS; i++) {
                const struct unit *v = &units[i];
                if (!v->used || !v->has_cfg)
                    continue;
                struct strv p = {0};
                pulled(v, req, &p);
                if (sv_has(&p, u->name))
                    sv_add_unique(&l, v->name);
                sv_free(&p);
            }
            variant_strv(it, &l);
            sv_free(&l);
        } else if (!strcmp(name, "Triggers") || !strcmp(name, "TriggeredBy"))
            variant_strv(it, &none);
        else if (!strcmp(name, "Documentation"))
            variant_strv(it, c ? &c->documentation : &none);
        else if (!strcmp(name, "Description"))
            variant_string(it, u->desc);
        else if (!strcmp(name, "LoadState"))
            variant_string(it, u->kind == K_SCOPE || u->scope ? "loaded" : load_names[u->load]);
        else if (!strcmp(name, "ActiveState"))
            variant_string(it, active_names[u->state]);
        else if (!strcmp(name, "FreezerState"))
            variant_string(it, "running");
        else if (!strcmp(name, "SubState"))
            variant_string(it, sub_state(u));
        else if (!strcmp(name, "FragmentPath"))
            variant_string(it, u->load == L_LOADED || u->load == L_BAD ? u->fragment : "");
        else if (!strcmp(name, "SourcePath"))
            variant_string(it, u->source);
        else if (!strcmp(name, "DropInPaths"))
            variant_strv(it, &u->dropins);
        else if (!strcmp(name, "UnitFileState")) {
            char fs[32];
            if (u->kind == K_SCOPE || u->scope)
                fs[0] = 0;
            else
                unit_file_state(u, fs, sizeof fs);
            variant_string(it, fs);
        } else if (!strcmp(name, "StateChangeTimestamp"))
            variant_u64(it, u->ts_state);
        else if (!strcmp(name, "StateChangeTimestampMonotonic"))
            variant_u64(it, u->tm_state);
        else if (!strcmp(name, "ActiveEnterTimestamp"))
            variant_u64(it, u->ts_active_enter);
        else if (!strcmp(name, "ActiveEnterTimestampMonotonic"))
            variant_u64(it, u->tm_active_enter);
        else if (!strcmp(name, "ActiveExitTimestamp"))
            variant_u64(it, u->ts_active_exit);
        else if (!strcmp(name, "ActiveExitTimestampMonotonic"))
            variant_u64(it, u->tm_active_exit);
        else if (!strcmp(name, "InactiveEnterTimestamp"))
            variant_u64(it, u->ts_inactive_enter);
        else if (!strcmp(name, "InactiveEnterTimestampMonotonic"))
            variant_u64(it, u->tm_inactive_enter);
        else if (!strcmp(name, "InactiveExitTimestamp"))
            variant_u64(it, u->ts_inactive_exit);
        else if (!strcmp(name, "InactiveExitTimestampMonotonic"))
            variant_u64(it, u->tm_inactive_exit);
        else if (!strcmp(name, "CanStart"))
            variant_bool(it, u->kind != K_SCOPE && !u->scope && u->load == L_LOADED && !(c && c->refuse_manual_start));
        else if (!strcmp(name, "CanStop"))
            variant_bool(it, !(c && c->refuse_manual_stop));
        else if (!strcmp(name, "CanReload"))
            variant_bool(it, c && c->exec_reload.n > 0);
        else if (!strcmp(name, "CanIsolate"))
            variant_bool(it, 0);
        else if (!strcmp(name, "Transient"))
            variant_bool(it, u->scope);
        else if (!strcmp(name, "NeedDaemonReload"))
            variant_bool(it, 0);
        else if (!strcmp(name, "ConditionResult"))
            variant_bool(it, u->condition_result);
        else if (!strcmp(name, "AssertResult"))
            variant_bool(it, 1);
        else if (!strcmp(name, "ConditionTimestamp") || !strcmp(name, "AssertTimestamp"))
            variant_u64(it, u->condition_ts);
        else if (!strcmp(name, "RefuseManualStart"))
            variant_bool(it, c && c->refuse_manual_start);
        else if (!strcmp(name, "RefuseManualStop"))
            variant_bool(it, c && c->refuse_manual_stop);
        else if (!strcmp(name, "StopWhenUnneeded"))
            variant_bool(it, c && c->stop_when_unneeded);
        else if (!strcmp(name, "LoadError")) {
            DBusMessageIter var, st;
            const char *en = u->load == L_NOT_FOUND ? "org.freedesktop.systemd1.NoSuchUnit" : u->load == L_BAD ? "org.freedesktop.systemd1.BadUnitSetting" : "";
            char msg[400];
            if (u->load == L_NOT_FOUND)
                snprintf(msg, sizeof msg, "Unit %s not found.", u->name);
            else
                snprintf(msg, sizeof msg, "%s", u->load == L_BAD ? u->load_error : "");
            const char *mp = msg;
            dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "(ss)", &var);
            dbus_message_iter_open_container(&var, DBUS_TYPE_STRUCT, NULL, &st);
            dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &en);
            dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &mp);
            dbus_message_iter_close_container(&var, &st);
            dbus_message_iter_close_container(it, &var);
        } else if (!strcmp(name, "Job")) {
            DBusMessageIter var, st;
            char jp[96];
            dbus_uint32_t id = u->job ? u->job_id : 0;
            if (id)
                job_path(id, jp, sizeof jp);
            else
                snprintf(jp, sizeof jp, "/");
            const char *j = jp;
            dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "(uo)", &var);
            dbus_message_iter_open_container(&var, DBUS_TYPE_STRUCT, NULL, &st);
            dbus_message_iter_append_basic(&st, DBUS_TYPE_UINT32, &id);
            dbus_message_iter_append_basic(&st, DBUS_TYPE_OBJECT_PATH, &j);
            dbus_message_iter_close_container(&var, &st);
            dbus_message_iter_close_container(it, &var);
        } else
            return 0;
        return 1;
    }
    if (!strcmp(iface, SCOPE_IFACE) || !strcmp(iface, SERVICE_IFACE)) {
        if (!strcmp(name, "ControlGroup")) {
            char cg[600];
            struct stat st;
            snprintf(cg, sizeof cg, "%s/%s", base_rel, u->rel);
            char abs[700];
            snprintf(abs, sizeof abs, "%s/%s", base_abs, u->rel);
            /* (a service's group only while it exists: systemctl status shows its tree) */
            variant_string(it, u->scope || stat(abs, &st) == 0 ? cg : "");
            return 1;
        }
        if (!strcmp(name, "Slice")) {
            variant_string(it, u->slice);
            return 1;
        }
        if (!strcmp(name, "Result")) {
            variant_string(it, u->result);
            return 1;
        }
        if (!strcmp(iface, SCOPE_IFACE))
            return 0;
        if (!strcmp(name, "Type"))
            variant_string(it, sd_type_names[c ? c->type : 0]);
        else if (!strcmp(name, "Restart"))
            variant_string(it, sd_restart_names[c ? c->restart : 0]);
        else if (!strcmp(name, "PIDFile"))
            variant_string(it, c && c->pid_file ? c->pid_file : "");
        else if (!strcmp(name, "BusName"))
            variant_string(it, c && c->bus_name ? c->bus_name : "");
        else if (!strcmp(name, "RestartUSec"))
            variant_u64(it, c ? c->restart_us : 100000);
        else if (!strcmp(name, "TimeoutStartUSec"))
            variant_u64(it, c ? c->timeout_start_us : 90000000);
        else if (!strcmp(name, "TimeoutStopUSec"))
            variant_u64(it, c ? c->timeout_stop_us : 90000000);
        else if (!strcmp(name, "RemainAfterExit"))
            variant_bool(it, c && c->remain_after_exit);
        else if (!strcmp(name, "GuessMainPID"))
            variant_bool(it, !c || c->guess_main_pid);
        else if (!strcmp(name, "MainPID"))
            variant_u32(it, u->main_pid > 0 ? (unsigned)u->main_pid : 0);
        else if (!strcmp(name, "ControlPID"))
            variant_u32(it, u->control_pid > 0 ? (unsigned)u->control_pid : 0);
        else if (!strcmp(name, "StatusText"))
            variant_string(it, u->status_text);
        else if (!strcmp(name, "StatusErrno"))
            variant_i32(it, 0);
        else if (!strcmp(name, "NRestarts"))
            variant_u32(it, u->n_restarts);
        else if (!strcmp(name, "ExecMainStartTimestamp"))
            variant_u64(it, u->main_rec.start_rt);
        else if (!strcmp(name, "ExecMainStartTimestampMonotonic"))
            variant_u64(it, u->main_rec.start_mono);
        else if (!strcmp(name, "ExecMainExitTimestamp"))
            variant_u64(it, u->main_rec.exit_rt);
        else if (!strcmp(name, "ExecMainExitTimestampMonotonic"))
            variant_u64(it, u->main_rec.exit_mono);
        else if (!strcmp(name, "ExecMainPID"))
            variant_u32(it, u->main_rec.pid);
        else if (!strcmp(name, "ExecMainCode"))
            variant_i32(it, u->main_rec.code);
        else if (!strcmp(name, "ExecMainStatus"))
            variant_i32(it, u->main_rec.status);
        else if (!strcmp(name, "Environment"))
            variant_strv(it, c ? &c->environment : &none);
        else if (!strcmp(name, "WorkingDirectory"))
            variant_string(it, c && c->working_directory ? c->working_directory : "");
        else if (!strcmp(name, "KillMode"))
            variant_string(it, sd_kill_names[c ? c->kill_mode : 0]);
        else if (!strcmp(name, "KillSignal"))
            variant_i32(it, c ? c->kill_signal : SIGTERM);
        else if (!strcmp(name, "HydraSandboxNotEnforced")) {
            struct strv l = {0};
            if (c && sysmode)
                sys_unenforced(u, &l);
            variant_strv(it, &l);
            sv_free(&l);
        } else if (!strcmp(name, "User") || !strcmp(name, "Group"))
            variant_string(it, c ? (name[0] == 'U' ? c->user : c->group) : "");
        else {
            for (int k = 0; k < C_N; k++)
                if (!strcmp(name, cmd_names[k])) {
                    variant_exec(it, u, k);
                    return 1;
                }
            return 0;
        }
        return 1;
    }
    return 0;
}

/* The interfaces of unit `s` after Unit: Scope, Service or none. */
static const char *type_iface(int s) {
    if (s < 0)
        return NULL;
    if (units[s].scope || units[s].kind == K_SCOPE)
        return SCOPE_IFACE;
    if (units[s].kind == K_SERVICE)
        return SERVICE_IFACE;
    return NULL;
}

static void append_all(DBusMessageIter *dict, const char *iface, int s, const char *const *names) {
    DBusMessageIter entry;
    for (int i = 0; names && names[i]; i++) {
        dbus_message_iter_open_container(dict, DBUS_TYPE_DICT_ENTRY, NULL, &entry);
        dbus_message_iter_append_basic(&entry, DBUS_TYPE_STRING, &names[i]);
        if (!append_property(&entry, iface, s, names[i]))
            variant_string(&entry, "");
        dbus_message_iter_close_container(dict, &entry);
    }
}

static DBusMessage *handle_properties(DBusMessage *m, int s, const char *member) {
    const char *iface = NULL, *name = NULL;
    if (!strcmp(member, "Get")) {
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &iface, DBUS_TYPE_STRING, &name, DBUS_TYPE_INVALID))
            return error(m, DBUS_ERROR_INVALID_ARGS, "expected (ss)");
        DBusMessage *r = dbus_message_new_method_return(m);
        DBusMessageIter it;
        dbus_message_iter_init_append(r, &it);
        /* An empty interface: any of the object's */
        const char *ifaces[] = {s < 0 ? MANAGER_IFACE : UNIT_IFACE, type_iface(s), NULL};
        int ok = 0;
        for (int i = 0; ifaces[i] && !ok; i++)
            if (!*iface || !strcmp(iface, ifaces[i]))
                ok = append_property(&it, ifaces[i], s, name);
        if (!ok) {
            dbus_message_unref(r);
            return error(m, DBUS_ERROR_UNKNOWN_PROPERTY, "Unknown property %s.%s", iface, name);
        }
        return r;
    }
    if (!strcmp(member, "GetAll")) {
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &iface, DBUS_TYPE_INVALID))
            return error(m, DBUS_ERROR_INVALID_ARGS, "expected (s)");
        DBusMessage *r = dbus_message_new_method_return(m);
        DBusMessageIter it, dict;
        dbus_message_iter_init_append(r, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &dict);
        const char *ti = type_iface(s);
        if (s < 0 && (!*iface || !strcmp(iface, MANAGER_IFACE)))
            append_all(&dict, MANAGER_IFACE, -1, manager_props);
        if (s >= 0 && (!*iface || !strcmp(iface, UNIT_IFACE)))
            append_all(&dict, UNIT_IFACE, s, unit_props);
        if (ti && (!*iface || !strcmp(iface, ti)))
            append_all(&dict, ti, s, !strcmp(ti, SCOPE_IFACE) ? scope_props : service_props);
        dbus_message_iter_close_container(&it, &dict);
        return r;
    }
    if (!strcmp(member, "Set"))
        return error(m, DBUS_ERROR_PROPERTY_READ_ONLY, "Properties are read-only here");
    return error(m, DBUS_ERROR_UNKNOWN_METHOD, "Unknown method %s", member);
}

/* PropertiesChanged of unit `u` (its states): KDE and systemctl --wait follow these. */
static void props_changed_signal(const struct unit *u) {
    int s = (int)(u - units);
    if (s < 0 || s >= MAX_UNITS || !u->used)
        return;
    DBusMessage *sig = dbus_message_new_signal(u->path, PROPS_IFACE, "PropertiesChanged");
    DBusMessageIter it, dict, inv;
    const char *iface = UNIT_IFACE;
    dbus_message_iter_init_append(sig, &it);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &iface);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &dict);
    static const char *const changed[] = {"ActiveState", "SubState", "StateChangeTimestamp", "ActiveEnterTimestamp",
                                          "ActiveExitTimestamp", "InactiveEnterTimestamp", "InactiveExitTimestamp", NULL};
    append_all(&dict, UNIT_IFACE, s, changed);
    dbus_message_iter_close_container(&it, &dict);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "s", &inv);
    dbus_message_iter_close_container(&it, &inv);
    emit(sig);
}

/* ---------- the manager ---------- */

/* Environment: sets `kv` (NAME=value) or with `unset`, removes NAME (`kv` is the name). */
static void env_set(const char *kv, int unset) {
    size_t n = unset ? strlen(kv) : (size_t)(strchr(kv, '=') ? strchr(kv, '=') - kv : 0);
    if (n == 0)
        return;
    for (int i = 0; i < nenv; i++)
        if (!strncmp(env[i], kv, n) && env[i][n] == '=') {
            free(env[i]);
            env[i] = env[--nenv];
            break;
        }
    if (!unset && nenv < MAX_ENV)
        env[nenv++] = strdup(kv);
    env[nenv] = NULL;
}

/* Applies the string array argument at `it` to the environment. */
static void env_apply(DBusMessageIter *it, int unset) {
    DBusMessageIter arr;
    if (dbus_message_iter_get_arg_type(it) != DBUS_TYPE_ARRAY)
        return;
    dbus_message_iter_recurse(it, &arr);
    for (; dbus_message_iter_get_arg_type(&arr) == DBUS_TYPE_STRING; dbus_message_iter_next(&arr)) {
        const char *s;
        dbus_message_iter_get_basic(&arr, &s);
        env_set(s, unset);
    }
}

/* The unit whose group holds process `pid`, or -1 (-2: no such process). */
static int unit_of_pid(unsigned pid) {
    char f[64], line[700];
    snprintf(f, sizeof f, "/proc/%u/cgroup", pid);
    FILE *c = fopen(f, "re");
    if (!c)
        return -2;
    int s = -1;
    size_t bl = strlen(base_rel);
    while (fgets(line, sizeof line, c)) {
        line[strcspn(line, "\n")] = 0;
        if (strncmp(line, "0::", 3) || strncmp(line + 3, base_rel, bl) || line[3 + bl] != '/')
            continue;
        const char *rel = line + 4 + bl;
        size_t best = 0;
        for (int i = 0; i < MAX_UNITS; i++) {
            size_t n = strlen(units[i].rel);
            if (units[i].used && n > best && !strncmp(rel, units[i].rel, n) && (rel[n] == 0 || rel[n] == '/'))
                s = i, best = n;
        }
    }
    fclose(c);
    if (s < 0)
        for (int i = 0; i < MAX_UNITS; i++)
            if (units[i].used && units[i].kind == K_SERVICE && (units[i].main_pid == (pid_t)pid || units[i].control_pid == (pid_t)pid))
                return i;
    return s;
}

/* The unit named by the call's first argument (loaded if need be). */
static DBusMessage *unit_arg(DBusMessage *m, int *s, const char **out_name, int load) {
    const char *name = NULL;
    DBusMessageIter it;
    if (!dbus_message_iter_init(m, &it) || dbus_message_iter_get_arg_type(&it) != DBUS_TYPE_STRING)
        return error(m, DBUS_ERROR_INVALID_ARGS, "expected a unit name");
    dbus_message_iter_get_basic(&it, &name);
    if (out_name)
        *out_name = name;
    *s = unit_by_name(name);
    if (load && (*s < 0 || units[*s].kind != K_SCOPE))
        *s = load_unit(name);
    if (*s < 0)
        return error(m, sd_name_valid(name) ? "org.freedesktop.systemd1.NoSuchUnit" : DBUS_ERROR_INVALID_ARGS,
                     sd_name_valid(name) ? "Unit %s not loaded." : "Invalid unit name: %s", name);
    return NULL;
}

static void append_unit_struct(DBusMessageIter *arr, const struct unit *u) {
    DBusMessageIter st;
    const char *v[] = {u->name, u->desc, u->kind == K_SCOPE || u->scope ? "loaded" : load_names[u->load], active_names[u->state],
                       sub_state(u), ""};
    char jp[96];
    dbus_uint32_t job = u->job ? u->job_id : 0;
    if (job)
        job_path(job, jp, sizeof jp);
    else
        snprintf(jp, sizeof jp, "/");
    const char *path = u->path, *jt = job_names[u->job], *jpp = jp;
    dbus_message_iter_open_container(arr, DBUS_TYPE_STRUCT, NULL, &st);
    for (int k = 0; k < 6; k++)
        dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &v[k]);
    dbus_message_iter_append_basic(&st, DBUS_TYPE_OBJECT_PATH, &path);
    dbus_message_iter_append_basic(&st, DBUS_TYPE_UINT32, &job);
    dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &jt);
    dbus_message_iter_append_basic(&st, DBUS_TYPE_OBJECT_PATH, &jpp);
    dbus_message_iter_close_container(arr, &st);
}

/* Whether unit `u` matches states `states` (load, active or sub state names; none: any)
 * and patterns `pats` (shell patterns; none: any). */
static int unit_matches(const struct unit *u, const struct strv *states, const struct strv *pats) {
    if (states && states->n) {
        const char *ls = u->kind == K_SCOPE || u->scope ? "loaded" : load_names[u->load];
        if (!sv_has(states, ls) && !sv_has(states, active_names[u->state]) && !sv_has(states, sub_state(u)))
            return 0;
    }
    if (pats && pats->n) {
        int ok = 0;
        for (int i = 0; i < pats->n && !ok; i++)
            ok = !fnmatch(pats->v[i], u->name, FNM_NOESCAPE);
        return ok;
    }
    return 1;
}

static void read_strv_arg(DBusMessageIter *it, struct strv *out) {
    DBusMessageIter arr;
    if (dbus_message_iter_get_arg_type(it) != DBUS_TYPE_ARRAY)
        return;
    dbus_message_iter_recurse(it, &arr);
    for (; dbus_message_iter_get_arg_type(&arr) == DBUS_TYPE_STRING; dbus_message_iter_next(&arr)) {
        const char *s;
        dbus_message_iter_get_basic(&arr, &s);
        sv_add(out, s);
    }
}

static DBusMessage *list_units(DBusMessage *m, const char *member) {
    struct strv states = {0}, pats = {0}, names = {0};
    DBusMessageIter it;
    if (dbus_message_iter_init(m, &it)) {
        if (!strcmp(member, "ListUnitsByNames"))
            read_strv_arg(&it, &names);
        else {
            read_strv_arg(&it, &states);
            if (dbus_message_iter_next(&it))
                read_strv_arg(&it, &pats);
        }
    }
    for (int i = 0; i < names.n; i++)
        load_unit(names.v[i]);
    DBusMessage *r = dbus_message_new_method_return(m);
    DBusMessageIter arr;
    dbus_message_iter_init_append(r, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "(ssssssouso)", &arr);
    for (int i = 0; i < MAX_UNITS; i++) {
        if (!units[i].used)
            continue;
        if (names.n ? !sv_has(&names, units[i].name) : !unit_matches(&units[i], &states, &pats))
            continue;
        append_unit_struct(&arr, &units[i]);
    }
    dbus_message_iter_close_container(&it, &arr);
    sv_free(&states);
    sv_free(&pats);
    sv_free(&names);
    return r;
}

static DBusMessage *list_jobs(DBusMessage *m) {
    DBusMessage *r = dbus_message_new_method_return(m);
    DBusMessageIter it, arr, st;
    dbus_message_iter_init_append(r, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "(usssoo)", &arr);
    for (int i = 0; i < MAX_UNITS; i++) {
        const struct unit *u = &units[i];
        if (!u->used || u->job == J_NONE)
            continue;
        char jp[96];
        job_path(u->job_id, jp, sizeof jp);
        dbus_uint32_t id = u->job_id;
        const char *n = u->name, *t = job_names[u->job], *state = u->job_waiting ? "waiting" : "running", *up = u->path, *j = jp;
        dbus_message_iter_open_container(&arr, DBUS_TYPE_STRUCT, NULL, &st);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_UINT32, &id);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &n);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &t);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &state);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_OBJECT_PATH, &j);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_OBJECT_PATH, &up);
        dbus_message_iter_close_container(&arr, &st);
    }
    dbus_message_iter_close_container(&it, &arr);
    return r;
}

/* StartUnit, StopUnit, RestartUnit, TryRestartUnit, ReloadUnit, ReloadOrRestartUnit,
 * ReloadOrTryRestartUnit (ss name, mode). */
static DBusMessage *unit_job(DBusMessage *m, const char *member) {
    int s;
    const char *name = NULL;
    DBusMessage *e = unit_arg(m, &s, &name, 1);
    if (e)
        return e;
    struct unit *u = &units[s];
    if (u->kind == K_SCOPE || u->scope) {
        if (!strcmp(member, "StopUnit")) {
            int n = kill_group(u->rel, SIGTERM);
            if (verbose)
                logmsg("StopUnit %s: signal %d to %d process(es)", u->name, SIGTERM, n);
            reply_job(m, u->name);
            return NULL;
        }
        return error(m, "org.freedesktop.systemd1.JobTypeNotApplicable", "Job type %s is not applicable for unit %s.", member, u->name);
    }
    int active = u->state == S_ACTIVE || u->state == S_RELOADING || u->state == S_ACTIVATING;
    int type;
    if (!strcmp(member, "StartUnit"))
        type = J_START;
    else if (!strcmp(member, "StopUnit"))
        type = J_STOP;
    else if (!strcmp(member, "RestartUnit"))
        type = J_RESTART;
    else if (!strcmp(member, "TryRestartUnit"))
        type = active ? J_RESTART : J_NONE;
    else if (!strcmp(member, "ReloadUnit"))
        type = J_RELOAD;
    else if (!strcmp(member, "ReloadOrRestartUnit"))
        type = u->has_cfg && u->cfg.exec_reload.n && u->state == S_ACTIVE ? J_RELOAD : J_RESTART;
    else /* ReloadOrTryRestartUnit */
        type = !active ? J_NONE : u->has_cfg && u->cfg.exec_reload.n ? J_RELOAD : J_RESTART;
    if (type == J_NONE) {
        reply_job(m, u->name);
        return NULL;
    }
    /* (a package upgrade's restart of a baseline unit that is not running: left alone) */
    if (sysmode && (type == J_START || type == J_RESTART) && (u->state == S_INACTIVE || u->state == S_FAILED) &&
        sys_boot_skipped(u->name) && from_package_script(sender_pid(m))) {
        logmsg("%s %s from a package script: the unit is in the baseline (enabled before Hydra's manager) and not running: left alone", member, u->name);
        reply_job(m, u->name);
        return NULL;
    }
    if (type != J_STOP && u->load != L_LOADED) {
        if (u->load == L_NOT_FOUND)
            return error(m, "org.freedesktop.systemd1.NoSuchUnit", "Unit %s not found.", u->name);
        if (u->load == L_MASKED)
            return error(m, "org.freedesktop.systemd1.UnitMasked", "Unit %s is masked.", u->name);
        return error(m, "org.freedesktop.systemd1.BadUnitSetting", "Unit %s has a bad unit file setting.", u->name);
    }
    if (type == J_RELOAD && !(u->has_cfg && u->cfg.exec_reload.n))
        return error(m, "org.freedesktop.systemd1.JobTypeNotApplicable", "Job type reload is not applicable for unit %s.", u->name);
    /* (a reload while a stop is queued or under way: refused, as systemd's transaction is) */
    if (type == J_RELOAD && (u->job == J_STOP || (u->phase >= P_STOP && u->phase <= P_STOPPOST)))
        return error(m, "org.freedesktop.systemd1.TransactionIsDestructive",
                     "Transaction for %s/reload is destructive (%s has 'stop' job queued, but 'reload' is included in transaction).",
                     u->name, u->name);
    if ((type == J_START || type == J_RESTART) && u->has_cfg && u->cfg.refuse_manual_start)
        return error(m, "org.freedesktop.systemd1.OperationRefused",
                     "Operation refused, unit %s may be requested by dependency only (it is configured to refuse manual start/stop).", u->name);
    if (type == J_STOP && u->has_cfg && u->cfg.refuse_manual_stop)
        return error(m, "org.freedesktop.systemd1.OperationRefused",
                     "Operation refused, unit %s may be requested by dependency only (it is configured to refuse manual start/stop).", u->name);
    unsigned txn = next_txn++;
    if (type == J_START) {
        char err[300];
        if (add_start_jobs(s, txn, 0, 0, 1, err, sizeof err) < 0) {
            /* (the jobs added so far go) */
            for (int i = 0; i < MAX_UNITS; i++)
                if (units[i].used && units[i].job != J_NONE && units[i].txn == txn && units[i].job_waiting)
                    finish_job(&units[i], "canceled");
            return error(m, "org.freedesktop.systemd1.NoSuchUnit", "%s", err);
        }
    } else if (type == J_STOP)
        add_stop_jobs(s, txn, 0, 1);
    else {
        add_job(u, type, txn, 1);
        if (type == J_RESTART) {
            /* (and what it pulls in that is not running) */
            char err[300];
            for (int req = 1; req >= 0; req--) {
                struct strv l = {0};
                pulled(u, req, &l);
                for (int i = 0; i < l.n; i++) {
                    int d = load_unit(l.v[i]);
                    if (d >= 0 && units[d].state != S_ACTIVE)
                        add_start_jobs(d, txn, 0, 1, 0, err, sizeof err);
                }
                sv_free(&l);
            }
        }
    }
    /* the reply with the job's path, then the work */
    char jp[96];
    job_path(u->job_id, jp, sizeof jp);
    DBusMessage *r = reply_path(m, jp);
    send_reply(r);
    run_jobs();
    return NULL;
}

static DBusMessage *handle_manager(DBusMessage *m, const char *member) {
    int s;
    DBusMessage *e;
    if (!strcmp(member, "StartTransientUnit"))
        return start_transient(m);
    if (!strcmp(member, "StartUnit") || !strcmp(member, "StopUnit") || !strcmp(member, "RestartUnit") || !strcmp(member, "TryRestartUnit") ||
        !strcmp(member, "ReloadUnit") || !strcmp(member, "ReloadOrRestartUnit") || !strcmp(member, "ReloadOrTryRestartUnit"))
        return unit_job(m, member);
    if (!strcmp(member, "GetUnit") || !strcmp(member, "LoadUnit")) {
        const char *name;
        const char *arg0 = NULL;
        dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &arg0, DBUS_TYPE_INVALID);
        int existed = arg0 && unit_by_name(arg0) >= 0;
        /* (GetUnit loads a name it does not know quietly: UnitNew only if it is kept) */
        int quiet = !strcmp(member, "GetUnit") && !existed;
        quiet_units += quiet;
        e = unit_arg(m, &s, &name, 1);
        if (e) {
            quiet_units -= quiet;
            return e;
        }
        /* (a scope that has gone has no unit file: not loaded, as in systemd; the entry
         * made just to look is dropped again, without signals) */
        if (!strcmp(member, "GetUnit") && units[s].state == S_INACTIVE && !units[s].scope && units[s].job == J_NONE &&
            (units[s].load == L_NOT_FOUND || units[s].kind == K_SCOPE)) {
            if (!existed)
                drop_unit(s);
            quiet_units -= quiet;
            return error(m, "org.freedesktop.systemd1.NoSuchUnit", "Unit %s not loaded.", name);
        }
        quiet_units -= quiet;
        if (quiet)
            unit_signal("UnitNew", &units[s]);
        return reply_path(m, units[s].path);
    }
    if (!strcmp(member, "GetUnitByPID")) {
        dbus_uint32_t pid = 0;
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_UINT32, &pid, DBUS_TYPE_INVALID))
            return error(m, DBUS_ERROR_INVALID_ARGS, "expected (u)");
        if (pid == 0)
            pid = sender_pid(m);
        s = unit_of_pid(pid);
        if (s == -2)
            return error(m, "org.freedesktop.DBus.Error.UnixProcessIdUnknown", "PID %u does not exist.", pid);
        if (s < 0)
            return error(m, "org.freedesktop.systemd1.NoUnitForPID", "PID %u does not belong to any loaded unit.", pid);
        return reply_path(m, units[s].path);
    }
    if (!strcmp(member, "ListUnits") || !strcmp(member, "ListUnitsFiltered") || !strcmp(member, "ListUnitsByPatterns") ||
        !strcmp(member, "ListUnitsByNames"))
        return list_units(m, member);
    if (!strcmp(member, "ListJobs"))
        return list_jobs(m);
    if (!strcmp(member, "KillUnit")) {
        const char *name, *whom = "all";
        dbus_int32_t sig = SIGTERM;
        if ((e = unit_arg(m, &s, &name, 0)))
            return e;
        dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &name, DBUS_TYPE_STRING, &whom, DBUS_TYPE_INT32, &sig, DBUS_TYPE_INVALID);
        struct unit *u = &units[s];
        int n = 0;
        if (u->scope || u->kind == K_SCOPE || !strcmp(whom, "all") || !strcmp(whom, "cgroup")) {
            n = kill_group(u->rel, sig);
            if (!n && u->main_pid > 0)
                n = kill(u->main_pid, sig) == 0;
        } else if (!strcmp(whom, "main") && u->main_pid > 0)
            n = kill(u->main_pid, sig) == 0;
        else if (!strcmp(whom, "control") && u->control_pid > 0)
            n = kill(u->control_pid, sig) == 0;
        if (verbose)
            logmsg("KillUnit %s: signal %d to %d process(es)", u->name, sig, n);
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "ResetFailedUnit")) {
        if ((e = unit_arg(m, &s, NULL, 0)))
            return e;
        if (units[s].state == S_FAILED)
            set_state(&units[s], S_INACTIVE);
        snprintf(units[s].result, sizeof units[s].result, "success");
        units[s].nstarts = 0;
        units[s].n_restarts = 0;
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "ResetFailed")) {
        for (int i = 0; i < MAX_UNITS; i++)
            if (units[i].used) {
                if (units[i].state == S_FAILED)
                    set_state(&units[i], S_INACTIVE);
                snprintf(units[i].result, sizeof units[i].result, "success");
                units[i].nstarts = 0;
            }
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "Reload")) {
        /* daemon-reload: every unit's files are read again (running ones too: their next
         * start uses the new settings; their processes go on) */
        for (int i = 0; i < MAX_UNITS; i++) {
            struct unit *u = &units[i];
            if (!u->used || u->kind == K_SCOPE || u->scope)
                continue;
            if (u->state == S_INACTIVE || u->state == S_FAILED || u->job == J_NONE) {
                struct unitcfg keep;
                /* (a running service keeps its commands' records: only the settings change) */
                int running = u->state != S_INACTIVE && u->state != S_FAILED;
                if (running) {
                    keep = u->cfg;
                    memset(&u->cfg, 0, sizeof u->cfg);
                    u->has_cfg = 0;
                }
                read_unit_files(u);
                if (running && u->load != L_LOADED) {
                    /* (its file went: it keeps what it had until it stops) */
                    sd_cfg_free(&u->cfg);
                    u->cfg = keep;
                    u->load = L_LOADED;
                } else if (running)
                    sd_cfg_free(&keep);
            }
        }
        logmsg("unit files read again (daemon-reload)");
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "Subscribe") || !strcmp(member, "Unsubscribe"))
        return dbus_message_new_method_return(m);
    if (!strcmp(member, "SetEnvironment") || !strcmp(member, "UnsetEnvironment") || !strcmp(member, "UnsetAndSetEnvironment")) {
        DBusMessageIter it;
        if (!dbus_message_iter_init(m, &it))
            return error(m, DBUS_ERROR_INVALID_ARGS, "expected (as)");
        if (!strcmp(member, "UnsetAndSetEnvironment")) {
            env_apply(&it, 1);
            dbus_message_iter_next(&it);
            env_apply(&it, 0);
        } else
            env_apply(&it, !strcmp(member, "UnsetEnvironment"));
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "GetUnitFileState")) {
        const char *name;
        if ((e = unit_arg(m, &s, &name, 1)))
            return e;
        char fs[32];
        unit_file_state(&units[s], fs, sizeof fs);
        if (!*fs)
            return error(m, "org.freedesktop.DBus.Error.FileNotFound", "No such file or directory");
        DBusMessage *r = dbus_message_new_method_return(m);
        const char *f = fs;
        dbus_message_append_args(r, DBUS_TYPE_STRING, &f, DBUS_TYPE_INVALID);
        return r;
    }
    DBusMessage *ir = install_call(m, member);
    if (ir)
        return ir;
    if (!strcmp(member, "GetDefaultTarget"))
        return get_default_target(m);
    if (!strcmp(member, "GetUnitFileLinks")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        DBusMessageIter it, arr;
        dbus_message_iter_init_append(r, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "s", &arr);
        dbus_message_iter_close_container(&it, &arr);
        return r;
    }
    if (sysmode && (!strcmp(member, "ListUnitFilesByPatterns") || !strcmp(member, "ListUnitFiles")))
        return sys_list_unit_files(m, member);
    if (!strcmp(member, "ListUnitFilesByPatterns") || !strcmp(member, "ListUnitFiles")) {
        /* No unit files: startplasma then keeps its own (non-systemd) start (systemctl
         * lists unit files itself: there is no /run/systemd/system) */
        DBusMessage *r = dbus_message_new_method_return(m);
        DBusMessageIter it, arr;
        dbus_message_iter_init_append(r, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "(ss)", &arr);
        dbus_message_iter_close_container(&it, &arr);
        return r;
    }
    if (!strcmp(member, "HydraGraphical") && !sysmode) {
        /* hydra-systemd-user --graphical / --graphical-end (b: started) */
        dbus_bool_t on = 1;
        dbus_message_get_args(m, NULL, DBUS_TYPE_BOOLEAN, &on, DBUS_TYPE_INVALID);
        logmsg("the graphical session %s", on ? "started: graphical-session.target starts" : "ends: graphical-session.target stops");
        if (on && !no_login_shell()) {
            login_start("default.target");
            login_start("graphical-session.target");
        } else
            stop_all("graphical-session.target");
        return dbus_message_new_method_return(m);
    }
    return error(m, DBUS_ERROR_UNKNOWN_METHOD, "Hydra's %s manager does not provide %s", sysmode ? "system" : "user", member);
}

static const char introspect_manager[] =
    "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\" "
    "\"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n"
    "<node>\n"
    " <interface name=\"org.freedesktop.systemd1.Manager\">\n"
    "  <property name=\"Version\" type=\"s\" access=\"read\"/>\n"
    "  <property name=\"Environment\" type=\"as\" access=\"read\"/>\n"
    "  <property name=\"ControlGroup\" type=\"s\" access=\"read\"/>\n"
    "  <property name=\"SystemState\" type=\"s\" access=\"read\"/>\n"
    "  <property name=\"NFailedUnits\" type=\"u\" access=\"read\"/>\n"
    "  <property name=\"NJobs\" type=\"u\" access=\"read\"/>\n"
    "  <method name=\"StartTransientUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/>"
    "<arg type=\"a(sv)\" direction=\"in\"/><arg type=\"a(sa(sv))\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"StartUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"StopUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"RestartUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"TryRestartUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"ReloadUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"ReloadOrRestartUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"GetUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"LoadUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"GetUnitByPID\"><arg type=\"u\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"GetUnitFileState\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"out\"/></method>\n"
    "  <method name=\"ListUnits\"><arg type=\"a(ssssssouso)\" direction=\"out\"/></method>\n"
    "  <method name=\"ListUnitsByPatterns\"><arg type=\"as\" direction=\"in\"/><arg type=\"as\" direction=\"in\"/><arg type=\"a(ssssssouso)\" direction=\"out\"/></method>\n"
    "  <method name=\"ListJobs\"><arg type=\"a(usssoo)\" direction=\"out\"/></method>\n"
    "  <method name=\"KillUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"i\" direction=\"in\"/></method>\n"
    "  <method name=\"ResetFailedUnit\"><arg type=\"s\" direction=\"in\"/></method>\n"
    "  <method name=\"ResetFailed\"/>\n  <method name=\"Reload\"/>\n"
    "  <method name=\"Subscribe\"/>\n  <method name=\"Unsubscribe\"/>\n"
    "  <method name=\"SetEnvironment\"><arg type=\"as\" direction=\"in\"/></method>\n"
    "  <method name=\"UnsetEnvironment\"><arg type=\"as\" direction=\"in\"/></method>\n"
    "  <method name=\"UnsetAndSetEnvironment\"><arg type=\"as\" direction=\"in\"/><arg type=\"as\" direction=\"in\"/></method>\n"
    "  <signal name=\"UnitNew\"><arg type=\"s\"/><arg type=\"o\"/></signal>\n"
    "  <signal name=\"UnitRemoved\"><arg type=\"s\"/><arg type=\"o\"/></signal>\n"
    "  <signal name=\"JobNew\"><arg type=\"u\"/><arg type=\"o\"/><arg type=\"s\"/></signal>\n"
    "  <signal name=\"JobRemoved\"><arg type=\"u\"/><arg type=\"o\"/><arg type=\"s\"/><arg type=\"s\"/></signal>\n"
    " </interface>\n"
    " <interface name=\"org.freedesktop.DBus.Properties\"/>\n"
    " <node name=\"unit\"/>\n"
    "</node>\n";

static const char introspect_unit[] =
    "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\" "
    "\"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n"
    "<node>\n"
    " <interface name=\"org.freedesktop.systemd1.Unit\">\n"
    "  <property name=\"Id\" type=\"s\" access=\"read\"/>\n"
    "  <property name=\"Description\" type=\"s\" access=\"read\"/>\n"
    "  <property name=\"LoadState\" type=\"s\" access=\"read\"/>\n"
    "  <property name=\"ActiveState\" type=\"s\" access=\"read\"/>\n"
    "  <property name=\"SubState\" type=\"s\" access=\"read\"/>\n"
    " </interface>\n"
    " <interface name=\"org.freedesktop.systemd1.Scope\">\n"
    "  <property name=\"ControlGroup\" type=\"s\" access=\"read\"/>\n"
    "  <property name=\"Slice\" type=\"s\" access=\"read\"/>\n"
    " </interface>\n"
    " <interface name=\"org.freedesktop.DBus.Properties\"/>\n"
    "</node>\n";

static DBusHandlerResult on_message(DBusConnection *c, DBusMessage *m, void *data) {
    (void)data;
    if (dbus_message_get_type(m) != DBUS_MESSAGE_TYPE_METHOD_CALL)
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    const char *path = dbus_message_get_path(m), *iface = dbus_message_get_interface(m), *member = dbus_message_get_member(m);
    if (!path || !member)
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    cur_conn = c;
    if (verbose)
        logmsg("%s %s.%s from %s", path, iface ? iface : "?", member, dbus_message_get_sender(m) ? dbus_message_get_sender(m) : "(private)");
    cgtrace("call %s", member);
    collect(); /* (a unit asked for right after its last process went is gone) */
    int s = -1, manager = !strcmp(path, ROOT_PATH);
    if (!manager && !strncmp(path, UNIT_PREFIX, strlen(UNIT_PREFIX))) {
        s = unit_by_path(path);
        if (s < 0) {
            /* (an object path names the unit: loaded on the way, as systemd does) */
            char name[300];
            if (path_unit_name(path + strlen(UNIT_PREFIX), name, sizeof name) == 0)
                s = load_unit(name);
        }
    }
    if (!manager && s < 0) {
        if (iface && !strcmp(iface, DBUS_INTERFACE_INTROSPECTABLE) && (!strcmp(path, ROOT_PATH "/unit") || !strcmp(path, "/org/freedesktop") || !strcmp(path, "/")))
            send_reply(dbus_message_new_method_return(m));
        else
            send_reply(error(m, DBUS_ERROR_UNKNOWN_OBJECT, "Unknown object %s", path));
        cur_conn = NULL;
        return DBUS_HANDLER_RESULT_HANDLED;
    }
    /* wave25 25-S: on the system bus, what changes something needs root or polkit's yes */
    if (sysmode && c == bus && !pk_authorized && manager && (!iface || !strcmp(iface, MANAGER_IFACE))) {
        const char *action = pk_action(member);
        if (action && pk_check(m, action)) {
            cur_conn = NULL;
            return DBUS_HANDLER_RESULT_HANDLED;
        }
    }
    DBusMessage *r;
    if (iface && !strcmp(iface, DBUS_INTERFACE_INTROSPECTABLE)) {
        const char *xml = manager ? introspect_manager : introspect_unit;
        r = dbus_message_new_method_return(m);
        dbus_message_append_args(r, DBUS_TYPE_STRING, &xml, DBUS_TYPE_INVALID);
    } else if (iface && !strcmp(iface, "org.freedesktop.DBus.Peer")) {
        r = dbus_message_new_method_return(m);
    } else if (iface && !strcmp(iface, PROPS_IFACE))
        r = handle_properties(m, manager ? -1 : s, member);
    else if (manager && (!iface || !strcmp(iface, MANAGER_IFACE)))
        r = handle_manager(m, member);
    else
        r = error(m, DBUS_ERROR_UNKNOWN_METHOD, "Unknown method %s", member);
    send_reply(r);
    cur_conn = NULL;
    return DBUS_HANDLER_RESULT_HANDLED;
}

static const DBusObjectPathVTable vtable = {.message_function = on_message};

/* ---------- the private socket (systemctl's $XDG_RUNTIME_DIR/systemd/private) ---------- */

static DBusServer *server;
static DBusWatch *srv_watch;

static dbus_bool_t srv_add_watch(DBusWatch *w, void *d) {
    (void)d;
    srv_watch = w;
    return TRUE;
}

static void srv_remove_watch(DBusWatch *w, void *d) {
    (void)d;
    if (srv_watch == w)
        srv_watch = NULL;
}

static void srv_toggled_watch(DBusWatch *w, void *d) {
    (void)w;
    (void)d;
}

static void new_connection(DBusServer *s, DBusConnection *c, void *d) {
    (void)s;
    (void)d;
    if (npriv >= MAX_PRIV)
        return; /* (not referenced: libdbus closes it) */
    dbus_connection_ref(c);
    dbus_connection_set_exit_on_disconnect(c, FALSE);
    dbus_connection_register_fallback(c, ROOT_PATH, &vtable, NULL);
    priv[npriv++] = c;
}

static void open_private_socket(void) {
    char d[200], addr[300];
    snprintf(d, sizeof d, "%s/systemd", runtime_dir);
    mkdir(d, 0755);
    char p[260];
    snprintf(p, sizeof p, "%s/private", d);
    unlink(p);
    char *esc = dbus_address_escape_value(p);
    snprintf(addr, sizeof addr, "unix:path=%s", esc);
    dbus_free(esc);
    DBusError err;
    dbus_error_init(&err);
    /* (review 1: the socket is the manager's user's only from the start: 0700, not the
     * umask's mode until a later chmod; libdbus lets only that user in anyway) */
    mode_t old_mask = umask(077);
    server = dbus_server_listen(addr, &err);
    umask(old_mask);
    if (!server) {
        logmsg("cannot listen on %s: %s (systemctl --user then needs the session bus)", p, err.message);
        dbus_error_free(&err);
        return;
    }
    const char *mech[] = {"EXTERNAL", NULL};
    dbus_server_set_auth_mechanisms(server, mech);
    dbus_server_set_new_connection_function(server, new_connection, NULL, NULL);
    dbus_server_set_watch_functions(server, srv_add_watch, srv_remove_watch, srv_toggled_watch, NULL, NULL);
    chmod(p, 0600);
}

/* ---------- the client side (--graphical) ---------- */

static int client(int graphical) {
    DBusError err;
    dbus_error_init(&err);
    DBusConnection *c = dbus_bus_get(DBUS_BUS_SESSION, &err);
    if (!c) {
        fprintf(stderr, "hydra-systemd-user: no session bus: %s\n", err.message);
        return 1;
    }
    DBusMessage *q = dbus_message_new_method_call(BUS_NAME, ROOT_PATH, MANAGER_IFACE, "HydraGraphical");
    dbus_bool_t on = graphical;
    dbus_message_append_args(q, DBUS_TYPE_BOOLEAN, &on, DBUS_TYPE_INVALID);
    DBusMessage *r = dbus_connection_send_with_reply_and_block(c, q, 25000, &err);
    dbus_message_unref(q);
    if (!r) {
        fprintf(stderr, "hydra-systemd-user: %s\n", err.message);
        return 1;
    }
    dbus_message_unref(r);
    return 0;
}

static void on_sigchld(int sig) {
    (void)sig;
    int e = errno;
    if (write(sigchld_pipe[1], "c", 1) < 0) {
    }
    errno = e;
}

static volatile sig_atomic_t term_asked;
static void on_term(int sig) {
    (void)sig;
    term_asked = 1;
    int e = errno;
    if (write(sigchld_pipe[1], "t", 1) < 0) {
    }
    errno = e;
}

/* The patterns of /etc/hydra/systemd-user.skip (one a line, # comments): more units the
 * login leaves alone. */
static void read_skip_file(void) {
    char *t = read_file("/etc/hydra/systemd-user.skip", 65536);
    if (!t)
        return;
    for (char *l = strtok(t, "\n"); l; l = strtok(NULL, "\n")) {
        while (isspace((unsigned char)*l))
            l++;
        size_t n = strlen(l);
        while (n && isspace((unsigned char)l[n - 1]))
            l[--n] = 0;
        if (*l && *l != '#')
            sv_add(&login_skip, l);
    }
    free(t);
}

/* wave25 25-S: the socket units whose service is to start when a connection or datagram
 * comes (its service not running, nor starting); their fds into `p` from `np`. */
static int socket_watch(struct pollfd *p, int np, int max, int *owner) {
    for (int i = 0; i < MAX_UNITS && np < max; i++) {
        struct unit *u = &units[i];
        if (!u->used || u->kind != K_SOCKET || u->state != S_ACTIVE || !u->nsock)
            continue;
        char sv[300];
        socket_service(u, sv, sizeof sv);
        int s = unit_by_name(sv);
        if (s >= 0) {
            struct unit *v = &units[s];
            if (v->job != J_NONE || (v->state != S_INACTIVE && v->state != S_FAILED) || !strcmp(v->result, "start-limit-hit"))
                continue;
        }
        for (int k = 0; k < u->nsock && np < max; k++) {
            owner[np] = i;
            p[np++] = (struct pollfd){.fd = u->sock_fd[k], .events = POLLIN};
        }
    }
    return np;
}

/* A socket of unit `s` is readable: its service starts. */
static void socket_triggered(int s) {
    struct unit *u = &units[s];
    char sv[300];
    socket_service(u, sv, sizeof sv);
    int d = load_unit(sv);
    if (d < 0 || units[d].job != J_NONE)
        return;
    char err[300];
    if (add_start_jobs(d, next_txn++, 0, 0, 0, err, sizeof err) < 0) {
        ulog(u, "Failed to queue service startup job: %s", err);
        return;
    }
    if (verbose)
        logmsg("%s: activity: %s starts", u->name, sv);
    run_jobs();
}

/* wave25 25-S: the system manager's start: its files, the bus name, the private and notify
 * sockets, then /run/systemd/system (systemctl now talks to it) and default.target. */
static int system_setup(void) {
    if (getuid() != 0) {
        logmsg("--system needs root");
        return -1;
    }
    snprintf(runtime_dir, sizeof runtime_dir, "/run");
    snprintf(state_dir, sizeof state_dir, "/run/hydra-systemd");
    snprintf(log_dir, sizeof log_dir, "/var/log/hydra-systemd");
    base_rel[0] = 0;
    snprintf(base_abs, sizeof base_abs, CG);
    stop_budget_us = 15000000ULL;
    mkdir(state_dir, 0755);
    mkdir(log_dir, 0700);
    mkdir("/run/systemd", 0755);
    read_patterns("/etc/hydra/systemd-system.skip", &sys_skip);
    read_patterns("/etc/hydra/systemd-system.run", &sys_run);
    read_system_conf();
    load_baseline();
    return 0;
}

static void system_ready(void) {
    if (mkdir("/run/systemd/system", 0755) < 0 && errno != EEXIST)
        logmsg("mkdir /run/systemd/system: %s", strerror(errno));
    FILE *o = fopen(MARKER_FILE, "we");
    if (o) {
        fprintf(o, "%d\n", (int)getpid());
        fclose(o);
    }
    logmsg("ready: systemctl talks to Hydra's system manager (pid %d)", (int)getpid());
    login_start("default.target");
}

int main(int argc, char **argv) {
    int record_only = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v"))
            verbose = 1;
        else if (!strcmp(argv[i], "--system"))
            sysmode = 1;
        else if (!strcmp(argv[i], "--record-baseline"))
            sysmode = record_only = 1;
        else if (!strcmp(argv[i], "--graphical"))
            return client(1);
        else if (!strcmp(argv[i], "--graphical-end"))
            return client(0);
    }
    if (getenv("HYDRA_SYSTEMD_USER_VERBOSE"))
        verbose = 1;
    signal(SIGPIPE, SIG_IGN);
    my_uid = getuid();
    if (sysmode && system_setup() < 0)
        return 1;
    /* (--record-baseline: the baseline is made by system_setup on the first run; nothing else;
     * tools/services/install-services.sh runs it before installing packages) */
    if (record_only)
        return 0;
    if (sysmode && !sys_has_work()) {
        logmsg("nothing to start: every enabled unit is in the baseline, provided by Hydra or not run on Hydra (Manager=on in /etc/hydra/systemd-system.conf keeps the manager running)");
        return 0;
    }
    srand((unsigned)(time(NULL) ^ getpid()));
    start_rt = real_us();
    start_mono = mono_us();
    if (!sysmode) {
        snprintf(base_rel, sizeof base_rel, "/user.slice/user-%u.slice/user@%u.service", my_uid, my_uid);
        snprintf(base_abs, sizeof base_abs, CG "%s", base_rel);
    }
    /* The runtime directory holds the private socket, the logs and the notify socket: it
     * must be the user's own and writable by nobody else (no shared /tmp fallback, which
     * another user could have made first). Without it, /run/user/UID if that is fit. */
    const char *rt = getenv("XDG_RUNTIME_DIR");
    if (sysmode)
        ;
    else if (rt && *rt)
        snprintf(runtime_dir, sizeof runtime_dir, "%s", rt);
    else
        snprintf(runtime_dir, sizeof runtime_dir, "/run/user/%u", my_uid);
    struct stat st;
    if (!sysmode && (lstat(runtime_dir, &st) < 0 || !S_ISDIR(st.st_mode) || st.st_uid != my_uid || (st.st_mode & 022))) {
        logmsg("runtime directory %s is missing or not the user's own (mode 0700 expected): not running", runtime_dir);
        return 1;
    }
    if (!sysmode) {
        snprintf(state_dir, sizeof state_dir, "%s/hydra-systemd", runtime_dir);
        snprintf(log_dir, sizeof log_dir, "%s/log", state_dir);
        mkdir(state_dir, 0700);
    }
    cgtrace("start");
    if (!sysmode && stat(base_abs, &st) < 0)
        logmsg("%s is missing (made at login by hydra-logind): scopes will fail", base_abs);
    own_tree = sysmode || in_own_tree((unsigned)getpid());
    /* (the daemons of Type=forking services become its children) */
    prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    if (!sysmode)
        read_skip_file();
    if (pipe2(sigchld_pipe, O_CLOEXEC | O_NONBLOCK) < 0)
        return 1;
    struct sigaction sa = {.sa_handler = on_sigchld, .sa_flags = SA_RESTART | SA_NOCLDSTOP};
    sigaction(SIGCHLD, &sa, NULL);
    struct sigaction ta = {.sa_handler = on_term, .sa_flags = SA_RESTART};
    sigaction(SIGTERM, &ta, NULL);
    sigaction(SIGINT, &ta, NULL);

    DBusError err;
    dbus_error_init(&err);
    bus = dbus_bus_get(sysmode ? DBUS_BUS_SYSTEM : DBUS_BUS_SESSION, &err);
    if (!bus) {
        logmsg("cannot connect to the %s bus: %s", sysmode ? "system" : "session", err.message);
        return 1;
    }
    dbus_connection_set_exit_on_disconnect(bus, FALSE);
    dbus_connection_register_fallback(bus, "/org/freedesktop/systemd1", &vtable, NULL);
    if (sysmode)
        adopt("system.slice", 1);
    else
        adopt("", 0);
    int r = dbus_bus_request_name(bus, BUS_NAME, DBUS_NAME_FLAG_DO_NOT_QUEUE, &err);
    if (r != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER) {
        logmsg("cannot own %s: %s", BUS_NAME, dbus_error_is_set(&err) ? err.message : "name taken");
        /* (system: another manager runs; its supervisor is not to start this one again) */
        return sysmode && r == DBUS_REQUEST_NAME_REPLY_EXISTS ? 0 : 1;
    }
    open_private_socket();
    open_notify_socket();
    if (verbose)
        logmsg("ready (uid %u, %s%s)", my_uid, base_abs, own_tree ? ", in its own tree" : "");
    int fd = -1;
    dbus_connection_get_unix_fd(bus, &fd);
    time_t last = 0;
    if (sysmode)
        system_ready();
    else
        check_login();
    for (;;) {
        cur_conn = bus;
        while (dbus_connection_dispatch(bus) == DBUS_DISPATCH_DATA_REMAINS)
            ;
        dbus_connection_flush(bus);
        for (int i = 0; i < npriv; i++) {
            cur_conn = priv[i];
            /* (without watch functions a read leaves its answer unsent, the authentication's
             * too: sent here, without waiting) */
            dbus_connection_read_write(priv[i], 0);
            while (dbus_connection_dispatch(priv[i]) == DBUS_DISPATCH_DATA_REMAINS)
                ;
            dbus_connection_flush(priv[i]);
        }
        cur_conn = NULL;
        /* (closed private connections go) */
        for (int i = 0; i < npriv; i++)
            if (!dbus_connection_get_is_connected(priv[i])) {
                dbus_connection_unref(priv[i]);
                priv[i--] = priv[--npriv];
            }
        /* (hydra-logind's answers come on the system bus) */
        int sfd = -1;
        if (sysbus) {
            while (dbus_connection_dispatch(sysbus) == DBUS_DISPATCH_DATA_REMAINS)
                ;
            dbus_connection_flush(sysbus);
            if (!dbus_connection_get_unix_fd(sysbus, &sfd))
                sfd = -1;
        }
        struct pollfd p[5 + MAX_PRIV + 64];
        int powner[5 + MAX_PRIV + 64];
        int np = 0;
        p[np++] = (struct pollfd){.fd = fd, .events = POLLIN};
        p[np++] = (struct pollfd){.fd = sfd, .events = POLLIN};
        p[np++] = (struct pollfd){.fd = sigchld_pipe[0], .events = POLLIN};
        p[np++] = (struct pollfd){.fd = notify_fd, .events = POLLIN};
        int wfd = srv_watch && dbus_watch_get_enabled(srv_watch) ? dbus_watch_get_unix_fd(srv_watch) : -1;
        p[np++] = (struct pollfd){.fd = wfd, .events = POLLIN};
        int npolled = npriv; /* (connections accepted below have no entry this round) */
        for (int i = 0; i < npriv; i++) {
            int pf = -1;
            dbus_connection_get_unix_fd(priv[i], &pf);
            p[np++] = (struct pollfd){.fd = pf, .events = POLLIN};
        }
        int nsockp = np;
        if (sysmode)
            np = socket_watch(p, np, 5 + MAX_PRIV + 64, powner);
        /* (emptied scopes and the user's sessions are looked at every 2 s; timers too) */
        int t = next_timeout();
        if (t < 0 || t > 2000)
            t = 2000;
        if (poll(p, np, t) < 0 && errno != EINTR)
            break;
        if (p[0].revents & (POLLHUP | POLLERR) || !dbus_connection_get_is_connected(bus)) {
            logmsg("the %s bus went away: every unit stops", sysmode ? "system" : "session");
            break;
        }
        if (sfd >= 0 && p[1].revents)
            dbus_connection_read_write(sysbus, 0);
        if (p[2].revents) {
            char b[64];
            while (read(sigchld_pipe[0], b, sizeof b) > 0)
                ;
            reap();
        }
        if (notify_fd >= 0 && p[3].revents)
            read_notify();
        if (wfd >= 0 && p[4].revents)
            dbus_watch_handle(srv_watch, DBUS_WATCH_READABLE);
        for (int i = 0; i < npolled && i < npriv; i++)
            if (p[5 + i].revents)
                dbus_connection_read_write(priv[i], 0);
        for (int i = nsockp; i < np; i++)
            if (p[i].revents & POLLIN) {
                socket_triggered(powner[i]);
                /* (one start for a unit with several sockets) */
                for (int k = i + 1; k < np; k++)
                    if (powner[k] == powner[i])
                        p[k].revents = 0;
            }
        if (p[0].revents && !dbus_connection_read_write(bus, 0))
            break;
        if (term_asked)
            break;
        reap();
        tick();
        run_jobs();
        time_t now = time(NULL);
        if (now - last >= 2) {
            last = now;
            collect();
            if (!sysmode)
                check_login();
            dbus_connection_flush(bus);
        }
    }
    /* The end: what runs is stopped (ExecStop=, then signals), at most stop_budget_us */
    logging_out = 1;
    stop_all(NULL);
    unsigned long long end = mono_us() + stop_budget_us + 2000000ULL;
    for (;;) {
        int busy = 0;
        for (int i = 0; i < MAX_UNITS; i++)
            busy |= units[i].used && units[i].kind == K_SERVICE && units[i].state != S_INACTIVE && units[i].state != S_FAILED;
        if (!busy || mono_us() > end)
            break;
        struct pollfd p = {.fd = sigchld_pipe[0], .events = POLLIN};
        int t = next_timeout();
        poll(&p, 1, t < 0 || t > 200 ? 200 : t);
        char b[64];
        while (read(sigchld_pipe[0], b, sizeof b) > 0)
            ;
        reap();
        tick();
        run_jobs();
    }
    for (int i = 0; i < MAX_UNITS; i++)
        if (units[i].used && units[i].kind == K_SERVICE && units[i].state != S_INACTIVE && units[i].state != S_FAILED)
            kill_unit(&units[i], SIGKILL, 1);
    if (sysmode) {
        for (int i = 0; i < MAX_UNITS; i++)
            if (units[i].used && units[i].kind == K_SOCKET)
                close_sockets(&units[i]);
        /* (a directory left behind, runtime units in it, keeps the marker too: never seen as
         * real systemd then; the next manager start takes both over) */
        if (rmdir("/run/systemd/system") == 0 || errno == ENOENT)
            unlink(MARKER_FILE);
        unlink("/run/systemd/private");
        unlink("/run/systemd/notify");
    }
    return 0;
}
