/*
 * hydra-systemd-user: the part of systemd's user manager (org.freedesktop.systemd1 on the
 * user's session bus) that KDE uses to give every application it starts a control group of
 * its own (wave 13, Group SA; docs/system-monitor-applications.md, option A).
 *
 * KDE's launcher (KIO's KProcessRunner) asks the manager's Version: below 250 it starts a
 * program itself and asks for a transient scope holding its PID
 * (StartTransientUnit("app-<desktop id>-<random>.scope", "fail", [Slice, Description,
 * SourcePath, PIDs], [])), while the new process waits for the answer. This program makes
 * the group directory below the user's delegated subtree
 * /sys/fs/cgroup/user.slice/user-UID.slice/user@UID.service (hydra-logind makes it at login
 * and gives it to the user), moves the PIDs there (writing cgroup.procs; a process still in
 * root's session scope is moved by hydra-logind's HydraAttachToUserGroup, as systemd's
 * user manager asks PID 1), and answers with a job that is done at once (JobRemoved).
 * System Monitor's Applications page (libksysguard) then lists the scope directories and
 * reads their cgroup.procs. A scope whose group has emptied (cgroup.events "populated 0")
 * is removed, as systemd removes an exited scope.
 *
 * Also: GetUnit, LoadUnit, GetUnitByPID, ListUnits, StopUnit and KillUnit of its scopes,
 * Subscribe/Unsubscribe, the activation environment (SetEnvironment, UnsetEnvironment,
 * UnsetAndSetEnvironment: dbus-update-activation-environment --systemd), the Manager's
 * properties (Version, Environment, ControlGroup, ...), and each unit's Unit and Scope
 * properties (Id, Description, ControlGroup, ...). Other calls get a plain D-Bus error.
 *
 * Started by D-Bus activation on the session bus
 * (/usr/share/dbus-1/services/org.freedesktop.systemd1.service, written by hydra-session).
 * A restarted copy takes over the scopes it finds below app.slice (their descriptions are
 * kept in $XDG_RUNTIME_DIR/hydra-systemd/).
 *
 * Build: gcc -O2 -o hydra-systemd-user hydra-systemd-user.c -I/usr/include/dbus-1.0
 *            -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
 */
#define _GNU_SOURCE
#include <dbus/dbus.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define BUS_NAME "org.freedesktop.systemd1"
#define ROOT_PATH "/org/freedesktop/systemd1"
#define UNIT_PREFIX ROOT_PATH "/unit/"
#define MANAGER_IFACE "org.freedesktop.systemd1.Manager"
#define UNIT_IFACE "org.freedesktop.systemd1.Unit"
#define SCOPE_IFACE "org.freedesktop.systemd1.Scope"
#define PROPS_IFACE "org.freedesktop.DBus.Properties"
#define CG "/sys/fs/cgroup"
/* Below 250: KDE starts programs itself and asks for scopes (not services it would have to
 * run) */
#define VERSION "249"
#define MAX_UNITS 512
#define MAX_ENV 256

static int verbose;
static DBusConnection *bus;
static unsigned my_uid;
static char base_rel[128]; /* /user.slice/user-UID.slice/user@UID.service */
static char base_abs[160]; /* /sys/fs/cgroup + base_rel */
static char state_dir[160];
static unsigned next_job = 1;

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

/* ---------- units ---------- */

struct unit {
    int used;
    char name[256];
    char desc[256];
    char source[256];
    char slice[128];
    char rel[400];  /* group below base_abs (e.g. app.slice/app-firefox-1.scope) */
    char path[400]; /* object path */
    int scope;      /* made here (removed when empty) */
    int pending;    /* its processes are still being moved (hydra-logind): not collected */
};

static struct unit units[MAX_UNITS];
static char *env[MAX_ENV];
static int nenv;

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

static int add_unit(const char *name, const char *desc, const char *source, const char *slice, const char *rel, int scope) {
    int s = -1;
    for (int i = 0; i < MAX_UNITS; i++)
        if (!units[i].used) {
            s = i;
            break;
        }
    if (s < 0)
        return -1;
    struct unit *u = &units[s];
    memset(u, 0, sizeof *u);
    u->used = 1;
    u->scope = scope;
    snprintf(u->name, sizeof u->name, "%s", name);
    snprintf(u->desc, sizeof u->desc, "%s", desc && *desc ? desc : name);
    snprintf(u->source, sizeof u->source, "%s", source ? source : "");
    snprintf(u->slice, sizeof u->slice, "%s", slice ? slice : "");
    snprintf(u->rel, sizeof u->rel, "%s", rel);
    unit_path(name, u->path, sizeof u->path);
    return s;
}

/* ---------- signals and replies ---------- */

static void emit(DBusMessage *sig) {
    dbus_connection_send(bus, sig, NULL);
    dbus_message_unref(sig);
}

static void unit_signal(const char *member, const struct unit *u) {
    DBusMessage *sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, member);
    const char *name = u->name, *path = u->path;
    dbus_message_append_args(sig, DBUS_TYPE_STRING, &name, DBUS_TYPE_OBJECT_PATH, &path, DBUS_TYPE_INVALID);
    emit(sig);
}

static void job_signals(unsigned id, const char *job, const char *unit) {
    dbus_uint32_t i = id;
    const char *done = "done";
    DBusMessage *sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, "JobNew");
    dbus_message_append_args(sig, DBUS_TYPE_UINT32, &i, DBUS_TYPE_OBJECT_PATH, &job, DBUS_TYPE_STRING, &unit, DBUS_TYPE_INVALID);
    emit(sig);
    sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, "JobRemoved");
    dbus_message_append_args(sig, DBUS_TYPE_UINT32, &i, DBUS_TYPE_OBJECT_PATH, &job, DBUS_TYPE_STRING, &unit, DBUS_TYPE_STRING, &done,
                             DBUS_TYPE_INVALID);
    emit(sig);
}

static DBusMessage *error(DBusMessage *m, const char *name, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static DBusMessage *error(DBusMessage *m, const char *name, const char *fmt, ...) {
    char text[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    return dbus_message_new_error(m, name, text);
}

/* Sends reply `r` (if any) to the caller. */
static void send_reply(DBusMessage *r) {
    if (r) {
        dbus_connection_send(bus, r, NULL);
        dbus_message_unref(r);
    }
}

/* A job that is done at once: its path as the reply, then JobNew/JobRemoved. */
static void reply_job(DBusMessage *m, const char *unit) {
    char job[96];
    unsigned id = next_job++;
    snprintf(job, sizeof job, ROOT_PATH "/job/%u", id);
    const char *j = job;
    DBusMessage *r = dbus_message_new_method_return(m);
    dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &j, DBUS_TYPE_INVALID);
    send_reply(r);
    job_signals(id, job, unit);
}

/* A job answered at once whose work goes on (JobNew now, JobRemoved by `job_done`). */
static unsigned reply_job_started(DBusMessage *m, const char *unit) {
    char job[96];
    unsigned id = next_job++;
    snprintf(job, sizeof job, ROOT_PATH "/job/%u", id);
    const char *j = job;
    DBusMessage *r = dbus_message_new_method_return(m);
    dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &j, DBUS_TYPE_INVALID);
    send_reply(r);
    dbus_uint32_t i = id;
    DBusMessage *sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, "JobNew");
    dbus_message_append_args(sig, DBUS_TYPE_UINT32, &i, DBUS_TYPE_OBJECT_PATH, &j, DBUS_TYPE_STRING, &unit, DBUS_TYPE_INVALID);
    emit(sig);
    return id;
}

/* The end of job `id` of `unit` (`result`: "done" or "failed"). */
static void job_done(unsigned id, const char *unit, const char *result) {
    char job[96];
    snprintf(job, sizeof job, ROOT_PATH "/job/%u", id);
    const char *j = job;
    dbus_uint32_t i = id;
    DBusMessage *sig = dbus_message_new_signal(ROOT_PATH, MANAGER_IFACE, "JobRemoved");
    dbus_message_append_args(sig, DBUS_TYPE_UINT32, &i, DBUS_TYPE_OBJECT_PATH, &j, DBUS_TYPE_STRING, &unit, DBUS_TYPE_STRING, &result,
                             DBUS_TYPE_INVALID);
    emit(sig);
}

static DBusMessage *reply_path(DBusMessage *m, const char *path) {
    DBusMessage *r = dbus_message_new_method_return(m);
    dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &path, DBUS_TYPE_INVALID);
    return r;
}

/* The PID of the caller of `m` (0 when unknown). */
static unsigned sender_pid(DBusMessage *m) {
    const char *sender = dbus_message_get_sender(m);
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

static unsigned long long mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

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

/* Whether group `rel` has a live process in it or below it (cgroup.events). */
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
        if (pid > 1 && kill(pid, sig) == 0)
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
    u->used = 0;
}

/* Scopes whose processes have all exited go (systemd: an exited scope is collected). */
static void collect(void) {
    for (int i = 0; i < MAX_UNITS; i++)
        if (units[i].used && units[i].scope && !units[i].pending && populated(units[i].rel) != 1)
            drop_unit(i);
}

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
        add_unit(e->d_name, desc, source, slice, sub, scope);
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

/* ---------- properties ---------- */

static void variant_string(DBusMessageIter *it, const char *v) {
    DBusMessageIter var;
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

static void variant_strings(DBusMessageIter *it, char *const *v, int n) {
    DBusMessageIter var, arr;
    dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, "as", &var);
    dbus_message_iter_open_container(&var, DBUS_TYPE_ARRAY, "s", &arr);
    for (int i = 0; i < n; i++)
        dbus_message_iter_append_basic(&arr, DBUS_TYPE_STRING, &v[i]);
    dbus_message_iter_close_container(&var, &arr);
    dbus_message_iter_close_container(it, &var);
}

static const char *const manager_props[] = {"Version", "Features", "Architecture", "Virtualization", "Environment", "ControlGroup",
                                            "SystemState", NULL};
static const char *const unit_props[] = {"Id", "Names", "Description", "LoadState", "ActiveState", "SubState", "SourcePath",
                                         "FragmentPath", "Transient", NULL};
static const char *const scope_props[] = {"ControlGroup", "Slice", "Result", NULL};

/* Appends property `name` of `iface` (unit `s`, or -1 for the manager) as a variant; 0 if
 * there is no such property. */
static int append_property(DBusMessageIter *it, const char *iface, int s, const char *name) {
    if (s < 0) {
        if (strcmp(iface, MANAGER_IFACE))
            return 0;
        if (!strcmp(name, "Version"))
            variant_string(it, VERSION);
        else if (!strcmp(name, "Features"))
            variant_string(it, "");
        else if (!strcmp(name, "Architecture"))
            variant_string(it, "x86-64");
        else if (!strcmp(name, "Virtualization"))
            variant_string(it, "");
        else if (!strcmp(name, "SystemState"))
            variant_string(it, "running");
        else if (!strcmp(name, "ControlGroup"))
            variant_string(it, base_rel);
        else if (!strcmp(name, "Environment"))
            variant_strings(it, env, nenv);
        else
            return 0;
        return 1;
    }
    const struct unit *u = &units[s];
    if (!strcmp(iface, UNIT_IFACE)) {
        if (!strcmp(name, "Id"))
            variant_string(it, u->name);
        else if (!strcmp(name, "Names")) {
            char *n = (char *)u->name;
            variant_strings(it, &n, 1);
        } else if (!strcmp(name, "Description"))
            variant_string(it, u->desc);
        else if (!strcmp(name, "LoadState"))
            variant_string(it, "loaded");
        else if (!strcmp(name, "ActiveState"))
            variant_string(it, "active");
        else if (!strcmp(name, "SubState"))
            variant_string(it, "running");
        else if (!strcmp(name, "SourcePath"))
            variant_string(it, u->source);
        else if (!strcmp(name, "FragmentPath"))
            variant_string(it, "");
        else if (!strcmp(name, "Transient"))
            variant_bool(it, u->scope);
        else
            return 0;
        return 1;
    }
    if (!strcmp(iface, SCOPE_IFACE) || !strcmp(iface, "org.freedesktop.systemd1.Service")) {
        if (!strcmp(name, "ControlGroup")) {
            char cg[600];
            snprintf(cg, sizeof cg, "%s/%s", base_rel, u->rel);
            variant_string(it, cg);
        } else if (!strcmp(name, "Slice"))
            variant_string(it, u->slice);
        else if (!strcmp(name, "Result"))
            variant_string(it, "success");
        else
            return 0;
        return 1;
    }
    return 0;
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
        const char *ifaces[] = {s < 0 ? MANAGER_IFACE : UNIT_IFACE, s < 0 ? NULL : SCOPE_IFACE, NULL};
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
        const char *const *names = NULL;
        if (s < 0 && (!*iface || !strcmp(iface, MANAGER_IFACE)))
            names = manager_props, iface = MANAGER_IFACE;
        else if (s >= 0 && !strcmp(iface, UNIT_IFACE))
            names = unit_props;
        else if (s >= 0 && !strcmp(iface, SCOPE_IFACE))
            names = scope_props;
        DBusMessage *r = dbus_message_new_method_return(m);
        DBusMessageIter it, dict, entry;
        dbus_message_iter_init_append(r, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &dict);
        for (int i = 0; names && names[i]; i++) {
            dbus_message_iter_open_container(&dict, DBUS_TYPE_DICT_ENTRY, NULL, &entry);
            dbus_message_iter_append_basic(&entry, DBUS_TYPE_STRING, &names[i]);
            append_property(&entry, iface, s, names[i]);
            dbus_message_iter_close_container(&dict, &entry);
        }
        dbus_message_iter_close_container(&it, &dict);
        return r;
    }
    if (!strcmp(member, "Set"))
        return error(m, DBUS_ERROR_PROPERTY_READ_ONLY, "Properties are read-only here");
    return error(m, DBUS_ERROR_UNKNOWN_METHOD, "Unknown method %s", member);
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

/* The unit whose group holds process `pid`, or -1. */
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
    return s;
}

static DBusMessage *unit_arg(DBusMessage *m, int *s) {
    const char *name = NULL;
    if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &name, DBUS_TYPE_INVALID)) {
        DBusMessageIter it;
        /* (StopUnit and KillUnit have more arguments: the first is the name) */
        if (!dbus_message_iter_init(m, &it) || dbus_message_iter_get_arg_type(&it) != DBUS_TYPE_STRING)
            return error(m, DBUS_ERROR_INVALID_ARGS, "expected a unit name");
        dbus_message_iter_get_basic(&it, &name);
    }
    *s = unit_by_name(name);
    if (*s < 0)
        return error(m, "org.freedesktop.systemd1.NoSuchUnit", "Unit %s not loaded.", name);
    return NULL;
}

static DBusMessage *list_units(DBusMessage *m) {
    DBusMessage *r = dbus_message_new_method_return(m);
    DBusMessageIter it, arr, st;
    dbus_message_iter_init_append(r, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "(ssssssouso)", &arr);
    for (int i = 0; i < MAX_UNITS; i++) {
        if (!units[i].used)
            continue;
        const char *v[] = {units[i].name, units[i].desc, "loaded", "active", "running", ""};
        const char *path = units[i].path, *none = "", *nojob = "/";
        dbus_uint32_t job = 0;
        dbus_message_iter_open_container(&arr, DBUS_TYPE_STRUCT, NULL, &st);
        for (int k = 0; k < 6; k++)
            dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &v[k]);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_OBJECT_PATH, &path);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_UINT32, &job);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &none);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_OBJECT_PATH, &nojob);
        dbus_message_iter_close_container(&arr, &st);
    }
    dbus_message_iter_close_container(&it, &arr);
    return r;
}

static DBusMessage *handle_manager(DBusMessage *m, const char *member) {
    int s;
    DBusMessage *e;
    if (!strcmp(member, "StartTransientUnit"))
        return start_transient(m);
    if (!strcmp(member, "GetUnit") || !strcmp(member, "LoadUnit"))
        return (e = unit_arg(m, &s)) ? e : reply_path(m, units[s].path);
    if (!strcmp(member, "GetUnitByPID")) {
        dbus_uint32_t pid = 0;
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_UINT32, &pid, DBUS_TYPE_INVALID))
            return error(m, DBUS_ERROR_INVALID_ARGS, "expected (u)");
        if (pid == 0)
            pid = sender_pid(m);
        s = unit_of_pid(pid);
        if (s == -2)
            return error(m, "org.freedesktop.DBus.Error.UnixProcessIdUnknown", "PID " "%u" " does not exist.", pid);
        if (s < 0)
            return error(m, "org.freedesktop.systemd1.NoUnitForPID", "PID %u does not belong to any loaded unit.", pid);
        return reply_path(m, units[s].path);
    }
    if (!strcmp(member, "ListUnits"))
        return list_units(m);
    if (!strcmp(member, "StopUnit") || !strcmp(member, "KillUnit")) {
        if ((e = unit_arg(m, &s)))
            return e;
        int sig = SIGTERM;
        if (!strcmp(member, "KillUnit")) {
            const char *name, *whom;
            dbus_int32_t v = SIGTERM;
            if (dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &name, DBUS_TYPE_STRING, &whom, DBUS_TYPE_INT32, &v, DBUS_TYPE_INVALID))
                sig = v;
        }
        int n = kill_group(units[s].rel, sig);
        if (verbose)
            logmsg("%s %s: signal %d to %d process(es)", member, units[s].name, sig, n);
        if (!strcmp(member, "KillUnit"))
            return dbus_message_new_method_return(m);
        reply_job(m, units[s].name);
        return NULL;
    }
    if (!strcmp(member, "Subscribe") || !strcmp(member, "Unsubscribe") || !strcmp(member, "Reload"))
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
    if (!strcmp(member, "ListUnitFilesByPatterns") || !strcmp(member, "ListUnitFiles")) {
        /* No unit files: startplasma then keeps its own (non-systemd) start */
        DBusMessage *r = dbus_message_new_method_return(m);
        DBusMessageIter it, arr;
        dbus_message_iter_init_append(r, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "(ss)", &arr);
        dbus_message_iter_close_container(&it, &arr);
        return r;
    }
    return error(m, DBUS_ERROR_UNKNOWN_METHOD, "Hydra's user manager does not provide %s", member);
}

static const char introspect_manager[] =
    "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\" "
    "\"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n"
    "<node>\n"
    " <interface name=\"org.freedesktop.systemd1.Manager\">\n"
    "  <property name=\"Version\" type=\"s\" access=\"read\"/>\n"
    "  <property name=\"Environment\" type=\"as\" access=\"read\"/>\n"
    "  <property name=\"ControlGroup\" type=\"s\" access=\"read\"/>\n"
    "  <method name=\"StartTransientUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/>"
    "<arg type=\"a(sv)\" direction=\"in\"/><arg type=\"a(sa(sv))\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"GetUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"GetUnitByPID\"><arg type=\"u\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"ListUnits\"><arg type=\"a(ssssssouso)\" direction=\"out\"/></method>\n"
    "  <method name=\"StopUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"o\" direction=\"out\"/></method>\n"
    "  <method name=\"KillUnit\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"i\" direction=\"in\"/></method>\n"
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
    "  <property name=\"ActiveState\" type=\"s\" access=\"read\"/>\n"
    " </interface>\n"
    " <interface name=\"org.freedesktop.systemd1.Scope\">\n"
    "  <property name=\"ControlGroup\" type=\"s\" access=\"read\"/>\n"
    "  <property name=\"Slice\" type=\"s\" access=\"read\"/>\n"
    " </interface>\n"
    " <interface name=\"org.freedesktop.DBus.Properties\"/>\n"
    "</node>\n";

static DBusHandlerResult on_message(DBusConnection *c, DBusMessage *m, void *data) {
    (void)c;
    (void)data;
    if (dbus_message_get_type(m) != DBUS_MESSAGE_TYPE_METHOD_CALL)
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    const char *path = dbus_message_get_path(m), *iface = dbus_message_get_interface(m), *member = dbus_message_get_member(m);
    if (!path || !member)
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    if (verbose)
        logmsg("%s %s.%s from %s", path, iface ? iface : "?", member, dbus_message_get_sender(m));
    cgtrace("call %s", member);
    collect(); /* (a unit asked for right after its last process went is gone) */
    int s = -1, manager = !strcmp(path, ROOT_PATH);
    if (!manager && !(!strncmp(path, UNIT_PREFIX, strlen(UNIT_PREFIX)) && (s = unit_by_path(path)) >= 0)) {
        if (iface && !strcmp(iface, DBUS_INTERFACE_INTROSPECTABLE) && (!strcmp(path, ROOT_PATH "/unit") || !strcmp(path, "/org/freedesktop") || !strcmp(path, "/")))
            send_reply(dbus_message_new_method_return(m));
        else
            send_reply(error(m, DBUS_ERROR_UNKNOWN_OBJECT, "Unknown object %s", path));
        return DBUS_HANDLER_RESULT_HANDLED;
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
    return DBUS_HANDLER_RESULT_HANDLED;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "-v"))
            verbose = 1;
    if (getenv("HYDRA_SYSTEMD_USER_VERBOSE"))
        verbose = 1;
    signal(SIGPIPE, SIG_IGN);
    my_uid = getuid();
    snprintf(base_rel, sizeof base_rel, "/user.slice/user-%u.slice/user@%u.service", my_uid, my_uid);
    snprintf(base_abs, sizeof base_abs, CG "%s", base_rel);
    const char *rt = getenv("XDG_RUNTIME_DIR");
    snprintf(state_dir, sizeof state_dir, "%s/hydra-systemd", rt && *rt ? rt : "/tmp");
    struct stat st;
    cgtrace("start");
    if (stat(base_abs, &st) < 0)
        logmsg("%s is missing (made at login by hydra-logind): scopes will fail", base_abs);

    DBusError err;
    dbus_error_init(&err);
    bus = dbus_bus_get(DBUS_BUS_SESSION, &err);
    if (!bus) {
        logmsg("cannot connect to the session bus: %s", err.message);
        return 1;
    }
    static const DBusObjectPathVTable vtable = {.message_function = on_message};
    dbus_connection_register_fallback(bus, "/org/freedesktop/systemd1", &vtable, NULL);
    adopt("", 0);
    int r = dbus_bus_request_name(bus, BUS_NAME, DBUS_NAME_FLAG_DO_NOT_QUEUE, &err);
    if (r != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER) {
        logmsg("cannot own %s: %s", BUS_NAME, dbus_error_is_set(&err) ? err.message : "name taken");
        return 1;
    }
    if (verbose)
        logmsg("ready (uid %u, %s)", my_uid, base_abs);
    int fd = -1;
    dbus_connection_get_unix_fd(bus, &fd);
    time_t last = 0;
    for (;;) {
        while (dbus_connection_dispatch(bus) == DBUS_DISPATCH_DATA_REMAINS)
            ;
        dbus_connection_flush(bus);
        /* (hydra-logind's answers come on the system bus) */
        int sfd = -1;
        if (sysbus) {
            while (dbus_connection_dispatch(sysbus) == DBUS_DISPATCH_DATA_REMAINS)
                ;
            dbus_connection_flush(sysbus);
            if (!dbus_connection_get_unix_fd(sysbus, &sfd))
                sfd = -1;
        }
        struct pollfd p[2] = {{.fd = fd, .events = POLLIN}, {.fd = sfd, .events = POLLIN}};
        /* (emptied scopes are looked for every 5 s while there are scopes; no timer else) */
        int scopes = 0;
        for (int i = 0; i < MAX_UNITS && !scopes; i++)
            scopes = units[i].used && units[i].scope;
        if (poll(p, sfd >= 0 ? 2 : 1, scopes ? 5000 : -1) < 0 && errno != EINTR)
            break;
        if (p[0].revents & (POLLHUP | POLLERR))
            break;
        if (sfd >= 0 && p[1].revents)
            dbus_connection_read_write(sysbus, 0);
        if (p[0].revents && !dbus_connection_read_write(bus, 0))
            break;
        time_t t = time(NULL);
        if (t - last >= 5) {
            last = t;
            collect();
            dbus_connection_flush(bus);
        }
    }
    return 0;
}
