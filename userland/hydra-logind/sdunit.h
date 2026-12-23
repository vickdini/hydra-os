/*
 * sdunit.h: the systemd unit-file subset Hydra's user manager understands (wave 22, group
 * 22-S). Plain C with no D-Bus and no process handling, so that tests/hydra-systemd-user
 * can test it on any Linux: parsing unit files and drop-ins ([Unit], [Service], [Install]),
 * specifiers (%h, %i, %n, ...), time spans, command lines (quotes, escapes, $VAR and
 * ${VAR}, the -@:+! prefixes), EnvironmentFile= files, exit-status lists, the Restart=
 * decision and the ordering of a set of units by After=/Before=.
 *
 * Included once by hydra-systemd-user.c (static functions; no separate object file).
 */
#ifndef HYDRA_SDUNIT_H
#define HYDRA_SDUNIT_H

#include <ctype.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/wait.h>
#include <unistd.h>

/* ---------- string vectors ---------- */

struct strv {
    char **v;
    int n;
};

static void sv_add(struct strv *s, const char *x) {
    s->v = realloc(s->v, sizeof(char *) * (s->n + 2));
    s->v[s->n++] = strdup(x);
    s->v[s->n] = NULL;
}

static void sv_free(struct strv *s) {
    for (int i = 0; i < s->n; i++)
        free(s->v[i]);
    free(s->v);
    s->v = NULL;
    s->n = 0;
}

static int sv_has(const struct strv *s, const char *x) {
    for (int i = 0; i < s->n; i++)
        if (!strcmp(s->v[i], x))
            return 1;
    return 0;
}

/* Adds `x` unless it is there already. */
static void sv_add_unique(struct strv *s, const char *x) {
    if (!sv_has(s, x))
        sv_add(s, x);
}

/* ---------- the unit's settings ---------- */

enum { SD_SIMPLE, SD_EXEC, SD_FORKING, SD_ONESHOT, SD_NOTIFY, SD_DBUS, SD_IDLE };
enum { SD_R_NO, SD_R_ON_SUCCESS, SD_R_ON_FAILURE, SD_R_ON_ABNORMAL, SD_R_ON_WATCHDOG, SD_R_ON_ABORT, SD_R_ALWAYS };
enum { SD_K_CGROUP, SD_K_PROCESS, SD_K_MIXED, SD_K_NONE };
#define SD_INFINITY (~0ULL)

static const char *const sd_type_names[] = {"simple", "exec", "forking", "oneshot", "notify", "dbus", "idle"};
static const char *const sd_restart_names[] = {"no", "on-success", "on-failure", "on-abnormal", "on-watchdog", "on-abort", "always"};
static const char *const sd_kill_names[] = {"control-group", "process", "mixed", "none"};

/* wave25 25-S: resource limits (LimitNOFILE= ...), in RLIMIT_* order */
#define SD_NLIMITS 16
static const char *const sd_limit_names[SD_NLIMITS] = {"CPU", "FSIZE", "DATA", "STACK", "CORE", "RSS", "NPROC", "NOFILE",
                                                         "MEMLOCK", "AS", "LOCKS", "SIGPENDING", "MSGQUEUE", "NICE", "RTPRIO", "RTTIME"};
struct sd_rlimit {
    int set;
    unsigned long long soft, hard; /* SD_INFINITY: unlimited */
};
/* RuntimeDirectory=, StateDirectory=, CacheDirectory=, LogsDirectory=, ConfigurationDirectory= */
#define SD_NDIRS 5
static const char *const sd_dir_keys[SD_NDIRS] = {"Runtime", "State", "Cache", "Logs", "Configuration"};
static const char *const sd_dir_roots[SD_NDIRS] = {"/run", "/var/lib", "/var/cache", "/var/log", "/etc"};
static const char *const sd_dir_envs[SD_NDIRS] = {"RUNTIME_DIRECTORY", "STATE_DIRECTORY", "CACHE_DIRECTORY", "LOGS_DIRECTORY",
                                                  "CONFIGURATION_DIRECTORY"};
enum { SD_PS_NO, SD_PS_YES, SD_PS_FULL, SD_PS_STRICT };
enum { SD_PH_NO, SD_PH_YES, SD_PH_READ_ONLY, SD_PH_TMPFS };

struct unitcfg {
    char *description;
    struct strv documentation;
    /* dependencies ([Unit]) */
    struct strv wants, requires, requisite, bindsto, partof, after, before, conflicts;
    /* [Install] */
    struct strv wantedby, requiredby, also, alias;
    int has_install;
    int refuse_manual_start, refuse_manual_stop, stop_when_unneeded;
    unsigned long long start_limit_interval_us;
    int start_limit_burst;
    /* Condition*=/Assert*= (as written: "ConditionPathExists=!/x") */
    struct strv conditions;
    /* [Service] */
    int type, restart, remain_after_exit, kill_mode, kill_signal, guess_main_pid;
    struct strv exec_start, exec_start_pre, exec_start_post, exec_stop, exec_stop_post, exec_reload;
    struct strv environment, environment_files;
    char *working_directory, *pid_file, *bus_name;
    unsigned long long restart_us, timeout_start_us, timeout_stop_us;
    int timeout_start_set;
    struct strv success_exit_status, restart_prevent_exit_status, restart_force_exit_status;
    /* keys read but not acted on (sandboxing and the like): logged at start */
    struct strv ignored;
    /* wave25 25-S: system units */
    char *user, *group, *slice, *std_output, *std_error;
    struct strv supplementary_groups, pass_environment, unset_environment;
    int dynamic_user, no_new_privileges, umask, nice, nice_set, oom_score_adjust, oom_set;
    struct sd_rlimit limits[SD_NLIMITS];
    unsigned long long cap_bounding, cap_ambient; /* bit masks */
    int cap_bounding_set;
    int private_tmp, protect_system, protect_home; /* SD_PS_*, SD_PH_* */
    struct strv read_only_paths, read_write_paths, inaccessible_paths;
    struct strv dirs[SD_NDIRS]; /* RuntimeDirectory=, StateDirectory=, ... */
    int dir_mode[SD_NDIRS];
    int runtime_preserve; /* 0 no, 1 yes, 2 restart */
    /* sandboxing directives the manager does not enforce (logged at every start) */
    struct strv unenforced;
    /* [Socket] */
    int has_socket;
    struct strv listen; /* "Stream /path", "Datagram 127.0.0.1:53", "SequentialPacket @name" */
    int socket_mode, directory_mode, remove_on_stop, accept, pass_credentials, backlog, reuse_port;
    char *socket_user, *socket_group, *service, *fd_name;
};

static void sd_cfg_init(struct unitcfg *c) {
    memset(c, 0, sizeof *c);
    c->start_limit_interval_us = 10000000ULL;
    c->start_limit_burst = 5;
    c->type = SD_SIMPLE;
    c->restart = SD_R_NO;
    c->kill_mode = SD_K_CGROUP;
    c->kill_signal = SIGTERM;
    c->guess_main_pid = 1;
    c->restart_us = 100000ULL;
    c->timeout_start_us = 90000000ULL;
    c->timeout_stop_us = 90000000ULL;
    c->umask = -1;
    for (int i = 0; i < SD_NDIRS; i++)
        c->dir_mode[i] = 0755;
    c->socket_mode = 0666;
    c->directory_mode = 0755;
    c->backlog = 4096;
}

static void sd_cfg_free(struct unitcfg *c) {
    struct strv *all[] = {&c->documentation, &c->wants, &c->requires, &c->requisite, &c->bindsto, &c->partof, &c->after, &c->before,
                          &c->conflicts, &c->wantedby, &c->requiredby, &c->also, &c->alias, &c->conditions, &c->exec_start,
                          &c->exec_start_pre, &c->exec_start_post, &c->exec_stop, &c->exec_stop_post, &c->exec_reload, &c->environment,
                          &c->environment_files, &c->success_exit_status, &c->restart_prevent_exit_status,
                          &c->restart_force_exit_status, &c->ignored, &c->supplementary_groups, &c->pass_environment,
                          &c->unset_environment, &c->read_only_paths, &c->read_write_paths, &c->inaccessible_paths,
                          &c->unenforced, &c->listen, &c->dirs[0], &c->dirs[1], &c->dirs[2], &c->dirs[3], &c->dirs[4]};
    for (size_t i = 0; i < sizeof all / sizeof *all; i++)
        sv_free(all[i]);
    char *strs[] = {c->user, c->group, c->slice, c->std_output, c->std_error, c->socket_user, c->socket_group, c->service, c->fd_name};
    for (size_t i = 0; i < sizeof strs / sizeof *strs; i++)
        free(strs[i]);
    free(c->description);
    free(c->working_directory);
    free(c->pid_file);
    free(c->bus_name);
    sd_cfg_init(c);
}

/* ---------- unit names ---------- */

/* The unit type of `name` (its suffix, without the dot), or "" if none. */
static const char *sd_suffix(const char *name) {
    const char *d = strrchr(name, '.');
    return d ? d + 1 : "";
}

/* Whether `name` is a valid unit name of a type the manager knows. */
/* Whether `s` is valid UTF-8 (no overlong forms, surrogates or code points above U+10FFFF):
 * D-Bus strings must be, and systemd ignores unit-file lines that are not. */
static int sd_utf8_valid(const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        unsigned c = *p;
        int n;
        unsigned cp;
        if (c < 0x80) {
            p++;
            continue;
        } else if ((c & 0xe0) == 0xc0)
            n = 1, cp = c & 0x1f;
        else if ((c & 0xf0) == 0xe0)
            n = 2, cp = c & 0x0f;
        else if ((c & 0xf8) == 0xf0)
            n = 3, cp = c & 0x07;
        else
            return 0;
        for (int i = 1; i <= n; i++) {
            if ((p[i] & 0xc0) != 0x80)
                return 0;
            cp = cp << 6 | (p[i] & 0x3f);
        }
        if ((n == 1 && cp < 0x80) || (n == 2 && cp < 0x800) || (n == 3 && cp < 0x10000) || cp > 0x10ffff ||
            (cp >= 0xd800 && cp <= 0xdfff))
            return 0;
        p += n + 1;
    }
    return 1;
}

/* Cuts a multibyte sequence that a truncating snprintf left incomplete at the end of `s`. */
static void sd_utf8_cut(char *s) {
    size_t n = strlen(s), k = n;
    while (k > 0 && ((unsigned char)s[k - 1] & 0xc0) == 0x80 && n - k < 3)
        k--;
    if (k > 0 && ((unsigned char)s[k - 1] & 0x80)) {
        unsigned char c = (unsigned char)s[k - 1];
        size_t need = (c & 0xe0) == 0xc0 ? 2 : (c & 0xf0) == 0xe0 ? 3 : (c & 0xf8) == 0xf0 ? 4 : 1;
        if (n - (k - 1) < need)
            s[k - 1] = 0;
    }
}

static int sd_name_valid(const char *name) {
    size_t n = strlen(name);
    if (n < 3 || n > 255 || name[0] == '.' || name[0] == '-')
        return 0;
    for (const char *c = name; *c; c++)
        if (!(isalnum((unsigned char)*c) || strchr(":-_.\\@", *c)))
            return 0;
    const char *s = sd_suffix(name);
    static const char *const types[] = {"service", "target", "socket", "timer", "path", "scope", "slice", "mount", "automount", "swap", "device", NULL};
    for (int i = 0; types[i]; i++)
        if (!strcmp(s, types[i]))
            return s - name > 1;
    return 0;
}

/* Splits "foo@bar.service" into the template "foo@.service" and the instance "bar". 1 if
 * `name` is an instance, 0 otherwise (template "foo@.service" or a plain name). */
static int sd_instance_of(const char *name, char *tmpl, size_t tl, char *inst, size_t il) {
    const char *at = strchr(name, '@'), *dot = strrchr(name, '.');
    if (!at || !dot || dot < at || dot == at + 1)
        return 0;
    snprintf(tmpl, tl, "%.*s%s", (int)(at - name + 1), name, dot);
    snprintf(inst, il, "%.*s", (int)(dot - at - 1), at + 1);
    return 1;
}

/* systemd's unescaping of a name part: "\xNN" is the byte, "-" is "/". */
static void sd_unescape(const char *in, char *out, size_t len) {
    size_t o = 0;
    for (const char *c = in; *c && o + 1 < len; c++) {
        if (c[0] == '\\' && c[1] == 'x' && isxdigit((unsigned char)c[2]) && isxdigit((unsigned char)c[3])) {
            char h[3] = {c[2], c[3], 0};
            out[o++] = (char)strtol(h, NULL, 16);
            c += 3;
        } else
            out[o++] = *c == '-' ? '/' : *c;
    }
    out[o] = 0;
}

/* ---------- specifiers ---------- */

struct sd_spec {
    const char *name;     /* the unit's full name */
    const char *home, *user, *uid, *group, *gid, *shell;
    const char *runtime;  /* $XDG_RUNTIME_DIR */
    const char *config;   /* $XDG_CONFIG_HOME */
    const char *state;    /* $XDG_STATE_HOME */
    const char *cache;    /* $XDG_CACHE_HOME */
    const char *host, *machine_id, *boot_id, *kernel;
    const char *fragment; /* the unit file */
};

/* Writes `in` with its %-specifiers replaced into `out` (`len` bytes). 0, or -1 for an
 * unknown specifier (systemd refuses those) or a result too long. */
static int sd_specifiers(const char *in, const struct sd_spec *sp, char *out, size_t len) {
    char prefix[256] = "", inst[256] = "", tmpl[256];
    const char *nm = sp->name ? sp->name : "";
    if (!sd_instance_of(nm, tmpl, sizeof tmpl, inst, sizeof inst)) {
        const char *at = strchr(nm, '@'), *dot = strrchr(nm, '.');
        snprintf(prefix, sizeof prefix, "%.*s", (int)((at ? at : dot ? dot : nm + strlen(nm)) - nm), nm);
    } else
        snprintf(prefix, sizeof prefix, "%.*s", (int)(strchr(nm, '@') - nm), nm);
    size_t o = 0;
    for (const char *c = in; *c; c++) {
        char buf[600];
        const char *v = NULL;
        if (*c != '%') {
            if (o + 1 >= len)
                return -1;
            out[o++] = *c;
            continue;
        }
        c++;
        switch (*c) {
        case '%': v = "%"; break;
        case 'n': v = nm; break;
        case 'N': {
            const char *dot = strrchr(nm, '.');
            snprintf(buf, sizeof buf, "%.*s", (int)(dot ? dot - nm : (long)strlen(nm)), nm);
            v = buf;
            break;
        }
        case 'p': v = prefix; break;
        case 'P': sd_unescape(prefix, buf, sizeof buf); v = buf; break;
        case 'i': v = inst; break;
        case 'I': sd_unescape(inst, buf, sizeof buf); v = buf; break;
        case 'f': {
            char u[512];
            sd_unescape(*inst ? inst : prefix, u, sizeof u);
            snprintf(buf, sizeof buf, "%s%s", u[0] == '/' ? "" : "/", u);
            v = buf;
            break;
        }
        case 'j': {
            const char *d = strrchr(prefix, '-');
            v = d ? d + 1 : prefix;
            break;
        }
        case 'J': {
            const char *d = strrchr(prefix, '-');
            sd_unescape(d ? d + 1 : prefix, buf, sizeof buf);
            v = buf;
            break;
        }
        case 'h': v = sp->home; break;
        case 'u': v = sp->user; break;
        case 'U': v = sp->uid; break;
        case 'g': v = sp->group; break;
        case 'G': v = sp->gid; break;
        case 's': v = sp->shell; break;
        case 't': v = sp->runtime; break;
        case 'E': v = sp->config; break;
        case 'S': v = sp->state; break;
        case 'C': v = sp->cache; break;
        case 'L':
            snprintf(buf, sizeof buf, "%s/log", sp->state ? sp->state : "");
            v = buf;
            break;
        case 'T': v = "/tmp"; break;
        case 'V': v = "/var/tmp"; break;
        case 'H': v = sp->host; break;
        case 'l': {
            const char *h = sp->host ? sp->host : "";
            snprintf(buf, sizeof buf, "%.*s", (int)strcspn(h, "."), h);
            v = buf;
            break;
        }
        case 'm': v = sp->machine_id; break;
        case 'b': v = sp->boot_id; break;
        case 'v': v = sp->kernel; break;
        case 'a': v = "x86-64"; break;
        case 'y': v = sp->fragment; break;
        case 'Y': {
            const char *f = sp->fragment ? sp->fragment : "";
            const char *sl = strrchr(f, '/');
            snprintf(buf, sizeof buf, "%.*s", (int)(sl ? sl - f : 0), f);
            v = buf;
            break;
        }
        case 'd':
            snprintf(buf, sizeof buf, "%s/credentials/%s", sp->runtime ? sp->runtime : "", nm);
            v = buf;
            break;
        default:
            return -1;
        }
        size_t vl = strlen(v ? v : "");
        if (o + vl >= len)
            return -1;
        memcpy(out + o, v ? v : "", vl);
        o += vl;
    }
    out[o] = 0;
    return 0;
}

/* ---------- values ---------- */

/* A boolean as systemd reads it: 1, 0, or -1 if it is none. */
static int sd_bool(const char *v) {
    static const char *const yes[] = {"1", "yes", "y", "true", "t", "on", NULL}, *const no[] = {"0", "no", "n", "false", "f", "off", NULL};
    for (int i = 0; yes[i]; i++)
        if (!strcasecmp(v, yes[i]))
            return 1;
    for (int i = 0; no[i]; i++)
        if (!strcasecmp(v, no[i]))
            return 0;
    return -1;
}

/* A time span ("90", "1min 30s", "100ms", "infinity") in microseconds into `*us`; a bare
 * number counts in `unit_us`. 0, or -1 if it is not one. */
static int sd_timespan(const char *v, unsigned long long unit_us, unsigned long long *us) {
    while (isspace((unsigned char)*v))
        v++;
    if (!strcmp(v, "infinity")) {
        *us = SD_INFINITY;
        return 0;
    }
    static const struct {
        const char *s;
        unsigned long long us;
    } units[] = {{"usec", 1}, {"us", 1}, {"µs", 1}, {"msec", 1000}, {"ms", 1000}, {"seconds", 1000000}, {"second", 1000000},
                 {"sec", 1000000}, {"s", 1000000}, {"minutes", 60000000ULL}, {"minute", 60000000ULL}, {"min", 60000000ULL},
                 {"months", 2629800000000ULL}, {"month", 2629800000000ULL}, {"M", 2629800000000ULL}, {"m", 60000000ULL},
                 {"hours", 3600000000ULL}, {"hour", 3600000000ULL}, {"hr", 3600000000ULL}, {"h", 3600000000ULL},
                 {"days", 86400000000ULL}, {"day", 86400000000ULL}, {"d", 86400000000ULL}, {"weeks", 604800000000ULL},
                 {"week", 604800000000ULL}, {"w", 604800000000ULL}, {"years", 31557600000000ULL}, {"year", 31557600000000ULL},
                 {"y", 31557600000000ULL}};
    unsigned long long total = 0;
    int any = 0;
    while (*v) {
        char *end;
        if (!isdigit((unsigned char)*v) && *v != '.')
            return -1;
        double x = strtod(v, &end);
        if (end == v)
            return -1;
        v = end;
        while (isspace((unsigned char)*v))
            v++;
        unsigned long long mul = unit_us;
        size_t best = 0;
        for (size_t i = 0; i < sizeof units / sizeof *units; i++) {
            size_t l = strlen(units[i].s);
            if (l > best && !strncmp(v, units[i].s, l) && !isalpha((unsigned char)v[l]))
                mul = units[i].us, best = l;
        }
        if (!best && isalpha((unsigned char)*v))
            return -1;
        v += best;
        /* (clamped: a huge value is "infinity", not an undefined conversion) */
        double part = x * (double)mul;
        if (!(part < (double)SD_INFINITY) || total >= SD_INFINITY - (unsigned long long)part)
            total = SD_INFINITY;
        else
            total += (unsigned long long)part;
        any = 1;
        while (isspace((unsigned char)*v))
            v++;
    }
    if (!any)
        return -1;
    *us = total;
    return 0;
}

/* The signal number of a name ("SIGTERM", "TERM", "15"), or 0. */
static int sd_signal(const char *v) {
    static const struct {
        const char *n;
        int s;
    } sig[] = {{"HUP", SIGHUP}, {"INT", SIGINT}, {"QUIT", SIGQUIT}, {"ILL", SIGILL}, {"TRAP", SIGTRAP}, {"ABRT", SIGABRT},
               {"BUS", SIGBUS}, {"FPE", SIGFPE}, {"KILL", SIGKILL}, {"USR1", SIGUSR1}, {"SEGV", SIGSEGV}, {"USR2", SIGUSR2},
               {"PIPE", SIGPIPE}, {"ALRM", SIGALRM}, {"TERM", SIGTERM}, {"CHLD", SIGCHLD}, {"CONT", SIGCONT}, {"STOP", SIGSTOP},
               {"TSTP", SIGTSTP}, {"WINCH", SIGWINCH}, {"SYS", SIGSYS}};
    if (!strncmp(v, "SIG", 3))
        v += 3;
    if (isdigit((unsigned char)*v)) {
        int n = atoi(v);
        return n > 0 && n < 65 ? n : 0;
    }
    for (size_t i = 0; i < sizeof sig / sizeof *sig; i++)
        if (!strcmp(v, sig[i].n))
            return sig[i].s;
    return 0;
}

/* ---------- words ---------- */

/* Takes the next word of `*p` into `out` (`len` bytes): double and single quotes, C
 * escapes (\n \t \\ \" \' \xNN, and a backslash before any other character is that
 * character). 1 for a word, 0 at the end, -1 for an unclosed quote. `*quoted` (if given)
 * says whether any part was quoted. */
static int sd_word(const char **p, char *out, size_t len, int *quoted) {
    const char *c = *p;
    while (*c && isspace((unsigned char)*c))
        c++;
    if (!*c) {
        *p = c;
        return 0;
    }
    size_t o = 0;
    char q = 0;
    if (quoted)
        *quoted = 0;
    for (; *c; c++) {
        if (!q && isspace((unsigned char)*c))
            break;
        if (!q && (*c == '"' || *c == '\'')) {
            q = *c;
            if (quoted)
                *quoted = 1;
            continue;
        }
        if (q && *c == q) {
            q = 0;
            continue;
        }
        char ch = *c;
        if (*c == '\\' && c[1] && q != '\'') {
            c++;
            switch (*c) {
            case 'n': ch = '\n'; break;
            case 't': ch = '\t'; break;
            case 'r': ch = '\r'; break;
            case 'a': ch = '\a'; break;
            case 's': ch = ' '; break;
            case 'x':
                if (isxdigit((unsigned char)c[1]) && isxdigit((unsigned char)c[2])) {
                    char h[3] = {c[1], c[2], 0};
                    ch = (char)strtol(h, NULL, 16);
                    c += 2;
                }
                break;
            default: ch = *c;
            }
        }
        if (o + 1 < len)
            out[o++] = ch;
    }
    out[o] = 0;
    *p = c;
    return q ? -1 : 1;
}

/* The value of NAME (`n` bytes) in environment `env` (NAME=value strings), or NULL. */
static const char *sd_getenv(char *const *env, const char *name, size_t n) {
    for (int i = 0; env && env[i]; i++)
        if (!strncmp(env[i], name, n) && env[i][n] == '=')
            return env[i] + n + 1;
    return NULL;
}

/* ---------- command lines ---------- */

#define SD_EXEC_IGNORE 1   /* "-": a failure does not count */
#define SD_EXEC_ARGV0 2    /* "@": the second word is argv[0] */
#define SD_EXEC_NOENV 4    /* ":": no $VAR substitution */
#define SD_EXEC_PRIV 8     /* "+", "!", "!!" (user manager: not acted on, no privileges to give) */
#define SD_EXEC_FULLPRIV 16 /* "+": full privileges (system manager: no User=, no sandbox) */
#define SD_EXEC_NOSETUID 32 /* "!" or "!!": no User=/Group= change (the program drops its ids) */

struct sd_cmd {
    char *path;   /* the program */
    char **argv;  /* NULL-ended */
    int argc;
    int flags;    /* SD_EXEC_* */
};

static void sd_cmd_free(struct sd_cmd *c) {
    free(c->path);
    for (int i = 0; i < c->argc; i++)
        free(c->argv[i]);
    free(c->argv);
    memset(c, 0, sizeof *c);
}

static void cmd_push(struct sd_cmd *c, const char *w) {
    c->argv = realloc(c->argv, sizeof(char *) * (c->argc + 2));
    c->argv[c->argc++] = strdup(w);
    c->argv[c->argc] = NULL;
}

/* Splits command line `line` (specifiers already replaced) with environment `env` for $VAR
 * and ${VAR} into `*cmd`. A word that is only $NAME becomes the value's whitespace-separated
 * words (none if it is unset or empty); ${NAME} is replaced in place; $$ is a $. The
 * program is found in `path_list` (':'-separated) unless it is absolute. 0, or -1 with
 * `err` (`errlen`) saying why. */
static int sd_parse_cmd(const char *line, char *const *env, const char *path_list, struct sd_cmd *cmd, char *err, size_t errlen) {
    memset(cmd, 0, sizeof *cmd);
    const char *p = line;
    while (isspace((unsigned char)*p))
        p++;
    for (;; p++) {
        if (*p == '-')
            cmd->flags |= SD_EXEC_IGNORE;
        else if (*p == '@')
            cmd->flags |= SD_EXEC_ARGV0;
        else if (*p == ':')
            cmd->flags |= SD_EXEC_NOENV;
        else if (*p == '+')
            cmd->flags |= SD_EXEC_PRIV | SD_EXEC_FULLPRIV;
        else if (*p == '!')
            cmd->flags |= SD_EXEC_PRIV | SD_EXEC_NOSETUID;
        else
            break;
    }
    char w[4096], x[8192];
    int quoted, r, nw = 0;
    char *prog = NULL;
    while ((r = sd_word(&p, w, sizeof w, &quoted)) > 0) {
        nw++;
        if (!(cmd->flags & SD_EXEC_NOENV) && !quoted && w[0] == '$' && w[1] != '{' && w[1] != '$' && w[1]) {
            /* $NAME alone: its words */
            size_t n = strspn(w + 1, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_");
            if (n == strlen(w + 1)) {
                const char *v = sd_getenv(env, w + 1, n);
                char vw[4096];
                const char *vp = v ? v : "";
                while (sd_word(&vp, vw, sizeof vw, NULL) > 0) {
                    if (!prog && !(cmd->flags & SD_EXEC_ARGV0))
                        prog = strdup(vw);
                    cmd_push(cmd, vw);
                }
                continue;
            }
        }
        size_t o = 0;
        for (const char *c = w; *c && o + 1 < sizeof x; c++) {
            if (!(cmd->flags & SD_EXEC_NOENV) && c[0] == '$' && c[1] == '$') {
                x[o++] = '$';
                c++;
            } else if (!(cmd->flags & SD_EXEC_NOENV) && c[0] == '$' && c[1] == '{' && strchr(c, '}')) {
                const char *e = strchr(c, '}');
                const char *v = sd_getenv(env, c + 2, e - c - 2);
                for (; v && *v && o + 1 < sizeof x; v++)
                    x[o++] = *v;
                c = e;
            } else
                x[o++] = *c;
        }
        x[o] = 0;
        if (!prog) {
            prog = strdup(x);
            if (cmd->flags & SD_EXEC_ARGV0)
                continue; /* (the next word is argv[0]) */
        }
        cmd_push(cmd, x);
    }
    if (r < 0) {
        snprintf(err, errlen, "unbalanced quotes");
        free(prog);
        sd_cmd_free(cmd);
        return -1;
    }
    if (!prog || !*prog || cmd->argc == 0) {
        snprintf(err, errlen, nw ? "no program (or no argv[0] after @)" : "empty command line");
        free(prog);
        sd_cmd_free(cmd);
        return -1;
    }
    if (prog[0] == '/') {
        cmd->path = prog;
        return 0;
    }
    if (strchr(prog, '/')) {
        snprintf(err, errlen, "%s: a relative path (give it absolute or as a bare name)", prog);
        free(prog);
        sd_cmd_free(cmd);
        return -1;
    }
    /* A bare name: the first in the search path */
    const char *d = path_list ? path_list : "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin";
    while (*d) {
        size_t n = strcspn(d, ":");
        char f[4200];
        snprintf(f, sizeof f, "%.*s/%s", (int)n, d, prog);
        if (access(f, X_OK) == 0) {
            cmd->path = strdup(f);
            free(prog);
            return 0;
        }
        d += n + (d[n] == ':');
    }
    snprintf(err, errlen, "%s: not found in %s", prog, path_list ? path_list : "the default search path");
    free(prog);
    sd_cmd_free(cmd);
    return -1;
}

/* ---------- environment files and Environment= ---------- */

/* Adds the assignments of Environment= value `v` (quoted words NAME=value) to `out`. */
static void sd_env_words(const char *v, struct strv *out) {
    char w[4096];
    const char *p = v;
    while (sd_word(&p, w, sizeof w, NULL) > 0) {
        char *eq = strchr(w, '=');
        if (!eq || eq == w)
            continue;
        /* (a later NAME replaces an earlier one) */
        for (int i = 0; i < out->n; i++)
            if (!strncmp(out->v[i], w, eq - w + 1)) {
                free(out->v[i]);
                out->v[i] = strdup(w);
                goto next;
            }
        sv_add(out, w);
    next:;
    }
}

/* Adds the NAME=value lines of an environment file's text `text` to `out`: comments (#, ;),
 * an optional "export ", quoted values, backslash line continuation. */
static void sd_env_file_text(const char *text, struct strv *out) {
    const char *p = text;
    while (*p) {
        /* one logical line */
        char line[8192];
        size_t o = 0;
        while (*p && *p != '\n') {
            if (*p == '\\' && p[1] == '\n') {
                p += 2;
                continue;
            }
            if (o + 1 < sizeof line)
                line[o++] = *p;
            p++;
        }
        if (*p == '\n')
            p++;
        line[o] = 0;
        char *l = line;
        while (isspace((unsigned char)*l))
            l++;
        if (!*l || *l == '#' || *l == ';')
            continue;
        if (!strncmp(l, "export ", 7))
            l += 7;
        char *eq = strchr(l, '=');
        if (!eq)
            continue;
        char *ke = eq;
        while (ke > l && isspace((unsigned char)ke[-1]))
            ke--;
        char *val = eq + 1;
        while (isspace((unsigned char)*val))
            val++;
        char v[8192];
        size_t vo = 0;
        if (*val == '"' || *val == '\'') {
            char q = *val++;
            for (; *val && *val != q && vo + 1 < sizeof v; val++) {
                if (q == '"' && *val == '\\' && val[1])
                    val++;
                v[vo++] = *val;
            }
        } else {
            for (; *val && vo + 1 < sizeof v; val++)
                v[vo++] = *val;
            while (vo > 0 && isspace((unsigned char)v[vo - 1]))
                vo--;
        }
        v[vo] = 0;
        char kv[8400];
        snprintf(kv, sizeof kv, "%.*s=%s", (int)(ke - l), l, v);
        for (int i = 0; i < out->n; i++)
            if (!strncmp(out->v[i], kv, ke - l + 1)) {
                free(out->v[i]);
                out->v[i] = strdup(kv);
                goto next;
            }
        sv_add(out, kv);
    next:;
    }
}

/* ---------- exit status ---------- */

/* Whether the exit of (code, status) (CLD_EXITED and the exit status, or CLD_KILLED/
 * CLD_DUMPED and the signal) is in list `l` (numbers and signal names, as
 * SuccessExitStatus=). */
static int sd_status_in(const struct strv *l, int code, int status) {
    for (int i = 0; i < l->n; i++) {
        const char *p = l->v[i];
        char w[64];
        while (sd_word(&p, w, sizeof w, NULL) > 0) {
            if (isdigit((unsigned char)w[0])) {
                if (code == CLD_EXITED && atoi(w) == status)
                    return 1;
            } else if (code != CLD_EXITED && sd_signal(w) == status)
                return 1;
        }
    }
    return 0;
}

/* Whether the exit counts as clean: status 0, SIGHUP/SIGINT/SIGTERM/SIGPIPE (systemd's
 * clean signals for services), or listed in SuccessExitStatus=. */
static int sd_exit_clean(const struct unitcfg *c, int code, int status) {
    if (code == CLD_EXITED)
        return status == 0 || sd_status_in(&c->success_exit_status, code, status);
    if (status == SIGHUP || status == SIGINT || status == SIGTERM || status == SIGPIPE)
        return 1;
    return sd_status_in(&c->success_exit_status, code, status);
}

/* The result systemd gives an exit: "success", "exit-code", "signal" or "core-dump". */
static const char *sd_exit_result(const struct unitcfg *c, int code, int status) {
    if (sd_exit_clean(c, code, status))
        return "success";
    return code == CLD_EXITED ? "exit-code" : code == CLD_DUMPED ? "core-dump" : "signal";
}

/* Whether Restart= restarts the service after result `result` ("success", "exit-code",
 * "signal", "core-dump", "timeout", "watchdog") with exit (code, status) (0, 0 when there
 * was no exit, as for a timeout). */
static int sd_should_restart(const struct unitcfg *c, const char *result, int code, int status) {
    if (code && sd_status_in(&c->restart_prevent_exit_status, code, status))
        return 0;
    if (code && sd_status_in(&c->restart_force_exit_status, code, status))
        return 1;
    int ok = !strcmp(result, "success");
    int sig = !strcmp(result, "signal") || !strcmp(result, "core-dump");
    switch (c->restart) {
    case SD_R_ALWAYS: return 1;
    case SD_R_ON_SUCCESS: return ok;
    case SD_R_ON_FAILURE: return !ok;
    case SD_R_ON_ABNORMAL: return sig || !strcmp(result, "timeout") || !strcmp(result, "watchdog");
    case SD_R_ON_ABORT: return sig;
    case SD_R_ON_WATCHDOG: return !strcmp(result, "watchdog");
    default: return 0;
    }
}

/* ---------- the parser ---------- */

static int sd_pick(const char *v, const char *const *names, int n) {
    for (int i = 0; i < n; i++)
        if (!strcmp(v, names[i]))
            return i;
    return -1;
}

/* Adds the unit names of a dependency value (space-separated) to `l`; an empty value
 * empties it. */
static void sd_names(const char *v, struct strv *l) {
    if (!*v) {
        sv_free(l);
        return;
    }
    char w[512];
    const char *p = v;
    while (sd_word(&p, w, sizeof w, NULL) > 0)
        sv_add_unique(l, w);
}

/* A list setting: the value is added, an empty value empties the list. */
static void sd_list(const char *v, struct strv *l) {
    if (!*v)
        sv_free(l);
    else
        sv_add(l, v);
}

static void sd_str(char **dst, const char *v) {
    free(*dst);
    *dst = *v ? strdup(v) : NULL;
}

/* ---------- wave25 25-S: system unit settings ---------- */

static const char *const sd_cap_names[] = {
    "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID",
    "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW",
    "CAP_IPC_LOCK", "CAP_IPC_OWNER", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD",
    "CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG",
    "CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE"};
#define SD_CAP_LAST 40
#define SD_CAP_ALL ((1ULL << (SD_CAP_LAST + 1)) - 1)

/* A capability list ("CAP_A CAP_B", "~CAP_A" for all but): its mask, or -1 if a name is
 * unknown. An empty value is no capabilities. */
static int sd_caps(const char *v, unsigned long long *mask) {
    int inv = *v == '~';
    if (inv)
        v++;
    unsigned long long m = 0;
    char w[64];
    const char *p = v;
    while (sd_word(&p, w, sizeof w, NULL) > 0) {
        int found = -1;
        for (int i = 0; i <= SD_CAP_LAST; i++)
            if (!strcasecmp(w, sd_cap_names[i]) || !strcasecmp(w, sd_cap_names[i] + 4))
                found = i;
        if (found < 0)
            return -1;
        m |= 1ULL << found;
    }
    *mask = inv ? SD_CAP_ALL & ~m : m;
    return 0;
}

/* A resource limit value ("infinity", "1024", "64K", "soft:hard"). 0 or -1. */
static int sd_limit_value(const char *v, unsigned long long *out) {
    if (!strcmp(v, "infinity")) {
        *out = SD_INFINITY;
        return 0;
    }
    char *e;
    unsigned long long n = strtoull(v, &e, 10);
    if (e == v)
        return -1;
    const char *suf = "KMGTPE";
    const char *k = *e ? strchr(suf, *e) : NULL;
    if (*e && !k)
        return -1;
    if (k) {
        for (const char *c = suf; c <= k; c++)
            n *= 1024;
        if (e[1])
            return -1;
    }
    *out = n;
    return 0;
}

/* Settings that switch on a sandbox the manager does not enforce: recorded (with a value
 * that asks for nothing, as "no", they are not). */
static const char *const sd_sandbox_bool[] = {"PrivateDevices", "PrivateNetwork", "PrivateIPC", "PrivatePIDs", "ProtectKernelTunables",
                                              "ProtectKernelModules", "ProtectKernelLogs", "ProtectClock", "ProtectHostname",
                                              "RestrictRealtime", "RestrictSUIDSGID", "LockPersonality", "MemoryDenyWriteExecute",
                                              "RemoveIPC", "PrivateUsers", "ProtectControlGroups", "RestrictNamespaces", NULL};
static const char *const sd_sandbox_any[] = {"RestrictAddressFamilies", "SystemCallFilter", "SystemCallArchitectures", "IPAddressDeny",
                                             "DeviceAllow", "NoExecPaths", "TemporaryFileSystem", "BindPaths", "BindReadOnlyPaths",
                                             "RootDirectory", "RootImage", "RestrictFileSystems", "SocketBindDeny", "SecureBits",
                                             "NetworkNamespacePath", "MemoryMax", "MemoryHigh", "MemoryLimit", "MemorySwapMax",
                                             "TasksMax", "CPUQuota", "IOReadBandwidthMax", "IOWriteBandwidthMax", "WatchdogSec",
                                             "Delegate", "ProtectProc", "ProcSubset", "DevicePolicy", NULL};
/* Settings accepted without a word: they only relax or tune a sandbox that is logged, or
 * have no meaning on Hydra */
static const char *const sd_sandbox_quiet[] = {"SystemCallErrorNumber", "SystemCallLog", "PrivateMounts", "MountAPIVFS", "IPAddressAllow",
                                               "SocketBindAllow", "ExecPaths", "KeyringMode", "CPUAccounting", "MemoryAccounting",
                                               "IOAccounting", "TasksAccounting", "IPAccounting", "CPUWeight", "IOWeight",
                                               "StartupCPUWeight", "StartupIOWeight", "ManagedOOMMemoryPressure", "ManagedOOMSwap",
                                               "OOMPolicy", "SyslogIdentifier", "SyslogFacility", "SyslogLevel", "SyslogLevelPrefix",
                                               "LogLevelMax", "LogRateLimitIntervalSec", "LogRateLimitBurst", "TimeoutAbortSec",
                                               "FinalKillSignal", "RestartKillSignal", "FileDescriptorStoreMax", "FileDescriptorStorePreserve",
                                               "LogExtraFields", "LogNamespace", "IgnoreSIGPIPE", "TTYReset", "TTYVHangup",
                                               "TTYVTDisallocate", "UtmpIdentifier", "UtmpMode", "Sockets", "OOMScoreAdjust_", NULL};

static int sd_in(const char *const *l, const char *k) {
    for (int i = 0; l[i]; i++)
        if (!strcmp(l[i], k))
            return 1;
    return 0;
}

/* Settings of system units (both in [Service] and [Socket] where systemd allows them, and
 * the [Socket] section). 0 used, 1 not one of these, -1 bad value. */
static int sd_set_system(struct unitcfg *c, const char *sec, const char *key, const char *v, char *err, size_t errlen) {
    int b;
    if (strcmp(sec, "Service") && strcmp(sec, "Socket"))
        return 1;
    if (!strcmp(key, "User") || !strcmp(key, "Group")) {
        sd_str(key[0] == 'U' ? &c->user : &c->group, v);
        return 0;
    }
    if (!strcmp(key, "SupplementaryGroups")) {
        if (!*v)
            sv_free(&c->supplementary_groups);
        else
            sd_names(v, &c->supplementary_groups);
        return 0;
    }
    if (!strcmp(key, "DynamicUser") || !strcmp(key, "NoNewPrivileges") || !strcmp(key, "PrivateTmp")) {
        if ((b = sd_bool(v)) < 0) {
            /* (PrivateTmp=disconnected: a private /tmp as well) */
            if (!strcmp(key, "PrivateTmp") && !strcmp(v, "disconnected"))
                b = 1;
            else
                goto bad;
        }
        *(key[0] == 'D' ? &c->dynamic_user : key[0] == 'N' ? &c->no_new_privileges : &c->private_tmp) = b;
        return 0;
    }
    if (!strcmp(key, "UMask")) {
        char *e;
        long m = strtol(v, &e, 8);
        if (*e || m < 0 || m > 0777)
            goto bad;
        c->umask = (int)m;
        return 0;
    }
    if (!strcmp(key, "Nice")) {
        c->nice = atoi(v);
        c->nice_set = *v != 0;
        return 0;
    }
    if (!strcmp(key, "OOMScoreAdjust")) {
        c->oom_score_adjust = atoi(v);
        c->oom_set = *v != 0;
        return 0;
    }
    if (!strncmp(key, "Limit", 5)) {
        for (int i = 0; i < SD_NLIMITS; i++)
            if (!strcmp(key + 5, sd_limit_names[i])) {
                unsigned long long soft, hard;
                const char *colon = strchr(v, ':');
                char a[64];
                snprintf(a, sizeof a, "%.*s", colon ? (int)(colon - v) : (int)strlen(v), v);
                if (sd_limit_value(a, &soft) < 0 || (colon ? sd_limit_value(colon + 1, &hard) : (hard = soft, 0)) < 0)
                    goto bad;
                c->limits[i] = (struct sd_rlimit){1, soft, hard};
                return 0;
            }
        return 1;
    }
    if (!strcmp(key, "CapabilityBoundingSet") || !strcmp(key, "AmbientCapabilities")) {
        unsigned long long m;
        if (sd_caps(v, &m) < 0)
            goto bad;
        if (key[0] == 'C') {
            /* (several lines: their sets are joined; an inverted one takes away) */
            if (*v == '~')
                c->cap_bounding = (c->cap_bounding_set ? c->cap_bounding : SD_CAP_ALL) & m;
            else
                c->cap_bounding = (c->cap_bounding_set && *v ? c->cap_bounding : 0) | m;
            c->cap_bounding_set = 1;
        } else
            c->cap_ambient = *v ? c->cap_ambient | m : 0;
        return 0;
    }
    if (!strcmp(key, "ProtectSystem")) {
        b = sd_bool(v);
        c->protect_system = b == 0 ? SD_PS_NO : b == 1 ? SD_PS_YES : !strcmp(v, "full") ? SD_PS_FULL : !strcmp(v, "strict") ? SD_PS_STRICT : -1;
        if (c->protect_system < 0) {
            c->protect_system = SD_PS_NO;
            goto bad;
        }
        return 0;
    }
    if (!strcmp(key, "ProtectHome")) {
        b = sd_bool(v);
        c->protect_home = b == 0 ? SD_PH_NO : b == 1 ? SD_PH_YES : !strcmp(v, "read-only") ? SD_PH_READ_ONLY : !strcmp(v, "tmpfs") ? SD_PH_TMPFS : -1;
        if (c->protect_home < 0) {
            c->protect_home = SD_PH_NO;
            goto bad;
        }
        return 0;
    }
    struct {
        const char *k;
        struct strv *l;
    } paths[] = {{"ReadOnlyPaths", &c->read_only_paths}, {"ReadOnlyDirectories", &c->read_only_paths},
                 {"ReadWritePaths", &c->read_write_paths}, {"ReadWriteDirectories", &c->read_write_paths},
                 {"InaccessiblePaths", &c->inaccessible_paths}, {"InaccessibleDirectories", &c->inaccessible_paths},
                 {"PassEnvironment", &c->pass_environment}, {"UnsetEnvironment", &c->unset_environment}};
    for (size_t i = 0; i < sizeof paths / sizeof *paths; i++)
        if (!strcmp(key, paths[i].k)) {
            sd_names(v, paths[i].l);
            return 0;
        }
    for (int i = 0; i < SD_NDIRS; i++) {
        size_t n = strlen(sd_dir_keys[i]);
        if (strncmp(key, sd_dir_keys[i], n) || strncmp(key + n, "Directory", 9))
            continue;
        if (!key[n + 9]) {
            sd_names(v, &c->dirs[i]);
            return 0;
        }
        if (!strcmp(key + n + 9, "Mode")) {
            char *e;
            long m = strtol(v, &e, 8);
            if (*e || m < 0 || m > 07777)
                goto bad;
            c->dir_mode[i] = (int)m;
            return 0;
        }
        if (i == 0 && !strcmp(key + n + 9, "Preserve")) {
            b = sd_bool(v);
            c->runtime_preserve = b >= 0 ? b : !strcmp(v, "restart") ? 2 : 0;
            return 0;
        }
    }
    if (!strcmp(key, "Slice")) {
        sd_str(&c->slice, v);
        return 0;
    }
    if (!strcmp(key, "StandardOutput") || !strcmp(key, "StandardError")) {
        sd_str(key[8] == 'O' ? &c->std_output : &c->std_error, v);
        return 0;
    }
    if (sd_in(sd_sandbox_bool, key)) {
        b = sd_bool(v);
        /* (values other than yes/no: ProtectControlGroups=private, PrivateUsers=self,
         * RestrictNamespaces=net ...: on) */
        if (b != 0 && *v)
            sv_add_unique(&c->unenforced, key);
        else
            for (int i = 0; i < c->unenforced.n; i++)
                if (!strcmp(c->unenforced.v[i], key)) {
                    free(c->unenforced.v[i]);
                    c->unenforced.v[i] = c->unenforced.v[--c->unenforced.n];
                    break;
                }
        return 0;
    }
    if (sd_in(sd_sandbox_any, key)) {
        int off = !*v || ((!strcmp(key, "ProtectProc") && !strcmp(v, "default")) || (!strcmp(key, "ProcSubset") && !strcmp(v, "all")) ||
                          (!strcmp(key, "DevicePolicy") && !strcmp(v, "auto")) || (!strcmp(key, "Delegate") && sd_bool(v) == 0) ||
                          ((!strcmp(key, "MemoryMax") || !strcmp(key, "MemoryHigh") || !strcmp(key, "TasksMax") ||
                            !strcmp(key, "MemoryLimit") || !strcmp(key, "MemorySwapMax")) && !strcmp(v, "infinity")) ||
                          (!strcmp(key, "WatchdogSec") && (!strcmp(v, "0") || !strcmp(v, "infinity"))));
        if (!off)
            sv_add_unique(&c->unenforced, key);
        return 0;
    }
    if (sd_in(sd_sandbox_quiet, key))
        return 0;
    if (strcmp(sec, "Socket"))
        return 1;
    /* [Socket] */
    c->has_socket = 1;
    static const char *const kinds[][2] = {{"ListenStream", "Stream"}, {"ListenDatagram", "Datagram"},
                                           {"ListenSequentialPacket", "SequentialPacket"}};
    for (int i = 0; i < 3; i++)
        if (!strcmp(key, kinds[i][0])) {
            if (!*v)
                sv_free(&c->listen);
            else {
                char kv[4200];
                snprintf(kv, sizeof kv, "%s %s", kinds[i][1], v);
                sv_add(&c->listen, kv);
            }
            return 0;
        }
    if (!strcmp(key, "SocketMode") || !strcmp(key, "DirectoryMode")) {
        char *e;
        long m = strtol(v, &e, 8);
        if (*e || m < 0 || m > 07777)
            goto bad;
        *(key[0] == 'S' ? &c->socket_mode : &c->directory_mode) = (int)m;
        return 0;
    }
    if (!strcmp(key, "SocketUser") || !strcmp(key, "SocketGroup")) {
        sd_str(key[6] == 'U' ? &c->socket_user : &c->socket_group, v);
        return 0;
    }
    if (!strcmp(key, "Service") || !strcmp(key, "FileDescriptorName")) {
        sd_str(key[0] == 'S' ? &c->service : &c->fd_name, v);
        return 0;
    }
    if (!strcmp(key, "RemoveOnStop") || !strcmp(key, "Accept") || !strcmp(key, "PassCredentials") || !strcmp(key, "ReusePort")) {
        if ((b = sd_bool(v)) < 0)
            goto bad;
        *(key[0] == 'R' && key[1] == 'e' && key[2] == 'm' ? &c->remove_on_stop : key[0] == 'A' ? &c->accept
                                                          : key[0] == 'P' ? &c->pass_credentials : &c->reuse_port) = b;
        return 0;
    }
    if (!strcmp(key, "Backlog")) {
        c->backlog = atoi(v) > 0 ? atoi(v) : 4096;
        return 0;
    }
    if (!strcmp(key, "SocketProtocol") || !strcmp(key, "BindIPv6Only") || !strcmp(key, "FreeBind") || !strcmp(key, "Symlinks") ||
        !strcmp(key, "PassSecurity") || !strcmp(key, "KeepAlive") || !strcmp(key, "NoDelay") || !strcmp(key, "Transparent") ||
        !strcmp(key, "TriggerLimitIntervalSec") || !strcmp(key, "TriggerLimitBurst") || !strcmp(key, "MaxConnections") ||
        !strcmp(key, "PassPacketInfo") || !strcmp(key, "ReceiveBuffer") || !strcmp(key, "SendBuffer"))
        return 0; /* (defaults are fine; the rest is not needed by the packages tried) */
    return 1;
bad:
    snprintf(err, errlen, "[%s] %s=%s: bad value", sec, key, v);
    return -1;
}

/* Applies one setting `key`=`value` of section `sec` (specifiers replaced). 0 if it was
 * used, 1 if it was ignored (recorded in c->ignored), -1 if the value is bad (`err`). */
static int sd_set(struct unitcfg *c, const char *sec, const char *key, const char *v, char *err, size_t errlen) {
    int b;
    unsigned long long us;
    int sr = sd_set_system(c, sec, key, v, err, errlen);
    if (sr != 1)
        return sr;
    /* (w25-s: the start limit in [Service], its old place, which systemd still reads:
     * docker.service has it there; without it a crashing daemon restarted forever) */
    if (!strcmp(sec, "Service") &&
        (!strcmp(key, "StartLimitIntervalSec") || !strcmp(key, "StartLimitInterval") || !strcmp(key, "StartLimitBurst")))
        sec = "Unit";
    if (!strcmp(sec, "Unit")) {
        struct {
            const char *k;
            struct strv *l;
        } deps[] = {{"Wants", &c->wants}, {"Requires", &c->requires}, {"Requisite", &c->requisite}, {"BindsTo", &c->bindsto},
                    {"PartOf", &c->partof}, {"After", &c->after}, {"Before", &c->before}, {"Conflicts", &c->conflicts},
                    {"Upholds", &c->wants}};
        for (size_t i = 0; i < sizeof deps / sizeof *deps; i++)
            if (!strcmp(key, deps[i].k)) {
                sd_names(v, deps[i].l);
                return 0;
            }
        if (!strcmp(key, "Description")) {
            sd_str(&c->description, v);
            return 0;
        }
        if (!strcmp(key, "Documentation")) {
            sd_names(v, &c->documentation);
            return 0;
        }
        if (!strncmp(key, "Condition", 9) || !strncmp(key, "Assert", 6)) {
            char kv[4200];
            if (!*v) {
                sv_free(&c->conditions);
                return 0;
            }
            snprintf(kv, sizeof kv, "%s=%s", key, v);
            sv_add(&c->conditions, kv);
            return 0;
        }
        if (!strcmp(key, "RefuseManualStart") || !strcmp(key, "RefuseManualStop") || !strcmp(key, "StopWhenUnneeded")) {
            if ((b = sd_bool(v)) < 0)
                goto bad;
            if (!strcmp(key, "RefuseManualStart"))
                c->refuse_manual_start = b;
            else if (!strcmp(key, "RefuseManualStop"))
                c->refuse_manual_stop = b;
            else
                c->stop_when_unneeded = b;
            return 0;
        }
        if (!strcmp(key, "StartLimitIntervalSec") || !strcmp(key, "StartLimitInterval")) {
            if (sd_timespan(v, 1000000, &us) < 0)
                goto bad;
            c->start_limit_interval_us = us;
            return 0;
        }
        if (!strcmp(key, "StartLimitBurst")) {
            c->start_limit_burst = atoi(v);
            return 0;
        }
        if (!strcmp(key, "DefaultDependencies") || !strcmp(key, "SourcePath") || !strcmp(key, "AllowIsolate") ||
            !strcmp(key, "IgnoreOnIsolate") || !strcmp(key, "CollectMode"))
            return 0; /* (no meaning here) */
    } else if (!strcmp(sec, "Install")) {
        struct {
            const char *k;
            struct strv *l;
        } inst[] = {{"WantedBy", &c->wantedby}, {"RequiredBy", &c->requiredby}, {"Also", &c->also}, {"Alias", &c->alias},
                    {"UpheldBy", &c->wantedby}};
        c->has_install = 1;
        for (size_t i = 0; i < sizeof inst / sizeof *inst; i++)
            if (!strcmp(key, inst[i].k)) {
                sd_names(v, inst[i].l);
                return 0;
            }
        if (!strcmp(key, "DefaultInstance"))
            return 0;
    } else if (!strcmp(sec, "Service")) {
        struct {
            const char *k;
            struct strv *l;
        } cmds[] = {{"ExecStart", &c->exec_start}, {"ExecStartPre", &c->exec_start_pre}, {"ExecStartPost", &c->exec_start_post},
                    {"ExecStop", &c->exec_stop}, {"ExecStopPost", &c->exec_stop_post}, {"ExecReload", &c->exec_reload}};
        for (size_t i = 0; i < sizeof cmds / sizeof *cmds; i++)
            if (!strcmp(key, cmds[i].k)) {
                sd_list(v, cmds[i].l);
                return 0;
            }
        if (!strcmp(key, "Type")) {
            int t = sd_pick(v, sd_type_names, 7);
            if (t < 0 && !strcmp(v, "notify-reload"))
                t = SD_NOTIFY;
            if (t < 0)
                goto bad;
            c->type = t;
            return 0;
        }
        if (!strcmp(key, "Restart")) {
            int r = sd_pick(v, sd_restart_names, 7);
            if (r < 0)
                goto bad;
            c->restart = r;
            return 0;
        }
        if (!strcmp(key, "RestartSec")) {
            if (sd_timespan(v, 1000000, &us) < 0)
                goto bad;
            c->restart_us = us;
            return 0;
        }
        if (!strcmp(key, "TimeoutSec") || !strcmp(key, "TimeoutStartSec") || !strcmp(key, "TimeoutStopSec")) {
            if (sd_timespan(v, 1000000, &us) < 0)
                goto bad;
            if (us == 0)
                us = SD_INFINITY; /* (0 turns the timeout off) */
            if (strcmp(key, "TimeoutStopSec")) {
                c->timeout_start_us = us;
                c->timeout_start_set = 1;
            }
            if (strcmp(key, "TimeoutStartSec"))
                c->timeout_stop_us = us;
            return 0;
        }
        if (!strcmp(key, "RemainAfterExit") || !strcmp(key, "GuessMainPID")) {
            if ((b = sd_bool(v)) < 0)
                goto bad;
            *(key[0] == 'R' ? &c->remain_after_exit : &c->guess_main_pid) = b;
            return 0;
        }
        if (!strcmp(key, "Environment")) {
            if (!*v)
                sv_free(&c->environment);
            else
                sd_env_words(v, &c->environment);
            return 0;
        }
        if (!strcmp(key, "EnvironmentFile")) {
            sd_list(v, &c->environment_files);
            return 0;
        }
        if (!strcmp(key, "WorkingDirectory")) {
            sd_str(&c->working_directory, v);
            return 0;
        }
        if (!strcmp(key, "PIDFile")) {
            sd_str(&c->pid_file, v);
            return 0;
        }
        if (!strcmp(key, "BusName")) {
            sd_str(&c->bus_name, v);
            return 0;
        }
        if (!strcmp(key, "KillMode")) {
            int k = sd_pick(v, sd_kill_names, 4);
            if (k < 0)
                goto bad;
            c->kill_mode = k;
            return 0;
        }
        if (!strcmp(key, "KillSignal")) {
            int s = sd_signal(v);
            if (!s)
                goto bad;
            c->kill_signal = s;
            return 0;
        }
        if (!strcmp(key, "SuccessExitStatus")) {
            sd_list(v, &c->success_exit_status);
            return 0;
        }
        if (!strcmp(key, "RestartPreventExitStatus")) {
            sd_list(v, &c->restart_prevent_exit_status);
            return 0;
        }
        if (!strcmp(key, "RestartForceExitStatus")) {
            sd_list(v, &c->restart_force_exit_status);
            return 0;
        }
        if (!strcmp(key, "StandardInput") || !strcmp(key, "StandardOutput") || !strcmp(key, "StandardError") ||
            !strcmp(key, "SyslogIdentifier") || !strcmp(key, "Slice") || !strcmp(key, "NotifyAccess"))
            return 0; /* (output goes to the unit's log; one slice) */
    }
    sv_add_unique(&c->ignored, key);
    return 1;
bad:
    snprintf(err, errlen, "[%s] %s=%s: bad value", sec, key, v);
    return -1;
}

/* Parses unit-file text `text` (a fragment, or a drop-in on top of it) into `c`, with
 * specifiers from `sp`. Lines: [Section], Key=Value, comments (# ;), a trailing backslash
 * joins the next line. Unknown sections are skipped. 0, or the number of bad lines (the
 * first described in `err`); bad lines are skipped as systemd does. */
static int sd_parse_text(struct unitcfg *c, const char *text, const struct sd_spec *sp, char *err, size_t errlen) {
    char sec[64] = "";
    int bad = 0;
    const char *p = text;
    if (err && errlen)
        err[0] = 0;
    while (*p) {
        char line[16384];
        size_t o = 0;
        for (;;) {
            while (*p && *p != '\n') {
                if (o + 1 < sizeof line)
                    line[o++] = *p;
                p++;
            }
            if (*p == '\n')
                p++;
            /* (continued: a backslash at the end; comment lines inside are dropped) */
            if (o > 0 && line[o - 1] == '\\') {
                line[o - 1] = ' ';
                while (*p == '#' || *p == ';')
                    while (*p && *p++ != '\n')
                        ;
                if (*p)
                    continue;
            }
            break;
        }
        line[o] = 0;
        char *l = line;
        while (isspace((unsigned char)*l))
            l++;
        size_t ll = strlen(l);
        while (ll > 0 && isspace((unsigned char)l[ll - 1]))
            l[--ll] = 0;
        if (!*l || *l == '#' || *l == ';')
            continue;
        if (!sd_utf8_valid(l)) {
            /* (the line is not quoted: it could not go into a D-Bus reply either) */
            if (!bad++ && err)
                snprintf(err, errlen, "a line is not UTF-8 clean, ignored");
            continue;
        }
        if (*l == '[') {
            char *e = strchr(l, ']');
            snprintf(sec, sizeof sec, "%.*s", e ? (int)(e - l - 1) : 0, l + 1);
            continue;
        }
        char *eq = strchr(l, '=');
        if (!eq || !*sec)
            continue;
        char *ke = eq;
        while (ke > l && isspace((unsigned char)ke[-1]))
            ke--;
        *ke = 0;
        char *v = eq + 1;
        while (isspace((unsigned char)*v))
            v++;
        if (strcmp(sec, "Unit") && strcmp(sec, "Service") && strcmp(sec, "Install") && strcmp(sec, "Socket"))
            continue; /* ([Timer], [Path], [X-...]: not run here) */
        char val[16384];
        char e2[256];
        /* (Exec lines keep their own escapes; specifiers apply everywhere) */
        if (sd_specifiers(v, sp, val, sizeof val) < 0) {
            if (!bad++ && err)
                snprintf(err, errlen, "[%s] %s=%s: unknown specifier", sec, l, v);
            continue;
        }
        if (!sd_utf8_valid(val)) {
            if (!bad++ && err)
                snprintf(err, errlen, "[%s] %s=: not UTF-8 clean after its specifiers, ignored", sec, l);
            continue;
        }
        if (sd_set(c, sec, l, val, e2, sizeof e2) < 0 && !bad++ && err)
            snprintf(err, errlen, "%s", e2);
    }
    return bad;
}

/* ---------- ordering ---------- */

/* Whether unit `a` (named `an`) is ordered after unit `b` (named `bn`): a's After= names b,
 * or b's Before= names a. */
static int sd_after(const struct unitcfg *a, const char *an, const struct unitcfg *b, const char *bn) {
    return (a && sv_has(&a->after, bn)) || (b && sv_has(&b->before, an));
}

/* Orders `n` units (names `names`, settings `cfgs`, which may be NULL for a unit with
 * none) for starting: each comes after the ones it is ordered after (sd_after); among those
 * free to go, the earlier index first. A cycle is broken at its lowest-index unit (systemd
 * drops a job there instead). Writes the indexes into `order`; returns the number of
 * cycles broken. */
__attribute__((unused)) static int sd_order(int n, const char *const *names, struct unitcfg *const *cfgs, int *order) {
    char *done = calloc(n ? n : 1, 1);
    int cycles = 0;
    for (int k = 0; k < n; k++) {
        int pick = -1;
        for (int i = 0; i < n && pick < 0; i++) {
            if (done[i])
                continue;
            int ready = 1;
            for (int j = 0; j < n && ready; j++)
                if (j != i && !done[j] && sd_after(cfgs[i], names[i], cfgs[j], names[j]))
                    ready = 0;
            if (ready)
                pick = i;
        }
        if (pick < 0) {
            for (int i = 0; i < n && pick < 0; i++)
                if (!done[i])
                    pick = i;
            cycles++;
        }
        done[pick] = 1;
        order[k] = pick;
    }
    free(done);
    return cycles;
}

/* ---------- units the login does not start ---------- */

/* Units started by the session already (Hydra's XDG autostart entries, D-Bus activation),
 * or needing what Hydra lacks: pulled in by a target at login they are left alone (an
 * explicit `systemctl --user start` still starts them). Shell patterns. */
static const char *const sd_login_skip[] = {
    "*.socket", "*.timer", "*.path", "*.mount", "*.automount", "*.swap", "*.device", "*.slice", "*.scope",
    "dbus.service", "dbus-broker.service",
    "pipewire.service", "pipewire-pulse.service", "pipewire-session-manager.service", "wireplumber.service", "filter-chain.service",
    "xdg-desktop-portal*.service", "xdg-document-portal.service", "xdg-permission-store.service",
    "plasma-*", "kde-*", "kwin*", "kded*", "ksmserver*", "kactivitymanagerd*", "baloo*",
    "at-spi-dbus-bus.service", "gnome-keyring*", "gpg-agent*", "dirmngr*", "ssh-agent*", "keyboxd*", "gcr-ssh-agent*",
    "systemd-*", "snap.*", "snapd.*", "obex.service", "dconf.service", "xdg-user-dirs*", "session-migration.service", "user-session-migration.service",
    "speech-dispatcher*", "tracker-*", "evolution-*", "gvfs-*", "ubuntu-report*", "update-notifier*",
    NULL};

#include <fnmatch.h>
/* Whether the login leaves unit `name` alone (`extra`: more patterns, may be NULL). */
static int sd_login_skipped(const char *name, const struct strv *extra) {
    for (int i = 0; sd_login_skip[i]; i++)
        if (!fnmatch(sd_login_skip[i], name, 0))
            return 1;
    for (int i = 0; extra && i < extra->n; i++)
        if (!fnmatch(extra->v[i], name, 0))
            return 1;
    return 0;
}

#endif
