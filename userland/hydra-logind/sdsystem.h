/*
 * sdsystem.h: the system mode of hydra-systemd-user (`--system`, wave 25, group 25-S;
 * docs/systemd-system-units.md). Included once by hydra-systemd-user.c after its unit table
 * and job engine: which units Hydra provides or does not run, the boot's baseline, the
 * process credentials and sandbox set up in the child before execve, unit directories,
 * socket units and their activation, the install calls (EnableUnitFiles and friends, done by
 * systemctl in offline mode) and polkit for callers that are not root.
 */

/* ---------- classes: provided by Hydra, not run on Hydra ---------- */





/* Units whose work Hydra does itself (shell patterns, and who does it) */
static const char *const sys_provided[][2] = {
    {"dbus.service", "the system bus (hydra-session)"},
    {"dbus.socket", "the system bus (hydra-session)"},
    {"dbus-broker.service", "the system bus (hydra-session)"},
    {"systemd-logind.service", "hydra-logind"},
    {"display-manager.service", "SDDM (hydra-session)"},
    {"sddm.service", "SDDM (hydra-session)"},
    {"polkit.service", "polkit (started on demand by the system bus)"},
    {"NetworkManager.service", "hydra-nm"},
    {"NetworkManager-wait-online.service", "hydra-nm"},
    {"NetworkManager-dispatcher.service", "hydra-nm"},
    {"wpa_supplicant.service", "hydra-nm (Wi-Fi)"},
    {"bluetooth.service", "bluetoothd under hydra-session's supervisor"},
    {"systemd-udevd.service", "hydra-udev"},
    {"systemd-udevd-*.socket", "hydra-udev"},
    {"systemd-journald.service", "Hydra's log reader (hydra-session)"},
    {"systemd-journald*.socket", "Hydra's log reader (hydra-session)"},
    {"ssh.service", "hydra-remote-start"},
    {"ssh.socket", "hydra-remote-start"},
    {"sshd.service", "hydra-remote-start"},
    {"getty@*.service", "Hydra's console"},
    {"serial-getty@*.service", "Hydra's console"},
    {"user@*.service", "hydra-logind and the user's own manager"},
    {"user-runtime-dir@*.service", "hydra-logind"},
    {"systemd-user-sessions.service", "hydra-logind"},
    {"polkit-agent-helper.socket", "hydra-socket-activate"},
    {"polkit-agent-helper@*.service", "hydra-socket-activate"},
    {NULL, NULL}};

/* Units that do not run on Hydra (shell patterns; systemd-timesyncd.service does) */
static const char *const sys_notrun[] = {
    "systemd-*", "plymouth*", "apparmor.service", "snapd*", "snap.*", "snap-*", "ufw.service", "lvm2-*", "dm-event.*", "mdmonitor*",
    "mdcheck*", "multipathd*", "blk-availability.service", "grub-*", "grub2-*", "nvmf-*", "nvmefc-*", "console-setup.service",
    "keyboard-setup.service", "setvtrgb.service", "cryptdisks*", "e2scrub*", "rsyslog.service", "syslog.socket", "emergency.service",
    "rescue.service", "kmod-static-nodes.service", "ifupdown*", "networking.service", "netplan-*", "cloud-*", "open-iscsi.service",
    "iscsid*", "finalrd.service", "casper*", "ModemManager.service", "*.mount", "*.automount", "*.swap", "*.device", "*.path",
    "*.timer", NULL};

static struct strv sys_skip, sys_run, baseline;
static int sandbox_strict;
/* Manager=on: runs with nothing to start too (systemctl always answers); auto (the default)
 * leaves at once when every enabled unit is one the boot leaves alone; off: hydra-session
 * does not start it */
static int manager_on;
static struct strv sandbox_allow;
#define BASELINE_FILE "/var/lib/hydra-systemd/baseline"
#define MARKER_FILE "/run/hydra-systemd/manager"

static int match_any(const struct strv *l, const char *name) {
    for (int i = 0; i < l->n; i++)
        if (!fnmatch(l->v[i], name, 0))
            return 1;
    return 0;
}

/* The class of unit `name` (`by`: who provides it, or why it does not run). */
static int sys_class(const char *name, const char **by) {
    *by = "";
    if (match_any(&sys_run, name))
        return HC_NORMAL;
    if (match_any(&sys_skip, name)) {
        *by = "listed in /etc/hydra/systemd-system.skip";
        return HC_NOTRUN;
    }
    for (int i = 0; sys_provided[i][0]; i++)
        if (!fnmatch(sys_provided[i][0], name, 0)) {
            *by = sys_provided[i][1];
            return HC_PROVIDED;
        }
    if (!strcmp(name, "systemd-timesyncd.service"))
        return HC_NORMAL;
    for (int i = 0; sys_notrun[i]; i++)
        if (!fnmatch(sys_notrun[i], name, 0)) {
            *by = "this kind of unit does not run on Hydra";
            return HC_NOTRUN;
        }
    return HC_NORMAL;
}

/* Patterns from a file (one a line, # comments) into `l`. */
static void read_patterns(const char *path, struct strv *l) {
    char *t = read_file(path, 65536);
    if (!t)
        return;
    for (char *s = strtok(t, "\n"); s; s = strtok(NULL, "\n")) {
        while (isspace((unsigned char)*s))
            s++;
        size_t n = strlen(s);
        while (n && isspace((unsigned char)s[n - 1]))
            s[--n] = 0;
        if (*s && *s != '#')
            sv_add(l, s);
    }
    free(t);
}

/* /etc/hydra/systemd-system.conf: Sandboxing=strict|log, SandboxingAllow=NAMES */
static void read_system_conf(void) {
    char *t = read_file("/etc/hydra/systemd-system.conf", 65536);
    if (!t)
        return;
    for (char *s = strtok(t, "\n"); s; s = strtok(NULL, "\n")) {
        /* (spaces around a line taken off, as hydra-session's and install-services.sh's
         * reading of Manager=off: the whole line then, no prefixes) */
        while (isspace((unsigned char)*s))
            s++;
        for (size_t l = strlen(s); l && isspace((unsigned char)s[l - 1]);)
            s[--l] = 0;
        if (!strncmp(s, "Sandboxing=", 11))
            sandbox_strict = !strcmp(s + 11, "strict");
        else if (!strncmp(s, "SandboxingAllow=", 16))
            sd_names(s + 16, &sandbox_allow);
        else if (!strncmp(s, "Manager=", 8))
            manager_on = !strcmp(s + 8, "on");
    }
    free(t);
}

/* The enabled units (every name in /etc/systemd/system's *.wants and *.requires). */
static void enabled_names(struct strv *out) {
    DIR *d = opendir("/etc/systemd/system");
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d))) {
        size_t n = strlen(e->d_name);
        if ((n > 6 && !strcmp(e->d_name + n - 6, ".wants")) || (n > 9 && !strcmp(e->d_name + n - 9, ".requires"))) {
            char p[600];
            snprintf(p, sizeof p, "/etc/systemd/system/%s", e->d_name);
            dir_names(p, out);
        }
    }
    closedir(d);
}

static void save_baseline(void) {
    mkdir("/var/lib/hydra-systemd", 0755);
    FILE *o = fopen(BASELINE_FILE ".new", "we");
    if (!o)
        return;
    fprintf(o, "# Units enabled before Hydra's system manager first ran: not started at boot (docs/systemd-system-units.md)\n");
    for (int i = 0; i < baseline.n; i++)
        fprintf(o, "%s\n", baseline.v[i]);
    if (fclose(o) == 0)
        rename(BASELINE_FILE ".new", BASELINE_FILE);
}

/* The baseline: read, or made at the manager's first run. */
static void load_baseline(void) {
    if (access(BASELINE_FILE, F_OK) == 0) {
        read_patterns(BASELINE_FILE, &baseline);
        return;
    }
    enabled_names(&baseline);
    save_baseline();
    logmsg("first run: %d units enabled before the manager came are left alone at boot (%s)", baseline.n, BASELINE_FILE);
}

static void baseline_drop(const char *name) {
    for (int i = 0; i < baseline.n; i++)
        if (!strcmp(baseline.v[i], name)) {
            free(baseline.v[i]);
            baseline.v[i] = baseline.v[--baseline.n];
            save_baseline();
            logmsg("%s enabled again: it starts at boot from now on", name);
            return;
        }
}

/* Sets unit `u`'s class (at its first load). A unit Hydra provides shows as running. */
static void classify(struct unit *u) {
    const char *by;
    u->hclass = sys_class(u->name, &by);
    snprintf(u->provided_by, sizeof u->provided_by, "%s", by);
    if (u->hclass == HC_PROVIDED && u->state == S_INACTIVE) {
        u->phase = P_NONE;
        snprintf(u->status_text, sizeof u->status_text, "provided by Hydra: %s", by);
        set_state(u, S_ACTIVE);
    }
}

/* Whether the boot leaves unit `name` alone. */
static int sys_boot_skipped(const char *name) {
    const char *by;
    int c = sys_class(name, &by);
    if (c == HC_NOTRUN)
        return 1;
    if (c == HC_NORMAL && sv_has(&baseline, name) && !match_any(&sys_run, name))
        return 1;
    return 0;
}

/* Whether the boot has anything to start: an enabled unit (not a target) that is not in the
 * baseline, not provided by Hydra and not one Hydra does not run. Without, the manager is
 * not needed (Manager=auto): nothing new runs unless a package is installed and enabled. */
static int sys_has_work(void) {
    if (manager_on)
        return 1;
    struct strv all = {0};
    enabled_names(&all);
    int w = 0;
    for (int i = 0; i < all.n && !w; i++) {
        const char *n = all.v[i], *by;
        size_t l = strlen(n);
        if (l > 7 && !strcmp(n + l - 7, ".target"))
            continue;
        if (!sys_boot_skipped(n) && sys_class(n, &by) == HC_NORMAL) {
            logmsg("%s is enabled: running", n);
            w = 1;
        }
    }
    sv_free(&all);
    return w;
}

/* Process `pid`'s program (argv[0], or argv[1] when argv[0] is an interpreter running a
 * script) into `prog`, its effective uid into `*euid` and its parent into `*ppid`: 0 or -1. */
static int proc_prog(unsigned pid, char *prog, size_t len, unsigned *euid, unsigned *ppid) {
    char p[64];
    snprintf(p, sizeof p, "/proc/%u/cmdline", pid);
    FILE *f = fopen(p, "re");
    if (!f)
        return -1;
    char c[2048];
    size_t n = fread(c, 1, sizeof c - 1, f);
    fclose(f);
    c[n] = 0;
    /* (an interpreter's options skipped: dpkg's "/bin/sh -e /var/lib/dpkg/info/x.postinst") */
    const char *a0 = c, *a1 = "";
    for (size_t o = strlen(c) + 1; o < n; o += strlen(c + o) + 1)
        if (c[o] != '-') {
            a1 = c + o;
            break;
        }
    const char *b0 = strrchr(a0, '/') ? strrchr(a0, '/') + 1 : a0;
    static const char *const interp[] = {"sh", "bash", "dash", "perl", "python3", NULL};
    snprintf(prog, len, "%s", sd_in(interp, b0) && *a1 ? a1 : a0);
    snprintf(p, sizeof p, "/proc/%u/status", pid);
    char *st = read_file(p, 8192), *u = st ? strstr(st, "\nUid:") : NULL;
    if (!u || sscanf(u + 5, "%*u %u", euid) != 1) {
        free(st);
        return -1;
    }
    free(st);
    snprintf(p, sizeof p, "/proc/%u/stat", pid);
    st = read_file(p, 4096);
    char *r = st ? strrchr(st, ')') : NULL;
    if (!r || sscanf(r + 1, " %*c %u", ppid) != 1)
        *ppid = 0;
    free(st);
    return 0;
}

static const char *base_of(const char *p) {
    const char *b = strrchr(p, '/');
    return b ? b + 1 : p;
}

/* Whether process `pid` or one of its parents is a package script run by root
 * (deb-systemd-invoke, deb-systemd-helper, invoke-rc.d, a maintainer script of
 * /var/lib/dpkg/info) with dpkg or apt above it: an upgrade restarts the enabled units it
 * touches, and a unit of the baseline is not started that way either. (review 1: the
 * program's name, not text anywhere on a command line; root's processes only) */
static int from_package_script(unsigned pid) {
    static const char *const scripts[] = {"deb-systemd-invoke", "deb-systemd-helper", "invoke-rc.d", NULL};
    static const char *const managers[] = {"dpkg", "apt", "apt-get", "aptitude", "unattended-upgrade", "packagekitd", NULL};
    int script = 0;
    for (int depth = 0; pid > 1 && depth < 24; depth++) {
        char prog[1024];
        unsigned euid = 1, pp = 0;
        if (proc_prog(pid, prog, sizeof prog, &euid, &pp) < 0 || euid != 0)
            return 0;
        if (!script)
            script = sd_in(scripts, base_of(prog)) || !strncmp(prog, "/var/lib/dpkg/info/", 19);
        else if (sd_in(managers, base_of(prog)))
            return 1;
        pid = pp;
    }
    return 0;
}

/* ---------- conditions system units use ---------- */

/* ConditionVirtualization= and others the user manager took as true: 1, 0, or -1 (taken
 * as true). Hydra is no container. */
static int sys_condition(const char *k, const char *v) {
    if (!strcmp(k, "Virtualization")) {
        if (!strcmp(v, "container") || !strcmp(v, "wsl") || !strcmp(v, "docker") || !strcmp(v, "lxc") || !strcmp(v, "podman") ||
            !strcmp(v, "openvz") || !strcmp(v, "systemd-nspawn") || !strcmp(v, "private-users"))
            return 0;
        int b = sd_bool(v);
        return b < 0 ? -1 : b == 0 ? -1 : -1; /* (a VM or not: unknown) */
    }
    if (!strcmp(k, "FirstBoot") || !strcmp(k, "NeedsUpdate"))
        return sd_bool(v) == 0 ? 1 : 0;
    if (!strcmp(k, "Security"))
        return 0; /* (no SELinux, AppArmor, TPM2 ...) */
    if (!strcmp(k, "ACPower"))
        return 1;
    if (!strcmp(k, "PathIsReadWrite"))
        return access(v, W_OK) == 0;
    if (!strcmp(k, "Architecture"))
        return !strcmp(v, "x86-64") || !strcmp(v, "native");
    if (!strcmp(k, "PathExistsGlob")) {
        /* (a glob: any match) */
        char cmd[600];
        snprintf(cmd, sizeof cmd, "%s", v);
        char *star = strpbrk(cmd, "*?[");
        if (!star)
            return access(v, F_OK) == 0;
        char *slash = strrchr(cmd, '/');
        if (!slash || slash > star)
            return -1;
        *slash = 0;
        DIR *d = opendir(*cmd ? cmd : "/");
        int r = 0;
        struct dirent *e;
        while (d && (e = readdir(d)))
            if (!fnmatch(slash + 1, e->d_name, 0))
                r = 1;
        if (d)
            closedir(d);
        return r;
    }
    return -1;
}

/* ---------- credentials, limits and the sandbox (in the child) ---------- */

/* (User=/Group= are looked up with getpwnam/getgrnam in the manager: through NSS, which in
 * Hydra's Ubuntu root is "files" only, so a lookup does not block; a network source added to
 * nsswitch.conf (LDAP, SSSD) could stall the manager during the lookup (review 1: noted in
 * docs/systemd-system-units.md, not forked)) */
#define SD_MAXGROUPS 1024
struct sys_exec {
    int no_private_tmp; /* (review 2: a stop command's private /tmp did not pass the checks) */
    int set_ids;
    uid_t uid;
    gid_t gid;
    gid_t groups[SD_MAXGROUPS];
    int ngroups;
    char user[64], home[300], shell[200];
    const char *out_path, *err_path; /* StandardOutput=file:... (NULL: the unit log) */
    int out_flags, err_flags;
    int out_null, err_null;
};

/* Looks up User=/Group=/SupplementaryGroups= of unit `u` (DynamicUser=: User= if it
 * exists, else nobody). 0, or -1 with the reason in the unit log. */
static int sys_ids(struct unit *u, struct sys_exec *x) {
    memset(x, 0, sizeof *x);
    const char *user = u->cfg.user, *group = u->cfg.group;
    if (u->cfg.dynamic_user && (!user || !getpwnam(user))) {
        ulog(u, "DynamicUser=yes: Hydra has no dynamic users; the service runs as nobody (logged, not silent)");
        user = "nobody";
        if (!group)
            group = "nogroup";
    }
    snprintf(x->home, sizeof x->home, "/root");
    snprintf(x->user, sizeof x->user, "root");
    snprintf(x->shell, sizeof x->shell, "/bin/sh");
    if (!user && !group && !u->cfg.supplementary_groups.n)
        return 0;
    x->set_ids = 1;
    if (user) {
        struct passwd *pw = getpwnam(user);
        if (!pw && isdigit((unsigned char)user[0]))
            pw = getpwuid((uid_t)atoi(user));
        if (!pw) {
            ulog(u, "Failed to determine user credentials: User=%s does not exist", user);
            return -1;
        }
        x->uid = pw->pw_uid;
        x->gid = pw->pw_gid;
        snprintf(x->user, sizeof x->user, "%s", pw->pw_name);
        snprintf(x->home, sizeof x->home, "%s", pw->pw_dir);
        snprintf(x->shell, sizeof x->shell, "%s", pw->pw_shell);
        /* (review 1: more groups than fit: asked again with room for all, the first
         * SD_MAXGROUPS kept, logged; not none at all) */
        int n = SD_MAXGROUPS;
        if (getgrouplist(pw->pw_name, pw->pw_gid, x->groups, &n) < 0) {
            gid_t *all = n > 0 ? calloc((size_t)n, sizeof *all) : NULL;
            int m = n;
            if (all && getgrouplist(pw->pw_name, pw->pw_gid, all, &m) >= 0) {
                ulog(u, "User=%s is in %d groups: the first %d kept", pw->pw_name, m, SD_MAXGROUPS);
                memcpy(x->groups, all, sizeof x->groups);
                n = SD_MAXGROUPS;
            } else
                n = 0;
            free(all);
        }
        x->ngroups = n;
    }
    if (group) {
        struct group *gr = getgrnam(group);
        if (!gr && isdigit((unsigned char)group[0]))
            gr = getgrgid((gid_t)atoi(group));
        if (!gr) {
            ulog(u, "Failed to determine group credentials: Group=%s does not exist", group);
            return -1;
        }
        x->gid = gr->gr_gid;
    }
    for (int i = 0; i < u->cfg.supplementary_groups.n && x->ngroups < SD_MAXGROUPS; i++) {
        struct group *gr = getgrnam(u->cfg.supplementary_groups.v[i]);
        if (!gr) {
            ulog(u, "Failed to determine supplementary group %s", u->cfg.supplementary_groups.v[i]);
            return -1;
        }
        x->groups[x->ngroups++] = gr->gr_gid;
    }
    return 0;
}

/* A line in the unit's log from the child (its stderr is the log). */
static void child_say(const struct unit *u, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void child_say(const struct unit *u, const char *fmt, ...) {
    char m[600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(m, sizeof m, fmt, ap);
    va_end(ap);
    dprintf(2, "hydra-systemd: %s: %s\n", u->name, m);
}

/* Binds `src` on `dst`, read-only or (a part of a read-only tree made writable again: a bind
 * keeps its source mount's flags) read-write. 0 or -1. */
static int bind_ro(const char *src, const char *dst, int rdonly) {
    if (mount(src, dst, NULL, MS_BIND | MS_REC, NULL) < 0)
        return -1;
    if (rdonly && mount(NULL, dst, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) < 0 &&
        mount(NULL, dst, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL) < 0)
        return -1;
    if (!rdonly && mount(NULL, dst, NULL, MS_BIND | MS_REMOUNT, NULL) < 0)
        return -1;
    return 0;
}

static int is_dir(const char *p) {
    struct stat st;
    return stat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

/* The private /tmp directories of unit `u` (`which`: 0 /tmp, 1 /var/tmp). w25-s review 1:
 * under root's own directories (0700), never in the world-writable /tmp or /var/tmp,
 * where anyone could plant a link or a directory of their own under the name.
 * (`sys_priv_roots` and `sys_priv_owner`: the tests' own places and owner) */
static const char *sys_priv_roots[2] = {"/run/hydra-systemd/private-tmp", "/var/lib/hydra-systemd/private-var-tmp"};
static uid_t sys_priv_owner = 0;
static void private_tmp_dir(const struct unit *u, int which, char *out, size_t len) {
    snprintf(out, len, "%s/%s", sys_priv_roots[which], u->name);
}

/* `p` is a directory itself (not a link), owned by `sys_priv_owner`, writable by no one
 * else unless `sticky_ok` (then 01777 is taken): 0, or -1 with errno */
static int priv_dir_ok(const char *p, int sticky_ok) {
    struct stat st;
    if (lstat(p, &st) < 0)
        return -1;
    if (!S_ISDIR(st.st_mode) || st.st_uid != sys_priv_owner) {
        errno = S_ISLNK(st.st_mode) ? ELOOP : EPERM;
        return -1;
    }
    if (!sticky_ok && st.st_mode & 022) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

/* Makes `p` (mode `mode`) or takes the one there when it passes priv_dir_ok: 0 or -1 */
static int priv_mkdir(const char *p, mode_t mode) {
    if (mkdir(p, mode) < 0 && errno != EEXIST)
        return -1;
    if (priv_dir_ok(p, mode & 01000) < 0)
        return -1;
    return chmod(p, mode);
}

/* The private directories of unit `u` made: each root's 0700 (and its parents, which are
 * checked the same way), with a sticky 01777 `tmp` inside. 0, or -1 (said in the log): the
 * unit is not started then. */
static int sys_make_private_tmp(struct unit *u) {
    for (int w = 0; w < 2; w++) {
        char d[400], t[420], up[400];
        snprintf(up, sizeof up, "%s", sys_priv_roots[w]);
        char *s = strrchr(up, '/');
        if (s && s != up)
            *s = 0;
        private_tmp_dir(u, w, d, sizeof d);
        snprintf(t, sizeof t, "%s/tmp", d);
        /* (the parent: /run/hydra-systemd or /var/lib/hydra-systemd, root's 0755) */
        if (mkdir(up, 0755) < 0 && errno != EEXIST)
            goto bad;
        if (priv_dir_ok(up, 0) < 0 || priv_mkdir(sys_priv_roots[w], 0700) < 0 || priv_mkdir(d, 0700) < 0 || priv_mkdir(t, 01777) < 0)
            goto bad;
        continue;
    bad:;
        int e = errno;
        ulog(u, "PrivateTmp=: %s: %s; not started", d, strerror(e));
        errno = e;
        return -1;
    }
    return 0;
}

/* The mount namespace for PrivateTmp=, ProtectSystem=, ProtectHome=, ReadOnlyPaths=,
 * ReadWritePaths=, InaccessiblePaths=. 0, or -1 (said in the log). */
static int sys_namespace(const struct unit *u, const struct sys_exec *x) {
    const struct unitcfg *c = &u->cfg;
    int private_tmp = c->private_tmp && !x->no_private_tmp;
    if (!private_tmp && !c->protect_system && !c->protect_home && !c->read_only_paths.n && !c->read_write_paths.n &&
        !c->inaccessible_paths.n)
        return 0;
    if (unshare(CLONE_NEWNS) < 0) {
        child_say(u, "the sandbox (mount namespace) could not be made: %s", strerror(errno));
        return -1;
    }
    /* (our mounts stay ours; a failure here is not one: Hydra's mounts are not shared) */
    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
    int bad = 0;
    /* ProtectSystem=: read-only /usr, /boot, /efi (yes), /etc too (full), all of / (strict) */
    if (c->protect_system) {
        static const char *const yes[] = {"/usr", "/boot", "/efi", NULL};
        for (int i = 0; yes[i]; i++)
            if (is_dir(yes[i]) && bind_ro(yes[i], yes[i], 1) < 0)
                child_say(u, "ProtectSystem=: %s not made read-only: %s", yes[i], strerror(errno)), bad = 1;
        if (c->protect_system == SD_PS_FULL && bind_ro("/etc", "/etc", 1) < 0)
            child_say(u, "ProtectSystem=full: /etc not made read-only: %s", strerror(errno)), bad = 1;
        if (c->protect_system == SD_PS_STRICT) {
            DIR *d = opendir("/");
            struct dirent *e;
            while (d && (e = readdir(d))) {
                static const char *const keep[] = {".", "..", "dev", "proc", "sys", "run", "tmp", "usr", "boot", "efi", NULL};
                int skip = 0;
                for (int i = 0; keep[i]; i++)
                    skip |= !strcmp(e->d_name, keep[i]);
                char p[300];
                snprintf(p, sizeof p, "/%s", e->d_name);
                struct stat st;
                if (skip || lstat(p, &st) < 0 || !S_ISDIR(st.st_mode))
                    continue;
                if (bind_ro(p, p, 1) < 0)
                    child_say(u, "ProtectSystem=strict: %s not made read-only: %s", p, strerror(errno)), bad = 1;
            }
            if (d)
                closedir(d);
        }
    }
    /* ProtectHome= */
    if (c->protect_home) {
        static const char *const homes[] = {"/home", "/root", "/run/user", NULL};
        for (int i = 0; homes[i]; i++) {
            if (!is_dir(homes[i]))
                continue;
            int r = c->protect_home == SD_PH_READ_ONLY ? bind_ro(homes[i], homes[i], 1)
                                                       : mount("tmpfs", homes[i], "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755");
            if (r < 0)
                child_say(u, "ProtectHome=: %s not hidden: %s", homes[i], strerror(errno)), bad = 1;
        }
    }
    /* PrivateTmp= (after ProtectSystem=: the private directories stay writable) */
    if (c->private_tmp && x->no_private_tmp)
        child_say(u, "PrivateTmp=: its directories did not pass the checks: this stop command runs with the system's /tmp");
    if (private_tmp) {
        for (int w = 0; w < 2; w++) {
            char d[400], t[420];
            private_tmp_dir(u, w, d, sizeof d);
            snprintf(t, sizeof t, "%s/tmp", d);
            if (bind_ro(t, w ? "/var/tmp" : "/tmp", 0) < 0)
                child_say(u, "PrivateTmp=: %s not private: %s", w ? "/var/tmp" : "/tmp", strerror(errno)), bad = 1;
        }
    }
    for (int i = 0; i < c->read_only_paths.n; i++) {
        const char *p = c->read_only_paths.v[i];
        int opt = *p == '-';
        p += opt + (*p == '+');
        if (access(p, F_OK) < 0 && opt)
            continue;
        if (bind_ro(p, p, 1) < 0)
            child_say(u, "ReadOnlyPaths=%s: %s", p, strerror(errno)), bad = 1;
    }
    /* ReadWritePaths= and the unit's own directories: writable again under a read-only tree */
    struct strv rw = {0};
    for (int i = 0; i < c->read_write_paths.n; i++)
        sv_add(&rw, c->read_write_paths.v[i]);
    for (int k = 0; k < SD_NDIRS; k++)
        for (int i = 0; i < c->dirs[k].n; i++) {
            char p[600];
            snprintf(p, sizeof p, "%s/%s", sd_dir_roots[k], c->dirs[k].v[i]);
            sv_add(&rw, p);
        }
    if (c->protect_system || c->protect_home == SD_PH_READ_ONLY)
        for (int i = 0; i < rw.n; i++) {
            const char *p = rw.v[i];
            int opt = *p == '-';
            p += opt + (*p == '+');
            if (access(p, F_OK) < 0)
                continue;
            if (bind_ro(p, p, 0) < 0)
                child_say(u, "ReadWritePaths=%s: %s", p, strerror(errno)), bad = 1;
        }
    sv_free(&rw);
    for (int i = 0; i < c->inaccessible_paths.n; i++) {
        const char *p = c->inaccessible_paths.v[i];
        int opt = *p == '-';
        p += opt + (*p == '+');
        struct stat st;
        if (stat(p, &st) < 0) {
            if (!opt)
                child_say(u, "InaccessiblePaths=%s: %s", p, strerror(errno));
            continue;
        }
        int r = S_ISDIR(st.st_mode) ? mount("tmpfs", p, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RDONLY, "mode=0000")
                                    : mount("/dev/null", p, NULL, MS_BIND, NULL);
        if (r < 0)
            child_say(u, "InaccessiblePaths=%s: %s", p, strerror(errno)), bad = 1;
    }
    return bad ? -1 : 0;
}

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_RAISE 2
#endif

/* capset(2) without libcap: permitted, effective and inheritable from masks */
static int caps_set(unsigned long long eff, unsigned long long perm, unsigned long long inh) {
    struct {
        unsigned version;
        int pid;
    } hdr = {0x20080522, 0};
    struct {
        unsigned eff, perm, inh;
    } data[2] = {{(unsigned)eff, (unsigned)perm, (unsigned)inh}, {(unsigned)(eff >> 32), (unsigned)(perm >> 32), (unsigned)(inh >> 32)}};
    return (int)syscall(SYS_capset, &hdr, data);
}

/* Everything between fork and execve for a system unit's command (`flags`: SD_EXEC_*).
 * 0, or the exit status systemd would give (the reason in the log). */
static int sys_child_setup(const struct unit *u, const struct sys_exec *x, int flags) {
    const struct unitcfg *c = &u->cfg;
    int full = flags & SD_EXEC_FULLPRIV;
    if (!full && sys_namespace(u, x) < 0 && sandbox_strict) {
        child_say(u, "Sandboxing=strict: not started without its sandbox");
        return 226; /* EXIT_NAMESPACE */
    }
    if (c->oom_set) {
        int fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
        if (fd < 0 || dprintf(fd, "%d\n", c->oom_score_adjust) < 0)
            child_say(u, "OOMScoreAdjust=%d: %s", c->oom_score_adjust, strerror(errno));
        if (fd >= 0)
            close(fd);
    }
    for (int i = 0; i < SD_NLIMITS; i++)
        if (c->limits[i].set) {
            struct rlimit rl = {c->limits[i].soft == SD_INFINITY ? RLIM_INFINITY : c->limits[i].soft,
                                c->limits[i].hard == SD_INFINITY ? RLIM_INFINITY : c->limits[i].hard};
            if (setrlimit(i, &rl) < 0) {
                /* (w25-s: LimitNOFILE=infinity, docker's: Linux takes at most fs.nr_open, as
                 * systemd does; else the most the kernel lets this process have) */
                struct rlimit cur;
                int e = errno;
                if (getrlimit(i, &cur) == 0) {
                    rlim_t top = cur.rlim_max;
                    if (i == RLIMIT_NOFILE) {
                        char *t = read_file("/proc/sys/fs/nr_open", 64);
                        if (t && strtoull(t, NULL, 10) > top)
                            top = strtoull(t, NULL, 10);
                        free(t);
                    }
                    struct rlimit cl = {rl.rlim_cur > top ? top : rl.rlim_cur, rl.rlim_max > top ? top : rl.rlim_max};
                    if (setrlimit(i, &cl) < 0 && (cl.rlim_max = cl.rlim_cur = cur.rlim_max, setrlimit(i, &cl) < 0))
                        child_say(u, "Limit%s=: %s", sd_limit_names[i], strerror(e));
                    else
                        child_say(u, "Limit%s=: %s; set to %llu", sd_limit_names[i], strerror(e), (unsigned long long)cl.rlim_max);
                } else
                    child_say(u, "Limit%s=: %s", sd_limit_names[i], strerror(e));
            }
        }
    if (c->nice_set && setpriority(PRIO_PROCESS, 0, c->nice) < 0)
        child_say(u, "Nice=%d: %s", c->nice, strerror(errno));
    if (!full && c->cap_bounding_set) {
        for (int cap = 0; cap <= SD_CAP_LAST; cap++)
            if (!(c->cap_bounding & (1ULL << cap)) && prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) < 0 && errno != EINVAL) {
                child_say(u, "CapabilityBoundingSet=: %s could not be dropped: %s", sd_cap_names[cap], strerror(errno));
                if (sandbox_strict)
                    return 218; /* EXIT_CAPABILITIES */
                break;
            }
    }
    int ids = x->set_ids && !full && !(flags & SD_EXEC_NOSETUID);
    unsigned long long amb = full ? 0 : c->cap_ambient;
    if (ids) {
        if (setgroups((size_t)x->ngroups, x->groups) < 0) {
            child_say(u, "setgroups: %s", strerror(errno));
            return 216; /* EXIT_GROUP */
        }
        if (setresgid(x->gid, x->gid, x->gid) < 0) {
            child_say(u, "setresgid(%u): %s", (unsigned)x->gid, strerror(errno));
            return 216;
        }
        if (amb && x->uid != 0)
            prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0);
        if (setresuid(x->uid, x->uid, x->uid) < 0) {
            child_say(u, "setresuid(%u): %s", (unsigned)x->uid, strerror(errno));
            return 217; /* EXIT_USER */
        }
    }
    if (amb) {
        /* (permitted kept across setuid by KEEPCAPS; inheritable and ambient raised) */
        int fail = caps_set(amb, amb, amb) < 0;
        for (int cap = 0; cap <= SD_CAP_LAST && !fail; cap++)
            if (amb & (1ULL << cap) && prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0) < 0)
                fail = 1;
        if (fail) {
            child_say(u, "AmbientCapabilities=: not given (%s): the program runs without them", strerror(errno));
            if (sandbox_strict)
                return 218;
        }
    }
    if (!full && c->no_new_privileges && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        child_say(u, "NoNewPrivileges=yes: %s", strerror(errno));
        return 211;
    }
    return 0;
}

/* RuntimeDirectory= and the others: made (with the parents), owned by User=/Group=
 * (ConfigurationDirectory= stays root's), mode from *Mode=. PrivateTmp='s directories. */
static int sys_make_dirs(struct unit *u, const struct sys_exec *x) {
    for (int k = 0; k < SD_NDIRS; k++)
        for (int i = 0; i < u->cfg.dirs[k].n; i++) {
            char p[600];
            snprintf(p, sizeof p, "%s/%s", sd_dir_roots[k], u->cfg.dirs[k].v[i]);
            for (char *s = p + strlen(sd_dir_roots[k]) + 1; *s; s++)
                if (*s == '/') {
                    *s = 0;
                    mkdir(p, 0755);
                    *s = '/';
                }
            if (mkdir(p, (mode_t)u->cfg.dir_mode[k]) < 0 && errno != EEXIST)
                ulog(u, "%sDirectory=%s: %s", sd_dir_keys[k], p, strerror(errno));
            chmod(p, (mode_t)u->cfg.dir_mode[k]);
            if (x->set_ids && k != 4 && chown(p, x->uid, x->gid) < 0)
                ulog(u, "chown %s: %s", p, strerror(errno));
        }
    return u->cfg.private_tmp ? sys_make_private_tmp(u) : 0;
}

/* Removes `name` (in directory `dfd`) and all below it, never through a link: a link is
 * itself removed, not what it points at (w25-s review 1) */
static void rm_tree_at(int dfd, const char *name, int depth, dev_t *root_dev) {
    int fd = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOTDIR || errno == ELOOP)
            unlinkat(dfd, name, 0);
        return;
    }
    /* (review 2: the tree's own file system only: a directory mounted below is left, with
     * what is in it) */
    struct stat st;
    if (fstat(fd, &st) < 0 || (depth > 0 && st.st_dev != *root_dev)) {
        close(fd);
        return;
    }
    if (depth == 0)
        *root_dev = st.st_dev;
    DIR *d = depth < 16 ? fdopendir(fd) : NULL;
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)))
            if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
                rm_tree_at(dirfd(d), e->d_name, depth + 1, root_dev);
        closedir(d);
    } else
        close(fd);
    unlinkat(dfd, name, AT_REMOVEDIR);
}

static void rm_tree(const char *p, int depth) {
    dev_t dev = 0;
    rm_tree_at(AT_FDCWD, p, depth, &dev);
}

/* Unit `u`'s private /tmp directories removed: only what the manager made (a link goes
 * itself, a directory that is not root's 0700 stays, logged). At its stop, and at a start
 * that is no restart (review 2: one left by a crash or a reboot is not used again). */
static void sys_drop_private_tmp(struct unit *u) {
    for (int w = 0; w < 2; w++) {
        char d[400];
        private_tmp_dir(u, w, d, sizeof d);
        struct stat st;
        if (lstat(d, &st) < 0)
            continue;
        if (S_ISLNK(st.st_mode))
            unlink(d);
        else if (priv_dir_ok(d, 0) == 0)
            rm_tree(d, 0);
        else
            ulog(u, "PrivateTmp=: %s is not the manager's: left as it is", d);
    }
}

/* At the end of unit `u`: RuntimeDirectory= (unless preserved) and the private /tmp go. */
static void sys_remove_dirs(struct unit *u, int restarting) {
    if (!(u->cfg.runtime_preserve == 1 || (u->cfg.runtime_preserve == 2 && restarting)))
        for (int i = 0; i < u->cfg.dirs[0].n; i++) {
            char p[600];
            snprintf(p, sizeof p, "/run/%s", u->cfg.dirs[0].v[i]);
            if (!strstr(u->cfg.dirs[0].v[i], ".."))
                rm_tree(p, 0);
        }
    if (u->cfg.private_tmp) {
        /* (kept for the restart; begin_start wipes what a stop did not: review 2) */
        u->priv_kept = restarting;
        if (!restarting)
            sys_drop_private_tmp(u);
    }
}

/* The sandboxing directives unit `u` asks for that are not enforced (DynamicUser='s
 * implied ones too), into `out`. */
static void sys_unenforced(const struct unit *u, struct strv *out) {
    for (int i = 0; i < u->cfg.unenforced.n; i++)
        sv_add_unique(out, u->cfg.unenforced.v[i]);
    if (u->cfg.dynamic_user) {
        sv_add_unique(out, "DynamicUser");
        sv_add_unique(out, "RemoveIPC");
        sv_add_unique(out, "RestrictSUIDSGID");
    }
}

/* ---------- socket units ---------- */

/* Opens listening socket `spec` ("Stream /run/x.sock") of socket unit `u`. The fd or -1. */
static int sys_open_socket(struct unit *u, const char *spec) {
    char kind[32], addr[400];
    if (sscanf(spec, "%31s %399[^\n]", kind, addr) != 2)
        return -1;
    int type = !strcmp(kind, "Stream") ? SOCK_STREAM : !strcmp(kind, "Datagram") ? SOCK_DGRAM : SOCK_SEQPACKET;
    int fd = -1;
    if (addr[0] == '/' || addr[0] == '@') {
        struct sockaddr_un sa = {.sun_family = AF_UNIX};
        socklen_t len;
        if (strlen(addr) >= sizeof sa.sun_path) {
            ulog(u, "%s: name too long", addr);
            return -1;
        }
        if (addr[0] == '@') {
            memcpy(sa.sun_path + 1, addr + 1, strlen(addr) - 1);
            len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(addr));
        } else {
            snprintf(sa.sun_path, sizeof sa.sun_path, "%s", addr);
            len = sizeof sa;
            char d[400];
            snprintf(d, sizeof d, "%s", addr);
            for (char *s = d + 1; *s; s++)
                if (*s == '/') {
                    *s = 0;
                    mkdir(d, (mode_t)u->cfg.directory_mode);
                    *s = '/';
                }
            unlink(addr);
        }
        fd = socket(AF_UNIX, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0 || bind(fd, (struct sockaddr *)&sa, len) < 0) {
            ulog(u, "Failed to create listening socket (%s): %s", addr, strerror(errno));
            if (fd >= 0)
                close(fd);
            return -1;
        }
        if (addr[0] == '/') {
            chmod(addr, (mode_t)u->cfg.socket_mode);
            uid_t uid = (uid_t)-1;
            gid_t gid = (gid_t)-1;
            struct passwd *pw = u->cfg.socket_user ? getpwnam(u->cfg.socket_user) : NULL;
            struct group *gr = u->cfg.socket_group ? getgrnam(u->cfg.socket_group) : NULL;
            if (pw)
                uid = pw->pw_uid;
            if (gr)
                gid = gr->gr_gid;
            if (u->cfg.socket_user && !pw)
                ulog(u, "SocketUser=%s: no such user", u->cfg.socket_user);
            if (u->cfg.socket_group && !gr)
                ulog(u, "SocketGroup=%s: no such group", u->cfg.socket_group);
            if ((pw || gr) && chown(addr, uid, gid) < 0)
                ulog(u, "chown %s: %s", addr, strerror(errno));
        }
        if (u->cfg.pass_credentials) {
            int one = 1;
            setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
        }
    } else {
        /* [addr]:port, addr:port, or a port (all addresses, IPv6 and IPv4) */
        char host[300] = "";
        const char *port = addr;
        if (addr[0] == '[') {
            char *e = strchr(addr, ']');
            if (!e || e[1] != ':')
                return -1;
            snprintf(host, sizeof host, "%.*s", (int)(e - addr - 1), addr + 1);
            port = e + 2;
        } else if (strchr(addr, ':')) {
            char *e = strrchr(addr, ':');
            snprintf(host, sizeof host, "%.*s", (int)(e - addr), addr);
            port = e + 1;
        }
        int pn = atoi(port);
        if (pn <= 0 || pn > 65535) {
            ulog(u, "%s: not a port", addr);
            return -1;
        }
        int v6 = !*host || strchr(host, ':');
        int one = 1, zero = 0;
        if (v6) {
            struct sockaddr_in6 s6 = {.sin6_family = AF_INET6, .sin6_port = htons((unsigned short)pn)};
            if (*host && inet_pton(AF_INET6, host, &s6.sin6_addr) != 1)
                return -1;
            fd = socket(AF_INET6, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
            if (fd >= 0) {
                setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
                setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
                if (bind(fd, (struct sockaddr *)&s6, sizeof s6) < 0) {
                    close(fd);
                    fd = -1;
                }
            }
        }
        if (fd < 0 && (!*host || !strchr(host, ':'))) {
            struct sockaddr_in s4 = {.sin_family = AF_INET, .sin_port = htons((unsigned short)pn)};
            if (*host && inet_pton(AF_INET, host, &s4.sin_addr) != 1)
                return -1;
            fd = socket(AF_INET, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
            if (fd >= 0) {
                setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
                if (u->cfg.reuse_port)
                    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
                if (bind(fd, (struct sockaddr *)&s4, sizeof s4) < 0) {
                    close(fd);
                    fd = -1;
                }
            }
        }
        if (fd < 0) {
            ulog(u, "Failed to create listening socket (%s): %s", addr, strerror(errno));
            return -1;
        }
    }
    if (type != SOCK_DGRAM && listen(fd, u->cfg.backlog) < 0) {
        ulog(u, "listen %s: %s", addr, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

/* The service socket unit `u` activates. */
static void socket_service(const struct unit *u, char *out, size_t len) {
    if (u->has_cfg && u->cfg.service)
        snprintf(out, len, "%s", u->cfg.service);
    else
        snprintf(out, len, "%.*s.service", (int)(strlen(u->name) - 7), u->name);
}

static void close_sockets(struct unit *u) {
    for (int i = 0; i < u->nsock; i++)
        if (u->sock_fd[i] >= 0)
            close(u->sock_fd[i]);
    u->nsock = 0;
    if (u->has_cfg && u->cfg.remove_on_stop)
        for (int i = 0; i < u->cfg.listen.n; i++) {
            const char *a = strchr(u->cfg.listen.v[i], ' ');
            if (a && a[1] == '/')
                unlink(a + 1);
        }
}

/* Starts socket unit `u`: all its sockets listen. */
static void start_socket(struct unit *u) {
    if (u->cfg.accept) {
        ulog(u, "Accept=yes (a service for each connection) is not supported by Hydra's system manager");
        snprintf(u->result, sizeof u->result, "resources");
        set_state(u, S_FAILED);
        finish_job(u, "failed");
        return;
    }
    for (int i = 0; i < u->cfg.listen.n && u->nsock < MAX_SOCK_FDS; i++) {
        int fd = sys_open_socket(u, u->cfg.listen.v[i]);
        if (fd < 0) {
            close_sockets(u);
            snprintf(u->result, sizeof u->result, "resources");
            ulog(u, "Failed to listen on %s.", u->desc);
            set_state(u, S_FAILED);
            finish_job(u, "failed");
            return;
        }
        u->sock_fd[u->nsock++] = fd;
    }
    snprintf(u->result, sizeof u->result, "success");
    set_state(u, S_ACTIVE);
    ulog(u, "Listening on %s.", u->desc);
    finish_job(u, "done");
}

static void stop_socket(struct unit *u) {
    close_sockets(u);
    set_state(u, S_INACTIVE);
    ulog(u, "Closed %s.", u->desc);
    if (u->job == J_STOP)
        finish_job(u, "done");
    else if (u->job == J_RESTART) {
        u->stop_after = 1;
        u->job_waiting = 1;
    }
}

/* The listening fds service `svc` gets (sockets that name it): into fds/names, the count. */
static int service_sockets(const struct unit *svc, int *fds, char names[][64], int max) {
    int n = 0;
    for (int i = 0; i < MAX_UNITS && n < max; i++) {
        const struct unit *s = &units[i];
        if (!s->used || s->kind != K_SOCKET || s->state != S_ACTIVE || !s->nsock)
            continue;
        char sv[300];
        socket_service(s, sv, sizeof sv);
        if (strcmp(sv, svc->name))
            continue;
        for (int k = 0; k < s->nsock && n < max; k++) {
            fds[n] = s->sock_fd[k];
            snprintf(names[n], 64, "%s", s->cfg.fd_name ? s->cfg.fd_name : s->name);
            n++;
        }
    }
    return n;
}

/* ---------- install calls: systemctl in offline mode ---------- */

/* Runs systemctl (offline, `--user` in the user mode) with `args`; its output into `out`
 * (at most `len`). Its exit status, or -1. */
static int run_systemctl(char *const *args, int nargs, char *out, size_t len) {
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) < 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(pfd[1], 1);
        dup2(pfd[1], 2);
        int null = open("/dev/null", O_RDONLY);
        if (null >= 0)
            dup2(null, 0);
        char *argv[80];
        int n = 0;
        argv[n++] = "systemctl";
        if (!sysmode)
            argv[n++] = "--user";
        argv[n++] = "--no-reload";
        argv[n++] = "--no-pager";
        for (int i = 0; i < nargs && n < 78; i++)
            argv[n++] = args[i];
        argv[n] = NULL;
        setenv("SYSTEMCTL_INSTALL_CLIENT_SIDE", "1", 1);
        setenv("SYSTEMD_PAGER", "", 1);
        setenv("SYSTEMD_COLORS", "0", 1);
        setenv("LC_ALL", "C.UTF-8", 1);
        execv("/usr/bin/systemctl", argv);
        _exit(127);
    }
    close(pfd[1]);
    size_t o = 0;
    ssize_t r;
    while (pid > 0 && (r = read(pfd[0], out + o, len - 1 - o)) > 0)
        o += (size_t)r;
    out[o] = 0;
    close(pfd[0]);
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) < 0)
        return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* Strips quotes and a final '.' of a path in systemctl's message. */
static void msg_path(const char *s, size_t n, char *out, size_t len) {
    while (n && (s[n - 1] == '.' || s[n - 1] == '\'' || s[n - 1] == '"' || isspace((unsigned char)s[n - 1])))
        n--;
    while (n && (*s == '\'' || *s == '"')) {
        s++;
        n--;
    }
    snprintf(out, len, "%.*s", (int)n, s);
}

/* Appends the changes systemctl reported ("Created symlink A → B.", "Removed A.") as
 * a(sss) at `it`; their number. */
static int append_changes(DBusMessageIter *it, const char *text) {
    DBusMessageIter arr, st;
    dbus_message_iter_open_container(it, DBUS_TYPE_ARRAY, "(sss)", &arr);
    int n = 0;
    const char *l = text;
    while (*l) {
        const char *e = strchr(l, '\n');
        size_t ll = e ? (size_t)(e - l) : strlen(l);
        char a[600] = "", b[600] = "";
        const char *type = NULL;
        if (!strncmp(l, "Created symlink ", 16)) {
            const char *p = l + 16, *arrow = strstr(p, " \xe2\x86\x92 ");
            size_t al = 5;
            if (!arrow || arrow > l + ll)
                arrow = strstr(p, " -> "), al = 4;
            if (arrow && arrow < l + ll) {
                msg_path(p, (size_t)(arrow - p), a, sizeof a);
                msg_path(arrow + al, (size_t)(l + ll - arrow - al), b, sizeof b);
                type = "symlink";
            }
        } else if (!strncmp(l, "Removed ", 8)) {
            const char *p = l + 8;
            if (!strncmp(p, "symlink ", 8))
                p += 8;
            msg_path(p, (size_t)(l + ll - p), a, sizeof a);
            type = "unlink";
        }
        if (type && *a) {
            const char *pa = a, *pb = b;
            dbus_message_iter_open_container(&arr, DBUS_TYPE_STRUCT, NULL, &st);
            dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &type);
            dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &pa);
            dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &pb);
            dbus_message_iter_close_container(&arr, &st);
            n++;
        }
        l += ll + (e != NULL);
    }
    dbus_message_iter_close_container(it, &arr);
    return n;
}

/* The install calls: EnableUnitFiles(WithFlags), DisableUnitFiles(WithFlags[AndInstallInfo]),
 * ReenableUnitFiles, LinkUnitFiles, MaskUnitFiles, UnmaskUnitFiles, PresetUnitFiles(WithMode),
 * PresetAllUnitFiles, SetDefaultTarget, AddDependencyUnitFiles, RevertUnitFiles. NULL if
 * `member` is none of them. */
static DBusMessage *install_call(DBusMessage *m, const char *member) {
    static const struct {
        const char *member, *verb;
        int has_info; /* the reply starts with b (carries_install_info) */
    } calls[] = {{"EnableUnitFiles", "enable", 1}, {"EnableUnitFilesWithFlags", "enable", 1},
                 {"DisableUnitFiles", "disable", 0}, {"DisableUnitFilesWithFlags", "disable", 0},
                 {"DisableUnitFilesWithFlagsAndInstallInfo", "disable", 1}, {"ReenableUnitFiles", "reenable", 1},
                 {"ReenableUnitFilesWithFlags", "reenable", 1}, {"LinkUnitFiles", "link", 0}, {"MaskUnitFiles", "mask", 0},
                 {"UnmaskUnitFiles", "unmask", 0}, {"PresetUnitFiles", "preset", 1}, {"PresetUnitFilesWithMode", "preset", 1},
                 {"PresetAllUnitFiles", "preset-all", 0}, {"SetDefaultTarget", "set-default", 0},
                 {"AddDependencyUnitFiles", "add-wants", 0}, {"RevertUnitFiles", "revert", 0}};
    int k = -1;
    for (size_t i = 0; i < sizeof calls / sizeof *calls; i++)
        if (!strcmp(member, calls[i].member))
            k = (int)i;
    if (k < 0)
        return NULL;
    struct strv files = {0}, args = {0};
    char mode[32] = "", target[256] = "", dep[32] = "";
    int runtime = 0, force = 0;
    DBusMessageIter it;
    if (dbus_message_iter_init(m, &it)) {
        int t = dbus_message_iter_get_arg_type(&it);
        if (t == DBUS_TYPE_ARRAY)
            read_strv_arg(&it, &files);
        else if (t == DBUS_TYPE_STRING) { /* PresetAllUnitFiles (mode), SetDefaultTarget (name) */
            const char *s;
            dbus_message_iter_get_basic(&it, &s);
            if (!strcmp(member, "SetDefaultTarget"))
                snprintf(target, sizeof target, "%s", s);
            else
                snprintf(mode, sizeof mode, "%s", s);
        }
        int pos = 1;
        while (dbus_message_iter_next(&it)) {
            int ty = dbus_message_iter_get_arg_type(&it);
            if (ty == DBUS_TYPE_BOOLEAN) {
                dbus_bool_t b;
                dbus_message_iter_get_basic(&it, &b);
                /* (b runtime first, then b force; PresetAll: b runtime, b force) */
                if (!strcmp(member, "SetDefaultTarget"))
                    force = b;
                else if (pos == 1 || (pos == 2 && !strcmp(member, "PresetUnitFilesWithMode")) ||
                    (pos == 3 && !strcmp(member, "AddDependencyUnitFiles")))
                    runtime = b;
                else
                    force = b;
            } else if (ty == DBUS_TYPE_UINT64) {
                dbus_uint64_t f;
                dbus_message_iter_get_basic(&it, &f);
                runtime = (f & 1) != 0;
                force = (f & 2) != 0;
            } else if (ty == DBUS_TYPE_STRING) {
                const char *s;
                dbus_message_iter_get_basic(&it, &s);
                if (!strcmp(member, "PresetUnitFilesWithMode"))
                    snprintf(mode, sizeof mode, "%s", s);
                else if (!strcmp(member, "AddDependencyUnitFiles")) {
                    if (pos == 1)
                        snprintf(target, sizeof target, "%s", s);
                    else
                        snprintf(dep, sizeof dep, "%s", s);
                }
            }
            pos++;
        }
    }
    const char *verb = calls[k].verb;
    if (!strcmp(member, "AddDependencyUnitFiles") && !strcmp(dep, "Requires"))
        verb = "add-requires";
    sv_add(&args, verb);
    if (runtime)
        sv_add(&args, "--runtime");
    if (force)
        sv_add(&args, "--force");
    /* (review 1: the target and the mode are no options of systemctl's: a unit name, one of
     * the preset modes; every name after "--") */
    if ((*target && !sd_name_valid(target)) || (*mode && strcmp(mode, "full") && strcmp(mode, "enable-only") && strcmp(mode, "disable-only"))) {
        sv_free(&files);
        sv_free(&args);
        return error(m, DBUS_ERROR_INVALID_ARGS, "Invalid unit name or mode");
    }
    if (*mode && strcmp(mode, "full")) {
        char o[64];
        snprintf(o, sizeof o, "--preset-mode=%s", mode);
        sv_add(&args, o);
    }
    sv_add(&args, "--");
    if (*target)
        sv_add(&args, target);
    for (int i = 0; i < files.n; i++)
        sv_add(&args, files.v[i]);
    if (!strcmp(args.v[args.n - 1], "--"))
        free(args.v[--args.n]);
    char *out = malloc(65536);
    int rc = run_systemctl(args.v, args.n, out, 65536);
    logmsg("%s %s: systemctl %s exited %d", member, files.n ? files.v[0] : target, verb, rc);
    DBusMessage *r;
    if (rc != 0) {
        char *nl = strrchr(out, '\n');
        while (nl && nl > out && !nl[1]) {
            *nl = 0;
            nl = strrchr(out, '\n');
        }
        const char *msg = nl ? nl + 1 : out;
        r = error(m, strstr(out, "masked") ? "org.freedesktop.systemd1.UnitMasked" : strstr(out, "not found") || strstr(out, "No such")
                                                                                         ? "org.freedesktop.systemd1.NoSuchUnit"
                                                                                         : "org.freedesktop.DBus.Error.Failed",
                  "%s", *msg ? msg : "systemctl failed");
    } else {
        /* (enabled again: a unit of the baseline starts at boot from now on) */
        /* (review 1: not when a package script enables it: an upgrade's postinst re-enables
         * its units, which does not take one out of the baseline) */
        if (sysmode && (!strcmp(verb, "enable") || !strcmp(verb, "reenable") || !strcmp(verb, "preset")) &&
            !from_package_script(sender_pid(m)))
            for (int i = 0; i < files.n; i++) {
                const char *b = strrchr(files.v[i], '/');
                baseline_drop(b ? b + 1 : files.v[i]);
            }
        r = dbus_message_new_method_return(m);
        DBusMessageIter ri;
        dbus_message_iter_init_append(r, &ri);
        if (calls[k].has_info) {
            dbus_bool_t info = !strstr(out, "no installation config");
            dbus_message_iter_append_basic(&ri, DBUS_TYPE_BOOLEAN, &info);
        }
        append_changes(&ri, out);
    }
    /* (the units named are read again: their enable state changed) */
    for (int i = 0; i < files.n; i++) {
        const char *b = strrchr(files.v[i], '/');
        int s = unit_by_name(b ? b + 1 : files.v[i]);
        if (s >= 0 && units[s].kind != K_SCOPE && units[s].job == J_NONE && units[s].phase == P_NONE)
            read_unit_files(&units[s]);
    }
    free(out);
    sv_free(&files);
    sv_free(&args);
    return r;
}

/* ListUnitFiles(ByPatterns) of the system manager: every unit file with its state. */
static DBusMessage *sys_list_unit_files(DBusMessage *m, const char *member) {
    struct strv states = {0}, pats = {0}, args = {0};
    DBusMessageIter it;
    if (!strcmp(member, "ListUnitFilesByPatterns") && dbus_message_iter_init(m, &it)) {
        read_strv_arg(&it, &states);
        if (dbus_message_iter_next(&it))
            read_strv_arg(&it, &pats);
    }
    sv_add(&args, "list-unit-files");
    sv_add(&args, "--no-legend");
    sv_add(&args, "--full");
    sv_add(&args, "--plain");
    char *out = malloc(1 << 20);
    run_systemctl(args.v, args.n, out, 1 << 20);
    DBusMessage *r = dbus_message_new_method_return(m);
    DBusMessageIter ri, arr, st;
    dbus_message_iter_init_append(r, &ri);
    dbus_message_iter_open_container(&ri, DBUS_TYPE_ARRAY, "(ss)", &arr);
    char dirs[32][300];
    int nd = search_path(dirs, 32);
    for (char *l = strtok(out, "\n"); l; l = strtok(NULL, "\n")) {
        char name[256], state[64];
        if (sscanf(l, "%255s %63s", name, state) != 2 || !sd_name_valid(name))
            continue;
        if (states.n && !sv_has(&states, state))
            continue;
        if (pats.n) {
            int ok = 0;
            for (int i = 0; i < pats.n && !ok; i++)
                ok = !fnmatch(pats.v[i], name, 0);
            if (!ok)
                continue;
        }
        char path[600] = "";
        for (int i = 0; i < nd && !*path; i++) {
            char f[600];
            snprintf(f, sizeof f, "%s/%s", dirs[i], name);
            struct stat sb;
            if (lstat(f, &sb) == 0)
                snprintf(path, sizeof path, "%s", f);
        }
        const char *pp = *path ? path : name, *sp = state;
        dbus_message_iter_open_container(&arr, DBUS_TYPE_STRUCT, NULL, &st);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &pp);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &sp);
        dbus_message_iter_close_container(&arr, &st);
    }
    dbus_message_iter_close_container(&ri, &arr);
    free(out);
    sv_free(&states);
    sv_free(&pats);
    sv_free(&args);
    return r;
}

/* GetDefaultTarget: the name default.target points to. */
static DBusMessage *get_default_target(DBusMessage *m) {
    char dirs[32][300], name[300] = "";
    int nd = search_path(dirs, 32);
    for (int i = 0; i < nd && !*name; i++) {
        char f[600], t[600];
        snprintf(f, sizeof f, "%s/default.target", dirs[i]);
        ssize_t n = readlink(f, t, sizeof t - 1);
        if (n > 0) {
            t[n] = 0;
            const char *b = strrchr(t, '/');
            snprintf(name, sizeof name, "%s", b ? b + 1 : t);
        } else if (access(f, F_OK) == 0)
            snprintf(name, sizeof name, "default.target");
    }
    if (!*name)
        return error(m, "org.freedesktop.systemd1.NoSuchUnit", "No default target");
    DBusMessage *r = dbus_message_new_method_return(m);
    const char *p = name;
    dbus_message_append_args(r, DBUS_TYPE_STRING, &p, DBUS_TYPE_INVALID);
    return r;
}

/* ---------- polkit for callers that are not root ---------- */

/* The polkit action of a call that changes something (NULL: anyone may). */
static const char *pk_action(const char *member) {
    static const char *const units_m[] = {"StartUnit", "StopUnit", "RestartUnit", "TryRestartUnit", "ReloadUnit", "ReloadOrRestartUnit",
                                          "ReloadOrTryRestartUnit", "KillUnit", "ResetFailedUnit", "ResetFailed", "StartTransientUnit",
                                          NULL};
    static const char *const files_m[] = {"EnableUnitFiles", "EnableUnitFilesWithFlags", "DisableUnitFiles", "DisableUnitFilesWithFlags",
                                          "DisableUnitFilesWithFlagsAndInstallInfo", "ReenableUnitFiles", "ReenableUnitFilesWithFlags",
                                          "LinkUnitFiles", "MaskUnitFiles", "UnmaskUnitFiles", "PresetUnitFiles",
                                          "PresetUnitFilesWithMode", "PresetAllUnitFiles", "SetDefaultTarget",
                                          "AddDependencyUnitFiles", "RevertUnitFiles", NULL};
    if (sd_in(units_m, member))
        return "org.freedesktop.systemd1.manage-units";
    if (sd_in(files_m, member))
        return "org.freedesktop.systemd1.manage-unit-files";
    if (!strcmp(member, "Reload") || !strcmp(member, "Reexecute"))
        return "org.freedesktop.systemd1.reload-daemon";
    if (!strcmp(member, "SetEnvironment") || !strcmp(member, "UnsetEnvironment") || !strcmp(member, "UnsetAndSetEnvironment"))
        return "org.freedesktop.systemd1.set-environment";
    return NULL;
}

static int pk_authorized; /* set while a call polkit allowed is handled */
static DBusHandlerResult on_message(DBusConnection *c, DBusMessage *m, void *data);

static void pk_answer(DBusPendingCall *pc, void *data) {
    DBusMessage *m = data;
    DBusMessage *r = dbus_pending_call_steal_reply(pc);
    DBusMessageIter it, st;
    dbus_bool_t ok = FALSE;
    if (r && dbus_message_get_type(r) == DBUS_MESSAGE_TYPE_METHOD_RETURN && dbus_message_iter_init(r, &it) &&
        dbus_message_iter_get_arg_type(&it) == DBUS_TYPE_STRUCT) {
        dbus_message_iter_recurse(&it, &st);
        if (dbus_message_iter_get_arg_type(&st) == DBUS_TYPE_BOOLEAN)
            dbus_message_iter_get_basic(&st, &ok);
    }
    logmsg("polkit %s %s for %s", ok ? "allows" : "refuses", dbus_message_get_member(m), dbus_message_get_sender(m));
    if (ok) {
        pk_authorized = 1;
        on_message(bus, m, NULL);
        pk_authorized = 0;
    } else {
        DBusMessage *e = dbus_message_new_error(m, DBUS_ERROR_ACCESS_DENIED, "Access denied");
        dbus_connection_send(bus, e, NULL);
        dbus_message_unref(e);
    }
    if (r)
        dbus_message_unref(r);
    dbus_pending_call_unref(pc);
}

/* For a call `m` from a client that is not root: asks polkit (without waiting); the call
 * is handled when it allows it. 1 if asked (the caller is done with `m`), 0 if root. */
static int pk_check(DBusMessage *m, const char *action) {
    const char *sender = dbus_message_get_sender(m);
    if (!sender) {
        /* (w25-s review 1: no sender to ask polkit about: refused, not let through) */
        DBusMessage *e = dbus_message_new_error(m, DBUS_ERROR_ACCESS_DENIED, "Access denied (no sender)");
        dbus_connection_send(bus, e, NULL);
        dbus_message_unref(e);
        return 1;
    }
    DBusError err;
    dbus_error_init(&err);
    unsigned long uid = dbus_bus_get_unix_user(bus, sender, &err);
    if (dbus_error_is_set(&err))
        dbus_error_free(&err);
    else if (uid == 0)
        return 0;
    DBusMessage *q = dbus_message_new_method_call("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority",
                                                  "org.freedesktop.PolicyKit1.Authority", "CheckAuthorization");
    DBusMessageIter it, st, dict, entry, var, details;
    const char *kind = "system-bus-name", *key = "name", *cancel = "";
    dbus_uint32_t flags = dbus_message_get_allow_interactive_authorization(m) ? 1 : 0;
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
    const char *arg = NULL;
    DBusMessageIter ai;
    if (dbus_message_iter_init(m, &ai) && dbus_message_iter_get_arg_type(&ai) == DBUS_TYPE_STRING)
        dbus_message_iter_get_basic(&ai, &arg);
    if (arg) {
        DBusMessageIter de;
        const char *uk = "unit";
        dbus_message_iter_open_container(&details, DBUS_TYPE_DICT_ENTRY, NULL, &de);
        dbus_message_iter_append_basic(&de, DBUS_TYPE_STRING, &uk);
        dbus_message_iter_append_basic(&de, DBUS_TYPE_STRING, &arg);
        dbus_message_iter_close_container(&details, &de);
    }
    dbus_message_iter_close_container(&it, &details);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_UINT32, &flags);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &cancel);
    DBusPendingCall *pc = NULL;
    /* (a password typed into the desktop's dialog: up to 2 minutes) */
    if (!dbus_connection_send_with_reply(bus, q, &pc, 130000) || !pc) {
        dbus_message_unref(q);
        DBusMessage *e = dbus_message_new_error(m, DBUS_ERROR_ACCESS_DENIED, "Access denied (polkit not reachable)");
        dbus_connection_send(bus, e, NULL);
        dbus_message_unref(e);
        return 1;
    }
    dbus_message_unref(q);
    dbus_message_ref(m);
    dbus_pending_call_set_notify(pc, pk_answer, m, (DBusFreeFunction)dbus_message_unref);
    return 1;
}
