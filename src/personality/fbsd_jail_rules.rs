//! # FreeBSD jails (wave 13, Group FX): the jail table and its parameters, pure
//!
//! What `jail_set`, `jail_get` and `jail_remove` decide, as data and arithmetic without kernel
//! state (tested on the host, `tests/host-w13-fx`); the kernel glue that reads the `iovec`s,
//! moves processes into jails and maps a jail onto Hydra's namespaces is
//! [`super::fbsd_jail`] (in the kernel).
//!
//! A jail is a set of namespaces and limits: its own root (`path`), host and domain names
//! (a UTS namespace of its own), SysV IPC (an IPC namespace), with `vnet` a network
//! namespace (its own network stack, decision 46), and its own process view (a jailed
//! process sees only the processes of its jail and the jails below it). Parameters are
//! FreeBSD 15.1's (`kern_jail.c`'s `SYSCTL_JAIL_PARAM*`); the ones Hydra does not act on
//! are kept and reported (`securelevel`, `enforce_statfs`, `devfs_ruleset`, `ip4.addr` of a
//! jail without `vnet`, most `allow.*`).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// `jail_set` flags.
pub const JAIL_CREATE: u32 = 0x01;
/// Update an existing jail.
pub const JAIL_UPDATE: u32 = 0x02;
/// Attach the caller to the jail.
pub const JAIL_ATTACH: u32 = 0x04;
/// Allow getting a dying jail.
pub const JAIL_DYING: u32 = 0x08;
/// The flags Hydra knows (the jail descriptor flags of FreeBSD 15 are refused).
pub const JAIL_SET_MASK: u32 = 0x0F;

/// `vnet`/`host`/`ip4`... (`E,jailsys`): off.
pub const JAIL_SYS_DISABLE: i32 = 0;
/// A namespace of the jail's own.
pub const JAIL_SYS_NEW: i32 = 1;
/// The parent's.
pub const JAIL_SYS_INHERIT: i32 = 2;

const EINVAL: i64 = -22;
const ENOENT: i64 = -2;
const EEXIST: i64 = -17;
const EPERM: i64 = -1;
const ENAMETOOLONG: i64 = -36;

/// The type of a parameter (as `security.jail.param.*` describes it).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ty {
    /// `int` (`"I"`).
    Int,
    /// `int` used as a boolean (`"B"`; also given as `noNAME`).
    Bool,
    /// `int`: `JAIL_SYS_*` (`"E,jailsys"`).
    JailSys,
    /// A string of at most this many bytes, NUL included (`"A"`).
    Str(usize),
    /// An array of structures of this size (`"S,in_addr"`, `"S,in6_addr"`).
    Struct(usize),
    /// `unsigned long` (`"LU"`).
    Ulong,
}

/// FreeBSD 15.1's jail parameters (no Linux-emulation, MAC or `allow.mount.*` file system
/// parameters beyond the common ones).
pub const PARAMS: &[(&str, Ty)] = &[
    ("jid", Ty::Int),
    ("parent", Ty::Int),
    ("name", Ty::Str(256)),
    ("path", Ty::Str(1024)),
    ("securelevel", Ty::Int),
    ("osreldate", Ty::Int),
    ("osrelease", Ty::Str(32)),
    ("enforce_statfs", Ty::Int),
    ("devfs_ruleset", Ty::Int),
    ("persist", Ty::Bool),
    ("vnet", Ty::JailSys),
    ("dying", Ty::Bool),
    ("children.cur", Ty::Int),
    ("children.max", Ty::Int),
    ("host", Ty::JailSys),
    ("host.hostname", Ty::Str(256)),
    ("host.domainname", Ty::Str(256)),
    ("host.hostuuid", Ty::Str(64)),
    ("host.hostid", Ty::Ulong),
    ("cpuset.id", Ty::Int),
    ("ip4", Ty::JailSys),
    ("ip4.addr", Ty::Struct(4)),
    ("ip4.saddrsel", Ty::Bool),
    ("ip6", Ty::JailSys),
    ("ip6.addr", Ty::Struct(16)),
    ("ip6.saddrsel", Ty::Bool),
    ("sysvmsg", Ty::JailSys),
    ("sysvsem", Ty::JailSys),
    ("sysvshm", Ty::JailSys),
    ("allow.set_hostname", Ty::Bool),
    ("allow.sysvipc", Ty::Bool),
    ("allow.raw_sockets", Ty::Bool),
    ("allow.chflags", Ty::Bool),
    ("allow.quotas", Ty::Bool),
    ("allow.socket_af", Ty::Bool),
    ("allow.mlock", Ty::Bool),
    ("allow.reserved_ports", Ty::Bool),
    ("allow.read_msgbuf", Ty::Bool),
    ("allow.unprivileged_proc_debug", Ty::Bool),
    ("allow.unprivileged_parent_tampering", Ty::Bool),
    ("allow.suser", Ty::Bool),
    ("allow.nfsd", Ty::Bool),
    ("allow.extattr", Ty::Bool),
    ("allow.adjtime", Ty::Bool),
    ("allow.settime", Ty::Bool),
    ("allow.routing", Ty::Bool),
    ("allow.setaudit", Ty::Bool),
    ("allow.mount", Ty::Bool),
    ("allow.mount.devfs", Ty::Bool),
    ("allow.mount.fdescfs", Ty::Bool),
    ("allow.mount.nullfs", Ty::Bool),
    ("allow.mount.procfs", Ty::Bool),
    ("allow.mount.tmpfs", Ty::Bool),
    ("allow.mount.zfs", Ty::Bool),
    ("meta", Ty::Str(4096)),
    ("env", Ty::Str(4096)),
];

/// The type of parameter `name` (`None`: not a parameter).
pub fn param_type(name: &str) -> Option<Ty> {
    PARAMS.iter().find(|(n, _)| *n == name).map(|(_, t)| *t)
}

/// The `allow.*` flags a new jail starts with (FreeBSD's defaults: `set_hostname`,
/// `reserved_ports` and `suser`).
pub const ALLOW_DEFAULT: &[&str] = &["allow.set_hostname", "allow.reserved_ports", "allow.suser"];

/// One jail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Jail {
    /// Jail id (1..).
    pub jid: u32,
    /// The jail it was made in (0: the host).
    pub parent: u32,
    /// Name (the jid's digits if none was given).
    pub name: String,
    /// Root, as the creating process named it.
    pub path: String,
    /// Host name.
    pub host: String,
    /// Domain name.
    pub domain: String,
    /// Host UUID.
    pub hostuuid: String,
    /// Host id.
    pub hostid: u64,
    /// Stays without processes.
    pub persist: bool,
    /// Its own network stack.
    pub vnet: bool,
    /// Being removed (processes still running).
    pub dying: bool,
    /// Kept and reported, not acted on.
    pub securelevel: i32,
    /// Kept and reported.
    pub enforce_statfs: i32,
    /// Kept and reported.
    pub devfs_ruleset: i32,
    /// How many jails may be made inside it.
    pub children_max: i32,
    /// IPv4 addresses (kept; a `vnet` jail sets its own with `ifconfig`).
    pub ip4: Vec<u8>,
    /// IPv6 addresses (kept).
    pub ip6: Vec<u8>,
    /// The `allow.*` parameters that are on.
    pub allow: Vec<String>,
    /// `meta` and `env` (free text for the administrator).
    pub meta: String,
    /// See `meta`.
    pub env: String,
    /// The UTS namespace (host and domain names).
    pub uts: u64,
    /// The IPC namespace.
    pub ipc: u64,
    /// The network namespace (0: the parent's, no `vnet`).
    pub net: u64,
}

/// One parameter as the caller passed it: the name (no NUL) and the value's bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    /// The name.
    pub name: String,
    /// The value (empty for a boolean given without one).
    pub value: Vec<u8>,
}

/// A refusal: the errno and the text for `errmsg`.
pub type Refusal = (i64, String);

fn refuse<T>(e: i64, msg: &str) -> Result<T, Refusal> {
    Err((e, String::from(msg)))
}

fn int(v: &[u8]) -> Option<i32> {
    (v.len() == 4).then(|| i32::from_le_bytes(v.try_into().unwrap()))
}

fn text(v: &[u8]) -> String {
    let end = v.iter().position(|&c| c == 0).unwrap_or(v.len());
    String::from_utf8_lossy(&v[..end]).into_owned()
}

/// The jail table.
#[derive(Default, Debug)]
pub struct Table {
    /// The jails by id.
    pub jails: BTreeMap<u32, Jail>,
    /// The last jid handed out.
    pub last: u32,
}

/// What a successful `jail_set` asks the kernel to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetDone {
    /// The jail's id (the call's result).
    pub jid: u32,
    /// Made by this call.
    pub created: bool,
    /// Its host or domain name changed (the UTS namespace gets them).
    pub names_changed: bool,
    /// Attach the caller.
    pub attach: bool,
}

impl Table {
    /// Whether a caller in jail `caller` (0: the host) may see jail `j`: the host sees
    /// every jail, a jailed process the jails below its own.
    pub fn visible(&self, caller: u32, j: &Jail) -> bool {
        if caller == 0 {
            return true;
        }
        let mut p = j.parent;
        while p != 0 {
            if p == caller {
                return true;
            }
            p = self.jails.get(&p).map_or(0, |x| x.parent);
        }
        false
    }

    /// Whether jail `inner` is `outer` or lies below it (processes of `inner` are visible to
    /// processes of `outer`).
    pub fn within(&self, inner: u32, outer: u32) -> bool {
        if outer == 0 || inner == outer {
            return true;
        }
        let mut p = inner;
        while p != 0 {
            p = self.jails.get(&p).map_or(0, |x| x.parent);
            if p == outer {
                return true;
            }
        }
        false
    }

    /// The jail a request names (`jid` > 0, else `name`), as the caller sees jails.
    fn find(&self, caller: u32, params: &[Param]) -> Result<Option<u32>, Refusal> {
        let mut jid = None;
        let mut name = None;
        for p in params {
            match p.name.as_str() {
                "jid" => jid = Some(int(&p.value).ok_or((EINVAL, String::from("jid: not an int")))?),
                "name" => name = Some(text(&p.value)),
                _ => {}
            }
        }
        if let Some(j) = jid.filter(|&j| j > 0) {
            return Ok(self.jails.get(&(j as u32)).filter(|x| self.visible(caller, x)).map(|x| x.jid));
        }
        if let Some(n) = name {
            // (a jailed caller names its children relative to itself, "child", or fully)
            return Ok(self.jails.values().find(|x| self.visible(caller, x) && (x.name == n || x.jid.to_string() == n)).map(|x| x.jid));
        }
        Ok(None)
    }

    /// Drops jails that are not persistent and have no process (`members` counts a jail's
    /// live processes), and dying jails without processes.
    pub fn prune(&mut self, members: impl Fn(u32) -> usize) {
        // (a parent goes after its children: until nothing more goes)
        loop {
            let gone: Vec<u32> = self.jails.values().filter(|j| (!j.persist || j.dying) && members(j.jid) == 0 && !self.jails.values().any(|c| c.parent == j.jid)).map(|j| j.jid).collect();
            if gone.is_empty() {
                break;
            }
            for g in gone {
                self.jails.remove(&g);
            }
        }
    }

    /// `jail_set(params, flags)` by a caller in jail `caller` whose host names are
    /// `(host, domain)`. `new_id` gives fresh namespace ids. The jail of a
    /// `JAIL_CREATE` without `persist` that is not attached at once disappears at the next
    /// [`Table::prune`], as on FreeBSD.
    pub fn set(&mut self, caller: u32, names: (&str, &str), params: &[Param], flags: u32, mut new_id: impl FnMut() -> u64) -> Result<SetDone, Refusal> {
        if flags & !JAIL_SET_MASK != 0 {
            return refuse(EINVAL, "unknown flags");
        }
        if flags & (JAIL_CREATE | JAIL_UPDATE) == 0 && flags & JAIL_ATTACH == 0 {
            return refuse(EINVAL, "no create, update or attach");
        }
        // Check every parameter first: unknown names, types, lengths
        for p in params {
            if matches!(p.name.as_str(), "errmsg" | "lastjid") {
                continue;
            }
            let (name, neg) = match param_type(&p.name) {
                Some(_) => (p.name.as_str(), false),
                None => match p.name.strip_prefix("no").filter(|n| param_type(n) == Some(Ty::Bool)) {
                    Some(n) => (n, true),
                    None => return refuse(ENOENT, &alloc::format!("unknown parameter: {}", p.name)),
                },
            };
            let ty = param_type(name).unwrap();
            let ok = match ty {
                Ty::Int | Ty::JailSys => int(&p.value).is_some(),
                Ty::Bool => neg || p.value.is_empty() || int(&p.value).is_some(),
                Ty::Str(max) => {
                    let n = p.value.iter().position(|&c| c == 0).unwrap_or(p.value.len());
                    if n >= max {
                        return refuse(ENAMETOOLONG, &alloc::format!("{} too long", p.name));
                    }
                    true
                }
                Ty::Struct(sz) => p.value.len() % sz == 0,
                Ty::Ulong => p.value.len() == 8,
            };
            if !ok {
                return refuse(EINVAL, &alloc::format!("{}: bad value", p.name));
            }
            if matches!(name, "parent" | "dying" | "children.cur" | "cpuset.id") {
                return refuse(EINVAL, &alloc::format!("{} cannot be set", name));
            }
        }
        let found = self.find(caller, params)?;
        let created = match found {
            Some(_) if flags & JAIL_CREATE != 0 && flags & JAIL_UPDATE == 0 => return refuse(EEXIST, "jail already exists"),
            Some(_) => false,
            None if flags & JAIL_CREATE == 0 => return refuse(ENOENT, "jail not found"),
            None => true,
        };
        let jid = match found {
            Some(j) => {
                if self.jails[&j].dying && flags & JAIL_DYING == 0 {
                    return refuse(ENOENT, "jail is dying");
                }
                j
            }
            None => {
                // A jailed caller may make jails only below a jail that allows children
                if caller != 0 {
                    let me = self.jails.get(&caller).map_or(0, |j| j.children_max);
                    let have = self.jails.values().filter(|j| j.parent == caller).count() as i32;
                    if have >= me {
                        return refuse(EPERM, "prison limit exceeded");
                    }
                }
                let asked = params.iter().find(|p| p.name == "jid").and_then(|p| int(&p.value)).unwrap_or(0);
                let jid = if asked > 0 {
                    asked as u32
                } else {
                    let mut j = self.last + 1;
                    while self.jails.contains_key(&j) || j == 0 {
                        j = j.wrapping_add(1);
                    }
                    j
                };
                self.last = self.last.max(jid);
                let uts = new_id();
                let ipc = new_id();
                self.jails.insert(
                    jid,
                    Jail {
                        jid,
                        parent: caller,
                        name: jid.to_string(),
                        path: String::from("/"),
                        host: String::from(names.0),
                        domain: String::from(names.1),
                        hostuuid: String::from("00000000-0000-0000-0000-000000000000"),
                        hostid: 0,
                        persist: false,
                        vnet: false,
                        dying: false,
                        securelevel: -1,
                        enforce_statfs: 2,
                        devfs_ruleset: 0,
                        children_max: 0,
                        ip4: Vec::new(),
                        ip6: Vec::new(),
                        allow: ALLOW_DEFAULT.iter().map(|s| String::from(*s)).collect(),
                        meta: String::new(),
                        env: String::new(),
                        uts,
                        ipc,
                        net: 0,
                    },
                );
                jid
            }
        };
        let mut names_changed = created;
        let mut vnet_new = false;
        // (review: a refused parameter leaves no half-made jail and no half-changed one)
        let backup = self.jails.get(&jid).cloned();
        let applied: Result<(), Refusal> = (|| {
            let j = self.jails.get_mut(&jid).unwrap();
            for p in params {
                let v = &p.value;
                let b = || v.is_empty() || int(v).is_some_and(|i| i != 0);
                match p.name.as_str() {
                    "jid" | "errmsg" | "lastjid" => {}
                    "name" => {
                        let n = text(v);
                        if n.is_empty() || n.contains('.') && !created {
                            return refuse(EINVAL, "invalid name");
                        }
                        j.name = n;
                    }
                    "path" if !created => return refuse(EINVAL, "path cannot be changed after creation"),
                    "path" => {
                        let p = text(v);
                        if !p.starts_with('/') {
                            return refuse(EINVAL, "path must be absolute");
                        }
                        j.path = p;
                    }
                    "vnet" if !created => return refuse(EINVAL, "vnet cannot be changed after creation"),
                    "vnet" => vnet_new = int(v) == Some(JAIL_SYS_NEW),
                    "persist" => j.persist = b(),
                    "nopersist" => j.persist = false,
                    "host.hostname" => {
                        j.host = text(v);
                        names_changed = true;
                    }
                    "host.domainname" => {
                        j.domain = text(v);
                        names_changed = true;
                    }
                    "host.hostuuid" => j.hostuuid = text(v),
                    "host.hostid" => j.hostid = u64::from_le_bytes(v[..8].try_into().unwrap()),
                    "securelevel" => j.securelevel = int(v).unwrap(),
                    "enforce_statfs" => j.enforce_statfs = int(v).unwrap(),
                    "devfs_ruleset" => j.devfs_ruleset = int(v).unwrap(),
                    "children.max" => j.children_max = int(v).unwrap().max(0),
                    "ip4.addr" => j.ip4 = v.clone(),
                    "ip6.addr" => j.ip6 = v.clone(),
                    "meta" => j.meta = text(v),
                    "env" => j.env = text(v),
                    n if n.starts_with("allow.") || n.starts_with("noallow.") => {
                        let (name, on) = match n.strip_prefix("no") {
                            Some(x) => (x, false),
                            None => (n, b()),
                        };
                        j.allow.retain(|a| a != name);
                        if on {
                            j.allow.push(String::from(name));
                        }
                    }
                    _ => {} // (kept by FreeBSD, not acted on here: ip4/ip6/host/sysv* modes, osrelease, ...)
                }
            }
            if j.name.is_empty() {
                j.name = jid.to_string();
            }
            Ok(())
        })();
        if let Err(e) = applied {
            if created {
                self.jails.remove(&jid);
            } else if let Some(b) = backup {
                self.jails.insert(jid, b);
            }
            return Err(e);
        }
        if vnet_new {
            let net = new_id();
            let j = self.jails.get_mut(&jid).unwrap();
            j.vnet = true;
            j.net = net;
        }
        Ok(SetDone { jid, created, names_changed, attach: flags & JAIL_ATTACH != 0 })
    }

    /// `jail_get(params, flags)` by a caller in jail `caller`: the jail named by `jid`,
    /// `name` or (the first jail after) `lastjid`, and each parameter's value (`None` for
    /// `errmsg` and the selectors' own slots that need no answer). `members` counts a
    /// jail's live processes (for `children.cur`'s neighbour `dying`).
    pub fn get(&self, caller: u32, params: &[Param], flags: u32) -> Result<(u32, Vec<Option<Vec<u8>>>), Refusal> {
        let last = params.iter().find(|p| p.name == "lastjid").map(|p| int(&p.value).unwrap_or(0));
        let jid = match last {
            Some(l) => self.jails.values().find(|j| j.jid as i64 > l as i64 && self.visible(caller, j) && (flags & JAIL_DYING != 0 || !j.dying)).map(|j| j.jid),
            None => self.find(caller, params)?.filter(|j| flags & JAIL_DYING != 0 || !self.jails[j].dying),
        };
        let Some(jid) = jid else { return refuse(ENOENT, "jail not found") };
        let j = &self.jails[&jid];
        let i32b = |v: i32| v.to_le_bytes().to_vec();
        let sb = |s: &str| {
            let mut v = s.as_bytes().to_vec();
            v.push(0);
            v
        };
        let mut out = Vec::with_capacity(params.len());
        for p in params {
            let v = match p.name.as_str() {
                "errmsg" => None,
                "lastjid" => Some(i32b(jid as i32)),
                "jid" => Some(i32b(jid as i32)),
                "parent" => Some(i32b(j.parent as i32)),
                "name" => Some(sb(&j.name)),
                "path" => Some(sb(&j.path)),
                "host.hostname" => Some(sb(&j.host)),
                "host.domainname" => Some(sb(&j.domain)),
                "host.hostuuid" => Some(sb(&j.hostuuid)),
                "host.hostid" => Some(j.hostid.to_le_bytes().to_vec()),
                "persist" => Some(i32b(j.persist as i32)),
                "nopersist" => Some(i32b(!j.persist as i32)),
                "dying" => Some(i32b(j.dying as i32)),
                "vnet" => Some(i32b(if j.vnet { JAIL_SYS_NEW } else { JAIL_SYS_INHERIT })),
                "host" | "sysvmsg" | "sysvsem" | "sysvshm" => Some(i32b(JAIL_SYS_NEW)),
                "ip4" => Some(i32b(if j.vnet || j.ip4.is_empty() { JAIL_SYS_INHERIT } else { JAIL_SYS_NEW })),
                "ip6" => Some(i32b(if j.vnet || j.ip6.is_empty() { JAIL_SYS_INHERIT } else { JAIL_SYS_NEW })),
                "ip4.addr" => Some(j.ip4.clone()),
                "ip6.addr" => Some(j.ip6.clone()),
                "ip4.saddrsel" | "ip6.saddrsel" => Some(i32b(1)),
                "securelevel" => Some(i32b(j.securelevel)),
                "enforce_statfs" => Some(i32b(j.enforce_statfs)),
                "devfs_ruleset" => Some(i32b(j.devfs_ruleset)),
                "children.max" => Some(i32b(j.children_max)),
                "children.cur" => Some(i32b(self.jails.values().filter(|c| c.parent == jid).count() as i32)),
                "cpuset.id" => Some(i32b(1)),
                "osreldate" => Some(i32b(1_501_000)),
                "osrelease" => Some(sb("15.1-RELEASE")),
                "meta" => Some(sb(&j.meta)),
                "env" => Some(sb(&j.env)),
                n if param_type(n) == Some(Ty::Bool) => Some(i32b(j.allow.iter().any(|a| a == n) as i32)),
                n => match n.strip_prefix("no").filter(|x| param_type(x) == Some(Ty::Bool)) {
                    Some(x) => Some(i32b(!j.allow.iter().any(|a| a == x) as i32)),
                    None => return refuse(ENOENT, &alloc::format!("unknown parameter: {}", n)),
                },
            };
            out.push(v);
        }
        Ok((jid, out))
    }

    /// `jail_remove(jid)` by a caller in jail `caller`: the jail and the ones below it are
    /// marked dying (they go once their processes are gone); returns the jails whose
    /// processes the kernel kills.
    pub fn remove(&mut self, caller: u32, jid: u32) -> Result<Vec<u32>, i64> {
        let Some(j) = self.jails.get(&jid) else { return Err(EINVAL) };
        if !self.visible(caller, j) {
            return Err(EINVAL);
        }
        let all: Vec<u32> = self.jails.keys().copied().filter(|&k| self.within(k, jid)).collect();
        for k in &all {
            if let Some(x) = self.jails.get_mut(k) {
                x.dying = true;
                x.persist = false;
            }
        }
        Ok(all)
    }
}

/// The capabilities a jailed process loses (Linux numbers): what FreeBSD's `prison_priv_check`
/// refuses inside a jail by default: `CAP_SYS_MODULE` 16, `CAP_SYS_RAWIO` 17,
/// `CAP_SYS_ADMIN` 21 (mount, namespaces, `sethostname` outside `allow.set_hostname`),
/// `CAP_SYS_BOOT` 22, `CAP_SYS_TIME` 25, `CAP_MKNOD` 27, `CAP_NET_RAW` 13 (unless
/// `allow.raw_sockets`), `CAP_NET_ADMIN` 12 (unless `vnet`: the jail's root configures its
/// own stack), `CAP_IPC_LOCK` 14 (unless `allow.mlock`), `CAP_LINUX_IMMUTABLE` 9 (unless
/// `allow.chflags`), `CAP_SYSLOG` 34, `CAP_MAC_*` 32-33, `CAP_AUDIT_*` 29-30/37,
/// `CAP_BPF` 39, `CAP_PERFMON` 38, `CAP_SYS_PACCT` 20, and (review) `CAP_DAC_READ_SEARCH` 2
/// (`open_by_handle_at` names any inode, outside the jail's root too) and `CAP_SYS_CHROOT` 18
/// (a second `chroot` inside the jail is the classic way out; FreeBSD guards it with
/// `fd_jdir`, Hydra's descriptor table has no such fence yet). `CAP_SYS_PTRACE`,
/// `CAP_SYS_NICE` and `CAP_SYS_RESOURCE` stay (FreeBSD's jailed root may debug and renice its
/// own processes): every target lookup refuses processes outside the jail (`fbsd_jail::sees`).
pub fn jailed_bound(j: &Jail) -> u64 {
    let has = |a: &str| j.allow.iter().any(|x| x == a);
    let mut drop: u64 = 0;
    for c in [2u32, 16, 17, 18, 21, 22, 25, 27, 34, 32, 33, 29, 30, 37, 39, 38, 20] {
        drop |= 1 << c;
    }
    if !has("allow.raw_sockets") {
        drop |= 1 << 13;
    }
    if !j.vnet {
        drop |= 1 << 12;
    }
    if !has("allow.mlock") {
        drop |= 1 << 14;
    }
    if !has("allow.chflags") {
        drop |= 1 << 9;
    }
    !drop
}
