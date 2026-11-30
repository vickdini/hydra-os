//! Jail rules: parameters, create/update/attach flags, visibility, get by jid/name/lastjid,
//! removal, the capability bound.
use crate::personality::fbsd_jail_rules::*;

fn p(name: &str, v: &[u8]) -> Param {
    Param { name: name.into(), value: v.to_vec() }
}
fn s(name: &str, v: &str) -> Param {
    let mut b = v.as_bytes().to_vec();
    b.push(0);
    p(name, &b)
}
fn i(name: &str, v: i32) -> Param {
    p(name, &v.to_le_bytes())
}

fn ids() -> impl FnMut() -> u64 {
    let mut n = 100;
    move || {
        n += 1;
        n
    }
}

fn create(t: &mut Table, caller: u32, params: &[Param]) -> Result<SetDone, Refusal> {
    t.set(caller, ("host", "dom"), params, JAIL_CREATE, ids())
}

#[test]
fn create_with_names() {
    let mut t = Table::default();
    let d = create(&mut t, 0, &[s("name", "t"), s("path", "/j"), s("host.hostname", "jh"), p("persist", &[])]).unwrap();
    assert_eq!(d, SetDone { jid: 1, created: true, names_changed: true, attach: false });
    let j = &t.jails[&1];
    assert_eq!((j.name.as_str(), j.path.as_str(), j.host.as_str(), j.domain.as_str()), ("t", "/j", "jh", "dom"));
    assert!(j.persist && !j.vnet && j.net == 0);
    assert_ne!(j.uts, j.ipc, "own UTS and IPC namespaces");
    // the next one gets the next id and the jid as its name
    let d2 = create(&mut t, 0, &[p("persist", &[])]).unwrap();
    assert_eq!(d2.jid, 2);
    assert_eq!(t.jails[&2].name, "2");
}

#[test]
fn vnet_gets_a_network_namespace() {
    let mut t = Table::default();
    let d = create(&mut t, 0, &[s("name", "v"), i("vnet", JAIL_SYS_NEW), p("persist", &[])]).unwrap();
    let j = &t.jails[&d.jid];
    assert!(j.vnet && j.net != 0);
    let d = create(&mut t, 0, &[s("name", "w"), i("vnet", JAIL_SYS_INHERIT), p("persist", &[])]).unwrap();
    assert_eq!(t.jails[&d.jid].net, 0);
    // vnet and path are fixed after creation
    assert_eq!(t.set(0, ("h", "d"), &[s("name", "v"), i("vnet", 1)], JAIL_UPDATE, ids()).unwrap_err().0, -22);
    assert_eq!(t.set(0, ("h", "d"), &[s("name", "v"), s("path", "/x")], JAIL_UPDATE, ids()).unwrap_err().0, -22);
}

#[test]
fn flags_and_errors() {
    let mut t = Table::default();
    create(&mut t, 0, &[s("name", "t"), p("persist", &[])]).unwrap();
    assert_eq!(create(&mut t, 0, &[s("name", "t")]).unwrap_err().0, -17, "EEXIST");
    assert_eq!(t.set(0, ("h", "d"), &[s("name", "nope")], JAIL_UPDATE, ids()).unwrap_err().0, -2);
    let e = create(&mut t, 0, &[s("name", "u"), i("bogus", 1)]).unwrap_err();
    assert_eq!(e.0, -2);
    assert!(e.1.contains("unknown parameter: bogus"));
    assert_eq!(create(&mut t, 0, &[i("persist", 1), p("jid", &[1, 2])]).unwrap_err().0, -22, "jid not an int");
    let long = "x".repeat(300);
    assert_eq!(create(&mut t, 0, &[s("host.hostname", &long)]).unwrap_err().0, -36);
    assert_eq!(t.set(0, ("h", "d"), &[s("name", "t")], 0x40, ids()).unwrap_err().0, -22, "jail descriptors");
    assert_eq!(create(&mut t, 0, &[i("parent", 3)]).unwrap_err().0, -22, "read-only");
    // update + create: the existing one is updated
    let d = t.set(0, ("h", "d"), &[s("name", "t"), s("host.hostname", "new")], JAIL_CREATE | JAIL_UPDATE, ids()).unwrap();
    assert!(!d.created && d.names_changed);
    assert_eq!(t.jails[&d.jid].host, "new");
    // attach flag passes through
    let d = t.set(0, ("h", "d"), &[s("name", "t")], JAIL_UPDATE | JAIL_ATTACH, ids()).unwrap();
    assert!(d.attach);
}

#[test]
fn booleans_and_allow() {
    let mut t = Table::default();
    let d = create(&mut t, 0, &[s("name", "b"), i("persist", 1), i("allow.raw_sockets", 1), p("noallow.set_hostname", &[])]).unwrap();
    let j = &t.jails[&d.jid];
    assert!(j.allow.iter().any(|a| a == "allow.raw_sockets"));
    assert!(!j.allow.iter().any(|a| a == "allow.set_hostname"));
    t.set(0, ("h", "d"), &[s("name", "b"), p("nopersist", &[])], JAIL_UPDATE, ids()).unwrap();
    assert!(!t.jails[&d.jid].persist);
}

#[test]
fn get_by_jid_name_lastjid() {
    let mut t = Table::default();
    create(&mut t, 0, &[s("name", "a"), s("host.hostname", "ha"), p("persist", &[])]).unwrap();
    create(&mut t, 0, &[s("name", "b"), p("persist", &[]), p("ip4.addr", &[10, 0, 0, 2])]).unwrap();
    let (jid, v) = t.get(0, &[s("name", "a"), p("host.hostname", &[]), p("persist", &[]), p("errmsg", &[])], 0).unwrap();
    assert_eq!(jid, 1);
    assert_eq!(v[1].as_deref(), Some(&b"ha\0"[..]));
    assert_eq!(v[2].as_deref(), Some(&1i32.to_le_bytes()[..]));
    assert_eq!(v[3], None);
    let (jid, v) = t.get(0, &[i("jid", 2), p("ip4.addr", &[]), p("name", &[])], 0).unwrap();
    assert_eq!(jid, 2);
    assert_eq!(v[1].as_deref(), Some(&[10u8, 0, 0, 2][..]));
    assert_eq!(v[2].as_deref(), Some(&b"b\0"[..]));
    // lastjid walks in order
    assert_eq!(t.get(0, &[i("lastjid", 0)], 0).unwrap().0, 1);
    assert_eq!(t.get(0, &[i("lastjid", 1)], 0).unwrap().0, 2);
    assert_eq!(t.get(0, &[i("lastjid", 2)], 0).unwrap_err().0, -2);
    assert_eq!(t.get(0, &[s("name", "a"), p("nonsense", &[])], 0).unwrap_err().0, -2);
    // the "no" form of a boolean
    let (_, v) = t.get(0, &[s("name", "b"), p("nopersist", &[])], 0).unwrap();
    assert_eq!(v[1].as_deref(), Some(&0i32.to_le_bytes()[..]));
}

#[test]
fn jailed_callers_see_their_children_only() {
    let mut t = Table::default();
    let a = create(&mut t, 0, &[s("name", "a"), p("persist", &[]), i("children.max", 2)]).unwrap().jid;
    let b = create(&mut t, 0, &[s("name", "b"), p("persist", &[])]).unwrap().jid;
    // a caller jailed in a may make a child of a
    let c = create(&mut t, a, &[s("name", "c"), p("persist", &[])]).unwrap().jid;
    assert_eq!(t.jails[&c].parent, a);
    assert!(t.get(a, &[s("name", "c")], 0).is_ok());
    assert_eq!(t.get(a, &[s("name", "b")], 0).unwrap_err().0, -2, "a sibling is invisible");
    assert_eq!(t.get(a, &[i("jid", a as i32)], 0).unwrap_err().0, -2, "itself too");
    assert_eq!(create(&mut t, b, &[s("name", "d")]).unwrap_err().0, -1, "children.max 0");
    assert!(t.within(c, a) && t.within(c, 0) && t.within(a, a));
    assert!(!t.within(a, c) && !t.within(b, a));
    let first = t.get(a, &[i("lastjid", 0)], 0).unwrap().0;
    assert_eq!(first, c);
}

#[test]
fn remove_and_prune() {
    let mut t = Table::default();
    let a = create(&mut t, 0, &[s("name", "a"), p("persist", &[]), i("children.max", 1)]).unwrap().jid;
    let c = create(&mut t, a, &[s("name", "c"), p("persist", &[])]).unwrap().jid;
    let tmp = create(&mut t, 0, &[s("name", "tmp")]).unwrap().jid; // not persistent
    t.prune(|_| 0);
    assert!(!t.jails.contains_key(&tmp), "no persist, no process: gone");
    assert!(t.jails.contains_key(&a));
    let all = t.remove(0, a).unwrap();
    assert_eq!(all.len(), 2, "the jail and its child");
    assert!(t.jails[&a].dying && t.jails[&c].dying);
    // dying jails are hidden unless asked for
    assert_eq!(t.get(0, &[i("jid", a as i32)], 0).unwrap_err().0, -2);
    assert!(t.get(0, &[i("jid", a as i32)], JAIL_DYING).is_ok());
    // processes left: kept; gone: pruned
    t.prune(|j| if j == c { 1 } else { 0 });
    assert!(t.jails.contains_key(&c) && t.jails.contains_key(&a), "a parent stays while a child lives");
    t.prune(|_| 0);
    assert!(t.jails.is_empty());
    assert_eq!(t.remove(0, 99), Err(-22));
}

#[test]
fn capability_bound() {
    let mut t = Table::default();
    let d = create(&mut t, 0, &[s("name", "x"), p("persist", &[])]).unwrap();
    let b = jailed_bound(&t.jails[&d.jid]);
    for cap in [21u32, 16, 17, 13, 12, 25, 27, 22] {
        assert_eq!(b & (1 << cap), 0, "cap {cap} dropped");
    }
    for cap in [0u32, 1, 2, 3, 5, 6, 7, 18, 19] {
        assert_ne!(b & (1 << cap), 0, "cap {cap} kept");
    }
    let v = create(&mut t, 0, &[s("name", "v"), i("vnet", 1), i("allow.raw_sockets", 1), p("persist", &[])]).unwrap();
    let bv = jailed_bound(&t.jails[&v.jid]);
    assert_ne!(bv & (1 << 12), 0, "vnet: NET_ADMIN for its own stack");
    assert_ne!(bv & (1 << 13), 0, "allow.raw_sockets");
}

#[test]
fn param_table() {
    assert_eq!(param_type("host.hostname"), Some(Ty::Str(256)));
    assert_eq!(param_type("vnet"), Some(Ty::JailSys));
    assert_eq!(param_type("ip4.addr"), Some(Ty::Struct(4)));
    assert_eq!(param_type("persist"), Some(Ty::Bool));
    assert_eq!(param_type("lastjid"), None);
    let mut names: Vec<&str> = PARAMS.iter().map(|p| p.0).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), PARAMS.len(), "no duplicates");
}
