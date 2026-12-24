//! Group 26-K's host tests (wave 26).

use crate::nft::ct::{Table, Tuple};
use crate::nft::eval::{self, Env, If, Pkt, Verdict};
use crate::nft::expr::NatReq;
use crate::nft::rules::{Caller, Ruleset};
use crate::nft::wire::*;

// ----------------------------------------------------------------------
// fixtures: netlink datagrams recorded on Linux
// ----------------------------------------------------------------------

/// One recorded datagram: sent (`true`) or received, the descriptor, its bytes.
fn fixture(name: &str) -> Vec<(bool, u32, Vec<u8>)> {
    let path = format!("{}/fixtures/{}", env!("CARGO_MANIFEST_DIR"), name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let mut p = l.split(' ');
            let dir = p.next().unwrap() == ">";
            let fd: u32 = p.next().unwrap().parse().unwrap();
            let hex = p.next().unwrap_or("");
            let bytes = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
            (dir, fd, bytes)
        })
        .collect()
}

/// A message made comparable: the port cleared; a generation message's process facts
/// cleared (they name the process that asked).
fn norm(m: &[u8]) -> Vec<u8> {
    let mut v = m.to_vec();
    v[12..16].fill(0);
    let ty = u16::from_le_bytes([v[4], v[5]]);
    if ty == (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_NEWGEN as u16 {
        let gen = find(&attrs(&v[20..]), NFTA_GEN_ID).map(|g| g.to_vec()).unwrap_or_default();
        v.truncate(20);
        put(&mut v, NFTA_GEN_ID, &gen);
        let n = v.len() as u32;
        v[0..4].copy_from_slice(&n.to_le_bytes());
    }
    v
}

fn show(m: &[u8]) -> String {
    let h = Hdr::parse(m).unwrap();
    let mut s = format!("type {}:{} flags {:#x} seq {} len {}", h.ty >> 8, h.ty & 0xFF, h.flags, h.seq, h.len);
    if h.ty == NLMSG_ERROR {
        s += &format!(" error {}", i32::from_le_bytes(m[16..20].try_into().unwrap()));
    } else if m.len() > 20 {
        fn rec(b: &[u8], depth: usize, s: &mut String) {
            for (t, d) in attrs(b) {
                *s += &format!("\n{}[{}] {}", "  ".repeat(depth + 1), t, d.iter().map(|x| format!("{x:02x}")).collect::<String>());
                if d.len() >= 4 && u16::from_le_bytes([d[0], d[1]]) as usize <= d.len() && u16::from_le_bytes([d[0], d[1]]) >= 4 && depth < 4 {
                    rec(d, depth + 1, s);
                }
            }
        }
        rec(&m[20..], 0, &mut s);
    }
    s
}

/// Replays a recorded run of a tool against `rs`: each datagram the tool sent goes in, and
/// what comes back must be what Linux answered (messages compared one by one, ports aside).
fn replay(rs: &mut Ruleset, name: &str) {
    let f = fixture(name);
    let who = Caller { admin: true, pid: 1, port: 0 };
    let mut i = 0;
    while i < f.len() {
        let (sent, _fd, data) = &f[i];
        i += 1;
        if !*sent {
            continue;
        }
        let mut ours = Vec::new();
        rs.request(data, &who, &mut ours);
        let mut theirs = Vec::new();
        while i < f.len() && !f[i].0 {
            theirs.extend_from_slice(&f[i].2);
            i += 1;
        }
        let a: Vec<Vec<u8>> = messages(&ours).iter().map(|m| norm(m)).collect();
        let b: Vec<Vec<u8>> = messages(&theirs).iter().map(|m| norm(m)).collect();
        if a != b {
            let req: Vec<String> = messages(data).iter().map(|m| show(m)).collect();
            let sa: Vec<String> = a.iter().map(|m| show(m)).collect();
            let sb: Vec<String> = b.iter().map(|m| show(m)).collect();
            let hex = |v: &Vec<Vec<u8>>| v.iter().map(|m| m.iter().map(|x| format!("{x:02x}")).collect::<String>()).collect::<Vec<_>>().join("\n");
            panic!("{name}: reply differs\nrequest:\n{}\nours:\n{}\nlinux:\n{}\nours hex:\n{}\nlinux hex:\n{}", req.join("\n"), sa.join("\n"), sb.join("\n"), hex(&a), hex(&b));
        }
    }
}

/// The generation Linux had at the start of a recording (its first `NEWGEN`).
fn first_gen(name: &str) -> u32 {
    for (sent, _, d) in fixture(name) {
        if sent {
            continue;
        }
        for m in messages(&d) {
            let h = Hdr::parse(m).unwrap();
            if h.ty == (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_NEWGEN as u16 {
                return find(&attrs(&m[20..]), NFTA_GEN_ID).and_then(be32).unwrap();
            }
        }
    }
    0
}

#[test]
fn iptables_nft_and_nft_replayed() {
    let mut rs = Ruleset::new();
    rs.gen = first_gen("ipt01.txt");
    for n in 1..=14 {
        replay(&mut rs, &format!("ipt{n:02}.txt"));
    }
}

// ----------------------------------------------------------------------
// building messages
// ----------------------------------------------------------------------

const T: u16 = (NFNL_SUBSYS_NFTABLES as u16) << 8;

fn batch(msgs: &[(u8, u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    put_msg(&mut out, NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, 1, 0, 0, NFNL_SUBSYS_NFTABLES as u16, |_| {});
    for (k, (ty, flags, body)) in msgs.iter().enumerate() {
        put_msg(&mut out, T | *ty as u16, NLM_F_REQUEST | flags, 2 + k as u32, 0, NFPROTO_IPV4, 0, |o| o.extend_from_slice(body));
    }
    put_msg(&mut out, NFNL_MSG_BATCH_END, NLM_F_REQUEST, 99, 0, 0, NFNL_SUBSYS_NFTABLES as u16, |_| {});
    out
}

fn table(name: &str) -> Vec<u8> {
    let mut b = Vec::new();
    put_str(&mut b, NFTA_TABLE_NAME, name);
    b
}

fn chain(table: &str, name: &str, hook: Option<(u32, i32, &str)>, policy: Option<i32>) -> Vec<u8> {
    let mut b = Vec::new();
    put_str(&mut b, NFTA_CHAIN_TABLE, table);
    put_str(&mut b, NFTA_CHAIN_NAME, name);
    if let Some((num, prio, kind)) = hook {
        put_nested(&mut b, NFTA_CHAIN_HOOK, |o| {
            put_be32(o, NFTA_HOOK_HOOKNUM, num);
            put_be32(o, NFTA_HOOK_PRIORITY, prio as u32);
        });
        put_str(&mut b, NFTA_CHAIN_TYPE, kind);
    }
    if let Some(p) = policy {
        put_be32(&mut b, NFTA_CHAIN_POLICY, p as u32);
    }
    b
}

/// An expression list element.
fn ex(name: &str, f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut b = Vec::new();
    put_nested(&mut b, NFTA_LIST_ELEM, |o| {
        put_str(o, NFTA_EXPR_NAME, name);
        put_nested(o, NFTA_EXPR_DATA, f);
    });
    b
}

fn value(o: &mut Vec<u8>, ty: u16, v: &[u8]) {
    put_nested(o, ty, |o| put(o, NFTA_DATA_VALUE, v));
}

fn payload(base: u32, off: u32, len: u32) -> Vec<u8> {
    ex("payload", |o| {
        put_be32(o, 1, 1);
        put_be32(o, 2, base);
        put_be32(o, 3, off);
        put_be32(o, 4, len);
    })
}

fn cmp(op: u32, v: &[u8]) -> Vec<u8> {
    ex("cmp", |o| {
        put_be32(o, 1, 1);
        put_be32(o, 2, op);
        value(o, 3, v);
    })
}

fn meta(key: u32) -> Vec<u8> {
    ex("meta", |o| {
        put_be32(o, 2, key);
        put_be32(o, 1, 1);
    })
}

fn verdict(code: i32, chain: Option<&str>) -> Vec<u8> {
    ex("immediate", |o| {
        put_be32(o, 1, 0);
        crate::nft::expr::put_verdict(o, 2, code, &chain.map(String::from));
    })
}

fn counter() -> Vec<u8> {
    ex("counter", |o| {
        put_be64(o, 1, 0);
        put_be64(o, 2, 0);
    })
}

fn rule(table: &str, chain: &str, exprs: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Vec::new();
    put_str(&mut b, NFTA_RULE_TABLE, table);
    put_str(&mut b, NFTA_RULE_CHAIN, chain);
    put_nested(&mut b, NFTA_RULE_EXPRESSIONS, |o| {
        for e in exprs {
            o.extend_from_slice(e);
        }
    });
    b
}

fn errors(reply: &[u8]) -> Vec<i32> {
    messages(reply).iter().filter(|m| Hdr::parse(m).unwrap().ty == NLMSG_ERROR).map(|m| i32::from_le_bytes(m[16..20].try_into().unwrap())).collect()
}

fn admin() -> Caller {
    Caller { admin: true, pid: 7, port: 99 }
}

fn apply(rs: &mut Ruleset, msgs: &[(u8, u16, Vec<u8>)]) -> Vec<i32> {
    let mut out = Vec::new();
    rs.request(&batch(msgs), &admin(), &mut out);
    errors(&out)
}

// ----------------------------------------------------------------------
// control plane
// ----------------------------------------------------------------------

#[test]
fn batch_is_all_or_nothing() {
    let mut rs = Ruleset::new();
    // the second message names a table that does not exist: neither is applied
    let e = apply(&mut rs, &[(NFT_MSG_NEWTABLE, NLM_F_CREATE, table("filter")), (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("nope", "c", None, None))]);
    assert_eq!(e, vec![ENOENT]);
    assert!(rs.tables.is_empty());
    assert_eq!(rs.gen, 0);
    let e = apply(&mut rs, &[(NFT_MSG_NEWTABLE, NLM_F_CREATE, table("filter")), (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("filter", "c", None, None))]);
    assert!(e.is_empty());
    assert_eq!(rs.gen, 1);
    assert_eq!(rs.tables[0].chains[0].name, "c");
}

#[test]
fn changes_need_net_admin() {
    let mut rs = Ruleset::new();
    let mut out = Vec::new();
    rs.request(&batch(&[(NFT_MSG_NEWTABLE, NLM_F_CREATE, table("filter"))]), &Caller { admin: false, pid: 1, port: 1 }, &mut out);
    assert_eq!(errors(&out), vec![EPERM]);
    assert!(rs.tables.is_empty());
    // review 1: reading needs it too (Linux's nfnetlink_rcv_msg)
    let mut q = Vec::new();
    put_msg(&mut q, T | NFT_MSG_GETTABLE as u16, NLM_F_REQUEST | NLM_F_DUMP, 5, 0, 0, 0, |_| {});
    let mut out = Vec::new();
    rs.request(&q, &Caller { admin: false, pid: 1, port: 1 }, &mut out);
    assert_eq!(errors(&out), vec![EPERM]);
    let mut out = Vec::new();
    rs.request(&q, &admin(), &mut out);
    assert_eq!(messages(&out).len(), 1); // DONE only
}

#[test]
fn genid_mismatch_restarts() {
    let mut rs = Ruleset::new();
    rs.gen = 5;
    let mut out = Vec::new();
    put_msg(&mut out, NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, 1, 0, 0, NFNL_SUBSYS_NFTABLES as u16, |o| put_be32(o, NFNL_BATCH_GENID, 4));
    put_msg(&mut out, T | NFT_MSG_NEWTABLE as u16, NLM_F_REQUEST | NLM_F_CREATE, 2, 0, NFPROTO_IPV4, 0, |o| o.extend_from_slice(&table("x")));
    put_msg(&mut out, NFNL_MSG_BATCH_END, NLM_F_REQUEST, 3, 0, 0, NFNL_SUBSYS_NFTABLES as u16, |_| {});
    let mut reply = Vec::new();
    rs.request(&out, &admin(), &mut reply);
    assert_eq!(errors(&reply), vec![ERESTART]);
    assert!(rs.tables.is_empty());
}

#[test]
fn rule_positions_and_delete() {
    let mut rs = Ruleset::new();
    let acc = |n: &str| rule("t", "c", &[meta(6), cmp(0, &{
        let mut v = n.as_bytes().to_vec();
        v.push(0);
        v
    }), verdict(NF_ACCEPT, None)]);
    assert!(apply(&mut rs, &[(NFT_MSG_NEWTABLE, NLM_F_CREATE, table("t")), (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("t", "c", None, None))]).is_empty());
    assert!(apply(&mut rs, &[(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, acc("a")), (NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, acc("b"))]).is_empty());
    // insert (no APPEND) goes first
    assert!(apply(&mut rs, &[(NFT_MSG_NEWRULE, NLM_F_CREATE, acc("z"))]).is_empty());
    let handles: Vec<u64> = rs.tables[0].chains[0].rules.iter().map(|r| r.handle).collect();
    assert_eq!(handles.len(), 3);
    assert_eq!(handles[0], 4); // chain 1, rules 2 and 3, then 4
    // after rule handle 2 (APPEND + POSITION)
    let mut r = acc("m");
    put_be64(&mut r, NFTA_RULE_POSITION, 2);
    assert!(apply(&mut rs, &[(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, r)]).is_empty());
    let handles: Vec<u64> = rs.tables[0].chains[0].rules.iter().map(|r| r.handle).collect();
    assert_eq!(handles, vec![4, 2, 5, 3]);
    let mut d = Vec::new();
    put_str(&mut d, NFTA_RULE_TABLE, "t");
    put_str(&mut d, NFTA_RULE_CHAIN, "c");
    put_be64(&mut d, NFTA_RULE_HANDLE, 5);
    assert!(apply(&mut rs, &[(NFT_MSG_DELRULE, 0, d.clone())]).is_empty());
    assert_eq!(apply(&mut rs, &[(NFT_MSG_DELRULE, 0, d)]), vec![ENOENT]);
}

#[test]
fn chain_in_use_is_busy() {
    let mut rs = Ruleset::new();
    let e = apply(&mut rs, &[
        (NFT_MSG_NEWTABLE, NLM_F_CREATE, table("filter")),
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("filter", "FORWARD", Some((HOOK_FORWARD, 0, "filter")), Some(NF_DROP))),
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("filter", "DOCKER", None, None)),
        (NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("filter", "FORWARD", &[verdict(NFT_JUMP, Some("DOCKER"))])),
    ]);
    assert!(e.is_empty(), "{e:?}");
    let mut d = Vec::new();
    put_str(&mut d, NFTA_CHAIN_TABLE, "filter");
    put_str(&mut d, NFTA_CHAIN_NAME, "DOCKER");
    assert_eq!(apply(&mut rs, &[(NFT_MSG_DELCHAIN, 0, d.clone())]), vec![EBUSY]);
    // a jump to a missing chain, a jump to itself
    assert_eq!(apply(&mut rs, &[(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("filter", "FORWARD", &[verdict(NFT_JUMP, Some("NONE"))]))]), vec![ENOENT]);
    assert_eq!(apply(&mut rs, &[(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("filter", "DOCKER", &[verdict(NFT_JUMP, Some("DOCKER"))]))]), vec![ELOOP]);
    // an unknown expression is refused
    assert_eq!(apply(&mut rs, &[(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("filter", "DOCKER", &[ex("osf", |_| {})]))]), vec![EOPNOTSUPP]);
    // flush FORWARD, then DOCKER may go
    let mut fl = Vec::new();
    put_str(&mut fl, NFTA_RULE_TABLE, "filter");
    put_str(&mut fl, NFTA_RULE_CHAIN, "FORWARD");
    assert!(apply(&mut rs, &[(NFT_MSG_DELRULE, 0, fl), (NFT_MSG_DELCHAIN, 0, d)]).is_empty());
}

// ----------------------------------------------------------------------
// evaluation
// ----------------------------------------------------------------------

struct Net;
impl Env for Net {
    fn addr_type(&self, ip: [u8; 4]) -> u32 {
        if ip == [10, 0, 2, 15] || ip == [172, 17, 0, 1] || ip[0] == 127 {
            eval::RTN_LOCAL
        } else {
            eval::RTN_UNICAST
        }
    }
    fn route_oif(&self, _ip: [u8; 4]) -> Option<If> {
        Some(If::named(2, "eth0", 1))
    }
}

fn tcp_seg(sp: u16, dp: u16, flags: u8) -> Vec<u8> {
    let mut s = vec![0u8; 20];
    s[0..2].copy_from_slice(&sp.to_be_bytes());
    s[2..4].copy_from_slice(&dp.to_be_bytes());
    s[12] = 0x50;
    s[13] = flags;
    s
}

fn pkt<'a>(hook: u32, src: [u8; 4], dst: [u8; 4], l4: &'a [u8], iif: Option<&str>, oif: Option<&str>) -> Pkt<'a> {
    Pkt { hook, src, dst, proto: 6, ttl: 64, l4, iif: iif.map(|n| If::named(3, n, 1)), oif: oif.map(|n| If::named(4, n, 1)), mark: 0, ct: Default::default(), v6: None }
}

fn ifname(n: &str) -> Vec<u8> {
    let mut v = n.as_bytes().to_vec();
    v.push(0);
    v
}

#[test]
fn drop_rule_drops_and_counts() {
    let mut rs = Ruleset::new();
    // nft add rule ip t1 out ip daddr 10.0.2.2 tcp dport 9 counter drop
    let e = apply(&mut rs, &[
        (NFT_MSG_NEWTABLE, NLM_F_CREATE, table("t1")),
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("t1", "out", Some((HOOK_OUTPUT, 0, "filter")), None)),
        (NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t1", "out", &[payload(1, 16, 4), cmp(0, &[10, 0, 2, 2]), meta(16), cmp(0, &[6]), payload(2, 2, 2), cmp(0, &9u16.to_be_bytes()), counter(), verdict(NF_DROP, None)])),
    ]);
    assert!(e.is_empty(), "{e:?}");
    let seg = tcp_seg(40000, 9, 2);
    let o = eval::hook(&mut rs, &pkt(HOOK_OUTPUT, [10, 0, 2, 15], [10, 0, 2, 2], &seg, None, Some("eth0")), true, &Net);
    assert_eq!(o.verdict, Verdict::Drop);
    let seg2 = tcp_seg(40000, 80, 2);
    let o = eval::hook(&mut rs, &pkt(HOOK_OUTPUT, [10, 0, 2, 15], [10, 0, 2, 2], &seg2, None, Some("eth0")), true, &Net);
    assert_eq!(o.verdict, Verdict::Accept);
    // another hook: not this chain's
    let o = eval::hook(&mut rs, &pkt(HOOK_INPUT, [10, 0, 2, 2], [10, 0, 2, 2], &seg, Some("eth0"), None), true, &Net);
    assert_eq!(o.verdict, Verdict::Accept);
    let ctr = rs.tables[0].chains[0].rules[0].exprs.iter().find(|e| matches!(e.op, crate::nft::expr::Op::Counter)).unwrap();
    assert_eq!((ctr.packets, ctr.bytes), (1, 40));
}

#[test]
fn docker_forward_rules() {
    // the recorded iptables-nft commands, then packets through the forward hook
    let mut rs = Ruleset::new();
    rs.gen = first_gen("ipt01.txt");
    for n in 1..=8 {
        replay(&mut rs, &format!("ipt{n:02}.txt"));
    }
    // FORWARD: policy DROP; -o docker0 ct state related,established accept
    let seg = tcp_seg(80, 40000, 0x12);
    let mut p = pkt(HOOK_FORWARD, [93, 184, 216, 34], [172, 17, 0, 2], &seg, Some("eth0"), Some("docker0"));
    assert_eq!(eval::hook(&mut rs, &p, false, &Net).verdict, Verdict::Drop, "untracked: dropped by the policy");
    p.ct.state = crate::nft::expr::CT_ESTABLISHED;
    assert_eq!(eval::hook(&mut rs, &p, false, &Net).verdict, Verdict::Accept);
    // nat POSTROUTING: -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE (first packet only)
    let syn = tcp_seg(40000, 80, 2);
    let p = pkt(HOOK_POSTROUTING, [172, 17, 0, 2], [93, 184, 216, 34], &syn, Some("docker0"), Some("eth0"));
    let o = eval::hook(&mut rs, &p, true, &Net);
    assert_eq!(o.verdict, Verdict::Accept);
    assert_eq!(o.nat.map(|n| n.kind), Some(2));
    let p = pkt(HOOK_POSTROUTING, [172, 17, 0, 2], [172, 17, 0, 3], &syn, Some("docker0"), Some("docker0"));
    assert_eq!(eval::hook(&mut rs, &p, true, &Net).nat, None, "to the bridge: no masquerade");
    assert_eq!(eval::hook(&mut rs, &pkt(HOOK_POSTROUTING, [172, 17, 0, 2], [1, 1, 1, 1], &syn, Some("docker0"), Some("eth0")), false, &Net).nat, None, "not the first packet");
    // nat PREROUTING: -m addrtype --dst-type LOCAL -j DOCKER; DOCKER: ! -i docker0 -p tcp --dport 8080 -j DNAT --to 172.17.0.2:80
    let s8080 = tcp_seg(5555, 8080, 2);
    let o = eval::hook(&mut rs, &pkt(HOOK_PREROUTING, [10, 0, 2, 2], [10, 0, 2, 15], &s8080, Some("eth0"), None), true, &Net);
    assert_eq!(o.nat, Some(NatReq { kind: 1, addr: Some(([172, 17, 0, 2], [172, 17, 0, 2])), ports: Some((80, 80)), flags: 3 }));
    let o = eval::hook(&mut rs, &pkt(HOOK_PREROUTING, [10, 0, 2, 2], [10, 0, 2, 99], &s8080, Some("eth0"), None), true, &Net);
    assert_eq!(o.nat, None, "not a local address");
}

// ----------------------------------------------------------------------
// conntrack and NAT
// ----------------------------------------------------------------------

#[test]
fn masquerade_keeps_port_and_reverses() {
    let mut t = Table::new();
    let out = Tuple { proto: 6, src: [172, 17, 0, 2], dst: [10, 0, 2, 2], sp: 40000, dp: 80 };
    let f = t.find_or_new(out, 0, false, false).unwrap();
    assert!(f.new);
    assert!(t.set_nat(f.id, &NatReq { kind: 2, ..Default::default() }, [10, 0, 2, 15], &|_, _, _| false));
    t.seen(f, Some(2), 0);
    let w = t.wanted(f).unwrap();
    assert_eq!((w.src, w.sp, w.dst, w.dp), ([10, 0, 2, 15], 40000, [10, 0, 2, 2], 80));
    // the reply comes back to 10.0.2.15:40000 and goes to 172.17.0.2:40000
    let back = Tuple { proto: 6, src: [10, 0, 2, 2], dst: [10, 0, 2, 15], sp: 80, dp: 40000 };
    let r = t.find(&back, 1).unwrap();
    assert_eq!(r.dir, 1);
    assert_eq!(t.view(r).state, crate::nft::expr::CT_ESTABLISHED);
    let w = t.wanted(r).unwrap();
    assert_eq!((w.dst, w.dp, w.src, w.sp), ([172, 17, 0, 2], 40000, [10, 0, 2, 2], 80));
    // a second container with the same source port gets another port
    let out2 = Tuple { proto: 6, src: [172, 17, 0, 3], dst: [10, 0, 2, 2], sp: 40000, dp: 80 };
    let f2 = t.find_or_new(out2, 2, false, false).unwrap();
    assert!(t.set_nat(f2.id, &NatReq { kind: 2, ..Default::default() }, [10, 0, 2, 15], &|_, _, _| false));
    let w2 = t.wanted(f2).unwrap();
    assert_eq!(w2.src, [10, 0, 2, 15]);
    assert_ne!(w2.sp, 40000);
    assert!((32768..=60999).contains(&w2.sp));
    // a port a local socket holds is not taken either
    let out3 = Tuple { proto: 17, src: [172, 17, 0, 4], dst: [10, 0, 2, 3], sp: 5353, dp: 53 };
    let f3 = t.find_or_new(out3, 2, false, false).unwrap();
    assert!(t.set_nat(f3.id, &NatReq { kind: 2, ..Default::default() }, [10, 0, 2, 15], &|_, p, port| p == 17 && port == 5353));
    assert_ne!(t.wanted(f3).unwrap().sp, 5353);
}

#[test]
fn dnat_and_icmp_echo() {
    let mut t = Table::new();
    let inb = Tuple { proto: 6, src: [10, 0, 2, 2], dst: [10, 0, 2, 15], sp: 5555, dp: 8080 };
    let f = t.find_or_new(inb, 0, false, false).unwrap();
    assert!(t.set_nat(f.id, &NatReq { kind: 1, addr: Some(([172, 17, 0, 2], [172, 17, 0, 2])), ports: Some((80, 80)), flags: 3 }, [0; 4], &|_, _, _| false));
    let w = t.wanted(f).unwrap();
    assert_eq!((w.dst, w.dp), ([172, 17, 0, 2], 80));
    t.seen(f, Some(2), 0);
    let back = Tuple { proto: 6, src: [172, 17, 0, 2], dst: [10, 0, 2, 2], sp: 80, dp: 5555 };
    let r = t.find(&back, 1).unwrap();
    let w = t.wanted(r).unwrap();
    assert_eq!((w.src, w.sp), ([10, 0, 2, 15], 8080));
    // ping through masquerade: the echo id is the "port"
    let mut req = vec![8u8, 0, 0, 0, 0x12, 0x34, 0, 1];
    req.extend_from_slice(&[0; 8]);
    let tq = Tuple::of([172, 17, 0, 2], [10, 0, 2, 2], 1, &req).unwrap();
    let f = t.find_or_new(tq, 0, false, false).unwrap();
    assert!(t.set_nat(f.id, &NatReq { kind: 2, ..Default::default() }, [10, 0, 2, 15], &|_, _, _| false));
    t.seen(f, None, 0);
    let mut rep = req.clone();
    rep[0] = 0;
    let tr = Tuple::of([10, 0, 2, 2], [10, 0, 2, 15], 1, &rep).unwrap();
    let r = t.find(&tr, 1).unwrap();
    assert_eq!(r.dir, 1);
    assert_eq!(t.wanted(r).unwrap().dst, [172, 17, 0, 2]);
}

#[test]
fn conntrack_expires() {
    let mut t = Table::new();
    let u = Tuple { proto: 17, src: [1, 1, 1, 1], dst: [2, 2, 2, 2], sp: 1, dp: 2 };
    let f = t.find_or_new(u, 0, false, false).unwrap();
    t.seen(f, None, 0);
    assert!(t.find(&u, 29_000).is_some());
    assert!(t.find(&u, 31_000).is_none());
    assert_eq!(t.gc(31_000), 0);
}

// ----------------------------------------------------------------------
// the packet path: hooks, NAT rewrites, checksums
// ----------------------------------------------------------------------

use crate::nft::path::{self, Fw, Packet, PathEnv};

/// Namespace 0 of a Docker host: eth0 10.0.2.15 (index 2), docker0 172.17.0.1 (index 10).
struct Host;
impl Env for Host {
    fn addr_type(&self, ip: [u8; 4]) -> u32 {
        Net.addr_type(ip)
    }
    fn route_oif(&self, ip: [u8; 4]) -> Option<If> {
        Some(if ip[0] == 172 { If::named(10, "docker0", 1) } else { If::named(2, "eth0", 1) })
    }
}
impl PathEnv for Host {
    fn if_addr(&self, index: u32) -> [u8; 4] {
        if index == 2 { [10, 0, 2, 15] } else { [172, 17, 0, 1] }
    }
    fn local_port_used(&self, _ip: [u8; 4], proto: u8, port: u16) -> bool {
        proto == 6 && port == 41000
    }
}

fn tcp_with_sum(src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16, flags: u8) -> Vec<u8> {
    let mut s = tcp_seg(sp, dp, flags);
    s.extend_from_slice(b"GET /");
    path::fix_checksum(6, src, dst, &mut s);
    assert!(path::checksum_ok(6, src, dst, &s));
    s
}

fn docker_fw() -> Fw {
    let mut fw = Fw::new();
    fw.rules.gen = first_gen("ipt01.txt");
    for n in 1..=8 {
        replay(&mut fw.rules, &format!("ipt{n:02}.txt"));
    }
    fw.forward = true;
    fw
}

/// A container's packet through namespace 0: prerouting, forward, postrouting.
fn forward_out(fw: &mut Fw, p: &mut Packet, now: u64) -> bool {
    p.oif = Host.route_oif(p.dst);
    fw.prerouting(p, &Host, now) && fw.forward(p, &Host) && fw.postrouting(p, &Host, now)
}

#[test]
fn container_traffic_is_masqueraded_and_answered() {
    let mut fw = docker_fw();
    assert!(fw.active());
    // (Docker's `-i docker0 ! -o docker0 -j ACCEPT`, as nft: iifname "docker0" accept)
    let e = apply(&mut fw.rules, &[(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("filter", "FORWARD", &[meta(6), cmp(0, &ifname("docker0")), verdict(NF_ACCEPT, None)]))]);
    assert!(e.is_empty(), "{e:?}");
    let (c, web) = ([172, 17, 0, 2], [93, 184, 216, 34]);
    let syn = tcp_with_sum(c, web, 41000, 80, 2);
    let mut p = Packet { src: c, dst: web, proto: 6, ttl: 63, l4: syn, iif: Some(If::named(10, "docker0", 1)), ..Default::default() };
    assert!(forward_out(&mut fw, &mut p, 0), "the container's first packet goes out");
    assert_eq!(p.src, [10, 0, 2, 15], "masqueraded");
    let sp = u16::from_be_bytes([p.l4[0], p.l4[1]]);
    assert_ne!(sp, 41000, "a port a local socket holds is not taken");
    assert!(path::checksum_ok(6, p.src, p.dst, &p.l4), "checksum fixed");
    // the answer comes in by eth0 to 10.0.2.15:sp and goes on to the container
    let synack = tcp_with_sum(web, [10, 0, 2, 15], 80, sp, 0x12);
    let mut r = Packet { src: web, dst: [10, 0, 2, 15], proto: 6, ttl: 50, l4: synack, iif: Some(If::named(2, "eth0", 1)), ..Default::default() };
    assert!(fw.prerouting(&mut r, &Host, 1));
    assert_eq!(r.dst, c, "de-masqueraded");
    assert_eq!(u16::from_be_bytes([r.l4[2], r.l4[3]]), 41000);
    r.oif = Host.route_oif(r.dst);
    assert!(fw.forward(&mut r, &Host), "established: accepted by FORWARD");
    assert!(fw.postrouting(&mut r, &Host, 1));
    assert!(path::checksum_ok(6, r.src, r.dst, &r.l4));
    // the connection's next packet out keeps its translation
    let ack = tcp_with_sum(c, web, 41000, 80, 0x10);
    let mut p2 = Packet { src: c, dst: web, proto: 6, ttl: 63, l4: ack, iif: Some(If::named(10, "docker0", 1)), ..Default::default() };
    assert!(forward_out(&mut fw, &mut p2, 2));
    assert_eq!((p2.src, u16::from_be_bytes([p2.l4[0], p2.l4[1]])), ([10, 0, 2, 15], sp));
    // an unsolicited packet from outside to the container is dropped by FORWARD
    let stray = tcp_with_sum(web, c, 80, 5000, 2);
    let mut s = Packet { src: web, dst: c, proto: 6, ttl: 50, l4: stray, iif: Some(If::named(2, "eth0", 1)), ..Default::default() };
    assert!(fw.prerouting(&mut s, &Host, 3));
    s.oif = Host.route_oif(s.dst);
    assert!(!fw.forward(&mut s, &Host), "FORWARD policy drop");
}

#[test]
fn published_port_is_dnatted() {
    let mut fw = docker_fw();
    // the recorded DNAT rule: ! -i docker0 -p tcp --dport 8080 -> 172.17.0.2:80
    let from = [10, 0, 2, 2];
    let syn = tcp_with_sum(from, [10, 0, 2, 15], 5555, 8080, 2);
    let mut p = Packet { src: from, dst: [10, 0, 2, 15], proto: 6, ttl: 64, l4: syn, iif: Some(If::named(2, "eth0", 1)), ..Default::default() };
    assert!(fw.prerouting(&mut p, &Host, 0));
    assert_eq!((p.dst, u16::from_be_bytes([p.l4[2], p.l4[3]])), ([172, 17, 0, 2], 80));
    assert!(path::checksum_ok(6, p.src, p.dst, &p.l4));
}

#[test]
fn drop_in_output_and_udp_checksum() {
    let mut fw = Fw::new();
    let e = apply(&mut fw.rules, &[
        (NFT_MSG_NEWTABLE, NLM_F_CREATE, table("t")),
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("t", "o", Some((HOOK_OUTPUT, 0, "filter")), None)),
        (NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t", "o", &[payload(1, 16, 4), cmp(0, &[10, 0, 2, 2]), verdict(NF_DROP, None)])),
    ]);
    assert!(e.is_empty(), "{e:?}");
    let mut p = Packet { src: [10, 0, 2, 15], dst: [10, 0, 2, 2], proto: 1, ttl: 64, l4: vec![8, 0, 0, 0, 0, 1, 0, 1], ..Default::default() };
    assert!(!fw.output(&mut p, &Host, 0), "dropped");
    assert!(fw.ct.is_empty(), "the dropped packet's connection went");
    let mut p = Packet { src: [10, 0, 2, 15], dst: [10, 0, 2, 3], proto: 1, ttl: 64, l4: vec![8, 0, 0, 0, 0, 1, 0, 1], ..Default::default() };
    assert!(fw.output(&mut p, &Host, 0));
    // UDP: a datagram without a checksum keeps none; with one, 0 becomes 0xffff
    let mut u = vec![0, 53, 0, 53, 0, 9, 0, 0, 1];
    path::fix_checksum(17, [1, 2, 3, 4], [5, 6, 7, 8], &mut u);
    assert_eq!(&u[6..8], &[0, 0]);
    u[7] = 1;
    path::fix_checksum(17, [1, 2, 3, 4], [5, 6, 7, 8], &mut u);
    assert!(path::checksum_ok(17, [1, 2, 3, 4], [5, 6, 7, 8], &u));
}

// ----------------------------------------------------------------------
// review 1: loops, limits, conntrack corners
// ----------------------------------------------------------------------

use crate::nft::expr::Data;
use crate::nft::rules::Elem;

fn vmap_set(table: &str, name: &str) -> Vec<u8> {
    let mut b = Vec::new();
    put_str(&mut b, NFTA_SET_TABLE, table);
    put_str(&mut b, NFTA_SET_NAME, name);
    put_be32(&mut b, NFTA_SET_FLAGS, NFT_SET_MAP);
    put_be32(&mut b, NFTA_SET_KEY_TYPE, 7);
    put_be32(&mut b, NFTA_SET_KEY_LEN, 4);
    put_be32(&mut b, NFTA_SET_DATA_TYPE, 0xffff_ff00);
    put_be32(&mut b, NFTA_SET_DATA_LEN, 16);
    b
}

fn lookup(set: &str) -> Vec<u8> {
    ex("lookup", |o| {
        put_str(o, 1, set);
        put_be32(o, 2, 1);
        put_be32(o, 3, 0);
    })
}

fn vmap_elem(table: &str, set: &str, key: [u8; 4], code: i32, chain: &str) -> Vec<u8> {
    let mut b = Vec::new();
    put_str(&mut b, NFTA_SET_ELEM_LIST_TABLE, table);
    put_str(&mut b, NFTA_SET_ELEM_LIST_SET, set);
    put_nested(&mut b, NFTA_SET_ELEM_LIST_ELEMENTS, |o| {
        put_nested(o, NFTA_LIST_ELEM, |o| {
            put_nested(o, NFTA_SET_ELEM_KEY, |o| put(o, NFTA_DATA_VALUE, &key));
            crate::nft::expr::put_verdict(o, NFTA_SET_ELEM_DATA, code, &Some(String::from(chain)));
        });
    });
    b
}

fn input_pkt(src: [u8; 4], l4: &[u8]) -> Pkt<'_> {
    pkt(HOOK_INPUT, src, [10, 0, 2, 15], l4, Some("eth0"), None)
}

#[test]
fn verdict_map_goto_loop_is_refused_and_bounded() {
    let mut rs = Ruleset::new();
    let e = apply(&mut rs, &[
        (NFT_MSG_NEWTABLE, NLM_F_CREATE, table("t")),
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("t", "in", Some((HOOK_INPUT, 0, "filter")), None)),
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("t", "A", None, None)),
        (NFT_MSG_NEWSET, NLM_F_CREATE, vmap_set("t", "m")),
        (NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t", "in", &[verdict(NFT_JUMP, Some("A"))])),
        (NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t", "A", &[payload(1, 12, 4), lookup("m")])),
    ]);
    assert!(e.is_empty(), "{e:?}");
    // @m = { 1.2.3.4 : goto A } used in A: a loop, refused (before: accepted, and the first
    // such packet held the firewall for ever)
    assert_eq!(apply(&mut rs, &[(NFT_MSG_NEWSETELEM, NLM_F_CREATE, vmap_elem("t", "m", [1, 2, 3, 4], NFT_GOTO, "A"))]), vec![ELOOP]);
    assert!(rs.tables[0].sets[0].elems.is_empty());
    // a rule looking up a map whose elements already go to its chain: refused too
    let e = apply(&mut rs, &[
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("t", "B", None, None)),
        (NFT_MSG_NEWSET, NLM_F_CREATE, vmap_set("t", "m2")),
        (NFT_MSG_NEWSETELEM, NLM_F_CREATE, vmap_elem("t", "m2", [5, 6, 7, 8], NFT_GOTO, "B")),
    ]);
    assert!(e.is_empty(), "{e:?}");
    assert_eq!(apply(&mut rs, &[(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t", "B", &[payload(1, 12, 4), lookup("m2")]))]), vec![ELOOP]);
    // a loop that got in anyway (made by hand here) ends: the packet is dropped
    rs.tables[0].sets[0].elems.push(Elem { key: vec![1, 2, 3, 4], key_end: None, data: Some(Data::Verdict(NFT_GOTO, Some(String::from("A")))), flags: 0, userdata: None });
    let seg = tcp_seg(1, 2, 2);
    assert_eq!(eval::hook(&mut rs, &input_pkt([1, 2, 3, 4], &seg), true, &Net).verdict, Verdict::Drop);
    assert_eq!(eval::hook(&mut rs, &input_pkt([9, 9, 9, 9], &seg), true, &Net).verdict, Verdict::Accept);
}

#[test]
fn deep_fan_out_jumps_are_checked_quickly() {
    // 16 levels, each chain's rule jumping 30 times to the next: before, every path was
    // walked (30^15); now each chain once per depth
    let mut rs = Ruleset::new();
    let mut msgs = vec![(NFT_MSG_NEWTABLE, NLM_F_CREATE, table("t"))];
    for i in 0..16 {
        msgs.push((NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("t", &format!("c{i}"), None, None)));
    }
    for i in 0..15 {
        let next = format!("c{}", i + 1);
        let jumps: Vec<Vec<u8>> = (0..30).map(|_| verdict(NFT_JUMP, Some(&next))).collect();
        msgs.push((NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t", &format!("c{i}"), &jumps)));
    }
    let t0 = std::time::Instant::now();
    let e = apply(&mut rs, &msgs);
    assert!(e.is_empty(), "{e:?}");
    // the last level jumping back to the first: a loop, found as quickly
    let e = apply(&mut rs, &[(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t", "c15", &[verdict(NFT_JUMP, Some("c0"))]))]);
    assert_eq!(e, vec![ELOOP]);
    assert!(t0.elapsed().as_secs() < 5, "took {:?}", t0.elapsed());
}

#[test]
fn rule_set_budget() {
    let mut rs = Ruleset::new();
    rs.budget = 40;
    let mut msgs = vec![(NFT_MSG_NEWTABLE, NLM_F_CREATE, table("t")), (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("t", "c", None, None))];
    for _ in 0..30 {
        msgs.push((NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t", "c", &[counter()])));
    }
    let e = apply(&mut rs, &msgs);
    assert_eq!(e, vec![ENOMEM]);
    assert!(rs.tables.is_empty());
    msgs.truncate(10);
    assert!(apply(&mut rs, &msgs).is_empty());
    assert!(rs.spent > 0 && rs.spent <= 40, "{}", rs.spent);
}

#[test]
fn set_element_dump_is_split() {
    let mut rs = Ruleset::new();
    let mut s = Vec::new();
    put_str(&mut s, NFTA_SET_TABLE, "t");
    put_str(&mut s, NFTA_SET_NAME, "s");
    put_be32(&mut s, NFTA_SET_KEY_LEN, 4);
    assert!(apply(&mut rs, &[(NFT_MSG_NEWTABLE, NLM_F_CREATE, table("t")), (NFT_MSG_NEWSET, NLM_F_CREATE, s)]).is_empty());
    for i in 0..5000u32 {
        rs.tables[0].sets[0].elems.push(Elem { key: i.to_be_bytes().to_vec(), key_end: None, data: None, flags: 0, userdata: None });
    }
    let mut q = Vec::new();
    put_msg(&mut q, T | NFT_MSG_GETSETELEM as u16, NLM_F_REQUEST | NLM_F_DUMP, 5, 0, NFPROTO_IPV4, 0, |o| {
        put_str(o, NFTA_SET_ELEM_LIST_TABLE, "t");
        put_str(o, NFTA_SET_ELEM_LIST_SET, "s");
    });
    let mut out = Vec::new();
    rs.request(&q, &admin(), &mut out);
    let msgs = messages(&out);
    assert!(msgs.len() > 2, "{}", msgs.len());
    let mut n = 0;
    for m in &msgs {
        if Hdr::parse(m).unwrap().ty == T | NFT_MSG_NEWSETELEM as u16 {
            let a = attrs(&m[20..]);
            let list = find(&a, NFTA_SET_ELEM_LIST_ELEMENTS).unwrap();
            n += attrs(list).len();
        }
    }
    assert_eq!(n, 5000);
}

#[test]
fn conntrack_full_evicts_unanswered() {
    let mut t = Table::new();
    for i in 0..crate::nft::ct::MAX_CONNS as u32 {
        let u = Tuple { proto: 17, src: [10, 0, (i >> 8) as u8, i as u8], dst: [2, 2, 2, 2], sp: 1, dp: 2 };
        assert!(t.find_or_new(u, 0, false, false).is_some());
    }
    // full of connections nobody answered: the oldest go (a batch of them) for the new one
    let x = Tuple { proto: 17, src: [11, 0, 0, 1], dst: [2, 2, 2, 2], sp: 1, dp: 2 };
    assert!(t.find_or_new(x, 1, false, false).is_some());
    assert_eq!(t.conns.len(), crate::nft::ct::MAX_CONNS - crate::nft::ct::EVICT_BATCH + 1);
    for i in 0..crate::nft::ct::EVICT_BATCH as u32 - 1 {
        assert!(t.find_or_new(Tuple { proto: 17, src: [13, 0, 0, i as u8], dst: [2, 2, 2, 2], sp: 1, dp: 2 }, 1, false, false).is_some());
    }
    assert_eq!(t.conns.len(), crate::nft::ct::MAX_CONNS);
    // all answered (assured): no room, no new one
    let ids: Vec<u32> = t.conns.keys().copied().collect();
    for id in ids {
        let f = crate::nft::ct::Found { id, dir: 0, new: false };
        t.seen(f, None, 1);
        t.seen(crate::nft::ct::Found { id, dir: 1, new: false }, None, 1);
        t.seen(f, None, 1);
    }
    let y = Tuple { proto: 17, src: [12, 0, 0, 1], dst: [2, 2, 2, 2], sp: 1, dp: 2 };
    assert!(t.find_or_new(y, 2, false, false).is_none());
    // review 2: the host's own connections still have their reserve
    assert!(t.find_or_new(y, 2, false, true).is_some());
}

#[test]
fn conntrack_reply_counts_once_confirmed_and_syn_reopens() {
    let mut t = Table::new();
    let o = Tuple { proto: 6, src: [172, 17, 0, 2], dst: [1, 1, 1, 1], sp: 40000, dp: 80 };
    let f = t.find_or_new(o, 0, true, false).unwrap();
    // a packet of the reply direction before the first was accepted: not an answer
    let r = t.find(&o.invert(), 0).unwrap();
    assert_eq!(t.view(r).state, crate::nft::expr::CT_NEW);
    t.seen(r, Some(0x12), 0);
    assert_eq!(t.view(f).state, crate::nft::expr::CT_NEW);
    t.seen(f, Some(2), 0);
    assert_eq!(t.view(r).state, crate::nft::expr::CT_ESTABLISHED);
    // reset, then a new SYN on the same tuple: a new connection
    t.seen(f, Some(4), 1);
    let again = t.find_or_new(o, 2, true, false).unwrap();
    assert!(again.new);
    assert_ne!(again.id, f.id);
    // a segment that is no SYN keeps the closed one
    t.seen(again, Some(4), 3);
    assert!(!t.find_or_new(o, 4, false, false).unwrap().new);
}

#[test]
fn dnat_keeps_its_port() {
    let mut t = Table::new();
    // one connection already has 172.17.0.2:80 <- 10.0.2.2:5555
    let a = Tuple { proto: 6, src: [10, 0, 2, 2], dst: [10, 0, 2, 15], sp: 5555, dp: 8080 };
    let fa = t.find_or_new(a, 0, true, false).unwrap();
    let to = NatReq { kind: 1, addr: Some(([172, 17, 0, 2], [172, 17, 0, 2])), ports: Some((80, 80)), flags: 3 };
    assert!(t.set_nat(fa.id, &to, [0; 4], &|_, _, _| false));
    // the same client port to another published address mapping to the same backend: the
    // backend's tuple is taken; destination NAT takes no other port
    let b = Tuple { proto: 6, src: [10, 0, 2, 2], dst: [10, 0, 2, 16], sp: 5555, dp: 8080 };
    let fb = t.find_or_new(b, 0, true, false).unwrap();
    assert!(!t.set_nat(fb.id, &to, [0; 4], &|_, _, _| false));
}

// ----------------------------------------------------------------------
// review 2
// ----------------------------------------------------------------------

#[test]
fn a_batch_that_lowers_the_cost_passes_any_budget() {
    let mut rs = Ruleset::new();
    let mut msgs = vec![(NFT_MSG_NEWTABLE, NLM_F_CREATE, table("t")), (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("t", "c", None, None))];
    for _ in 0..10 {
        msgs.push((NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t", "c", &[counter()])));
    }
    assert!(apply(&mut rs, &msgs).is_empty());
    // the others took the overall budget: a flush still goes, a new rule does not
    rs.budget = 1;
    assert_eq!(apply(&mut rs, &[(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t", "c", &[counter()]))]), vec![ENOMEM]);
    let mut fl = Vec::new();
    put_str(&mut fl, NFTA_RULE_TABLE, "t");
    put_str(&mut fl, NFTA_RULE_CHAIN, "c");
    assert!(apply(&mut rs, &[(NFT_MSG_DELRULE, 0, fl)]).is_empty());
    assert!(rs.tables[0].chains[0].rules.is_empty());
}

#[test]
fn deep_goto_chains_are_not_too_deep() {
    // 24 levels of goto (no frame each, as the run counts): accepted; 17 of jump: refused
    let mut rs = Ruleset::new();
    let mut msgs = vec![(NFT_MSG_NEWTABLE, NLM_F_CREATE, table("t"))];
    for i in 0..25 {
        msgs.push((NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("t", &format!("g{i}"), None, None)));
    }
    for i in 0..24 {
        msgs.push((NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t", &format!("g{i}"), &[verdict(NFT_GOTO, Some(&format!("g{}", i + 1)))])));
    }
    let e = apply(&mut rs, &msgs);
    assert!(e.is_empty(), "{e:?}");
    let mut msgs = Vec::new();
    for i in 0..18 {
        msgs.push((NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("t", &format!("j{i}"), None, None)));
    }
    for i in 0..17 {
        msgs.push((NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t", &format!("j{i}"), &[verdict(NFT_JUMP, Some(&format!("j{}", i + 1)))])));
    }
    assert_eq!(apply(&mut rs, &msgs), vec![ELOOP]);
    assert!(!rs.tables[0].chains.iter().any(|c| c.name == "j0"), "the batch went as a whole");
}

#[test]
fn anonymous_sets_go_with_their_rule() {
    let mut rs = Ruleset::new();
    let mut s = Vec::new();
    put_str(&mut s, NFTA_SET_TABLE, "t");
    put_str(&mut s, NFTA_SET_NAME, "__set%d");
    put_be32(&mut s, NFTA_SET_FLAGS, NFT_SET_ANONYMOUS);
    put_be32(&mut s, NFTA_SET_KEY_LEN, 4);
    let e = apply(&mut rs, &[
        (NFT_MSG_NEWTABLE, NLM_F_CREATE, table("t")),
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("t", "c", None, None)),
        (NFT_MSG_NEWSET, NLM_F_CREATE, s),
        (NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("t", "c", &[payload(1, 12, 4), ex("lookup", |o| {
            put_str(o, 1, "__set0");
            put_be32(o, 2, 1);
        })])),
    ]);
    assert!(e.is_empty(), "{e:?}");
    assert_eq!(rs.tables[0].sets.len(), 1);
    let before = rs.spent;
    let mut fl = Vec::new();
    put_str(&mut fl, NFTA_RULE_TABLE, "t");
    put_str(&mut fl, NFTA_RULE_CHAIN, "c");
    assert!(apply(&mut rs, &[(NFT_MSG_DELRULE, 0, fl)]).is_empty());
    assert!(rs.tables[0].sets.is_empty(), "the rule's anonymous set went with it");
    assert!(rs.spent < before);
}

#[test]
fn untracked_protocols_are_not_dropped_by_masquerade() {
    let mut fw = docker_fw();
    let e = apply(&mut fw.rules, &[(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("filter", "FORWARD", &[meta(6), cmp(0, &ifname("docker0")), verdict(NF_ACCEPT, None)]))]);
    assert!(e.is_empty(), "{e:?}");
    // GRE (47) from a container: no tuple, not tracked, goes out (untranslated) as before
    let mut p = Packet { src: [172, 17, 0, 2], dst: [93, 184, 216, 34], proto: 47, ttl: 63, l4: vec![0; 8], iif: Some(If::named(10, "docker0", 1)), ..Default::default() };
    assert!(forward_out(&mut fw, &mut p, 0));
    assert!(p.ct.is_none());
}

// w27-m review 2: IPv6 packets through the input chains of an inet table (`eval::hook6`)
fn udp_dg(sp: u16, dp: u16) -> Vec<u8> {
    let mut s = vec![0u8; 12];
    s[0..2].copy_from_slice(&sp.to_be_bytes());
    s[2..4].copy_from_slice(&dp.to_be_bytes());
    s[4..6].copy_from_slice(&12u16.to_be_bytes());
    s
}

fn pkt6<'a>(src6: [u8; 16], dst6: [u8; 16], l4: &'a [u8], state: u32) -> Pkt<'a> {
    let mut p = pkt(HOOK_INPUT, [169, 254, 0, 1], [224, 0, 0, 251], l4, Some("eth0"), None);
    p.proto = 17;
    p.ttl = 255;
    p.v6 = Some((src6, dst6));
    p.ct.state = state;
    p
}

#[test]
fn inet_ruleset_sees_ipv6_as_ipv6() {
    // table inet filter { chain input { type filter hook input priority 0; policy drop;
    //   ct state established,related accept
    //   meta nfproto ipv4 ip protocol udp counter drop     (nft's form of `ip protocol udp drop`)
    //   meta nfproto ipv6 udp dport 5353 accept
    //   ip6 nexthdr udp ip6 saddr fe80::/10 udp dport 5354 accept
    //   meta protocol ip6 udp dport 5355 accept } }
    let mut rs = Ruleset::new();
    let ct_state = ex("ct", |o| {
        put_be32(o, 2, 0);
        put_be32(o, 1, 1);
    });
    let est_rel = ex("bitwise", |o| {
        put_be32(o, 1, 1);
        put_be32(o, 2, 1);
        put_be32(o, 3, 4);
        value(o, 4, &(crate::nft::expr::CT_ESTABLISHED | crate::nft::expr::CT_RELATED).to_ne_bytes());
        value(o, 5, &[0; 4]);
    });
    let fe80_10 = ex("bitwise", |o| {
        put_be32(o, 1, 1);
        put_be32(o, 2, 1);
        put_be32(o, 3, 2);
        value(o, 4, &[0xff, 0xc0]);
        value(o, 5, &[0; 2]);
    });
    let dport = |p: u16| [payload(2, 2, 2), cmp(0, &p.to_be_bytes())];
    let e = apply(&mut rs, &[
        (NFT_MSG_NEWTABLE, NLM_F_CREATE, table("filter")),
        (NFT_MSG_NEWCHAIN, NLM_F_CREATE, chain("filter", "input", Some((HOOK_INPUT, 0, "filter")), Some(NF_DROP))),
        (NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("filter", "input", &[ct_state, est_rel, cmp(1, &[0; 4]), verdict(NF_ACCEPT, None)])),
        (NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("filter", "input", &[meta(15), cmp(0, &[NFPROTO_IPV4]), payload(1, 9, 1), cmp(0, &[17]), counter(), verdict(NF_DROP, None)])),
        (NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("filter", "input", &[&[meta(15), cmp(0, &[NFPROTO_IPV6]), meta(16), cmp(0, &[17])][..], &dport(5353)[..], &[verdict(NF_ACCEPT, None)][..]].concat())),
        (NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("filter", "input", &[&[payload(1, 6, 1), cmp(0, &[17]), payload(1, 8, 2), fe80_10, cmp(0, &[0xfe, 0x80])][..], &dport(5354)[..], &[verdict(NF_ACCEPT, None)][..]].concat())),
        (NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, rule("filter", "input", &[&[meta(1), cmp(0, &[0x86, 0xdd])][..], &dport(5355)[..], &[verdict(NF_ACCEPT, None)][..]].concat())),
    ]);
    assert!(e.is_empty(), "{e:?}");
    rs.tables[0].family = NFPROTO_INET;
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0xff, 0xfe, 0, 0, 1];
    let global = [0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mdns = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
    let new = crate::nft::expr::CT_NEW;
    let at = |p: u16| udp_dg(5353, p);
    // `ip protocol udp drop` does not see IPv6; `meta nfproto ipv6` does
    assert!(eval::hook6(&mut rs, &pkt6(ll, mdns, &at(5353), new), &Net), "IPv6 mDNS accepted");
    // the IPv6 header: next header and source prefix
    assert!(eval::hook6(&mut rs, &pkt6(ll, mdns, &at(5354), new), &Net));
    assert!(!eval::hook6(&mut rs, &pkt6(global, mdns, &at(5354), new), &Net), "not fe80::/10");
    // meta protocol is 0x86dd
    assert!(eval::hook6(&mut rs, &pkt6(global, mdns, &at(5355), new), &Net));
    // the policy
    assert!(!eval::hook6(&mut rs, &pkt6(ll, mdns, &at(9999), new), &Net));
    // ct state when the view says established (local_accept6 always says new: IPv6 is not tracked)
    assert!(eval::hook6(&mut rs, &pkt6(global, mdns, &at(9999), crate::nft::expr::CT_ESTABLISHED), &Net));
    let drops = rs.tables[0].chains[0].rules[1].exprs.iter().find(|e| matches!(e.op, crate::nft::expr::Op::Counter)).unwrap().packets;
    assert_eq!(drops, 0, "the IPv4 rule never matched");
    // an IPv4 datagram meets `ip protocol udp drop`
    let d4 = at(5353);
    let mut p4 = pkt6(ll, mdns, &d4, new);
    p4.v6 = None;
    assert_eq!(eval::hook(&mut rs, &p4, true, &Net).verdict, Verdict::Drop);
}
