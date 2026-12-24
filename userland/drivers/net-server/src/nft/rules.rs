//! # The nf_tables rule set of a network namespace (w26-k)
//!
//! Tables (each of one family) hold chains, sets and their elements; chains hold rules;
//! a base chain hangs on a hook (prerouting, input, forward, output, postrouting) with a
//! priority, a type (filter, nat, route) and a policy. Changes come in batches
//! (`NFNL_MSG_BATCH_BEGIN` ... `END`): every message of a batch is applied to a copy, and the
//! copy becomes the rule set only when all of them succeeded (Linux's transaction: a batch
//! is all or nothing); each success moves the generation on. Reads (`GETTABLE`,
//! `GETCHAIN`, `GETRULE`, `GETSET`, `GETSETELEM`, `GETGEN`, dumps or single objects) are
//! answered from the rule set as it is.
//!
//! The replies have Linux's shape (what libnftnl parses: the same attributes in the same
//! order, `NLM_F_MULTI` dumps ended by `NLMSG_DONE`, errors carrying the request,
//! acknowledgements only the header, `res_id` the generation's low 16 bits), so `nft` and
//! `iptables-nft` list what they wrote. Not here: object and flowtable types (their dumps
//! are empty, adding one is `EOPNOTSUPP`), multicast change notices (`nft monitor`), per-set
//! expressions and timeouts, `NLM_F_NONREC`.

use alloc::string::String;
use alloc::vec::Vec;

use super::expr::{self, Data, Expr};
use super::wire::*;

/// The base hook of a chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hook {
    pub num: u32,
    pub prio: i32,
    /// `filter`, `nat` or `route`.
    pub kind: String,
    pub dev: Option<String>,
}

/// A rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub handle: u64,
    pub exprs: Vec<Expr>,
    pub userdata: Option<Vec<u8>>,
}

/// A chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    pub name: String,
    pub handle: u64,
    pub hook: Option<Hook>,
    /// `NF_ACCEPT` or `NF_DROP` (base chains).
    pub policy: i32,
    pub flags: u32,
    pub rules: Vec<Rule>,
    pub userdata: Option<Vec<u8>>,
    /// Packets and bytes through a base chain.
    pub packets: u64,
    pub bytes: u64,
    /// The chain was made (or updated) with NFTA_CHAIN_COUNTERS: Linux dumps the
    /// counters only then (`basechain->stats`).
    pub stats: bool,
}

/// A set element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Elem {
    pub key: Vec<u8>,
    pub key_end: Option<Vec<u8>>,
    pub data: Option<Data>,
    pub flags: u32,
    pub userdata: Option<Vec<u8>>,
}

/// A set (or map).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Set {
    pub name: String,
    pub handle: u64,
    pub flags: u32,
    pub key_type: u32,
    pub key_len: u32,
    pub data_type: Option<u32>,
    pub data_len: Option<u32>,
    pub policy: Option<u32>,
    pub desc: Option<Vec<u8>>,
    pub userdata: Option<Vec<u8>>,
    pub obj_type: Option<u32>,
    pub elems: Vec<Elem>,
}

/// A table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    pub name: String,
    pub family: u8,
    pub flags: u32,
    pub handle: u64,
    pub chains: Vec<Chain>,
    pub sets: Vec<Set>,
    pub userdata: Option<Vec<u8>>,
    /// The next chain, rule or set handle.
    next: u64,
}

/// A namespace's rule set.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Ruleset {
    pub tables: Vec<Table>,
    /// The generation (moves on with every committed batch).
    pub gen: u32,
    next_table: u64,
    /// Review 1: the hooks base chains are on (bit `1 << hook`; dormant tables and other
    /// families' not), kept with every committed batch: the packet path's quick test.
    hook_mask: u32,
    /// w27-m review 2: an input base chain of an IPv6 or inet table exists (not dormant),
    /// kept with every committed batch: IPv6 on the link looks at the rules only then.
    in6: bool,
    /// Review 1: how much this rule set may cost ([`Ruleset::cost`]; 0: [`MAX_COST_NS`]), set
    /// by the caller from what the other namespaces use.
    pub budget: usize,
    /// Review 1: what it costs now.
    pub spent: usize,
}

/// Review 1: the most a namespace's rule set may cost ([`Ruleset::cost`]: about one unit per
/// expression, set element or 64 bytes kept); a batch beyond fails with ENOMEM, as a
/// memory-limited Linux does. Docker's own rules cost a few hundred.
pub const MAX_COST_NS: usize = 65536;

/// Review 1: the most all namespaces' rule sets but the first's together may cost (review 2:
/// the first namespace, the host's, has [`MAX_COST_NS`] of its own besides).
pub const MAX_COST_ALL: usize = 262144;

/// Who asks.
#[derive(Clone, Copy, Debug, Default)]
pub struct Caller {
    /// Holds `CAP_NET_ADMIN` over the namespace (changes need it).
    pub admin: bool,
    /// Process ID (`NFTA_GEN_PROC_PID`).
    pub pid: u32,
    /// The socket's port (replies carry it).
    pub port: u32,
}

/// The ids a batch gave the objects it made (`NFTA_CHAIN_ID`, `NFTA_SET_ID`, `NFTA_RULE_ID`).
#[derive(Default)]
struct Ids {
    chains: Vec<(u32, u8, String, String)>,
    sets: Vec<(u32, u8, String, String)>,
    rules: Vec<(u32, u8, String, String, u64)>,
}

fn opt_raw(a: &[(u16, &[u8])], ty: u16) -> Option<Vec<u8>> {
    find(a, ty).map(|v| v.to_vec())
}

fn name_of(a: &[(u16, &[u8])], ty: u16) -> Result<String, i32> {
    let n = string(find(a, ty).ok_or(EINVAL)?);
    if n.is_empty() {
        return Err(EINVAL);
    }
    if n.len() >= NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    Ok(n)
}

/// Whether a table of family `t` is listed for a request of family `want` (`UNSPEC`: all).
fn fam_ok(want: u8, t: u8) -> bool {
    want == NFPROTO_UNSPEC || want == t
}

impl Ruleset {
    pub const fn new() -> Ruleset {
        Ruleset { tables: Vec::new(), gen: 0, next_table: 1, hook_mask: 0, in6: false, budget: 0, spent: 0 }
    }

    /// Whether any base chain exists (packets need no look otherwise).
    pub fn active(&self) -> bool {
        self.hook_mask != 0
    }

    /// Review 1: whether a base chain of an IPv4 table is on hook `hook` (cached).
    pub fn on_hook(&self, hook: u32) -> bool {
        hook < 32 && self.hook_mask & (1 << hook) != 0
    }

    /// w27-m review 2: whether an IPv6 or inet table has an input base chain (cached).
    pub fn on_input6(&self) -> bool {
        self.in6
    }

    fn in6_now(&self) -> bool {
        self.tables.iter().filter(|t| t.flags & NFT_TABLE_F_DORMANT == 0 && (t.family == NFPROTO_IPV6 || t.family == NFPROTO_INET)).any(|t| t.chains.iter().any(|c| c.hook.as_ref().is_some_and(|h| h.num == HOOK_INPUT && h.kind != "nat")))
    }

    /// The hooks base chains are on, as [`Ruleset::hook_mask`] keeps them.
    fn hooks_now(&self) -> u32 {
        let mut m = 0u32;
        for t in self.tables.iter().filter(|t| t.flags & NFT_TABLE_F_DORMANT == 0 && (t.family == NFPROTO_IPV4 || t.family == NFPROTO_INET)) {
            for c in &t.chains {
                if let Some(h) = c.hook.as_ref().filter(|h| h.num < 32) {
                    m |= 1 << h.num;
                }
            }
        }
        m
    }

    /// Review 1: what this rule set costs (about one unit per chain, rule, expression or set
    /// element, and one per 64 bytes they keep).
    pub fn cost(&self) -> usize {
        let b = |n: usize| n / 64;
        let mut c = 0;
        for t in &self.tables {
            c += 1 + b(t.userdata.as_ref().map_or(0, |u| u.len()));
            for ch in &t.chains {
                c += 1 + b(ch.userdata.as_ref().map_or(0, |u| u.len()));
                for r in &ch.rules {
                    c += 1 + b(r.userdata.as_ref().map_or(0, |u| u.len()));
                    for x in &r.exprs {
                        c += 1 + b(x.raw.len());
                    }
                }
            }
            for s in &t.sets {
                c += 1 + b(s.desc.as_ref().map_or(0, |u| u.len()) + s.userdata.as_ref().map_or(0, |u| u.len()));
                for e in &s.elems {
                    c += 1 + b(e.key.len() + e.key_end.as_ref().map_or(0, |k| k.len()) + e.userdata.as_ref().map_or(0, |u| u.len()));
                }
            }
        }
        c
    }

    fn table(&self, fam: u8, name: &str) -> Option<usize> {
        self.tables.iter().position(|t| t.family == fam && t.name == name)
    }

    fn table_of(&self, fam: u8, a: &[(u16, &[u8])], ty: u16) -> Result<usize, i32> {
        let n = name_of(a, ty)?;
        self.table(fam, &n).ok_or(ENOENT)
    }

    /// Answers the messages of one datagram sent by `who`; the reply messages are appended
    /// to `out`. Returns whether the rule set changed.
    pub fn request(&mut self, data: &[u8], who: &Caller, out: &mut Vec<u8>) -> bool {
        let msgs = messages(data);
        let mut changed = false;
        let mut i = 0;
        while i < msgs.len() {
            let m = msgs[i];
            let h = Hdr::parse(m).unwrap();
            if h.ty == NFNL_MSG_BATCH_BEGIN {
                let end = msgs[i + 1..].iter().position(|x| Hdr::parse(x).is_some_and(|h| h.ty == NFNL_MSG_BATCH_END)).map(|p| i + 1 + p);
                let Some(end) = end else {
                    // (a batch without its end: Linux drops it)
                    put_error(out, m, who.port, EINVAL);
                    break;
                };
                changed |= self.batch(m, &msgs[i + 1..end], who, out);
                i = end + 1;
                continue;
            }
            let subsys = (h.ty >> 8) as u8;
            let ty = (h.ty & 0xFF) as u8;
            // review 1: every nfnetlink message needs CAP_NET_ADMIN over the namespace, reads
            // too (Linux's `nfnetlink_rcv_msg`: `nft list ruleset` as a user is EPERM; a
            // batch is refused as a whole below)
            if !who.admin {
                put_error(out, m, who.port, EPERM);
                i += 1;
                continue;
            }
            match subsys {
                NFNL_SUBSYS_NFTABLES if matches!(ty, NFT_MSG_GETTABLE | NFT_MSG_GETCHAIN | NFT_MSG_GETRULE | NFT_MSG_GETRULE_RESET | NFT_MSG_GETSET | NFT_MSG_GETSETELEM | NFT_MSG_GETGEN | NFT_MSG_GETOBJ | NFT_MSG_GETFLOWTABLE) => {
                    let r = self.get(ty, m, &h, who, out);
                    if r != 0 || h.flags & NLM_F_ACK != 0 && h.flags & NLM_F_DUMP != NLM_F_DUMP {
                        put_error(out, m, who.port, r);
                    }
                }
                NFNL_SUBSYS_NFTABLES => {
                    // a change outside a batch: a batch of its own
                    changed |= self.batch(&[], &msgs[i..i + 1], who, out);
                }
                NFNL_SUBSYS_NFT_COMPAT => compat(m, &h, who, out),
                _ => put_error(out, m, who.port, EOPNOTSUPP),
            }
            i += 1;
        }
        changed
    }

    /// Applies a batch (all or nothing).
    fn batch(&mut self, begin: &[u8], msgs: &[&[u8]], who: &Caller, out: &mut Vec<u8>) -> bool {
        if !begin.is_empty() {
            let b = &begin[16.min(begin.len())..];
            if b.len() >= 4 {
                let res = u16::from_be_bytes([b[2], b[3]]);
                if res != NFNL_SUBSYS_NFTABLES as u16 {
                    put_error(out, begin, who.port, EINVAL);
                    return false;
                }
                if let Some(g) = find(&attrs(&b[4..]), NFNL_BATCH_GENID).and_then(be32) {
                    if g != self.gen {
                        put_error(out, begin, who.port, ERESTART);
                        return false;
                    }
                }
            }
        }
        if msgs.is_empty() {
            return false;
        }
        if !who.admin {
            for m in msgs {
                put_error(out, m, who.port, EPERM);
            }
            return false;
        }
        let mut work = self.clone();
        let mut ids = Ids::default();
        let mut acks: Vec<(usize, i32)> = Vec::new();
        let mut echo: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut failed = false;
        for (k, m) in msgs.iter().enumerate() {
            let h = Hdr::parse(m).unwrap();
            let r = if (h.ty >> 8) as u8 != NFNL_SUBSYS_NFTABLES {
                EINVAL
            } else {
                match work.change((h.ty & 0xFF) as u8, m, &h, &mut ids) {
                    Ok(()) => 0,
                    Err(e) => e,
                }
            };
            if r != 0 {
                failed = true;
            }
            if r != 0 || h.flags & NLM_F_ACK != 0 {
                acks.push((k, r));
            }
            if r == 0 && h.flags & NLM_F_ECHO != 0 {
                echo.push((k, Vec::new()));
            }
        }
        // review 2: anonymous sets no rule looks up any more go (Linux drops them with their
        // rule; they kept counting against the budget)
        if !failed {
            for tb in work.tables.iter_mut() {
                let used: alloc::collections::BTreeSet<String> = tb.chains.iter().flat_map(|c| c.rules.iter().flat_map(|r| expr::sets_used(&r.exprs).map(String::from))).collect();
                tb.sets.retain(|s| s.flags & NFT_SET_ANONYMOUS == 0 || used.contains(&s.name));
            }
        }
        // review 2: a loop the batch made (a rule or a verdict-map element) is refused as a
        // whole, checked once for the batch (the last message answers ELOOP)
        if !failed && work.tables.iter().any(table_loops) {
            failed = true;
            let k = msgs.len() - 1;
            acks.retain(|x| x.0 != k);
            acks.push((k, ELOOP));
        }
        // review 1: a rule set beyond its budget is refused as a whole (the last message
        // answers ENOMEM); review 2: never a batch that costs no more than before
        if !failed {
            let budget = if self.budget == 0 { MAX_COST_NS } else { self.budget.min(MAX_COST_NS) };
            work.spent = work.cost();
            if work.spent > budget && work.spent > self.spent {
                failed = true;
                let k = msgs.len() - 1;
                acks.retain(|x| x.0 != k);
                acks.push((k, ENOMEM));
            }
        }
        if !failed {
            work.gen = work.gen.wrapping_add(1);
            work.hook_mask = work.hooks_now();
            work.in6 = work.in6_now();
            *self = work;
            for (k, buf) in echo.iter_mut() {
                self.echo(msgs[*k], who, buf);
            }
        }
        for (k, r) in &acks {
            put_error(out, msgs[*k], who.port, *r);
        }
        if !failed {
            for (_, buf) in &echo {
                out.extend_from_slice(buf);
            }
        }
        !failed
    }

    /// The object a successful echoed change made, as a notice (nft's `--echo`, and its way to
    /// learn the handles it got).
    fn echo(&self, m: &[u8], who: &Caller, out: &mut Vec<u8>) {
        let h = Hdr::parse(m).unwrap();
        let fam = m.get(16).copied().unwrap_or(0);
        let a = attrs(&m[20.min(m.len())..]);
        let res = self.res();
        let ty = (h.ty & 0xFF) as u8;
        match ty {
            NFT_MSG_NEWTABLE => {
                if let Ok(t) = self.table_of(fam, &a, NFTA_TABLE_NAME) {
                    self.put_table(out, &self.tables[t], NLM_F_ECHO, h.seq, who.port, res);
                }
            }
            NFT_MSG_NEWCHAIN => {
                if let (Ok(t), Ok(n)) = (self.table_of(fam, &a, NFTA_CHAIN_TABLE), name_of(&a, NFTA_CHAIN_NAME)) {
                    let tb = &self.tables[t];
                    if let Some(c) = tb.chains.iter().find(|c| c.name == n) {
                        self.put_chain(out, tb, c, NLM_F_ECHO, h.seq, who.port, res);
                    }
                }
            }
            NFT_MSG_NEWRULE => {
                // the rule just made: the one with the table's newest handle in that chain
                if let (Ok(t), Ok(n)) = (self.table_of(fam, &a, NFTA_RULE_TABLE), name_of(&a, NFTA_RULE_CHAIN)) {
                    let tb = &self.tables[t];
                    if let Some(c) = tb.chains.iter().find(|c| c.name == n) {
                        if let Some((i, _)) = c.rules.iter().enumerate().max_by_key(|(_, r)| r.handle) {
                            self.put_rule(out, tb, c, i, NLM_F_ECHO | NLM_F_APPEND, h.seq, who.port, res);
                        }
                    }
                }
            }
            NFT_MSG_NEWSET => {
                if let Ok(t) = self.table_of(fam, &a, NFTA_SET_TABLE) {
                    let tb = &self.tables[t];
                    if let Some(s) = tb.sets.iter().max_by_key(|s| s.handle) {
                        self.put_set(out, tb, s, NLM_F_ECHO, h.seq, who.port, res);
                    }
                }
            }
            _ => {}
        }
    }

    fn res(&self) -> u16 {
        (self.gen & 0xFFFF) as u16
    }

    // ------------------------------------------------------------------
    // changes
    // ------------------------------------------------------------------

    fn change(&mut self, ty: u8, m: &[u8], h: &Hdr, ids: &mut Ids) -> Result<(), i32> {
        if m.len() < 20 {
            return Err(EINVAL);
        }
        let fam = m[16];
        let a = attrs(&m[20..]);
        match ty {
            NFT_MSG_NEWTABLE => self.new_table(fam, &a, h.flags),
            NFT_MSG_DELTABLE | NFT_MSG_DESTROYTABLE => self.del_table(fam, &a, ty == NFT_MSG_DESTROYTABLE),
            NFT_MSG_NEWCHAIN => self.new_chain(fam, &a, h.flags, ids),
            NFT_MSG_DELCHAIN | NFT_MSG_DESTROYCHAIN => self.del_chain(fam, &a, ty == NFT_MSG_DESTROYCHAIN),
            NFT_MSG_NEWRULE => self.new_rule(fam, &a, h.flags, ids),
            NFT_MSG_DELRULE | NFT_MSG_DESTROYRULE => self.del_rule(fam, &a, ty == NFT_MSG_DESTROYRULE),
            NFT_MSG_NEWSET => self.new_set(fam, &a, h.flags, ids),
            NFT_MSG_DELSET | NFT_MSG_DESTROYSET => self.del_set(fam, &a, ty == NFT_MSG_DESTROYSET),
            NFT_MSG_NEWSETELEM => self.set_elems(fam, &a, h.flags, ids, true, false),
            NFT_MSG_DELSETELEM | NFT_MSG_DESTROYSETELEM => self.set_elems(fam, &a, h.flags, ids, false, ty == NFT_MSG_DESTROYSETELEM),
            _ => Err(EOPNOTSUPP),
        }
    }

    fn new_table(&mut self, fam: u8, a: &[(u16, &[u8])], flags: u16) -> Result<(), i32> {
        if !matches!(fam, NFPROTO_IPV4 | NFPROTO_IPV6 | NFPROTO_INET | NFPROTO_ARP | NFPROTO_BRIDGE | NFPROTO_NETDEV) {
            return Err(EAFNOSUPPORT_I32);
        }
        let name = name_of(a, NFTA_TABLE_NAME)?;
        let tflags = find(a, NFTA_TABLE_FLAGS).and_then(be32).unwrap_or(0);
        if tflags & !(NFT_TABLE_F_DORMANT | NFT_TABLE_F_OWNER) != 0 {
            return Err(EOPNOTSUPP);
        }
        if let Some(t) = self.table(fam, &name) {
            if flags & NLM_F_EXCL != 0 {
                return Err(EEXIST);
            }
            if flags & NLM_F_REPLACE != 0 {
                return Err(EOPNOTSUPP);
            }
            if find(a, NFTA_TABLE_FLAGS).is_some() {
                self.tables[t].flags = tflags;
            }
            return Ok(());
        }
        if self.tables.len() >= 256 {
            return Err(ENOSPC);
        }
        let handle = self.next_table;
        self.next_table += 1;
        self.tables.push(Table { name, family: fam, flags: tflags, handle, chains: Vec::new(), sets: Vec::new(), userdata: opt_raw(a, NFTA_TABLE_USERDATA), next: 1 });
        Ok(())
    }

    fn del_table(&mut self, fam: u8, a: &[(u16, &[u8])], destroy: bool) -> Result<(), i32> {
        let name = find(a, NFTA_TABLE_NAME).map(string);
        let handle = find(a, NFTA_TABLE_HANDLE).and_then(be64);
        if name.is_none() && handle.is_none() {
            // `nft flush ruleset`: every table of the family (all with UNSPEC)
            self.tables.retain(|t| !fam_ok(fam, t.family));
            return Ok(());
        }
        let at = self.tables.iter().position(|t| t.family == fam && (name.as_deref() == Some(t.name.as_str()) || handle == Some(t.handle)));
        match at {
            Some(i) => {
                self.tables.remove(i);
                Ok(())
            }
            None if destroy => Ok(()),
            None => Err(ENOENT),
        }
    }

    fn new_chain(&mut self, fam: u8, a: &[(u16, &[u8])], flags: u16, ids: &mut Ids) -> Result<(), i32> {
        let t = self.table_of(fam, a, NFTA_CHAIN_TABLE)?;
        let handle = find(a, NFTA_CHAIN_HANDLE).and_then(be64);
        let name = find(a, NFTA_CHAIN_NAME).map(string);
        let hook = match find(a, NFTA_CHAIN_HOOK) {
            Some(hb) => {
                let ha = attrs(hb);
                let num = find(&ha, NFTA_HOOK_HOOKNUM).and_then(be32).ok_or(EINVAL)?;
                let prio = find(&ha, NFTA_HOOK_PRIORITY).and_then(be32).ok_or(EINVAL)? as i32;
                let kind = find(a, NFTA_CHAIN_TYPE).map(string).unwrap_or_else(|| String::from("filter"));
                if !matches!(kind.as_str(), "filter" | "nat" | "route") {
                    return Err(EOPNOTSUPP);
                }
                if matches!(fam, NFPROTO_IPV4 | NFPROTO_IPV6 | NFPROTO_INET) {
                    if num > HOOK_POSTROUTING {
                        return Err(EOPNOTSUPP);
                    }
                    if kind == "nat" && num == HOOK_FORWARD {
                        return Err(EOPNOTSUPP);
                    }
                    if kind == "route" && num != HOOK_OUTPUT {
                        return Err(EOPNOTSUPP);
                    }
                }
                Some(Hook { num, prio, kind, dev: find(&ha, NFTA_HOOK_DEV).map(string) })
            }
            None => None,
        };
        let policy = match find(a, NFTA_CHAIN_POLICY).and_then(be32) {
            Some(p) if p as i32 == NF_ACCEPT || p as i32 == NF_DROP => Some(p as i32),
            Some(_) => return Err(EINVAL),
            None => None,
        };
        let tb = &mut self.tables[t];
        // an existing chain (by handle, or by name): its policy, counters, name change
        let found = match handle {
            Some(hd) => Some(tb.chains.iter().position(|c| c.handle == hd).ok_or(ENOENT)?),
            None => match &name {
                Some(n) => tb.chains.iter().position(|c| &c.name == n),
                None => return Err(EINVAL),
            },
        };
        if let Some(c) = found {
            if flags & NLM_F_EXCL != 0 && handle.is_none() {
                return Err(EEXIST);
            }
            if flags & NLM_F_REPLACE != 0 {
                return Err(EOPNOTSUPP);
            }
            let ch = &mut tb.chains[c];
            if let Some(hk) = &hook {
                match &ch.hook {
                    Some(old) if old.num == hk.num && old.prio == hk.prio && old.kind == hk.kind => {}
                    _ => return Err(EOPNOTSUPP), // (a chain's hook cannot change)
                }
            }
            if let Some(p) = policy {
                if ch.hook.is_none() {
                    return Err(EOPNOTSUPP);
                }
                ch.policy = p;
            }
            if ch.hook.is_some() && find(a, NFTA_CHAIN_COUNTERS).is_some() {
                ch.stats = true;
            }
            if let (Some(_), Some(n)) = (handle, &name) {
                if n != &ch.name {
                    let n = n.clone();
                    if n.len() >= NAME_MAX {
                        return Err(ENAMETOOLONG);
                    }
                    if tb.chains.iter().any(|c| c.name == n) {
                        return Err(EEXIST);
                    }
                    let old = core::mem::replace(&mut tb.chains[c].name, n.clone());
                    rename_targets(tb, &old, &n);
                }
            }
            if let Some(id) = find(a, NFTA_CHAIN_ID).and_then(be32) {
                ids.chains.push((id, fam, tb.name.clone(), tb.chains[c].name.clone()));
            }
            return Ok(());
        }
        let name = name.ok_or(EINVAL)?;
        if name.len() >= NAME_MAX {
            return Err(ENAMETOOLONG);
        }
        if tb.chains.len() >= 4096 {
            return Err(ENOSPC);
        }
        let stats = hook.is_some() && find(a, NFTA_CHAIN_COUNTERS).is_some();
        let ch = Chain { name: name.clone(), handle: tb.next, flags: if hook.is_some() { NFT_CHAIN_BASE } else { 0 } | find(a, NFTA_CHAIN_FLAGS).and_then(be32).unwrap_or(0) & !NFT_CHAIN_BASE, policy: policy.unwrap_or(NF_ACCEPT), hook, rules: Vec::new(), userdata: opt_raw(a, NFTA_CHAIN_USERDATA), packets: 0, bytes: 0, stats };
        tb.next += 1;
        tb.chains.push(ch);
        if let Some(id) = find(a, NFTA_CHAIN_ID).and_then(be32) {
            ids.chains.push((id, fam, tb.name.clone(), name));
        }
        Ok(())
    }

    fn del_chain(&mut self, fam: u8, a: &[(u16, &[u8])], destroy: bool) -> Result<(), i32> {
        let t = match self.table_of(fam, a, NFTA_CHAIN_TABLE) {
            Ok(t) => t,
            Err(ENOENT) if destroy => return Ok(()),
            Err(e) => return Err(e),
        };
        let tb = &mut self.tables[t];
        let name = find(a, NFTA_CHAIN_NAME).map(string);
        let handle = find(a, NFTA_CHAIN_HANDLE).and_then(be64);
        let Some(c) = tb.chains.iter().position(|c| Some(&c.name) == name.as_ref() || Some(c.handle) == handle) else {
            return if destroy { Ok(()) } else { Err(ENOENT) };
        };
        let cname = tb.chains[c].name.clone();
        // (referenced by a jump from another chain: busy; its own rules go with it)
        let referenced = tb.chains.iter().enumerate().any(|(i, ch)| i != c && ch.rules.iter().any(|r| expr::targets(&r.exprs).any(|x| x == cname)))
            || tb.sets.iter().any(|s| s.elems.iter().any(|e| matches!(&e.data, Some(Data::Verdict(_, Some(x))) if *x == cname)));
        if referenced {
            return Err(EBUSY);
        }
        tb.chains.remove(c);
        Ok(())
    }

    fn new_rule(&mut self, fam: u8, a: &[(u16, &[u8])], flags: u16, ids: &mut Ids) -> Result<(), i32> {
        let t = self.table_of(fam, a, NFTA_RULE_TABLE)?;
        let chain = match find(a, NFTA_RULE_CHAIN) {
            Some(c) => string(c),
            None => {
                let id = find(a, NFTA_RULE_CHAIN_ID).and_then(be32).ok_or(EINVAL)?;
                ids.chains.iter().find(|x| x.0 == id).map(|x| x.3.clone()).ok_or(ENOENT)?
            }
        };
        let tname = self.tables[t].name.clone();
        let chain_ids = |id: u32| ids.chains.iter().find(|x| x.0 == id && x.1 == fam && x.2 == tname).map(|x| x.3.clone());
        let mut exprs = Vec::new();
        if let Some(list) = find(a, NFTA_RULE_EXPRESSIONS) {
            for (ty, e) in attrs(list) {
                if ty != NFTA_LIST_ELEM {
                    return Err(EINVAL);
                }
                if exprs.len() >= 128 {
                    return Err(E2BIG);
                }
                exprs.push(expr::parse(e, fam, &chain_ids)?);
            }
        }
        // (review 1: a rule must fit one attribute when dumped: 16-bit lengths)
        if exprs.iter().map(|x: &Expr| x.raw.len() + 8).sum::<usize>() > 60000 {
            return Err(E2BIG);
        }
        let tb = &mut self.tables[t];
        // the sets it looks up (a set of this batch by its id)
        for e in exprs.iter_mut() {
            if let expr::Op::Lookup { set, set_id, .. } = &mut e.op {
                if !tb.sets.iter().any(|s| s.name == *set) {
                    let by_id = set_id.and_then(|id| ids.sets.iter().find(|x| x.0 == id && x.1 == fam && x.2 == tb.name).map(|x| x.3.clone()));
                    *set = by_id.ok_or(ENOENT)?;
                }
            }
        }
        let c = tb.chains.iter().position(|c| c.name == chain).ok_or(ENOENT)?;
        // jumps go to existing regular chains of the table, not to itself
        for target in expr::targets(&exprs) {
            match tb.chains.iter().find(|x| x.name == target) {
                Some(x) if x.hook.is_some() => return Err(EOPNOTSUPP),
                Some(_) if target == chain => return Err(ELOOP),
                Some(_) => {}
                None => return Err(ENOENT),
            }
        }
        let handle = find(a, NFTA_RULE_HANDLE).and_then(be64);
        let position = find(a, NFTA_RULE_POSITION).and_then(be64);
        let position_id = find(a, NFTA_RULE_POSITION_ID).and_then(be32);
        let rule = Rule { handle: tb.next, exprs, userdata: opt_raw(a, NFTA_RULE_USERDATA) };
        let rules = &mut tb.chains[c].rules;
        if rules.len() >= 65536 {
            return Err(ENOSPC);
        }
        if flags & NLM_F_REPLACE != 0 {
            let hd = handle.ok_or(EINVAL)?;
            let i = rules.iter().position(|r| r.handle == hd).ok_or(ENOENT)?;
            rules[i] = rule;
        } else {
            let pos = match (position, position_id) {
                (Some(p), _) => Some(rules.iter().position(|r| r.handle == p).ok_or(ENOENT)?),
                (None, Some(pid)) => {
                    let hd = ids.rules.iter().find(|x| x.0 == pid).map(|x| x.4).ok_or(ENOENT)?;
                    Some(rules.iter().position(|r| r.handle == hd).ok_or(ENOENT)?)
                }
                (None, None) => None,
            };
            match (pos, flags & NLM_F_APPEND != 0) {
                (Some(i), true) => rules.insert(i + 1, rule),
                (Some(i), false) => rules.insert(i, rule),
                (None, true) => rules.push(rule),
                (None, false) => rules.insert(0, rule),
            }
        }
        if let Some(id) = find(a, NFTA_RULE_ID).and_then(be32) {
            ids.rules.push((id, fam, tb.name.clone(), chain, tb.next));
        }
        tb.next += 1;
        Ok(())
    }

    fn del_rule(&mut self, fam: u8, a: &[(u16, &[u8])], destroy: bool) -> Result<(), i32> {
        let t = match self.table_of(fam, a, NFTA_RULE_TABLE) {
            Ok(t) => t,
            Err(ENOENT) if destroy => return Ok(()),
            Err(EINVAL) if find(a, NFTA_RULE_TABLE).is_none() => {
                // every rule of the family
                for tb in self.tables.iter_mut().filter(|t| fam_ok(fam, t.family)) {
                    for c in tb.chains.iter_mut() {
                        c.rules.clear();
                    }
                }
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let tb = &mut self.tables[t];
        let Some(chain) = find(a, NFTA_RULE_CHAIN).map(string) else {
            for c in tb.chains.iter_mut() {
                c.rules.clear();
            }
            return Ok(());
        };
        let Some(c) = tb.chains.iter().position(|c| c.name == chain) else {
            return if destroy { Ok(()) } else { Err(ENOENT) };
        };
        let rules = &mut tb.chains[c].rules;
        match find(a, NFTA_RULE_HANDLE).and_then(be64) {
            Some(hd) => match rules.iter().position(|r| r.handle == hd) {
                Some(i) => {
                    rules.remove(i);
                    Ok(())
                }
                None if destroy => Ok(()),
                None => Err(ENOENT),
            },
            None => {
                rules.clear();
                Ok(())
            }
        }
    }

    fn new_set(&mut self, fam: u8, a: &[(u16, &[u8])], flags: u16, ids: &mut Ids) -> Result<(), i32> {
        let t = self.table_of(fam, a, NFTA_SET_TABLE)?;
        let mut name = name_of(a, NFTA_SET_NAME)?;
        let tb = &mut self.tables[t];
        let sflags = find(a, NFTA_SET_FLAGS).and_then(be32).unwrap_or(0);
        if sflags & (NFT_SET_TIMEOUT | NFT_SET_EVAL | NFT_SET_OBJECT) != 0 {
            return Err(EOPNOTSUPP);
        }
        let key_len = find(a, NFTA_SET_KEY_LEN).and_then(be32).ok_or(EINVAL)?;
        if key_len == 0 || key_len > 64 {
            return Err(EINVAL);
        }
        if name.contains("%d") {
            let n = (0..1024).find(|i| !tb.sets.iter().any(|s| s.name == name.replace("%d", &alloc::format!("{}", i)))).ok_or(ENOSPC)?;
            name = name.replace("%d", &alloc::format!("{}", n));
        } else if let Some(s) = tb.sets.iter().position(|s| s.name == name) {
            if flags & NLM_F_EXCL != 0 {
                return Err(EEXIST);
            }
            if let Some(id) = find(a, NFTA_SET_ID).and_then(be32) {
                ids.sets.push((id, fam, tb.name.clone(), tb.sets[s].name.clone()));
            }
            return Ok(());
        }
        if tb.sets.len() >= 4096 {
            return Err(ENOSPC);
        }
        let data_len = find(a, NFTA_SET_DATA_LEN).and_then(be32);
        if sflags & NFT_SET_MAP != 0 && find(a, NFTA_SET_DATA_TYPE).is_none() {
            return Err(EINVAL);
        }
        tb.sets.push(Set {
            name: name.clone(),
            handle: tb.next,
            flags: sflags,
            key_type: find(a, NFTA_SET_KEY_TYPE).and_then(be32).unwrap_or(0),
            key_len,
            data_type: find(a, NFTA_SET_DATA_TYPE).and_then(be32),
            data_len,
            policy: find(a, NFTA_SET_POLICY).and_then(be32),
            desc: opt_raw(a, NFTA_SET_DESC),
            userdata: opt_raw(a, NFTA_SET_USERDATA),
            obj_type: find(a, NFTA_SET_OBJ_TYPE).and_then(be32),
            elems: Vec::new(),
        });
        tb.next += 1;
        if let Some(id) = find(a, NFTA_SET_ID).and_then(be32) {
            ids.sets.push((id, fam, tb.name.clone(), name));
        }
        Ok(())
    }

    fn del_set(&mut self, fam: u8, a: &[(u16, &[u8])], destroy: bool) -> Result<(), i32> {
        let t = match self.table_of(fam, a, NFTA_SET_TABLE) {
            Ok(t) => t,
            Err(ENOENT) if destroy => return Ok(()),
            Err(e) => return Err(e),
        };
        let tb = &mut self.tables[t];
        let name = find(a, NFTA_SET_NAME).map(string);
        let handle = find(a, NFTA_SET_HANDLE).and_then(be64);
        let Some(s) = tb.sets.iter().position(|s| Some(&s.name) == name.as_ref() || Some(s.handle) == handle) else {
            return if destroy { Ok(()) } else { Err(ENOENT) };
        };
        let sname = tb.sets[s].name.clone();
        if tb.chains.iter().any(|c| c.rules.iter().any(|r| expr::sets_used(&r.exprs).any(|x| x == sname))) {
            return Err(EBUSY);
        }
        tb.sets.remove(s);
        Ok(())
    }

    fn set_elems(&mut self, fam: u8, a: &[(u16, &[u8])], flags: u16, ids: &mut Ids, add: bool, destroy: bool) -> Result<(), i32> {
        let t = self.table_of(fam, a, NFTA_SET_ELEM_LIST_TABLE)?;
        let tname = self.tables[t].name.clone();
        let name = match find(a, NFTA_SET_ELEM_LIST_SET).map(string) {
            Some(n) if self.tables[t].sets.iter().any(|s| s.name == n) => n,
            other => {
                let id = find(a, NFTA_SET_ELEM_LIST_SET_ID).and_then(be32);
                match id.and_then(|id| ids.sets.iter().find(|x| x.0 == id && x.1 == fam && x.2 == tname).map(|x| x.3.clone())) {
                    Some(n) => n,
                    None if other.is_none() => return Err(EINVAL),
                    None => return Err(ENOENT),
                }
            }
        };
        let tb = &mut self.tables[t];
        let chains: Vec<(String, bool)> = tb.chains.iter().map(|c| (c.name.clone(), c.hook.is_some())).collect();
        let s = tb.sets.iter_mut().find(|s| s.name == name).unwrap();
        let Some(list) = find(a, NFTA_SET_ELEM_LIST_ELEMENTS) else {
            if add {
                return Ok(());
            }
            s.elems.clear(); // (a flush)
            return Ok(());
        };
        let chain_ids = |id: u32| ids.chains.iter().find(|x| x.0 == id && x.1 == fam && x.2 == tname).map(|x| x.3.clone());
        for (_, e) in attrs(list) {
            let ea = attrs(e);
            let key = match parse_value(find(&ea, NFTA_SET_ELEM_KEY).ok_or(EINVAL)?) {
                Some(k) if k.len() == s.key_len as usize || s.flags & NFT_SET_CONCAT != 0 => k,
                _ => return Err(EINVAL),
            };
            let key_end = match find(&ea, NFTA_SET_ELEM_KEY_END) {
                Some(b) => Some(parse_value(b).ok_or(EINVAL)?),
                None => None,
            };
            let eflags = find(&ea, NFTA_SET_ELEM_FLAGS).and_then(be32).unwrap_or(0);
            let data = match find(&ea, NFTA_SET_ELEM_DATA) {
                Some(b) if s.flags & NFT_SET_MAP != 0 => {
                    let d = expr::parse_data(b, &chain_ids)?;
                    if let Data::Verdict(_, Some(c)) = &d {
                        match chains.iter().find(|x| &x.0 == c) {
                            Some((_, true)) => return Err(EOPNOTSUPP),
                            Some(_) => {}
                            None => return Err(ENOENT),
                        }
                    }
                    Some(d)
                }
                Some(_) => return Err(EINVAL),
                None if s.flags & NFT_SET_MAP != 0 && eflags & NFT_SET_ELEM_INTERVAL_END == 0 => return Err(EINVAL),
                None => None,
            };
            let at = s.elems.iter().position(|x| x.key == key && (x.flags & NFT_SET_ELEM_INTERVAL_END) == (eflags & NFT_SET_ELEM_INTERVAL_END));
            if add {
                match at {
                    Some(_) if flags & NLM_F_EXCL != 0 => return Err(EEXIST),
                    Some(i) => s.elems[i] = Elem { key, key_end, data, flags: eflags, userdata: opt_raw(&ea, NFTA_SET_ELEM_USERDATA) },
                    None => {
                        if s.elems.len() >= 65536 {
                            return Err(ENOSPC);
                        }
                        s.elems.push(Elem { key, key_end, data, flags: eflags, userdata: opt_raw(&ea, NFTA_SET_ELEM_USERDATA) });
                    }
                }
            } else {
                match at {
                    Some(i) => {
                        s.elems.remove(i);
                    }
                    None if destroy => {}
                    None => return Err(ENOENT),
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // reads
    // ------------------------------------------------------------------

    fn get(&mut self, ty: u8, m: &[u8], h: &Hdr, who: &Caller, out: &mut Vec<u8>) -> i32 {
        if m.len() < 20 {
            return EINVAL;
        }
        let fam = m[16];
        let a = attrs(&m[20..]);
        let dump = h.flags & NLM_F_DUMP == NLM_F_DUMP;
        let res = self.res();
        let seq = h.seq;
        let port = who.port;
        let multi = if dump { NLM_F_MULTI } else { 0 };
        match ty {
            NFT_MSG_GETGEN => {
                put_msg(out, (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_NEWGEN as u16, 0, seq, port, NFPROTO_UNSPEC, res, |o| {
                    put_be32(o, NFTA_GEN_ID, self.gen);
                    put_be32(o, NFTA_GEN_PROC_PID, who.pid);
                    put_str(o, NFTA_GEN_PROC_NAME, "hydra");
                });
                0
            }
            NFT_MSG_GETTABLE => {
                if dump {
                    for t in self.tables.iter().filter(|t| fam_ok(fam, t.family)) {
                        self.put_table(out, t, multi, seq, port, res);
                    }
                    put_done(out, seq, port);
                    return 0;
                }
                match self.table_of(fam, &a, NFTA_TABLE_NAME) {
                    Ok(t) => {
                        self.put_table(out, &self.tables[t], 0, seq, port, res);
                        0
                    }
                    Err(e) => e,
                }
            }
            NFT_MSG_GETCHAIN => {
                let tname = find(&a, NFTA_CHAIN_TABLE).map(string);
                if dump {
                    for t in self.tables.iter().filter(|t| fam_ok(fam, t.family) && tname.as_ref().map_or(true, |n| *n == t.name)) {
                        for c in &t.chains {
                            self.put_chain(out, t, c, multi, seq, port, res);
                        }
                    }
                    put_done(out, seq, port);
                    return 0;
                }
                let Ok(t) = self.table_of(fam, &a, NFTA_CHAIN_TABLE) else { return ENOENT };
                let t = &self.tables[t];
                let name = find(&a, NFTA_CHAIN_NAME).map(string);
                match t.chains.iter().find(|c| Some(&c.name) == name.as_ref()) {
                    Some(c) => {
                        self.put_chain(out, t, c, 0, seq, port, res);
                        0
                    }
                    None => ENOENT,
                }
            }
            NFT_MSG_GETRULE | NFT_MSG_GETRULE_RESET => {
                let tname = find(&a, NFTA_RULE_TABLE).map(string);
                let cname = find(&a, NFTA_RULE_CHAIN).map(string);
                if dump {
                    if let (Some(tn), _) = (&tname, &cname) {
                        if !self.tables.iter().any(|t| fam_ok(fam, t.family) && t.name == *tn) {
                            return ENOENT;
                        }
                    }
                    for t in self.tables.iter().filter(|t| fam_ok(fam, t.family) && tname.as_ref().map_or(true, |n| *n == t.name)) {
                        for c in t.chains.iter().filter(|c| cname.as_ref().map_or(true, |n| *n == c.name)) {
                            for i in 0..c.rules.len() {
                                self.put_rule(out, t, c, i, multi | NLM_F_APPEND, seq, port, res);
                            }
                        }
                    }
                    put_done(out, seq, port);
                } else {
                    let Ok(t) = self.table_of(fam, &a, NFTA_RULE_TABLE) else { return ENOENT };
                    let tb = &self.tables[t];
                    let Some(c) = tb.chains.iter().find(|c| Some(&c.name) == cname.as_ref()) else { return ENOENT };
                    let hd = find(&a, NFTA_RULE_HANDLE).and_then(be64);
                    let Some(i) = c.rules.iter().position(|r| Some(r.handle) == hd) else { return ENOENT };
                    self.put_rule(out, tb, c, i, NLM_F_APPEND, seq, port, res);
                }
                if ty == NFT_MSG_GETRULE_RESET {
                    for t in self.tables.iter_mut().filter(|t| fam_ok(fam, t.family) && tname.as_ref().map_or(true, |n| *n == t.name)) {
                        for c in t.chains.iter_mut().filter(|c| cname.as_ref().map_or(true, |n| *n == c.name)) {
                            for r in c.rules.iter_mut() {
                                for e in r.exprs.iter_mut() {
                                    e.packets = 0;
                                    e.bytes = 0;
                                }
                            }
                        }
                    }
                }
                0
            }
            NFT_MSG_GETSET => {
                let tname = find(&a, NFTA_SET_TABLE).map(string);
                if dump {
                    for t in self.tables.iter().filter(|t| fam_ok(fam, t.family) && tname.as_ref().map_or(true, |n| *n == t.name)) {
                        for s in &t.sets {
                            self.put_set(out, t, s, multi, seq, port, res);
                        }
                    }
                    put_done(out, seq, port);
                    return 0;
                }
                let Ok(t) = self.table_of(fam, &a, NFTA_SET_TABLE) else { return ENOENT };
                let tb = &self.tables[t];
                let name = find(&a, NFTA_SET_NAME).map(string);
                match tb.sets.iter().find(|s| Some(&s.name) == name.as_ref()) {
                    Some(s) => {
                        self.put_set(out, tb, s, 0, seq, port, res);
                        0
                    }
                    None => ENOENT,
                }
            }
            NFT_MSG_GETSETELEM => {
                let Ok(t) = self.table_of(fam, &a, NFTA_SET_ELEM_LIST_TABLE) else { return ENOENT };
                let tb = &self.tables[t];
                let name = find(&a, NFTA_SET_ELEM_LIST_SET).map(string);
                let Some(s) = tb.sets.iter().find(|s| Some(&s.name) == name.as_ref()) else { return ENOENT };
                // (review 1: in messages of at most about 3 KiB of elements each, as Linux fills
                // a dump's buffer: one nest's length is 16 bits)
                let all: Vec<&Elem> = s.elems.iter().rev().collect();
                let mut at = 0;
                while at < all.len() {
                    let mut end = at;
                    let mut size = 0;
                    while end < all.len() && (end == at || size < 3072) {
                        let mut one = Vec::new();
                        put_nested(&mut one, NFTA_LIST_ELEM, |o| put_elem(o, all[end]));
                        size += one.len();
                        end += 1;
                    }
                    put_msg(out, (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_NEWSETELEM as u16, multi, seq, port, tb.family, res, |o| {
                        put_str(o, NFTA_SET_ELEM_LIST_TABLE, &tb.name);
                        put_str(o, NFTA_SET_ELEM_LIST_SET, &s.name);
                        put_nested(o, NFTA_SET_ELEM_LIST_ELEMENTS, |o| {
                            for e in &all[at..end] {
                                put_nested(o, NFTA_LIST_ELEM, |o| put_elem(o, e));
                            }
                        });
                    });
                    at = end;
                }
                if dump {
                    put_done(out, seq, port);
                }
                0
            }
            NFT_MSG_GETOBJ | NFT_MSG_GETFLOWTABLE => {
                if dump {
                    put_done(out, seq, port);
                    0
                } else {
                    ENOENT
                }
            }
            _ => EOPNOTSUPP,
        }
    }

    fn put_table(&self, out: &mut Vec<u8>, t: &Table, flags: u16, seq: u32, port: u32, res: u16) {
        let uses = (t.chains.len() + t.sets.len()) as u32;
        put_msg(out, (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_NEWTABLE as u16, flags, seq, port, t.family, res, |o| {
            put_str(o, NFTA_TABLE_NAME, &t.name);
            put_be32(o, NFTA_TABLE_FLAGS, t.flags);
            put_be32(o, NFTA_TABLE_USE, uses);
            put_be64(o, NFTA_TABLE_HANDLE, t.handle);
            if let Some(u) = &t.userdata {
                put(o, NFTA_TABLE_USERDATA, u);
            }
        });
    }

    fn put_chain(&self, out: &mut Vec<u8>, t: &Table, c: &Chain, flags: u16, seq: u32, port: u32, res: u16) {
        let refs = t.chains.iter().flat_map(|x| x.rules.iter()).flat_map(|r| expr::targets(&r.exprs)).filter(|x| *x == c.name).count()
            + t.sets.iter().flat_map(|s| s.elems.iter()).filter(|e| matches!(&e.data, Some(Data::Verdict(_, Some(x))) if *x == c.name)).count();
        let uses = refs as u32 + c.rules.len() as u32;
        put_msg(out, (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_NEWCHAIN as u16, flags, seq, port, t.family, res, |o| {
            put_str(o, NFTA_CHAIN_TABLE, &t.name);
            put_be64(o, NFTA_CHAIN_HANDLE, c.handle);
            put_str(o, NFTA_CHAIN_NAME, &c.name);
            if let Some(h) = &c.hook {
                put_nested(o, NFTA_CHAIN_HOOK, |o| {
                    put_be32(o, NFTA_HOOK_HOOKNUM, h.num);
                    put_be32(o, NFTA_HOOK_PRIORITY, h.prio as u32);
                    if let Some(d) = &h.dev {
                        put_str(o, NFTA_HOOK_DEV, d);
                    }
                });
                put_be32(o, NFTA_CHAIN_POLICY, c.policy as u32);
                put_str(o, NFTA_CHAIN_TYPE, &h.kind);
                if c.stats {
                    put_nested(o, NFTA_CHAIN_COUNTERS, |o| {
                        put_be64(o, NFTA_COUNTER_PACKETS, c.packets);
                        put_be64(o, NFTA_COUNTER_BYTES, c.bytes);
                    });
                }
                put_be32(o, NFTA_CHAIN_FLAGS, c.flags);
            } else if c.flags != 0 {
                put_be32(o, NFTA_CHAIN_FLAGS, c.flags);
            }
            put_be32(o, NFTA_CHAIN_USE, uses);
            if let Some(u) = &c.userdata {
                put(o, NFTA_CHAIN_USERDATA, u);
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn put_rule(&self, out: &mut Vec<u8>, t: &Table, c: &Chain, i: usize, flags: u16, seq: u32, port: u32, res: u16) {
        let r = &c.rules[i];
        put_msg(out, (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_NEWRULE as u16, flags, seq, port, t.family, res, |o| {
            put_str(o, NFTA_RULE_TABLE, &t.name);
            put_str(o, NFTA_RULE_CHAIN, &c.name);
            put_be64(o, NFTA_RULE_HANDLE, r.handle);
            if i > 0 {
                put_be64(o, NFTA_RULE_POSITION, c.rules[i - 1].handle);
            }
            put_nested(o, NFTA_RULE_EXPRESSIONS, |o| {
                for e in &r.exprs {
                    expr::encode(o, e);
                }
            });
            if let Some(u) = &r.userdata {
                put(o, NFTA_RULE_USERDATA, u);
            }
        });
    }

    fn put_set(&self, out: &mut Vec<u8>, t: &Table, s: &Set, flags: u16, seq: u32, port: u32, res: u16) {
        put_msg(out, (NFNL_SUBSYS_NFTABLES as u16) << 8 | NFT_MSG_NEWSET as u16, flags, seq, port, t.family, res, |o| {
            put_str(o, NFTA_SET_TABLE, &t.name);
            put_str(o, NFTA_SET_NAME, &s.name);
            put_be64(o, NFTA_SET_HANDLE, s.handle);
            put_be32(o, NFTA_SET_FLAGS, s.flags);
            put_be32(o, NFTA_SET_KEY_TYPE, s.key_type);
            put_be32(o, NFTA_SET_KEY_LEN, s.key_len);
            if let Some(v) = s.data_type {
                put_be32(o, NFTA_SET_DATA_TYPE, v);
            }
            if let Some(v) = s.data_len {
                put_be32(o, NFTA_SET_DATA_LEN, v);
            }
            if let Some(v) = s.obj_type {
                put_be32(o, NFTA_SET_OBJ_TYPE, v);
            }
            if let Some(v) = s.policy {
                put_be32(o, NFTA_SET_POLICY, v);
            }
            if let Some(u) = &s.userdata {
                put(o, NFTA_SET_USERDATA, u);
            }
            match &s.desc {
                Some(d) => {
                    let len = 4 + d.len();
                    o.extend_from_slice(&(len as u16).to_le_bytes());
                    o.extend_from_slice(&NFTA_SET_DESC.to_le_bytes());
                    o.extend_from_slice(d);
                    while o.len() % 4 != 0 {
                        o.push(0);
                    }
                }
                None => put_nested(o, NFTA_SET_DESC, |_| {}),
            }
        });
    }
}

/// `EAFNOSUPPORT`.
pub const EAFNOSUPPORT_I32: i32 = -97;

/// A value nest (`NFTA_DATA_VALUE` inside).
fn parse_value(b: &[u8]) -> Option<Vec<u8>> {
    match expr::parse_data(b, &|_| None).ok()? {
        Data::Value(v) => Some(v),
        Data::Verdict(..) => None,
    }
}

fn put_elem(o: &mut Vec<u8>, e: &Elem) {
    put_nested(o, NFTA_SET_ELEM_KEY, |o| put(o, NFTA_DATA_VALUE, &e.key));
    if let Some(k) = &e.key_end {
        put_nested(o, NFTA_SET_ELEM_KEY_END, |o| put(o, NFTA_DATA_VALUE, k));
    }
    match &e.data {
        Some(Data::Value(v)) => put_nested(o, NFTA_SET_ELEM_DATA, |o| put(o, NFTA_DATA_VALUE, v)),
        Some(Data::Verdict(code, chain)) => {
            put_nested(o, NFTA_SET_ELEM_DATA, |o| {
                put_nested(o, NFTA_DATA_VERDICT, |o| {
                    put_be32(o, NFTA_VERDICT_CODE, *code as u32);
                    if let Some(c) = chain {
                        put_str(o, NFTA_VERDICT_CHAIN, c);
                    }
                })
            });
        }
        None => {}
    }
    if e.flags != 0 {
        put_be32(o, NFTA_SET_ELEM_FLAGS, e.flags);
    }
    if let Some(u) = &e.userdata {
        put(o, NFTA_SET_ELEM_USERDATA, u);
    }
}

/// A chain renamed: the jumps to it follow.
fn rename_targets(t: &mut Table, old: &str, new: &str) {
    for c in t.chains.iter_mut() {
        for r in c.rules.iter_mut() {
            for e in r.exprs.iter_mut() {
                if let expr::Op::Immediate { data: Data::Verdict(_, Some(x)), .. } = &mut e.op {
                    if x == old {
                        *x = String::from(new);
                        // (its bytes too: dumps give the new name)
                        e.raw = reencode_verdict(&e.raw, new);
                    }
                }
            }
        }
    }
}

/// An `immediate` verdict expression's bytes with another chain name.
fn reencode_verdict(raw: &[u8], chain: &str) -> Vec<u8> {
    let top = attrs(raw);
    let d = find(&top, NFTA_EXPR_DATA).map(attrs).unwrap_or_default();
    let code = find(&d, 2).map(attrs).and_then(|x| find(&x, NFTA_DATA_VERDICT).map(attrs)).and_then(|v| find(&v, NFTA_VERDICT_CODE).and_then(be32)).unwrap_or(NFT_JUMP as u32);
    let mut o = Vec::new();
    put_str(&mut o, NFTA_EXPR_NAME, "immediate");
    put_nested(&mut o, NFTA_EXPR_DATA, |o| {
        put_be32(o, 1, 0);
        expr::put_verdict(o, 2, code as i32, &Some(String::from(chain)));
    });
    o
}

/// Review 2: whether table `t` has a jump or goto loop (also through verdict-map elements)
/// or a path of more than 16 jumps (gotos push no frame: they do not count, as the run's
/// stack of 16). One walk over the whole table, each chain and each set element once
/// (review 1 walked per rule and per depth: quadratic with large maps), run once per batch.
pub(super) fn table_loops(t: &Table) -> bool {
    use alloc::collections::BTreeMap;
    let idx: BTreeMap<&str, usize> = t.chains.iter().enumerate().map(|(i, c)| (c.name.as_str(), i)).collect();
    // the chains each verdict map may send to (with 1: a jump)
    let mut set_t: BTreeMap<&str, Vec<(usize, u32)>> = BTreeMap::new();
    for s in &t.sets {
        let mut v: Vec<(usize, u32)> = s
            .elems
            .iter()
            .filter_map(|e| match &e.data {
                Some(Data::Verdict(code @ (NFT_JUMP | NFT_GOTO), Some(c))) => idx.get(c.as_str()).map(|&j| (j, (*code == NFT_JUMP) as u32)),
                _ => None,
            })
            .collect();
        v.sort_unstable();
        v.dedup();
        if !v.is_empty() {
            set_t.insert(s.name.as_str(), v);
        }
    }
    let edges: Vec<Vec<(usize, u32)>> = t
        .chains
        .iter()
        .map(|c| {
            let mut v = Vec::new();
            for r in &c.rules {
                for e in &r.exprs {
                    match &e.op {
                        expr::Op::Immediate { data: Data::Verdict(code @ (NFT_JUMP | NFT_GOTO), Some(n)), .. } => {
                            if let Some(&j) = idx.get(n.as_str()) {
                                v.push((j, (*code == NFT_JUMP) as u32));
                            }
                        }
                        expr::Op::Lookup { set, .. } => {
                            if let Some(x) = set_t.get(set.as_str()) {
                                v.extend_from_slice(x);
                            }
                        }
                        _ => {}
                    }
                }
            }
            v.sort_unstable();
            v.dedup();
            v
        })
        .collect();
    // depth-first, iterative: 0 not seen, 1 on the path (seen again: a loop), 2 done (its
    // longest jump depth known)
    let n = t.chains.len();
    let mut color = alloc::vec![0u8; n];
    let mut depth = alloc::vec![0u32; n];
    for s in 0..n {
        if color[s] != 0 {
            continue;
        }
        color[s] = 1;
        let mut stack: Vec<(usize, usize)> = alloc::vec![(s, 0)];
        while let Some(&(u, k)) = stack.last() {
            if k < edges[u].len() {
                let top = stack.len() - 1;
                stack[top].1 += 1;
                let v = edges[u][k].0;
                match color[v] {
                    1 => return true,
                    0 => {
                        color[v] = 1;
                        stack.push((v, 0));
                    }
                    _ => {}
                }
            } else {
                let d = edges[u].iter().map(|&(v, w)| depth[v] + w).max().unwrap_or(0);
                if d > 16 {
                    return true;
                }
                depth[u] = d;
                color[u] = 2;
                stack.pop();
            }
        }
    }
    false
}

/// `NFNL_MSG_COMPAT_GET`: the highest revision of an x_tables match or target.
fn compat(m: &[u8], h: &Hdr, who: &Caller, out: &mut Vec<u8>) {
    if m.len() < 20 || h.ty & 0xFF != 0 {
        put_error(out, m, who.port, EINVAL);
        return;
    }
    let a = attrs(&m[20..]);
    let name = find(&a, NFTA_COMPAT_NAME).map(string).unwrap_or_default();
    let target = find(&a, NFTA_COMPAT_TYPE).and_then(be32).unwrap_or(0) == 1;
    let fam = m[16];
    match expr::xt_revision(&name, target) {
        Some(rev) => {
            // (Linux answers with NLM_F_MULTI and no acknowledgement)
            put_msg(out, h.ty, NLM_F_MULTI, h.seq, who.port, fam, 0, |o| {
                put_str(o, NFTA_COMPAT_NAME, &name);
                put_be32(o, NFTA_COMPAT_REV, rev);
                put_be32(o, NFTA_COMPAT_TYPE, target as u32);
            });
        }
        None => put_error(out, m, who.port, ENOENT),
    }
}
