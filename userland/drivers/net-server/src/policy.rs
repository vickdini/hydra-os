// w28-v begin (the whole file)
//! # Policy routing rules (`ip rule`) of a namespace (wave 28, group 28-V)
//!
//! Linux looks a packet's route up through a list of rules, by priority: each rule that
//! matches the packet (its firewall mark, source, destination) names a routing table, and the
//! first table with a route answers. The default list is `0: lookup local`, `32766: lookup
//! main`, `32767: lookup default`. wg-quick's full tunnel adds two rules:
//!
//! ```text
//! 32764: from all lookup main suppress_prefixlength 0
//! 32765: not from all fwmark 0xca6c lookup 51820
//! ```
//!
//! so every packet uses the main table's specific routes (the LAN), the default route goes
//! through table 51820 (`default dev wg0`), and only wireguard-go's own packets (its UDP
//! socket has `SO_MARK` 51820) reach the main table's default route through the card.
//!
//! This file is the rules themselves (pure, host-tested in `tests/host-w28-v`): the list, its
//! changes as `RTM_NEWRULE`/`RTM_DELRULE` make them, and [`Rules::lookup`], which walks the
//! list with a callback that answers per table. The tables are the main one (the cards' table
//! and the virtual links' routes, `netns.rs` weighs them) and numbered ones holding virtual
//! links' routes (`vnet.rs` `Route::table`).

use alloc::vec::Vec;

pub const ENOENT: i64 = -2;
pub const EEXIST: i64 = -17;
pub const EINVAL: i64 = -22;
pub const EOPNOTSUPP: i64 = -95;

/// Tables.
pub const TABLE_DEFAULT: u32 = 253;
pub const TABLE_MAIN: u32 = 254;
pub const TABLE_LOCAL: u32 = 255;

/// Rule actions (`FR_ACT_*`).
pub const ACT_TO_TBL: u8 = 1;
pub const ACT_GOTO: u8 = 2;
pub const ACT_NOP: u8 = 3;
pub const ACT_BLACKHOLE: u8 = 6;
pub const ACT_UNREACHABLE: u8 = 7;
pub const ACT_PROHIBIT: u8 = 8;

/// Record flags.
pub const F_INVERT: u8 = 1;
pub const F_MARK: u8 = 2;
pub const F_PRIO: u8 = 4;
pub const F_SUPPRESS: u8 = 8;

/// Most rules a namespace holds.
pub const MAX_RULES: usize = 64;

/// One rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    pub prio: u32,
    pub table: u32,
    pub mark: u32,
    pub mask: u32,
    /// `suppress_prefixlength`: a main-table answer with a prefix this long or shorter is
    /// not taken (-1: none).
    pub suppress: i32,
    pub src: [u8; 4],
    pub src_len: u8,
    pub dst: [u8; 4],
    pub dst_len: u8,
    pub action: u8,
    pub flags: u8,
    /// `rtm_protocol` (`proto`), shown back.
    pub proto: u8,
}

impl Rule {
    /// A plain "lookup `table`" rule at `prio`.
    pub const fn lookup(prio: u32, table: u32) -> Rule {
        Rule { prio, table, mark: 0, mask: 0, suppress: -1, src: [0; 4], src_len: 0, dst: [0; 4], dst_len: 0, action: ACT_TO_TBL, flags: F_PRIO, proto: 2 }
    }

    /// Whether the rule's selectors (mark, source, destination; `not`) match.
    pub fn matches(&self, mark: u32, src: [u8; 4], dst: [u8; 4]) -> bool {
        let mut m = true;
        if self.flags & F_MARK != 0 {
            let mask = if self.mask == 0 { u32::MAX } else { self.mask };
            m &= mark & mask == self.mark & mask;
        }
        if self.src_len > 0 {
            m &= in_net(src, self.src, self.src_len);
        }
        if self.dst_len > 0 {
            m &= in_net(dst, self.dst, self.dst_len);
        }
        if self.flags & F_INVERT != 0 {
            !m
        } else {
            m
        }
    }

    /// The 40-byte record (`MSG_NETS_RULE`).
    pub fn bytes(&self) -> [u8; 40] {
        let mut b = [0u8; 40];
        b[0..4].copy_from_slice(&self.prio.to_le_bytes());
        b[4..8].copy_from_slice(&self.table.to_le_bytes());
        b[8..12].copy_from_slice(&self.mark.to_le_bytes());
        b[12..16].copy_from_slice(&self.mask.to_le_bytes());
        b[16..20].copy_from_slice(&self.suppress.to_le_bytes());
        b[20..24].copy_from_slice(&self.src);
        b[24..28].copy_from_slice(&self.dst);
        b[28] = self.src_len;
        b[29] = self.dst_len;
        b[30] = self.action;
        b[31] = self.flags;
        b[32] = self.proto;
        b
    }

    /// Parses a record.
    pub fn parse(b: &[u8]) -> Option<Rule> {
        if b.len() < 40 {
            return None;
        }
        let u = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let ip = |i: usize| [b[i], b[i + 1], b[i + 2], b[i + 3]];
        Some(Rule { prio: u(0), table: u(4), mark: u(8), mask: u(12), suppress: u(16) as i32, src: ip(20), dst: ip(24), src_len: b[28], dst_len: b[29], action: b[30], flags: b[31], proto: b[32] })
    }
}

fn in_net(ip: [u8; 4], net: [u8; 4], prefix: u8) -> bool {
    let m = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32) as u32) };
    u32::from_be_bytes(ip) & m == u32::from_be_bytes(net) & m
}

/// What a table answers for a destination: no route, or a route of this prefix length
/// leading to `T`.
pub type Answer<T> = Option<(u8, T)>;

/// What the walk comes to.
#[derive(Debug, PartialEq, Eq)]
pub enum Found<T> {
    /// A table's route.
    Route(T),
    /// A rule's `blackhole`/`unreachable`/`prohibit` (the action).
    Refused(u8),
    /// No rule's table had a route.
    Nothing,
}

/// A namespace's rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    pub list: Vec<Rule>,
}

impl Default for Rules {
    fn default() -> Self {
        Rules::new()
    }
}

impl Rules {
    /// The default list.
    pub fn new() -> Rules {
        Rules { list: alloc::vec![Rule::lookup(0, TABLE_LOCAL), Rule::lookup(32766, TABLE_MAIN), Rule::lookup(32767, TABLE_DEFAULT)] }
    }

    /// Whether the list is still the default one (the packet path's quick test).
    pub fn is_default(&self) -> bool {
        self.list == Rules::new().list
    }

    /// `RTM_NEWRULE`: a rule without a priority gets one below the first rule after
    /// priority 0 (Linux's `fib_default_rule_pref`), so later rules come first.
    pub fn add(&mut self, mut r: Rule) -> Result<(), i64> {
        if !matches!(r.action, ACT_TO_TBL | ACT_NOP | ACT_BLACKHOLE | ACT_UNREACHABLE | ACT_PROHIBIT) {
            return Err(EOPNOTSUPP);
        }
        if r.action == ACT_TO_TBL && r.table == 0 {
            return Err(EINVAL);
        }
        if r.src_len > 32 || r.dst_len > 32 || r.suppress > 32 {
            return Err(EINVAL);
        }
        if self.list.len() >= MAX_RULES {
            return Err(-105); // ENOBUFS
        }
        if r.flags & F_PRIO == 0 {
            r.prio = match self.list.iter().find(|x| x.prio > 0) {
                Some(x) => x.prio.saturating_sub(1),
                None => 0,
            };
            r.flags |= F_PRIO;
        }
        if r.flags & F_SUPPRESS == 0 {
            r.suppress = -1;
        }
        // (Linux refuses an exact duplicate with NLM_F_EXCL; ip rule add sends it)
        if self.list.iter().any(|x| same(x, &r)) {
            return Err(EEXIST);
        }
        let at = self.list.iter().position(|x| x.prio > r.prio).unwrap_or(self.list.len());
        self.list.insert(at, r);
        Ok(())
    }

    /// `RTM_DELRULE`: the first rule matching every field the request gave (`want`'s flags
    /// say which; the table and action when not 0).
    pub fn del(&mut self, want: &Rule) -> Result<Rule, i64> {
        let i = self
            .list
            .iter()
            .position(|x| {
                (want.flags & F_PRIO == 0 || x.prio == want.prio)
                    && (want.table == 0 || x.table == want.table)
                    && (want.action == 0 || x.action == want.action)
                    && (want.flags & F_MARK == 0 || (x.flags & F_MARK != 0 && x.mark == want.mark && (want.mask == 0 || x.mask == want.mask)))
                    && (want.flags & F_SUPPRESS == 0 || x.suppress == want.suppress)
                    && (want.flags & F_INVERT == 0 || x.flags & F_INVERT != 0)
                    && (want.src_len == 0 || (x.src_len == want.src_len && x.src == want.src))
                    && (want.dst_len == 0 || (x.dst_len == want.dst_len && x.dst == want.dst))
            })
            .ok_or(ENOENT)?;
        Ok(self.list.remove(i))
    }

    /// Walks the rules for a packet with `mark` from `src` to `dst`: `table(t)` answers for
    /// table `t` (the local table is the caller's, before this; `default` is empty).
    pub fn lookup<T>(&self, mark: u32, src: [u8; 4], dst: [u8; 4], mut table: impl FnMut(u32) -> Answer<T>) -> Found<T> {
        for r in &self.list {
            if !r.matches(mark, src, dst) {
                continue;
            }
            match r.action {
                ACT_TO_TBL => {}
                ACT_BLACKHOLE | ACT_UNREACHABLE | ACT_PROHIBIT => return Found::Refused(r.action),
                _ => continue,
            }
            if r.table == TABLE_LOCAL || r.table == TABLE_DEFAULT {
                continue;
            }
            if let Some((prefix, t)) = table(r.table) {
                if r.suppress >= 0 && prefix as i32 <= r.suppress {
                    continue;
                }
                return Found::Route(t);
            }
        }
        Found::Nothing
    }
}

/// Whether two rules are the same rule (all selectors and the action and table).
fn same(a: &Rule, b: &Rule) -> bool {
    a.prio == b.prio && a.table == b.table && a.action == b.action && a.flags & (F_INVERT | F_MARK) == b.flags & (F_INVERT | F_MARK) && a.mark == b.mark && a.mask == b.mask && a.suppress == b.suppress && a.src == b.src && a.src_len == b.src_len && a.dst == b.dst && a.dst_len == b.dst_len
}
// w28-v end
