//! The AML parser and interpreter: one recursive pass that runs the byte code as it reads
//! it (ACPI 6.5 chapter 20's grammar). Loading a table runs its top-level terms (the
//! named objects); a method's body is read only when the method is called, so every
//! method a body calls is known by then (its argument count decides how many operands
//! follow its name).

use super::field::{self, FieldKind, FieldUnit};
use super::ns::{Method, Native, NodeId, Object, Region, ROOT};
use super::value::{self, BufRef, Reference, Value};
use super::{Access, Aml, Error, Host, LoadStats, PciAddr, SPACE_PCI, SPACE_TABLE};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

type R<T> = Result<T, Error>;

/// Where the reader is: a table's bytes and the end of the innermost object.
struct Cur {
    code: Rc<Vec<u8>>,
    pos: usize,
    end: usize,
}

impl Cur {
    fn byte(&mut self) -> R<u8> {
        if self.pos >= self.end {
            return Err(Error::Truncated);
        }
        let b = self.code[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn peek(&self) -> Option<u8> {
        (self.pos < self.end).then(|| self.code[self.pos])
    }

    fn peek2(&self) -> Option<u8> {
        (self.pos + 1 < self.end).then(|| self.code[self.pos + 1])
    }

    fn le(&mut self, n: usize) -> R<u64> {
        if self.pos + n > self.end {
            return Err(Error::Truncated);
        }
        let v = self.code[self.pos..self.pos + n]
            .iter()
            .rev()
            .fold(0u64, |a, &b| a << 8 | b as u64);
        self.pos += n;
        Ok(v)
    }

    /// A PkgLength's value (ACPI 6.5 section 20.2.4).
    fn pkg_len(&mut self) -> R<usize> {
        let lead = self.byte()?;
        let n = (lead >> 6) as usize;
        if n == 0 {
            return Ok((lead & 0x3F) as usize);
        }
        let mut v = (lead & 0x0F) as usize;
        for i in 0..n {
            v |= (self.byte()? as usize) << (4 + 8 * i);
        }
        Ok(v)
    }

    /// A PkgLength that bounds an object starting at the PkgLength: its absolute end.
    fn pkg_end(&mut self) -> R<usize> {
        let start = self.pos;
        let len = self.pkg_len()?;
        let end = start + len;
        if len == 0 || end > self.end || end < self.pos {
            return Err(Error::Truncated);
        }
        Ok(end)
    }

    fn name_seg(&mut self) -> R<[u8; 4]> {
        if self.pos + 4 > self.end {
            return Err(Error::Truncated);
        }
        let mut s = [0u8; 4];
        s.copy_from_slice(&self.code[self.pos..self.pos + 4]);
        if !(s[0].is_ascii_uppercase() || s[0] == b'_')
            || !s[1..]
                .iter()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
        {
            return Err(Error::BadOpcode(s[0] as u16));
        }
        self.pos += 4;
        Ok(s)
    }

    /// A NameString.
    fn name(&mut self) -> R<Name> {
        let mut n = Name::default();
        match self.peek() {
            Some(b'\\') => {
                n.root = true;
                self.pos += 1;
            },
            Some(b'^') => {
                while self.peek() == Some(b'^') {
                    n.carets += 1;
                    self.pos += 1;
                }
            },
            _ => {},
        }
        match self.peek() {
            Some(0x00) => self.pos += 1,
            Some(0x2E) => {
                self.pos += 1;
                n.segs.push(self.name_seg()?);
                n.segs.push(self.name_seg()?);
            },
            Some(0x2F) => {
                self.pos += 1;
                let count = self.byte()?;
                for _ in 0..count {
                    n.segs.push(self.name_seg()?);
                }
            },
            _ => n.segs.push(self.name_seg()?),
        }
        Ok(n)
    }
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_uppercase() || b == b'_' || b == b'\\' || b == b'^' || b == 0x2E || b == 0x2F
}

/// A parsed NameString.
#[derive(Default, Clone, Debug)]
struct Name {
    root: bool,
    carets: usize,
    segs: Vec<[u8; 4]>,
}

impl Name {
    fn text(&self) -> String {
        let mut s = String::new();
        if self.root {
            s.push('\\');
        }
        for _ in 0..self.carets {
            s.push('^');
        }
        for (i, g) in self.segs.iter().enumerate() {
            if i > 0 {
                s.push('.');
            }
            s.push_str(core::str::from_utf8(g).unwrap_or("????"));
        }
        s
    }
}

/// How a term list ended.
enum Flow {
    Next,
    Return(Value),
    Break,
    Continue,
}

/// A store's destination.
#[derive(Clone)]
enum Target {
    None,
    Local(u8),
    Arg(u8),
    Debug,
    Node(NodeId),
    Ref(Rc<Reference>),
}

struct Frame {
    locals: [Value; 8],
    args: [Value; 7],
    scope: NodeId,
    table: usize,
    int64: bool,
    /// Objects the method created (deleted when it returns).
    temps: Vec<NodeId>,
    /// A table load: objects stay, a failing term is skipped.
    load: bool,
}

/// One call into the interpreter.
pub struct Interp<'a> {
    aml: &'a mut Aml,
    host: &'a mut dyn Host,
    frames: Vec<Frame>,
    steps: u64,
    deadline: u64,
    nesting: u32,
    slept: u64,
    errors: Vec<String>,
    n_errors: usize,
    dups: usize,
    /// Bytes this call may still create (buffers, strings, package copies).
    budget: u64,
    /// The stack address at the top-level call's entry.
    stack_top: usize,
}

/// The bytes a value keeps of its own (a buffer's or string's contents).
fn kept_size(v: &Value) -> usize {
    match v {
        Value::Buf(b) => b.borrow().len(),
        Value::Str(s) => s.len(),
        _ => 0,
    }
}

/// An address in the current stack frame (the stack grows down).
#[inline(never)]
fn stack_address() -> usize {
    let marker = 0u8;
    core::hint::black_box(&marker) as *const u8 as usize
}

/// The largest buffer or string an operator may make.
pub const MAX_OBJ: usize = 1 << 20;
/// How deep packages may nest inside packages (copies are refused past it): bounds the
/// recursion of copying and dropping them.
pub const MAX_PKG_DEPTH: u32 = 16;

impl<'a> Interp<'a> {
    pub fn new(aml: &'a mut Aml, host: &'a mut dyn Host) -> Interp<'a> {
        Interp {
            aml,
            host,
            frames: Vec::new(),
            steps: 0,
            deadline: 0,
            nesting: 0,
            slept: 0,
            errors: Vec::new(),
            n_errors: 0,
            dups: 0,
            budget: 0,
            stack_top: 0,
        }
    }

    fn start(&mut self) {
        self.steps = 0;
        self.slept = 0;
        self.nesting = 0;
        self.budget = self.aml.limits.memory;
        self.stack_top = stack_address();
        self.deadline = if self.aml.limits.time_ns == 0 {
            0
        } else {
            self.host.now_ns().saturating_add(self.aml.limits.time_ns)
        };
    }

    /// Loads table `ti` (already in `aml.tables`).
    pub fn load(&mut self, ti: usize, stats: &mut LoadStats) {
        self.start();
        let code = self.aml.tables[ti].bytes.clone();
        let int64 = self.aml.tables[ti].int64;
        let end = code.len();
        self.frames.push(Frame {
            locals: Default::default(),
            args: Default::default(),
            scope: ROOT,
            table: ti,
            int64,
            temps: Vec::new(),
            load: true,
        });
        let mut c = Cur { code, pos: 36, end };
        let _ = self.term_list(&mut c, end);
        self.frames.pop();
        stats.errors += self.n_errors;
        stats.duplicates += self.dups;
        stats.first_errors.append(&mut self.errors);
    }

    /// Calls a method, or reads an object, from outside the interpreter.
    pub fn call_top(&mut self, id: NodeId, args: &[Value]) -> R<Value> {
        self.start();
        let r = self.call(id, args.to_vec());
        self.aml.steps += self.steps;
        r
    }

    fn frame(&self) -> &Frame {
        self.frames.last().expect("a frame")
    }

    fn frame_mut(&mut self) -> &mut Frame {
        self.frames.last_mut().expect("a frame")
    }

    fn int64(&self) -> bool {
        self.frames.last().map_or(true, |f| f.int64)
    }

    fn ones(&self) -> u64 {
        if self.int64() {
            u64::MAX
        } else {
            0xFFFF_FFFF
        }
    }

    fn mask(&self, v: u64) -> u64 {
        v & self.ones()
    }

    fn truth(&self, b: bool) -> Value {
        Value::Int(if b { self.ones() } else { 0 })
    }

    fn tick(&mut self) -> R<()> {
        self.steps += 1;
        if self.steps > self.aml.limits.steps {
            return Err(Error::StepLimit);
        }
        if self.deadline != 0 && self.steps % 1024 == 0 && self.host.now_ns() > self.deadline {
            return Err(Error::TimeLimit);
        }
        Ok(())
    }
    /// Takes `bytes` from this call's allocation budget.
    fn charge(&mut self, bytes: usize) -> R<()> {
        let b = bytes as u64 + 16;
        if b > self.budget {
            return Err(Error::MemoryLimit);
        }
        self.budget -= b;
        Ok(())
    }

    /// A buffer or string of `n` bytes: within [`MAX_OBJ`] and the budget.
    fn sized(&mut self, n: usize) -> R<()> {
        if n > MAX_OBJ {
            return Err(Error::SizeLimit);
        }
        self.charge(n)
    }

    /// A copy that shares nothing with `v` (what Store and CopyObject put in their target),
    /// paid from the budget, packages at most [`MAX_PKG_DEPTH`] deep.
    fn copy(&mut self, v: &Value) -> R<Value> {
        self.copy_at(v, 0)
    }

    fn copy_at(&mut self, v: &Value, depth: u32) -> R<Value> {
        match v {
            Value::Buf(b) => {
                let b = b.borrow().clone();
                self.charge(b.len())?;
                Ok(Value::buf(b))
            },
            Value::Str(s) => {
                self.charge(s.len())?;
                Ok(Value::Str(s.clone()))
            },
            Value::Pkg(p) => {
                if depth >= MAX_PKG_DEPTH {
                    return Err(Error::SizeLimit);
                }
                let elems: Vec<Value> = p.borrow().clone();
                self.charge(elems.len().saturating_mul(32))?;
                let mut out = Vec::with_capacity(elems.len());
                for e in &elems {
                    out.push(self.copy_at(e, depth + 1)?);
                }
                Ok(Value::pkg(out))
            },
            v => Ok(v.clone()),
        }
    }

    fn enter(&mut self) -> R<()> {
        self.nesting += 1;
        let used = self.stack_top.saturating_sub(stack_address()) as u64;
        if self.nesting > self.aml.limits.nesting || used > self.aml.limits.stack {
            self.nesting -= 1;
            return Err(Error::DepthLimit);
        }
        self.tick()
    }

    // ----- calls -----

    fn call(&mut self, id: NodeId, args: Vec<Value>) -> R<Value> {
        match self.aml.ns.obj(id).clone() {
            Object::Method(m) => self.run_method(id, m, args),
            Object::Native(Native::Osi) => {
                let s = args.first().and_then(|a| a.to_str(true)).unwrap_or_default();
                let yes = super::osi::supported(&s);
                Ok(Value::Int(if yes { self.ones() } else { 0 }))
            },
            Object::External { .. } => Err(Error::NotFound(self.aml.ns.path(id))),
            _ => self.read_named(id),
        }
    }

    fn run_method(&mut self, id: NodeId, m: Method, args: Vec<Value>) -> R<Value> {
        if self.frames.iter().filter(|f| !f.load).count() as u32 >= self.aml.limits.calls {
            return Err(Error::DepthLimit);
        }
        self.enter()?;
        let t = &self.aml.tables[m.table];
        let code = t.bytes.clone();
        let int64 = t.int64;
        let mut f = Frame {
            locals: Default::default(),
            args: Default::default(),
            scope: id,
            table: m.table,
            int64,
            temps: Vec::new(),
            load: false,
        };
        for (i, a) in args.into_iter().take(7).enumerate() {
            f.args[i] = a;
        }
        self.frames.push(f);
        let mut c = Cur {
            code,
            pos: m.start,
            end: m.end,
        };
        let r = self.term_list(&mut c, m.end);
        let f = self.frames.pop().expect("the method's frame");
        for t in f.temps.into_iter().rev() {
            self.aml.ns.remove(t);
        }
        self.nesting -= 1;
        match r? {
            Flow::Return(v) => Ok(v),
            // (no Return: no value; operators read it as 0, as ACPICA's "slack" mode)
            _ => Ok(Value::Uninit),
        }
    }

    // ----- term lists and statements -----

    fn term_list(&mut self, c: &mut Cur, end: usize) -> R<Flow> {
        let saved = c.end;
        c.end = end;
        while c.pos < end {
            let start = c.pos;
            match self.term(c) {
                Ok(Flow::Next) => {},
                Ok(f) => {
                    c.end = saved;
                    return Ok(f);
                },
                Err(e) if self.frame().load => {
                    self.n_errors += 1;
                    if self.errors.len() < 16 {
                        let at = format!(
                            "{:?} at {:#x} in {}",
                            e,
                            start,
                            self.aml.ns.path(self.frame().scope)
                        );
                        self.errors.push(at);
                    }
                    c.pos = skip_extent(&c.code, start, end);
                },
                Err(e) => {
                    c.end = saved;
                    return Err(e);
                },
            }
        }
        c.pos = end;
        c.end = saved;
        Ok(Flow::Next)
    }

    fn term(&mut self, c: &mut Cur) -> R<Flow> {
        self.enter()?;
        let r = self.term_inner(c);
        self.nesting -= 1;
        r
    }

    fn term_inner(&mut self, c: &mut Cur) -> R<Flow> {
        let op = c.peek().ok_or(Error::Truncated)?;
        match op {
            0x06 => return self.st_1(c, op),
            0x08 => return self.st_2(c, op),
            0x10 => return self.st_3(c, op),
            0x14 => return self.st_4(c, op),
            0x15 => return self.st_5(c, op),
            0x5B => return self.ext_term(c),
            0x86 => return self.st_6(c, op),
            0x8A | 0x8B | 0x8C | 0x8D | 0x8F => return self.st_7(c, op),
            0x9F => return self.st_8(c, op),
            0xA0 => return self.st_9(c, op),
            0xA1 => return self.st_10(c, op),
            0xA2 => return self.st_11(c, op),
            0xA3 | 0xCC => c.pos += 1,
            0xA4 => return self.st_12(c, op),
            0xA5 => return self.st_13(c, op),
            _ => return self.st_14(c, op),
        }
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_1(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 1;
        let src = c.name()?;
        let alias = c.name()?;
        let t = self.resolve(&src).ok_or_else(|| Error::NotFound(src.text()))?;
        self.define(&alias, Object::Alias(t))?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_2(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 1;
        let n = c.name()?;
        let v = self.eval(c)?;
        let v = self.copy(&v)?;
        self.define(&n, Object::Value(v))?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_3(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 1;
        let end = c.pkg_end()?;
        let n = c.name()?;
        let Some(s) = self.resolve(&n) else {
            c.pos = end;
            return Err(Error::NotFound(n.text()));
        };
        return self.in_scope(c, s, end);
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_4(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 1;
        let end = c.pkg_end()?;
        let n = c.name()?;
        let flags = c.byte()?;
        let m = Method {
            table: self.frame().table,
            start: c.pos,
            end,
            args: flags & 7,
            serialized: flags & 8 != 0,
        };
        c.pos = end;
        self.define(&n, Object::Method(m))?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_5(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 1;
        let n = c.name()?;
        let kind = c.byte()?;
        let args = c.byte()?;
        if self.resolve_exact(&n).is_none() {
            self.define_path(&n, Object::External { kind, args })?;
        }
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_6(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 1;
        let t = self.target(c)?;
        let v = self.int_arg(c)?;
        let id = match t {
            Target::Node(id) => id,
            Target::Ref(r) => match &*r {
                Reference::Node(id) => *id,
                _ => return Err(Error::Type("Notify of a non-object")),
            },
            _ => return Err(Error::Type("Notify of a non-object")),
        };
        let p = self.aml.ns.path(id);
        self.host.notify(&p, v);
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_7(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 1;
        let buf = self.buf_arg(c)?;
        let idx = self.int_arg(c)?;
        let n = c.name()?;
        let (bit, len) = match op {
            0x8A => (idx.checked_mul(8).ok_or(Error::Index)?, 32),
            0x8B => (idx.checked_mul(8).ok_or(Error::Index)?, 16),
            0x8C => (idx.checked_mul(8).ok_or(Error::Index)?, 8),
            0x8D => (idx, 1),
            _ => (idx.checked_mul(8).ok_or(Error::Index)?, 64),
        };
        if bit
            .checked_add(len)
            .is_none_or(|e| e > buf.borrow().len() as u64 * 8)
        {
            return Err(Error::Index);
        }
        self.define(&n, Object::BufferField { buf, bit, len })?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_8(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 1;
        return Ok(Flow::Continue);
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_9(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 1;
        let end = c.pkg_end()?;
        let pred = self.int_arg(c)?;
        if pred != 0 {
            let f = self.term_list(c, end)?;
            c.pos = end;
            if c.peek() == Some(0xA1) {
                c.pos += 1;
                let e = c.pkg_end()?;
                c.pos = e;
            }
            return Ok(f);
        }
        c.pos = end;
        if c.peek() == Some(0xA1) {
            c.pos += 1;
            let e = c.pkg_end()?;
            let f = self.term_list(c, e)?;
            c.pos = e;
            return Ok(f);
        }
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_10(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        // An Else whose If was not just run (the If's own handling consumes it)
        c.pos += 1;
        let e = c.pkg_end()?;
        c.pos = e;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_11(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 1;
        let end = c.pkg_end()?;
        let start = c.pos;
        let mut n = 0u64;
        loop {
            c.pos = start;
            if self.int_arg(c)? == 0 {
                break;
            }
            n += 1;
            if n > self.aml.limits.loops {
                return Err(Error::LoopLimit);
            }
            match self.term_list(c, end)? {
                Flow::Break => break,
                Flow::Return(v) => return Ok(Flow::Return(v)),
                _ => {},
            }
        }
        c.pos = end;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_12(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 1;
        let v = if c.pos < c.end {
            self.eval(c)?
        } else {
            Value::Int(0)
        };
        return Ok(Flow::Return(v));
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_13(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 1;
        return Ok(Flow::Break);
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn st_14(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        self.eval(c)?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    fn in_scope(&mut self, c: &mut Cur, s: NodeId, end: usize) -> R<Flow> {
        let saved = self.frame().scope;
        self.frame_mut().scope = s;
        let r = self.term_list(c, end);
        self.frame_mut().scope = saved;
        c.pos = end;
        r
    }

    fn ext_term(&mut self, c: &mut Cur) -> R<Flow> {
        let op = c.peek2().ok_or(Error::Truncated)?;
        match op {
            0x01 => return self.xst_1(c, op),
            0x02 => return self.xst_2(c, op),
            0x13 => return self.xst_3(c, op),
            0x21 => return self.xst_4(c, op),
            0x22 => return self.xst_5(c, op),
            0x24 | 0x26 | 0x27 => return self.xst_6(c, op),
            0x32 => return self.xst_7(c, op),
            0x80 => return self.xst_8(c, op),
            0x88 => return self.xst_9(c, op),
            0x81 => return self.xst_10(c, op),
            0x86 => return self.xst_11(c, op),
            0x87 => return self.xst_12(c, op),
            0x82 | 0x83 | 0x84 | 0x85 => return self.xst_13(c, op),
            0x20 | 0x1F | 0x2A => return Err(Error::Unsupported("Load/LoadTable/Unload")),
            _ => self.xst_14(c, op),
        }
    }

    #[inline(never)]
    fn xst_1(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 2;
        let n = c.name()?;
        let sync = c.byte()?;
        self.define(&n, Object::Mutex(sync & 0x0F))?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_2(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 2;
        let n = c.name()?;
        self.define(&n, Object::Event(0))?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_3(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 2;
        let buf = self.buf_arg(c)?;
        let bit = self.int_arg(c)?;
        let len = self.int_arg(c)?;
        let n = c.name()?;
        if len == 0
            || bit
                .checked_add(len)
                .is_none_or(|e| e > buf.borrow().len() as u64 * 8)
        {
            return Err(Error::Index);
        }
        self.define(&n, Object::BufferField { buf, bit, len })?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_4(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 2;
        let us = self.int_arg(c)?;
        self.host.stall_us(us.min(100));
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_5(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 2;
        let ms = self.int_arg(c)?;
        let left = self.aml.limits.sleep_ms.saturating_sub(self.slept);
        let ms = ms.min(left);
        self.slept += ms;
        if ms > 0 {
            self.host.sleep_ms(ms);
        }
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_6(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        // Signal, Reset, Release
        c.pos += 2;
        let t = self.target(c)?;
        if let Target::Node(id) = t {
            if let Object::Event(n) = self.aml.ns.obj_mut(id) {
                *n = if op == 0x24 {
                    n.saturating_add(1)
                } else if op == 0x26 {
                    0
                } else {
                    *n
                };
            }
        }
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_7(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 2;
        let ty = c.byte()?;
        let code = c.le(4)?;
        let arg = self.int_arg(c)?;
        self.host
            .debug(&format!("Fatal type {:#x} code {:#x} arg {:#x}", ty, code, arg));
        return Err(Error::Fatal(code));
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_8(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 2;
        let n = c.name()?;
        let space = c.byte()?;
        let offset = self.int_arg(c)?;
        let len = self.int_arg(c)?;
        if space == SPACE_TABLE {
            return Err(Error::BadRegion("address space 0xF0 (reserved)"));
        }
        self.define(&n, Object::Region(Region { space, offset, len }))?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_9(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 2;
        let n = c.name()?;
        let sig = self.str_arg(c)?;
        let oem = self.str_arg(c)?;
        let oemt = self.str_arg(c)?;
        let pad = |s: &[u8], n: usize| -> Vec<u8> {
            let mut v = s.to_vec();
            v.resize(n, 0);
            v
        };
        let ti = self
            .aml
            .tables
            .iter()
            .position(|t| {
                t.sig[..] == pad(&sig, 4)[..]
                    && (oem.is_empty() || t.oem[..] == pad(&oem, 6)[..])
                    && (oemt.is_empty() || t.oem_table[..] == pad(&oemt, 8)[..])
            })
            .ok_or(Error::NotFound(String::from("DataRegion's table")))?;
        let len = self.aml.tables[ti].bytes.len() as u64;
        self.define(
            &n,
            Object::Region(Region {
                space: SPACE_TABLE,
                offset: (ti as u64) << 32,
                len,
            }),
        )?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_10(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 2;
        let end = c.pkg_end()?;
        let rn = c.name()?;
        let r = self.resolve(&rn).ok_or_else(|| Error::NotFound(rn.text()))?;
        let flags = c.byte()?;
        self.field_list(c, end, FieldKind::Region(r), flags)?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_11(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 2;
        let end = c.pkg_end()?;
        let iname = c.name()?;
        let dname = c.name()?;
        let index = self
            .resolve(&iname)
            .ok_or_else(|| Error::NotFound(iname.text()))?;
        let data = self
            .resolve(&dname)
            .ok_or_else(|| Error::NotFound(dname.text()))?;
        let flags = c.byte()?;
        self.field_list(c, end, FieldKind::Index { index, data }, flags)?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_12(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 2;
        let end = c.pkg_end()?;
        let rn = c.name()?;
        let bn = c.name()?;
        let region = self.resolve(&rn).ok_or_else(|| Error::NotFound(rn.text()))?;
        let bank = self.resolve(&bn).ok_or_else(|| Error::NotFound(bn.text()))?;
        let saved = c.end;
        c.end = end;
        let value = self.int_arg(c);
        c.end = saved;
        let value = value?;
        let flags = c.byte()?;
        self.field_list(c, end, FieldKind::Bank { region, bank, value }, flags)?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_13(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        c.pos += 2;
        let end = c.pkg_end()?;
        let n = c.name()?;
        let saved = c.end;
        c.end = end;
        let obj = match op {
            0x82 => Ok(Object::Device),
            0x83 => (|| -> R<Object> {
                Ok(Object::Processor {
                    id: c.byte()?,
                    pblk: c.le(4)? as u32,
                    plen: c.byte()?,
                })
            })(),
            0x84 => (|| -> R<Object> {
                Ok(Object::PowerResource {
                    level: c.byte()?,
                    order: c.le(2)? as u16,
                })
            })(),
            _ => Ok(Object::ThermalZone),
        };
        c.end = saved;
        let id = self.define(&n, obj?)?;
        return self.in_scope(c, id, end);
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    #[inline(never)]
    fn xst_14(&mut self, c: &mut Cur, op: u8) -> R<Flow> {
        let _ = op;
        self.eval(c)?;
        #[allow(unreachable_code)]
        Ok(Flow::Next)
    }

    fn field_list(&mut self, c: &mut Cur, end: usize, kind: FieldKind, flags: u8) -> R<()> {
        let (mut access, lock, update) = field::flags(flags);
        let saved = c.end;
        c.end = end;
        let mut bit = 0u64;
        let r = (|| -> R<()> {
            while c.pos < end {
                match c.peek().ok_or(Error::Truncated)? {
                    0x00 => {
                        c.pos += 1;
                        bit += c.pkg_len()? as u64;
                    },
                    0x01 => {
                        c.pos += 1;
                        access = c.byte()? & 0x0F;
                        c.byte()?;
                    },
                    0x02 => {
                        // ConnectField (GPIO, serial buses): read past it
                        c.pos += 1;
                        if c.peek() == Some(0x11) {
                            self.eval(c)?;
                        } else {
                            c.name()?;
                        }
                    },
                    0x03 => {
                        c.pos += 1;
                        access = c.byte()? & 0x0F;
                        c.byte()?;
                        c.byte()?;
                    },
                    _ => {
                        let seg = c.name_seg()?;
                        let len = c.pkg_len()? as u64;
                        let f = FieldUnit {
                            kind: kind.clone(),
                            bit,
                            len,
                            access,
                            lock,
                            update,
                        };
                        let n = Name {
                            root: false,
                            carets: 0,
                            segs: alloc::vec![seg],
                        };
                        self.define(&n, Object::Field(f))?;
                        bit += len;
                    },
                }
            }
            Ok(())
        })();
        c.end = saved;
        c.pos = end;
        r
    }

    // ----- names -----

    fn resolve(&self, n: &Name) -> Option<NodeId> {
        self.aml.ns.resolve(self.frame().scope, n.root, n.carets, &n.segs)
    }

    /// As [`Self::resolve`], without the upward search: whether this very name exists.
    fn resolve_exact(&self, n: &Name) -> Option<NodeId> {
        let ns = &self.aml.ns;
        let mut base = if n.root {
            ROOT
        } else {
            ns.up(self.frame().scope, n.carets)
        };
        for s in &n.segs {
            base = ns.child(base, s)?;
        }
        Some(base)
    }

    /// Creates (or replaces) the object `n` names: its last segment in the scope its other
    /// segments name.
    fn define(&mut self, n: &Name, obj: Object) -> R<NodeId> {
        let (last, parents) = n
            .segs
            .split_last()
            .ok_or(Error::Type("a definition without a name"))?;
        let ns = &self.aml.ns;
        let mut base = if n.root {
            ROOT
        } else {
            ns.up(self.frame().scope, n.carets)
        };
        for s in parents {
            base = ns
                .child(base, s)
                .map(|c| ns.follow(c))
                .ok_or_else(|| Error::NotFound(n.text()))?;
        }
        let (id, dup) = self.aml.ns.add(base, *last, obj);
        let f = self.frame_mut();
        if !f.load && !dup {
            f.temps.push(id);
        }
        self.dups += dup as usize;
        Ok(id)
    }

    /// As [`Self::define`], creating missing parent scopes (External).
    fn define_path(&mut self, n: &Name, obj: Object) -> R<NodeId> {
        let (last, parents) = n
            .segs
            .split_last()
            .ok_or(Error::Type("a definition without a name"))?;
        let mut base = if n.root {
            ROOT
        } else {
            self.aml.ns.up(self.frame().scope, n.carets)
        };
        for s in parents {
            base = match self.aml.ns.child(base, s) {
                Some(c) => self.aml.ns.follow(c),
                None => self.aml.ns.add(base, *s, Object::Scope).0,
            };
        }
        Ok(self.aml.ns.add(base, *last, obj).0)
    }

    // ----- operands -----

    /// A TermArg.
    fn eval(&mut self, c: &mut Cur) -> R<Value> {
        self.enter()?;
        let r = self.eval_inner(c);
        self.nesting -= 1;
        r
    }

    fn int_arg(&mut self, c: &mut Cur) -> R<u64> {
        let v = self.eval(c)?;
        self.to_int(&v)
    }

    fn to_int(&mut self, v: &Value) -> R<u64> {
        let i64 = self.int64();
        match v {
            Value::Uninit => Ok(0),
            Value::Node(id) => {
                let v = self.read_named(*id)?;
                if let Value::Node(_) = v {
                    return Err(Error::Type("an object where an integer is needed"));
                }
                self.to_int(&v)
            },
            Value::Ref(_) => Err(Error::Type("a reference where an integer is needed")),
            v => v.to_int(i64).ok_or(Error::Type("not an integer")),
        }
    }

    fn buf_arg(&mut self, c: &mut Cur) -> R<BufRef> {
        match self.eval(c)? {
            Value::Buf(b) => Ok(b),
            v => {
                let b = v.to_buf(self.int64()).ok_or(Error::Type("not a buffer"))?;
                Ok(Rc::new(core::cell::RefCell::new(b)))
            },
        }
    }

    fn str_arg(&mut self, c: &mut Cur) -> R<Vec<u8>> {
        let v = self.eval(c)?;
        v.to_str(self.int64()).ok_or(Error::Type("not a string"))
    }

    fn eval_inner(&mut self, c: &mut Cur) -> R<Value> {
        let op = c.byte()?;
        Ok(match op {
            0x00 => Value::Int(0),
            0x01 => Value::Int(1),
            0xFF => Value::Int(self.ones()),
            0x0A => Value::Int(c.le(1)?),
            0x0B => Value::Int(c.le(2)?),
            0x0C => Value::Int(c.le(4)?),
            0x0E => Value::Int(self.mask(c.le(8)?)),
            0x0D => return self.ev_1(c, op),
            0x11 => return self.ev_2(c, op),
            0x12 | 0x13 => return self.ev_3(c, op),
            0x60..=0x67 => self.frame().locals[(op - 0x60) as usize].clone(),
            0x68..=0x6E => self.frame().args[(op - 0x68) as usize].clone(),
            b if is_name_start(b) => return self.ev_4(c, op),
            0x5B => return self.ext_eval(c),
            0x70 => return self.ev_5(c, op),
            0x71 => {
                let t = self.target(c)?;
                Value::Ref(self.target_ref(t)?)
            },
            0x72 | 0x74 | 0x77 | 0x79 | 0x7A | 0x7B | 0x7C | 0x7D | 0x7E | 0x7F | 0x85 => {
                return self.ev_6(c, op)
            },
            0x73 => return self.ev_7(c, op),
            0x75 | 0x76 => return self.ev_8(c, op),
            0x78 => return self.ev_9(c, op),
            0x80 => {
                let a = self.int_arg(c)?;
                self.result(c, Value::Int(self.mask(!a)))?
            },
            0x81 | 0x82 => return self.ev_10(c, op),
            0x83 => return self.ev_11(c, op),
            0x84 => return self.ev_12(c, op),
            0x87 => return self.ev_13(c, op),
            0x88 => return self.ev_14(c, op),
            0x89 => return self.ev_15(c, op),
            0x8E => {
                let t = self.target(c)?;
                Value::Int(self.object_type(&t))
            },
            0x90 | 0x91 => return self.ev_16(c, op),
            0x92 => {
                let a = self.int_arg(c)?;
                self.truth(a == 0)
            },
            0x93..=0x95 => return self.ev_17(c, op),
            0x96 => return self.ev_18(c, op),
            0x97 | 0x98 => return self.ev_19(c, op),
            0x99 => return self.ev_20(c, op),
            0x9C => return self.ev_21(c, op),
            0x9D => return self.ev_22(c, op),
            0x9E => return self.ev_23(c, op),
            _ => return Err(Error::BadOpcode(op as u16)),
        })
    }

    #[inline(never)]
    fn ev_1(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let start = c.pos;
            while c.byte()? != 0 {}
            self.charge(c.pos - start)?;
            Value::Str(c.code[start..c.pos - 1].to_vec())
        })
    }

    #[inline(never)]
    fn ev_2(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let end = c.pkg_end()?;
            let saved = c.end;
            c.end = end;
            let size = self.int_arg(c);
            c.end = saved;
            let size = size? as usize;
            let init_len = end - c.pos;
            self.sized(size.max(init_len))?;
            let init = &c.code[c.pos..end];
            let mut b = alloc::vec![0u8; size.max(init.len())];
            b[..init.len()].copy_from_slice(init);
            c.pos = end;
            Value::buf(b)
        })
    }

    #[inline(never)]
    fn ev_3(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let end = c.pkg_end()?;
            let saved = c.end;
            c.end = end;
            let r = (|| -> R<Value> {
                let count = if op == 0x12 {
                    c.byte()? as usize
                } else {
                    self.int_arg(c)? as usize
                };
                if count > 1 << 16 {
                    return Err(Error::Type("a package of more than 65536 elements"));
                }
                let mut v = Vec::new();
                while c.pos < end {
                    let b = c.peek().ok_or(Error::Truncated)?;
                    if is_name_start(b) {
                        let n = c.name()?;
                        v.push(match self.resolve(&n) {
                            Some(id) => Value::Node(id),
                            None => Value::Name(n.text().into_bytes()),
                        });
                    } else {
                        let e = self.eval(c)?;
                        // (a package in a package is a copy: its depth stays bounded)
                        let e = if let Value::Pkg(_) = e { self.copy(&e)? } else { e };
                        // (what the element keeps, beside its slot)
                        self.charge(kept_size(&e))?;
                        v.push(e);
                    }
                }
                self.charge(v.len().max(count).saturating_mul(32))?;
                if v.len() < count {
                    v.resize(count, Value::Uninit);
                }
                Ok(Value::pkg(v))
            })();
            c.end = saved;
            c.pos = end;
            r?
        })
    }

    #[inline(never)]
    fn ev_4(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            c.pos -= 1;
            let n = c.name()?;
            let id = self.resolve(&n).ok_or_else(|| Error::NotFound(n.text()))?;
            let argc = match self.aml.ns.obj(id) {
                Object::Method(m) => m.args,
                Object::Native(_) => 1,
                Object::External { kind: 8, args } => *args,
                _ => return self.read_named(id),
            };
            let mut args = Vec::new();
            for _ in 0..argc {
                args.push(self.eval(c)?);
            }
            self.call(id, args)?
        })
    }

    #[inline(never)]
    fn ev_5(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let v = self.eval(c)?;
            let t = self.target(c)?;
            self.store(&t, v.clone())?;
            v
        })
    }

    #[inline(never)]
    fn ev_6(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let a = self.int_arg(c)?;
            let b = self.int_arg(c)?;
            let r = match op {
                0x72 => a.wrapping_add(b),
                0x74 => a.wrapping_sub(b),
                0x77 => a.wrapping_mul(b),
                0x79 => {
                    if b >= 64 {
                        0
                    } else {
                        a << b
                    }
                },
                0x7A => {
                    if b >= 64 {
                        0
                    } else {
                        a >> b
                    }
                },
                0x7B => a & b,
                0x7C => !(a & b),
                0x7D => a | b,
                0x7E => !(a | b),
                0x7F => a ^ b,
                _ => {
                    if b == 0 {
                        return Err(Error::DivZero);
                    }
                    a % b
                },
            };
            self.result(c, Value::Int(self.mask(r)))?
        })
    }

    #[inline(never)]
    fn ev_7(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let a = self.eval(c)?;
            let b = self.eval(c)?;
            let a = self.deref_node(a)?;
            let b = self.deref_node(b)?;
            let r = match &a {
                Value::Int(x) => {
                    let mut v = Value::Int(*x).to_buf(i64).unwrap_or_default();
                    let y = self.to_int(&b)?;
                    v.extend(Value::Int(y).to_buf(i64).unwrap_or_default());
                    self.sized(v.len())?;
                    Value::buf(v)
                },
                Value::Str(s) => {
                    let mut v = s.clone();
                    let t = b.to_str(i64).ok_or(Error::Type("Concatenate"))?;
                    self.sized(v.len().saturating_add(t.len()))?;
                    v.extend(t);
                    Value::Str(v)
                },
                Value::Buf(x) => {
                    let mut v = x.borrow().clone();
                    let t = b.to_buf(i64).ok_or(Error::Type("Concatenate"))?;
                    self.sized(v.len().saturating_add(t.len()))?;
                    v.extend(t);
                    Value::buf(v)
                },
                _ => return Err(Error::Type("Concatenate")),
            };
            self.result(c, r)?
        })
    }

    #[inline(never)]
    fn ev_8(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let t = self.target(c)?;
            let v = self.read_target(&t)?;
            let v = self.to_int(&v)?;
            let r = self.mask(if op == 0x75 {
                v.wrapping_add(1)
            } else {
                v.wrapping_sub(1)
            });
            self.store(&t, Value::Int(r))?;
            Value::Int(r)
        })
    }

    #[inline(never)]
    fn ev_9(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let a = self.int_arg(c)?;
            let b = self.int_arg(c)?;
            if b == 0 {
                return Err(Error::DivZero);
            }
            let rem = self.target(c)?;
            self.store(&rem, Value::Int(a % b))?;
            let quo = self.target(c)?;
            self.store(&quo, Value::Int(a / b))?;
            Value::Int(a / b)
        })
    }

    #[inline(never)]
    fn ev_10(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let a = self.int_arg(c)?;
            let r = if a == 0 {
                0
            } else if op == 0x81 {
                64 - a.leading_zeros() as u64
            } else {
                a.trailing_zeros() as u64 + 1
            };
            self.result(c, Value::Int(r))?
        })
    }

    #[inline(never)]
    fn ev_11(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let v = self.eval(c)?;
            match v {
                Value::Ref(r) => self.read_ref(&r)?,
                Value::Str(s) => {
                    let id = self
                        .aml
                        .ns
                        .lookup_path(self.frame().scope, core::str::from_utf8(&s).unwrap_or(""))
                        .ok_or_else(|| Error::NotFound(String::from_utf8_lossy(&s).into()))?;
                    self.read_named(id)?
                },
                Value::Node(id) => self.read_named(id)?,
                _ => return Err(Error::Type("DerefOf of a non-reference")),
            }
        })
    }

    #[inline(never)]
    fn ev_12(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let a = self.buf_arg(c)?;
            let b = self.buf_arg(c)?;
            let strip = |v: &[u8]| -> Vec<u8> {
                let mut v = v.to_vec();
                if v.len() >= 2 && v[v.len() - 2] == 0x79 {
                    v.truncate(v.len() - 2);
                }
                v
            };
            let mut r = strip(&a.borrow());
            r.extend(strip(&b.borrow()));
            r.extend([0x79, 0x00]);
            self.sized(r.len())?;
            self.result(c, Value::buf(r))?
        })
    }

    #[inline(never)]
    fn ev_13(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let t = self.target(c)?;
            let v = self.read_target(&t)?;
            let v = self.deref_node(v)?;
            Value::Int(match v {
                Value::Str(s) => s.len() as u64,
                Value::Buf(b) => b.borrow().len() as u64,
                Value::Pkg(p) => p.borrow().len() as u64,
                _ => return Err(Error::Type("SizeOf")),
            })
        })
    }

    #[inline(never)]
    fn ev_14(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let src = self.eval(c)?;
            let src = self.deref_node(src)?;
            let i = self.int_arg(c)? as usize;
            let r = match src {
                Value::Pkg(p) => {
                    if i >= p.borrow().len() {
                        return Err(Error::Index);
                    }
                    Reference::Elem(p, i)
                },
                Value::Buf(b) => {
                    if i >= b.borrow().len() {
                        return Err(Error::Index);
                    }
                    Reference::Byte(b, i)
                },
                Value::Str(s) => {
                    if i >= s.len() {
                        return Err(Error::Index);
                    }
                    self.charge(s.len())?;
                    Reference::Byte(Rc::new(core::cell::RefCell::new(s)), i)
                },
                _ => return Err(Error::Type("Index of a non-container")),
            };
            let r = Value::Ref(Rc::new(r));
            self.result(c, r)?
        })
    }

    #[inline(never)]
    fn ev_15(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let p = self.eval(c)?;
            let Value::Pkg(p) = self.deref_node(p)? else {
                return Err(Error::Type("Match of a non-package"));
            };
            let op1 = c.byte()?;
            let v1 = self.eval(c)?;
            let op2 = c.byte()?;
            let v2 = self.eval(c)?;
            let start = self.int_arg(c)? as usize;
            let elems: Vec<Value> = p.borrow().clone();
            let mut found = self.ones();
            for (i, e) in elems.iter().enumerate().skip(start) {
                let e = self.deref_node(e.clone())?;
                if matches!(e, Value::Uninit | Value::Pkg(_)) {
                    continue;
                }
                if self.match_op(op1, &e, &v1)? && self.match_op(op2, &e, &v2)? {
                    found = i as u64;
                    break;
                }
            }
            Value::Int(found)
        })
    }

    #[inline(never)]
    fn ev_16(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let a = self.int_arg(c)?;
            let b = self.int_arg(c)?;
            self.truth(if op == 0x90 {
                a != 0 && b != 0
            } else {
                a != 0 || b != 0
            })
        })
    }

    #[inline(never)]
    fn ev_17(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let a = self.eval(c)?;
            let b = self.eval(c)?;
            let o = self.compare(&a, &b)?;
            self.truth(match op {
                0x93 => o == Ordering::Equal,
                0x94 => o == Ordering::Greater,
                _ => o == Ordering::Less,
            })
        })
    }

    #[inline(never)]
    fn ev_18(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let v = self.eval(c)?;
            let v = self.deref_node(v)?;
            let b = v.to_buf(i64).ok_or(Error::Type("ToBuffer"))?;
            self.sized(b.len())?;
            self.result(c, Value::buf(b))?
        })
    }

    #[inline(never)]
    fn ev_19(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let v = self.eval(c)?;
            let v = self.deref_node(v)?;
            let s = match (&v, op) {
                (Value::Str(s), _) => {
                    self.sized(s.len())?;
                    s.clone()
                },
                (Value::Int(i), 0x97) => format!("{}", i).into_bytes(),
                (Value::Int(i), _) => value::hex_digits(*i, if i64 { 16 } else { 8 }),
                (Value::Buf(b), _) => {
                    // (the size first: at most "255," or "0xFF," a byte)
                    let b = b.borrow();
                    let per = if op == 0x97 { 4 } else { 5 };
                    self.sized(b.len().saturating_mul(per))?;
                    let mut t = Vec::with_capacity(b.len() * per);
                    for (k, x) in b.iter().enumerate() {
                        if k > 0 {
                            t.push(b',');
                        }
                        if op == 0x97 {
                            t.extend_from_slice(format!("{}", x).as_bytes());
                        } else {
                            t.extend_from_slice(b"0x");
                            t.extend_from_slice(&value::hex_digits(*x as u64, 2));
                        }
                    }
                    t
                },
                _ => return Err(Error::Type("ToString")),
            };
            self.result(c, Value::Str(s))?
        })
    }

    #[inline(never)]
    fn ev_20(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let v = self.eval(c)?;
            let v = self.deref_node(v)?;
            let r = match &v {
                Value::Str(s) => self.mask(value::parse_int_explicit(s)),
                v => self.to_int(v)?,
            };
            self.result(c, Value::Int(r))?
        })
    }

    #[inline(never)]
    fn ev_21(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let b = self.buf_arg(c)?;
            let n = self.int_arg(c)?;
            let b = b.borrow();
            let mut k = b.iter().take_while(|x| **x != 0).count();
            if n != self.ones() && (n as usize) < k {
                k = n as usize;
            }
            self.sized(k)?;
            let s = b[..k].to_vec();
            drop(b);
            self.result(c, Value::Str(s))?
        })
    }

    #[inline(never)]
    fn ev_22(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let v = self.eval(c)?;
            let t = self.target(c)?;
            let cv = self.copy(&v)?;
            self.copy_object(&t, cv)?;
            v
        })
    }

    #[inline(never)]
    fn ev_23(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let v = self.eval(c)?;
            let v = self.deref_node(v)?;
            let i = self.int_arg(c)? as usize;
            let n = self.int_arg(c)? as usize;
            let len = match &v {
                Value::Str(s) => s.len(),
                Value::Buf(b) => b.borrow().len(),
                _ => return Err(Error::Type("Mid")),
            };
            self.sized(n.min(len.saturating_sub(i)))?;
            let r = match v {
                Value::Str(s) => Value::Str(s.get(i..).map_or(Vec::new(), |t| t[..n.min(t.len())].to_vec())),
                Value::Buf(b) => Value::buf(
                    b.borrow()
                        .get(i..)
                        .map_or(Vec::new(), |t| t[..n.min(t.len())].to_vec()),
                ),
                _ => return Err(Error::Type("Mid")),
            };
            self.result(c, r)?
        })
    }

    fn ext_eval(&mut self, c: &mut Cur) -> R<Value> {
        let op = c.byte()?;
        Ok(match op {
            0x12 => return self.xev_1(c, op),
            0x23 => return self.xev_2(c, op),
            0x25 => return self.xev_3(c, op),
            0x28 => return self.xev_4(c, op),
            0x29 => return self.xev_5(c, op),
            0x30 => Value::Int(0x2023_0628),
            0x33 => Value::Int(self.host.now_ns() / 100),
            0x31 => return Err(Error::Type("Debug as an operand")),
            0x1F | 0x20 => return Err(Error::Unsupported("Load/LoadTable")),
            _ => return Err(Error::BadOpcode(0x5B00 | op as u16)),
        })
    }

    #[inline(never)]
    fn xev_1(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let found = self.target_opt(c)?;
            let t = self.target(c)?;
            match found {
                Some(src) => {
                    let r = self.target_ref(src)?;
                    self.store(&t, Value::Ref(r))?;
                    self.truth(true)
                },
                None => self.truth(false),
            }
        })
    }

    #[inline(never)]
    fn xev_2(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let _ = self.target(c)?;
            c.le(2)?;
            Value::Int(0)
        })
    }

    #[inline(never)]
    fn xev_3(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let t = self.target(c)?;
            let _timeout = self.int_arg(c)?;
            let mut got = false;
            if let Target::Node(id) = t {
                if let Object::Event(n) = self.aml.ns.obj_mut(id) {
                    if *n > 0 {
                        *n -= 1;
                        got = true;
                    }
                }
            }
            self.truth(!got)
        })
    }

    #[inline(never)]
    fn xev_4(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let a = self.int_arg(c)?;
            let mut r = 0u64;
            let mut m = 1u64;
            for i in 0..16 {
                r = r.wrapping_add(((a >> (i * 4)) & 0xF) * m);
                m = m.wrapping_mul(10);
            }
            self.result(c, Value::Int(self.mask(r)))?
        })
    }

    #[inline(never)]
    fn xev_5(&mut self, c: &mut Cur, op: u8) -> R<Value> {
        let _ = op;
        #[allow(unused_variables)]
        let i64 = self.int64();
        Ok({
            let mut a = self.int_arg(c)?;
            let mut r = 0u64;
            for i in 0..16 {
                r |= (a % 10) << (i * 4);
                a /= 10;
            }
            self.result(c, Value::Int(self.mask(r)))?
        })
    }

    /// The optional Target after an operator's operands: stores `v` there; returns `v`.
    fn result(&mut self, c: &mut Cur, v: Value) -> R<Value> {
        let t = self.target(c)?;
        self.store(&t, v.clone())?;
        Ok(v)
    }

    fn match_op(&mut self, op: u8, e: &Value, v: &Value) -> R<bool> {
        if op == 0 {
            return Ok(true);
        }
        let o = self.compare(e, v)?;
        Ok(match op {
            1 => o == Ordering::Equal,
            2 => o != Ordering::Greater,
            3 => o == Ordering::Less,
            4 => o != Ordering::Less,
            5 => o == Ordering::Greater,
            _ => false,
        })
    }

    fn compare(&mut self, a: &Value, b: &Value) -> R<Ordering> {
        let i64 = self.int64();
        let a = self.deref_node(a.clone())?;
        let b = self.deref_node(b.clone())?;
        Ok(match &a {
            Value::Str(s) => s
                .as_slice()
                .cmp(&b.to_str(i64).ok_or(Error::Type("compare"))?[..]),
            Value::Buf(x) => x
                .borrow()
                .as_slice()
                .cmp(&b.to_buf(i64).ok_or(Error::Type("compare"))?[..]),
            _ => {
                let x = self.to_int(&a)?;
                let y = self.to_int(&b)?;
                x.cmp(&y)
            },
        })
    }

    /// A package element or operand naming a data object: its value.
    fn deref_node(&mut self, v: Value) -> R<Value> {
        match v {
            Value::Node(id) => match self.aml.ns.obj(id) {
                Object::Value(_) | Object::Field(_) | Object::BufferField { .. } => self.read_named(id),
                _ => Ok(Value::Node(id)),
            },
            v => Ok(v),
        }
    }

    // ----- targets -----

    /// A SuperName or Target (a name never calls a method here).
    fn target(&mut self, c: &mut Cur) -> R<Target> {
        let b = c.peek().ok_or(Error::Truncated)?;
        Ok(match b {
            0x00 => {
                c.pos += 1;
                Target::None
            },
            0x60..=0x67 => {
                c.pos += 1;
                Target::Local(b - 0x60)
            },
            0x68..=0x6E => {
                c.pos += 1;
                Target::Arg(b - 0x68)
            },
            0x5B if c.peek2() == Some(0x31) => {
                c.pos += 2;
                Target::Debug
            },
            b if is_name_start(b) => {
                let n = c.name()?;
                Target::Node(self.resolve(&n).ok_or_else(|| Error::NotFound(n.text()))?)
            },
            0x83 => {
                // DerefOf as a target: what the reference points at
                c.pos += 1;
                match self.eval(c)? {
                    Value::Ref(r) => Target::Ref(r),
                    Value::Node(id) => Target::Node(id),
                    Value::Str(s) => {
                        let p = String::from_utf8_lossy(&s).into_owned();
                        Target::Node(
                            self.aml
                                .ns
                                .lookup_path(self.frame().scope, &p)
                                .ok_or(Error::NotFound(p))?,
                        )
                    },
                    _ => return Err(Error::Type("DerefOf of a non-reference")),
                }
            },
            0x71 | 0x88 => match self.eval(c)? {
                Value::Ref(r) => Target::Ref(r),
                Value::Node(id) => Target::Node(id),
                _ => return Err(Error::Type("a target that is not a reference")),
            },
            _ => return Err(Error::BadOpcode(b as u16)),
        })
    }

    /// CondRefOf's SuperName: None when the name does not exist (or is only declared).
    fn target_opt(&mut self, c: &mut Cur) -> R<Option<Target>> {
        if c.peek().is_some_and(is_name_start) {
            let n = c.name()?;
            return Ok(match self.resolve(&n) {
                Some(id) if !matches!(self.aml.ns.obj(id), Object::External { .. } | Object::Removed) => {
                    Some(Target::Node(id))
                },
                _ => None,
            });
        }
        let t = self.target(c)?;
        if let Target::Local(i) = t {
            if matches!(self.frame().locals[i as usize], Value::Uninit) {
                return Ok(None);
            }
        }
        Ok(Some(t))
    }

    fn target_ref(&mut self, t: Target) -> R<Rc<Reference>> {
        let d = self.frames.len() - 1;
        Ok(match t {
            Target::Local(i) => Rc::new(Reference::Local(d, i)),
            Target::Arg(i) => match &self.frame().args[i as usize] {
                Value::Ref(r) => r.clone(),
                _ => Rc::new(Reference::Arg(d, i)),
            },
            Target::Node(id) => Rc::new(Reference::Node(id)),
            Target::Ref(r) => r,
            Target::None | Target::Debug => return Err(Error::Type("RefOf of nothing")),
        })
    }

    fn read_target(&mut self, t: &Target) -> R<Value> {
        match t {
            Target::Local(i) => Ok(self.frame().locals[*i as usize].clone()),
            Target::Arg(i) => match self.frame().args[*i as usize].clone() {
                Value::Ref(r) => self.read_ref(&r),
                v => Ok(v),
            },
            Target::Node(id) => self.read_named(*id),
            Target::Ref(r) => self.read_ref(r),
            _ => Err(Error::Type("a read of nothing")),
        }
    }

    fn object_type(&mut self, t: &Target) -> u64 {
        match t {
            Target::Debug => 16,
            Target::Node(id) => self.node_type(*id),
            Target::Ref(r) => match &**r {
                Reference::Node(id) => self.node_type(*id),
                _ => self.read_ref(r).map_or(0, |v| v.type_number()),
            },
            t => self.read_target(t).map_or(0, |v| v.type_number()),
        }
    }

    fn node_type(&self, id: NodeId) -> u64 {
        match self.aml.ns.obj(id) {
            Object::Value(v) => v.type_number(),
            Object::Field(_) => 5,
            Object::Device => 6,
            Object::Event(_) => 7,
            Object::Method(_) | Object::Native(_) => 8,
            Object::Mutex(_) => 9,
            Object::Region(_) => 10,
            Object::PowerResource { .. } => 11,
            Object::Processor { .. } => 12,
            Object::ThermalZone => 13,
            Object::BufferField { .. } => 14,
            _ => 0,
        }
    }

    fn read_ref(&mut self, r: &Reference) -> R<Value> {
        match r {
            Reference::Node(id) => self.read_named(*id),
            Reference::Elem(p, i) => p.borrow().get(*i).cloned().ok_or(Error::Index),
            Reference::Byte(b, i) => b
                .borrow()
                .get(*i)
                .map(|x| Value::Int(*x as u64))
                .ok_or(Error::Index),
            Reference::Local(d, i) => self
                .frames
                .get(*d)
                .map(|f| f.locals[*i as usize].clone())
                .ok_or(Error::Index),
            Reference::Arg(d, i) => self
                .frames
                .get(*d)
                .map(|f| f.args[*i as usize].clone())
                .ok_or(Error::Index),
        }
    }

    fn store(&mut self, t: &Target, v: Value) -> R<()> {
        match t {
            Target::None => Ok(()),
            Target::Local(i) => {
                let v = self.copy(&v)?;
                self.frame_mut().locals[*i as usize] = v;
                Ok(())
            },
            Target::Arg(i) => match self.frame().args[*i as usize].clone() {
                Value::Ref(r) => self.write_ref(&r, v),
                _ => {
                    let v = self.copy(&v)?;
                    self.frame_mut().args[*i as usize] = v;
                    Ok(())
                },
            },
            Target::Debug => {
                let text = self.debug_text(&v);
                self.host.debug(&text);
                Ok(())
            },
            Target::Node(id) => self.write_node(*id, v),
            Target::Ref(r) => self.write_ref(r, v),
        }
    }

    fn copy_object(&mut self, t: &Target, v: Value) -> R<()> {
        match t {
            Target::Node(id) => {
                self.aml.ns.set(*id, Object::Value(v));
                Ok(())
            },
            Target::Arg(i) => {
                self.frame_mut().args[*i as usize] = v;
                Ok(())
            },
            t => self.store(t, v),
        }
    }

    fn debug_text(&mut self, v: &Value) -> String {
        match v {
            Value::Int(i) => format!("{:#x}", i),
            Value::Str(s) => String::from_utf8_lossy(s).into_owned(),
            Value::Buf(b) => format!("buffer {:02x?}", &b.borrow()[..b.borrow().len().min(32)]),
            Value::Pkg(p) => format!("package of {}", p.borrow().len()),
            Value::Node(id) => self.aml.ns.path(*id),
            Value::Ref(_) => String::from("a reference"),
            Value::Name(n) => String::from_utf8_lossy(n).into_owned(),
            Value::Uninit => String::from("uninitialized"),
        }
    }

    fn write_ref(&mut self, r: &Reference, v: Value) -> R<()> {
        match r {
            Reference::Node(id) => self.write_node(*id, v),
            Reference::Elem(p, i) => {
                // (the copy first: `v` may be this very package, borrowed by the copy)
                let v = self.copy(&v)?;
                let mut p = p.borrow_mut();
                let e = p.get_mut(*i).ok_or(Error::Index)?;
                *e = v;
                Ok(())
            },
            Reference::Byte(b, i) => {
                let x = self.to_int(&v)? as u8;
                *b.borrow_mut().get_mut(*i).ok_or(Error::Index)? = x;
                Ok(())
            },
            Reference::Local(d, i) => {
                let v = self.copy(&v)?;
                self.frames.get_mut(*d).ok_or(Error::Index)?.locals[*i as usize] = v;
                Ok(())
            },
            Reference::Arg(d, i) => {
                let v = self.copy(&v)?;
                self.frames.get_mut(*d).ok_or(Error::Index)?.args[*i as usize] = v;
                Ok(())
            },
        }
    }

    /// A Store to a named object: converted to the object's type (ACPI 6.5 section
    /// 19.3.5.8); a buffer keeps its length and is overwritten in place.
    fn write_node(&mut self, id: NodeId, v: Value) -> R<()> {
        let i64 = self.int64();
        let v = self.deref_node(v)?;
        match self.aml.ns.obj(id).clone() {
            Object::Value(old) => {
                let new = match old {
                    Value::Int(_) => Value::Int(self.to_int(&v)?),
                    Value::Str(_) => Value::Str(v.to_str(i64).ok_or(Error::Type("a store to a string"))?),
                    Value::Buf(b) => {
                        let src = v.to_buf(i64).ok_or(Error::Type("a store to a buffer"))?;
                        let mut b = b.borrow_mut();
                        let n = b.len();
                        b.iter_mut().for_each(|x| *x = 0);
                        let k = n.min(src.len());
                        b[..k].copy_from_slice(&src[..k]);
                        return Ok(());
                    },
                    _ => self.copy(&v)?,
                };
                self.aml.ns.set(id, Object::Value(new));
                Ok(())
            },
            Object::Field(f) => self.field_write(&f, &v),
            Object::BufferField { buf, bit, len } => {
                let src = match &v {
                    Value::Int(x) => x.to_le_bytes().to_vec(),
                    v => v.to_buf(i64).ok_or(Error::Type("a store to a buffer field"))?,
                };
                let mut b = buf.borrow_mut();
                for i in 0..len {
                    let x = field::get_bits(&src, i, 1);
                    field::put_bits(&mut b, bit + i, 1, x);
                }
                Ok(())
            },
            Object::Scope | Object::External { .. } => {
                let v = self.copy(&v)?;
                self.aml.ns.set(id, Object::Value(v));
                Ok(())
            },
            _ => Err(Error::Type("a store to an object that holds no data")),
        }
    }

    fn read_named(&mut self, id: NodeId) -> R<Value> {
        match self.aml.ns.obj(id).clone() {
            Object::Value(v) => Ok(v),
            Object::Field(f) => self.field_read(&f),
            Object::BufferField { buf, bit, len } => {
                let b = buf.borrow();
                if len <= 64 && (len <= 32 || self.int64()) {
                    Ok(Value::Int(field::get_bits(&b, bit, len as u32)))
                } else {
                    let n = usize::try_from(len.div_ceil(8)).map_err(|_| Error::SizeLimit)?;
                    drop(b);
                    self.sized(n)?;
                    let b = buf.borrow();
                    let mut out = alloc::vec![0u8; n];
                    for i in 0..len {
                        field::put_bits(&mut out, i, 1, field::get_bits(&b, bit + i, 1));
                    }
                    Ok(Value::buf(out))
                }
            },
            Object::Method(_) | Object::Native(_) => self.call(id, Vec::new()),
            Object::External { .. } | Object::Removed => Err(Error::NotFound(self.aml.ns.path(id))),
            _ => Ok(Value::Node(id)),
        }
    }

    // ----- fields and regions -----

    fn field_space(&self, k: &FieldKind) -> Option<u8> {
        let r = match k {
            FieldKind::Region(r) | FieldKind::Bank { region: r, .. } => *r,
            FieldKind::Index { .. } => return None,
        };
        match self.aml.ns.obj(r) {
            Object::Region(reg) => Some(reg.space),
            _ => None,
        }
    }

    fn field_read(&mut self, f: &FieldUnit) -> R<Value> {
        // (an IndexField or BankField may name itself: bounded like any nested term)
        self.enter()?;
        let r = self.field_read_in(f);
        self.nesting -= 1;
        r
    }

    /// A field's size and its region's bounds, before any access or allocation.
    fn field_check(&mut self, f: &FieldUnit, w: u8) -> R<()> {
        let bytes = usize::try_from(f.len.div_ceil(8)).map_err(|_| Error::SizeLimit)?.max(1);
        self.sized(bytes)?;
        if f.len == 0 {
            // (no access: a zero-length unit may sit at its region's very end)
            return Ok(());
        }
        let r = match f.kind {
            FieldKind::Region(r) | FieldKind::Bank { region: r, .. } => r,
            FieldKind::Index { .. } => return Ok(()),
        };
        if let Object::Region(reg) = self.aml.ns.obj(r) {
            if field::units_end(f.bit, f.len, w).is_none_or(|e| e > reg.len) {
                return Err(Error::BadRegion("a field past its region's end"));
            }
        }
        Ok(())
    }

    fn field_read_in(&mut self, f: &FieldUnit) -> R<Value> {
        let bytes = (f.len.div_ceil(8) as usize).max(1);
        let w = field::access_bytes(f.access, f.bit, f.len, self.field_space(&f.kind));
        self.field_check(f, w)?;
        let mut out = alloc::vec![0u8; bytes];
        for (boff, lo, n, at) in field::units(f.bit, f.len, w) {
            self.tick()?;
            let raw = self.unit_io(&f.kind, boff, w, None)?;
            field::put_bits(&mut out, at, n, (raw >> lo) & field::mask(0, n));
        }
        let wide = if self.int64() { 64 } else { 32 };
        if f.len <= wide {
            Ok(Value::Int(out.iter().rev().fold(0u64, |a, &b| a << 8 | b as u64)))
        } else {
            Ok(Value::buf(out))
        }
    }

    fn field_write(&mut self, f: &FieldUnit, v: &Value) -> R<()> {
        self.enter()?;
        let r = self.field_write_in(f, v);
        self.nesting -= 1;
        r
    }

    fn field_write_in(&mut self, f: &FieldUnit, v: &Value) -> R<()> {
        let i64 = self.int64();
        let w = field::access_bytes(f.access, f.bit, f.len, self.field_space(&f.kind));
        self.field_check(f, w)?;
        let src = match v {
            Value::Int(x) => x.to_le_bytes().to_vec(),
            Value::Uninit => alloc::vec![0u8; 8],
            v => v.to_buf(i64).ok_or(Error::Type("a store to a field"))?,
        };
        for (boff, lo, n, at) in field::units(f.bit, f.len, w) {
            self.tick()?;
            let bits = field::get_bits(&src, at, n);
            let m = field::mask(lo, n);
            let base = if n == w as u32 * 8 {
                0
            } else {
                match f.update {
                    0 => self.unit_io(&f.kind, boff, w, None)?,
                    1 => u64::MAX,
                    _ => 0,
                }
            };
            let nv = (base & !m) | ((bits << lo) & m);
            let nv = if w == 8 {
                nv
            } else {
                nv & field::mask(0, w as u32 * 8)
            };
            self.unit_io(&f.kind, boff, w, Some(nv))?;
        }
        Ok(())
    }

    /// One access unit of a field: a read (`write` None) or a write.
    fn unit_io(&mut self, k: &FieldKind, boff: u64, w: u8, write: Option<u64>) -> R<u64> {
        match k {
            FieldKind::Region(r) => self.region_io(*r, boff, w, write),
            FieldKind::Bank { region, bank, value } => {
                self.write_node(*bank, Value::Int(*value))?;
                self.region_io(*region, boff, w, write)
            },
            FieldKind::Index { index, data } => {
                self.write_node(*index, Value::Int(boff))?;
                match write {
                    Some(v) => {
                        self.write_node(*data, Value::Int(v))?;
                        Ok(0)
                    },
                    None => {
                        let v = self.read_named(*data)?;
                        self.to_int(&v)
                    },
                }
            },
        }
    }

    fn region_io(&mut self, rid: NodeId, boff: u64, w: u8, write: Option<u64>) -> R<u64> {
        let Object::Region(r) = self.aml.ns.obj(rid).clone() else {
            return Err(Error::BadRegion("a field of something that is not a region"));
        };
        if boff.checked_add(w as u64).is_none_or(|e| e > r.len) {
            return Err(Error::BadRegion("an access past the region's end"));
        }
        if r.space == SPACE_TABLE {
            if write.is_some() {
                return Err(Error::BadRegion("a write to a table's DataRegion"));
            }
            let t = &self
                .aml
                .tables
                .get((r.offset >> 32) as usize)
                .ok_or(Error::BadRegion("a DataRegion's table"))?
                .bytes;
            let at = ((r.offset & 0xFFFF_FFFF) as usize).saturating_add(boff as usize);
            return Ok(t
                .get(at..at.saturating_add(w as usize))
                .map_or(0, |s| s.iter().rev().fold(0u64, |a, &b| a << 8 | b as u64)));
        }
        let pci = if r.space == SPACE_PCI {
            Some(self.pci_addr(rid)?)
        } else {
            None
        };
        let a = Access {
            space: r.space,
            addr: r.offset.wrapping_add(boff),
            width: w,
            pci,
        };
        self.aml.accesses += 1;
        match write {
            Some(v) => self.host.write(&a, v).map(|_| 0).map_err(|e| Error::Region(e, a)),
            None => self.host.read(&a).map_err(|e| Error::Region(e, a)),
        }
    }

    /// The PCI function of a PCI_Config region: `_ADR` of the device it is in, the bus
    /// from the root bridge's `_BBN` and the secondary bus numbers of the bridges between
    /// (read from their configuration space), the segment from `_SEG`. A failure (a
    /// method that fails, a refused read) fails the access and is not kept: no guess of
    /// bus 0.
    fn pci_addr(&mut self, rid: NodeId) -> R<PciAddr> {
        if let Some(p) = self.aml.pci_cache.get(&rid) {
            return Ok(*p);
        }
        // The chain from the region's device up to the root bridge
        let mut chain = Vec::new();
        let mut n = self.aml.ns.parent(rid);
        let mut root = None;
        loop {
            if self.is_root_bridge(n)? {
                root = Some(n);
                break;
            }
            if n == ROOT {
                break;
            }
            chain.push(n);
            n = self.aml.ns.parent(n);
        }
        let mut p = PciAddr::default();
        if let Some(rb) = root {
            p.bus = self.child_int(rb, b"_BBN")?.unwrap_or(0) as u8;
            p.seg = self.child_int(rb, b"_SEG")?.unwrap_or(0) as u16;
        }
        chain.reverse();
        // Bridges between the root bridge and the region's device
        for (i, &d) in chain.iter().enumerate() {
            let Some(adr) = self.child_int(d, b"_ADR")? else {
                continue;
            };
            let (dev, func) = (((adr >> 16) & 0x1F) as u8, (adr & 7) as u8);
            if i + 1 == chain.len()
                || chain[i + 1..]
                    .iter()
                    .all(|&x| self.aml.ns.child(x, b"_ADR").is_none())
            {
                p.dev = dev;
                p.func = func;
                break;
            }
            let here = PciAddr { dev, func, ..p };
            let rd = |me: &mut Self, addr: u64| {
                let a = Access {
                    space: SPACE_PCI,
                    addr,
                    width: 1,
                    pci: Some(here),
                };
                me.host.read(&a).map_err(|e| Error::Region(e, a))
            };
            let ht = rd(self, 0x0E)?;
            if ht & 0x7F == 1 {
                p.bus = rd(self, 0x19)? as u8;
            }
        }
        if chain.is_empty() {
            // A region of the root bridge itself: its _ADR (0 on most machines)
            if let Some(rb) = root {
                if let Some(adr) = self.child_int(rb, b"_ADR")? {
                    p.dev = ((adr >> 16) & 0x1F) as u8;
                    p.func = (adr & 7) as u8;
                }
            }
        }
        self.aml.pci_cache.insert(rid, p);
        Ok(p)
    }

    /// The integer of child `name` of `id`: None when there is none, an error when it fails.
    fn child_int(&mut self, id: NodeId, name: &[u8; 4]) -> R<Option<u64>> {
        let Some(c) = self.aml.ns.child(id, name) else {
            return Ok(None);
        };
        let v = self.call(c, Vec::new())?;
        self.to_int(&v).map(Some)
    }

    /// Whether `id` is a PCI root bridge (PNP0A03/PNP0A08): a `_HID` or `_CID` that fails
    /// fails the access (no guess).
    fn is_root_bridge(&mut self, id: NodeId) -> R<bool> {
        if !matches!(self.aml.ns.obj(id), Object::Device) {
            return Ok(false);
        }
        let mut ids = Vec::new();
        for n in [b"_HID", b"_CID"] {
            if let Some(c) = self.aml.ns.child(id, n) {
                match self.call(c, Vec::new())? {
                    Value::Pkg(p) => ids.extend(p.borrow().iter().filter_map(value::id_text)),
                    v => ids.extend(value::id_text(&v)),
                }
            }
        }
        Ok(ids.iter().any(|s| s == "PNP0A03" || s == "PNP0A08"))
    }
}

/// Where a term that failed while loading ends: its PkgLength's end if it has one, else
/// the end of the list it is in.
fn skip_extent(code: &[u8], start: usize, end: usize) -> usize {
    let op = code[start];
    let at = match op {
        0x10 | 0x14 | 0x11 | 0x12 | 0x13 | 0xA0 | 0xA1 | 0xA2 => start + 1,
        0x5B if start + 1 < end && matches!(code[start + 1], 0x81..=0x87) => start + 2,
        _ => return end,
    };
    let mut c = Cur {
        code: Rc::new(Vec::new()),
        pos: 0,
        end: 0,
    };
    // (a borrowed view: copy the few PkgLength bytes)
    let n = (end - at).min(4);
    c.code = Rc::new(code[at..at + n].to_vec());
    c.end = n;
    match c.pkg_len() {
        Ok(len) if len > 0 && at + len <= end => at + len,
        _ => end,
    }
}
