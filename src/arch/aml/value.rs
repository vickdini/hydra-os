//! AML data objects and their conversions (ACPI 6.5 section 19.3.5).

use super::ns::NodeId;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

/// A buffer shared by its name, its buffer fields and the references into it.
pub type BufRef = Rc<RefCell<Vec<u8>>>;
/// A package's elements, shared the same way. Dropping the last handle frees nested
/// packages (and packages behind element references) with a loop, not by recursion: a
/// package can be nested deeper than any bound by stores into its elements.
#[derive(Clone, Debug)]
pub struct PkgRef(pub Rc<RefCell<Vec<Value>>>);

impl core::ops::Deref for PkgRef {
    type Target = Rc<RefCell<Vec<Value>>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for PkgRef {
    fn drop(&mut self) {
        let mut stack = Vec::new();
        take_elems(&self.0, &mut stack);
        while let Some(v) = stack.pop() {
            match v {
                Value::Pkg(p) => take_elems(&p.0, &mut stack),
                Value::Ref(r) => {
                    if let Ok(Reference::Elem(p, _)) = Rc::try_unwrap(r) {
                        take_elems(&p.0, &mut stack);
                    }
                },
                _ => {},
            }
            // (what is dropped here holds no packages any more)
        }
    }
}

/// Moves the elements of a package nobody else holds onto `stack`.
fn take_elems(p: &Rc<RefCell<Vec<Value>>>, stack: &mut Vec<Value>) {
    if Rc::strong_count(p) == 1 {
        if let Ok(mut g) = p.try_borrow_mut() {
            stack.append(&mut g);
        }
    }
}

/// Where a reference (`RefOf`, `Index`, `CondRefOf`) points.
#[derive(Clone, Debug)]
pub enum Reference {
    /// A named object.
    Node(NodeId),
    /// An element of a package.
    Elem(PkgRef, usize),
    /// A byte of a buffer.
    Byte(BufRef, usize),
    /// `LocalN` / `ArgN` of the call frame at this depth.
    Local(usize, u8),
    Arg(usize, u8),
}

/// An AML value.
#[derive(Clone, Debug, Default)]
pub enum Value {
    #[default]
    Uninit,
    Int(u64),
    Str(Vec<u8>),
    Buf(BufRef),
    Pkg(PkgRef),
    /// An object reference.
    Ref(Rc<Reference>),
    /// A named object that is not data (a device, a method, a region...): what a package
    /// element naming one holds, and what an operand naming one reads as.
    Node(NodeId),
    /// A package element's name that did not resolve when the package was built.
    Name(Vec<u8>),
}

impl Value {
    pub fn buf(b: Vec<u8>) -> Value {
        Value::Buf(Rc::new(RefCell::new(b)))
    }

    pub fn pkg(v: Vec<Value>) -> Value {
        Value::Pkg(PkgRef(Rc::new(RefCell::new(v))))
    }

    pub fn str(s: &str) -> Value {
        Value::Str(Vec::from(s.as_bytes()))
    }

    /// The integer, without conversion.
    pub fn as_int(&self) -> Option<u64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// The ACPI object type number (`ObjectType`).
    pub fn type_number(&self) -> u64 {
        match self {
            Value::Uninit => 0,
            Value::Int(_) => 1,
            Value::Str(_) => 2,
            Value::Buf(_) => 3,
            Value::Pkg(_) => 4,
            Value::Ref(_) | Value::Node(_) | Value::Name(_) => 0,
        }
    }

    /// Implicit conversion to an integer: buffers (little endian, the first 8 or 4 bytes)
    /// and strings (hexadecimal digits) too.
    pub fn to_int(&self, int64: bool) -> Option<u64> {
        let mask = if int64 { u64::MAX } else { 0xFFFF_FFFF };
        match self {
            Value::Int(i) => Some(*i & mask),
            Value::Buf(b) => {
                let b = b.borrow();
                let n = b.len().min(if int64 { 8 } else { 4 });
                Some(b[..n].iter().rev().fold(0u64, |a, &x| a << 8 | x as u64))
            },
            Value::Str(s) => Some(parse_hex(s) & mask),
            _ => None,
        }
    }

    /// Implicit conversion to a buffer (integers: 8 or 4 bytes; strings: their bytes and a
    /// zero).
    pub fn to_buf(&self, int64: bool) -> Option<Vec<u8>> {
        match self {
            Value::Int(i) => Some(i.to_le_bytes()[..if int64 { 8 } else { 4 }].to_vec()),
            Value::Buf(b) => Some(b.borrow().clone()),
            Value::Str(s) => {
                let mut v = s.clone();
                if !v.is_empty() {
                    v.push(0);
                }
                Some(v)
            },
            _ => None,
        }
    }

    /// Implicit conversion to a string (integers: hexadecimal digits; buffers: "XX XX").
    pub fn to_str(&self, int64: bool) -> Option<Vec<u8>> {
        match self {
            Value::Int(i) => Some(hex_digits(*i, if int64 { 16 } else { 8 })),
            Value::Str(s) => Some(s.clone()),
            Value::Buf(b) => {
                let b = b.borrow();
                // (three characters a byte: bounded like any made string, 1 MiB)
                if b.len() > (1 << 20) / 3 {
                    return None;
                }
                let mut out = Vec::new();
                for (i, x) in b.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(&hex_digits(*x as u64, 2));
                }
                Some(out)
            },
            _ => None,
        }
    }
}

/// `n` uppercase hexadecimal digits of `v`.
pub fn hex_digits(v: u64, n: usize) -> Vec<u8> {
    (0..n)
        .rev()
        .map(|i| b"0123456789ABCDEF"[(v >> (i * 4) & 0xF) as usize])
        .collect()
}

/// Hexadecimal digits up to the first other character (an optional "0x" before them).
pub fn parse_hex(s: &[u8]) -> u64 {
    let s = if s.len() >= 2 && s[0] == b'0' && (s[1] | 0x20) == b'x' {
        &s[2..]
    } else {
        s
    };
    let mut v = 0u64;
    for &c in s {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => break,
        };
        v = v.wrapping_shl(4) | d as u64;
    }
    v
}

/// `ToInteger` of a string: "0x" hexadecimal, else decimal.
pub fn parse_int_explicit(s: &[u8]) -> u64 {
    let t: Vec<u8> = s.iter().copied().skip_while(|c| *c == b' ').collect();
    if t.len() >= 2 && t[0] == b'0' && (t[1] | 0x20) == b'x' {
        return parse_hex(&t);
    }
    let mut v = 0u64;
    for &c in &t {
        if !c.is_ascii_digit() {
            break;
        }
        v = v.wrapping_mul(10).wrapping_add((c - b'0') as u64);
    }
    v
}

/// An EISA id (`_HID` integer: compressed vendor letters and 4 hex digits) as text.
pub fn eisa_text(v: u32) -> String {
    let b = v.swap_bytes();
    let c = |s: u32| (b'@' + ((b >> s) & 0x1F) as u8) as char;
    let mut s = String::new();
    s.push(c(26));
    s.push(c(21));
    s.push(c(16));
    for d in hex_digits((b & 0xFFFF) as u64, 4) {
        s.push(d as char);
    }
    s
}

/// A `_HID`/`_CID` value as text.
pub fn id_text(v: &Value) -> Option<String> {
    match v {
        Value::Int(i) => Some(eisa_text(*i as u32)),
        Value::Str(s) => Some(String::from_utf8_lossy(s).into_owned()),
        _ => None,
    }
}
