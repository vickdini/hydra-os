//! The ACPI namespace: a tree of named objects, four-character names (ACPI 6.5 section 5.3).

use super::field::FieldUnit;
use super::value::{BufRef, Value};
use alloc::string::String;
use alloc::vec::Vec;

/// A node's index in [`Namespace`].
pub type NodeId = usize;
/// The root, `\`.
pub const ROOT: NodeId = 0;

/// Methods the interpreter answers itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Native {
    /// `\_OSI(String)`: [`super::osi::supported`].
    Osi,
}

/// A control method: its body is a range of a loaded table's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Method {
    pub table: usize,
    pub start: usize,
    pub end: usize,
    pub args: u8,
    pub serialized: bool,
}

/// An operation region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub space: u8,
    pub offset: u64,
    pub len: u64,
}

/// What a name holds.
#[derive(Clone, Debug)]
pub enum Object {
    /// A scope with nothing but children (`\_SB_`, a `Scope` of an undefined name's
    /// parent...).
    Scope,
    /// Data: `Name(X, ...)`.
    Value(Value),
    Method(Method),
    Native(Native),
    Device,
    Processor {
        id: u8,
        pblk: u32,
        plen: u8,
    },
    PowerResource {
        level: u8,
        order: u16,
    },
    ThermalZone,
    Region(Region),
    Field(FieldUnit),
    BufferField {
        buf: BufRef,
        bit: u64,
        len: u64,
    },
    /// A mutex (its sync level); acquired and released at once (one interpreter thread).
    Mutex(u8),
    /// An event: the count of signals not yet waited for.
    Event(u64),
    Alias(NodeId),
    /// Declared by `External` only: (object type, argument count).
    External {
        kind: u8,
        args: u8,
    },
    /// Deleted (a method's temporary object after the method returned).
    Removed,
}

struct Node {
    name: [u8; 4],
    parent: NodeId,
    children: Vec<NodeId>,
    obj: Object,
}

/// The namespace.
pub struct Namespace {
    nodes: Vec<Node>,
    live: usize,
}

impl Default for Namespace {
    fn default() -> Self {
        Self::new()
    }
}

impl Namespace {
    pub fn new() -> Namespace {
        Namespace {
            nodes: alloc::vec![Node {
                name: *b"\\___",
                parent: ROOT,
                children: Vec::new(),
                obj: Object::Scope
            }],
            live: 1,
        }
    }

    /// Live nodes.
    pub fn len(&self) -> usize {
        self.live
    }

    pub fn is_empty(&self) -> bool {
        self.live == 0
    }

    /// Live methods.
    pub fn methods(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| matches!(n.obj, Object::Method(_)))
            .count()
    }

    pub fn obj(&self, id: NodeId) -> &Object {
        &self.nodes[id].obj
    }

    pub fn obj_mut(&mut self, id: NodeId) -> &mut Object {
        &mut self.nodes[id].obj
    }

    pub fn set(&mut self, id: NodeId, o: Object) {
        self.nodes[id].obj = o;
    }

    pub fn name(&self, id: NodeId) -> [u8; 4] {
        self.nodes[id].name
    }

    pub fn parent(&self, id: NodeId) -> NodeId {
        self.nodes[id].parent
    }

    pub fn children(&self, id: NodeId) -> &[NodeId] {
        &self.nodes[id].children
    }

    pub fn child(&self, id: NodeId, name: &[u8; 4]) -> Option<NodeId> {
        self.nodes[id]
            .children
            .iter()
            .copied()
            .find(|&c| self.nodes[c].name == *name)
    }

    /// Whether `id` is `top` or below it.
    pub fn is_under(&self, mut id: NodeId, top: NodeId) -> bool {
        loop {
            if id == top {
                return true;
            }
            if id == ROOT {
                return false;
            }
            id = self.nodes[id].parent;
        }
    }

    /// Adds `name` under `parent`, or replaces the object of an existing one (its children
    /// stay). Returns the node and whether it existed (an External placeholder or a Scope
    /// does not count).
    pub fn add(&mut self, parent: NodeId, name: [u8; 4], obj: Object) -> (NodeId, bool) {
        if let Some(c) = self.child(parent, &name) {
            let dup = !matches!(self.nodes[c].obj, Object::External { .. } | Object::Scope);
            self.nodes[c].obj = obj;
            return (c, dup);
        }
        self.nodes.push(Node {
            name,
            parent,
            children: Vec::new(),
            obj,
        });
        let id = self.nodes.len() - 1;
        self.nodes[parent].children.push(id);
        self.live += 1;
        (id, false)
    }

    /// Takes a node and its children out of the namespace.
    pub fn remove(&mut self, id: NodeId) {
        if id == ROOT || matches!(self.nodes[id].obj, Object::Removed) {
            return;
        }
        let p = self.nodes[id].parent;
        self.nodes[p].children.retain(|&c| c != id);
        let mut stack = alloc::vec![id];
        while let Some(n) = stack.pop() {
            stack.extend(core::mem::take(&mut self.nodes[n].children));
            self.nodes[n].obj = Object::Removed;
            self.live -= 1;
        }
    }

    /// Every live node below the root, depth first, parents before children.
    pub fn walk(&self) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut stack: Vec<NodeId> = self.nodes[ROOT].children.iter().rev().copied().collect();
        while let Some(n) = stack.pop() {
            out.push(n);
            stack.extend(self.nodes[n].children.iter().rev());
        }
        out
    }

    /// The full name: `\_SB.PCI0.LPCB` (trailing `_` of a segment kept, as ACPI writes it).
    pub fn path(&self, id: NodeId) -> String {
        if id == ROOT {
            return String::from("\\");
        }
        let mut segs = Vec::new();
        let mut n = id;
        while n != ROOT {
            segs.push(self.nodes[n].name);
            n = self.nodes[n].parent;
        }
        let mut s = String::from("\\");
        for (i, seg) in segs.iter().rev().enumerate() {
            if i > 0 {
                s.push('.');
            }
            s.push_str(core::str::from_utf8(seg).unwrap_or("????"));
        }
        s
    }

    /// The node `levels` parents above `id` (the root stays the root): a name's `^`s.
    pub fn up(&self, id: NodeId, levels: usize) -> NodeId {
        let mut n = id;
        for _ in 0..levels {
            n = self.nodes[n].parent;
        }
        n
    }

    /// Resolves an AML name (`prefix`: the root or `^` count, `segs`: the segments) from
    /// `scope`. A single segment without a prefix is searched for in the scope and then
    /// each parent scope up to the root (ACPI 6.5 section 5.3).
    pub fn resolve(&self, scope: NodeId, root: bool, carets: usize, segs: &[[u8; 4]]) -> Option<NodeId> {
        let mut base = if root { ROOT } else { self.up(scope, carets) };
        if segs.is_empty() {
            return Some(base);
        }
        if !root && carets == 0 && segs.len() == 1 {
            let mut s = base;
            loop {
                if let Some(c) = self.child(s, &segs[0]) {
                    return Some(self.follow(c));
                }
                if s == ROOT {
                    return None;
                }
                s = self.nodes[s].parent;
            }
        }
        for seg in segs {
            base = self.follow(self.child(base, seg)?);
        }
        Some(base)
    }

    /// An Alias's target (bounded: alias chains of more than 8 are cut).
    pub fn follow(&self, mut id: NodeId) -> NodeId {
        for _ in 0..8 {
            match self.nodes[id].obj {
                Object::Alias(t) => id = t,
                _ => break,
            }
        }
        id
    }

    /// Looks up a text path: `\_SB.PCI0._STA`, `_SB_.PCI0`, `^FOO`, `_S5` (segments padded
    /// with `_`).
    pub fn lookup_path(&self, scope: NodeId, path: &str) -> Option<NodeId> {
        let b = path.as_bytes();
        let root = b.first() == Some(&b'\\');
        let rest = if root { &b[1..] } else { b };
        let carets = rest.iter().take_while(|c| **c == b'^').count();
        let rest = &rest[carets..];
        let mut segs = Vec::new();
        if !rest.is_empty() {
            for part in rest.split(|c| *c == b'.') {
                if part.is_empty() || part.len() > 4 {
                    return None;
                }
                let mut s = *b"____";
                s[..part.len()].copy_from_slice(part);
                segs.push(s);
            }
        }
        self.resolve(scope, root, carets, &segs)
    }
}
