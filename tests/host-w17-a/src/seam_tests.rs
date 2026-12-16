//! The service seam (wave17 G17-A): what a service may tell from a forwarded call about
//! its caller's view without translating any ID itself.

use crate::ipc::protocol::{LxCall, LX_VTGID_VIEW};

/// Bug (c): `/proc/<n>/fd/N` and the magic links below `/proc/<n>` name the caller's own
/// process when `<n>` is its own number in its view; inside a PID namespace its system-wide
/// ID is another process (or none).
#[test]
fn proc_names_the_caller_by_its_own_number() {
    let mut c = LxCall::EMPTY;
    c.tgid = 700;
    c.vtgid = 700;
    // the first namespace: its ID
    assert!(c.names_self(b"self") && c.names_self(b"thread-self") && c.names_self(b"700"));
    assert!(!c.names_self(b"701") && !c.names_self(b"0700") && !c.names_self(b"") && !c.names_self(b"7x0"));
    // init of a PID namespace: 1, never 700
    c.pid_ns = 5;
    c.vtgid = 1 | LX_VTGID_VIEW;
    assert!(c.names_self(b"self") && c.names_self(b"1"));
    assert!(!c.names_self(b"700"), "its system-wide ID is no name of it inside");
    // another member: its number there
    c.vtgid = 3 | LX_VTGID_VIEW;
    assert!(c.names_self(b"3") && !c.names_self(b"1") && !c.names_self(b"700"));
    // a call from a namespace without its number: by `self` only
    c.vtgid = 0;
    assert!(c.names_self(b"self") && !c.names_self(b"700") && !c.names_self(b"1"));
    // a jailed caller in the first namespace: its ID (jails do not renumber)
    c.pid_ns = 0;
    c.vtgid = 700 | LX_VTGID_VIEW;
    assert!(c.names_self(b"700") && !c.names_self(b"1"));
}
