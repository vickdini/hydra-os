//! Group 25-S's tests: `/proc/sys/kernel/hostname` and `domainname`.

use crate::lx::uts_rules::uts_value;
use crate::proto::LX_VFS_PSEUDO_PROC;
use crate::pseudo::path::{classify, ident, of_ident, static_dirs, Dir, File, Target, MORE_SYS};

fn c(tail: &str) -> Target {
    classify(LX_VFS_PSEUDO_PROC, tail.as_bytes())
}

#[test]
fn the_names_are_lx_procs_files() {
    assert_eq!(c("sys/kernel/hostname"), Target::File(File::Uts(false)));
    assert_eq!(c("sys/kernel/domainname"), Target::File(File::Uts(true)));
    // the neighbours are still there
    assert_eq!(c("sys/kernel/random/boot_id"), Target::File(File::BootId));
    assert!(matches!(c("sys/kernel"), Target::Dir(Dir::Static(_))));
    assert_eq!(c("sys/kernel/nodename"), Target::Missing);
    // listed in sys/kernel
    assert!(MORE_SYS.iter().any(|(p, _)| *p == "sys/kernel/hostname"));
    assert!(MORE_SYS.iter().any(|(p, _)| *p == "sys/kernel/domainname"));
    assert!(static_dirs().contains(&"sys/kernel"));
}

#[test]
fn modes_writes_and_identities() {
    for d in [false, true] {
        let f = File::Uts(d);
        assert_eq!(f.mode(), 0o644);
        assert!(f.writable());
        let id = ident(f, 0);
        assert_eq!(id[0], 63);
        assert_eq!(of_ident(id), Some((f, 0)));
    }
    // an identity that names neither
    assert_eq!(of_ident([63, 2, 0, 0]), None);
    // the other files keep their codes
    assert_eq!(ident(File::MaxUserNs, 0)[0], 15);
    assert_eq!(ident(File::InputDevices, 0)[0], 62);
}

#[test]
fn the_write_rule() {
    assert_eq!(uts_value(b"box\n"), b"box");
    assert_eq!(uts_value(b"box"), b"box");
    // up to the first newline or NUL, as Linux's proc_dostring; an empty name is allowed
    assert_eq!(uts_value(b"a\nb\n"), b"a");
    assert_eq!(uts_value(b"a\0b"), b"a");
    assert_eq!(uts_value(b"\n"), b"");
    // cut at 64 bytes
    assert_eq!(uts_value(&[b'x'; 64]), &[b'x'; 64][..]);
    assert_eq!(uts_value(&[b'x'; 65]), &[b'x'; 64][..]);
    let mut long = alloc::vec![b'y'; 70];
    long.push(b'\n');
    assert_eq!(uts_value(&long), &[b'y'; 64][..]);
}
