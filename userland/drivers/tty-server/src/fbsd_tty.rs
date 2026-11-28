//! # FreeBSD's terminal `ioctl`s (wave 12 stage 2, Group FS; decision 39)
//!
//! A FreeBSD program's `ioctl` reaches this service as Linux's `ioctl` (16) with the FreeBSD
//! command unchanged and `LxCall::pers` = 2 (the kernel's FreeBSD table decodes only the
//! generic `'f'` commands, `FIONBIO`, `FIOCLEX`, ...). [`plan`] says what each FreeBSD
//! terminal command becomes in Linux's terms, which the line discipline ([`crate::ldisc`],
//! [`crate::ttys`]) already serves; `struct termios` goes through
//! `hydra_rt::fbsd::termios_{from,to}_linux` (a different layout, flag values, speeds, and
//! 20 control characters with `_POSIX_VDISABLE` 0xff). `struct winsize` and the `int`
//! arguments are the same on both. Plain code, host-tested (`tests/host-w12-fs`).

/// What a FreeBSD terminal command becomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    /// The Linux command `req` with the same argument (pointer or value).
    Same(u64),
    /// The Linux command `req` with the argument `arg` instead (a FreeBSD command without
    /// one, or a value Linux spells differently).
    Value(u64, u64),
    /// `TIOCGETA`: `TCGETS`, then the answer in FreeBSD's layout.
    GetA,
    /// `TIOCSETA`/`TIOCSETAW`/`TIOCSETAF`: the FreeBSD termios in Linux's layout (merged with
    /// the current one), then `TCSETS`/`TCSETSW`/`TCSETSF`.
    SetA(u64),
    /// `TIOCFLUSH`: `TCFLSH` with the FreeBSD `FREAD`/`FWRITE` bits (`int *`) translated.
    Flush,
    /// `TIOCPTMASTER`: whether the descriptor is a master (`TIOCGPTN` works on it).
    PtMaster,
    /// `TIOCSIG`: `TIOCSIG` with the signal number translated.
    Sig,
    /// `FIODGNAME`: the terminal's name (`pts/N`) into the caller's `struct fiodgname_arg`
    /// (`int len; void *buf`), FreeBSD's `fdevname(3)` and `ptsname(3)`.
    DgName,
    /// Not a terminal command here: `ENOTTY`.
    NotTty,
}

/// FreeBSD `TIOCGETA`.
pub const TIOCGETA: u64 = 0x402c_7413;
/// FreeBSD `TIOCSETA`.
pub const TIOCSETA: u64 = 0x802c_7414;
/// FreeBSD `TIOCSETAW`.
pub const TIOCSETAW: u64 = 0x802c_7415;
/// FreeBSD `TIOCSETAF`.
pub const TIOCSETAF: u64 = 0x802c_7416;
/// FreeBSD `TIOCGWINSZ`.
pub const TIOCGWINSZ: u64 = 0x4008_7468;
/// FreeBSD `TIOCSWINSZ`.
pub const TIOCSWINSZ: u64 = 0x8008_7467;
/// FreeBSD `TIOCGPGRP`.
pub const TIOCGPGRP: u64 = 0x4004_7477;
/// FreeBSD `TIOCSPGRP`.
pub const TIOCSPGRP: u64 = 0x8004_7476;
/// FreeBSD `TIOCSCTTY`.
pub const TIOCSCTTY: u64 = 0x2000_7461;
/// FreeBSD `TIOCNOTTY`.
pub const TIOCNOTTY: u64 = 0x2000_7471;
/// FreeBSD `TIOCGSID`.
pub const TIOCGSID: u64 = 0x4004_7463;
/// FreeBSD `TIOCOUTQ`.
pub const TIOCOUTQ: u64 = 0x4004_7473;
/// FreeBSD `TIOCSTI`.
pub const TIOCSTI: u64 = 0x8001_7472;
/// FreeBSD `TIOCEXCL`.
pub const TIOCEXCL: u64 = 0x2000_740d;
/// FreeBSD `TIOCNXCL`.
pub const TIOCNXCL: u64 = 0x2000_740e;
/// FreeBSD `TIOCFLUSH`.
pub const TIOCFLUSH: u64 = 0x8004_7410;
/// FreeBSD `TIOCDRAIN`.
pub const TIOCDRAIN: u64 = 0x2000_745e;
/// FreeBSD `TIOCSTOP`.
pub const TIOCSTOP: u64 = 0x2000_746f;
/// FreeBSD `TIOCSTART`.
pub const TIOCSTART: u64 = 0x2000_746e;
/// FreeBSD `TIOCGPTN`.
pub const TIOCGPTN: u64 = 0x4004_740f;
/// FreeBSD `TIOCPTMASTER`.
pub const TIOCPTMASTER: u64 = 0x2000_741c;
/// FreeBSD `TIOCSBRK`.
pub const TIOCSBRK: u64 = 0x2000_747b;
/// FreeBSD `TIOCCBRK`.
pub const TIOCCBRK: u64 = 0x2000_747a;
/// FreeBSD `TIOCGETD`.
pub const TIOCGETD: u64 = 0x4004_741a;
/// FreeBSD `TIOCSETD`.
pub const TIOCSETD: u64 = 0x8004_741b;
/// FreeBSD `TIOCCONS`.
pub const TIOCCONS: u64 = 0x8004_7462;
/// FreeBSD `TIOCSIG` (`_IOWINT`: the signal is the argument's value).
pub const TIOCSIG: u64 = 0x2004_745f;
/// FreeBSD `TIOCPKT`.
pub const TIOCPKT: u64 = 0x8004_7470;
/// FreeBSD `FIONREAD` (when the kernel did not translate it already).
pub const FIONREAD: u64 = 0x4004_667f;
/// FreeBSD `FIODGNAME`.
pub const FIODGNAME: u64 = 0x8010_6678;
/// FreeBSD `TIOCMGET`.
pub const TIOCMGET: u64 = 0x4004_746a;

/// What FreeBSD terminal command `req` becomes ([`Plan`]).
pub fn plan(req: u64) -> Plan {
    match req & 0xffff_ffff {
        TIOCGETA => Plan::GetA,
        TIOCSETA => Plan::SetA(0x5402),
        TIOCSETAW => Plan::SetA(0x5403),
        TIOCSETAF => Plan::SetA(0x5404),
        TIOCGWINSZ => Plan::Same(0x5413),
        TIOCSWINSZ => Plan::Same(0x5414),
        TIOCGPGRP => Plan::Same(0x540F),
        TIOCSPGRP => Plan::Same(0x5410),
        TIOCSCTTY => Plan::Value(0x540E, 0),
        TIOCNOTTY => Plan::Value(0x5422, 0),
        TIOCGSID => Plan::Same(0x5429),
        TIOCOUTQ => Plan::Same(0x5411),
        TIOCSTI => Plan::Same(0x5412),
        TIOCEXCL => Plan::Value(0x540C, 0),
        TIOCNXCL => Plan::Value(0x540D, 0),
        TIOCFLUSH => Plan::Flush,
        TIOCDRAIN => Plan::Value(0x5409, 1), // tcdrain: TCSBRK(1)
        TIOCSTOP => Plan::Value(0x540A, 0),  // TCXONC(TCOOFF)
        TIOCSTART => Plan::Value(0x540A, 1), // TCXONC(TCOON)
        TIOCGPTN => Plan::Same(0x8004_5430),
        TIOCPTMASTER => Plan::PtMaster,
        TIOCSBRK => Plan::Value(0x5427, 0),
        TIOCCBRK => Plan::Value(0x5428, 0),
        TIOCGETD => Plan::Same(0x5424),
        TIOCSETD => Plan::Same(0x5423),
        TIOCCONS => Plan::Same(0x541D),
        TIOCSIG => Plan::Sig,
        TIOCPKT => Plan::Same(0x5420),
        FIONREAD => Plan::Same(0x541B),
        TIOCMGET => Plan::Same(0x5415),
        FIODGNAME => Plan::DgName,
        _ => Plan::NotTty,
    }
}

/// `TCFLSH`'s queue selector for FreeBSD `TIOCFLUSH`'s bits (`FREAD` 1, `FWRITE` 2, 0 both):
/// `TCIFLUSH` 0, `TCOFLUSH` 1, `TCIOFLUSH` 2.
pub fn flush_queue(bits: i32) -> u64 {
    match bits & 3 {
        1 => 0,
        2 => 1,
        _ => 2,
    }
}

/// A FreeBSD signal number as Linux's (`TIOCSIG`): the ones that differ.
pub fn sig_to_linux(s: u64) -> u64 {
    match s {
        10 => 7,  // SIGBUS
        12 => 31, // SIGSYS
        16 => 23, // SIGURG
        17 => 19, // SIGSTOP
        18 => 20, // SIGTSTP
        19 => 18, // SIGCONT
        20 => 17, // SIGCHLD
        23 => 29, // SIGIO
        30 => 10, // SIGUSR1
        31 => 12, // SIGUSR2
        29 => 0,  // SIGINFO: none here (nothing is sent)
        s => s,
    }
}

/// An address no caller has, for the line discipline's output into a local buffer
/// ([`crate`]'s `BufMem`).
pub const LOCAL_ADDR: u64 = 0xFFFF_8000_0000_0000;
