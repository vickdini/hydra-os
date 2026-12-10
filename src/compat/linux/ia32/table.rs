//! # The i386 system call table (wave 16, group 16-I)
//!
//! Maps an i386 call number (`arch/x86/entry/syscalls/syscall_32.tbl`) to what the
//! kernel runs for it (`docs/ia32-design.md`, section 3):
//! - [`Entry::Same`]: the x86_64 call with the same meaning and layouts, each argument
//!   widened by its kind (`S`: sign-extend an `int`/`long`, `U`: zero-extend a pointer,
//!   size, flag word or unsigned id); arguments past the spec are 0;
//! - [`Entry::X`]: a translator in `ia32::calls` (structures that differ, split 64-bit
//!   arguments, multiplexers);
//! - [`Entry::Nosys`]: `-ENOSYS` (logged once per number).
//!
//! Pure: compiled into the host tests as it is.

/// What an i386 call number runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// The x86_64 call `nr` with the arguments widened per the spec's characters.
    Same(u16, &'static str),
    /// A translator.
    X(Xc),
    /// Not implemented for 32-bit programs (yet).
    Nosys,
}

/// The translators (`ia32::calls`), one per call (or family) whose arguments differ
/// between i386 and x86_64; each is named after its i386 call.
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Xc {
    Fork,
    Vfork,
    Clone,
    Execve,
    Execveat,
    Waitpid,
    Wait4,
    Waitid,
    Time,
    Lseek,
    Llseek,
    Umount,
    Utime,
    Utimes,
    Futimesat,
    Utimensat,
    Times,
    Ioctl,
    Fcntl,
    Fcntl64,
    Sigaction,
    RtSigaction,
    Sigprocmask,
    Sigpending,
    Sigsuspend,
    Sigreturn,
    RtSigreturn,
    Sigaltstack,
    RtSigtimedwait,
    RtSigqueueinfo,
    RtTgsigqueueinfo,
    Setrlimit,
    OldGetrlimit,
    Ugetrlimit,
    Getrusage,
    Gettimeofday,
    Settimeofday,
    OldSelect,
    Newselect,
    Pselect6,
    Pselect6T64,
    Ppoll,
    OldMmap,
    Mmap2,
    Statfs,
    Fstatfs,
    Statfs64,
    Fstatfs64,
    Socketcall,
    Setitimer,
    Getitimer,
    Stat,
    Lstat,
    Fstat,
    Stat64,
    Lstat64,
    Fstat64,
    Fstatat64,
    Sysinfo,
    Ipc,
    Uname,
    Getdents,
    Readv,
    Writev,
    Preadv,
    Pwritev,
    Preadv2,
    Pwritev2,
    SchedRrGetInterval,
    Nanosleep,
    Pread64,
    Pwrite64,
    Sendfile,
    Truncate64,
    Ftruncate64,
    Readahead,
    Futex,
    SetThreadArea,
    GetThreadArea,
    Fadvise64,
    Fadvise64_64,
    SyncFileRange,
    Fallocate,
    TimerCreate,
    TimerSettime,
    TimerGettime,
    ClockSettime,
    ClockGettime,
    ClockGetres,
    ClockNanosleep,
    TimerfdSettime,
    TimerfdGettime,
    Seccomp,
    Getsockopt,
    Setsockopt,
    Sendmsg,
    Recvmsg,
    Semctl,
    Shmctl,
    Msgsnd,
    Msgrcv,
    Msgctl,
    /// `set_robust_list`, `get_robust_list`, `rseq`, `clone3`, `io_uring_*`: `-ENOSYS` without
    /// a log line (glibc probes them and copes).
    Quiet,
    Exit,
    PidfdSendSignal,
    Prctl,
}

/// The entry for i386 call `nr`.
pub fn lookup(nr: u32) -> Entry {
    use Entry::*;
    use Xc::*;
    match nr {
        0 => X(Quiet),                // restart_syscall (ia32 calls restart as themselves: never needed)
        1 => X(Exit),                 // exit
        2 => X(Fork),
        3 => Same(0, "SUU"),          // read
        4 => Same(1, "SUU"),          // write
        5 => Same(2, "UUU"),          // open
        6 => Same(3, "S"),            // close
        7 => X(Waitpid),
        8 => Same(85, "UU"),          // creat
        9 => Same(86, "UU"),          // link
        10 => Same(87, "U"),          // unlink
        11 => X(Execve),
        12 => Same(80, "U"),          // chdir
        13 => X(Time),
        14 => Same(133, "UUU"),       // mknod
        15 => Same(90, "UU"),         // chmod
        19 => X(Lseek),
        20 => Same(39, ""),           // getpid
        21 => Same(165, "UUUUU"),     // mount
        22 => X(Umount),
        27 => Same(37, "U"),          // alarm
        29 => Same(34, ""),           // pause
        30 => X(Utime),
        33 => Same(21, "UU"),         // access
        36 => Same(162, ""),          // sync
        37 => Same(62, "SS"),         // kill
        38 => Same(82, "UU"),         // rename
        39 => Same(83, "UU"),         // mkdir
        40 => Same(84, "U"),          // rmdir
        41 => Same(32, "S"),          // dup
        42 => Same(22, "U"),          // pipe
        43 => X(Times),
        45 => Same(12, "U"),          // brk
        51 => Same(163, "U"),         // acct
        52 => Same(166, "UU"),        // umount2
        54 => X(Ioctl),
        55 => X(Fcntl),
        57 => Same(109, "SS"),        // setpgid
        60 => Same(95, "U"),          // umask
        61 => Same(161, "U"),         // chroot
        63 => Same(33, "SS"),         // dup2
        64 => Same(110, ""),          // getppid
        65 => Same(111, ""),          // getpgrp
        66 => Same(112, ""),          // setsid
        67 => X(Sigaction),
        72 => X(Sigsuspend),
        73 => X(Sigpending),
        74 => Same(170, "UU"),        // sethostname
        75 => X(Setrlimit),
        76 => X(OldGetrlimit),
        77 => X(Getrusage),
        78 => X(Gettimeofday),
        79 => X(Settimeofday),
        82 => X(OldSelect),
        83 => Same(88, "UU"),         // symlink
        85 => Same(89, "UUU"),        // readlink
        87 => Same(167, "UU"),        // swapon
        88 => Same(169, "UUUU"),      // reboot
        90 => X(OldMmap),
        91 => Same(11, "UU"),         // munmap
        92 => Same(76, "US"),         // truncate
        93 => Same(77, "SS"),         // ftruncate
        94 => Same(91, "SU"),         // fchmod
        96 => Same(140, "SS"),        // getpriority
        97 => Same(141, "SSS"),       // setpriority
        99 => X(Statfs),
        100 => X(Fstatfs),
        102 => X(Socketcall),
        103 => Same(103, "SUS"),      // syslog
        104 => X(Setitimer),
        105 => X(Getitimer),
        106 => X(Stat),
        107 => X(Lstat),
        108 => X(Fstat),
        111 => Same(153, ""),         // vhangup
        114 => X(Wait4),
        115 => Same(168, "U"),        // swapoff
        116 => X(Sysinfo),
        117 => X(Ipc),
        118 => Same(74, "S"),         // fsync
        119 => X(Sigreturn),
        120 => X(Clone),
        121 => Same(171, "UU"),       // setdomainname
        122 => X(Uname),
        123 => Same(154, "SUU"),      // modify_ldt (struct user_desc is the same)
        125 => Same(10, "UUU"),       // mprotect
        126 => X(Sigprocmask),
        132 => Same(121, "S"),        // getpgid
        133 => Same(81, "S"),         // fchdir
        135 => Same(139, "SUU"),      // sysfs
        136 => Same(135, "U"),        // personality
        140 => X(Llseek),
        141 => X(Getdents),
        142 => X(Newselect),
        143 => Same(73, "SU"),        // flock
        144 => Same(26, "UUU"),       // msync
        145 => X(Readv),
        146 => X(Writev),
        147 => Same(124, "S"),        // getsid
        148 => Same(75, "S"),         // fdatasync
        150 => Same(149, "UU"),       // mlock
        151 => Same(150, "UU"),       // munlock
        152 => Same(151, "U"),        // mlockall
        153 => Same(152, ""),         // munlockall
        154 => Same(142, "SU"),       // sched_setparam
        155 => Same(143, "SU"),       // sched_getparam
        156 => Same(144, "SSU"),      // sched_setscheduler
        157 => Same(145, "S"),        // sched_getscheduler
        158 => Same(24, ""),          // sched_yield
        159 => Same(146, "S"),        // sched_get_priority_max
        160 => Same(147, "S"),        // sched_get_priority_min
        161 => X(SchedRrGetInterval),
        162 => X(Nanosleep),
        163 => Same(25, "UUUUU"),     // mremap
        168 => Same(7, "UUS"),        // poll
        172 => X(Prctl),              // prctl
        173 => X(RtSigreturn),
        174 => X(RtSigaction),
        175 => Same(14, "SUUU"),      // rt_sigprocmask (the 64-bit set is two 32-bit words)
        176 => Same(127, "UU"),       // rt_sigpending
        177 => X(RtSigtimedwait),
        178 => X(RtSigqueueinfo),
        179 => Same(130, "UU"),       // rt_sigsuspend
        180 => X(Pread64),
        181 => X(Pwrite64),
        // 182 is chown16 (16-bit ids): not served, glibc uses chown32 (212)
        183 => Same(79, "UU"),        // getcwd
        184 => Same(125, "UU"),       // capget
        185 => Same(126, "UU"),       // capset
        186 => X(Sigaltstack),
        187 => X(Sendfile),
        190 => X(Vfork),
        191 => X(Ugetrlimit),
        192 => X(Mmap2),
        193 => X(Truncate64),
        194 => X(Ftruncate64),
        195 => X(Stat64),
        196 => X(Lstat64),
        197 => X(Fstat64),
        198 => Same(94, "UUU"),       // lchown32
        199 => Same(102, ""),         // getuid32
        200 => Same(104, ""),         // getgid32
        201 => Same(107, ""),         // geteuid32
        202 => Same(108, ""),         // getegid32
        203 => Same(113, "UU"),       // setreuid32
        204 => Same(114, "UU"),       // setregid32
        205 => Same(115, "SU"),       // getgroups32
        206 => Same(116, "SU"),       // setgroups32
        207 => Same(93, "SUU"),       // fchown32
        208 => Same(117, "UUU"),      // setresuid32
        209 => Same(118, "UUU"),      // getresuid32
        210 => Same(119, "UUU"),      // setresgid32
        211 => Same(120, "UUU"),      // getresgid32
        212 => Same(92, "UUU"),       // chown32
        213 => Same(105, "U"),        // setuid32
        214 => Same(106, "U"),        // setgid32
        215 => Same(122, "U"),        // setfsuid32
        216 => Same(123, "U"),        // setfsgid32
        217 => Same(155, "UU"),       // pivot_root
        218 => Same(27, "UUU"),       // mincore
        219 => Same(28, "UUS"),       // madvise
        220 => Same(217, "SUU"),      // getdents64 (same record layout)
        221 => X(Fcntl64),
        224 => Same(186, ""),         // gettid
        225 => X(Readahead),
        226 => Same(188, "UUUUS"),    // setxattr
        227 => Same(189, "UUUUS"),    // lsetxattr
        228 => Same(190, "SUUUS"),    // fsetxattr
        229 => Same(191, "UUUU"),     // getxattr
        230 => Same(192, "UUUU"),     // lgetxattr
        231 => Same(193, "SUUU"),     // fgetxattr
        232 => Same(194, "UUU"),      // listxattr
        233 => Same(195, "UUU"),      // llistxattr
        234 => Same(196, "SUU"),      // flistxattr
        235 => Same(197, "UU"),       // removexattr
        236 => Same(198, "UU"),       // lremovexattr
        237 => Same(199, "SU"),       // fremovexattr
        238 => Same(200, "SS"),       // tkill
        239 => Same(40, "SSUU"),      // sendfile64 (loff_t * is 64 bits on both)
        240 => X(Futex),
        241 => Same(203, "SUU"),      // sched_setaffinity
        242 => Same(204, "SUU"),      // sched_getaffinity
        243 => X(SetThreadArea),
        244 => X(GetThreadArea),
        250 => X(Fadvise64),
        252 => Same(231, "S"),        // exit_group
        254 => Same(213, "S"),        // epoll_create
        255 => Same(233, "SSSU"),     // epoll_ctl (struct epoll_event is packed on x86_64 too)
        256 => Same(232, "SUSS"),     // epoll_wait
        257 => Same(216, "UUUUU"),    // remap_file_pages
        258 => Same(218, "U"),        // set_tid_address
        259 => X(TimerCreate),
        260 => X(TimerSettime),
        261 => X(TimerGettime),
        262 => Same(225, "S"),        // timer_getoverrun
        263 => Same(226, "S"),        // timer_delete
        264 => X(ClockSettime),
        265 => X(ClockGettime),
        266 => X(ClockGetres),
        267 => X(ClockNanosleep),
        268 => X(Statfs64),
        269 => X(Fstatfs64),
        270 => Same(234, "SSS"),      // tgkill
        271 => X(Utimes),
        272 => X(Fadvise64_64),
        274 => Same(237, "UUUUUU"),   // mbind
        275 => Same(239, "UUUUU"),    // get_mempolicy
        276 => Same(238, "UUU"),      // set_mempolicy
        284 => X(Waitid),
        286 => Same(248, "UUUUS"),    // add_key
        287 => Same(249, "UUUS"),     // request_key
        288 => Same(250, "SUUUU"),    // keyctl
        289 => Same(251, "SSS"),      // ioprio_set
        290 => Same(252, "SS"),       // ioprio_get
        291 => Same(253, ""),         // inotify_init
        292 => Same(254, "SUU"),      // inotify_add_watch
        293 => Same(255, "SS"),       // inotify_rm_watch
        294 => Same(256, "SUUU"),     // migrate_pages
        295 => Same(257, "SUUU"),     // openat
        296 => Same(258, "SUU"),      // mkdirat
        297 => Same(259, "SUUU"),     // mknodat
        298 => Same(260, "SUUUS"),    // fchownat
        299 => X(Futimesat),
        300 => X(Fstatat64),
        301 => Same(263, "SUS"),      // unlinkat
        302 => Same(264, "SUSU"),     // renameat
        303 => Same(265, "SUSUS"),    // linkat
        304 => Same(266, "USU"),      // symlinkat
        305 => Same(267, "SUUU"),     // readlinkat
        306 => Same(268, "SUU"),      // fchmodat
        307 => Same(269, "SUS"),      // faccessat
        308 => X(Pselect6),
        309 => X(Ppoll),
        310 => Same(272, "U"),        // unshare
        311 | 312 => X(Quiet),        // set_robust_list, get_robust_list
        313 => Same(275, "SUSUUU"),   // splice
        314 => X(SyncFileRange),
        315 => Same(276, "SSUU"),     // tee
        318 => Same(309, "UUU"),      // getcpu
        319 => Same(281, "SUSSUU"),   // epoll_pwait
        320 => X(Utimensat),
        321 => Same(282, "SUU"),      // signalfd
        322 => Same(283, "SS"),       // timerfd_create
        323 => Same(284, "U"),        // eventfd
        324 => X(Fallocate),
        325 => X(TimerfdSettime),
        326 => X(TimerfdGettime),
        327 => Same(289, "SUUS"),     // signalfd4
        328 => Same(290, "US"),       // eventfd2
        329 => Same(291, "S"),        // epoll_create1
        330 => Same(292, "SSS"),      // dup3
        331 => Same(293, "US"),       // pipe2
        332 => Same(294, "S"),        // inotify_init1
        333 => X(Preadv),
        334 => X(Pwritev),
        335 => X(RtTgsigqueueinfo),
        338 => Same(300, "UU"),       // fanotify_init
        340 => Same(302, "SSUU"),     // prlimit64 (struct rlimit64 is the same)
        341 => Same(303, "SUUUS"),    // name_to_handle_at
        342 => Same(304, "SUS"),      // open_by_handle_at
        344 => Same(306, "S"),        // syncfs
        346 => Same(308, "SS"),       // setns
        349 => Same(312, "SSSUU"),    // kcmp
        351 => Same(314, "SUU"),      // sched_setattr
        352 => Same(315, "SUUU"),     // sched_getattr
        353 => Same(316, "SUSUU"),    // renameat2
        354 => X(Seccomp),
        355 => Same(318, "UUU"),      // getrandom
        356 => Same(319, "UU"),       // memfd_create
        358 => X(Execveat),
        359 => Same(41, "SSS"),       // socket
        360 => Same(53, "SSSU"),      // socketpair
        361 => Same(49, "SUS"),       // bind
        362 => Same(42, "SUS"),       // connect
        363 => Same(50, "SS"),        // listen
        364 => Same(288, "SUUS"),     // accept4
        365 => X(Getsockopt),
        366 => X(Setsockopt),
        367 => Same(51, "SUU"),       // getsockname
        368 => Same(52, "SUU"),       // getpeername
        369 => Same(44, "SUUUUS"),    // sendto
        370 => X(Sendmsg),
        371 => Same(45, "SUUUUU"),    // recvfrom
        372 => X(Recvmsg),
        373 => Same(48, "SS"),        // shutdown
        374 => Same(323, "S"),        // userfaultfd
        375 => Same(324, "SUS"),      // membarrier
        376 => Same(325, "UUU"),      // mlock2
        377 => Same(326, "SUSUUU"),   // copy_file_range
        378 => X(Preadv2),
        379 => X(Pwritev2),
        380 => Same(329, "UUUS"),     // pkey_mprotect
        381 => Same(330, "UU"),       // pkey_alloc
        382 => Same(331, "S"),        // pkey_free
        383 => Same(332, "SUUUU"),    // statx (the same structure on every ABI)
        384 => X(Quiet),              // arch_prctl (Linux answers only the CET and vDSO codes for i386)
        386 => X(Quiet),              // rseq
        393 => Same(64, "SSS"),       // semget
        394 => X(Semctl),
        395 => Same(29, "SUS"),       // shmget
        396 => X(Shmctl),
        397 => Same(30, "SUS"),       // shmat (placed in the 32-bit window by mmap)
        398 => Same(67, "U"),         // shmdt
        399 => Same(68, "SS"),        // msgget
        400 => X(Msgsnd),
        401 => X(Msgrcv),
        402 => X(Msgctl),
        403 => Same(228, "SU"),       // clock_gettime64
        404 => Same(227, "SU"),       // clock_settime64
        406 => Same(229, "SU"),       // clock_getres_time64
        407 => Same(230, "SSUU"),     // clock_nanosleep_time64
        408 => Same(224, "SU"),       // timer_gettime64
        409 => Same(223, "SSUU"),     // timer_settime64
        410 => Same(287, "SU"),       // timerfd_gettime64
        411 => Same(286, "SSUU"),     // timerfd_settime64
        412 => Same(280, "SUUS"),     // utimensat_time64
        413 => X(Pselect6T64),
        414 => Same(271, "UUUUU"),    // ppoll_time64
        420 => Same(220, "SUUU"),     // semtimedop_time64
        421 => X(RtSigtimedwait),     // rt_sigtimedwait_time64 (64-bit timespec; siginfo differs)
        422 => Same(202, "USUUUU"),   // futex_time64
        423 => Same(148, "SU"),       // sched_rr_get_interval_time64
        424 => X(PidfdSendSignal),
        425..=427 => X(Quiet),        // io_uring_*
        428 => Same(428, "SUU"),      // open_tree
        429 => Same(429, "SUSUU"),    // move_mount
        430 => Same(430, "UU"),       // fsopen
        431 => Same(431, "SUUUS"),    // fsconfig
        432 => Same(432, "SUU"),      // fsmount
        433 => Same(433, "SUU"),      // fspick
        434 => Same(434, "SU"),       // pidfd_open
        435 => X(Quiet),              // clone3 (glibc falls back to clone)
        436 => Same(436, "UUU"),      // close_range
        437 => Same(437, "SUUU"),     // openat2 (struct open_how is the same)
        438 => Same(438, "SSU"),      // pidfd_getfd
        439 => Same(439, "SUSS"),     // faccessat2
        441 => Same(441, "SUSUUU"),   // epoll_pwait2 (64-bit timespec)
        442 => Same(442, "SUUUU"),    // mount_setattr
        444 => Same(444, "UUU"),      // landlock_create_ruleset
        445 => Same(445, "SSUU"),     // landlock_add_rule
        446 => Same(446, "SU"),       // landlock_restrict_self
        448 => Same(448, "SU"),       // process_mrelease
        449 => Same(449, "UUUUS"),    // futex_waitv (64-bit fields on every ABI)
        452 => Same(452, "SUUU"),     // fchmodat2
        454 => Same(454, "UUUU"),     // futex_wake
        455 => Same(455, "UUUUUS"),   // futex_wait
        456 => Same(456, "UUUU"),     // futex_requeue
        457 => Same(457, "UUUU"),     // statmount
        458 => Same(458, "UUUU"),     // listmount
        _ => Nosys,
    }
}

/// Widens 32-bit argument `v` by spec character `k` (`S`: sign-extend; anything else:
/// zero-extend).
#[inline]
pub fn widen(k: u8, v: u32) -> u64 {
    if k == b'S' {
        v as i32 as i64 as u64
    } else {
        v as u64
    }
}

/// The six 64-bit arguments for `spec` (missing ones 0).
pub fn widen_all(spec: &str, a: [u32; 6]) -> [u64; 6] {
    let mut out = [0u64; 6];
    for (i, k) in spec.bytes().enumerate().take(6) {
        out[i] = widen(k, a[i]);
    }
    out
}

/// Number of i386 call numbers looked at (one past the highest in the table).
pub const NR_MAX: u32 = 463;

/// The 64-bit command for a 32-bit program's ioctl `cmd`, when its argument has the same
/// layout on both ABIs (an allowlist, as Linux's compat ioctl lists); `None`: not
/// translated yet (`-ENOTTY`).
pub fn ioctl64(cmd: u32) -> Option<u32> {
    let ty = (cmd >> 8) & 0xFF;
    let nr = cmd & 0xFF;
    match ty {
        // Terminals: termios/termios2/winsize/ints/pids and FIONREAD, FIONBIO, FIOCLEX,
        // FIONCLEX, FIOASYNC, FIOQSIZE. Not TIOCGSERIAL/TIOCSSERIAL (0x1E/0x1F: a pointer in
        // serial_struct), TIOCSERGSTRUCT (0x58) or TIOCSERGETMULTI/SETMULTI (0x5A/0x5B).
        0x54 => match nr {
            0x01..=0x1D | 0x20..=0x43 | 0x50..=0x57 | 0x59 | 0x5C | 0x5D | 0x60 => Some(cmd),
            _ => None,
        },
        // FS_IOC32_GETFLAGS/SETFLAGS (an int on both: the 64-bit numbers say long)
        0x66 => match cmd {
            0x8004_6601 => Some(0x8008_6601),
            0x4004_6602 => Some(0x4008_6602),
            _ => None,
        },
        // Sockets: FIOSETOWN, SIOCSPGRP, FIOGETOWN, SIOCGPGRP, SIOCATMARK (ints); not
        // SIOCGSTAMP (a timeval) or the ifreq ones
        0x89 => matches!(cmd, 0x8901..=0x8905).then_some(cmd),
        // Block devices: the int/u64/range ones are the same (BLKROSET/ROGET, RRPART,
        // FLSBUF, SSZGET, DISCARD, IOMIN, IOOPT, ALIGNOFF, PBSZGET, DISCARDZEROES,
        // SECDISCARD, ROTATIONAL, ZEROOUT, GETZONESZ, GETNRZONES); the size_t-numbered
        // BLKBSZGET (an int) and BLKGETSIZE64 (a u64) map to the 64-bit numbers. Not
        // BLKGETSIZE (a long), HDIO_GETGEO or BLKPG (pointers).
        0x12 => match cmd {
            0x125D | 0x125E | 0x125F | 0x1261 | 0x1268 | 0x1277..=0x127F | 0x8004_1284 | 0x8004_1285 => Some(cmd),
            0x8004_1270 => Some(0x8008_1270),
            0x8004_1272 => Some(0x8008_1272),
            _ => None,
        },
        // perf_event: PERF_EVENT_IOC_ENABLE/DISABLE/RESET (an int flag)
        0x24 => matches!(cmd, 0x2400 | 0x2401 | 0x2403).then_some(cmd),
        _ => None,
    }
}
