# The rare kwin_wayland SIGSEGV at login (w24-b)

## The crash (wave 23 build, lead's run w12c1, 1 in 9 KDE logins)

```
[linux] pid 181 (/usr/bin/kwin_wayland) cpu 1 signal 11 at 0x555555a97540 ip 0x555555a97540
        sp 0x7fffa2ab1f18 error 0x15 vector 14 in [0x5555556c1000-0x555555bd6000 prot 3 [heap]]
        code [73, 00, 76, 00, 67, 00, 00, 00]
rax 0x5555557eb8a0 rbx 0x7fffa2ab1f30 rdi 0x555555a94c40 r12 0x5555557686b0 r13 0x7fffa2ab1f3c
stack 0x7fffa2ab1f18: 00007fffbba338c0 00005555557686b8 00005555557686b8 557eb8a000000001
stack 0x7fffa2ab1f38: 0000000000005555 ...
[linux] pid 181 (libinput-connec, /usr/bin/kwin_wayland) killed by signal 11 (core dumped)
```

What it says:

- **Which kwin**: pid 181 is the *greeter's* compositor (SDDM's session 1, user `sddm`), not the
  user's. It died in the same 100 ms in which hydra-logind made the user's session 2 active
  (`session 2 (hydra, user) is active`), i.e. while session 1 was being paused (input
  descriptors revoked, DRM master dropped, `PauseDevice` signals) and just before SDDM stops the
  greeter. The user's desktop is not affected; the visible effect is the log line and a core.
- **Which thread**: `libinput-connection`, KWin's libinput thread (`KWin::LibInput::Connection`).
- **What happened**: error 0x15 = user-mode instruction fetch from a present, non-executable page:
  a `call` through a function pointer whose value (0x555555a97540) points into the heap, where
  the bytes are UTF-16 text (`s\0v\0g\0`, part of a QString such as an icon path). `[sp]` is the
  return address of that call (0x7fffbba338c0). This is the signature of a **use after free**:
  an object (or slot object / vtable pointer) read from a heap chunk that had been freed and
  reused for string data.
- **Not the old "upper 32 bits lost" pattern**: the odd stack word `557eb8a000000001` followed
  by `0000000000005555` is the intact pointer `0x00005555557eb8a0` (= rax) stored 4 bytes into a
  packed record at `rbx` (`{u32 1; ptr}`), not a truncated pointer.

## Measurements (w24-b tree, KVM, 2 CPUs, `tools/lxbench/kde.sh` logins)

| Build | Logins | kwin SIGSEGV |
|---|---|---|
| wave 23 (lead, w12c) | 9 | 1 (the one above) |
| w24-b, normal | 8 (+1 maps run) | 0 |
| w24-b, boot word `poisonfree` | 8 (+1 maps run) | 0; no `[memdebug] ... written after it was freed` |

So the rate is around 1 in 25–30 logins, too rare to bisect or to reproduce on demand in a day.

## Hydra or KWin?

Kernel causes considered:

- **A page reused while still mapped / a stale TLB entry after munmap on another CPU**: such a
  bug shows up as data from *another* page (another process's, zeroes, page tables), not as the
  same process's own malloc data at the right place. The bytes at the target are a plausible
  QString of kwin itself, in kwin's heap, which is what a userspace use-after-free gives. The
  `poisonfree` runs (every freed frame filled and checked when reused) found no write into a
  freed frame in 8 logins (no crash either, so this is weak evidence).
- **Signal frame / FPU corruption**: the thread was not in a signal handler (no handler frame
  on the stack), and the registers are consistent with each other (rbx/r13 point into the frame,
  rax is the pointer in the record at rbx).
- **Futex wake-up race**: possible in principle (a waiter running on before the object it waits
  for is ready), but nothing points there; the suite's futex tests pass.

The likeliest explanation is a **KWin race between the libinput thread and the main thread
while the session is deactivated and the greeter compositor shuts down** (device objects
removed/destroyed on one thread while the other still dispatches to them), which Hydra's timing
at the session switch exposes. One difference from systemd-logind worth knowing: hydra-logind's
`pause_devices` revokes input descriptors and drops DRM master at once and sends `PauseDevice`
`force` for every device, DRM included; logind lets the compositor answer a `pause` for DRM
(`PauseDeviceComplete`). If the crash shows up more often, trying `pause` + waiting for the
answer for DRM devices in hydra-logind is the next experiment.

## Diagnostics left in (all off the normal path)

- A fatal fault's report now ends with `[linux]   code ref REG|sp+OFF ADDR = FILE+OFFSET` lines:
  the registers and the stack words of the first 2 KiB that point into executable file
  mappings, so the next crash names the libraries and offsets of its callers
  (`addr2line -e /ubuntu/FILE OFFSET` or `objdump -d --start-address=` in the chroot). Printed
  only when a process dies of a fault.
- Boot word `poisonfree` (`\hydra\options.txt` or the load options): freed frames are filled with
  a pattern and checked when reused; a hit prints
  `[memdebug] frame 0x... written after it was freed: N words changed, first at +0x... = ...`.
- `scratch`-side: `kderep142.sh` (N logins, crash logs copied out), `kdemaps.sh` (the greeter
  kwin's executable maps before the login, through sudo in the chroot).
