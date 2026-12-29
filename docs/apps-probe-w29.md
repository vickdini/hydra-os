# Apps probe, wave 29 (group 29-A): sandboxes, VS Code, OneDrive, Android, Antigravity

Date: 2026-12-29. Test VM: KVM, 4 CPUs, 8 GB, a qcow2 overlay on the pool (deployed
2026-12-27) plus this branch's kernel, KDE Plasma session, QEMU user network. Driven by
`tests/apps/vm-apps.sh` (host side) and `tests/apps/apps-check.sh` (guest side); evidence in
the 29-A worktree under `scratch/w29a/` (not in git: `vm-run.log`, `vm-run.txt`,
`shots/*.png`, `up/*` logs). The earlier probe of wave 21 is `docs/apps-probe.md`.

No account was signed in and no licence was accepted beyond installing packages.

## Fixed in this group: capabilities of a user namespace's root across execve

Chromium/Electron's namespace sandbox and every rootless container tool (`unshare -r`,
podman, bubblewrap without setuid) run programs as root of a new user namespace. Before
this branch, execve in a user namespace applied the plain uid rules: the new program lost
every capability (CapEff 0), so `unshare -r mount -t tmpfs ...` or `unshare -r hostname x`
failed after the exec although the same calls worked before it.

Linux's rules (capabilities(7), user_namespaces(7)) as now implemented:

- The root rules apply to the uid that maps to 0 **in the caller's user namespace**; with
  no uid map or an identity map (Chromium's zygote) there is no root and no caps after exec.
- `no_new_privs`: caps an exec would add are cut to the old permitted set.
- Set-uid/set-gid bits count only when the file's owner/group is mapped in the namespace
  (otherwise ignored, the program keeps the caller's ids).
- File capabilities (`security.capability`, v2) apply inside a namespace as namespace caps.
- A namespace's caps reach only namespaces its user namespace (or a descendant) owns: root
  of a new user namespace may mount in a mount namespace it created, not in one the real
  root created before (`caps_over` in `src/compat/linux/ns.rs`).
- `/proc/<pid>/status` now has `CapInh/CapPrm/CapEff/CapBnd/CapAmb`, and `capget` answers
  for the thread its header names (before: always the caller).

Test: `tests/linux/usernsexec_test.c` (`esp/bin/usernsexec.elf`, run as root). 16 cases:
root inside a namespace across execve (tmpfs in a new mount ns, sethostname in a new UTS
ns, `lo` up and UDP over it in a new net ns, a PID ns, chroot, a second exec), identity map,
no map, set-uid root inside a namespace, set-uid with an identity map, set-uid without a
namespace, file caps, file caps + no_new_privs, dropped caps + exec, no_new_privs kept, and a
namespace that is not owned (tmpfs and sethostname refused). Passes on Linux (WSL2 kernel)
and on Hydra in the VM: `USERNSEXEC PASS: 0 failure(s)`. The suite's `nstest` also passes.

## Results

| Program | Works | Breaks where | What Hydra needs |
|---|---|---|---|
| Chromium 162.0.8247.0 (snapshot r1783502), sandbox on | **Works with the full Linux sandbox.** chrome://sandbox: PID namespaces Yes, Network namespaces Yes, Seccomp-BPF Yes, TSYNC Yes, "You are adequately sandboxed"; `Linux.SandboxStatus` 110 (UserNS, PIDNS, NetNS, SeccompBPF, TSYNC). Window draws in the KDE session | Yama ptrace protection: No (Hydra has no Yama LSM; Chromium marks it optional). GPU process runs without seccomp ("InitializeSandbox() called with multiple threads in process gpu-process", the warning Linux also prints with software GL) | Optional: a Yama-like `ptrace_scope` (`/proc/sys/kernel/yama/ptrace_scope`) |
| VS Code 1.151.1 (Microsoft APT repo), sandbox on | **Works**: workbench in ~30 s after start, folder opened, a line typed in the editor and saved with ctrl-s (`a.txt` on disk changed), integrated terminal (bash with VS Code's shell integration; a command typed there wrote `term.txt`). Renderer seccomp-filtered in its own user/PID/net namespaces; zygote keeps CAP_SYS_ADMIN in its namespace as on Linux | Nothing on Hydra's side. `chrome-sandbox` (set-uid helper) is not used: Electron takes the namespace sandbox. WebGL2 blocklisted (software rendering) | — |
| Antigravity 2.43.1 (`antigravity-app` .deb from antigravity.google) | Package installs; the window starts and draws up to "Welcome to Antigravity: Continue with Google" (stopped there, rule). Sandbox as VS Code (same Electron) | The IDE itself is gated by the Google sign-in (as in wave 21) | — |
| OneDrive (`onedrive` 2.5.10, Ubuntu) | `--version`, `--help`; `--sync --dry-run` reaches Microsoft ("Successfully reached") and stops at authorisation (not signed in, rule) | `systemctl --user` units do not run (no systemd; known since wave 21) | XDG autostart works for the login start |
| rclone 1.60.1 (Ubuntu) | `version`, `help`, `listremotes` (none configured). FUSE mount worked in wave 21 | Cloud remotes need sign-in (not done) | — |
| Android SDK cmdline tools | JRE (OpenJDK 25.0.5.1) works | Not downloaded: Google's download page is a licence agreement; Ubuntu's `google-android-cmdline-tools` installer depends on `google-android-licenses` (the same licence). The user has to accept it | — |
| Android emulator | — | Not run: needs the licence above, and **`/dev/kvm` is missing** (the VM's CPU shows VMX: nested virtualisation is there, Hydra has no KVM) | A KVM device (`/dev/kvm`: VMX root mode, VMCS, EPT, the KVM ioctl API) — a large project; the emulator's `-no-accel` software mode is unusably slow for current images |

Process view of VS Code (from the VM, `/proc/<pid>/status` of each process):

```
--type=zygote      seccomp=0 nnp=1 capeff=0000000000000000 ns=same
--type=zygote      seccomp=0 nnp=1 capeff=0000000000000000 ns=user,pid,net
--type=zygote      seccomp=0 nnp=1 capeff=0000000000200000 ns=user,pid,net
--type=gpu-process seccomp=0 nnp=1
--type=renderer    seccomp=2 filters=1 nnp=1 ns=user,pid,net
--type=utility/NetworkService, NodeService (extension host, pty host): unsandboxed (as on Linux)
```

Chromium shows the same, plus StorageService seccomp-filtered in its own namespaces.

## Notes

- `/proc/<pid>/root` of Chromium's chrooted processes (chroot to `/proc/self/fdinfo/`) shows
  `/`; not compared with Linux, cosmetic.
- VS Code's first start shows a "Sign in to use GitHub Copilot" page; the test turns AI
  features off in its settings (`chat.disableAIFeatures`) rather than answering it.
- `tools/apps/install-vscode.sh` installs VS Code from Microsoft's repository on a Hydra
  machine (the NUC needs the user's OK first).

- Review 1: the capability checks a namespace root could reach after this change are audited and fixed in `docs/userns-caps-audit.md`.
