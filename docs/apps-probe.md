# Application probe: IDEs, OneDrive, Android, ArtCraft (wave 21, group 21-P)

Date: 2026-12-19/20. I installed each program in a KVM test VM (a qcow2 overlay on the pool,
2 CPUs, 6 GB, KDE Plasma 6 session, software rendering) and used it. This document records
what works, what fails, the root cause in Hydra and a fix estimate. Evidence (screenshots,
kernel logs) is in the 21-P worktree under `scratch/w21p/` (not in git: `shots/*.png`,
`vm1.log`, `vm3.log`).

The probe found three small kernel bugs that blocked VS Code, Antigravity and systemctl. They
are fixed on branch `w21-p` (see "Fixed in this group"). With those fixes:

| Program | State in Hydra (after the w21-p fixes) |
|---|---|
| VS Code 1.151.1 (Microsoft APT repo) | **Works**: folder, editor, search, terminal, git, Marketplace extensions, file watcher. Software rendering only |
| Antigravity IDE 2.10.0 (Google tarball) | **Starts up to Google sign-in**, which gates the whole IDE ("Finish onboarding to start using the IDE"). Not signed in (rule) |
| OneDrive (`onedrive` 2.5.10, Ubuntu) | **Works up to the Microsoft sign-in URL**. Login start works through XDG autostart. `systemctl --user` units do not run (no systemd) |
| rclone 1.60.1 (Ubuntu) | **Works**, including `rclone mount` over FUSE. Cloud remotes need sign-in (not done) |
| Android: SDK tools, Gradle | **Works**: hello-world APK built, dexed (d8), signed and verified. Plain Gradle build works. The Android Gradle Plugin stops at Google's SDK licence (not accepted, rule) |
| Android: adb | Daemon runs; **no devices**: USB transfers (usbfs) missing |
| Android: emulator | **Not run**: needs Google's licence (not accepted) and `/dev/kvm` (missing) |
| ArtCraft launcher 0.21.0 + 17 Craft apps | **All 17 start and draw** (wgpu on software Vulkan: lavapipe). Drawing, export and save through the KDE portal work |
| ArtCraft Studio 0.41.1 (Tauri, WebKitGTK) | **Starts up to "Create your account"** (stopped there) |

## Fixed in this group (branch w21-p)

1. **`fcntl(F_GETFL)` on device descriptors said O_RDWR.** Every char-device descriptor,
   including `/proc` files (lx-proc snapshots), answered `O_RDWR`. Chromium's main process
   opens `/proc/<pid>/status` and `statm` `O_RDONLY`, dups them and checks the access mode;
   with O_RDWR it hits a CHECK and dies with SIGTRAP within a second of starting. That killed
   both VS Code and Antigravity. Evidence: strace of `code` (`openat(/proc/N/status,
   O_RDONLY)`, `dup`, `fcntl(F_GETFL) = 0x2`, then SIGTRAP); a small test program printed mode
   02 for every `/proc` file before the fix and 00 after. Fix: `src/compat/linux/vfs.rs`
   (`fcntl`, F_GETFL) returns the open's mode from `CharDevice::lock_access`, and
   `src/lx/procsnap.rs` (`ProcSnap::lock_access`, `access_of`) reports it.
2. **`fstatfs` on a `/proc` descriptor said ZFS.** systemctl printed "⚠️ /proc/ is not
   mounted" (systemd's `proc_mounted()` runs `fstatfs` on an `O_PATH` descriptor of `/proc/`).
   Fix: `src/compat/linux/vfs.rs` (`NR_FSTATFS`) gives a device descriptor its path's magic
   (`fs_magic`), as `statfs` by path does.
3. **Programs whose `PT_INTERP` is past the first 64 KiB ran without ld.so.** Antigravity's
   agent server `~/.gemini/bin/agy` (a 370 MB PIE built with Google's toolchain) keeps its
   `PT_INTERP` at file offset 0x160d2388. The kernel's loader looked for the interpreter
   path only in the 64 KiB head (`ElfBinary::interp_path` on `ElfSource::head`), found
   none, and started the program as a static one. It jumped to address 0 at once (kernel log:
   `ip 0x0`, `fsbase 0x0`, return address at `_start+0x2a`). The IDE then showed "Couldn't
   load this view. Server failed to start: process terminated by signal SIGSEGV".
   linux-server already read such a path (`execplan::Interp::At`); only the kernel's half did
   not. Fix: `src/task/exec.rs` (`ElfSource::far_interp`, `far_interp`, `interp_from`,
   used by `load_linux_exec`) and `src/compat/linux/mm.rs` (`inode_source` reads the path).
   After the fix `agy --hub` runs and the IDE reaches its sign-in screen.

Tests: `tests/host/tests/exec.rs` (`interpreter_path_past_the_leading_bytes_is_read`),
`tests/host-t26/tests/vfs_fds.rs` (`fcntl_getfl_of_devices_shows_the_access_mode`,
`fstatfs_of_proc_devices_says_proc`), `tests/host-w10-7b2` (`access_of_the_open_mode`).

## 1. VS Code

Installed from Microsoft's APT repository (`packages.microsoft.com/repos/code`, key in
`/etc/apt/keyrings/packages.microsoft.gpg`), package `code` 1.151.1, plus `git`.

**Works** (after fix 1), on a clone of `microsoft/vscode-extension-samples` (1234 files):

- opening the folder, the Explorer, Quick Open;
- full-text search (149 results in 57 files);
- editing and saving (`git diff` shows the change);
- the integrated terminal (bash; `git status`, `git log`; `uname` shows 6.8.0-hydra);
- installing an extension from the Marketplace without signing in
  (`code --install-extension esbenp.prettier-vscode` gave v12.4.0);
- the file watcher: a directory created from outside appears in the Explorer;
- the first-run screen offers "Sign in to use GitHub Copilot"; I chose "Continue without
  Signing In".

**Fails or degrades:**

| Symptom | Root cause | Fix | Size |
|---|---|---|---|
| Software rendering only ("Failed to find drm render node path", "WebGL2 blocklisted") | No `/dev/dri/renderD*` in the VM; on the NUC a render node exists only with the boot word `intelrender` (feature-gaps §1) | GPU plan (feature-gaps §1); then check Electron on crocus | 1–2 after the GPU work |
| Typing echo in the terminal feels slow | Software compositing plus slow system calls (§7) | §7 | (in G2) |
| Log: "Failed to adjust OOM score of renderer: File exists (17)" | Unknown. Writing `/proc/<child>/oom_score_adj` from a test program works; probably the zygote's PID namespace view | Investigate `oom_score_adj` writes from inside the zygote's namespace | 0.5–1 |
| Log: crashpad "prctl: Invalid argument (22)" for each child | A `prctl` option crashpad uses returns EINVAL (probably `PR_SET_PTRACER`; not checked) | Accept the option | 0.5 |
| Log: pcilib "Cannot open /sys/bus/pci/devices/0000:00:02.0/config" | sysfs PCI `config` files are not readable | Serve the first 64/256 bytes of config space read-only | 1 |
| Killing every `code` process at once logs FATAL "GPU process isn't usable. Goodbye." | Test artefact: `pkill -x code` also killed the GPU process | none | — |

## 2. Antigravity IDE

Google's Linux tarball (`Antigravity IDE.tar.gz`, 2.10.0, 623 MB) unpacked into
`/opt/antigravity-ide`. It is a VS Code fork (Electron, Chrome 142).

- Before fix 1 it died like VS Code. After fix 1 it opened the folder and the Explorer.
- After "Trust Folder" and "Get Started" it starts its agent server `~/.gemini/bin/agy`
  (downloaded on first run). Before fix 3, `agy` crashed at its first instruction, and the
  agent view showed "Server failed to start: process terminated by signal SIGSEGV".
- With fix 3, `agy --hub --hub-port=… --add-dir=<folder>` runs and the IDE shows "Antigravity
  — Continue with Google". The whole window is the sign-in view; the editor and terminal stay
  hidden ("Finish onboarding to start using the IDE"). **I stopped here** (no Google account,
  rule). Screenshot `ag-signin.png`.
- During the first-boot runs I also saw SIGSEGV in
  `resources/app/node_modules/@parcel/watcher/build/Release/watcher.node` (2.5.1). The fault
  is in `std::_Sp_counted_deleter<DirTree*, DirTreeDeleter>::_M_dispose`, which erases from
  the static `dirTreeCache()` hash map after it was destroyed. That is a static-destructor
  order bug in @parcel/watcher, seen only while a process exits. Those exits followed the
  main process's "GPU process isn't usable" FATAL and `agy`'s crash. With fix 3 I saw no
  crash in the session.
- The GPU process failed to initialise several times ("Exiting GPU process due to errors
  during initialization", no render node) before Chromium fell back to software. This is
  the same cause as for VS Code.
- The tarball has no `.desktop` file, so the window shows a generic icon in the task bar.
  The pool deploy should add `antigravity-ide.desktop` (§9).
- Hydra sends no `IN_OPEN` inotify events (Linux does). Nothing here needed them. Fix: 0.5
  day.

**Next step with the user (NUC):** sign in with Google, then test the editor, terminal,
extension install from Open VSX, and an agent task.

## 3. OneDrive

**`onedrive` (abraunegg) 2.5.10, Ubuntu package:**

- `onedrive --display-config` works.
- `onedrive --sync` reaches "Successfully reached the Microsoft OneDrive Service" and prints
  the `login.microsoftonline.com/common/oauth2/v2.0/authorize?...` URL, then waits for the
  redirect URI to be pasted. **I stopped here** (no Microsoft account).
- Warnings: "threads = 8 exceeds 2 CPUs" (harmless) and missing GUI notification
  variables (it was run from ssh).
- **Starting at login.** The package ships `/usr/lib/systemd/user/onedrive.service`
  (`ExecStart=/usr/bin/onedrive --monitor`). `systemctl --user enable --now onedrive` gives
  "Cannot start unit with --now when systemd is not running", and `systemctl --user status`
  gives "Failed to connect to user scope bus". So a unit never starts on its own (feature-gaps
  #7). *Wave 22 (22-S): fixed, `docs/systemd-user-units.md`.*
- **XDG autostart works.** A `~/.config/autostart/*.desktop` entry runs at KDE login, each
  in its own `app-<name>-<id>.scope` cgroup (verified after a reboot). An entry with
  `onedrive --monitor --verbose` started at login and waited at the authorisation prompt,
  as expected without an account. Until user units run, the deploy can install such an
  entry (§9).
- inotify watching, which `--monitor` uses, works (§7). On a big tree the watch set-up is
  slow.

**rclone 1.60.1 (Ubuntu):**

- `rclone mount` (FUSE) of a local remote works: read 50 files, write-back after the VFS
  delay, a 20 MB file compared identical, `fusermount3 -u`.
- inotify on the FUSE mount reports local writes.
- A OneDrive remote needs `rclone config` with a browser sign-in (not done).

**Missing for full desktop integration:** a file-manager overlay (none exists for the
abraunegg client); a tray icon (the client has none). Not Hydra bugs.

## 4. Android development

The probe used only packages that need no click-through licence acceptance (rule):

- Ubuntu `android-sdk`, `android-sdk-platform-23`, `adb`, `sdkmanager` (F-Droid's Python
  tool), `unzip`;
- `openjdk-21-jdk-headless` (this also pulled in an openjdk-25 JRE, which became the default
  `java`, so the scripts set `JAVA_HOME` to 21);
- Gradle 8.14.3 from gradle.org;
- `d8` from Google Maven's `com.android.tools:r8` 8.7.18 jar (Apache-2.0, plain download).

**Works:**

- `aapt package` → `javac --release 8` → `d8` (4.4 s) → `aapt add` → `zipalign` →
  `apksigner sign` (v1/v2/v3) → `apksigner verify` → `aapt dump badging`: a complete
  hello-world APK (`com.example.hello`, `classes.dex` included).
- Ubuntu's build-tools have no `dx`/`d8`, hence the r8 jar.
- Gradle plain Java project: `gradle init` 16 s, `gradle build` 2 min 46 s (first build,
  downloads included), the program prints "Hello World!", and the daemon stays idle
  afterwards.

**Stops (licence, by rule):**

- **Android Gradle Plugin 8.7.3 project:** "Failed to install the following Android SDK
  packages as some licences have not been accepted: build-tools;34.0.0".
- **Ubuntu `sdkmanager --licenses`:** with `ANDROID_HOME=~/and/sdkroot`, it shows the
  licence and asks; with no answer (stdin closed) it stops with EOFError and nothing is
  accepted. Without `ANDROID_HOME` it fails with PermissionError on `/opt/android-sdk`.
  `--sdk_root` is ignored. **The user must accept Google's SDK licence themselves**
  (Android Studio or `sdkmanager --licenses`). After that, AGP builds should work: they use
  the same Java and Gradle paths that already work.

**adb:** `adb` 34.0.5 starts its server; `adb devices` lists nothing. A phone needs usbfs bulk
transfers (feature-gaps §3, "libusb access to USB devices"). `adb connect` over Wi-Fi
(Android 11+ wireless debugging) needs no usbfs and should work over the network (not
tested: no device).

**Emulator:** Ubuntu's `google-android-emulator-installer` depends on
`google-android-licenses`, which installs the licence-acceptance hashes silently. **I did not
install it** (it would accept on the user's behalf). The emulator needs `/dev/kvm` for x86_64
system images. From the emulator's documented behaviour (not run here): without KVM,
`-accel off` refuses x86_64 images ("x86_64 emulation currently requires hardware
acceleration"), and current emulators do not run ARM images on x86_64 hosts. **The emulator is unusable on Hydra until `/dev/kvm` exists** (feature-gaps §8,
"Virtual machines"). A practical alternative is a real phone over Wi-Fi `adb`.

**Android Studio** (not tried: its installer runs the same licence step). It is a JetBrains
IDE (Java/Swing on X11/XWayland), and needs the same pieces as above plus `/dev/kvm` for the
emulator.

## 5. ArtCraft

**Launcher 0.21.0** (`.deb` from github.com/storytold/craft-launcher):

- the app grid works, and the tray icon (StatusNotifierItem) works;
- installing an app through the launcher works with pkexec, once the launcher runs inside
  the session (the KDE polkit dialog appears). Run from ssh, pkexec falls back to its text
  agent.

**The 17 Craft apps** (stable `.deb`s from github.com/storytold/<app>/releases, AniCraft
through the launcher): PhotoCraft 0.24.6, VectorCraft 0.26.0, FilmCraft 0.21.1, LightCraft
0.23.0, PdfCraft 0.23.2, EffectCraft 0.26.0, DesignCraft 0.22.0, FigCraft 0.21.0,
TextureCraft 0.7.4, MaterialCraft 0.5.0, SoundCraft 0.21.0, WordCraft 0.21.0, DeckCraft
0.20.0, CadCraft 0.22.1, GridCraft 0.20.0, Craft Anything 0.7.0, AniCraft 0.3.0.

**Stack:** egui/eframe on wgpu → Vulkan, through winit on Wayland. Every app ran on lavapipe
(llvmpipe Vulkan). Recurring log lines: MESA-EGL "failed to get driver name for fd -1" and
"ZINK: failed to choose pdev".

**All 17 start and show their main window** (montages `m1.png`–`m3.png`, one `c-<app>.png`
each).

**Used in depth:**

- PhotoCraft: brush drawing; Export → Quick Export as PNG through the KDE portal dialog
  produced a 1920x1080 file.
- AniCraft: pencil drawing; saved a `.anicraft` file through the portal dialog. The dialog
  opened at `/` instead of the home folder at first.

| App(s) | Symptom | Root cause | Fix | Size |
|---|---|---|---|---|
| PhotoCraft, DesignCraft, all | "Switched to CPU rendering — No compatible hardware graphics adapter"; DesignCraft first fails adapter selection, then restarts on llvmpipe | No hardware Vulkan (feature-gaps §1: Vulkan on the GPU missing; hasvk would need the full i915 uAPI) | GPU plan | (feature-gaps) |
| VectorCraft | No pen/tablet detection: `/proc/bus/input/devices` missing | lx-proc lacks the file | Generate it from the input devices Hydra knows | 1 |
| SoundCraft | `/dev/snd/seq` missing (MIDI), audio buffer underruns | No ALSA sequencer; underruns from software load on 2 CPUs | Sequencer device (kernel side + `snd-seq` ioctls) | 3–5 |
| GridCraft, PhotoCraft | "XDG Settings Portal did not return response in time (100ms)" | xdg-desktop-portal(-kde) slow to answer the first Settings call | Investigate portal start-up (start it early at login) | 1 |
| LightCraft | "Drive almost full" at 14.1 GB free of 32 | The app's own heuristic | none | — |
| FigCraft | `.lock` file warning on start | Left over from an earlier killed run | none | — |

**ArtCraft Studio 0.41.1** (`artcraft-0.41.1-linux-x86_64.deb`, package `art-craft`,
`/usr/bin/artcraft`; Tauri on WebKitGTK 4.1):

- starts and shows "Create your account". **I stopped here.**
- The window was wider than the 1280-pixel screen (the app's minimum size).
- Discord IPC "could not find pipe" (Discord is not installed).

ArtCraft's Flatpak repository (artcraft-oci) was not tried: Flatpak needs user namespaces
and bubblewrap (feature-gaps §8).

## 6. What each program needs from Hydra (overlaps with docs/feature-gaps.md)

| Need | Programs | feature-gaps.md |
|---|---|---|
| GPU render node by default (`/dev/dri/renderD128`, GL) | VS Code, Antigravity, ArtCraft Studio (WebKit), Android Studio | §1 "OpenGL on the GPU", gap 3 |
| Hardware Vulkan | 17 Craft apps (wgpu) | §1 "Vulkan on the GPU" |
| systemd user units | OneDrive `--monitor` as a service; any sync daemon | §10 "systemd services", gap 7 |
| Fast metadata calls (stat/open/inotify_add_watch) | IDE file watchers on big trees, git, Gradle, apt triggers | not listed: new (§7) |
| usbfs transfers | adb over USB, MTP | §3 "libusb access (usbfs)" |
| `/dev/kvm` | Android emulator | §8 "Virtual machines" |
| ALSA sequencer `/dev/snd/seq` | SoundCraft MIDI | not listed: new |
| `/proc/bus/input/devices` | VectorCraft tablet detection | not listed: new |
| User namespaces + bubblewrap | Flatpak builds of ArtCraft | §8 "App store" |

## 7. Metadata and inotify speed (affects all IDEs)

Measured in the VM (2 CPUs, KVM):

- `inotifywait -r` on `/usr/share` (6427 directories): **68.8 s** cold. Linux needs about a
  second.
- strace -T over `/usr/share/locale` (529 directories):
  - `newfstatat`: 3279 calls, 9.3 s;
  - `inotify_add_watch`: 529 calls, 2.1 s;
  - `getdents64`: 1.6 s;
  - `openat`: 1.2 s.
- `find /usr/share -type d`: 9.2 s.
- Warm micro-benchmark (`statbench`), Hydra against Linux:

  | Call | Hydra | Linux |
  |---|---|---|
  | `stat` | 15–28 µs | ~0.5 µs |
  | `open`+`close` | 140–207 µs | ~2 µs |
  | `inotify_add_watch` | 15–63 µs | ~1 µs |
  | `getppid` | 0.15 µs | — |

  The plain system-call path is fast; the cost is in the path walk and the file-server
  round trips.
- Correctness is fine:
  - 401 of 402 events on a 200-directory tree (the missed one is the usual race on a new
    subdirectory);
  - `max_user_watches` 1048576, `max_user_instances` 1024.
- apt triggers are slow: `update-mime-database` takes about 30 s per Craft package.

The fix is a kernel-side cache of path lookups and attributes in front of vfs-server and
zfs-server, invalidated by the servers. It touches the VFS routing, so it needs a design
first. **8–15 agent-days.** This is the biggest general improvement the probe found: VS
Code and Antigravity watch the whole workspace, and every git, Gradle and apt run does
thousands of `stat` calls.

## 8. Proposed fix groups (in order)

| # | Group | Unlocks | Size (agent-days) | Overlap |
|---|---|---|---|---|
| G1 | **Path/attribute cache** (§7) | Smooth IDEs on real projects, faster git/Gradle/apt, faster OneDrive `--monitor` start | 8–15 | new |
| G2 | **systemd user units at login** in the hydra-systemd-user stand-in: start `default.target` user units (`ExecStart`, `Restart=`), `systemctl --user start/stop/status/enable` over its bus | OneDrive `--monitor` as packaged; other sync daemons (Syncthing, Nextcloud CLI); Gradle/IDE helpers that expect a user bus | 4–6 | feature-gaps gap 7 (the user-session part only) |
| G3 | **Small device files**: `/proc/bus/input/devices`, sysfs PCI `config` (read-only), crashpad's `prctl`, `IN_OPEN` events, `oom_score_adj` from the zygote | VectorCraft tablets, quieter Electron logs, pcilib users | 3–4 | new |
| G4 | **ALSA sequencer** `/dev/snd/seq` | SoundCraft MIDI, DAWs, MIDI keyboards | 3–5 | new |
| G5 | **usbfs transfers** (bulk/control/interrupt through `USBDEVFS_*`) | adb over USB, MTP phones, flashers | 6–10 | feature-gaps §3 |
| G6 | **GPU by default** (render node, crocus GL for Electron/WebKit; Vulkan later) | Hardware rendering for IDEs, ArtCraft Studio; Craft apps need hardware Vulkan, which is a much larger item | as in feature-gaps §1 | feature-gaps gap 3 |
| G7 | **`/dev/kvm`** (VT-x, EPT, the KVM ioctl set QEMU and the emulator use) | Android emulator, QEMU/virt-manager, Boxes | 25–40 (rough) | feature-gaps §8 |

G1–G4 are independent and can run in parallel. G5 is independent. G6 and G7 are the large
items already in the feature-gaps list.

## 9. What the pool deploy needs to ship each program

| Program | Packages / repos | Configuration |
|---|---|---|
| VS Code | Microsoft repo: `/etc/apt/sources.list.d/vscode.sources` + `/etc/apt/keyrings/packages.microsoft.gpg`; packages `code`, `git` | none (the w21-p kernel fixes) |
| Antigravity IDE | Google tarball into `/opt/antigravity-ide` (623 MB) | `/usr/share/applications/antigravity-ide.desktop` (Exec `/opt/antigravity-ide/bin/antigravity-ide %F`, Icon from `resources/app/resources/linux/`), a `/usr/local/bin/antigravity` link. `agy` downloads itself on first run |
| OneDrive | Ubuntu `onedrive` (and `rclone` if wanted) | Until G2: `/etc/xdg/autostart/onedrive.desktop` with `onedrive --monitor`, guarded so it runs only once the user has authorised (e.g. `X-KDE-autostart-condition` or a wrapper that checks for `~/.config/onedrive/refresh_token`) |
| Android tools | Ubuntu `android-sdk`, `android-sdk-platform-23`, `adb`, `openjdk-21-jdk-headless`, `sdkmanager`, `unzip`; Gradle 8.x into `/opt/gradle` + `/usr/local/bin/gradle`; r8 jar (for `d8`) | `JAVA_HOME` to JDK 21 (or `update-alternatives` so `java` is 21, not the 25 JRE pulled in); `ANDROID_HOME=$HOME/Android/Sdk` for the user's own SDK. **Do not pre-accept Google licences** |
| ArtCraft | Launcher `.deb` (`artcraft-launcher-0.21.0-linux-x86_64.deb`); apps install through the launcher; Studio `.deb` (`art-craft`) | Mesa lavapipe (`mesa-vulkan-drivers`) must stay installed; nothing else |

Disk: the overlay grew to 19 GB used of 33 GB with all of the above.

## 10. Method notes for later probes

- GUI apps must start inside the KDE session (pkexec agent, portals, the app's scope). From
  ssh I used a small spool script started once from KRunner (or XDG autostart), which runs
  queued commands in the session.
- The screen locker interrupts long GUI runs: `kde-inhibit --screenSaver sleep N` inside
  the session works. `kwriteconfig6 … Autolock false` did not take effect without a
  re-login.
- Use `pkill -x NAME`, never `-f`, and `sudo` for the session user's processes.
- Killing every process of an Electron app at once makes the main process log a FATAL about
  the GPU process. That is not a Hydra bug.

## 11. Wave 26 re-probe (group 26-D, 2026-12-23)

Same method (KVM overlay on the pool, 2 CPUs, 6 GB, KDE session, software rendering), on
branch w26-d (host-unit-tests 1e4c399e + 26-D). Commands ran as `hydra` through `sudo -u
hydra env ...` from a root agent; screenshots under `scratch/w26d/shots/` in the 26-D worktree
(not in git). No account, sign-in or licence was accepted.

| Program | Install | Starts | Window | What stops it / breaks first | Next fix |
|---|---|---|---|---|---|
| VS Code 1.151.1 (`code` .deb from update.code.visualstudio.com) | ok (apt, adds Microsoft's repo) | ok (11 processes) | ok: folder, Explorer; first-run "Sign in to use GitHub Copilot" (not signed in) | "Unable to resolve your shell environment in a reasonable time" (VS Code's 10 s limit on `bash -ilc`); the host was heavily loaded at the time (supervisor sweeps 5–13 s late, ATA 37–62 MB/s busy), see the job-control note below. `prctl option 52 (PR_GET_SPECULATION_CTRL) is not supported (EINVAL)`; "WebGL1 blocklisted", "Failed to send GpuControl.CreateCommandBuffer" (no render node) | Accept `PR_GET_SPECULATION_CTRL`/`PR_SET_SPECULATION_CTRL` (answer "not affected", 0.5 d); render node (G6) |
| Antigravity 2.43.0 (`antigravity-app` .deb, public URL on antigravity.google/download/linux; also an APT repo) | ok | ok (10 processes) | "Welcome to Antigravity — Continue with Google" — **stopped here** (no Google account) | same GPU lines as VS Code; same `prctl 52` | as VS Code; then the user signs in on the NUC |
| OneDrive (abraunegg) 2.5.10, Ubuntu | ok | ok | (CLI) | Reaches the service and prints the `login.microsoftonline.com/...authorize` URL, then "Paste redirect URI here" — **stopped here** (no Microsoft account) | none for Hydra; user units for `--monitor` exist since 22-S |
| Android SDK command-line tools + emulator image | **not installed**: Ubuntu's `google-android-cmdline-tools-13.0-installer` and `google-android-emulator-installer` depend on `google-android-licenses` (accepts Google's SDK licence silently); Google's own zip sits behind the licence page | — | — | `/dev/kvm`: **absent** (`ls: cannot access '/dev/kvm'`): x86_64 system images cannot run even after the user accepts the licence | G7 `/dev/kvm`; the user accepts the SDK licence themselves |
| ArtCraft launcher 0.21.1 (github storytold/craft-launcher) | ok | ok | app grid (All apps: AniCraft, CADCraft, Craft Anything, DeckCraft, DesignCraft, EffectCraft, ...), tray icon | `MESA: ZINK: failed to choose pdev` (no hardware Vulkan) | GPU plan |
| PhotoCraft 0.24.6 (github .deb) | ok | ok | main window, then "Switched to CPU rendering — GPU acceleration could not continue" | `render path: all documents: CPU (softwareAdapter)`; "XDG Settings Portal did not return response in time: 100ms, key: color-scheme" | GPU plan; portal start-up (as in §5) |
| ArtCraft Studio 0.41.1 (`art-craft`, Tauri/WebKitGTK) | ok | ok | "Create your account" — **stopped here** | "Storyteller API error: Unauthorized" (no account), "Error canonicalizing ~/Artcraft/assets ..." on first run (it creates them) | none for Hydra |

**Changes since wave 21:** the w21-p kernel fixes are merged, and VS Code and Antigravity start
with no workaround; Antigravity is now a public `.deb` (2.43) instead of a tarball and starts the same
way; the ArtCraft launcher is 0.21.1. adb over USB has its first piece: usbfs now exists, but
only for printers (`docs/printing.md`); phones need the same URB machine for other interface
classes (G5).

**Found on the way (kernel, not fixed here):**

1. **`bash -i` inside a pseudo-terminal that `sudo` makes (`use_pty`) hangs**, and
   `timeout -s KILL N` around it never ends: `sudo -u hydra bash -ic 'echo ok' </dev/null`
   from a context without a terminal stayed for minutes; `bash` held fd 255 on `/dev/pts/2`,
   `/proc/PID/stat` state S, strace showed no system call; `timeout`'s own timer and the
   child's exit did not end `timeout` (it stayed after `kill -9` of `sudo` took the chain
   down). Plain `timeout -s KILL 3 sleep 30` works (as root and through sudo), and `setsid bash
   -ic` without a terminal works ("no job control in this shell", then the output). So:
   job control on a fresh pty (the shell's `tcsetpgrp`/`SIGTTOU` on a session whose
   foreground group is another) and `timeout`'s wait for its child. Next: reproduce with
   `script -qc "bash -i"` and a small C test (`tcsetpgrp` from a background group,
   `sigsuspend` + `SIGALRM` + `SIGCHLD`), owner kernel tty/signals; 1–2 d.
2. **sudo intermittently failed** with "sudo: error initializing audit plugin sudoers_audit"
   (once, right after several hung sudo sessions; the next sudo worked). Probably the same
   leftover sessions; check after (1).
3. **mDNS does not work** (affects network printer discovery, `.local` names): avahi now
   sees the interfaces (26-D: netlink `SCM_CREDENTIALS`), but `avahi-resolve -n linux.local`
   times out and `avahi-browse` does not list the host's own published `_ipp._tcp` service.
   Avahi answers its own queries through multicast loopback (`IP_MULTICAST_LOOP`) and needs
   `IP_ADD_MEMBERSHIP` receive on 224.0.0.251:5353; its IPv6 socket fails with "bind():
   Address already in use" (IPv4 and IPv6 binds on 5353 collide: `IPV6_V6ONLY` not honoured).
   Owner: the network stack (lx-net/net-server). Not testable with QEMU's user network for
   outside traffic; test on the NUC.

## 12. Wave 27 sandbox check (group 27-C, 2026-12-24)

Method: `tests/containers/vm-sandbox.sh` (KVM overlay on the pool, 2 CPUs, 4 GB, KDE
session, software rendering; guest side `sandbox-check.sh`, run as root, programs as
`hydra`). Firefox 160 (Mozilla's .deb) opens `about:support`; VS Code 1.151.1 (Microsoft's
APT repository, installed in the throwaway overlay only) starts **without `--no-sandbox`**
(`chrome-sandbox` is setuid root as shipped). No account, sign-in, licence or Terms of Use
dialog was answered. The check reads `Seccomp:`, `Seccomp_filters:`, `NoNewPrivs:` and the
`/proc/<pid>/ns/*` links of each process and greps the programs' sandbox logging
(`MOZ_SANDBOX_LOGGING=1`, `code --verbose`).

**Found and fixed:** both browsers' seccomp support probe, `prctl(PR_SET_SECCOMP,
SECCOMP_MODE_FILTER, NULL)` (and `seccomp(SET_MODE_FILTER, TSYNC, NULL)`), made before
`no_new_privs`, got EACCES instead of Linux's EFAULT: Hydra checked the permission before
copying the `sock_fprog` header. Firefox and Chromium then treat seccomp-bpf as missing:

| | before the fix (run 1) | after the fix (runs 2 and 4) |
|---|---|---|
| Firefox content/socket/RDD processes | `Seccomp: 0`, `NoNewPrivs: 0` in all 8 processes | log: `Sandbox: using seccomp tsync` 8 times (one per sandboxed process); Socket Process `Seccomp: 2`, 1 filter, `NoNewPrivs: 1`, own user and IPC namespaces; a content (tab) process in its own user, net and IPC namespaces |
| VS Code (Electron) | zygotes `NoNewPrivs: 1`, `Seccomp: 0`; the window stayed black (no renderer) | the window renders (Explorer, editor, Chat pane), no `--no-sandbox` |

Not settled (left for a person at the screen or a later probe):
- `about:support`'s Sandbox section could not be read from a shell: a headless
  `--screenshot` is taken before the page fills in its values. On the NUC: open
  `about:support` in the KDE session and look at "Sandbox" (Seccomp-BPF, Seccomp thread
  synchronization, User namespaces, Content process sandboxing level).
- Root's read of `/proc/<pid>/status` of some sandboxed Firefox processes (the forkserver
  and a content process, both in their own namespaces) came back empty without timing out;
  `/proc/<pid>/stat` gave no state either. Linux serves these files (mode 0444). Cause not
  looked into yet (lx-proc's visibility rules for processes in child user or PID
  namespaces are the first suspect). It hides state from tools such as `ps`, and is not a
  weakening.
- VS Code's renderer seccomp state was not listed: the VM was saturated (supervisor sweeps
  5–14 s late under software rendering) and the listing did not finish before the harness
  powered off.
