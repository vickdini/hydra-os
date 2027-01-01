# The ACPI AML interpreter (w30-a)

Hydra had no AML interpreter: `src/arch/acpi_s5.rs` searched the DSDT's bytes for
`_S5_`/`_S3_`, nothing ran `\_PTS`/`\_WAK`, and the power button did nothing while the
system ran. Wave 30 group 30-A adds a bounded interpreter, `src/arch/aml/`, and its first
uses, `src/arch/acpi_aml.rs` (with the plain rules in `src/arch/acpi_aml_policy.rs`).

## 1. Where it runs

**The plan is a ring-3 "acpi-server". Step 1 (this wave) puts the interpreter in the kernel,
written so it can move out unchanged.**

`src/arch/aml/` is plain logic: `core` and `alloc` only. It touches no hardware, takes no
lock and calls no kernel function. Every region access, delay, clock read, `Notify` and
debug line goes through the `aml::Host` trait. The host tests build it as it is, and an
acpi-server would include the same files (`#[path]`) and provide its own `Host`.

Why it stays in the kernel for now:

- **The sleep path runs `\_PTS` and `\_WAK` with the other processors stopped**, between
  the PCI save and SLP_EN, and right after the wake before PCI is restored. Doing that in
  ring 3 needs a two-way call out of the sleep path while the scheduler is frozen.
- **There is no narrow I/O window for ring 3 yet.** `SYS_IOPL` gives a driver process every
  port. Narrowing it means an I/O permission bitmap in the TSS for each process (kernel
  work), or kernel-checked port, MMIO and config calls. The kernel's `KHost` already applies
  the policy (section 4) a server's window would need.
- **The SCI has no route to ring 3.** IRQ 9 is masked (the sleep path keeps it masked).

Moving it out later:

1. Give the acpi-server the table bytes. They are already in `hwsnap::acpi_tables()`, and
   the Linux side sees them in `/sys/firmware/acpi/tables`.
2. Give it an audited access call: the `acpi_aml_policy::allowed` rules, enforced by the
   kernel for each access. Ports could instead go through a TSS bitmap of the FADT's blocks
   plus the ports the namespace's SystemIO regions declare.
3. Deliver the SCI to it as an IRQ message.
4. Keep in the kernel only the SLP_TYP/SLP_EN writes, the waking vector and the order of
   the sleep path. The sleep path asks the server for `\_PTS` before it stops the
   processors (Linux runs `_PTS` before `syscore_suspend` too), and for `\_WAK` after it
   starts them again.

## 2. The namespace

`aml::ns::Namespace` is a tree of nodes. Each node has a four-character name, a parent,
its children in order, and an `Object`:

- **Data:** Scope, Value (`Name`).
- **Code:** Method (a byte range of a loaded table), Native (`\_OSI`).
- **Devices and the like:** Device, Processor, PowerResource, ThermalZone.
- **Regions and fields:** Region, Field (Field/IndexField/BankField units), BufferField.
- **Sync objects:** Mutex, Event.
- **Names:** Alias, External (a placeholder from `External`).

Names resolve as ACPI 6.5 section 5.3 says. A single segment without a prefix is searched
for in the current scope and then each parent scope. `\` and `^` prefixes and multi-segment
names are exact. A method's scope is the method node itself, as in ACPICA: `^` in a method
means its device.

At start the namespace holds the predefined objects:

- the scopes `\_GPE`, `\_PR_`, `\_SB_`, `\_SI_`, `\_TZ_`;
- `\_OSI`;
- `\_OS_` = "Microsoft Windows NT";
- `\_REV` = 2, as Linux and ACPICA give;
- `\_GL_`.

**Loading** a table (DSDT, then each SSDT) runs its top-level terms. Named objects are
created, and top-level code runs (for example `If (CondRefOf (...))`, and Hyper-V's
`If (PCNT >= n)` around its processor devices). Method bodies are not parsed at load: a
body is read only when it is called, so every method it calls is known by then. That
matters because a method's argument count decides how many operands follow its name in the
byte code.

When a top-level term fails, it is skipped up to its PkgLength end, or to the end of its
scope when it has none, and loading goes on. The failure is counted in `LoadStats.errors`
with the first messages.

Objects that a method creates (`Name` inside a method) are deleted when it returns.

## 3. Opcodes

**Data:**

- Zero, One, Ones;
- Byte/Word/DWord/QWord/String prefixes;
- Buffer, Package, VarPackage;
- NameString (`\`, `^`, Dual/MultiName, NullName);
- Local0-7, Arg0-6;
- Revision, Debug, Timer.

**Named objects:**

- Name, Alias, Scope, Method, External;
- Device, Processor, PowerResource, ThermalZone;
- OperationRegion, DataRegion;
- Field, IndexField, BankField (with Offset/reserved bits, AccessAs and ExtendedAccess;
  Connection is read past);
- CreateBit/Byte/Word/DWord/QWord/Field;
- Mutex, Event.

**Control:**

- If/Else (and the ElseIf/Switch iasl makes of them), While, Break, Continue, Return;
- Noop, BreakPoint, Fatal.

**Operators:**

- Store, CopyObject, RefOf, CondRefOf, DerefOf, Index, ObjectType, SizeOf;
- Add, Subtract, Multiply, Divide, Mod, Increment, Decrement;
- ShiftLeft/Right, And, NAnd, Or, NOr, XOr, Not, FindSetLeft/RightBit, FromBCD, ToBCD;
- LAnd, LOr, LNot, LEqual, LGreater, LLess (and the LNot pairs);
- Concatenate, ConcatenateResTemplate, Mid, Match;
- ToBuffer, ToDecimalString, ToHexString, ToInteger, ToString.

Integers are 64 bits wide, or 32 bits in a revision-1 table. Implicit conversions follow
section 19.3.5. A Store to a named object converts to the object's type, and a buffer keeps
its length and is overwritten in place. A method without Return gives a value that
operators read as 0, as ACPICA's "slack" mode does.

**Sync, as no-ops:** one interpreter thread runs at a time (one lock).

- Acquire succeeds at once and Release does nothing.
- Signal counts. Wait takes a pending signal or returns "timed out" at once. Reset clears.
- A field's `Lock` (the global lock) is not taken. Firmware's SMI handlers that share the
  global lock would need it; that is noted for the acpi-server.

**Notify** goes to `Host::notify` with the object's full name.

**Refused:**

- Load, LoadTable, Unload. Haswell CPU-PM SSDTs load more tables from `_PDC`/`_OSC`, which
  Hydra does not call.
- Any opcode not listed above.

A refused opcode ends the method with `Error::BadOpcode(op)` (0x5Bxx for extended ones).
The caller logs it and goes on without that method's result.

**`\_OSI`** answers as Linux does (`aml::osi::SUPPORTED`):

- true for every "Windows 2000" up to "Windows 2022" string;
- true for "Module Device", "Processor Device", "3.0 Thermal Model", "3.0 _SCP Extensions"
  and "Processor Aggregator Device";
- false for "Linux", "Darwin" and anything else.

## 4. Safety limits

**Interpreter limits** (`aml::Limits`, per top-level call):

| limit | default | why |
|---|---|---|
| steps | 2,000,000 opcodes | a runaway method ends |
| time | 2 s (clock read every 1024 steps) | the same, by time |
| calls | 12 nested methods | stack |
| nesting | 64 nested terms, calls and field accesses included | stack: the interpreter is recursive |
| stack | 40 KiB below the top-level call's entry, checked at each nested term, call and field access | the bound that holds whatever a frame costs |
| loops | 100,000 iterations of one While | a firmware loop waiting for hardware that never answers |
| Sleep | 2 s in all, the rest skipped | Stall is capped at 100 us, as ACPI says |
| memory | 16 MiB created per call (buffers, strings, package copies) | a doubling loop under the size bound |
| size | 1 MiB per buffer or string; packages nested 16 deep in a copy | every operator that makes one, paid before it is made: Buffer, Package (each element by what it keeps), String, Concatenate, ConcatenateResTemplate, Mid, ToString, ToHex/DecimalString, ToBuffer, reads of wide fields and buffer fields, the copies of Store/CopyObject/Return |

Stack: one nested AML call costs about 2.6 KiB in the kernel's release build on x86_64 and
3.5 KiB in the test crate (overflow checks and debug assertions on;
`stack_per_nested_call`). The interpreter's match arms are separate `#[inline(never)]`
functions for this reason: before that split a call cost 6.7 KiB. The counted limits alone
do not bound the stack (a term in a term in a call costs more than a call), so `enter()`
also measures it: past 40 KiB below the entry a call ends with `DepthLimit`. That leaves
24 KiB of a kernel task's 64 KiB for the caller, the last frames and the host's access.

A field's declared length is checked before anything happens: its bytes against the size
bound and the budget (reads and writes), its last access unit against the region's end.
The access units are an iterator, so a field declared 2^28 bits long allocates nothing.

Dropping a package frees nested packages (and packages behind element references) with
a loop: a store into an inner element can nest packages past any depth bound, and the
drop must not recurse.

Arithmetic on table values is checked (field offsets and lengths, `CreateField` bit
index + length, byte index * 8, region offsets): an overflow is `Error::Index` or
`BadRegion`, never a wrap. Packages are copied before the target is borrowed, so
`Store (PKG, Index (PKG, 0))` works (no double borrow of the RefCell).

Errors are values (`aml::Error`), never panics. The mutated-table test runs 450 corrupted
tables, loads them and calls every method in them; the fuzz test runs 11,000 generated and
mutated methods on a 64 KiB stack.

**Regions** (`acpi_aml_policy::Policy`, built once before the tables load and enforced by
`KHost` without a lock):

- **SystemIO.** Every port except those the kernel owns:
  - DMA 0x00-0x1F and 0xC0-0xDF;
  - the PICs 0x20-0x21 and 0xA0-0xA1;
  - the PIT 0x40-0x43;
  - the ELCR 0x4D0-0x4D1;
  - the keyboard controller's command port 0x64 (0xFE resets) and port 0x92 (fast reset);
  - PCI configuration mechanism 1, 0xCF8-0xCFF (with 0xCF9, the reset control): firmware
    must use PCI_Config regions.

  Accesses are at most 4 bytes wide. The PM1/GPE blocks, 0xB2 (SMI), CMOS 0x70/0x71,
  0x80, 0x60 and the EC ports are allowed. A write to PM1a_CNT or PM1b_CNT that sets
  SLP_EN (bit 13) is refused: only the kernel's sleep and power-off code starts a sleep.
- **SystemMemory.** By the UEFI memory map, snapshot at boot (`note_boot_map`): ranges of
  type reserved (0), ACPI reclaim (9), ACPI NVS (10), MMIO (11) and MMIO port space (12),
  below 4 GiB. Conventional memory, loader code and data (the kernel's image), boot
  services memory and undescribed addresses are refused. Taken away from those again: the
  local APIC and the I/O APICs (MADT), the HPET, the IOMMUs (DMAR) and the framebuffer.
  Accesses must be aligned to their width.

  A memory access inside a PCI Express configuration window (MCFG; firmware maps the
  window as reserved or MMIO, so the map alone would allow it) is decoded into its
  segment, bus, device, function and register and checked by the PCI_Config rules below:
  no writes to command registers, BARs or ROM addresses through memory either, nothing
  past offset 0x100. An address in a window that does not decode is refused.

  A PM1 control register in memory space (FADT X_PM1a_CNT_BLK/X_PM1b_CNT_BLK with
  address space 0) gets the SLP_EN rule of the ports: a write that sets SLP_EN is refused.
- **PCI_Config.** Segment 0, offsets below 0x100, aligned to the access width (a dword at 6
  would write the command register at 4). Reads anywhere. Writes are refused to the
  command register (0x04-0x05), the BARs (0x10-0x27) and the ROM address (0x30-0x33): those
  belong to the kernel and the ring-3 drivers.

  The function comes from the device's `_ADR`. The bus comes from the root bridge's `_BBN`
  (PNP0A03/PNP0A08) and the secondary bus numbers of the bridges in between, read from
  their configuration space. A `_BBN` that fails or a bridge read that is refused fails the
  access (no guess of bus 0), and only a found bus is cached; so does a `_HID`/`_CID`
  that fails while the root bridge is looked for. Each access is one
  configuration cycle of its own width, with no read-modify-write of neighbouring bytes.
- **EmbeddedControl.** The EC (PNP0C09) at its `_CRS` ports, 0x62/0x66 if it has none. It
  is used only after `_REG(3, 1)` ran (`aml.ini`), with bounded waits (2,000 polls of 1 us
  for each byte).
- **Anything else** (SMBus, CMOS, GPIO, GenericSerialBus, PCC, IPMI) has no handler. An
  OperationRegion in space 0xF0 (reserved; the interpreter's own table space) is a load
  error.

A refused access ends the method with `Error::Region(Refused, Access)`. The first 16
refusals are logged:
`[aml] refused: write io 0xcf8/4 (a port the kernel owns)`.
`aml.log` logs every access: `[aml] W pci 0x84/2 = 0xa01`.

## 5. How methods are called

| when | what | boot word |
|---|---|---|
| the "acpi" task at boot (after the boot disk is known) | load DSDT + SSDTs; `\_S5`, `\_S3` read through the interpreter: used when the byte search found none; when both found them and they differ, the byte search's are kept and both are logged (`[aml] \_S3 sleep types 2/2 DIFFER from the byte search's 5/5: the byte search's kept (until a NUC test)`), until the NUC test shows which is right | default on (`aml=off`: none of this) |
| at boot | `_REG(space, 1)` for SystemMemory, SystemIO, PCI_Config, then EmbeddedControl; `\_SB._INI`; each device's `_INI` when its `_STA` says present (children of a device neither present nor functioning are skipped) | `aml.ini` (and `aml.pts`) |
| before S3 (sleep path, before SLP_TYP) | `\_TTS(3)`, `\_PTS(3)`, `\_SST(3)` | `aml.pts`, **default off** until the NUC test |
| after the wake (after the PCI restore) | `\_SST(2)`, `\_WAK(3)`, `\_SST(1)`, `\_TTS(0)` (only after a `_PTS`) | `aml.pts` |
| the power button | fixed-feature PM1 PWRBTN_STS, or PNP0C0C's `_PRW` GPE (its `_Lxx`/`_Exx`, then the `Notify(…, 0x80)`); the status bit (PM1a's and PM1b's) is cleared once before the first poll and the event kept enabled at every poll (PWRBTN_EN or the GPE's enable bit: QEMU, and some chipsets, latch the status only then, and a wake may clear the enable; the SCI's line stays masked, so no interrupt comes of it; while a driver has registered the SCI's line the enable is cleared instead, as a held level SCI would wake that driver for a whole poll period), and a firmware still in legacy mode (SCI_EN clear in PM1a_CNT) is not polled (`[aml] the firmware is in legacy mode (SCI_EN clear in PM1a control …): power button not watched`) | default on (`aml.button=off`) |

Sleep: in the acpi task `Sleep` is `task::sleep_ms`; only on the sleep path (other
processors stopped) does it spin. After the wake no `kprintln` runs before the display is
restored (`bochs_restore`): `_WAK` runs after it.

The sleep path never waits for the interpreter's lock. It tries for 10 ms. If the lock is
held (the poll task may be on a processor the sleep path stopped), the sleep methods are
skipped with `[aml] busy: the sleep methods are skipped`. A failing `_PTS`/`_WAK` is logged
and the sleep goes on.

Why `_INI` and `_PTS` are not the default: S3 works on the NUC without them (wave 27/29).
`_INI` sets OSYS from `_OSI`, which changes what `_PTS`/`_WAK` and other methods do. Both
come in together after a NUC test.

## 6. How events reach Linux

- **Power button: done in this wave.** The "acpi" task looks at the button's status every
  200 ms (a port read). It polls because the SCI is not delivered: status bits are set
  whatever the enable bits say, so polling raises no interrupt.

  A press is cleared (write 1) and passed on as the set-1 scancodes E0 5E / E0 DE through
  the input ring. input-server makes them KEY_POWER (116) on the AT keyboard's event device,
  which now advertises key 116. Plasma's powerdevil (through KWin's kglobalaccel) shows the
  logout screen when it is installed (opt-in, `install-services.sh powerdevil`); without
  it, wave 31's `tools/power-button/install-power-button.sh` adds one global shortcut on
  that key that opens the same screen (`docs/sleep-power.md` section 6). hydra-logind does
  not act on the key (its HandlePowerKey reads "ignore").

  No press is passed on during a suspend, in the 3 s after one (the press that woke the
  machine), or within 1 s of the previous one (a held button). Without a Linux session the
  press is only logged.
- **Next steps, with the SCI route** (IRQ 9 unmasked, or the acpi-server getting it):
  - GPE dispatch for every `_Lxx`/`_Exx`;
  - EC queries (`_Qxx` after the EC's SCI_EVT);
  - and these Notifies:
    - **Lid (PNP0C0D):** an `EV_SW` `SW_LID` input device. `_LID` gives the state.
    - **AC adapter (ACPI0003):** `/sys/class/power_supply/AC/online` from `_PSR`.
    - **Battery (PNP0C0A):** `/sys/class/power_supply/BAT0/{status,capacity,energy_now,...}`
      from `_BIF`/`_BIX` and `_BST`. Notify 0x80/0x81 makes the uevent upower reads.
    - **Thermal zones:** `/sys/class/thermal/thermal_zoneN/{temp,type,trip_point_*}` from
      `_TMP`, `_CRT`, `_PSV`, `_ACx`. Fans (PNP0C0B) and `_ACx` power resources come with
      them.

  These are pure readers of the namespace and fit the acpi-server better than the kernel.

## 7. Tests

`tests/host-w30-a`:

- **ASL test programs** compiled with iasl, from acpica-tools in WSL, for the tests only:
  `asl/ops.asl`, `hw.asl`, `ssdt.asl`, `rev1.asl`. `asl/build.sh` recompiles them, and the
  `.aml` files are committed.
- **Firmware tables** in `tables/NAME/` (DSDT, SSDT*, FACP). They are not committed, as
  their licences are the vendors'. `fetch-tables.sh NAME` copies a machine's
  `/sys/firmware/acpi/tables`.

What the crate tests:

- every operator group (`T01`-`T11`) and 32-bit integers;
- the step, loop, depth, time, stack, size and memory limits (a Concatenate doubling loop,
  packages nested through element stores, CreateField and CreateDWordField indices that
  wrap, a hex text past 1 MiB, a chain of 100 IndexFields);
- `_S0`/`_S3`/`_S5` against the byte search;
- the exact region log of `_PTS(3)`/`_WAK(3)`;
- `_INI` order, `_STA` gating and `_REG`;
- IndexField and BankField sequences, update rules and access widths;
- EC and PCI addressing behind a bridge, GPE methods, Notify and `_HID`/`_CID` matching;
- SSDT Externals, Scopes and top-level code;
- refusals, unknown opcodes, mutated tables;
- stack per call, and the stack bound on a 64 KiB stack;
- PCI: a failing `_BBN` and a refused bridge read fail the access and are not cached; an
  unaligned dword reaches the policy as one unaligned access;
- fuzzing: 60 generated tables of 50 methods (random terms over regions of every space
  and fields of every kind, some bytes randomised) plus 3 mutations of each, every method
  called, on a 64 KiB stack: no panic, no overflow, steps within the limit;
- the policy: ports (0x64, 0x92, 0xCF9), SLP_EN writes, memory by UEFI type and device
  ranges from MADT/HPET/DMAR, alignment, PCI registers, EC `_CRS`, FADT button flag,
  SCI_EN, GPE bits, the sleep-type choice, the button's quiet times, the boot words.

For each firmware table directory the test:

- loads every table and asserts no load errors;
- compares `_S5` and `_S3` with the byte search;
- runs `_REG`, `_INI`, every device's `_STA`, `_PTS(3)` and `_WAK(3)`, then every method
  with zero arguments, against fake regions that read as 0x00, 0x01 and 0xFF;
- prints the counts and the `_PTS`/`_WAK` access log.

Results so far (WSL2's Hyper-V DSDT, 123 KB):

| fill | objects | methods | load errors | devices | `_STA` failures |
|---|---|---|---|---|---|
| 0x01, 0xFF | 8,978 | 2,457 | 0 | 2,189 | 0 |
| 0x00 | 60 | — | 0 | — | 0 |

- With a zero fill, Hyper-V gates its devices on configuration bytes that then read as 0,
  which is why only 60 objects load.
- `_S5` = 0/0, which agrees with the byte search.
- With fill 0x01 or 0xFF, 258 of the 2,457 methods fail when called with zero arguments.
  All of them stop at the 1 MiB buffer bound, because the fake memory gives a 0x01010101-
  or 0xFFFFFFFF-byte buffer size.

QEMU (dumped from Hydra's `/sys/firmware/acpi/tables`; QEMU has no SSDTs):

| machine | DSDT | objects | methods | load errors | devices (present at 0x00/0x01/0xFF) | `_STA` failures | `_S5`, `_S3` |
|---|---|---|---|---|---|---|---|
| qemu-pc | 8,706 B | 346 | 105 | 0 | 55 (52/55/54) | 0 | 0/0, 1/1 = byte search |
| qemu-q35 | 8,557 B | 259 | 75 | 0 | 38 (35/38/37) | 0 | 0/0, 1/1 = byte search |

- `_INI` runs (1, none failed); QEMU has no `_PTS`/`_WAK` and no PNP0C0C (its power
  button is the fixed one).
- Called with zero arguments, every method but the link devices' `_SRS` returns (pc 101 of
  105, q35 67 of 75). `_SRS` does `CreateDWordField (Arg0, 5, ...)`, and an integer 0 is
  an 8-byte buffer, so that is an index error, as in ACPICA.

The NUC's DSDT goes in `tables/nuc` at the next NUC session.

## 8. The NUC test

1. Dump the tables (`tests/host-w30-a/fetch-tables.sh nuc`) and run the crate: no load
   errors, `_S5`/`_S3` equal to the byte search, the counts.
2. Boot with no new words and read the `[aml]` lines:
   - `loaded N tables: ... load errors` (0 expected) and the refusals. Each refusal names
     its reason: a port the kernel owns, SLP_EN, not the firmware's memory, a device (the
     local APIC, an I/O APIC, the HPET, an IOMMU, the framebuffer), a PCI register,
     unaligned, width.
   - `\_S5 sleep types` and `\_S3 sleep types`: "the byte search agrees" expected. A line
     with "DIFFER" means the byte search's values were kept: note both.
   - `power button: fixed feature ...` or `... on GPE ...`. A line "the firmware is in
     legacy mode (SCI_EN clear ...)" means the button is not watched: note it (the
     firmware did not switch to ACPI mode).
3. Press the power button in the KDE session: `[aml] power button pressed: KEY_POWER sent`,
   and KEY_POWER (type 1, code 116, press and release) on the keyboard's `/dev/input/event0`
   (checked in QEMU). Plasma's logout dialog needs powerdevil, which is not in the pool
   (`tools/services/install-services.sh powerdevil`); without it nothing acts on the key.
   With powerdevil installed: the logout dialog. Press it to wake
   from S3: no dialog after the wake.
4. Boot with `aml.ini`: the `_REG`/`_INI` counts, no failures, and the same `_S5`/`_S3`.
5. Boot with `aml.pts` and sleep (S3) twice: `\_PTS(3): ok (n region accesses)` and
   `\_WAK(3): ok`, the picture back, USB, network and Wi-Fi as before. If good, `aml.pts`
   can become the default.

## 9. VM results (QEMU/KVM, 2026-12-31)

- Boot with the default words, q35: `loaded 1 tables: 259 objects, 75 methods, 0 load
  errors, 0 region accesses (0 refused)`; `\_S5` 0/0 and `\_S3` 1/1, both "the byte search
  agrees"; `power button: fixed feature (PM1 status 0x600)`. The std suite's boots (pc):
  346 objects, 105 methods, the same agreement.
- QMP `system_powerdown` in a logged-in KDE session: `power button pressed: KEY_POWER sent
  to the Linux session`; KEY_POWER press and release on `/dev/input/event0`. No logout
  dialog: powerdevil is not in the pool. (QEMU latches PWRBTN_STS only with PWRBTN_EN set:
  found here, hence the enable in section 5.)
- `tests/sleep/vm-sleep.sh shell`: 5/5 cycles with the default words, and 5/5 with
  `aml.pts` (an ISO with `\hydra\options.txt`): `_TTS`, `_PTS`, `_SST`, `_WAK` called at each
  cycle (QEMU has none of them: "none"), `_REG`/`_INI` run with no failure. With `aml.ini`
  one read is refused: QEMU's HPET `_STA` reads the HPET's registers (`refused: read mem
  0xfed00000/4 (the HPET)`), so that `_STA` fails and the HPET device counts as absent.
- Power button after a wake (review 3), q35 with S3 offered, shell boot: QMP
  `system_powerdown` → `power button pressed`; shell `suspend` → `RESUMED 1` after QMP
  `system_wakeup`; QMP `system_powerdown` again → `power button pressed`. The shell has no
  Linux session, so the line ends "(no Linux session takes input: not passed on)"; in a
  session the same detection sends KEY_POWER (above). The enable bit is set again at every
  poll, so a wake that clears PWRBTN_EN no longer silences the button.
