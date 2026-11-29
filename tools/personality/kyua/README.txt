Wave 12 12-C (Group CT): FreeBSD kyua numbers, kill tests and fsx in an overlay VM.
These scripts expect to live in a tree's scratch/ directory (next to quick.sh, which
they call): copy them there first:  cp tools/personality/kyua/* scratch/
  kyua_area.sh NAME AREA...   kyua per area (AREA: dir under /usr/tests, or bin-rest);
                              results in scratch/kyua/NAME/ (ISO=..., KYUA_TO, VM_TO, PORT)
  kt_run.sh NAME svc|fetch    kill tests with FreeBSD programs (MB_A/MB_B for fetch sizes)
  fsx_run.sh NAME SECONDS     FreeBSD fsx in /tmp of the FreeBSD root (ZFS)
They use /opt/g11dl/freebsd-15.1/tests.txz and /opt/u2604/tmp/os83/bin/{kqloop,fsx}
(built from tests/freebsd/kqloop.c and FreeBSD src tools/regression/fsx/fsx.c with
clang-15 --target=x86_64-unknown-freebsd15.1 in /opt/g11root). Group-specific paths
(/opt/u2604/tmp/os83, overlays os83-*) are in quick.sh and these scripts: change them
for another tree. Results of 12-C: docs/personality-design.md 4.10.

Wave 13 FC: kt_fc_run.sh NAME GAP  tty_server killed twice GAP s apart, then lx_proc twice,
  while a FreeBSD sh loop in FreeBSD script(1), a Linux bash loop in Linux script(1) and FreeBSD
  top run (kt_fc_load.sh, kt_fc_check.sh). Port 8887. Results: docs/personality-design.md 4.11.
  tests/freebsd/fcprobe.c: FC's FreeBSD checks (build with clang-15 --target=x86_64-unknown-freebsd15.1
  -lutil in /opt/g11root, as kqloop).
