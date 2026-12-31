"""w29-n: hydra-trial status's judgement of the last trial (LAST_TRIAL_PY in
tools/remote/root/usr/local/sbin/hydra-trial), run on histories like the NUC's.

    python tools/remote/test/test_hydra_trial.py
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SCRIPT = os.path.join(ROOT, "tools", "remote", "root", "usr", "local", "sbin", "hydra-trial")
REMOTE_START = os.path.join(ROOT, "tools", "remote", "root", "usr", "local", "libexec", "hydra-remote-start")


def code():
    with open(SCRIPT, encoding="utf-8") as f:
        s = f.read()
    m = re.search(r"^LAST_TRIAL_PY='\n(.*?)\n'$", s, re.S | re.M)
    assert m, "LAST_TRIAL_PY not found"
    return m.group(1)


B1 = "11111111-aaaa-bbbb-cccc-000000000001"
B2 = "22222222-aaaa-bbbb-cccc-000000000002"
B3 = "33333333-aaaa-bbbb-cccc-000000000003"
B0 = "00000000-aaaa-bbbb-cccc-000000000000"  # the arming boot (w30-n: the arming lines carry it, as hydra-trial writes them since w29-n)


def judge(history, cur=B3, is_trial="0", next_now="", entry_now=""):
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".hist") as f:
        f.write(history)
        name = f.name
    try:
        r = subprocess.run([sys.executable, "-c", code(), name, cur, is_trial, next_now, entry_now], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        return r.stdout
    finally:
        os.unlink(name)


ARM1 = "2026-12-29 08:01:00 install 0123456789abcdef entry Boot0003 boot=" + B0 + " words: trial trialwait=600 watchdogtime=60\n"
ARM2 = "2026-12-29 09:30:00 install fedcba9876543210 entry Boot0003 boot=" + B0 + " words: trial trialwait=600 watchdogtime=60\n"


class LastTrial(unittest.TestCase):
    def test_nuc_2026_12_29_second_arming_not_started(self):
        # arming 1 + reboot: the trial ran and came up; arming 2 (nuc-push.sh -n), then a cold
        # start that ran Boot0002 with BootNext still set
        h = (ARM1
             + "2026-12-29 08:01:05 reboot into the trial (Boot0003)\n"
             + "2026-12-29 08:02:00 boot id=%s current=0003 next=none trial=1 image=\\EFI\\hydra\\trial.efi kernel=kernel_0.28.1_(stamp_757F6CE5)\n" % B1
             + "2026-12-29 08:02:20 trial up (sshd) \\EFI\\hydra\\trial.efi boot=%s\n" % B1
             + ARM2
             + "2026-12-29 09:35:00 boot id=%s current=0002 next=0003 trial=0 image=\\EFI\\hydra\\hydra.efi kernel=a_kernel_older_than_wave_28\n" % B2)
        out = judge(h, cur=B2, next_now="0003", entry_now="0003")
        self.assertIn("NOT STARTED", out)
        self.assertIn("BootCurrent 0002", out)
        self.assertIn("the firmware did not use it", out)
        self.assertIn("still armed", out)
        self.assertNotIn("REACHED", out)

    def test_trial_reached(self):
        h = (ARM1
             + "2026-12-29 08:02:00 boot id=%s current=0003 next=none trial=1 image=\\EFI\\hydra\\trial.efi kernel=x\n" % B1
             + "2026-12-29 08:02:20 trial up (sshd) \\EFI\\hydra\\trial.efi boot=%s\n" % B1)
        out = judge(h, cur=B1, is_trial="1")
        self.assertIn("REACHED", out)
        self.assertIn("boot 11111111", out)

    def test_trial_not_up(self):
        h = (ARM1
             + "2026-12-29 08:02:00 boot id=%s current=0003 next=none trial=1 image=\\EFI\\hydra\\trial.efi kernel=x\n" % B1
             + "2026-12-29 08:20:00 boot id=%s current=0002 next=none trial=0 image=\\EFI\\hydra\\hydra.efi kernel=x\n" % B2)
        out = judge(h, cur=B2)
        self.assertIn("did NOT come up", out)

    def test_this_trial_boot_not_up_yet(self):
        h = ARM1 + "2026-12-29 08:02:00 boot id=%s current=0003 next=none trial=1 image=\\EFI\\hydra\\trial.efi kernel=x\n" % B1
        out = judge(h, cur=B1, is_trial="1")
        self.assertIn("this boot (not up yet)", out)

    def test_up_of_another_boot_does_not_count(self):
        # a trial up line of an earlier boot (another boot ID) after the arming is not this trial's
        h = (ARM1
             + "2026-12-29 08:01:30 trial up (sshd) \\EFI\\hydra\\trial.efi boot=%s\n" % B3
             + "2026-12-29 08:02:00 boot id=%s current=0003 next=none trial=1 image=\\EFI\\hydra\\trial.efi kernel=x\n" % B1)
        out = judge(h, cur=B2)
        self.assertIn("did NOT come up", out)

    def test_armed_not_started_yet(self):
        out = judge(ARM1, next_now="0003", entry_now="0003")
        self.assertIn("not started yet", out)

    def test_old_history_without_boot_records(self):
        h = ARM1 + "2026-12-29 08:01:05 reboot into the trial (Boot0003)\n2026-12-29 08:02:20 trial up (sshd) \\EFI\\hydra\\trial.efi\n"
        self.assertIn("REACHED", judge(h))
        # the old rule's false REACHED: an arming after the up line no longer reuses it
        self.assertNotIn("REACHED", judge(h + ARM2))

    def test_trial_crashed_before_its_record(self):
        # review 1: the trial stopped before hydra-remote-start (no boot record of its own);
        # the next record is the fallback boot with BootNext gone: not "firmware ignored"
        h = (ARM1
             + "2026-12-29 08:01:05 reboot into the trial (Boot0003)\n"
             + "2026-12-29 08:05:00 boot id=%s current=0002 next=none trial=0 image=\\EFI\\hydra\\hydra.efi start=1798531400 lastreset=watchdog kernel=x\n" % B2)
        out = judge(h, cur=B2)
        self.assertIn("did NOT come up (it left no record)", out)
        self.assertIn("watchdog caused the restart", out)
        self.assertNotIn("NOT STARTED", out)
        self.assertNotIn("firmware did not use it", out)
        out = judge(h.replace("lastreset=watchdog", "lastreset=other"), cur=B2)
        self.assertIn("did NOT come up (it left no record)", out)
        self.assertIn("not the watchdog", out)

    def test_second_reboot_rearms(self):
        # review 1: install, reboot, trial up, then hydra-trial reboot again and the second
        # trial boot crashes: not REACHED from the first
        h = (ARM1
             + "2026-12-29 08:01:05 reboot into the trial (Boot0003)\n"
             + "2026-12-29 08:02:00 boot id=%s current=0003 next=none trial=1 image=\\EFI\\hydra\\trial.efi kernel=x\n" % B1
             + "2026-12-29 08:02:20 trial up (sshd) \\EFI\\hydra\\trial.efi boot=%s\n" % B1
             + "2026-12-29 08:10:00 reboot into the trial (Boot0003)\n"
             + "2026-12-29 08:15:00 boot id=%s current=0002 next=none trial=0 image=\\EFI\\hydra\\hydra.efi lastreset=watchdog kernel=x\n" % B2)
        out = judge(h, cur=B2)
        self.assertNotIn("REACHED", out)
        self.assertIn("did NOT come up", out)
        self.assertIn("0123456789abcdef", out)  # the sha of the last install
        self.assertIn("hydra-trial reboot", out)

    def test_cancel_disarms(self):
        h = ARM1 + "2026-12-29 08:01:30 cancel\n"
        out = judge(h)
        self.assertIn("CANCELLED", out)

    def test_cancel_after_a_recorded_boot_keeps_the_verdict(self):
        # review 2: the trial ran and failed, then the user cancelled: the verdict stays
        h = (ARM1
             + "2026-12-29 08:01:05 reboot into the trial (Boot0003)\n"
             + "2026-12-29 08:05:00 boot id=%s current=0002 next=none trial=0 image=\\EFI\\hydra\\hydra.efi lastreset=watchdog kernel=x\n" % B2
             + "2026-12-29 08:06:00 cancel\n")
        out = judge(h, cur=B2)
        self.assertNotIn("CANCELLED", out)
        self.assertIn("did NOT come up", out)

    def test_the_arming_boots_own_late_record_is_skipped(self):
        # review 2: the arming lines carry their boot ID; that boot's record, written late
        # (after the install line), is not the trial's result, whatever its start= says
        arm = ARM1.replace(B0, B1)
        h = (arm
             + "2026-12-29 08:01:30 boot id=%s current=0002 next=0003 trial=0 image=\\EFI\\hydra\\hydra.efi start=1798527660 lastreset=other kernel=x\n" % B1)
        out = judge(h, cur=B1, next_now="0003", entry_now="0003")
        self.assertNotIn("NOT STARTED", out)
        self.assertIn("not started yet", out)
        # the next boot with BootNext still set: the firmware ignored it, even when its start=
        # (the wall clock before NTP, the battery clock behind) is before the arming
        h2 = h + "2026-12-29 08:10:00 boot id=%s current=0002 next=0003 trial=0 image=\\EFI\\hydra\\hydra.efi start=1798520000 lastreset=other kernel=x\n" % B2
        out = judge(h2, cur=B2, next_now="0003", entry_now="0003")
        self.assertIn("NOT STARTED", out)
        self.assertIn("firmware did not use it", out)
        # the same through a "reboot into the trial" line of the arming boot
        h3 = (ARM1 + "2026-12-29 08:01:05 reboot into the trial (Boot0003) boot=%s\n" % B1
              + "2026-12-29 08:01:06 boot id=%s current=0002 next=0003 trial=0 image=x lastreset=other kernel=x\n" % B1
              + "2026-12-29 08:03:00 boot id=%s current=0003 next=none trial=1 image=x kernel=x\n" % B2
              + "2026-12-29 08:03:20 trial up (sshd) x boot=%s\n" % B2)
        self.assertIn("REACHED", judge(h3, cur=B2))

    def test_trial_up_locally_without_network_proof(self):
        # review 3: sshd (or the desktop) ran but the network was never proven: not up, and
        # the status says why
        h = (ARM1
             + "2026-12-29 08:01:05 reboot into the trial (Boot0003)\n"
             + "2026-12-29 08:02:00 boot id=%s current=0003 next=none trial=1 image=x kernel=x\n" % B1
             + "2026-12-29 08:02:20 trial up locally (desktop), network not proven yet boot=%s\n" % B1
             + "2026-12-29 08:13:00 boot id=%s current=0002 next=none trial=0 image=x lastreset=watchdog kernel=x\n" % B2)
        out = judge(h, cur=B2)
        self.assertNotIn("REACHED", out)
        self.assertIn("up locally (desktop) but its network was never proven", out)

    def test_nuc_2026_12_29_old_records_before_install(self):
        # w30-n: the NUC right after w29n-nuc-install.sh: an old-format arming and trial up
        # line (no boot=, hydra-trial before wave 29), then the first per-boot record of the
        # new hydra-trial, a normal boot: the trial came up, the old records say so
        h = ("2026-12-29 10:05:00 install 0123456789abcdef entry Boot0003 words: trial trialwait=600\n"
             + "2026-12-29 10:05:10 reboot into the trial (Boot0003)\n"
             + "2026-12-29 10:14:15 trial up (sshd) \\EFI\\hydra\\trial.efi\n"
             + "2026-12-29 12:40:00 boot id=34d0e3c6-aaaa-bbbb-cccc-000000000001 current=0002 next=none trial=0 image=\\EFI\\hydra\\hydra.efi start=1798540000 lastreset=other kernel=kernel_0.28.1_(stamp_1)\n")
        out = judge(h, cur="34d0e3c6-aaaa-bbbb-cccc-000000000001")
        self.assertIn("REACHED", out)
        self.assertIn("old-format record", out)
        self.assertIn("10:14:15 trial up (sshd)", out)
        self.assertNotIn("did NOT come up", out)
        # the same without the up line: the history cannot tell; it says so plainly
        h2 = h.replace("2026-12-29 10:14:15 trial up (sshd) \\EFI\\hydra\\trial.efi\n", "")
        out = judge(h2, cur="34d0e3c6-aaaa-bbbb-cccc-000000000001")
        self.assertIn("UNKNOWN", out)
        self.assertIn("before per-boot records", out)
        self.assertIn("boot 34d0e3c6", out)
        self.assertNotIn("did NOT come up", out)
        self.assertNotIn("REACHED", out)
        # an old arming whose first recorded boot is a trial boot is judged from that record
        h3 = h2 + "2026-12-29 12:50:00 trial up (sshd) x boot=34d0e3c6-aaaa-bbbb-cccc-000000000001\n"
        h3 = h3.replace("trial=0 image", "trial=1 image").replace("current=0002", "current=0003")
        self.assertIn("REACHED", judge(h3, cur="x"))
        # a new arming (boot= on its lines) after old records is judged as before
        h4 = h + ARM2 + "2026-12-29 13:00:00 boot id=%s current=0002 next=none trial=0 image=x lastreset=other kernel=x\n" % B2
        out = judge(h4, cur=B2)
        self.assertIn("did NOT come up", out)
        self.assertNotIn("old-format", out)

    def test_no_arming(self):
        self.assertEqual(judge("2026-12-29 08:00:00 cancel\n"), "")


SH = shutil.which("sh") or shutil.which("bash")


@unittest.skipIf(SH is None, "no POSIX shell")
class NetProof(unittest.TestCase):
    """review 3: hydra-remote-start's net_proof, the network part of a trial's sign of life."""

    def run_proof(self, tcp="", route="", ping="false", conf=None):
        d = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(d, "net"))
            head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            with open(os.path.join(d, "net", "tcp"), "w", newline="\n") as f:
                f.write(head + tcp)
            with open(os.path.join(d, "net", "tcp6"), "w", newline="\n") as f:
                f.write(head)
            with open(os.path.join(d, "net", "route"), "w", newline="\n") as f:
                f.write("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" + route)
            confp = os.path.join(d, "conf")
            if conf is not None:
                with open(confp, "w", newline="\n") as f:
                    f.write(conf + "\n")
            env = dict(os.environ, HYDRA_REMOTE_START_LIB="1", HYDRA_PROC=d.replace("\\", "/"),
                       HYDRA_NETPROOF_CONF=confp.replace("\\", "/"), HYDRA_PING=ping,
                       HYDRA_REMOTE_LOG=os.path.join(d, "log").replace("\\", "/"))
            script = REMOTE_START.replace("\\", "/")
            r = subprocess.run([SH, "-c", ". \"$0\"; net_proof", script], capture_output=True, text=True, env=env)
            return r.returncode, r.stdout.strip()
        finally:
            shutil.rmtree(d, ignore_errors=True)

    LISTEN = "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n"
    INBOUND = "   1: 0F02000A:0016 0202000A:D431 01 00000000:00000000 00:00000000 00000000     0        0 2\n"
    OUTBOUND = "   2: 0F02000A:9C40 0202000A:0050 01 00000000:00000000 00:00000000 00000000     0        0 3\n"
    ROUTE = "eth0\t00000000\t0202000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\neth0\t0002000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"

    def test_listening_only_is_no_proof(self):
        rc, out = self.run_proof(tcp=self.LISTEN, route=self.ROUTE)
        self.assertNotEqual(rc, 0)

    def test_inbound_ssh_connection(self):
        rc, out = self.run_proof(tcp=self.LISTEN + self.INBOUND)
        self.assertEqual(rc, 0)
        self.assertEqual(out, "an inbound ssh connection")

    def test_outbound_connection_is_not_inbound_ssh(self):
        rc, _ = self.run_proof(tcp=self.LISTEN + self.OUTBOUND, route=self.ROUTE)
        self.assertNotEqual(rc, 0)

    def test_gateway_answers(self):
        rc, out = self.run_proof(tcp=self.LISTEN, route=self.ROUTE, ping="true")
        self.assertEqual(rc, 0)
        self.assertEqual(out, "the default gateway 10.0.2.2 answered")

    def test_no_default_route(self):
        rc, _ = self.run_proof(route="eth0\t0002000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n", ping="true")
        self.assertNotEqual(rc, 0)

    def test_turned_off(self):
        rc, out = self.run_proof(conf="off")
        self.assertEqual(rc, 0)
        self.assertEqual(out, "network proof off")


if __name__ == "__main__":
    unittest.main()
