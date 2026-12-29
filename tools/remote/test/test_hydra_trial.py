"""w29-n: hydra-trial status's judgement of the last trial (LAST_TRIAL_PY in
tools/remote/root/usr/local/sbin/hydra-trial), run on histories like the NUC's.

    python tools/remote/test/test_hydra_trial.py
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SCRIPT = os.path.join(ROOT, "tools", "remote", "root", "usr", "local", "sbin", "hydra-trial")


def code():
    with open(SCRIPT, encoding="utf-8") as f:
        s = f.read()
    m = re.search(r"^LAST_TRIAL_PY='\n(.*?)\n'$", s, re.S | re.M)
    assert m, "LAST_TRIAL_PY not found"
    return m.group(1)


B1 = "11111111-aaaa-bbbb-cccc-000000000001"
B2 = "22222222-aaaa-bbbb-cccc-000000000002"
B3 = "33333333-aaaa-bbbb-cccc-000000000003"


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


ARM1 = "2026-12-29 08:01:00 install 0123456789abcdef entry Boot0003 words: trial trialwait=600 watchdogtime=60\n"
ARM2 = "2026-12-29 09:30:00 install fedcba9876543210 entry Boot0003 words: trial trialwait=600 watchdogtime=60\n"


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

    def test_no_arming(self):
        self.assertEqual(judge("2026-12-29 08:00:00 cancel\n"), "")


if __name__ == "__main__":
    unittest.main()
