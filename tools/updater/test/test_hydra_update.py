#!/usr/bin/env python3
"""Host tests of the updater's logic (w28-u): the kernel stamp (tools/updater/kstamp.py and
hydra-update's own reader, against the kernel's rules in src/fs/bootlist.rs), what a boot
does about a staged kernel (promote, wait, record a fallback), the boot-file directories'
clean-up, the space needed, the package-version history and the rollback plan, the
configuration file and the notifier's messages.

    python tools/updater/test/test_hydra_update.py      (Windows or Linux; no root, no disk)
"""
import importlib.machinery
import importlib.util
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
UPD = os.path.dirname(HERE)


def load(name, path):
    spec = importlib.util.spec_from_loader(name, importlib.machinery.SourceFileLoader(name, path))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


hu = load("hydra_update", os.path.join(UPD, "root", "usr", "sbin", "hydra-update"))
ks = load("kstamp", os.path.join(UPD, "kstamp.py"))

def put(path, data):
    with open(path, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)


KERNEL = b"MZ" + b"\0" * 1000 + ks.HEAD + b"\0" * 64 + b"tail" * 100


class Stamp(unittest.TestCase):
    def test_stamp_and_read_back(self):
        out, kid = ks.stamp(KERNEL, "0.28.1")
        self.assertEqual(len(out), len(KERNEL))
        self.assertRegex(kid, r"^[0-9A-F]{8}$")
        self.assertEqual(ks.read(out), (kid, "0.28.1"))
        self.assertEqual(hu.read_stamp(out), (kid, "0.28.1"))
        # only the 64 payload bytes changed
        o = KERNEL.index(ks.HEAD) + len(ks.HEAD)
        self.assertEqual(out[:o], KERNEL[:o])
        self.assertEqual(out[o + 64:], KERNEL[o + 64:])

    def test_id_depends_on_the_boot_files(self):
        # review 1 B9: same kernel and version, other boot files: another ID
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            put(os.path.join(t, "a.elf"), b"1")
            put(os.path.join(t, "FILES.TXT"), b"a.elf\n")
            d1 = ks.bin_digest(t)
            self.assertEqual(d1, ks.bin_digest(t))
            put(os.path.join(t, "a.elf"), b"2")
            d2 = ks.bin_digest(t)
        self.assertNotEqual(d1, d2)
        a = ks.stamp(KERNEL, "0.28.1", d1)[1]
        b = ks.stamp(KERNEL, "0.28.1", d2)[1]
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, ks.stamp(KERNEL, "0.28.1")[1])
        out, kid = ks.stamp(KERNEL, "0.28.1", d1)
        self.assertEqual(hu.read_stamp(out), (kid, "0.28.1"))

    def test_id_depends_on_kernel_and_version(self):
        a = ks.stamp(KERNEL, "0.28.1")[1]
        b = ks.stamp(KERNEL, "0.28.2")[1]
        c = ks.stamp(KERNEL.replace(b"tail", b"tall", 1), "0.28.1")[1]
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertEqual(a, ks.stamp(KERNEL, "0.28.1")[1])

    def test_unstamped_and_refusals(self):
        self.assertIsNone(hu.read_stamp(KERNEL))
        self.assertIsNone(hu.read_stamp(b"MZ no stamp here"))
        self.assertIsNone(hu.read_stamp(KERNEL + KERNEL))  # two blocks: not trusted
        out, _ = ks.stamp(KERNEL, "1.0")
        with self.assertRaises(ValueError):
            ks.stamp(out, "1.1")  # stamped already
        for bad in ("", "a b", "1/2", "x" * 49):
            with self.assertRaises(ValueError):
                ks.stamp(KERNEL, bad)
        with self.assertRaises(ValueError):
            ks.stamp(b"no block", "1.0")

    def test_payload_rules_match_the_kernel(self):
        p = lambda s: s.ljust(64, b"\0")
        self.assertEqual(hu.parse_stamp(p(b"0A1B2C3D 1:2.0~rc1+g12-3")), ("0A1B2C3D", "1:2.0~rc1+g12-3"))
        for bad in (b"0a1b2c3d 1", b"0A1B2C3 1", b"0A1B2C3D", b"0A1B2C3D ", b"0A1B2C3D 1 2", b"0A1B2C3D 1\\2"):
            self.assertIsNone(hu.parse_stamp(p(bad)), bad)
        q = bytearray(p(b"0A1B2C3D 1.0"))
        q[50] = 0x41
        self.assertIsNone(hu.parse_stamp(bytes(q)))
        self.assertIsNone(hu.parse_stamp(b"1" * 64))


P = {"id": "11111111", "version": "0.28.2", "staged": "t"}


class BootAction(unittest.TestCase):
    def act(self, facts, pending=P):
        return hu.boot_action({"pending": dict(pending) if pending else None}, facts)[0]

    def test_nothing_staged(self):
        self.assertEqual(self.act({"trial_boot": True, "running_id": "11111111"}, None), "none")

    def test_trial_boot_of_the_staged_kernel_waits_then_promotes(self):
        self.assertEqual(self.act({"trial_boot": True, "running_id": "11111111", "trial_entry": "0003"}), "wait-promote")

    def test_trial_of_another_kernel_is_left_alone(self):
        self.assertEqual(self.act({"trial_boot": True, "running_id": "22222222"}), "none")
        self.assertEqual(self.act({"trial_boot": True, "running_id": None}), "none")

    def test_restart_not_done_yet(self):
        self.assertEqual(self.act({"trial_boot": False, "running_id": "00000000", "trial_entry": "0003", "boot_next": "0003"}), "waiting")
        self.assertEqual(self.act({"trial_boot": False, "running_id": None, "trial_entry": "0003", "boot_next": "0003"}), "waiting")

    def test_fallback_is_recorded_as_failed(self):
        f = {"trial_boot": False, "running_id": "00000000", "trial_entry": "0003", "boot_next": None}
        self.assertEqual(self.act(f), "failed")
        # an unstamped old kernel (the NUC's first update) the same
        self.assertEqual(self.act(dict(f, running_id=None)), "failed")
        a, text = hu.boot_action({"pending": dict(P)}, f)
        self.assertIn("did not get as far as the Linux layer", text)
        a, text = hu.boot_action({"pending": dict(P, tried="t2")}, f)
        self.assertIn("did not reach sshd", text)
        a, text = hu.boot_action({"pending": dict(P, tried="t2", up_at="t3")}, f)
        self.assertIn("came up but did not stay well", text)
        a, text = hu.boot_action({"pending": dict(P, tried="t2", promote_error="no space")}, f)
        self.assertIn("promotion failed (no space)", text)
        # BootNext pointing elsewhere (another entry chosen once) counts as not tried = failed
        self.assertEqual(self.act(dict(f, boot_next="0001")), "failed")

    def test_cancelled_by_hand(self):
        self.assertEqual(self.act({"trial_boot": False, "running_id": "00000000", "trial_entry": None, "boot_next": None}), "canceled")

    def test_promoted_by_hand(self):
        self.assertEqual(self.act({"trial_boot": False, "running_id": "11111111", "default_id": "11111111", "trial_entry": None}), "adopted")

    def test_stale_trial_stamp_is_no_adoption(self):
        # review 1 B3: the trial panicked at once; the old kernel's boot sees the trial's
        # kernel-stamp, but hydra.efi is still the old kernel: a failure, not an adoption
        f = {"trial_boot": False, "running_id": "11111111", "default_id": None, "trial_entry": "0003", "boot_next": None}
        self.assertEqual(self.act(f), "failed")
        self.assertEqual(self.act(dict(f, default_id="00000000")), "failed")
        self.assertEqual(self.act(dict(f, boot_next="0003")), "waiting")


class RunningStamp(unittest.TestCase):
    """review 1 B3: a kernel-stamp more than 2 s older than this boot's boot-image is an
    earlier boot's (a trial that panicked at once, then the old kernel within 30 s)."""

    def setUp(self):
        import tempfile
        self.t = tempfile.TemporaryDirectory()
        self.old = hu.RUN
        hu.RUN = self.t.name
        put(os.path.join(self.t.name, "kernel-stamp"), "id=11111111\nversion=0.28.2\nbootbin=x\n")
        put(os.path.join(self.t.name, "boot-image"), "x\n")

    def tearDown(self):
        hu.RUN = self.old
        self.t.cleanup()

    def at(self, stamp, image):
        os.utime(os.path.join(self.t.name, "kernel-stamp"), (stamp, stamp))
        os.utime(os.path.join(self.t.name, "boot-image"), (image, image))
        return hu.running_stamp()

    def test_threshold(self):
        self.assertEqual(self.at(1000, 1000), ("11111111", "0.28.2"))
        self.assertEqual(self.at(1000, 1001), ("11111111", "0.28.2"))
        self.assertIsNone(self.at(1000, 1005))
        self.assertIsNone(self.at(1000, 1025))  # the 30 s of before would have taken it


class Pending(unittest.TestCase):
    def test_same_pending(self):
        a = {"id": "11111111", "sha256": "aa", "version": "1"}
        self.assertTrue(hu.same_pending(a, dict(a, tried="t")))
        self.assertFalse(hu.same_pending(a, dict(a, id="22222222")))
        self.assertFalse(hu.same_pending(a, dict(a, sha256="bb")))
        self.assertFalse(hu.same_pending(a, None))
        self.assertTrue(hu.same_pending(None, None))


class Pins(unittest.TestCase):
    def test_rollback_pins(self):
        t = hu.rollback_pins("", [("hydra-kernel", "0.28.3"), ("hydra-tools", "0.28.3")])
        self.assertTrue(t.startswith("# hydra-update rollback"))
        self.assertIn("Package: hydra-kernel\nPin: version 0.28.3\nPin-Priority: -1", t)
        self.assertEqual(t.count("Pin-Priority: -1"), 2)
        t2 = hu.rollback_pins(t, [("hydra-kernel", "0.28.3"), ("hydra-kernel", "0.28.4")])
        self.assertEqual(t2.count("Pin-Priority: -1"), 3)
        self.assertEqual(t2.count("# hydra-update rollback"), 1)
        self.assertEqual(hu.rollback_pins(t2, [("hydra-kernel", "0.28.4")]), t2)

    def test_second_rollback_unpins(self):
        # review 2 Q1: going back to 0.28.3 (a second rollback) takes its pins out and pins
        # the versions left instead
        t = hu.rollback_pins("", [("hydra-kernel", "0.28.3"), ("hydra-tools", "0.28.3")])
        t2 = hu.rollback_pins(t, [("hydra-kernel", "0.28.2")], [("hydra-kernel", "0.28.3")])
        self.assertNotIn("Package: hydra-kernel\nPin: version 0.28.3", t2)
        self.assertIn("Package: hydra-tools\nPin: version 0.28.3", t2)
        self.assertIn("Package: hydra-kernel\nPin: version 0.28.2", t2)
        self.assertNotIn("0.28.3", hu.rollback_pins(t2, [], [("hydra-tools", "0.28.3")]))


class Gc(unittest.TestCase):
    def test_keeps_the_kernels_dirs_only(self):
        self.assertEqual(hu.gc_plan(["0A1B2C3D", "11111111", "22222222"], ["0a1b2c3d", "22222222", None]), ["11111111"])
        self.assertEqual(hu.gc_plan([], ["0A1B2C3D"]), [])
        self.assertEqual(hu.gc_plan(["0A1B2C3D"], []), ["0A1B2C3D"])


class Space(unittest.TestCase):
    def test_clusters_and_room(self):
        # the kernel three times: trial.efi, previous.efi and a .NEW at the promotion (B5)
        self.assertEqual(hu.space_needed([1], 1, True), 3 * 32768 + (2 << 20))
        self.assertEqual(hu.space_needed([1, 32768, 32769], 1, False), 3 * 32768 + (2 << 20) + 32768 * 4 + 32768)
        self.assertGreater(hu.space_needed([1 << 20] * 260, 14 << 20, False), (260 + 42) << 20)


class History(unittest.TestCase):
    def test_record_only_changes(self):
        st = {}
        self.assertFalse(hu.record_versions(st, {}, "t0"))
        self.assertTrue(hu.record_versions(st, {"hydra-tools": "1"}, "t1"))
        self.assertFalse(hu.record_versions(st, {"hydra-tools": "1"}, "t2"))
        self.assertTrue(hu.record_versions(st, {"hydra-tools": "2"}, "t3"))
        self.assertEqual([h["when"] for h in st["pkg_history"]], ["t1", "t3"])
        for i in range(40):
            hu.record_versions(st, {"hydra-tools": str(10 + i)}, "x")
        self.assertEqual(len(st["pkg_history"]), hu.KEEP_HISTORY)

    def test_rollback_plan(self):
        st = {}
        self.assertIsNone(hu.rollback_plan(st, {}))
        hu.record_versions(st, {"hydra-tools": "1", "hydra-kernel": "1"}, "t1")
        self.assertIsNone(hu.rollback_plan(st, {"hydra-tools": "1", "hydra-kernel": "1"}))
        hu.record_versions(st, {"hydra-tools": "2", "hydra-kernel": "2", "hydra-desktop-config": "2"}, "t2")
        cur = {"hydra-tools": "2", "hydra-kernel": "2", "hydra-desktop-config": "2"}
        self.assertEqual(hu.rollback_plan(st, cur), ([("hydra-kernel", "1"), ("hydra-tools", "1")], ["hydra-desktop-config"]))
        # after the rollback the history's last entry is the old set: a second rollback goes forward again
        hu.record_versions(st, {"hydra-tools": "1", "hydra-kernel": "1"}, "t3")
        self.assertEqual(hu.rollback_plan(st, {"hydra-tools": "1", "hydra-kernel": "1"}),
                         ([("hydra-desktop-config", "2"), ("hydra-kernel", "2"), ("hydra-tools", "2")], []))


class Conf(unittest.TestCase):
    def test_defaults_and_values(self):
        c = hu.parse_conf("")
        self.assertEqual((c["AUTO"], c["CHECK"], c["TRIAL_WAIT"]), ("off", "on", "600"))
        c = hu.parse_conf("# x\nAUTO=on\n CHECK = off \nTRIAL_WAIT=\"900\"\nbad line\n")
        self.assertEqual((c["AUTO"], c["CHECK"], c["TRIAL_WAIT"]), ("on", "off", "900"))


class Settle(unittest.TestCase):
    def test_bounds(self):
        os.environ.pop("HYDRA_UPDATE_TEST_SETTLE", None)
        self.assertEqual(hu.settle_seconds(hu.parse_conf("")), 120)
        self.assertEqual(hu.settle_seconds(hu.parse_conf("PROMOTE_SETTLE=5")), 30)
        self.assertEqual(hu.settle_seconds(hu.parse_conf("PROMOTE_SETTLE=99999")), 3600)
        self.assertEqual(hu.settle_seconds(hu.parse_conf("PROMOTE_SETTLE=x")), 120)


class Notices(unittest.TestCase):
    def test_messages_once(self):
        st = {"pending": dict(P), "events": [{"when": "t1", "what": "promoted 0.28.1"},
                                             {"when": "t2", "what": "failed kernel 0.28.3 did not come up: x"}]}
        av = {"count": 3, "packages": [{"name": "hydra-tools"}, {"name": "a"}, {"name": "b"}], "hydra": [{"name": "hydra-tools"}]}
        m = hu.notices(st, av, {})
        titles = [t for _, t, _ in m]
        self.assertEqual(titles, ["Restart to finish the Hydra update", "Hydra updated", "Hydra kernel update did not start", "Updates available"])
        self.assertIn("0.28.1 is now the default", m[1][2])
        self.assertIn("3 updates available (1 of them Hydra's own)", m[3][2])
        seen = {k: 1 for k, _, _ in m}
        self.assertEqual(hu.notices(st, av, seen), [])
        # a new set of updates is a new message
        av2 = dict(av, packages=av["packages"] + [{"name": "c"}], count=4)
        self.assertEqual([t for _, t, _ in hu.notices(st, av2, seen)], ["Updates available"])
        self.assertEqual(hu.notices({}, {"count": 0}, {}), [])

    def test_stage_and_refresh_failures_are_shown(self):
        # review 1 P5
        st = {"events": [{"when": "t1", "what": "stage-failed kernel 0.28.4 was not staged: no room"},
                         {"when": "t2", "what": "refresh-failed 30-docker.sh failed (/var/log/hydra-update.log)."}]}
        titles = [t for _, t, _ in hu.notices(st, None, {})]
        self.assertEqual(titles, ["Hydra kernel update could not be prepared", "Hydra update: a feature's files were not refreshed"])
        st = {"events": [{"when": "t1", "what": "canceled 0.28.2 (replaced by 0.28.3; no room for both)"},
                         {"when": "t2", "what": "canceled 0.28.2 the trial entry of kernel 0.28.2 is gone (cancelled)"}]}
        self.assertEqual([t for _, t, _ in hu.notices(st, None, {})], ["Hydra kernel update replaced"])


class LogClock(unittest.TestCase):
    def test_one_clock_local_with_offset(self):
        # w29-n: every log line in local time with its UTC offset (syslog-like)
        import re
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            old = hu.LOG
            hu.LOG = os.path.join(t, "x.log")
            try:
                hu.log("one", echo=False)
                hu.log("two", echo=False)
                lines = open(hu.LOG).read().splitlines()
            finally:
                hu.LOG = old
        self.assertEqual(len(lines), 2)
        for l in lines:
            self.assertRegex(l, r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d[+-]\d{4} ")


if __name__ == "__main__":
    unittest.main(verbosity=1)
