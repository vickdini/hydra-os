"""w21-u: host tests of hydra-media-open's decisions (no D-Bus: the signals are fed with fake
udisks2 property dicts). Run: python tools/automount/test_hydra_media_open.py
"""
import importlib.machinery
import importlib.util
import os
import unittest
import sys

sys.dont_write_bytecode = True  # no __pycache__ next to the helper

HERE = os.path.dirname(os.path.abspath(__file__))
_loader = importlib.machinery.SourceFileLoader("hydra_media_open", os.path.join(HERE, "hydra-media-open"))
_spec = importlib.util.spec_from_loader("hydra_media_open", _loader)
hmo = importlib.util.module_from_spec(_spec)
_loader.exec_module(hmo)

B = hmo.BLOCKS
STICK = "/org/freedesktop/UDisks2/drives/QEMU_STICK"
DISK = "/org/freedesktop/UDisks2/drives/ATA_DISK"


def mp(path):
    return [list(path.encode()) + [0]]


def block(drive, system=False, backing="/", ignore=False):
    return {hmo.BLOCK: {"Drive": drive, "HintSystem": system, "HintIgnore": ignore, "CryptoBackingDevice": backing}}


class World:
    """A Watcher with a clock, switches and an opener the test controls."""

    def __init__(self, objects=None, user="hydra", switches=True):
        self.t = 1000.0
        self.opened = []
        self.on = switches
        base = {
            DISK: {hmo.DRIVE: {"Removable": False, "ConnectionBus": ""}},
            B + "sda": block(DISK, system=True),
            B + "sda1": block(DISK, system=True),
        }
        base.update(objects or {})
        self.w = hmo.Watcher(None, objects=base, user=user, now=lambda: self.t,
                             switches=lambda: self.on, open_=self.opened.append)

    def plug_stick(self, parts=("sdc1",), drive=STICK, removable=True):
        self.w.added(drive, {hmo.DRIVE: {"Removable": removable, "ConnectionBus": "usb"}})
        self.w.added(B + "sdc", block(drive))
        for p in parts:
            self.w.added(B + p, block(drive))

    def mount(self, path, where):
        self.w.props.setdefault(path, {})
        self.w.changed(hmo.FS, {"MountPoints": mp(where)}, [], path=path)


class Decisions(unittest.TestCase):
    def test_plain_stick_opens_once(self):
        w = World()
        w.plug_stick()
        w.t += 5
        w.mount(B + "sdc1", "/run/media/hydra/STICK")
        self.assertEqual(w.opened, ["/run/media/hydra/STICK"])
        w.mount(B + "sdc1", "/run/media/hydra/STICK")  # the same mount reported again
        self.assertEqual(len(w.opened), 1)

    def test_multi_partition_stick_opens_one_window(self):
        w = World()
        w.plug_stick(parts=("sdc1", "sdc2"))
        w.mount(B + "sdc1", "/run/media/hydra/A")
        w.mount(B + "sdc2", "/run/media/hydra/B")
        self.assertEqual(w.opened, ["/run/media/hydra/A"])

    def test_replug_opens_again(self):
        w = World()
        w.plug_stick()
        w.mount(B + "sdc1", "/run/media/hydra/S")
        for p in (B + "sdc1", B + "sdc"):
            w.w.removed(p, [hmo.BLOCK, hmo.FS])
        w.w.removed(STICK, [hmo.DRIVE])
        w.plug_stick()
        w.mount(B + "sdc1", "/run/media/hydra/S")
        self.assertEqual(len(w.opened), 2)

    def test_encrypted_stick_through_its_cleartext_device(self):
        w = World()
        w.plug_stick()
        w.t += 60  # the password typed
        w.w.added("/org/freedesktop/UDisks2/block_devices/dm_2d0", block("/", system=True, backing=B + "sdc1", ignore=True))
        w.mount("/org/freedesktop/UDisks2/block_devices/dm_2d0", "/run/media/hydra/BITLK")
        self.assertEqual(w.opened, ["/run/media/hydra/BITLK"])

    def test_window_expires(self):
        w = World()
        w.plug_stick()
        w.t += hmo.WINDOW + 1
        w.mount(B + "sdc1", "/run/media/hydra/S")
        self.assertEqual(w.opened, [])

    def test_other_users_mount_and_system_paths(self):
        w = World()
        w.plug_stick()
        w.mount(B + "sdc1", "/run/media/alice/S")  # another session's user
        w.mount(B + "sdc1", "/media/S")
        w.mount(B + "sdc1", "/run/media/hydra2/S")  # (a prefix of another name)
        self.assertEqual(w.opened, [])
        w.mount(B + "sdc1", "/run/media/hydra/S")
        self.assertEqual(w.opened, ["/run/media/hydra/S"])

    def test_devices_present_at_start_and_internal_disks(self):
        w = World(objects={STICK: {hmo.DRIVE: {"Removable": True, "ConnectionBus": "usb"}}, B + "sdc1": block(STICK)})
        w.mount(B + "sdc1", "/run/media/hydra/OLD")  # plugged before the session
        w.mount(B + "sda1", "/run/media/hydra/INTERNAL")  # mounted by hand
        # a hot-plugged internal (SATA, not removable) disk is not a plug either
        w.w.added(B + "sdd1", block(DISK, system=True))
        w.mount(B + "sdd1", "/run/media/hydra/SATA")
        w.w.added(B + "sde1", block(DISK))
        w.mount(B + "sde1", "/run/media/hydra/SATA2")
        self.assertEqual(w.opened, [])

    def test_switches_off(self):
        w = World(switches=False)
        w.plug_stick()
        w.mount(B + "sdc1", "/run/media/hydra/S")
        self.assertEqual(w.opened, [])

    def test_switch_keys(self):
        for vals, want in [({}, True), ({"AutomountEnabled": "false"}, False), ({"AutomountOnPlugin": "false"}, False),
                           ({"OpenFileManager": "false"}, False)]:
            conf = {"AutomountEnabled": "true", "AutomountOnPlugin": "true", "OpenFileManager": "true"}
            conf.update(vals)
            self.assertEqual(bool(hmo.switches_on(lambda f, k, d: conf[k] == "true")), want, vals)
        # KDE's defaults (no file anywhere): automounting off
        self.assertFalse(hmo.switches_on(lambda f, k, d: d == "true"))


if __name__ == "__main__":
    unittest.main()
