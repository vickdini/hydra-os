"""w21-u: host tests of hydra-media-open's decisions (no D-Bus: the signals are fed with fake
udisks2 property dicts). Run: python tools/automount/test_hydra_media_open.py
"""
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest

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

    def __init__(self, objects=None, user="hydra", switches=True, ask=None):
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
                             switches=lambda: self.on, open_=self.opened.append, ask=ask)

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

    # The drive object not announced when the block appears: asked with GetAll.

    def late_world(self):
        asks = []
        w = World(ask=lambda drive, reply, error: asks.append((drive, reply, error)))
        w.w.added(B + "sdc", block(STICK))
        w.w.added(B + "sdc1", block(STICK))
        self.assertEqual([a[0] for a in asks], [STICK, STICK])
        return w, asks

    def test_drive_answer_after_the_mount(self):
        w, asks = self.late_world()
        w.mount(B + "sdc1", "/run/media/hydra/S")  # the automounter was quicker than the answer
        self.assertEqual(w.opened, [])
        for _, reply, _ in asks:
            reply({"Removable": True, "ConnectionBus": "usb"})
        self.assertEqual(w.opened, ["/run/media/hydra/S"])

    def test_drive_answer_after_unlock_and_mount(self):
        w, asks = self.late_world()
        dm = B + "dm_2d0"
        w.w.added(dm, block("/", system=True, backing=B + "sdc1", ignore=True))
        w.mount(dm, "/run/media/hydra/BITLK")
        for _, reply, _ in asks:
            reply({"Removable": True, "ConnectionBus": "usb"})
        self.assertEqual(w.opened, ["/run/media/hydra/BITLK"])

    def test_drive_answer_is_an_error(self):
        w, asks = self.late_world()
        w.mount(B + "sdc1", "/run/media/hydra/S")
        for _, _, error in asks:
            error(Exception("org.freedesktop.DBus.Error.UnknownObject"))
        self.assertEqual(w.opened, ["/run/media/hydra/S"])  # (not HintSystem: a plug)
        self.assertNotIn(STICK, w.w.props)

    def test_drive_answer_after_unplug(self):
        w, asks = self.late_world()
        w.w.added(STICK, {hmo.DRIVE: {"Removable": True, "ConnectionBus": "usb"}})
        for p in (B + "sdc1", B + "sdc"):
            w.w.removed(p, [hmo.BLOCK])
        w.w.removed(STICK, [hmo.DRIVE])
        for _, reply, error in asks:
            reply({"Removable": True, "ConnectionBus": "usb"})
            error(Exception("gone"))
        self.assertNotIn(STICK, w.w.props)
        self.assertEqual(w.w.plugged, {})

    def test_udisks_restart(self):
        w = World()
        w.plug_stick()
        objs = {p: dict(v) for p, v in w.w.props.items()}
        w.w.load(objs)  # udisksd restarted: the stick is still a fresh plug
        w.mount(B + "sdc1", "/run/media/hydra/S")
        self.assertEqual(w.opened, ["/run/media/hydra/S"])
        w.w.load({p: v for p, v in objs.items() if "sdc" not in p and p != STICK})
        self.assertEqual(w.w.plugged, {})
        self.assertEqual(w.w.opened, set())


class KConfigFiles(unittest.TestCase):
    """kconfig() against real files: $XDG_CONFIG_DIRS (most important first) then
    $XDG_CONFIG_HOME, [$i] keys, groups and files, [$d], a missing key."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.sys1 = os.path.join(self.root, "xdg1")  # most important system dir
        self.sys2 = os.path.join(self.root, "xdg2")
        self.home = os.path.join(self.root, "home")
        for d in (self.sys1, self.sys2, self.home):
            os.makedirs(d)
        self.env = {"XDG_CONFIG_DIRS": self.sys1 + os.pathsep + self.sys2, "XDG_CONFIG_HOME": self.home}

    def tearDown(self):
        shutil.rmtree(self.root)

    def put(self, d, text, name="kded_device_automounterrc"):
        with open(os.path.join(d, name), "w", encoding="utf-8") as f:
            f.write(text)

    def get(self, key, default="false"):
        return hmo.kconfig("kded_device_automounterrc", key, default, self.env)

    def test_missing_files_and_keys_give_the_default(self):
        self.assertFalse(self.get("AutomountOnPlugin"))
        self.assertTrue(self.get("AutomountOnPlugin", "true"))
        self.put(self.sys1, "[General]\nAutomountEnabled=true\n")
        self.assertFalse(self.get("AutomountOnPlugin"))
        self.assertTrue(self.get("AutomountEnabled"))

    def test_user_file_overrides_the_system_one(self):
        self.put(self.sys1, "[General]\nAutomountOnPlugin=true\n")
        self.put(self.home, "[General]\nAutomountOnPlugin=false\n")
        self.assertFalse(self.get("AutomountOnPlugin"))

    def test_more_important_system_dir_wins(self):
        self.put(self.sys2, "[General]\nAutomountOnPlugin=false\n")
        self.put(self.sys1, "[General]\nAutomountOnPlugin=true\n")
        self.assertTrue(self.get("AutomountOnPlugin"))

    def test_immutable_key_group_and_file(self):
        for text in ("[General]\nAutomountOnPlugin[$i]=true\n", "[General][$i]\nAutomountOnPlugin=true\n",
                     "[$i]\n[General]\nAutomountOnPlugin=true\n"):
            self.put(self.sys1, text)
            self.put(self.home, "[General]\nAutomountOnPlugin=false\n")
            self.assertTrue(self.get("AutomountOnPlugin"), text)
        # an immutable other group does not lock [General]
        self.put(self.sys1, "[General]\nAutomountOnPlugin=true\n[Devices][$i]\nX=1\n")
        self.assertFalse(self.get("AutomountOnPlugin"))

    def test_other_groups_localized_and_deleted_keys(self):
        self.put(self.sys1, "[General]\nAutomountOnPlugin=true\n")
        self.put(self.home, "[Devices][General]\nAutomountOnPlugin=false\n[General]\nAutomountOnPlugin[de]=false\n")
        self.assertTrue(self.get("AutomountOnPlugin"))
        self.put(self.home, "[General]\nAutomountOnPlugin[$d]\n")  # (no '=': ignored)
        self.put(self.home, "[General]\nAutomountOnPlugin[$d]=\n")
        self.assertFalse(self.get("AutomountOnPlugin"))

    def test_kde_defaults_with_an_admin_file_lacking_the_keys(self):
        # what the installer keeps when an administrator wrote the file: KDE's defaults
        # (Plasma 6.6 AutomounterSettingsBase.kcfg: all false) apply to the missing keys
        self.put(self.sys1, "# admin\n[General]\nAutomountUnknownDevices=true\n")
        self.put(self.home, "[General]\nOpenFileManager=true\n", name="hydra-media-openrc")
        self.assertFalse(hmo.switches_on(lambda f, k, d: hmo.kconfig(f, k, d, self.env)))
        self.put(self.sys1, "[General]\nAutomountEnabled=true\nAutomountOnPlugin=true\n")
        self.assertTrue(hmo.switches_on(lambda f, k, d: hmo.kconfig(f, k, d, self.env)))


if __name__ == "__main__":
    unittest.main()
