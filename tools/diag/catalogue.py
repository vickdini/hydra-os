#!/usr/bin/env python3
"""The diagnostics stick's launcher (16-D): one KDE menu folder "Diagnostics & Rescue" with a
subfolder per catalogue category and a .desktop file per tool.

    python3 catalogue.py ROOT      writes ROOT/usr/share/applications/hydra-diag-*.desktop,
                                   ROOT/usr/share/desktop-directories/hydra-diag*.directory,
                                   ROOT/etc/xdg/menus/applications-merged/hydra-diag.menu
    python3 catalogue.py --table   the catalogue as a Markdown table (docs/diagnostics-d3.md)

Kinds: gui (started as is), term (text tool in its own Konsole window, hydra-diag-term),
root (term through sudo), guard (hydra-diag-run: the safety prompt first; a text tool behind
it runs in Konsole), wine (a Windows tool under Wine).
"""
import os
import sys

CATS = [
    ("checkup", "Full checkup and memory test", "system-search"),
    ("antivirus", "Antivirus", "security-high"),
    ("backup", "Backup and imaging", "document-save-all"),
    ("boot", "Boot repair", "system-reboot"),
    ("health", "Disk health and testing", "drive-harddisk"),
    ("partitions", "Partitions and file systems", "partitionmanager"),
    ("recovery", "Data recovery", "edit-undo"),
    ("hardware", "Hardware information", "computer"),
    ("stress", "Stress tests and benchmarks", "speedometer"),
    ("network", "Network and remote help", "network-wired"),
    ("passwords", "Passwords and accounts", "dialog-password"),
    ("encryption", "Encryption and other disks", "document-encrypt"),
    ("windows", "Windows repair and registry", "preferences-system-windows"),
    ("wipe", "Secure wipe", "edit-delete-shred"),
    ("cleanup", "Cleanup", "edit-clear-all"),
    ("sticks", "Making boot sticks", "drive-removable-media-usb"),
    ("files", "Files and everyday tools", "system-file-manager"),
    ("wintools", "Windows tools (Wine)", "application-x-ms-dos-executable"),
]

T = "hydra-diag-term"
R = "hydra-diag-run"
# (category, id, name, comment, kind, command, icon)
TOOLS = [
    # Full checkup
    ("checkup", "checkup", "Full checkup", "Disks, temperatures, memory, battery, network, hardware: one report", "term", "hydra-diag-checkup", "system-search"),
    ("checkup", "checkup-quick", "Full checkup (quick, no stress test)", "The checkup without the 1-minute stress and memory tests", "term", "hydra-diag-checkup --quick", "system-search"),
    ("checkup", "memtest-info", "Full memory test (Memtest86+)", "How to start Memtest86+: restart, press T in Hydra's start menu", "gui", "kdialog --title Memtest86+ --msgbox 'The full memory test runs instead of Hydra. Restart the computer and press T in the Hydra start menu (the first screen). Restart again to leave it.'", "media-flash"),
    ("checkup", "memtester", "Quick memory test (memtester)", "Tests 512 MiB of memory while Hydra runs", "root", "memtester 512M 1", "media-flash"),
    ("checkup", "mount", "Open a disk (read-only)", "Opens a Windows, Mac, Linux or USB disk to read its files", "term", "hydra-diag-mount", "drive-harddisk"),
    ("checkup", "mount-rw", "Open a disk (write)", "Opens a disk so files can be copied onto it (asks first)", "term", "hydra-diag-mount --rw", "drive-harddisk"),
    ("checkup", "unmount", "Close opened disks", "Closes every disk opened here", "term", "hydra-diag-mount --unmount all", "media-eject"),
    # Antivirus
    ("antivirus", "clamtk", "ClamTk virus scanner", "ClamAV with a window", "gui", "clamtk", "clamtk"),
    ("antivirus", "scan", "Scan another disk for viruses", "Opens a partition read-only and scans it with ClamAV", "term", "hydra-diag-scan", "security-high"),
    ("antivirus", "freshclam", "Update virus signatures", "Downloads the newest ClamAV signatures", "root", "freshclam", "update-none"),
    ("antivirus", "rkhunter", "Rootkit Hunter", "Looks for rootkits on this system (rkhunter --check)", "root", "rkhunter --check --sk", "security-medium"),
    ("antivirus", "chkrootkit", "chkrootkit", "Looks for rootkits (also on a mounted Linux disk: chkrootkit -r DIR)", "root", "chkrootkit", "security-medium"),
    # Backup
    # (review 16-D 3: Clonezilla's own menu reaches every disk, Hydra's too: it is started for
    # the one disk chosen, to save it as an image or to restore an image onto it)
    ("backup", "clonezilla-save", "Clonezilla: save a disk as an image", "Image of one disk into /home/partimag (partclone; open the target disk for writing there first)", "guard", "--pick-disk --root --action 'read this disk into the Clonezilla image hydra-image in /home/partimag (the disk itself is only read)' -- ocs-sr -q2 -c -j2 -z1p -i 4096 -sfsck -senc -p true savedisk hydra-image {name}", "drive-harddisk"),
    ("backup", "clonezilla-restore", "Clonezilla: restore an image onto a disk", "Writes the image hydra-image from /home/partimag onto one disk (asks first)", "guard", "--pick-disk --strict --root --action 'overwrite the whole disk with the Clonezilla image hydra-image' -- ocs-sr -g auto -e1 auto -e2 -c -r -j2 -p true restoredisk hydra-image {name}", "drive-harddisk"),
    ("backup", "image", "Image this disk", "Copies a disk into an image file with GNU ddrescue (resumable)", "term", "hydra-diag-image", "document-save"),
    ("backup", "restore", "Restore a disk image", "Writes an image file back onto a disk (asks first)", "term", "bash -c 'read -rp \"Image file: \" f && hydra-diag-image --restore \"$f\"'", "document-revert"),
    ("backup", "fsarchiver", "FSArchiver", "File system archives (fsarchiver savefs/restfs)", "root", "bash -c 'fsarchiver --help; exec bash'", "package-x-generic"),
    ("backup", "ddrescue", "GNU ddrescue", "Data copy from failing disks (shell with ddrescue)", "root", "bash -c 'ddrescue --help | head -30; exec bash'", "drive-harddisk"),
    ("backup", "rsync", "rsync", "File copies and backups (shell)", "term", "bash -c 'rsync --help | head -20; exec bash'", "folder-sync"),
    ("backup", "rclone", "rclone (cloud storage)", "Copies to and from cloud storage; rclone config sets one up", "term", "bash -c 'rclone config; exec bash'", "folder-cloud"),
    # Boot repair
    ("boot", "bootrepair", "Boot repair", "Finds the systems on this PC, shows the boot entries, repairs them", "term", "hydra-diag-bootrepair", "system-reboot"),
    ("boot", "efibootmgr", "Firmware boot entries", "efibootmgr -v: the PC's UEFI boot entries", "root", "efibootmgr -v", "computer"),
    ("boot", "osprober", "Find installed systems", "os-prober: Windows, Linux and other systems on the disks", "root", "os-prober", "computer"),
    ("boot", "refind", "Install rEFInd onto a disk", "rEFInd boot menu onto a PC's EFI partition (asks first)", "guard", "--pick-part --root --action 'install the rEFInd boot menu into this EFI partition' -- refind-install --usedefault {}", "system-reboot"),
    # Disk health
    ("health", "gsmartcontrol", "GSmartControl", "Disk health (SMART) with a window", "gui", "hydra-diag-asroot gsmartcontrol", "gsmartcontrol"),
    ("health", "smartctl", "SMART report of every disk", "smartctl -a for each disk", "root", "bash -c 'for d in $(lsblk -dnpo NAME); do echo \"=== $d\"; smartctl -a $d; done'", "drive-harddisk"),
    ("health", "nvme", "NVMe health", "nvme list and smart-log of each NVMe drive", "root", "bash -c 'nvme list; for c in /dev/nvme[0-9]; do [ -e $c ] && nvme smart-log $c; done'", "drive-harddisk"),
    ("health", "hdparm", "Drive details (hdparm -I)", "Identify data of each SATA drive", "root", "bash -c 'for d in /dev/sd?; do echo \"=== $d\"; hdparm -I $d; done'", "drive-harddisk"),
    ("health", "badblocks", "Surface scan (badblocks, read-only)", "Reads every block of a disk and lists the unreadable ones", "term", "bash -c 'd=$(. /usr/local/lib/hydra-diag/lib.sh; hd_pick_disk \"Scan which disk (read-only)?\") && sudo badblocks -sv /dev/$d'", "drive-harddisk"),
    ("health", "f3", "Check a USB stick's real size (f3)", "f3probe finds fake-capacity sticks (destructive test: asks first)", "guard", "--pick-disk --strict --root --action 'test the stick by writing over it (all data on it is lost)' -- f3probe --destructive --time-ops {}", "drive-removable-media-usb"),
    ("health", "kdiskmark", "KDiskMark", "Disk speed test", "gui", "kdiskmark", "kdiskmark"),
    ("health", "fio", "fio", "Flexible disk speed tests (shell)", "term", "bash -c 'fio --help | head; exec bash'", "speedometer"),
    # Partitions
    ("partitions", "gparted", "GParted", "Partition editor for one disk (asks first, names it)", "guard", "--pick-disk --action 'change, move or delete partitions' -- /usr/libexec/gpartedbin {}", "gparted"),
    ("partitions", "parted", "Partition list (parted -l)", "Every disk's partition table", "root", "parted -l", "partitionmanager"),
    ("partitions", "gdisk", "gdisk / sgdisk", "GPT partition tool (asks first)", "guard", "--pick-disk --root --action 'change the GPT partition table' -- gdisk {}", "partitionmanager"),
    ("partitions", "fsck", "Check a file system", "Read-only check first; repair only after asking", "term", "hydra-diag-fsck", "tools-check-spelling"),
    ("partitions", "ntfsfix", "Fix NTFS (ntfsfix)", "Repairs common NTFS faults (asks first)", "guard", "--pick-part --root --action 'repair NTFS faults' -- ntfsfix {}", "drive-harddisk"),
    # Recovery
    ("recovery", "testdisk", "TestDisk", "Finds lost partitions, repairs boot sectors (asks first: it can write)", "guard", "--pick-disk --root --action 'search and rewrite partition tables and boot sectors' -- testdisk {}", "edit-undo"),
    ("recovery", "photorec", "PhotoRec", "Recovers deleted files (only reads the source disk)", "root", "photorec", "edit-undo"),
    ("recovery", "ddrescueview", "ddrescueview", "Shows a ddrescue map", "gui", "ddrescueview", "image-x-generic"),
    ("recovery", "foremost", "foremost", "File carving (shell)", "root", "bash -c 'foremost -h; exec bash'", "edit-undo"),
    ("recovery", "scalpel", "scalpel", "File carving (shell)", "root", "bash -c 'scalpel -h; exec bash'", "edit-undo"),
    ("recovery", "ext4magic", "ext4magic / extundelete", "Recover deleted files on ext3/ext4 (shell)", "root", "bash -c 'ext4magic -h; extundelete --help | head; exec bash'", "edit-undo"),
    ("recovery", "ntfsundelete", "ntfsundelete", "Lists deleted files on NTFS (ntfsundelete -s)", "term", "bash -c 'p=$(. /usr/local/lib/hydra-diag/lib.sh; hd_pick_part \"Which NTFS partition?\") && sudo ntfsundelete -s /dev/$p'", "edit-undo"),
    ("recovery", "sleuthkit", "The Sleuth Kit", "Forensic file system tools: fls, icat, mmls (shell)", "root", "bash -c 'mmls -h 2>&1 | head -3; exec bash'", "edit-find"),
    ("recovery", "safecopy", "safecopy", "Copies from damaged media (shell)", "root", "bash -c 'safecopy --help | head; exec bash'", "edit-copy"),
    # Hardware
    ("hardware", "hardinfo2", "HardInfo2", "System information and benchmarks", "gui", "hardinfo2", "hardinfo2"),
    ("hardware", "cpux", "CPU-X", "Processor, memory, board (like CPU-Z)", "gui", "cpu-x", "cpu-x"),
    ("hardware", "inxi", "inxi", "Hardware summary", "term", "inxi -Fxxz -c0", "computer"),
    ("hardware", "lshw", "lshw (window)", "Hardware tree", "gui", "lshw-gtk", "computer"),
    ("hardware", "hwinfo", "hwinfo", "Hardware probe", "root", "hwinfo --short", "computer"),
    ("hardware", "dmidecode", "dmidecode", "BIOS, board and memory modules (DMI)", "root", "dmidecode", "computer"),
    ("hardware", "lspci", "PCI and USB devices", "lspci and lsusb", "term", "bash -c 'lspci -nnk; echo; lsusb; lsusb -t'", "computer"),
    ("hardware", "sensors", "Temperatures (sensors)", "lm-sensors", "term", "watch -n 2 sensors", "temperature-normal"),
    ("hardware", "glxinfo", "Graphics (glxinfo, vulkaninfo)", "OpenGL and Vulkan details", "term", "bash -c 'glxinfo -B; vulkaninfo --summary'", "video-display"),
    ("hardware", "kinfocenter", "KDE Info Center", "System information", "gui", "kinfocenter", "hwinfo"),
    # Stress
    ("stress", "stressng", "CPU stress test (stress-ng, 5 min)", "All CPUs at full load for 5 minutes, with temperatures", "term", "bash -c 'stress-ng --cpu 0 --timeout 300s --metrics-brief; sensors'", "speedometer"),
    ("stress", "stui", "s-tui", "Stress test with live temperatures and clocks", "term", "s-tui", "speedometer"),
    ("stress", "glmark2", "glmark2 (graphics benchmark)", "OpenGL benchmark", "term", "glmark2-wayland", "video-display"),
    ("stress", "vkmark", "vkmark (Vulkan benchmark)", "Vulkan benchmark", "term", "vkmark", "video-display"),
    ("stress", "sysbench", "sysbench", "CPU and memory benchmarks", "term", "bash -c 'sysbench cpu run; sysbench memory run'", "speedometer"),
    ("stress", "7zb", "7-Zip benchmark", "7z b: compression speed", "term", "7z b", "speedometer"),
    # Network
    ("network", "nettest", "Network test", "Addresses, gateway, internet, name lookup, speed", "term", "bash -c 'ip -br addr; ip route; ping -c 3 1.1.1.1; getent hosts example.com; speedtest-cli --simple'", "network-wired"),
    ("network", "zenmap", "Zenmap (nmap)", "Network scanner with a window", "gui", "zenmap", "zenmap"),
    ("network", "nmap", "nmap", "Network scanner (shell)", "root", "bash -c 'export NMAP_UNPRIVILEGED=1; echo \"nmap uses connect scans here (-sT): Hydra has no raw IP sockets yet\"; nmap --help | head -20; exec bash'", "network-wired"),
    ("network", "wireshark", "Wireshark", "Packet capture and analysis", "gui", "hydra-diag-asroot wireshark", "org.wireshark.Wireshark"),
    ("network", "tcpdump", "tcpdump", "Captures 50 packets on the first network card", "root", "tcpdump -c 50 -n", "network-wired"),
    ("network", "mtr", "mtr", "Route and packet loss to a host", "term", "bash -c 'mtr 1.1.1.1 || { echo \"mtr needs raw ICMP sockets, which Hydra lacks; ping instead:\"; ping -c 10 1.1.1.1; }'", "network-wired"),
    ("network", "iperf3", "iperf3", "Network throughput (shell)", "term", "bash -c 'iperf3 --help | head; exec bash'", "network-wired"),
    ("network", "speedtest", "Internet speed (speedtest-cli)", "Download and upload speed", "term", "speedtest-cli", "network-wired"),
    ("network", "ethtool", "Network card details (ethtool)", "Link speed and statistics", "term", "bash -c 'for i in $(ls /sys/class/net | grep -v lo); do ethtool $i || echo \"(Hydra does not answer ethtool queries yet; the counters:)\"; ip -s link show $i; done'", "network-wired"),
    ("network", "ssh", "SSH (OpenSSH client)", "Remote shell (shell)", "term", "bash", "utilities-terminal"),
    ("network", "filezilla", "FileZilla", "FTP and SFTP file transfer", "gui", "filezilla", "filezilla"),
    ("network", "remmina", "Remmina", "Remote desktop (RDP, VNC)", "gui", "remmina", "org.remmina.Remmina"),
    ("network", "rustdesk", "RustDesk", "Remote help (like TeamViewer/AnyDesk)", "gui", "rustdesk", "rustdesk"),
    # Passwords
    ("passwords", "winpass", "Reset a Windows password (chntpw)", "Reset or unlock a local Windows account (asks first)", "term", "hydra-diag-winpass", "dialog-password"),
    ("passwords", "samlist", "List Windows accounts", "The local accounts of an offline Windows (read-only)", "term", "hydra-diag-winreport", "user-identity"),
    # Encryption and other disks
    ("encryption", "bitlocker", "Open a BitLocker disk", "Unlocks with the recovery key (dislocker), opens read-only", "term", "hydra-diag-mount", "document-encrypt"),
    ("encryption", "veracrypt", "VeraCrypt", "Encrypted containers (opening volumes needs the device mapper: see the docs)", "gui", "veracrypt", "veracrypt"),
    ("encryption", "luks", "LUKS details (cryptsetup)", "Shows a LUKS header", "term", "bash -c 'p=$(. /usr/local/lib/hydra-diag/lib.sh; hd_pick_part \"Which partition?\") && sudo cryptsetup luksDump /dev/$p'", "document-encrypt"),
    ("encryption", "lvm", "LVM and RAID details", "pvs/vgs/lvs and mdadm --examine (listing only)", "root", "bash -c 'pvs; vgs; lvs; for p in /dev/sd?? /dev/nvme*p*; do mdadm --examine $p 2>/dev/null; done'", "drive-multidisk"),
    ("encryption", "mountlist", "What is on each partition", "Partitions, their file systems and the disks", "term", "hydra-diag-mount --list", "drive-harddisk"),
    # Windows repair
    ("windows", "winreport", "Offline Windows report", "Version, accounts, startup programs, services (read-only)", "term", "hydra-diag-winreport", "preferences-system-windows"),
    ("windows", "hivex", "Registry shell (hivexsh)", "Browse an offline registry file (read-only by default)", "term", "bash -c 'echo \"hivexsh FILE: e.g. /media/hydra-diag/sdb2/Windows/System32/config/SOFTWARE\"; exec bash'", "preferences-system-windows"),
    ("windows", "regripper", "RegRipper", "Reports from offline registry files (shell)", "term", "bash -c 'regripper -h 2>/dev/null | head -20; exec bash'", "preferences-system-windows"),
    ("windows", "reged", "Registry editor (reged, asks first)", "Edit an offline Windows registry", "guard", "--pick-part --strict --root --action 'edit the Windows registry of this installation' -- hydra-diag-winpass {}", "preferences-system-windows"),
    # Wipe
    ("wipe", "nwipe", "nwipe (disk wiper)", "Erases whole disks (asks first, disk name must be typed)", "guard", "--pick-disk --strict --root --action 'ERASE EVERYTHING on the disk for good' -- nwipe {}", "edit-delete-shred"),
    ("wipe", "shred", "shred a disk", "Overwrites a disk 3 times (asks first, disk name must be typed)", "guard", "--pick-disk --strict --root --action 'ERASE EVERYTHING on the disk for good (3 overwrites)' -- gnushred -v -n 3 {}", "edit-delete-shred"),
    ("wipe", "blkdiscard", "TRIM a whole SSD (blkdiscard)", "Discards every block of an SSD (asks first)", "guard", "--pick-disk --strict --root --action 'discard (erase) every block of the SSD' -- blkdiscard -v {}", "edit-delete-shred"),
    # Cleanup
    ("cleanup", "bleachbit", "BleachBit", "Frees space, removes caches and traces", "gui", "bleachbit", "bleachbit"),
    ("cleanup", "ncdu", "Disk usage (ncdu)", "What takes the space", "term", "ncdu /", "baobab"),
    # Sticks
    ("sticks", "writeimage", "Write a boot image to a USB stick", "Linux or other .iso/.img onto a stick (dd; asks first)", "term", "hydra-diag-writeimage", "drive-removable-media-usb"),
    ("sticks", "isoimagewriter", "KDE ISO Image Writer", "Writes .iso images to USB sticks", "gui", "isoimagewriter", "org.kde.isoimagewriter"),
    ("sticks", "woeusb", "WoeUSB (Windows install stick)", "A Windows installation stick from a Windows ISO (asks first)", "term", "bash -c 'read -rp \"Windows ISO file: \" iso && hydra-diag-run --pick-disk --strict --root --action \"erase the stick and make a Windows installation stick\" -- woeusb --device \"$iso\" {}'", "drive-removable-media-usb"),
    ("sticks", "ventoy", "Ventoy", "A stick that boots many ISO files (asks first)", "term", "hydra-diag-run --pick-disk --strict --root --action 'erase the stick and install Ventoy' -- /opt/ventoy/Ventoy2Disk.sh -i {}", "drive-removable-media-usb"),
    # Files
    ("files", "dolphin", "Dolphin", "File manager", "gui", "dolphin", "system-file-manager"),
    ("files", "ark", "Ark", "Archives (zip, 7z, rar...)", "gui", "ark", "ark"),
    ("files", "kate", "Kate", "Text editor", "gui", "kate", "kate"),
    ("files", "firefox", "Firefox", "Web browser", "gui", "firefox", "firefox"),
    ("files", "okular", "Okular", "PDF and document viewer", "gui", "okular", "okular"),
    ("files", "gwenview", "Gwenview", "Image viewer", "gui", "gwenview", "gwenview"),
    ("files", "konsole", "Konsole", "Terminal", "gui", "konsole", "utilities-terminal"),
    ("files", "mc", "Midnight Commander", "Two-panel file manager in the terminal", "term", "mc", "mc"),
    ("files", "htop", "htop / btop", "Processes and load", "term", "btop", "utilities-system-monitor"),
    # Windows tools under Wine (NirSoft freeware, 7-Zip: redistribution allowed)
    ("wintools", "offlineregistryview", "OfflineRegistryView (NirSoft)", "Browse an offline Windows registry", "wine", "offlineregistryview/OfflineRegistryView.exe", "application-x-ms-dos-executable"),
    ("wintools", "fulleventlogview", "FullEventLogView (NirSoft)", "Windows event logs (.evtx) of an offline Windows", "wine", "fulleventlogview/FullEventLogView.exe", "application-x-ms-dos-executable"),
    ("wintools", "bluescreenview", "BlueScreenView (NirSoft)", "Crash dumps (blue screens) of an offline Windows", "wine", "bluescreenview/BlueScreenView.exe", "application-x-ms-dos-executable"),
    ("wintools", "winprefetchview", "WinPrefetchView (NirSoft)", "Programs a Windows ran recently (Prefetch)", "wine", "winprefetchview/WinPrefetchView.exe", "application-x-ms-dos-executable"),
    ("wintools", "wintools-list", "More Windows tools (download list)", "Tools that may not be shipped: links to download them", "gui", "xdg-open /usr/share/hydra-diag/windows-tools.html", "help-browser"),
]


def esc(s):
    return s.replace("\\", "\\\\")


def exec_line(kind, cmd, name):
    if kind == "gui":
        return cmd
    if kind == "term":
        return f"{T} '{name}' {cmd}"
    if kind == "root":
        return f"{T} '{name}' sudo {cmd}"
    if kind == "guard":
        # a text tool behind the prompt runs in Konsole (the prompt then asks in it too)
        # (gpartedbin: the gparted wrapper stops at its systemd/udisks steps on Hydra)
        gui_tools = ("/usr/libexec/gpartedbin", "partitionmanager", "clonezilla-gui")
        last = cmd.split(" -- ", 1)[1].split()[0]
        if last in gui_tools:
            return f"{R} {cmd}"
        return f"{T} '{name}' {R} {cmd}"
    if kind == "wine":
        return f"hydra-diag-wintool {cmd}"
    raise ValueError(kind)


def write(root):
    apps = os.path.join(root, "usr/share/applications")
    dirs = os.path.join(root, "usr/share/desktop-directories")
    menus = os.path.join(root, "etc/xdg/menus/applications-merged")
    for d in (apps, dirs, menus):
        os.makedirs(d, exist_ok=True)
    with open(os.path.join(dirs, "hydra-diag.directory"), "w") as f:
        f.write("[Desktop Entry]\nType=Directory\nName=Diagnostics & Rescue\nComment=Hydra's diagnostics and rescue tools\nIcon=system-search\n")
    menu = ['<!DOCTYPE Menu PUBLIC "-//freedesktop//DTD Menu 1.0//EN" "http://www.freedesktop.org/standards/menu-spec/1.0/menu.dtd">',
            "<!-- Hydra diagnostics stick (16-D): generated by tools/diag/catalogue.py -->",
            "<Menu>", "  <Name>Applications</Name>", "  <Menu>", "    <Name>HydraDiag</Name>",
            "    <Directory>hydra-diag.directory</Directory>",
            "    <Include><Filename>hydra-diag-browse.desktop</Filename></Include>", "    <Layout>", "      <Filename>hydra-diag-browse.desktop</Filename>"]
    for c, _, _ in CATS:
        menu.append(f"      <Menuname>HydraDiag-{c}</Menuname>")
    menu.append("    </Layout>")
    for c, title, icon in CATS:
        with open(os.path.join(dirs, f"hydra-diag-{c}.directory"), "w") as f:
            f.write(f"[Desktop Entry]\nType=Directory\nName={title}\nIcon={icon}\n")
        menu += [f"    <Menu>", f"      <Name>HydraDiag-{c}</Name>", f"      <Directory>hydra-diag-{c}.directory</Directory>",
                 f"      <Include><Category>X-HydraDiag-{c}</Category></Include>", "    </Menu>"]
    menu += ["  </Menu>", "</Menu>", ""]
    with open(os.path.join(menus, "hydra-diag.menu"), "w") as f:
        f.write("\n".join(menu))
    ids = set()
    for cat, tid, name, comment, kind, cmd, icon in TOOLS:
        assert tid not in ids, tid
        ids.add(tid)
        assert any(c == cat for c, _, _ in CATS), cat
        with open(os.path.join(apps, f"hydra-diag-{tid}.desktop"), "w") as f:
            f.write("[Desktop Entry]\nType=Application\n")
            f.write(f"Name={name}\nComment={comment}\nExec={esc(exec_line(kind, cmd, name))}\nIcon={icon}\n")
            f.write(f"Categories=X-HydraDiag-{cat};\nTerminal=false\nNoDisplay=false\n")
    # Kickoff shows a folder's subfolders as one flat list: this opens the folders in Dolphin
    with open(os.path.join(apps, "hydra-diag-browse.desktop"), "w") as f:
        f.write("[Desktop Entry]\nType=Application\nName=Diagnostics & Rescue by category\n"
                "Comment=The tools sorted into their folders (Dolphin)\nExec=dolphin applications:/HydraDiag/\n"
                "Icon=folder-open\nTerminal=false\n")
    # the desktop shortcut to the checkup (the live session's desktop copies it)
    return len(TOOLS)


def table():
    print("| Category | Tool | How it starts |")
    print("|---|---|---|")
    for c, title, _ in CATS:
        for cat, tid, name, comment, kind, cmd, icon in TOOLS:
            if cat == c:
                how = {"gui": "window", "term": "Konsole", "root": "Konsole, root", "guard": "safety prompt first", "wine": "Wine"}[kind]
                print(f"| {title} | {name} | {how} |")


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--table":
        table()
    elif len(sys.argv) == 2:
        print(f"{write(sys.argv[1])} launchers, {len(CATS)} folders")
    else:
        print(__doc__)
        sys.exit(2)
