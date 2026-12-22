#!/usr/bin/env python3
"""w24-b: writes FILES.TXT, the list of the boot volume's \\bin the kernel opens by name.

    files_txt.py DIR [OUT]      (OUT default DIR/FILES.TXT)

One line per file of DIR (FILES.TXT itself left out), sorted by name:
    CRC32HEX SIZE NAME
CRC-32 is zlib's. The kernel (src/fs/bootlist.rs parse_files_txt) reads it in
read_boot_files and merges it with the firmware's listing of \\bin, so a firmware whose
directory listing stops early (the NUC's, at the first long name) still imports every
file. LF line ends, ASCII names only (names with spaces or a slash are left out).
"""
import os
import sys
import zlib


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    d = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) == 3 else os.path.join(d, "FILES.TXT")
    lines = ["# Hydra boot files: CRC-32, size, name (written by tools/bootfiles/files_txt.py)"]
    n = 0
    for name in sorted(os.listdir(d)):
        p = os.path.join(d, name)
        if name.upper() in ("FILES.TXT", "FILES.TXT.NEW") or not os.path.isfile(p):
            continue
        if not name.isascii() or " " in name or "\\" in name:
            print(f"files_txt.py: left out (not a plain ASCII name): {name!r}", file=sys.stderr)
            continue
        crc = 0
        size = 0
        with open(p, "rb") as f:
            while True:
                b = f.read(1 << 20)
                if not b:
                    break
                crc = zlib.crc32(b, crc)
                size += len(b)
        lines.append(f"{crc & 0xFFFFFFFF:08x} {size} {name}")
        n += 1
    tmp = out + ".new"
    with open(tmp, "wb") as f:
        f.write(("\n".join(lines) + "\n").encode("ascii"))
    os.replace(tmp, out)
    print(f"FILES.TXT: {n} files")


if __name__ == "__main__":
    main()
