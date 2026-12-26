#!/usr/bin/env python3
"""The Hydra kernel's stamp (w28-u, docs/updater.md).

    kstamp.py stamp IN.efi OUT.efi VERSION [BINDIR]
                                              writes OUT.efi stamped; prints "ID VERSION"
    kstamp.py read FILE.efi                   prints "ID VERSION", or "none" (exit 1)

The kernel holds one 80-byte block `HYDRA-KSTAMP-01:` + 64 NULs (src/fs/bootlist.rs,
KSTAMP). Stamping writes "ID VERSION" into the 64 bytes: ID is the first 8 hex digits
(upper case) of SHA-256 over the unstamped file, a NUL, VERSION, and (with BINDIR, as
build-packages.sh does) a NUL and the digest of BINDIR's files (bin_digest: every name and
its SHA-256): the same kernel and version with other boot files gets another ID, so a
repackaging never rewrites a kernel's live \\hydra\\kbin\\ID in place (review 1 B9). A stamped kernel
imports its boot files from \\hydra\\kbin\\ID on the EFI partition (when that directory has
a FILES.TXT), so each kernel brings its own \\bin. hydra-update has its own copy of the
reading half (it runs in Hydra's Ubuntu root without this file).
"""
import hashlib
import re
import sys

HEAD = b"HYDRA-KSTAMP-01:"
PAYLOAD = 64
VERSION_RE = re.compile(r"^[A-Za-z0-9.+~:-]{1,48}$")


def find(data):
    """The offset of the payload, or raises ValueError (no block, or more than one)."""
    i = data.find(HEAD)
    if i < 0:
        raise ValueError("no stamp block (HYDRA-KSTAMP-01:) in the file: a kernel from before w28-u?")
    if data.find(HEAD, i + 1) >= 0:
        raise ValueError("the stamp block occurs more than once")
    return i + len(HEAD)


def parse(payload):
    """(ID, VERSION) or None, as the kernel's parse_kstamp."""
    end = payload.find(b"\0")
    if end < 0:
        return None
    if payload[end:].strip(b"\0"):
        return None
    try:
        s = payload[:end].decode("ascii")
    except UnicodeDecodeError:
        return None
    if " " not in s:
        return None
    kid, ver = s.split(" ", 1)
    if not re.fullmatch(r"[0-9A-F]{8}", kid) or not VERSION_RE.match(ver):
        return None
    return kid, ver


def read(data):
    try:
        o = find(data)
    except ValueError:
        return None
    return parse(data[o:o + PAYLOAD])


def bin_digest(bindir):
    """The boot files' digest: "NAME SHA256" lines of every regular file (names sorted
    without case, as FAT compares them)."""
    import os
    lines = []
    for n in sorted(os.listdir(bindir), key=lambda x: (x.upper(), x)):
        f = os.path.join(bindir, n)
        if os.path.isfile(f):
            with open(f, "rb") as fh:
                lines.append("%s %s\n" % (n.upper(), hashlib.sha256(fh.read()).hexdigest()))
    return hashlib.sha256("".join(lines).encode()).digest()


def stamp(data, version, bindigest=b""):
    """The stamped file's bytes and its ID."""
    if not VERSION_RE.match(version):
        raise ValueError("bad version %r (1-48 of A-Za-z0-9.+~:-)" % version)
    o = find(data)
    if data[o:o + PAYLOAD].strip(b"\0"):
        raise ValueError("the kernel is stamped already (%r)" % (parse(data[o:o + PAYLOAD]),))
    kid = hashlib.sha256(data + b"\0" + version.encode() + ((b"\0" + bindigest) if bindigest else b"")).hexdigest()[:8].upper()
    p = ("%s %s" % (kid, version)).encode().ljust(PAYLOAD, b"\0")
    out = data[:o] + p + data[o + PAYLOAD:]
    assert len(out) == len(data) and read(out) == (kid, version)
    return out, kid


def main(argv):
    if len(argv) in (5, 6) and argv[1] == "stamp":
        data = open(argv[2], "rb").read()
        out, kid = stamp(data, argv[4], bin_digest(argv[5]) if len(argv) == 6 else b"")
        with open(argv[3], "wb") as f:
            f.write(out)
        print(kid, argv[4])
        return 0
    if len(argv) == 3 and argv[1] == "read":
        r = read(open(argv[2], "rb").read())
        print("%s %s" % r if r else "none")
        return 0 if r else 1
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
