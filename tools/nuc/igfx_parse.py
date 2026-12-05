#!/usr/bin/env python3
"""Reads the Intel display probe's `[igfx]` block (wave 14, Group I) out of Hydra boot logs
and prints what it says in plain words; with --out DIR also writes the raw pieces (regs.txt,
opregion.bin, vbt.bin, edid-*.bin, dpcd-*.bin).

    python tools/nuc/igfx_parse.py LOGFILE... [--out DIR]

Register meanings: Intel's public Haswell PRM (vol 2c); VBT layout: the MIT-licensed
`intel_vbt_defs.h`; EDID: VESA E-EDID 1.4. Every log file may hold several blocks (one per
start); each is reported on its own.
"""
import os
import re
import struct
import sys


def blocks(text):
    cur = None
    for line in text.splitlines():
        line = line.strip("\r\x00")
        i = line.find("[igfx] ")
        if i < 0:
            continue
        line = line[i + 7:]
        if line.startswith("probe begin"):
            cur = []
        if cur is not None:
            cur.append(line)
        if line.startswith("probe end") and cur is not None:
            yield cur
            cur = None
    if cur:
        yield cur  # cut short (the log ended inside the block)


def parse(lines):
    regs, hexes, notes = {}, {}, []
    for l in lines:
        if l.startswith("reg "):
            p = l.split()
            base = int(p[1], 16)
            for k, v in enumerate(p[2:]):
                regs[base + 4 * k] = int(v, 16)
        elif l.startswith("hex "):
            _, name, off, data = l.split(" ", 3)
            hexes.setdefault(name, bytearray())
            b = bytes.fromhex(data.strip())
            o = int(off, 16)
            buf = hexes[name]
            if len(buf) < o:
                buf.extend(b"\0" * (o - len(buf)))
            buf[o:o + len(b)] = b
        else:
            notes.append(l)
    return regs, hexes, notes


def bits(v, hi, lo):
    return (v >> lo) & ((1 << (hi - lo + 1)) - 1)


def edid_text(e):
    if len(e) < 128 or e[:8] != b"\x00\xff\xff\xff\xff\xff\xff\x00":
        return "not an EDID"
    m = struct.unpack(">H", e[8:10])[0]
    vendor = "".join(chr(64 + ((m >> s) & 31)) for s in (10, 5, 0))
    prod = struct.unpack("<H", e[10:12])[0]
    name, modes = "", []
    for d in range(4):
        o = 54 + 18 * d
        blk = e[o:o + 18]
        clk = struct.unpack("<H", blk[0:2])[0]
        if clk:
            ha = blk[2] | (blk[4] & 0xF0) << 4
            hb = blk[3] | (blk[4] & 0x0F) << 8
            va = blk[5] | (blk[7] & 0xF0) << 4
            vb = blk[6] | (blk[7] & 0x0F) << 8
            hso = blk[8] | (blk[11] & 0xC0) << 2
            hsw = blk[9] | (blk[11] & 0x30) << 4
            vso = (blk[10] >> 4) | (blk[11] & 0x0C) << 2
            vsw = (blk[10] & 0xF) | (blk[11] & 0x03) << 4
            hz = clk * 10000 / ((ha + hb) * (va + vb))
            modes.append("%dx%d@%.2f (%.2f MHz, h %d %d %d %d, v %d %d %d %d)" % (ha, va, hz, clk / 100, ha, ha + hso, ha + hso + hsw, ha + hb, va, va + vso, va + vso + vsw, va + vb))
        elif blk[3] == 0xFC:
            name = blk[5:18].split(b"\n")[0].decode("ascii", "replace").strip()
    return "%s %04x '%s', EDID %d.%d, %d extension(s); detailed: %s" % (vendor, prod, name, e[18], e[19], e[126], "; ".join(modes) or "none")


DVO_PORTS = {0: "HDMI-A", 1: "HDMI-B", 2: "HDMI-C", 3: "HDMI-D", 4: "LVDS", 5: "TV", 6: "CRT", 7: "DP-B", 8: "DP-C", 9: "DP-D", 10: "DP-A", 11: "DP-E"}
AUX = {0x40: "A", 0x10: "B", 0x20: "C", 0x30: "D"}


def vbt_text(v):
    i = v.find(b"$VBT")
    if i < 0:
        return ["no $VBT signature"]
    v = v[i:]
    out = []
    sig = v[:20].split(b"\0")[0].decode("ascii", "replace").strip()
    ver, hsz, vsz, _, _, bdb_off = struct.unpack("<HHHBBI", v[20:32])
    out.append("VBT '%s' version %d, size %d, BDB at %d" % (sig, ver, vsz, bdb_off))
    b = v[bdb_off:]
    if b[:16] != b"BIOS_DATA_BLOCK ":
        return out + ["no BDB signature"]
    bver, bhsz, bsz = struct.unpack("<HHH", b[16:22])
    out.append("BDB version %d, size %d" % (bver, bsz))
    o = bhsz
    while o + 3 <= min(bsz, len(b)):
        bid = b[o]
        size = struct.unpack("<H", b[o + 1:o + 3])[0]
        if bid == 53 and o + 7 <= len(b):  # MIPI sequence block may have a 32-bit size
            pass
        data = b[o + 3:o + 3 + size]
        if bid == 2 and len(data) >= 5:
            csz = data[4]
            out.append("block 2 (general definitions): child size %d, crt ddc pin %d" % (csz, data[0]))
            for k in range(5, len(data) - csz + 1, csz):
                c = data[k:k + csz]
                dtype = struct.unpack("<H", c[2:4])[0]
                if dtype == 0:
                    continue
                port = DVO_PORTS.get(c[16], "port %d" % c[16])
                aux = AUX.get(c[25], "%#x" % c[25]) if len(c) > 25 else "?"
                out.append("  child handle %#x type %#06x %s ddc pin %#x aux %s flags %#04x %#04x" % (struct.unpack("<H", c[0:2])[0], dtype, port, c[19], aux, c[23] if len(c) > 23 else 0, c[24] if len(c) > 24 else 0))
        else:
            out.append("block %d: %d bytes" % (bid, size))
        o += 3 + size
        if size == 0 and bid == 0:
            break
    return out


TRANS = [("A", 0x60000, 0x60400, 0x70008), ("B", 0x61000, 0x61400, 0x71008), ("C", 0x62000, 0x62400, 0x72008), ("EDP", 0x6F000, 0x6F400, 0x7F008)]
DDI_MODE = {0: "HDMI", 1: "DVI", 2: "DP SST", 3: "DP MST", 4: "FDI"}
CLK_SEL = {0: "LCPLL 2700", 1: "LCPLL 1350", 2: "LCPLL 810", 3: "SPLL", 4: "WRPLL1", 5: "WRPLL2", 7: "none"}


def report(lines):
    regs, hexes, notes = parse(lines)
    r = lambda o: regs.get(o)
    out = []
    for n in notes:
        if not n.startswith("range "):
            out.append(n)
    out.append("--- decoded")
    for name, off in (("PWR_WELL_CTL1 (BIOS)", 0x45400), ("PWR_WELL_CTL2 (driver)", 0x45404), ("PWR_WELL_CTL3", 0x45408), ("PWR_WELL_CTL4 (debug)", 0x4540C)):
        v = r(off)
        if v is not None:
            out.append("%s %08x: request %d, state %d" % (name, v, v >> 31, (v >> 30) & 1))
    v = r(0x130040)
    if v is not None:
        out.append("LCPLL_CTL %08x: %s, %s, cd clock field %d, cd source %s" % (v, "disabled" if v >> 31 else "enabled", "locked" if (v >> 30) & 1 else "not locked", bits(v, 27, 26), "FCLK" if (v >> 21) & 1 else "LCPLL"))
    for name, off in (("SPLL_CTL", 0x46020), ("WRPLL_CTL1", 0x46040), ("WRPLL_CTL2", 0x46060)):
        v = r(off)
        if v is None:
            continue
        if name == "SPLL_CTL":
            out.append("%s %08x: %s, ref %d, freq field %d" % (name, v, "on" if v >> 31 else "off", bits(v, 29, 28), bits(v, 27, 26)))
        else:
            p, n2, r2 = bits(v, 13, 8), bits(v, 23, 16), bits(v, 7, 0)
            out.append("%s %08x: %s, ref %d, p %d n2 %d r2 %d" % (name, v, "on" if v >> 31 else "off", bits(v, 29, 28), p, n2, r2))
    for k, port in enumerate("ABCDE"):
        v = r(0x46100 + 4 * k)
        b = r(0x64000 + 0x100 * k)
        tp = r(0x64040 + 0x100 * k)
        tps = r(0x64044 + 0x100 * k)
        if v is not None:
            out.append("port %s: clock %s (%08x), DDI_BUF_CTL %08x (%s, idle %d), DP_TP_CTL %08x, DP_TP_STATUS %08x" % (port, CLK_SEL.get(v >> 29, "?"), v, b or 0, "on" if (b or 0) >> 31 else "off", ((b or 0) >> 7) & 1, tp or 0, tps or 0))
    for name, base, func, conf in TRANS:
        f = r(func)
        if f is None:
            continue
        h, hb, hs, vt, vb, vs = (r(base + o) or 0 for o in (0, 4, 8, 0xC, 0x10, 0x14))
        src = r(base + 0x1C) or 0
        tcs = r(0x46140 + 4 * "ABC".index(name)) if name in "ABC" else None
        out.append("transcoder %s: DDI_FUNC_CTL %08x (%s, port %s, %s, bpc field %d, lanes field %d), PIPECONF %08x, clock sel %s" % (
            name, f, "on" if f >> 31 else "off", "ABCDE"[bits(f, 30, 28)] if bits(f, 30, 28) < 5 else "?", DDI_MODE.get(bits(f, 26, 24), "?"), bits(f, 22, 20), bits(f, 3, 1), r(conf) or 0, "%08x" % tcs if tcs is not None else "-"))
        out.append("   timings: h %d/%d sync %d-%d blank %d-%d, v %d/%d sync %d-%d blank %d-%d, source %dx%d" % (
            (h & 0xFFFF) + 1, (h >> 16) + 1, (hs & 0xFFFF) + 1, (hs >> 16) + 1, (hb & 0xFFFF) + 1, (hb >> 16) + 1,
            (vt & 0xFFFF) + 1, (vt >> 16) + 1, (vs & 0xFFFF) + 1, (vs >> 16) + 1, (vb & 0xFFFF) + 1, (vb >> 16) + 1, (src >> 16) + 1, (src & 0xFFFF) + 1))
        m1, n1, lm1, ln1 = (r(base + o) or 0 for o in (0x30, 0x34, 0x40, 0x44))
        out.append("   data M/N %08x/%08x, link M/N %08x/%08x" % (m1, n1, lm1, ln1))
    sf = r(0xC2014)
    if sf is not None:
        out.append("SFUSE_STRAP %08x: DDI B %d, C %d, D %d detected" % (sf, (sf >> 2) & 1, (sf >> 1) & 1, sf & 1))
    a = r(0x64000)
    if a is not None:
        out.append("DDI_BUF_CTL_A %08x: port A strap %d, A 4 lanes %d" % (a, a & 1, (a >> 4) & 1))
    for name, b in sorted(hexes.items()):
        if name.startswith("edid-"):
            out.append("%s: %s" % (name, edid_text(bytes(b))))
    op = hexes.get("opregion")
    vbt = hexes.get("vbt-rvda") or (op[0x400:] if op and len(op) > 0x400 else None)
    if vbt:
        out += vbt_text(bytes(vbt))
    return out, regs, hexes


def main(argv):
    outdir = None
    if "--out" in argv:
        i = argv.index("--out")
        outdir = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    n = 0
    for path in argv:
        text = open(path, "rb").read().decode("latin-1")
        for blk in blocks(text):
            n += 1
            out, regs, hexes = report(blk)
            print("==== %s, block %d (%d lines)" % (path, n, len(blk)))
            print("\n".join(out))
            if outdir:
                d = os.path.join(outdir, "block%d" % n)
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, "regs.txt"), "w") as f:
                    for o in sorted(regs):
                        f.write("%06x %08x\n" % (o, regs[o]))
                for name, b in hexes.items():
                    open(os.path.join(d, name + ".bin"), "wb").write(bytes(b))
    if n == 0:
        print("no [igfx] probe block found")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
