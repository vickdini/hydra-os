"""Turns `strace -e write=all -e read=all -xx` dumps of netlink calls into fixture lines:
`> HEX` (a datagram sent) and `< HEX` (one received), in order (w26-k host tests).
Usage: python strace2fix.py DUMP.txt > FIX.txt   (or --show to print decoded messages)"""
import re, sys, struct

def datagrams(path):
    out = []
    cur = None
    for line in open(path, encoding="latin-1"):
        m = re.match(r"^\d+\s+(sendto|sendmsg|recvmsg|recvfrom)\((\d+)", line)
        if m:
            if cur and cur[2]:
                out.append(cur)
            cur = [">" if m.group(1).startswith("send") else "<", int(m.group(2)), bytearray()]
            continue
        m = re.match(r"^ \| [0-9a-f]{5}  ", line)
        if m and cur is not None:
            cur[2] += bytes.fromhex(line[10:58].replace(" ", ""))
    if cur and cur[2]:
        out.append(cur)
    return out

def attrs(b, depth, nested_types):
    o = 0
    res = []
    while o + 4 <= len(b):
        l, t = struct.unpack_from("<HH", b, o)
        if l < 4:
            break
        d = b[o + 4:o + l]
        res.append((t & 0x3fff, d))
        o += (l + 3) & ~3
    return res

def show(b, ind="  "):
    o = 0
    while o + 16 <= len(b):
        l, ty, fl, seq, pid = struct.unpack_from("<IHHII", b, o)
        body = b[o + 16:o + l]
        print(f"{ind}msg len={l} type={ty>>8}:{ty&0xff} flags={fl:#x} seq={seq}", end="")
        if ty == 2 and len(body) >= 4:
            print(f" error={struct.unpack_from('<i', body)[0]}")
        elif len(body) >= 4:
            print(f" fam={body[0]} res={body[2]<<8|body[3]}")
            dump_attrs(body[4:], ind + "  ")
        else:
            print()
        if l < 16:
            break
        o += (l + 3) & ~3

def dump_attrs(b, ind):
    for t, d in attrs(b, 0, None):
        s = d.split(b"\0")[0]
        txt = s.decode() if s and all(32 <= c < 127 for c in s) and (len(d) - len(s)) <= 4 else ""
        print(f"{ind}[{t}] {d.hex()} {txt!r}" if txt else f"{ind}[{t}] {d.hex()}")
        if len(d) >= 4 and struct.unpack_from("<H", d)[0] <= len(d) and struct.unpack_from("<H", d)[0] >= 4 and not txt and len(d) > 8:
            l0 = struct.unpack_from("<H", d)[0]
            if (l0 + 3) & ~3 <= len(d) + 3:
                dump_attrs(d, ind + "    ")

if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--show"]
    for d, fd, b in datagrams(args[0]):
        if "--show" in sys.argv:
            print(f"{d} fd{fd} {len(b)} bytes")
            show(bytes(b))
        else:
            print(f"{d} {fd} {bytes(b).hex()}")
