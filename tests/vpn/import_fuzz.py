"""w28-v review 2 (W1): hostile OpenVPN/WireGuard files against hydra-vpn-import check;
every case must be refused (exit 0: none taken). Usage: import_fuzz.py PATH-TO-hydra-vpn-import"""
import subprocess, sys
IMP = sys.argv[1]
def chk(kind, data):
    r = subprocess.run([sys.executable, IMP, "check", kind], input=data, capture_output=True)
    return r.returncode
base = b"client\nremote 1.2.3.4 1194\n"
good = base + b"<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n"
bad = []
assert chk("openvpn", good) == 0, "good refused"
assert chk("openvpn", good.replace(b"\n", b"\r\n")) == 0, "crlf refused"
cases = {
 "close-tag prefix": base + b"<ca>\n</ca> x\nplugin /tmp/evil.so\n<ca>\n</ca>\n",
 "close-tag prefix tab": base + b"<ca>\n\t</ca>\tx\nplugin /tmp/evil.so\n<ca>\n</ca>\n",
 "close-tag other": base + b"<ca>\n</cert>\nplugin /tmp/evil.so\n</ca>\n",
 "long block line": base + b"<ca>\n" + b"A"*255 + b"\n</ca>\nroute-up /tmp/evil.sh\n</ca>\n",
 "long top line": base + b"verb 3 " + b" "*260 + b"plugin /tmp/e.so\n",
 "long comment": base + b"#" + b"x"*300 + b"\n",
 "NUL": base + b"verb 3\x00\nplugin x\n",
 "NUL in block": base + b"<ca>\nAA\x00\n</ca>\n",
 "formfeed": base + b"verb 3\x0c<ca>\nplugin /x.so\n</ca>\n",
 "vt": base + b"<ca>\x0b\nplugin /x\n</ca>\n",
 "u2028": base + "verb 3\u2028<ca>\n".encode() + b"plugin /x\n</ca>\n",
 "nel": base + "verb 3\u0085x\n".encode(),
 "lone CR": base + b"verb 3\rplugin /x.so\n",
 "bad utf8": base + b"verb \xff\n",
 "quoted directive": base + b'"plugin" /x.so\n',
 "backslash": base + b"pl\\ugin /x.so\n",
 "lt outside": base + b"verb 3 <ca>\n",
 "lt in block": base + b"<ca>\n<cert>\n</ca>\n",
 "unclosed": base + b"<ca>\nAAA\n",
 "plugin": base + b"plugin /x.so\n",
 "setenv opt plugin": base + b"setenv opt plugin /x.so\n",
}
for k, v in cases.items():
    if chk("openvpn", v) == 0:
        bad.append(k)
wg = b"[Interface]\nPrivateKey = " + b"A"*43 + b"=\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + b"Q"*43 + b"=\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n"
assert chk("wg", wg) == 0, "good wg refused"
wcases = {
 "wg postup": wg + b"[Interface]\nPostUp = touch /x\n",
 "wg vt": wg.replace(b"Address = 10.0.0.2/32", b"Address = 10.0.0.2/32\x0bPostUp = x"),
 "wg NUL": wg + b"# \x00\n",
 "wg cr inside": wg.replace(b"Address = 10.0.0.2/32", b"Address = 10.0.0.2/32\rPostUp = x"),
 "wg long": wg + b"# " + b"x"*300 + b"\n",
}
for k, v in wcases.items():
    if chk("wg", v) == 0:
        bad.append(k)
import random
rnd = random.Random(2826)
ws = [b"", b" ", b"\t", b"  \t "]
n_rand = 0
for i in range(300):
    pre, mid = rnd.choice(ws), rnd.choice(ws)
    junk = rnd.choice([b"x", b">", b" x", b"\tx", b"a", b"<", b"/", b"ca>"])
    tag = rnd.choice([b"</ca>", b"</ca", b"</c", b"</ca >", b"</CA>"])
    v = base + b"<ca>\n" + pre + tag + mid + junk + b"\nplugin /tmp/evil.so\n<ca>\n</ca>\n"
    n_rand += 1
    if chk("openvpn", v) == 0:
        bad.append("random close tag %r" % (pre + tag + mid + junk))
for L in range(248, 262):
    for where in ("top", "block", "comment"):
        n_rand += 1
        if where == "top":
            v = base + b"verb 3 " + b"#" * (L - 7) + b"\n"
        elif where == "block":
            v = base + b"<ca>\n" + b"A" * L + b"\n</ca>\n"
        else:
            v = base + b"#" + b"x" * (L - 1) + b"\n"
        if (chk("openvpn", v) == 0) != (L <= 253):
            bad.append(f"length {L} in {where}: {'accepted' if L > 253 else 'refused'}")
for c in list(range(0, 9)) + [11, 12] + list(range(14, 32)) + [127]:
    n_rand += 1
    v = base + b"<ca>\nAA" + bytes([c]) + b"\n</ca>\n"
    if chk("openvpn", v) == 0:
        bad.append(f"control 0x{c:02x} in a block")
print("accepted (should be refused):", bad or "none", f"of {len(cases)+len(wcases)+n_rand}")
sys.exit(1 if bad else 0)
