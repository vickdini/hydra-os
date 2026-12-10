# Writes a minimal static i386 ELF that prints "HELLO32" via int 0x80 and exits 0.
import struct, sys
base = 0x08048000
msg = b"HELLO32\n"
hdr = 52 + 32
code_off = hdr
# mov eax,4; mov ebx,1; mov ecx,msg; mov edx,len; int 0x80; mov eax,1; xor ebx,ebx; int 0x80
code_len = 5+5+5+5+2+5+2+2
msg_addr = base + code_off + code_len
code = (b"\xb8" + struct.pack("<I", 4) + b"\xbb" + struct.pack("<I", 1) +
        b"\xb9" + struct.pack("<I", msg_addr) + b"\xba" + struct.pack("<I", len(msg)) +
        b"\xcd\x80" + b"\xb8" + struct.pack("<I", 1) + b"\x31\xdb" + b"\xcd\x80")
assert len(code) == code_len
body = code + msg
size = hdr + len(body)
eh = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\0" * 8
eh += struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, base + code_off, 52, 0, 0, 52, 32, 1, 0, 0, 0)
ph = struct.pack("<IIIIIIII", 1, 0, base, base, size, size, 5, 0x1000)
open(sys.argv[1], "wb").write(eh + ph + body)
