"""Interop test: the C++ port (efsc651.h, via ./harness) against the etekcity_esf551_ble Python library.

Python plays the scale with the library's own protocol code; the C++ plays the ESP32.

    pip install etekcity_esf551_ble
    g++ -std=c++17 harness.cpp -lmbedcrypto -o harness   # needs libmbedtls-dev
    python interop_test.py
"""

import os
import random
import secrets
import subprocess
import time
from unittest import mock

from etekcity_esf551_ble.efsa591s import protocol as a5
from etekcity_esf551_ble.efsc651 import protocol as c651

MAC = "CF:E9:06:00:00:01"
failures = 0


def start():
    proc = subprocess.Popen(["./harness"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=dict(os.environ))
    return proc


def cmd(proc, line):
    proc.stdin.write(line + "\n")
    proc.stdin.flush()
    out = []
    while (l := proc.stdout.readline().strip()) != "END":
        out.append(l)
    return out


def check(name, ok, detail=""):
    global failures
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {detail}"))
    failures += not ok


def chunks(b, n):
    return [b[i : i + n] for i in range(0, len(b), n)]


os.environ["TZ"] = "America/New_York"
time.tzset()
p = start()
assert cmd(p, f"MAC {MAC}") == ["OK"]

# 1. KEY_EXCHANGE frames byte-identical to the library
primes_d = [n for n in range(40000, 46341) if a5._is_prime(n)]
primes_e = [n for n in range(10, 101) if a5._is_prime(n)]
bad = None
for _ in range(50):
    d, e, g = random.choice(primes_d), random.choice(primes_e), random.randint(5, 20)
    dh = a5.DHParams(d=d, e=e, g=g, f=pow(e, g, d))
    ts, tz, seq = random.randint(1_700_000_000, 1_900_000_000), random.choice([0xF6, 0xF8, 0, 0x0B]), random.randint(0, 255)
    with mock.patch.object(a5.time, "time", return_value=ts), mock.patch.object(a5, "_tz_byte", return_value=tz):
        py = a5.build_key_exchange(seq, MAC, dh).hex()
    cc = cmd(p, f"KX {seq} {ts} {tz} {d} {e} {dh.f}")[0].split()[1]
    if py != cc:
        bad = (py, cc)
        break
check("key exchange frames match library (50 cases)", bad is None, str(bad))

# 2. key derivation
shared = [0, 1, 12345, 46339] + [random.randint(0, 46340) for _ in range(50)]
check("derive_key matches library (54 cases)", all(cmd(p, f"KEY {s}")[0].split()[1] == a5.derive_key(s, MAC).hex() for s in shared))

# 3. timezone byte (America/New_York)
check("tz byte EST = 0xF6", cmd(p, "TZ 1797000000")[0] == "TZB 246")
check("tz byte EDT = 0xF8", cmd(p, "TZ 1783000000")[0] == "TZB 248")

# 4. full handshake, live frame, status frame, result frame; Python plays the scale
ok_all, detail = True, ""
for trial in range(20):
    kx = bytes.fromhex(cmd(p, "START 1797047000 246")[0].split()[1])
    pl = a5.parse_frame(kx).payload
    d, e, f = int.from_bytes(pl[12:14], "little"), pl[14], int.from_bytes(pl[15:17], "little")
    s = secrets.randbelow(30) + 5
    h, scale_shared = pow(e, s, d), pow(f, s, d)
    resp = a5.build_frame(0x51, a5.OPCODE_KEY_EXCHANGE, bytes([0, 6]) + a5.reversed_mac_bytes(MAC) + h.to_bytes(2, "little"), 0)
    out = sum((cmd(p, f"RX {c.hex()}") for c in chunks(resp, 7)), [])
    tx = [l.split()[1] for l in out if l.startswith("TX ")]
    vf = a5.parse_frame(bytes.fromhex(tx[0]))
    key = a5.derive_key(scale_shared, MAC)
    inner = a5._pkcs7_unpad(a5._aes_cbc_decrypt(key, bytes(16), vf.payload))
    verify_ok = (sum(kx) & 0xFF) == 0xFF and vf.opcode == 0x4202 and inner[0] == 0x0C and inner[1:7] == a5.reversed_mac_bytes(MAC) and inner[7] == 16
    iv = inner[8:24]
    grams, imp = random.randint(40000, 150000), random.randint(300, 900)
    b = min(((imp * 2) // 256) * 256, 0xF00)
    enc = ((imp * 2 - b) << 16) | b
    pt = bytes(22) + grams.to_bytes(3, "little") + enc.to_bytes(4, "little") + (1797047000).to_bytes(4, "little") + bytes(5)
    stream = (
        a5.build_frame(0x52, 0x4421, a5._aes_cbc_encrypt(key, iv, a5._pkcs7_pad(grams.to_bytes(3, "little") + bytes(13))), 1)
        + a5.build_frame(0x53, 0x4420, b"\x00\x01", 0)
        + a5.build_frame(0x54, 0x4422, a5._aes_cbc_encrypt(key, iv, a5._pkcs7_pad(pt)), 1)
    )
    out = sum((cmd(p, f"RX {c.hex()}") for c in chunks(stream, 20)), [])
    res = [l.split() for l in out if l.startswith("RESULT ")]
    lib = c651.parse_result(pt)
    if not (verify_ok and res and abs(float(res[0][1]) - lib.weight_kg) < 0.006 and int(res[0][2]) == (lib.impedance or -1) and res[0][3] == pt.hex()):
        ok_all, detail = False, f"trial {trial}: {out}"
        break
check("handshake + decrypt + parse match library (20 trials, fragmented)", ok_all, detail)

# 5. impedance decoder vs library
cases = [bytes(25) + b"\xff\xff\xff\x00" + bytes(8), bytes(20)] + [bytes(25) + secrets.token_bytes(4) + bytes(8) for _ in range(5000)]
for _ in range(2000):
    imp = secrets.randbelow(1100) + 150
    total = imp * 2 + secrets.randbelow(2)
    b = min((total // 256) * 256, 0xF00)
    if 0 <= total - b <= 255:
        cases.append(bytes(25) + (((total - b) << 16) | b).to_bytes(4, "little") + bytes(8))
mism = sum(int(cmd(p, "IMP " + c.hex())[0].split()[1]) != (c651.decode_impedance(c) or -1) for c in cases)
check(f"impedance decoder matches library ({len(cases)} cases)", mism == 0, f"{mism} mismatches")

p.terminate()
print("FAILURES:", failures)
raise SystemExit(1 if failures else 0)
