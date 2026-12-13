import secrets, subprocess
from etekcity_esf551_ble.efsa591s import protocol as a5
MAC = "CF:E9:06:00:00:01"  # any MAC works for the simulation
p=subprocess.Popen(["./harness"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
def cmd(l):
    p.stdin.write(l+"\n"); p.stdin.flush(); o=[]
    while (x:=p.stdout.readline().strip())!="END": o.append(x)
    return o
cmd(f"MAC {MAC}")
def handshake():
    kx=a5.parse_frame(bytes.fromhex(cmd("START 1797047000 246")[0].split()[1])).payload
    d=int.from_bytes(kx[12:14],"little"); e=kx[14]; f=int.from_bytes(kx[15:17],"little")
    s=7; h=pow(e,s,d); key=a5.derive_key(pow(f,s,d),MAC)
    out=cmd("RX "+a5.build_frame(1,0x4201,bytes([0,6])+a5.reversed_mac_bytes(MAC)+h.to_bytes(2,"little"),0).hex())
    vf=a5.parse_frame(bytes.fromhex([l for l in out if l.startswith("TX")][0].split()[1]))
    iv=a5._pkcs7_unpad(a5._aes_cbc_decrypt(key,bytes(16),vf.payload))[8:24]
    return key,iv
def live(key,iv,kg):
    pt=int(round(kg*1000)).to_bytes(3,"little")+bytes(13)
    return cmd("RX "+a5.build_frame(2,0x4421,a5._aes_cbc_encrypt(key,iv,a5._pkcs7_pad(pt)),1).hex())
fails=0
# A: user's real sequence, then step off -> fallback 100.4
key,iv=handshake(); outs=[]
for kg in [102.9,100.1,100.2,100.3,100.4,100.4,100.4,100.4,0.0]: outs+=live(key,iv,kg)
st=[l for l in outs if l.startswith("STEPOFF")]; ok=st==["STEPOFF 100.4"]; fails+=not ok; print("A step-off fallback", "PASS" if ok else f"FAIL {st}")
print("  sample log:", [l for l in outs if "live" in l][-2:])
# B: result frame arrives -> no fallback
key,iv=handshake(); outs=[]
for kg in [80.0,80.0,80.0,80.0]: outs+=live(key,iv,kg)
pt=bytes(22)+(80000).to_bytes(3,"little")+((232<<16)|0x300).to_bytes(4,"little")+bytes(9)
outs+=cmd("RX "+a5.build_frame(3,0x4422,a5._aes_cbc_encrypt(key,iv,a5._pkcs7_pad(pt)),1).hex())
outs+=live(key,iv,0.0)
ok=not any(l.startswith("STEPOFF") for l in outs) and any(l.startswith("RESULT 80 500") for l in outs); fails+=not ok; print("B result suppresses fallback", "PASS" if ok else f"FAIL {outs}")
# C: scale sleeps (disconnect) while weight stable -> take_pending returns it once
key,iv=handshake()
for kg in [75.5,75.5,75.5]: live(key,iv,kg)
a=cmd("PENDING")[0]; b=cmd("PENDING")[0]; ok=(a=="PENDING 75.5" and b=="PENDING 0"); fails+=not ok; print("C disconnect flush", "PASS" if ok else f"FAIL {a} {b}")
# D: unsettled bounce (<3 equal frames) -> no fallback
key,iv=handshake(); outs=[]
for kg in [50.0,60.0,0.0]: outs+=live(key,iv,kg)
ok=not any(l.startswith("STEPOFF") for l in outs); fails+=not ok; print("D no fallback without settling", "PASS" if ok else "FAIL")
print("FAILURES:",fails)
