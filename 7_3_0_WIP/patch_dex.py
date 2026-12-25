"""Rebuild dexGzipB64 in root_adb_payload.js from root_adb.dex + myroot_s1/s2.bin.

    python patch_dex.py          # write root_adb_patched.dex + update payload JS
    python patch_dex.py --check  # verify payload == sources, write nothing

myroot_v267_final.c is the source of truth for stage2: after editing it,
recompile myroot.elf + myroot_s1.bin + myroot_s2.bin (see HANDOFF.md), then
run this script so the payload and binaries stay in sync. Never hand-edit
dexGzipB64: the next run here would overwrite it.
"""
import os, struct, gzip, base64, re, sys

CHECK = '--check' in sys.argv[1:]

HERE = os.path.dirname(os.path.abspath(__file__))
DEX = os.path.join(HERE, 'root_adb.dex')
OUT = os.path.join(HERE, 'root_adb_patched.dex')
# blob offset X maps to dex offset X - 0xAF8  (found empirically)
M = 0xAF8

d = bytearray(open(DEX,'rb').read())

def movz_x8(imm16):
    return 0xD2800000 | (imm16 << 5) | 8          # mov x8, #imm
def movk_x8(imm16, shift):
    return 0xF2800008 | ((shift//16) << 21) | (imm16 << 5)  # movk x8, #imm, lsl #shift

CONTROL = False   # True = v=g control build (kfound dump only, no MYROOT)

patches = []
if CONTROL:
    # v=g control: sig patches + kfound window dump only
    patches = [
        (0x5588, movz_x8(0x2809)),
        (0x5590, movk_x8(0x14, 32)),
        (0x55d0, 0xEB08011F),
        (0x55fc, 0xF9445821),
        (0x5600, 0x52A00402),
    ]
else:
    STUB = False
    # piecewise chunk map: blob offset -> dex offset
    CHUNKS = [
        (0x0000,0x0ed8,0x400),(0x0400,0x1300,0x400),(0x0800,0x40b8,0x400),
        (0x0c00,0x6e70,0x403),(0x1003,0x94e7,0x3fd),(0x1400,0x990c,0x400),
        (0x1800,0x9d34,0x400),(0x1c00,0xa15c,0x400),(0x2000,0xa584,0x400),
        (0x2400,0xa9ac,0x400),(0x2800,0x1728,0x400),(0x2c00,0x1b50,0x400),
        (0x3000,0x1f78,0x400),(0x3400,0x23a0,0x400),(0x3800,0x27c8,0x400),
        (0x3c00,0x2bf0,0x400),(0x4000,0x2f84,0x34),(0x4034,0x304c,0x3cc),
        (0x4400,0x3440,0x400),(0x4800,0x3868,0x400),(0x4c00,0x3c90,0x400),
        (0x5000,0x44e0,0x400),(0x5400,0x4908,0x400),(0x5800,0x4d30,0x403),
        (0x5c03,0x515b,0x3fd),(0x6000,0x5580,0x400),(0x6400,0x59a8,0x400),
        (0x6800,0x5dd0,0x400),(0x6c00,0x61f8,0x400),(0x7000,0x6620,0x400),
        (0x7400,0x6698,0x34),(0x7434,0x6a7c,0x3cc),(0x7800,0x7298,0x400),
        (0x7c00,0x76c0,0x403),(0x8003,0x7aeb,0x3fd),(0x8400,0x7f10,0x400),
        (0x8800,0x8338,0x400),(0x8c00,0x8760,0x400),(0x9000,0x8b88,0x400),
        (0x9400,0x8fb0,0x400),(0x9800,0x93d8,0xe4),
    ]
    def dx(off):
        for bs, ds, ln in CHUNKS:
            if bs <= off < bs+ln:
                return ds + (off - bs)
        raise ValueError(f'no chunk for blob off {off:#x}')
    # MYROOT falls through at 0x543c (after submit+mremap) — no hook needed
    patches = []
    if STUB:
        # stub: write(1,"MROOT!\n") ; replay orig insn@0x0 ; b #0x4
        stub = struct.pack('<7I',
            0x52800020,                    # mov w0,#1
            0x10000000 | ((0x18>>2)<<5)|1, # adr x1, msg (0x541c-0x5404=0x18 -> immhi=6)
            0x528000E2,                    # mov w2,#7
            0x52800808,                    # mov w8,#0x40
            0xD4000001,                    # svc #0
            0xE923B96D,                    # stp d9,d8,[sp,#-0x70]!  (orig insn @0x0)
            0x14000000 | (((0x4 - 0x5418) >> 2) & 0x3ffffff),  # b #0x4
        ) + b'MROOT!\n\0'
        d[dx(0x5400):dx(0x5400)+len(stub)] = stub
        print(f'injected stub {len(stub)}B at blob 0x5400')
    else:
        s1 = open(os.path.join(HERE, 'myroot_s1.bin'), 'rb').read()
        s2 = open(os.path.join(HERE, 'myroot_s2.bin'), 'rb').read()
        d[dx(0x543c):dx(0x543c)+len(s1)] = s1
        # s2 may cross chunk boundaries -> write per mapped byte
        for i in range(len(s2)):
            d[dx(0x6000 + i)] = s2[i]
        print(f'injected s1 {len(s1)}B at 0x543c (dex 0x{dx(0x543c):x}), s2 {len(s2)}B at 0x6000 (dex 0x{dx(0x6000):x}..0x{dx(0x6000+len(s2)-1):x})')

for off, val in patches:
    d[dx(off):dx(off)+4] = struct.pack('<I', val)
    print(f'patched blob@0x{off:04x} (dex 0x{dx(off):04x}) -> {val:08x}')

# fix dex header: signature=SHA1(d[0x20:]) @ 0x0C, checksum=adler32(d[0x0C:]) @ 0x08
import hashlib, zlib
d[0x0C:0x20] = hashlib.sha1(bytes(d[0x20:])).digest()
d[0x08:0x0C] = struct.pack('<I', zlib.adler32(bytes(d[0x0C:])) & 0xffffffff)
# rebuild payload: gzip -9 + b64 -> dexGzipB64 in root_adb_payload.js
gz = gzip.compress(bytes(d), compresslevel=9, mtime=0)
b64 = base64.b64encode(gz).decode()
payload_path = os.path.join(HERE, 'root_adb_payload.js')
with open(payload_path, encoding='utf-8', newline='') as f:
    pj = f.read()
pm = re.search(r'dexGzipB64:\s*"([^"]*)"', pj)
if not pm:
    raise SystemExit('dexGzipB64 not found in root_adb_payload.js')

if CHECK:
    # Verify the checked-in payload DEX is exactly what the checked-in
    # binaries produce; write nothing. Catches hand-edits to dexGzipB64 (or
    # an s2 binary not rebuilt from myroot_v267_final.c) before a later
    # `python patch_dex.py` silently reverts them.
    try:
        cur = gzip.decompress(base64.b64decode(pm.group(1)))
    except Exception as e:
        raise SystemExit(f'OUT OF SYNC: dexGzipB64 in root_adb_payload.js does not decode ({e})')
    if cur == bytes(d):
        print(f'sync OK: root_adb_payload.js matches root_adb.dex + myroot_s1/s2.bin (dex {len(d)}B)')
        sys.exit(0)
    ndiff = sum(a != b for a, b in zip(cur, bytes(d))) + abs(len(cur) - len(d))
    raise SystemExit(
        f'OUT OF SYNC: root_adb_payload.js differs from root_adb.dex + '
        f'myroot_s1/s2.bin ({ndiff} byte(s); dex {len(cur)}B vs {len(d)}B).\n'
        'Run "python 7_3_0_WIP/patch_dex.py" to regenerate the payload; if '
        'myroot_v267_final.c changed, rebuild myroot_s1/s2.bin first.')

open(OUT,'wb').write(d)
pj2, n = re.subn(r'dexGzipB64:\s*"[^"]*"', 'dexGzipB64: "%s"' % b64, pj)
if n != 1:
    raise SystemExit('dexGzipB64 not found in root_adb_payload.js')
with open(payload_path, 'w', encoding='utf-8', newline='') as f:
    f.write(pj2)
print('payload updated, gz+b64 len', len(b64))
