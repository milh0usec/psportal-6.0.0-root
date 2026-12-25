# PS Portal 7.3.0 Root Exploit — Handoff Guide

**Status:** ROOT + ADB + LAUNCHER AUTOMÁTICO validados em **PS Portal 6.0.0**
(2026-12-25, `--fw73 --apk`); ver `VALIDATION_6_0_0.md` e logs em
`build/validation/`.

> **Sync rule (this repo):** `myroot_v267_final.c` is the current stage2 source
> (its child command ends with `sh rc.sh`, written by `root_adb.js`). After
> editing it, rebuild `myroot.elf` / `myroot_s1.bin` / `myroot_s2.bin`, then run
> `python patch_dex.py` to regenerate `dexGzipB64` in `root_adb_payload.js`.
> Never hand-edit `dexGzipB64`: the next `patch_dex.py` run overwrites it.
> `python patch_dex.py --check` verifies payload == `root_adb.dex` + s1/s2
> without writing, and `tools/build_and_flash.py --fw73` runs that check before
> staging, aborting on drift.
>
> **Sem clang/LLVM neste PC (2026-12-25):** `myroot_s2.bin` e `myroot.elf` foram
> patchados in-place: `0x460` do s2 (ELF `0x6460`) `str wzr` (`0xb901611f`) ->
> `strb wzr` (`0x3905811f`); `pad[6]` em `0x68c` teve o 1º byte `0x01` -> `0x0b`
> para manter **b64=30580**. `myroot_v267_final.c` foi atualizado para casar
> (`volatile u8*`, `pad[6]={0x0b,0x01,0x01,0x01,0x01,0x01}`) e
> `patch_dex.py --check` passa. Se recompilar com clang, conferir que o store
> continua `strb` e que o b64 segue 30580.

## Validação 6.0.0 e correções críticas (2026-12-25)

- **SELinux — escrever 1 byte (`strb`), não 4 (`str`).** `struct selinux_state`
  é `__randomize_layout`; o endereço físico `0x42cbd8b8` é o byte de enforcing
  neste kernel (verificado: `getenforce` -> `Permissive`). O write antigo
  `*(u32*)0x42cbd8b8 = 0` também zerava `checkreqprot`/`initialized`: o `dmesg`
  acusava `SELinux: security_sid_to_context_core: called before initial
  load_policy on unknown SID`, arquivos novos ficavam sem rótulo e o
  PackageManager falhava em `Failed to restorecon` / `Failed rename`
  (`INSTALL_FAILED_INSUFFICIENT_STORAGE: Failed rename`). O correto é
  `*(volatile u8*)0x42cbd8b8 = 0` (`strb wzr`), mantendo a policy inicializada.
  Não foi necessário `+1`; validar sempre com `getenforce` + `ls -Z`.
- **`Can't find service: package/activity` + `PMRC=20` não é queda do
  `system_server`.** O `rc.sh` herda `u:r:usbd:s0` do stage2 e o
  `servicemanager` nega `service_manager find` para `package_service`/
  `activity_service` a esse domínio (checagem userspace mesmo com kernel
  Permissive): `avc: denied { find } ... name=package scontext=u:r:usbd:s0
  tcontext=u:object_r:package_service:s0 tclass=service_manager permissive=0`.
  O `adb shell` roda em `u:r:shell:s0` (permitido). **Fix:** o `rc.sh` gerado
  por `tools/build_and_flash.py` começa com
  `echo -n u:r:shell:s0 > /proc/self/attr/current` antes de `pm`/`am`; no fim
  volta para `adbd` (setprop `service.adb.tcp.port 5555`) e `usbd`
  (`setprop ctl.restart adbd`).
- **APK do launcher em `/data/local/tmp/l.apk`.** `pm install` recusa caminho
  no diretório privado do qmaster (`Unable to open file ... Consider using a
  file under /data/local/tmp/`). O `rc.sh` baixa para `/data/local/tmp/l.apk`
  com `chmod 644`; `DLRC` captura o exit real do `curl` (`R=$?` antes do
  `chmod`).
- **Cadeia que funciona na 6.0.0 é a 7.3.0 (`--fw73 --apk`).** A `--apk`
  (5.1.0, DEX 59692) não rootou a 6.0.0 no teste (sem `/launcher.apk`, sem ADB).
- **HOME role:** `cmd package set-home-activity` retornou `Success` mas não
  mudou o resolver; o que funciona é
  `cmd role add-role-holder android.app.role.HOME dev.vulcanlauncher` (persiste
  após reboot). No hardware, **Share** dispara o HOME intent (volta ao Vulcan);
  **PS/Home** é tratado pelo stack Sony/qmaster.
- Teste automático validado (build 04:21:12): `SHELL_OK`, `GET /launcher.apk`,
  exfil `/rb` com `FORBID=1 DLRC=0 SIZE=883875 Success PMRC=0 ... AMRC=0`,
  Vulcan em primeiro plano e ADB 5555 sem intervenção manual. Detalhes em
  `VALIDATION_6_0_0.md`.
- **Robustez (build 04:45:34):** rc.sh espera o `package` service (até 15 s) e
  tenta `pm install` até 3× (2 s entre tentativas) antes do fallback `cmd
  package install -S`; o write do rc.sh é chunked (<0x700 por `runShellCmd`).
  O pós-exploit do JS foi enxuto: `sleep 12` + 5 greps + getprop do port
  (removidos ~60 `runShellCmd` de diagnóstico; `/rb` do rc.sh é a telemetria
  principal). Com o Vulcan abrindo via `am start`, o WebView do Qmaster vai
  para segundo plano e “Done” não é pintado — o frame “Jailbreaking” até o
  Vulcan assumir é esperado; sucesso = Vulcan foreground + ADB 5555 + `/rb`.
  Cold boots: **2/3 PASS**; o fail (#2) foi landing nativo (`s2=1`, sem root,
  sem `/launcher.apk`/ADB) — reiniciar o Portal e repetir.

---

## Files in This Folder

| File | Purpose |
|------|---------|
| `myroot_v229_clean.c` | Clean v229 exploit source. This is the file you edit. |
| `myroot_v200_template.c` | FROZEN known-working base template. **DO NOT MODIFY.** Compare against this if things break. |
| `myroot.ld` | Linker script. Stage1 at 0x543c, stage2 at 0x6000. **DO NOT MODIFY.** |
| `root_adb.dex` | Original unpatched DEX. Build scripts inject s1/s2 into this. **DO NOT MODIFY.** |
| `patch_dex.py` | Build script. Injects s1+s2 into DEX, gzips, base64-encodes, writes payload JS (`--check` verifies sync, writes nothing). |
| `HANDOFF.md` | This file. |

## Files in the Live Project (C:\Users\Owner\psportal-root\)

| File | Purpose |
|------|---------|
| `myroot\myroot.c` | **LIVE exploit source** — this is what gets compiled and deployed |
| `myroot\myroot.ld` | Linker script (same as this folder's copy) |
| `myroot\myroot_s1.bin` | Compiled stage1 binary (output of build) |
| `myroot\myroot_s2.bin` | Compiled stage2 binary (output of build) |
| `serve_www\index.html` | HTML page served to Portal. Has cache-bust version strings |
| `serve_www\root_adb_payload.js` | Contains `dexGzipB64` (the patched DEX) + `adbPubKey` (user's ADB key) |
| `serve_www\root_adb.js` | JS post-exploit: DEX upload, launch, ADB key write, log exfil |
| `serve_www\root_ui.js` | UI/button code. Usually no changes needed |
| `serve_www\v8prim.js` | V8 exploit primitives. **DO NOT MODIFY.** |
| `scripts\pspp_server.py` | The server. Provides DNS/SNTP/HTTP/HTTPS to the Portal |
| `scripts\exfil_rb.bin` | Exploit output log (native code markers append here) |
| `scripts\access.log` | Server access log (HTTP requests from Portal) |
| `root_adb.dex` | Original unpatched DEX (master copy at project root) |

---

## How to Build and Deploy

### Prerequisites
- **Clang 21+**: `C:\Program Files\LLVM\bin\clang.exe` (with aarch64-linux-gnu target)
- **Python 3**: For patch_dex.py and pad search
- **Server running**: `python scripts\pspp_server.py --root .. --gw 192.168.137.1`

### Build Steps (run from `psportal-root\myroot\`)

```powershell
# 1. Compile
& "C:\Program Files\LLVM\bin\clang.exe" --target=aarch64-linux-gnu -ffreestanding -nostdlib -Os -fno-builtin -c myroot.c -o myroot.o

# 2. Link
& "C:\Program Files\LLVM\bin\ld.lld.exe" -T myroot.ld myroot.o -o myroot.elf

# 3. Extract stage1 binary
& "C:\Program Files\LLVM\bin\llvm-objcopy.exe" -O binary --only-section=.text.s1 myroot.elf myroot_s1.bin

# 4. Extract stage2 binary (includes .rodata, .data, .bss, .pad)
& "C:\Program Files\LLVM\bin\llvm-objcopy.exe" -O binary --only-section=".text.s2" --only-section=".rodata" --only-section=".data" --only-section=".bss" myroot.elf myroot_s2.bin

# 5. Patch DEX and update payload JS
python -I ..\scripts\patch_dex.py
# This prints the b64 length. See PADDING section below.
```

### Deploy (after build)

```powershell
# 6. Bump cache-bust version in BOTH lines of serve_www\index.html
#    Change ?v=YYYYMMDD_vNNN to a new value in BOTH script tags:
#      <script src="/root_adb_payload.js?v=20261224v229d3"></script>
#      <script src="/root_adb.js?v=20261224v229d3"></script>
#    BOTH MUST MATCH or Portal serves mismatched old+new files.

# 7. On the Portal: navigate AWAY from exploit page, then navigate BACK
#    Portal browser aggressively caches JS. Navigate away forces re-fetch.

# 8. Press "Jailbreak" button on Portal
```

### One-Shot Build+Deploy Script (inline Python, no patch_dex.py needed)

If patch_dex.py fails on `assert pj2 != pj` (payload already matches), use this:

```powershell
cd C:\Users\Owner\psportal-root\myroot
& "C:\Program Files\LLVM\bin\clang.exe" --target=aarch64-linux-gnu -ffreestanding -nostdlib -Os -fno-builtin -c myroot.c -o myroot.o
& "C:\Program Files\LLVM\bin\ld.lld.exe" -T myroot.ld myroot.o -o myroot.elf
& "C:\Program Files\LLVM\bin\llvm-objcopy.exe" -O binary --only-section=.text.s1 myroot.elf myroot_s1.bin
& "C:\Program Files\LLVM\bin\llvm-objcopy.exe" -O binary --only-section=".text.s2" --only-section=".rodata" --only-section=".data" --only-section=".bss" myroot.elf myroot_s2.bin
python -I -c @"
import struct,gzip,base64,re,hashlib,zlib
d=bytearray(open(r'C:\Users\Owner\psportal-root\root_adb.dex','rb').read())
CHUNKS=[(0x0000,0x0ed8,0x400),(0x0400,0x1300,0x400),(0x0800,0x40b8,0x400),(0x0c00,0x6e70,0x403),(0x1003,0x94e7,0x3fd),(0x1400,0x990c,0x400),(0x1800,0x9d34,0x400),(0x1c00,0xa15c,0x400),(0x2000,0xa584,0x400),(0x2400,0xa9ac,0x400),(0x2800,0x1728,0x400),(0x2c00,0x1b50,0x400),(0x3000,0x1f78,0x400),(0x3400,0x23a0,0x400),(0x3800,0x27c8,0x400),(0x3c00,0x2bf0,0x400),(0x4000,0x2f84,0x34),(0x4034,0x304c,0x3cc),(0x4400,0x3440,0x400),(0x4800,0x3868,0x400),(0x4c00,0x3c90,0x400),(0x5000,0x44e0,0x400),(0x5400,0x4908,0x400),(0x5800,0x4d30,0x403),(0x5c03,0x515b,0x3fd),(0x6000,0x5580,0x400),(0x6400,0x59a8,0x400),(0x6800,0x5dd0,0x400),(0x6c00,0x61f8,0x400),(0x7000,0x6620,0x400),(0x7400,0x6698,0x34),(0x7434,0x6a7c,0x3cc),(0x7800,0x7298,0x400),(0x7c00,0x76c0,0x403),(0x8003,0x7aeb,0x3fd),(0x8400,0x7f10,0x400),(0x8800,0x8338,0x400),(0x8c00,0x8760,0x400),(0x9000,0x8b88,0x400),(0x9400,0x8fb0,0x400),(0x9800,0x93d8,0xe4)]
def dx(off):
    for bs,ds,ln in CHUNKS:
        if bs<=off<bs+ln: return ds+(off-bs)
    raise ValueError(off)
s1=open('myroot_s1.bin','rb').read()
s2=open('myroot_s2.bin','rb').read()
d[dx(0x543c):dx(0x543c)+len(s1)]=s1
for i in range(len(s2)): d[dx(0x6000+i)]=s2[i]
d[0x0C:0x20]=hashlib.sha1(bytes(d[0x20:])).digest()
d[0x08:0x0C]=struct.pack('<I',zlib.adler32(bytes(d[0x0C:]))&0xffffffff)
gz=gzip.compress(bytes(d),compresslevel=9,mtime=0)
b64=base64.b64encode(gz).decode()
pj=open(r'C:\Users\Owner\psportal-root\serve_www\root_adb_payload.js').read()
pj2=re.sub(r'dexGzipB64:\s*\"[^\"]*\"','dexGzipB64: \"%s\"'%b64,pj)
open(r'C:\Users\Owner\psportal-root\serve_www\root_adb_payload.js','w').write(pj2)
print(f's2={len(s2)} b64={len(b64)}')
"@
```

---

## Padding — CRITICAL

### What It Is
The `pad` array in myroot.c (`static const volatile u8 pad[N]`) adds inert bytes to stage2.
This changes the gzip+base64 output size, which affects GPU heap spray alignment.

### Why It Matters
The GPU exploit is **extremely sensitive** to the exact compressed payload size.
- `b64=30552` is the historically proven stable size (from v200 template)
- Other sizes CAN work (b64=30484, 30500, 30520 all ran without rebooting)
- But only b64=30552 is proven over many runs to never cause GPU faults

### Current State (v229)
```c
static const volatile u8 pad[1] __attribute__((section(".pad"),used)) = {0x55};
```
This gives `b64=30500` with the v229 dev-recipe code.

**Exhaustive search (uniform byte pads, sizes 1-79, all 256 byte values) did NOT find b64=30552 for the v229 code content.** The compressed output naturally lands around 30472-30520.

### How to Search for a Pad

If you need exact b64=30552, use random/mixed byte patterns:

```python
# pad_search.py — run from psportal-root\myroot\
import subprocess,struct,gzip,base64,hashlib,zlib,os,re,random

CHUNKS = [...]  # same CHUNKS array as patch_dex.py
# ... (see build script above for full CHUNKS)

src = open('myroot.c').read()
CL = [r'C:\Program Files\LLVM\bin\clang.exe','--target=aarch64-linux-gnu',
      '-ffreestanding','-nostdlib','-Os','-fno-builtin','-c']
LD = [r'C:\Program Files\LLVM\bin\ld.lld.exe','-T','myroot.ld']
OC = r'C:\Program Files\LLVM\bin\llvm-objcopy.exe'
dex_orig = bytearray(open(r'..\root_adb.dex','rb').read())

random.seed(42)
for trial in range(10000):
    ps = random.randint(1, 80)
    vals = [random.randint(0,255) for _ in range(ps)]
    pstr = ','.join(f'0x{v:02x}' for v in vals)
    pline = f'static const volatile u8 pad[{ps}] __attribute__((section(".pad"),used)) = {{{pstr}}};'
    ns = re.sub(r'^static const volatile u8 pad.*$', pline, src, flags=re.MULTILINE)
    # ... compile, link, objcopy, inject into DEX, check b64 length
    # if b64 == 30552: print HIT and save
```

### Rules for Pad Changes
1. Only change the pad line. Do not change any other code.
2. After changing pad, do a FULL rebuild (compile + link + objcopy + patch_dex).
3. Check the b64 length printed by the build script.
4. Test on Portal — b64 match doesn't guarantee no reboot. The Portal is the test.

---

## Reading Logs

### 1. Native Exploit Output (exfil_rb.bin)
```powershell
# See latest native markers (the exploit's own print statements)
Select-String -Path C:\Users\Owner\psportal-root\scripts\exfil_rb.bin -Pattern "^(GP|GX|S2|OK|MP|FK|C2|C3|UID|RB|SID|AB|DN|NF|NI|E1|E3|P[0-9a-f])" | Select-Object -Last 20
```

Marker meanings:
```
GP   = g_r mprotect patch applied successfully
GX   = g_r patch FAILED (instruction not found)
S2   = stage2 entered
OK   = init_task validated (swapper comm check passed)
NI   = init_task validation FAILED
MP X = mprotect alias result (00000000 = success)
PXXXXXXXX = our PID
FK N = found our task at walk step N
NF N = task NOT found, stopped at step N
C2   = cred pointer validated
E1   = cred/real_cred mismatch or out of range
E3   = cred phys addr out of range
C3   = cred patched (uid zeroed, caps maxed)
UID X = getuid result (00000000 = ROOT)
RB X  = readback uid from cred (independent check)
SID  = SELinux enforcing set to 0
AB   = fork+exec child spawned
DN   = done, returning to caller
```

### 2. Server Access Log (access.log)
```powershell
# See latest HTTP requests from Portal
Get-Content C:\Users\Owner\psportal-root\scripts\access.log -Tail 30
```

Key entries:
- `raw.root.dex` — DEX was written and launched (shows b64 size and key length)
- `raw.verdict` — Final result. `SHELL_OK` = everything worked through JS
- `/rb` POST — Log exfil from Portal (rb.log data appended to exfil_rb.bin)
- `?s=XXX&r=YYY` — Phone-home diagnostics from fork child (if using debug version)

### 3. Fork Child Log (on Portal, not directly readable)
The fork child writes to `/data/local/tmp/adb.log` (if exec command includes redirect).
The JS exfil tries to wget it back after 15s, but this doesn't always work.

**Better: use phone-home version** that sends each step result via wget to the server.
See access log for `?s=id&r=...`, `?s=setcon1&r=...`, etc.

### 4. ADB Connection Test
```powershell
& "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe" connect 192.168.137.218:5555
```
"Connection refused" = adbd not listening on TCP 5555 (the problem we're debugging).

---

## What Works and What Doesn't

### WORKING
- GPU PTE capture (hit=1) via heap spray race
- g_r mprotect toggle patch (makes all rp() aliases writable)
- init_task validation (swapper comm at known physical address)
- Task list walk (finds our PID's task_struct)
- Cred patching (uid=0, full capabilities)
- SELinux disable (enforcing=0 at known physical address)
- fork+exec from native code (clone syscall 220 + execve syscall 221)
- JS DEX upload and launch (app_process64)
- ADB key embedding in payload JS (722-byte key)

### NOT YET WORKING
- **ADB listening on TCP 5555**: `setprop` calls may fail because Android property
  service checks the caller's SELinux domain. Dev recommends `setcon` transitions
  (`echo -n u:r:usbd:s0 > /proc/self/attr/current`) before each setprop, but
  this hasn't been confirmed working yet.

### KNOWN TO CAUSE PROBLEMS
- Heavy JS diagnostics (rc.sh polling, 8 sh children, reverse shell, modprobe)
  cause screen rotation and UI issues. Keep JS minimal.
- Changing stage2 code extensively (rewriting task walk, adding large print blocks)
  changes gzip patterns and breaks heap spray even at correct b64 size.
- `mp(cb)` / `mprotect()` after `rp(cp)` destroys the PTE remapping.

---

## Key Addresses (7.3.0, hardcoded)

| Symbol | Physical Address | Notes |
|--------|-----------------|-------|
| init_task | 0x42b61280 | KASLR-defeated (known from prior dump) |
| selinux_enforcing | 0x42cbd8b8 | Write **u8** 0 (`strb`) only — **not u32** (u32 also clears `initialized` → `Failed rename`). Layout is `__randomize_layout`; see Validação 6.0.0 above |
| DELTA (PA to VA) | 0xffffff7fc0000000 | VA = PA + DELTA |
| g_r (GPU remap fn) | g_b + 0x7cc4 | Runtime address in DEX blob |
| PTE template | g_b + 0x98b8 | Modify before first rp() call |
| Alias base | *(g_b + 0x98b0) + 0x10000 | CPU-visible alias window |
| adbd binary | /apex/com.android.adbd/bin/adbd | NOT /system/bin/adbd |
| ADB keys | /data/misc/adb/adb_keys | chown system:shell, chmod 640 |
| Qmaster data | /data/user/0/com.playstation.qlite.qmaster | JS writes here |
| Portal IP | 192.168.137.218 | On Windows hotspot |

## Task Struct Offsets (kernel 5.15.74 GKI)

| Field | Offset | Type |
|-------|--------|------|
| tasks.next | +0x4d0 | list_head |
| tasks.prev | +0x4d8 | list_head |
| pid | +0x5d8 | u32 |
| tgid | +0x5dc | u32 |
| cred | +0x790 | ptr |
| real_cred | +0x798 | ptr |
| comm | +0x7a8 | char[16] |

## Cred Struct

| Field | Offset | Value for root |
|-------|--------|---------------|
| uid,gid,suid,sgid,euid,egid,fsuid,fsgid | +0x04 to +0x20 | 0 (8 x u32) |
| cap_inheritable through cap_ambient | +0x28 to +0x48 | 0x1ffffffffffUL (5 x u64) |

---

## Server

```powershell
# Start server (visible window):
Start-Process python -ArgumentList "C:\Users\Owner\psportal-root\scripts\pspp_server.py","--root","C:\Users\Owner\psportal-root","--gw","192.168.137.1" -NoNewWindow

# After hotspot toggle, may need:
#   --dns-bind 192.168.137.1
# because .2/.200 addresses can't be re-added
```

The server provides DNS (:53), SNTP (:123), HTTP (:80), HTTPS (:443).
It serves exploit page at `www.playstation.com` and collects logs at `/rb`.

---

## Common Mistakes to Avoid

1. **Don't use char arrays for fork+exec args** — `char x[]="..."` emits memcpy which needs libc. Use `const char*x="..."` instead.
2. **Don't call mprotect after rp()** — it destroys the GPU PTE remapping.
3. **Don't add massive code to stage2** — changes gzip output, breaks heap spray.
4. **Don't forget to bump BOTH cache-bust versions in index.html** — mismatched JS = broken exploit.
5. **Don't modify v8prim.js, root_ui.js, or root_adb.dex** — these are known-working.
6. **Don't change race constants in root_adb.js** — PAIR_N, T_COUNT, FREE_PAIR, HOLE_N, GROOM_N, DRAIN2_N.
7. **patch_dex.py `assert pj2 != pj` failure** — just means payload already matches. Use the inline Python script above instead.
