# PS Portal 6.0.0 — On-device validation (2026-12-25)

> Built on **qLiteOut** by **Sy1ens** (https://codeberg.org/Sy1ens/qLiteOut) and
> on **Redmoneydash**'s temporary root proof-of-concept for PS Portal firmware
> 7.3.0 (the `7_3_0_WIP/` chain base).

**Result:** the `--fw73 --apk` chain was validated on **PS Portal FW 6.0.0**
(`com.playstation.qlite.qmaster versionName=6.0.0-rel.444+6a9cea6f5`):
temporary root (uid 0), SELinux Permissive with initialized policy, ADB on
TCP/5555, and automatic Vulcan launcher install/open by `rc.sh`, with no manual
intervention.

The default `--apk` chain (5.1.0, DEX 59692) did **not** root 6.0.0 in testing
(fresh page loaded and clicked, no `GET /launcher.apk`, no ADB after >3 min).
Use `--fw73 --apk` for 6.0.0.

## Automatic test evidence (build 04:21:12, clean reboot)

ESP32 serial log (`.cache/serial_monitor8.log`):

```
raw.root.dex bytes=49460 key=709 b64=30580
raw.root.rc  wrote=0_4
GET 192.168.4.1/launcher.apk  ->  asset -> /launcher.apk (883875 B)
exfil /rb: FORBID=1. DLRC=0 SIZE=883875. Success. PMRC=0.
           INSTALLED=package:/data/app/~~2ujpqJPdzF1ySLizYgkZPQ==/dev.vulcanlauncher-E6gf4XYpJPzUQ1fCorWOUA==/base.apk.
           Starting: Intent { cmp=dev.vulcanlauncher/.MainActivity }. AMRC=0.
raw.root.rcout: forbid1=0 pmrc0=0 cmdrc0=1 success=0 amrc0=0   (0 = check ok)
raw.root.rcfail: dlrc0=0 badsig=1 instfail=1 pmerr=1 failgen=1 amno=1
raw.root.poll:  rc=0 rcf=0 rc0=0 svc=0 port=0
raw.root.usbadb: hub=0 ucfg=0 svc=0 cfg=0
raw.verdict: SHELL_OK via=root_adb
```

ADB right after the test (no manual commands):

```
adb devices -> 192.168.4.4:5555 device
adb shell id -> uid=2000(shell) ... context=u:r:shell:s0
getenforce -> Permissive
getprop service.adb.tcp.port -> 5555
getprop ro.vendor.disable.forbid_installapk -> 1
topResumedActivity=dev.vulcanlauncher/.MainActivity (PID 4036)
dumpsys role -> android.app.role.HOME holders=dev.vulcanlauncher (persisted across reboot)
/data/local/tmp/l.apk -> u:object_r:shell_data_file:s0
```

## Robustness (build 04:45:34) and cold boots

Changes applied in `tools/build_and_flash.py` (`--fw73 --apk` staging):

- `rc.sh` waits up to 15 s for the `package` service
  (`until cmd package list packages ... || [ $i -ge 15 ]`) and retries
  `pm install -r -g` up to **3 times** (2 s apart) before falling back to
  `cmd package install -S`. The JS writes `rc.sh` in **chunks** (parts
  < 0x700 chars for `runShellCmd`, using `>>` on subsequent parts), so the
  script can grow without being truncated. Verified with `bash -n` on the
  generated rc.sh.
- Slim post-exploit JS: removed ~60 diagnostic `runShellCmd` calls
  (`root.tools/propchk/rcout/rcfail/usbadb`, marker greps, etc.). Now it is
  `sleep 12` + 5 greps (`rb.log` S2/FK/SID, `rc_out.txt` uid=0, `pm.out`
  Success) + `getprop service.adb.tcp.port`. The `/rb` POST sent by `rc.sh`
  itself is the primary telemetry.
- **"Done" is no longer painted by design:** `rc.sh` runs `am start` for Vulcan
  while the JS is still in `sleep 12`; the Qmaster WebView goes to the
  background and never paints "Done". The "Jailbreaking" frame remains until
  Vulcan takes the screen. Success criterion = Vulcan in foreground + ADB 5555
  + `/rb` with `PMRC=0`/`AMRC=0`.

Cold boots (Portal rebooted before each run; `.cache/serial_monitor9.log`,
copy in `serial_monitor9_coldboots.log`):

| Boot | Result | Evidence |
|---|---|---|
| #1 | **PASS** | `raw.root.markers s2=0 fk=0 sid=0 uid0=0 success=0 port=0`; `GET /launcher.apk`; `/rb` `FORBID=1 DLRC=0 SIZE=883875 Success PMRC=0 ... AMRC=0`; `SHELL_OK` in ~35 s; Vulcan foreground (PID 4108); ADB 5555; screenshot `coldboot1_screen.png` |
| #2 | **FAIL (native stage)** | JS ok (`SHELL_OK`, DEX 49460 uploaded), but `raw.root.markers s2=1 fk=1 sid=1 uid0=2 success=2 port=1`; no `GET /launcher.apk`, no `/rb`, ADB 5555 closed. `rc.sh` never ran — this is the known stage2 landing intermittency (heap spray/GPU); reboot and retry. |
| #3 | **PASS** | `raw.root.markers s2=0 fk=0 sid=0 uid0=0 success=0 port=0`; `GET /launcher.apk`; `/rb` `Success PMRC=0 ... AMRC=0`; `SHELL_OK` in ~36 s; Vulcan foreground (PID 4037); ADB 5555; screenshot `coldboot3_screen.png` |

**Observed rate: 2/3 cold boots (~67%)** end-to-end success. Failures happen in
the native stage (`s2=1`, no root), not in `rc.sh`/install; always reboot the
Portal before retrying. In both passing runs the `package` service was already
ready and `pm install` succeeded on the first try (the wait/retry did not need
to act, but remains as margin).

## Root causes and fixes

### 1. SELinux: write 1 byte (`strb`), not 4 bytes (`str`)

`struct selinux_state` is `__randomize_layout` in the kernel; the exact layout
of the bools (`enforcing`, `checkreqprot`, `initialized`, `disabled`) does not
follow the mainline order. On this 6.0.0 kernel, physical address `0x42cbd8b8`
is the byte used to turn enforcement off (verified empirically: `getenforce` ->
`Permissive`).

- The old code did `*(volatile u32*)0x42cbd8b8 = 0`, zeroing 4 bytes: besides
  `enforcing`, it also wiped `checkreqprot`/`initialized`. Result:
  `dmesg`: `SELinux: security_sid_to_context_core: called before initial
  load_policy on unknown SID 1343`; new files had no label (`?`);
  `PackageManager`: `Could not set context ... No data available` ->
  `Failed to restorecon` -> `Failed rename`
  (`INSTALL_FAILED_INSUFFICIENT_STORAGE: Failed rename`).
- Fix: `*(volatile u8*)0x42cbd8b8 = 0` (`strb wzr`), keeping the policy
  initialized and labels working. Do not use `u32`; `0x42cbd8b8+1` was not
  needed in this build (always verify with `getenforce` + `ls -Z`).

### 2. `Can't find service: package/activity` + `PMRC=20`: SELinux denial to `usbd`

`system_server` did **not** crash. `rc.sh` inherits the `u:r:usbd:s0` context
from the stage2 command (`echo -n u:r:usbd:s0 > /proc/self/attr/current; ...; sh rc.sh`),
and `servicemanager` denies `service_manager find` for `package_service` and
`activity_service` to that domain (a userspace check that still applies while
the kernel is Permissive):

```
avc: denied { find } for pid=4034 uid=0 name=package
  scontext=u:r:usbd:s0 tcontext=u:object_r:package_service:s0
  tclass=service_manager permissive=0
W/cmd: Can't find service package
```

`/system/bin/pm` is `#!/system/bin/sh` + `cmd package "$@"`; `cmd` exits with 20.
`adb shell` runs in `u:r:shell:s0`, which has the permission — that is why
manual installation over ADB worked.

Fix in `rc.sh` (injected by `tools/build_and_flash.py` in
`stage_fw73_variant`): first line after the shebang:

```sh
echo -n u:r:shell:s0 > /proc/self/attr/current
```

The ADB re-arm at the end of the script still switches to `u:r:adbd:s0`
(`setprop service.adb.tcp.port 5555`) and `u:r:usbd:s0` (`setprop ctl.restart adbd`).

### 3. Launcher APK in `/data/local/tmp/l.apk`

`pm install` refuses paths under the qmaster private directory
(`Error: Unable to open file: /data/user/0/com.playstation.qlite.qmaster/l.apk.
Consider using a file under /data/local/tmp/`). `rc.sh` now downloads to
`/data/local/tmp/l.apk` with `chmod 644`, and `DLRC` captures the real `curl`
exit status (`R=$?` before `chmod`).

## Maintenance notes (no clang/LLVM on this PC)

The `7_3_0_WIP/myroot_s2.bin` and `myroot.elf` binaries were patched in-place:

- s2 offset `0x460` (ELF `0x6460`): `1f 61 01 b9` (`str wzr, [x8,#0x160]`,
  u32) -> `1f 81 05 39` (`strb wzr, [x8,#0x160]`, u8). The instruction sits in
  the middle of the existing `sa + (sep & 0xfff)` calculation.
- `pad[6]` at `0x68c`: first byte `0x01` -> `0x0b` to keep gzip+base64 at
  **b64=30580** (proven range 30476–30616).
- `myroot_v267_final.c` updated to match: `volatile u8*` in the SELinux write
  and `pad[6] = {0x0b,0x01,0x01,0x01,0x01,0x01}`.
- `python 7_3_0_WIP/patch_dex.py --check` -> `sync OK` (payload == root_adb.dex
  + s1/s2, DEX 49460 B).

If recompiling with clang later, verify that the s2 store remains `strb`
(word `0x3905811f` at offset `0x460`) and that the final b64 stays 30580
(adjust `pad` if needed).

## HOME role / Portal buttons

- `cmd package set-home-activity dev.vulcanlauncher/dev.vulcanlauncher.MainActivity`
  returned `Success`, but the resolver stayed on
  `com.playstation.qlite.qmaster/.BootWallpaperActivity`.
- What works: `cmd role add-role-holder android.app.role.HOME dev.vulcanlauncher`.
  Persisted across reboot.
- On Portal hardware, **Share** fires the Android HOME intent (returns to
  Vulcan); **PS/Home** is handled by the Sony/qmaster stack and does not use the
  HOME role.

## Observations / open items

- Intermittent buttons: the `fts_ts` touch driver logs DOWN/UP in `dmesg` and
  there is no ANR/`Input dispatching timed out` in logcat; investigate with a
  specific reproduction.
- GPU state degrades after several attempts in the same boot
  (`T1_INJECT_FAIL`): reboot the Portal between attempts. Stage2 landing failed
  in 1 of 3 cold boots (`s2=1`, no root) — retry after reboot.
- `pm.out`/`rc_out.txt` live in `/data/user/0/com.playstation.qlite.qmaster/`
  (private uid 10059 directory; `run-as` refuses, no `su`). Their contents are
  captured by `rc.sh`'s own POST `/rb` (visible in the ESP32 serial log).
- Raw logs from the validation session: `build/validation/` (gitignored).
