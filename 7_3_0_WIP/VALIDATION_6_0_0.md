# PS Portal 6.0.0 — Validação on-device (2026-12-25)

**Resultado:** cadeia `--fw73 --apk` validada na **PS Portal FW 6.0.0**
(`com.playstation.qlite.qmaster versionName=6.0.0-rel.444+6a9cea6f5`):
root temporário (uid 0), SELinux Permissive com policy inicializada, ADB em
TCP/5555, instalação e abertura automática do Vulcan launcher pelo `rc.sh`, sem
intervenção manual.

A cadeia padrão `--apk` (5.1.0, DEX 59692) **não** rootou a 6.0.0 no teste
(página nova carregada, clicada, sem `GET /launcher.apk` e sem ADB após >3 min).
Para 6.0.0 usar `--fw73 --apk`.

## Evidência do teste automático (build 04:21:12, reboot limpo)

Serial do ESP32 (`.cache/serial_monitor8.log`):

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

ADB após o teste (sem comandos manuais):

```
adb devices -> 192.168.4.4:5555 device
adb shell id -> uid=2000(shell) ... context=u:r:shell:s0
getenforce -> Permissive
getprop service.adb.tcp.port -> 5555
getprop ro.vendor.disable.forbid_installapk -> 1
topResumedActivity=dev.vulcanlauncher/.MainActivity (PID 4036)
dumpsys role -> android.app.role.HOME holders=dev.vulcanlauncher (persistiu após reboot)
/data/local/tmp/l.apk -> u:object_r:shell_data_file:s0
```

## Robustez (build 04:45:34) e cold boots

Mudanças aplicadas em `tools/build_and_flash.py` (staging `--fw73 --apk`):

- `rc.sh` espera o `package` service por até 15 s
  (`until cmd package list packages ... || [ $i -ge 15 ]`) e tenta
  `pm install -r -g` até **3 vezes** (2 s entre tentativas) antes do fallback
  `cmd package install -S`. O write do `rc.sh` no JS foi **chunked** (partes
  < 0x700 chars do `runShellCmd`, com `>>` nas partes seguintes), então o
  script pode crescer sem ser truncado. Validado com `bash -n` no rc.sh gerado.
- Pós-exploit enxuto: removidos os ~60 `runShellCmd` de diagnóstico
  (`root.tools/propchk/rcout/rcfail/usbadb`, greps de marcadores, etc.). Agora:
  `sleep 12` + 5 greps (`rb.log` S2/FK/SID, `rc_out.txt` uid=0, `pm.out`
  Success) + `getprop service.adb.tcp.port`. O `/rb` enviado pelo próprio
  `rc.sh` é a telemetria principal.
- **“Done” não aparece mais por design:** o `rc.sh` executa `am start` do Vulcan
  enquanto o JS ainda está no `sleep 12`; o WebView do Qmaster vai para segundo
  plano e não pinta o “Done”. O frame “Jailbreaking” fica até o Vulcan assumir
  a tela. Critério de sucesso = Vulcan em primeiro plano + ADB 5555 + `/rb` com
  `PMRC=0`/`AMRC=0`.

Cold boots (Portal reiniciado antes de cada um; `.cache/serial_monitor9.log`,
cópia em `serial_monitor9_coldboots.log`):

| Boot | Resultado | Evidência |
|---|---|---|
| #1 | **PASS** | `raw.root.markers s2=0 fk=0 sid=0 uid0=0 success=0 port=0`; `GET /launcher.apk`; `/rb` `FORBID=1 DLRC=0 SIZE=883875 Success PMRC=0 ... AMRC=0`; `SHELL_OK` em ~35 s; Vulcan foreground (PID 4108); ADB 5555; screenshot `coldboot1_screen.png` |
| #2 | **FAIL (etapa nativa)** | JS ok (`SHELL_OK`, DEX 49460 enviado), mas `raw.root.markers s2=1 fk=1 sid=1 uid0=2 success=2 port=1`; sem `GET /launcher.apk`, sem `/rb`, ADB 5555 fechado. O `rc.sh` nem rodou — é a intermitência conhecida do landing do stage2 (heap spray/GPU); reiniciar e repetir. |
| #3 | **PASS** | `raw.root.markers s2=0 fk=0 sid=0 uid0=0 success=0 port=0`; `GET /launcher.apk`; `/rb` `Success PMRC=0 ... AMRC=0`; `SHELL_OK` em ~36 s; Vulcan foreground (PID 4037); ADB 5555; screenshot `coldboot3_screen.png` |

**Taxa observada: 2/3 cold boots (~67%)** de sucesso ponta a ponta. As falhas
são na etapa nativa (`s2=1`, sem root), não no `rc.sh`/instalação; sempre
reiniciar o Portal antes de tentar de novo. Nos dois passes o `package` service
já estava pronto e o `pm install` acertou na 1ª tentativa (a espera/retry não
precisou atuar, mas fica como margem).

## Causas encontradas e correções

### 1. SELinux: escrever 1 byte (`strb`), não 4 bytes (`str`)

`struct selinux_state` é `__randomize_layout` no kernel; o layout exato dos
bools (`enforcing`, `checkreqprot`, `initialized`, `disabled`) não segue a
ordem do mainline. Neste kernel 6.0.0, o endereço físico `0x42cbd8b8` é o byte
usado para desligar a enforcement (verificado empiricamente: `getenforce` ->
`Permissive`).

- O código antigo fazia `*(volatile u32*)0x42cbd8b8 = 0`, zerando 4 bytes:
  além de `enforcing`, apagava `checkreqprot`/`initialized`. Resultado:
  `dmesg`: `SELinux: security_sid_to_context_core: called before initial
  load_policy on unknown SID 1343`; arquivos novos ficavam sem rótulo (`?`);
  `PackageManager`: `Could not set context ... No data available` ->
  `Failed to restorecon` -> `Failed rename`
  (`INSTALL_FAILED_INSUFFICIENT_STORAGE: Failed rename`).
- Correção: `*(volatile u8*)0x42cbd8b8 = 0` (`strb wzr`), mantendo a policy
  inicializada e os rótulos funcionando. Não usar `u32`; não foi necessário
  `0x42cbd8b8+1` neste build (validar sempre com `getenforce` + `ls -Z`).

### 2. `Can't find service: package/activity` + `PMRC=20`: negação SELinux ao `usbd`

O `system_server` **não** cai. O `rc.sh` herda o contexto `u:r:usbd:s0` do
comando do stage2 (`echo -n u:r:usbd:s0 > /proc/self/attr/current; ...; sh rc.sh`),
e o `servicemanager` nega `service_manager find` para `package_service` e
`activity_service` a esse domínio (checagem userspace que vale mesmo com o
kernel em Permissive):

```
avc: denied { find } for pid=4034 uid=0 name=package
  scontext=u:r:usbd:s0 tcontext=u:object_r:package_service:s0
  tclass=service_manager permissive=0
W/cmd: Can't find service package
```

`/system/bin/pm` é `#!/system/bin/sh` + `cmd package "$@"`; o `cmd` sai com 20.
O `adb shell` roda em `u:r:shell:s0`, que tem a permissão — por isso a
instalação manual via ADB funcionava.

Correção no `rc.sh` (injetado por `tools/build_and_flash.py` em
`stage_fw73_variant`): primeira linha após o shebang:

```sh
echo -n u:r:shell:s0 > /proc/self/attr/current
```

O re-arm do ADB no fim do script continua alternando para `u:r:adbd:s0`
(`setprop service.adb.tcp.port 5555`) e `u:r:usbd:s0` (`setprop ctl.restart adbd`).

### 3. APK do launcher em `/data/local/tmp/l.apk`

`pm install` recusa caminho no diretório privado do qmaster
(`Error: Unable to open file: /data/user/0/com.playstation.qlite.qmaster/l.apk.
Consider using a file under /data/local/tmp/`). O `rc.sh` agora baixa para
`/data/local/tmp/l.apk` com `chmod 644`, e `DLRC` captura o exit real do
`curl` (`R=$?` antes do `chmod`).

## Notas de manutenção (sem clang/LLVM neste PC)

Os binários `7_3_0_WIP/myroot_s2.bin` e `myroot.elf` foram patchados in-place:

- offset `0x460` do s2 (ELF `0x6460`): `1f 61 01 b9` (`str wzr, [x8,#0x160]`,
  u32) -> `1f 81 05 39` (`strb wzr, [x8,#0x160]`, u8). A instrução fica no
  meio do cálculo de `sa + (sep & 0xfff)` já existente.
- `pad[6]` em `0x68c`: primeiro byte `0x01` -> `0x0b` para o gzip+base64
  continuar em **b64=30580** (faixa comprovada 30476–30616).
- `myroot_v267_final.c` atualizado para casar: `volatile u8*` no write do
  SELinux e `pad[6] = {0x0b,0x01,0x01,0x01,0x01,0x01}`.
- `python 7_3_0_WIP/patch_dex.py --check` -> `sync OK` (payload == root_adb.dex
  + s1/s2, DEX 49460 B).

Se um dia recompilar com clang, conferir que o store no s2 continua sendo
`strb` (word `0x3905811f` no offset `0x460`) e que o b64 final segue 30580
(ajustar `pad` se necessário).

## HOME role / botões do Portal

- `cmd package set-home-activity dev.vulcanlauncher/dev.vulcanlauncher.MainActivity`
  retornou `Success`, mas o resolver continuou em
  `com.playstation.qlite.qmaster/.BootWallpaperActivity`.
- O que funciona: `cmd role add-role-holder android.app.role.HOME dev.vulcanlauncher`.
  Persistiu após reboot.
- No hardware do Portal, **Share** dispara o HOME intent do Android (volta ao
  Vulcan); **PS/Home** é tratado pelo stack Sony/qmaster e não usa a role HOME.

## Observações / pendências

- Botões com funcionamento intermitente: o driver de toque `fts_ts` registra
  DOWN/UP no `dmesg` e não há ANR/`Input dispatching timed out` no logcat;
  investigar com reprodução específica.
- Estado da GPU degrada após várias tentativas no mesmo boot
  (`T1_INJECT_FAIL`): reiniciar o Portal entre tentativas. Landing do stage2
  falhou em 1 de 3 cold boots (`s2=1`, sem root) — retry após reboot.
- `pm.out`/`rc_out.txt` ficam em `/data/user/0/com.playstation.qlite.qmaster/`
  (diretório privado uid 10059; `run-as` recusa, sem `su`). O conteúdo é
  capturado pelo POST `/rb` do próprio `rc.sh` (visível no serial do ESP32).
- Logs brutos da sessão de validação: `build/validation/` (ignorado pelo git).
