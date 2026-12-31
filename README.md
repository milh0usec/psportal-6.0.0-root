# PlayStation Portal Temporary Root (ESP32-WROOM-32)

Standalone ESP32-WROOM-32 (and ESP32-C3) firmware that achieves **temporary (RAM-only) root** and wireless ADB on the PlayStation Portal over an isolated WiFi AP (`PSPortalJailbreak`, `192.168.4.1`) with local DNS, SNTP, HTTP/HTTPS, and an optional flash partition for a launcher APK. Rebooting the Portal returns it to stock.

## Firmware Compatibility

- **5.1.0:** Verified working with the default `www/` chain (original signature fast path preserved). Build with `--port` or `--apk`.
- **6.0.0:** Verified working with the **7.3.0 chain** (`--fw73 --apk`): temporary root, wireless ADB, and automatic Vulcan launcher install/open. Validated on-device on 2026-12-25 — see `7_3_0_WIP/VALIDATION_6_0_0.md`. The default 5.1.0 `--apk` chain did **not** root the tested 6.0.0 Portal.
- **Other 6.x:** Unverified. Try `--fw73 --apk` (the 6.0.0 fixes live in that staging path).
- **7.3.0:** Build with `--fw73` (web variant staged from the `7_3_0_WIP/` folder; add `--apk` to bundle and auto-install/open the Vulcan launcher). The default `www/` chain is 5.1.0 and does not root 7.3.0.
- **Higher firmware:** May require new exploration work.

When building for a tester, pass `--adbkey <tester-adbkey.pub>` (or have the
tester build/flash locally) so the tester's host ADB key is the one injected
into `/data/misc/adb/adb_keys`.

## Hardware & Prerequisites

- **Board:** ESP32-WROOM-32 dev board with 4 MB flash (DIO) + data USB cable (also supports `--target esp32c3`)
- **Host:** [ESP-IDF v6.1](https://docs.espressif.com/projects/esp-idf/en/v6.1/esp32/get-started/) (or PlatformIO's bundled ESP-IDF), Python 3, OpenSSL (Git for Windows includes it), and `~/.android/adbkey.pub` (created by `adb start-server`, or pass `--adbkey <path>`)

## Build & Flash

```bash
# PS Portal FW 6.0.0 or 7.3.0 + Vulcan launcher (validated on 6.0.0)
# Flashes the ESP32 app and writes the APK to 0x300000; rc.sh downloads it
# from http://192.168.4.1/launcher.apk, installs and opens it as root.
python tools/build_and_flash.py --fw73 --apk --port <PORT>

# Portal on FW 7.3.0 / 6.0.0 without bundling the launcher (ADB only)
python tools/build_and_flash.py --fw73 --port <PORT>

# Add root ADB (uid=0 on TCP 5555) by patching ro.debuggable=1 in RAM
python tools/build_and_flash.py --fw73 --adb-root --port <PORT>
python tools/build_and_flash.py --fw73 --apk --adb-root --port <PORT>

# Portal on FW 5.1.0: default www/ chain
python tools/build_and_flash.py --port <PORT>
python tools/build_and_flash.py --apk --port <PORT>   # + Vulcan (0x300000)

# Build only (no board attached)
python tools/build_and_flash.py --fw73 --apk --no-flash
```

`build_and_flash.py` performs:
1. `tools/make_certs.py` — fetches the mitmproxy v12.3.1 intermediate chain into `.cache/` (SHA-256 verified, never committed; pass `--chain <path>` for offline builds) and mints a fresh 365-day P-256 leaf (backdated 2 days) into `certs/`.
2. `tools/make_web_content.py` — embeds `www/` (or the staged `--apk`/`--fw73` variant), `payloads/info.json.jwt`, and `certs/` into `main/generated/web_content.{c,h}`, injecting your local `~/.android/adbkey.pub` at build time and content-hash cache-busters into `index.html`.
   The `--fw73` staging copies `7_3_0_WIP/` and patches `root_adb.js` to write `rc.sh` (flip `ro.vendor.disable.forbid_installapk`, download/install/start Vulcan, re-arm ADB) and to run it in the `u:r:shell:s0` SELinux context before calling `pm`/`am`. With `--adb-root` it also injects a runtime `ro.debuggable=1` build_prop patch before the adbd re-arm and sets `service.adb.root=1`, so the respawned adbd runs as uid 0. This is RAM-only and does not change the default staging when the flag is omitted. Direct consumers of the staged directory (for example Q-HEN's `qhen_serve`, which does not run `make_web_content.py`) can call `stage_fw73_variant(with_apk=False, adb_root=True, adbkey=Path.home() / ".android/adbkey.pub")` to inject both the root patch and the ADB public key without manual edits.
   Always build through `build_and_flash.py` (not bare `idf.py build`) so the embedded assets are regenerated for the variant you intend to flash.
3. `idf.py build` and `idf.py flash` (plus `esptool write_flash 0x300000` when `--apk` is passed).

### Flashing Prebuilt Binaries (ESP32-WROOM-32)

| Address | File |
|---|---|
| `0x1000` *(ESP32-C3: `0x0`)* | `bootloader.bin` |
| `0x8000` | `partition-table.bin` |
| `0x10000` | `esp32_psportal.bin` |
| `0x300000` *(optional)* | `vulcan-launcher.apk` |

## Usage

### PS Portal 6.0.0 / 7.3.0 (`--fw73 --apk`)

1. Power the ESP32 and join the Portal to WiFi network **`PSPortalJailbreak`** (open, no internet).
2. On the Portal, open **Settings → System → Software Update → View details**.
   If the Portal is in initial setup / requires internet just to open the details page, connect it to an internet WiFi to open the page, then switch back to `PSPortalJailbreak` and reload the page so the exploit page and its hashed JS are fetched from the ESP32 (watch the ESP32 serial log for `GET www.playstation.com/...system-software/` and `root_adb.js`).
3. Tap **Jailbreak** once. The page may stay or freeze on "Jailbreaking" — with the Vulcan auto-start the `rc.sh` brings Vulcan to the foreground while the Qmaster WebView is backgrounded, so "Done" is normally never painted. After ~35 s `rc.sh` installs and opens the **Vulcan launcher**, and ADB starts on TCP/5555. The `rc.sh` waits up to 15 s for the `package` service and retries `pm install` up to 3× before falling back to `cmd package install -S`.
4. Check the ESP32 serial log for `raw.verdict SHELL_OK`, `GET 192.168.4.1/launcher.apk`, and the `/rb` exfil (`FORBID=1`, `DLRC=0`, `Success`, `PMRC=0`, `AMRC=0`). Status page: `http://192.168.4.1/`.
5. Connect from a host on the same AP to the **Portal's IP** (shown on the page `{{CLIENT}}` and in the ESP32 DHCP log; the PC itself consumes one address, so it is often `.4`):
   ```bash
   adb connect <PORTAL_IP>:5555
   ```
6. On Portal hardware the **Share** button triggers the Android HOME intent; the **PS/Home** button is handled by Sony's qmaster UI. To make Share return to Vulcan, set it as the HOME role (persists across reboots):
   ```bash
   adb shell cmd role add-role-holder android.app.role.HOME dev.vulcanlauncher
   ```
   (`cmd package set-home-activity ...` alone did not stick on 6.0.0.)

### PS Portal 5.1.0 (default `www/` chain)

1. Power the ESP32 and join WiFi network **`PSPortalJailbreak`** (open, no internet).
2. Open **Settings → System → Software Update**, then tap **View details**.
3. Wait for the page to complete. Status page: `http://192.168.4.1/`.
4. Connect from a host on the same AP:
   ```bash
   adb connect <PORTAL_IP>:5555
   ```

### Notes

- Root, ADB, and `ro.vendor.disable.forbid_installapk=1` are **RAM-only** and revert on reboot. Installed APKs (Vulcan, Chiaki, etc.) and the Vulcan HOME role persist in `/data`.
- Retrying the exploit multiple times in the same boot degrades the GPU/driver state (`T1_INJECT_FAIL`); reboot the Portal before trying again.
- Cold-boot reliability in validation: 2/3 success (~67%). The failure mode is the native stage not landing (`raw.root.markers s2=1`, no `/launcher.apk`, no ADB) — reboot the Portal and retry. The `rc.sh` wait/retry only helps once the root child runs.
- The default 5.1.0 chain (`www/`) does not root 6.0.0/7.3.0; use `--fw73 --apk` for those.

## Configuration

Run `idf.py menuconfig` → *PS Portal Jailbreak device*:

| Option | Default | Notes |
|---|---|---|
| `PSPP_AP_SSID` | `PSPortalJailbreak` | SoftAP SSID |
| `PSPP_AP_PASSWORD` | *(empty = open)* | 8–63 chars enables WPA2-PSK |
| `PSPP_AP_CHANNEL` | `1` | 2.4 GHz channel |
| `PSPP_MAX_CLIENTS` | `4` | Max concurrent stations |
| `PSPP_TX_POWER_QDBM` | `60` (15.0 dBm) | Balanced for ESP32-WROOM-32 (use `34` / 8.5 dBm on ESP32-C3 SuperMini) |

## Layout

- `main/` — SoftAP (`wifi_ap.c`), DNS responder (`dns_server.c`), SNTP responder (`ntp_server.c`), HTTP/HTTPS server (`http_server.c`), APK flash-partition reader (`apk_store.c`).
- `tools/` — certificate generator (`make_certs.py`), asset embedder (`make_web_content.py`), build/flash driver (`build_and_flash.py`).
- `www/` — static web assets and prebuilt payloads (`__ADB_PUB_KEY__` injected at build time).
- `7_3_0_WIP/` — 7.3.0 / 6.0.0 exploit chain (payload DEX, `myroot` stage2 source/binaries, validation notes in `VALIDATION_6_0_0.md`).
- `payloads/` — update manifest JWT.

## Validation

The 6.0.0 on-device validation (automatic root + ADB + Vulcan install/open, logs and root causes) is documented in [`7_3_0_WIP/VALIDATION_6_0_0.md`](7_3_0_WIP/VALIDATION_6_0_0.md). Raw logs collected during the session were stored locally under `build/validation/` (gitignored).

## Credits

This repository is a derivative of the original work below; the original git history is preserved.

- **qLiteOut** by **Sy1ens** (https://codeberg.org/Sy1ens/qLiteOut) — original standalone ESP32 firmware, 5.1.0 chain, and the `7_3_0_WIP/` base from which this repository is derived.
- **Redmoneydash** — temporary root proof-of-concept on PS Portal firmware 7.3.0, which forms the basis of the `7_3_0_WIP/` chain.
- The PS Portal 6.0.0 validation and fixes documented here (SELinux u8/`strb`, `rc.sh` in `u:r:shell:s0`, `/data/local/tmp/l.apk`, package-service wait/retry, slim post-exploit diagnostics, cold-boot tests, Vulcan/Chiaki checks) build on that original work.
