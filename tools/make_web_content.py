#!/usr/bin/env python3
"""Embed the web assets + TLS material into a C translation unit.

Reads (paths relative to the project root):
  www/index.html            -> served as "/"        (the {{CLIENT}} template)
  www/v8prim.js             -> served verbatim
  www/root_adb_payload.js   -> served verbatim      (DEX, base64-gz)
  www/root_adb.js           -> served verbatim
  www/root_ui.js            -> served verbatim
  payloads/info.json.jwt    -> the update-offer JWT bytes
  certs/server.pem          -> TLS chain (make_certs.py output)
  certs/leaf_key.pem        -> TLS leaf private key

Writes main/generated/web_content.{c,h} consumed by http_server.c.
Run after tools/make_certs.py (certs/ must exist).
"""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent                 # project root
OUT_DIR = ROOT / "main" / "generated"

# (source path relative to project root, served path, MIME)
WEB_FILES = [
    ("www/index.html", "/", "text/html; charset=utf-8"),
    ("www/v8prim.js", "/v8prim.js", "application/javascript; charset=utf-8"),
    ("www/root_adb_payload.js", "/root_adb_payload.js",
     "application/javascript; charset=utf-8"),
    ("www/root_adb.js", "/root_adb.js", "application/javascript; charset=utf-8"),
    ("www/root_ui.js", "/root_ui.js", "application/javascript; charset=utf-8"),
]

JWT_REL = "payloads/info.json.jwt"
SERVER_CERT_REL = "certs/server.pem"
LEAF_KEY_REL = "certs/leaf_key.pem"
ADB_KEY_PLACEHOLDER = b"__ADB_PUB_KEY__"

BLOB_LINE_WIDTH = 12  # bytes per line in the generated arrays


def c_array(name: str, data: bytes, nul: bool = False) -> str:
    """Emit a C byte array. nul=True appends a 0x00 terminator: mbedtls only
    treats a buffer as PEM when its last byte is NUL (x509_crt_parse /
    pk_parse_key both reject unterminated PEM), so every embedded PEM must
    carry one. sizeof()-based lengths then include the NUL, which is the
    documented mbedtls usage (and what ESP-IDF's xxd -i examples do)."""
    if nul:
        data = data + b"\x00"
    lines = [f"const uint8_t {name}[{len(data)}] = {{"]
    for i in range(0, len(data), BLOB_LINE_WIDTH):
        chunk = data[i:i + BLOB_LINE_WIDTH]
        lines.append("    " + ",".join(f"0x{b:02x}" for b in chunk) + ",")
    lines.append("};\n")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--www", default=None,
                    help="directory to read web assets from instead of "
                         "www/ (used for --with-apk variant staging)")
    ap.add_argument("--adbkey",
                    default=str(Path.home() / ".android" / "adbkey.pub"),
                    help="ADB public key injected into root_adb_payload.js "
                         "at build time (default: ~/.android/adbkey.pub)")
    args = ap.parse_args()

    def resolve(rel: str) -> Path:
        if rel.startswith("www/") and args.www:
            return Path(args.www) / Path(rel).name
        return ROOT / rel

    missing = [rel for rel, _, _ in WEB_FILES
               if not resolve(rel).is_file()]
    for rel in (JWT_REL, SERVER_CERT_REL, LEAF_KEY_REL):
        if not resolve(rel).is_file():
            missing.append(rel)
    if missing:
        sys.exit("missing input(s): " + ", ".join(missing)
                 + "\nRun tools/make_certs.py first (and check www/, "
                   "payloads/ exist).")

    blobs: list[str] = []
    entries: list[str] = []
    total = 0

    # Read every asset first (with the build-time ADB key injected) so the
    # index page can be rewritten with content-hash cache-busters. The
    # Portal WebView caches JS aggressively; a fixed "?v=" that survives a
    # firmware rebuild can mix an old root_adb.js with a new payload (or
    # vice versa) and hang/fail the chain. A hash of the actual bytes makes
    # the URL change exactly when the file changes.
    datas: dict[str, bytes] = {}
    for rel, served, _mime in WEB_FILES:
        data = resolve(rel).read_bytes()
        if ADB_KEY_PLACEHOLDER in data:
            key_path = Path(args.adbkey)
            if not key_path.is_file():
                sys.exit(
                    f"ADB public key not found at {key_path}.\n"
                    "Run `adb start-server` to generate ~/.android/adbkey.pub "
                    "or pass --adbkey <path>."
                )
            # Strip any trailing user@hostname comment so the embedded image
            # carries only the key material (plus a neutral label).
            key_parts = key_path.read_text(encoding="utf-8").strip().split()
            key_str = f"{key_parts[0]} adb@host" if key_parts else ""
            data = data.replace(ADB_KEY_PLACEHOLDER, key_str.encode("ascii"))
        datas[served] = data

    hashes = {served: hashlib.sha256(data).hexdigest()[:12]
              for served, data in datas.items()}

    def _bust(m: re.Match[bytes]) -> bytes:
        path = m.group(2).decode("ascii", "ignore")
        h = hashes.get(path)
        if h is None:
            return m.group(0)
        return m.group(1) + m.group(2) + b"?v=" + h.encode("ascii") + m.group(1)

    if "/" in datas:
        datas["/"] = re.sub(rb'(["\'])(/[^"\']*?)(?:\?[^"\']*)?\1', _bust,
                            datas["/"])

    for rel, served, mime in WEB_FILES:
        data = datas[served]
        total += len(data)
        sym = "web_" + served.strip("/").replace(".", "_").replace("/", "_")
        if served == "/":
            sym = "web_index_html"
        blobs.append(c_array(sym, data))
        entries.append(f'    {{ "{served}", "{mime}", {len(data)}, {sym} }},')

    jwt = resolve(JWT_REL).read_bytes()
    cert = resolve(SERVER_CERT_REL).read_bytes()
    key = resolve(LEAF_KEY_REL).read_bytes()
    total += len(jwt) + len(cert) + len(key)

    blobs.append(c_array("update_jwt", jwt))
    # PEM blobs get a NUL terminator: mbedtls only recognises PEM input when
    # the buffer's last byte is '\0' (see c_array docstring).
    blobs.append(c_array("tls_cert_pem", cert, nul=True))
    blobs.append(c_array("tls_key_pem", key, nul=True))

    header = f"""\
/* Generated by tools/make_web_content.py — do not edit. */
#pragma once

#include <stddef.h>
#include <stdint.h>

typedef struct {{
    const char *path;   /* request path, query string excluded */
    const char *mime;   /* Content-Type value */
    size_t len;
    const uint8_t *data;
}} web_file_t;

extern const web_file_t web_files[];
extern const size_t web_files_count;

/* Forged dwc.dl.playstation.net .../info.json response (JWT bytes). */
extern const uint8_t update_jwt[];
extern const size_t update_jwt_len;

/* TLS material for esp_https_server (leaf + chain, leaf private key). */
extern const uint8_t tls_cert_pem[];
extern const size_t tls_cert_pem_len;
extern const uint8_t tls_key_pem[];
extern const size_t tls_key_pem_len;
"""

    source = f"""\
/* Generated by tools/make_web_content.py — do not edit.
 * Inputs: see WEB_FILES in the generator. Total embedded: {total} bytes. */
#include <stddef.h>
#include <stdint.h>

#include "web_content.h"

{chr(10).join(blobs)}
const web_file_t web_files[] = {{
{chr(10).join(entries)}
}};

const size_t web_files_count = sizeof(web_files) / sizeof(web_files[0]);

const size_t update_jwt_len = sizeof(update_jwt);
const size_t tls_cert_pem_len = sizeof(tls_cert_pem);
const size_t tls_key_pem_len = sizeof(tls_key_pem);
"""

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "web_content.h").write_text(header, encoding="utf-8")
    (OUT_DIR / "web_content.c").write_text(source, encoding="utf-8")

    print(f"wrote {OUT_DIR / 'web_content.c'} ({total} bytes embedded)")
    for rel, served, _ in WEB_FILES:
        print(f"  {served:<24} <- {rel}")
    print(f"  update_jwt               <- {JWT_REL}")
    print(f"  tls_cert_pem             <- {SERVER_CERT_REL}")
    print(f"  tls_key_pem              <- {LEAF_KEY_REL}")


if __name__ == "__main__":
    main()