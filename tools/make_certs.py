#!/usr/bin/env python3
"""Generate the TLS leaf certificate served by the firmware.

The PS Portal trusts emSign ECC Root CA - G3. The publicly disclosed eMudhra
intermediate from mitmproxy v12.3.1 chains up to it, so we mint a P-256 leaf
signed by that intermediate with SANs for all intercepted hostnames. The
device validates leaf → EM OV TLS CA - G3C → emSign Root TLS CA - G3 →
trusted root.

The intermediate bundle is fetched on demand into .cache/emudhra_chain.pem
from mitmproxy v12.3.1 and SHA-256 verified (or pass --chain for offline use),
so no private key material is committed to the repository.

Outputs (into certs/, gitignored — fresh key material per run):
  leaf_cert.pem   the P-256 leaf
  leaf_key.pem    its private key
  server.pem      leaf + intermediate + cross-signed root (what the AP serves)
  chain.pem       intermediate + cross-signed root (reference only)

Requires the `openssl` CLI (macOS LibreSSL / OpenSSL 3.x+ both fine; the
Python `cryptography` module is deliberately NOT used).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
CACHE_DIR = HERE.parent / ".cache"
DEFAULT_CHAIN_PEM = CACHE_DIR / "emudhra_chain.pem"
OUT_DIR = HERE.parent / "certs"

MITMPROXY_CERTS_URL = (
    "https://raw.githubusercontent.com/mitmproxy/mitmproxy/v12.3.1/mitmproxy/certs.py"
)
EMUDHRA_CHAIN_SHA256 = (
    "69df0127f5d8e36756b4edd1a0ebca2a85a40eda94f43ac340841c475c7dce9d"
)

SANS = [
    "dwc.dl.playstation.net",
    "www.playstation.com",
    # Telemetry publish POST occurs during the update-offer / View-details
    # flow; without a SAN match the handshake aborts before WebView opens.
    "telemetry-web.api.playstation.com",
    # SSO token refresh probed by the network screens on connect.
    "ca.account.sony.com",
    # Android NetworkMonitor HTTPS captive-portal probe hosts so the WiFi
    # network reaches NET_CAPABILITY_VALIDATED without upstream internet.
    "connectivitycheck.gstatic.com",
    "www.google.com",
    "play.googleapis.com",
]

# Chromium 85+ (including the PS Portal's Chromium 109 WebView) enforces the
# CA/B Forum 398-day maximum lifetime on any leaf chaining to a publicly
# trusted root (ERR_CERT_VALIDITY_TOO_LONG). Android's OkHttp/Conscrypt stack
# does NOT enforce this cap, which previously caused all OkHttp hosts to pass
# while www.playstation.com (WebView) aborted the TLS handshake. Keep <= 397 d.
VALIDITY_DAYS = 365
BACKDATE_DAYS = 2

EXT_FILE = """\
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = @alt_names

[alt_names]
{san_lines}
"""


def find_openssl() -> str:
    found = shutil.which("openssl")
    if found:
        return found
    if sys.platform == "win32":
        for cand in (
            Path(r"C:\Program Files\Git\usr\bin\openssl.exe"),
            Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe"),
            Path(r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe"),
        ):
            if cand.is_file():
                return str(cand)
    sys.exit("openssl CLI not found in PATH (install OpenSSL or Git for Windows).")


OPENSSL = find_openssl()


def run(cmd: list[str], stdin: str | None = None) -> str:
    if cmd and cmd[0] == "openssl":
        cmd = [OPENSSL, *cmd[1:]]
    # Force UTF-8 instead of the Windows locale code page (cp1252) so OpenSSL
    # output round-trips identically on every host.
    proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        sys.exit(f"command failed: {' '.join(cmd)}\n{proc.stderr}")
    return proc.stdout


def load_chain_pem(chain_path: Path | None) -> str:
    """Load and verify the eMudhra intermediate bundle (fetching into .cache/
    from mitmproxy v12.3.1 if not already cached)."""
    path = chain_path or DEFAULT_CHAIN_PEM
    if not path.is_file():
        if chain_path is not None:
            sys.exit(f"chain PEM not found: {chain_path}")
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        print("fetching intermediate chain from mitmproxy v12.3.1 ...")
        src = urllib.request.urlopen(MITMPROXY_CERTS_URL, timeout=30).read().decode("utf-8")
        m = re.search(r"EMUDHRA_CHAIN_PEM[^\"']*[\"']{3}(.*?)[\"']{3}", src, re.S)
        if not m:
            sys.exit("could not locate EMUDHRA_CHAIN_PEM in mitmproxy/certs.py")
        pem = m.group(1).strip() + "\n"
        got = hashlib.sha256(pem.encode()).hexdigest()
        if got != EMUDHRA_CHAIN_SHA256:
            sys.exit(f"chain sha256 mismatch!\n  want {EMUDHRA_CHAIN_SHA256}\n  got  {got}")
        path.write_text(pem, encoding="utf-8")
    data = path.read_text(encoding="utf-8")
    got = hashlib.sha256(data.encode()).hexdigest()
    if got != EMUDHRA_CHAIN_SHA256:
        sys.exit(f"{path}: sha256 mismatch (got {got})")
    return data


def split_pem(data: str) -> tuple[str, list[str]]:
    """Return (private key PEM, list of certificate PEMs)."""
    key = re.search(r"-----BEGIN PRIVATE KEY-----.*?-----END PRIVATE KEY-----",
                    data, re.S)
    certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                       data, re.S)
    if not key:
        sys.exit("no PRIVATE KEY block found in chain PEM")
    if len(certs) < 3:
        sys.exit(f"expected >=3 certificates in chain PEM, got {len(certs)}")
    return key.group(0), certs


def subject_of(pem: str) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False,
                                     encoding="utf-8") as f:
        f.write(pem)
        path = f.name
    try:
        out = run(["openssl", "x509", "-in", path, "-noout", "-subject"])
    finally:
        Path(path).unlink()
    return out.strip()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--days", type=int, default=VALIDITY_DAYS,
                    help=f"leaf validity in days (default {VALIDITY_DAYS})")
    ap.add_argument("--chain", type=Path, default=None,
                    help="local path to emudhra_chain.pem (default: fetch into .cache/)")
    args = ap.parse_args()

    data = load_chain_pem(args.chain)
    inter_key, certs = split_pem(data)
    # certs[0] = EM OV TLS CA - G3C (our signing CA), certs[1] = its
    # cross-signed parent. certs[2] (Comodo cross of G3C) is not served.
    intermediate, cross_root = certs[0], certs[1]

    if "EM OV TLS CA - G3C" not in subject_of(intermediate):
        sys.exit("unexpected intermediate certificate — check emudhra_chain.pem")

    OUT_DIR.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        key_path = td / "leaf_key.pem"
        csr_path = td / "leaf.csr"
        leaf_path = td / "leaf_cert.pem"
        ext_path = td / "leaf.ext"
        ca_path = td / "intermediate.pem"
        ca_key_path = td / "intermediate_key.pem"

        ca_path.write_text(intermediate, encoding="utf-8")
        ca_key_path.write_text(inter_key, encoding="utf-8")
        ext_path.write_text(EXT_FILE.format(
            san_lines="\n".join(f"DNS.{i + 1} = {h}" for i, h in enumerate(SANS))),
            encoding="utf-8")

        run(["openssl", "genpkey", "-algorithm", "EC",
             "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key_path)])
        run(["openssl", "req", "-new", "-sha256", "-key", str(key_path),
             "-subj", f"/CN={SANS[0]}", "-out", str(csr_path)])
        # Random positive 128-bit serial (high bit cleared) so WebView never
        # collides cached certs across rebuilds.
        serial = f"0x{(secrets.randbits(127) | 1):032x}"

        # Backdate notBefore by BACKDATE_DAYS so the cert is already valid
        # even if the Portal syncs its clock to ntp_server.c's midnight UTC
        # epoch (NTP_BASE_1900) or has minor RTC skew. OpenSSL 3.2+ supports
        # -not_before/-not_after; fall back to -days on older OpenSSL/LibreSSL.
        now = datetime.datetime.now(datetime.timezone.utc)
        nb = now - datetime.timedelta(days=BACKDATE_DAYS)
        na = nb + datetime.timedelta(days=args.days)
        fmt = "%Y%m%d%H%M%SZ"

        sign_base = [
            OPENSSL, "x509", "-req", "-sha256",
            "-in", str(csr_path), "-CA", str(ca_path), "-CAkey", str(ca_key_path),
            "-set_serial", serial, "-extfile", str(ext_path),
            "-out", str(leaf_path),
        ]
        probe = subprocess.run(
            sign_base + ["-not_before", nb.strftime(fmt), "-not_after", na.strftime(fmt)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        if probe.returncode != 0:
            run(sign_base + ["-days", str(args.days)])

        leaf = leaf_path.read_text(encoding="utf-8")
        leaf_key = key_path.read_text(encoding="utf-8")

    (OUT_DIR / "leaf_cert.pem").write_text(leaf, encoding="utf-8")
    (OUT_DIR / "leaf_key.pem").write_text(leaf_key, encoding="utf-8")
    (OUT_DIR / "server.pem").write_text(
        "\n".join([leaf, intermediate, cross_root]) + "\n", encoding="utf-8")
    (OUT_DIR / "chain.pem").write_text(
        "\n".join([intermediate, cross_root]) + "\n", encoding="utf-8")

    print(f"leaf:    {OUT_DIR / 'leaf_cert.pem'}")
    print(f"key:     {OUT_DIR / 'leaf_key.pem'}")
    print(f"server:  {OUT_DIR / 'server.pem'} (leaf + intermediate + cross root)")
    print(f"SANs:    {', '.join(SANS)}")
    print(f"valid:   {args.days} days")


if __name__ == "__main__":
    main()