#!/usr/bin/env python3
r"""
pspp_server.py — Windows port of the psportal-root ESP32 appliance.

One process provides the whole fake network for the Portal:
  UDP :53   DNS — every A query -> gateway IP (like dns_server.c)
  UDP :123  SNTP — replies with real current time (better than the ESP32's
            fixed epoch; the Portal's network screens stall without an answer)
  TCP :80   HTTP dispatcher (http_server.c port)
  TCP :443  HTTPS dispatcher, certs/server.pem chain + leaf key
            (eMudhra intermediate -> emSign ECC Root CA - G3, trusted by Portal)

Dispatch mirrors http_server.c:
  dwc.dl.playstation.net              -> JWT on /info.json, else 403
  telemetry-web.api.playstation.com   -> 200 {"status":"OK"}
  ca.account.sony.com                 -> 400 invalid_grant
  connectivitycheck.* / generate_204  -> 204
  <gateway ip>                        -> plaintext status page
  www.playstation.com                 -> exploit page + assets (serve_www/)
  anything else                       -> 204

Usage:
  python pspp_server.py --root .. [--gw 192.168.137.1] [--dns-bind 192.168.137.2]
"""

import argparse, http.server, os, socket, socketserver, ssl, struct, sys, threading, time

PROBE_HOSTS = {
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "connectivitycheck.gstatic.cn",
    "clients3.google.com",
}
# Hosts our cert covers / our dispatcher fakes. Everything else in DNS
# forwards upstream so the Portal sees REAL internet (selective mode).
INTERCEPT_HOSTS = {
    "dwc.dl.playstation.net",
    "www.playstation.com",
}
CHEAP_PATHS = {"/_beacon", "/_hb", "/_report", "/favicon.ico"}
ASSET_SUFFIXES = (".js", ".css", ".json", ".wasm", ".png", ".webp", ".svg", ".txt")
TELEMETRY_OK = b'{"status":"OK"}'
CMD_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cmd_queue.txt")
SSO_REFUSED = (b'{"error":"invalid_grant","error_description":"Invalid refresh '
               b'token","error_code":4159,"error_uri":"https://auth.api.'
               b'sonyentertainmentnetwork.com/openapi/docs"}')

def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

# ---------------------------------------------------------------- DNS :53 --
def dns_qname_qtype(pkt):
    i = 12
    labels = []
    while i < len(pkt):
        l = pkt[i]
        if l == 0:
            i += 1
            break
        if l & 0xC0:
            return None, -1
        labels.append(pkt[i + 1:i + 1 + l].decode(errors="replace").lower())
        i += 1 + l
    if i + 4 > len(pkt):
        return None, -1
    return ".".join(labels), (pkt[i] << 8) | pkt[i + 1]

def dns_reply(pkt, gw_bytes):
    qtype = (pkt[-2] << 8) | 0  # placeholder, real parse below
    name, qt = dns_qname_qtype(pkt)
    if name is None:
        return None, None
    resp = bytearray()
    resp += pkt[:2]                       # ID
    resp += bytes([(pkt[2] & 0x01) | 0x80, 0x80])  # QR + RD echo + RA, NOERROR
    resp += b"\x00\x01"                    # QDCOUNT
    answers = 1 if qt == 1 else 0
    resp += bytes([0, answers, 0, 0, 0, 0])
    # echo question verbatim
    i = 12
    while pkt[i] != 0:
        i += 1 + pkt[i]
    qend = i + 1 + 4
    resp += pkt[12:qend]
    if answers:
        resp += b"\xc0\x0c"                # name ptr
        resp += b"\x00\x01\x00\x01"        # A IN
        resp += b"\x00\x00\x01\x2c"        # TTL 300
        resp += b"\x00\x04" + gw_bytes
    return bytes(resp), name

def os_resolve(pkt, name):
    """Answer via the OS resolver (getaddrinfo) — works on networks where
    raw UDP:53 upstream is filtered. Synthesizes A/AAAA records."""
    name, qt = dns_qname_qtype(pkt)
    if name is None or name.endswith(".local") or name.endswith(".mshome.net") \
            or name.endswith(".in-addr.arpa"):
        # don't wait on resolver timeouts for junk names
        resp = bytearray(pkt[:2])
        resp += bytes([(pkt[2] & 0x01) | 0x80, 0x83])  # QR + NXDOMAIN
        resp += b"\x00\x01\x00\x00\x00\x00\x00\x00"
        i = 12
        while pkt[i] != 0:
            i += 1 + pkt[i]
        resp += pkt[12:i + 5]
        return bytes(resp)

    addrs = []
    fam = socket.AF_INET if qt == 1 else socket.AF_INET6 if qt == 28 else 0
    if fam:
        try:
            for r in socket.getaddrinfo(name, None, fam, socket.SOCK_STREAM):
                addrs.append(r[4][0])
        except Exception:
            pass
    addrs = list(dict.fromkeys(addrs))[:4]

    resp = bytearray()
    resp += pkt[:2]
    resp += bytes([(pkt[2] & 0x01) | 0x80, 0x80 if addrs else 0x83])
    resp += b"\x00\x01"
    resp += bytes([0, len(addrs), 0, 0, 0, 0])
    i = 12
    while pkt[i] != 0:
        i += 1 + pkt[i]
    resp += pkt[12:i + 5]
    for a in addrs:
        resp += b"\xc0\x0c"
        if qt == 1:
            resp += b"\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04"
            resp += socket.inet_aton(a)
        else:
            resp += b"\x00\x1c\x00\x01\x00\x00\x01\x2c\x00\x10"
            resp += socket.inet_pton(socket.AF_INET6, a)
    return bytes(resp)


def run_dns(bind_ip, gw_ip, upstream, redirect_all):
    gw = socket.inet_aton(gw_ip)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind_ip, 53))
    up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    up.settimeout(4)
    mode = "ALL" if redirect_all else "selective"
    log(f"DNS  {bind_ip}:53  mode={mode} ->{gw_ip}  upstream={upstream}")
    while True:
        try:
            pkt, peer = s.recvfrom(512)
        except Exception:
            continue
        name, _ = dns_qname_qtype(pkt)
        hit = redirect_all or (name is not None and any(
            name == h or name.endswith("." + h) for h in INTERCEPT_HOSTS))
        if hit:
            resp, _ = dns_reply(pkt, gw)
            if resp:
                s.sendto(resp, peer)
                log(f"DNS  {name or '?'} -> {gw_ip}  ({peer[0]})")
            continue
        # passthrough via the OS resolver — raw UDP:53 upstreams are dead on
        # this network (Comcast blocks/filter; OS uses IPv6 DNS/DoH instead)
        try:
            resp = os_resolve(pkt, name)
            if resp:
                s.sendto(resp, peer)
                log(f"DNS  ok {name or '?'}  ({peer[0]})")
        except Exception:
            continue

# ---------------------------------------------------------------- NTP :123 -
NTP_EPOCH_1900 = 2208988800  # seconds 1900->1970

def run_ntp(bind_ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind_ip, 123))
    log(f"NTP  {bind_ip}:123  real-time SNTP")
    while True:
        try:
            req, peer = s.recvfrom(512)
        except Exception:
            continue
        if len(req) < 48 or (req[0] & 0x07) != 3:
            continue
        now = int(time.time()) + NTP_EPOCH_1900
        resp = bytearray(48)
        resp[0] = 0x24          # LI=0 VN=4 mode=4
        resp[1] = 2             # stratum
        resp[2] = req[2]
        resp[3] = 0xDA
        struct.pack_into(">I", resp, 8, 100)
        struct.pack_into(">I", resp, 16, now)
        resp[32:36] = req[40:44]            # originate = client transmit
        struct.pack_into(">I", resp, 36, now)
        struct.pack_into(">I", resp, 40, now)
        s.sendto(bytes(resp), peer)
        log(f"NTP  reply -> {peer[0]}")

# ------------------------------------------------------------- HTTP/HTTPS --
def make_handler(www_dir, jwt_bytes, gw_ip, pup_file=None):
    page_files = {
        "/":                      ("index.html", "text/html; charset=utf-8"),
        "/v8prim.js":             ("v8prim.js", "application/javascript; charset=utf-8"),
        "/root_adb_payload.js":   ("root_adb_payload.js", "application/javascript; charset=utf-8"),
        "/root_adb.js":           ("root_adb.js", "application/javascript; charset=utf-8"),
        "/root_ui.js":            ("root_ui.js", "application/javascript; charset=utf-8"),
    }

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _host(self):
            h = self.headers.get("Host", "").lower().rstrip(".")
            return h.split(":")[0] if not h.startswith("[") else h

        def _path(self):
            p = self.path.split("?")[0].split("#")[0]
            return p or "/"

        def _send(self, code, body=b"", ctype=None, extra=None):
            self.send_response(code)
            if ctype:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store, max-age=0")
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)

        def _drain(self):
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return
            while n > 0:
                chunk = self.rfile.read(min(n, 4096))
                if not chunk:
                    break
                n -= len(chunk)

        def _dispatch(self):
            host, path = self._host(), self._path()
            log(f"HTTP {self.client_address[0]} {self.command} {host}{path}")
            with open(os.path.join(os.path.dirname(__file__), "access.log"), "a", encoding="utf-8") as _al:
                _al.write(f"{time.strftime('%H:%M:%S')} {self.client_address[0]} {self.command} {host}{self.path}\n")

            if path == "/cmd":
                if self.command == "GET":
                    cmd = ""
                    try:
                        if os.path.exists(CMD_FILE):
                            with open(CMD_FILE, "r", encoding="utf-8", errors="replace") as f:
                                lines = f.readlines()
                            if lines:
                                cmd = lines[0].strip()
                                with open(CMD_FILE, "w", encoding="utf-8") as f:
                                    f.writelines(lines[1:])
                    except Exception:
                        pass
                    self._send(200, cmd.encode(), "text/plain")
                    if cmd:
                        log(f"    CMD-> {cmd[:200]}")
                else:
                    n = int(self.headers.get("Content-Length", "0") or 0)
                    body = self.rfile.read(n) if n else b""
                    log(f"    CMD<- {body[:3000]!r}")
                    try:
                        open(os.path.join(os.path.dirname(__file__), "cmd_output.txt"), "ab").write(body + b"\n---\n")
                    except Exception:
                        pass
                    self._send(200)
                return

            if path.startswith("/rb") or path.startswith("/ua"):
                n = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(n) if n else b""
                log(f"    EXFIL {path} {len(body)}B: {body[:3000]!r}")
                try:
                    open(os.path.join(os.path.dirname(__file__), "exfil_" + path.strip("/").replace("/", "_") + ".bin"), "ab").write(body)
                except Exception:
                    pass
                self._send(200)
                return

            if host == "dwc.dl.playstation.net":
                if path.endswith("/info.json"):
                    log("    -> update manifest JWT")
                    self._send(200, jwt_bytes, "application/json")
                elif path.endswith(".pup"):
                    pup_path = pup_file
                    if pup_path and os.path.isfile(pup_path):
                        fsize = os.path.getsize(pup_path)
                        log(f"    -> serving PUP {pup_path} ({fsize} bytes)")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(fsize))
                        self.end_headers()
                        with open(pup_path, "rb") as pf:
                            while True:
                                chunk = pf.read(65536)
                                if not chunk:
                                    break
                                self.wfile.write(chunk)
                    else:
                        log(f"    -> PUP not found: {pup_path}")
                        self._send(404)
                else:
                    log("    -> update host 403")
                    self._send(403)
                return

            if host == "telemetry-web.api.playstation.com":
                self._drain()
                self._send(200, TELEMETRY_OK, "application/json")
                return

            if host == "ca.account.sony.com":
                self._drain()
                self._send(400, SSO_REFUSED, "application/json")
                return

            if host in PROBE_HOSTS:
                self._send(204)
                return

            if host == gw_ip:
                body = (f"PS Portal jailbreak (Windows)\n"
                        f"Serving www.playstation.com exploit assets\n"
                        f"ADB: connect <portal-ip>:5555 after Jailbreak\n").encode()
                self._send(200, body, "text/plain; charset=utf-8")
                return

            if host == "www.playstation.com":
                if path in CHEAP_PATHS or path.startswith("/_report"):
                    from urllib.parse import urlparse, parse_qs
                    q = parse_qs(urlparse(self.path).query)
                    body = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0)) if self.command == "POST" else b""
                    log(f"    REPORT t={q.get('t',['?'])[0]} m={q.get('m',['?'])[0][:400]} body={body[:200]!r}")
                    self._send(204)
                    return
                fn = page_files.get(path)
                if fn is None:
                    if path.endswith(ASSET_SUFFIXES):
                        self._send(404)
                        return
                    fn = page_files["/"]
                fpath = os.path.join(www_dir, fn[0])
                if not os.path.exists(fpath):
                    self._send(404)
                    return
                data = open(fpath, "rb").read()
                if fn[0] == "index.html":
                    data = data.replace(b"{{CLIENT}}",
                                        self.client_address[0].encode())
                log(f"    -> page {fn[0]} ({len(data)}B)")
                self._send(200, data, fn[1])
                return

            if path.startswith("/generate_204") or path.startswith("/gen_204"):
                self._send(204)
                return

            self._send(204)

        do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = _dispatch

        def log_message(self, *a):
            pass

    return H

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--gw", default="192.168.137.1", help="IP DNS answers point to (hotspot gateway)")
    ap.add_argument("--dns-bind", default="0.0.0.0")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--no-dns", action="store_true")
    ap.add_argument("--no-ntp", action="store_true")
    ap.add_argument("--upstream", default="75.75.75.75")
    ap.add_argument("--all", action="store_true",
                    help="answer every A query with --gw (isolated mode)")
    ap.add_argument("--pup", default=None, help="PUP file to serve for firmware downloads")
    args = ap.parse_args()

    www_dir = os.path.join(args.root, "serve_www")
    if not os.path.isdir(www_dir):
        # This repo keeps the assets directly in 7_3_0_WIP/ (no serve_www/).
        script_dir = os.path.dirname(os.path.abspath(__file__))
        if os.path.isfile(os.path.join(script_dir, "index.html")):
            www_dir = script_dir

    def _find(rel):
        p = os.path.join(args.root, rel)
        if os.path.isfile(p):
            return p
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return os.path.join(repo_root, rel)

    jwt_path = _find(os.path.join("payloads", "info.json.jwt"))
    cert_path = _find(os.path.join("certs", "server.pem"))
    key_path = _find(os.path.join("certs", "leaf_key.pem"))

    jwt_bytes = open(jwt_path, "rb").read()
    log(f"www={www_dir}  jwt={len(jwt_bytes)}B  cert={cert_path}")

    if not args.no_dns:
        for bip in args.dns_bind.split(","):
            threading.Thread(target=run_dns,
                             args=(bip.strip(), args.gw, args.upstream, args.all),
                             daemon=True).start()
    if not args.no_ntp:
        threading.Thread(target=run_ntp, args=(args.bind,), daemon=True).start()

    if args.pup:
        log(f"PUP={args.pup} ({os.path.getsize(args.pup)} bytes)")
    handler = make_handler(www_dir, jwt_bytes, args.gw, pup_file=args.pup)

    httpd = socketserver.ThreadingTCPServer((args.bind, 80), handler)
    httpd.allow_reuse_address = True
    httpd.daemon_threads = True
    log(f"HTTP {args.bind}:80")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    raw = socketserver.ThreadingTCPServer((args.bind, 443), handler)
    raw.allow_reuse_address = True
    raw.daemon_threads = True
    raw.socket = ctx.wrap_socket(raw.socket, server_side=True)
    threading.Thread(target=raw.serve_forever, daemon=True).start()
    log(f"HTTPS {args.bind}:443 (trusted chain -> emSign ECC Root CA - G3)")

    httpd.serve_forever()

if __name__ == "__main__":
    main()
