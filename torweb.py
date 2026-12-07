#!/usr/bin/env python3
"""
torweb - Tor proxy service chay tren host (Render/Fly/Northflank...).

- Bat Tor trong container (SOCKS5 noi bo 127.0.0.1:9050, control 9051).
- Mo HTTP API: /status /exit /country /newip /healthz (bao ve bang TOR_API_TOKEN).
- Mo /tunnel: ong hai chieu (chunked) de torbridge.py o may owner noi vao,
  tu do dung SOCKS5 cua Tor nhu the no nam tren may minh.
- /download/extension.zip: tra file extension de cai o bat ky may nao.

Chi dung thu vien chuan Python 3.9+.
"""

import base64
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

PORT = int(os.environ.get("PORT", "10000"))
TOR_API_TOKEN = os.environ.get("TOR_API_TOKEN", "").strip()
SOCKS_HOST = "127.0.0.1"
SOCKS_PORT = int(os.environ.get("TOR_SOCKS_PORT", "9050"))
CONTROL_PORT = int(os.environ.get("TOR_CONTROL_PORT", "9051"))
BASE = Path(os.environ.get("TORWEB_DIR", "/tmp/torweb"))
CHECK_URL = os.environ.get("TORWEB_CHECK_URL", "https://ipwho.is/")
TUNNEL_UPSTREAM = os.environ.get("TORWEB_UPSTREAM", "%s:%d" % (SOCKS_HOST, SOCKS_PORT))
EXTENSION_FILE = Path(os.environ.get("TORWEB_EXTENSION", "extension.zip"))


# ---------------------------------------------------------------------------
# SOCKS5 client (de kiem tra IP that su di ra)
# ---------------------------------------------------------------------------
def socks_fetch(url, host=SOCKS_HOST, port=SOCKS_PORT, timeout=25):
    u = urlsplit(url)
    target, tport = u.hostname, u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("SOCKS5 handshake refused")
    hb = target.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", tport))
    rep = s.recv(4)
    if len(rep) < 4 or rep[1] != 0:
        raise RuntimeError("SOCKS5 connect failed (%s)" % (rep[1] if len(rep) > 1 else "?"))
    atyp = rep[3]
    if atyp == 1:
        s.recv(4)
    elif atyp == 3:
        s.recv(s.recv(1)[0])
    elif atyp == 4:
        s.recv(16)
    s.recv(2)
    if u.scheme == "https":
        s = ssl.create_default_context().wrap_socket(s, server_hostname=target)
    s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: torweb/1.0\r\n"
               "Accept: application/json\r\nConnection: close\r\n\r\n" % (path, target)).encode())
    data = b""
    while True:
        try:
            chunk = s.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    if b"chunked" in head.lower():
        out, buf = b"", body
        while True:
            line, _, rest = buf.partition(b"\r\n")
            try:
                size = int(line.strip().split(b";")[0], 16)
            except ValueError:
                break
            if size == 0:
                break
            out += rest[:size]
            buf = rest[size + 2:]
        body = out
    return body.decode("utf-8", "replace")


def _cf_trace():
    raw = socks_fetch("https://www.cloudflare.com/cdn-cgi/trace")
    data = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
    ip = data.get("ip")
    if not ip:
        raise RuntimeError("khong doc duoc ip tu cloudflare")
    return {"ok": True, "ip": ip, "country": (data.get("loc") or "").upper() or None,
            "country_name": None, "org": "Cloudflare trace"}


def _ipwho():
    data = json.loads(socks_fetch(CHECK_URL))
    if data.get("success") is False:
        raise RuntimeError(data.get("message") or "ipwho tu choi")
    return {"ok": True, "ip": data.get("ip"),
            "country": (data.get("country_code") or "").upper() or None,
            "country_name": data.get("country"),
            "org": (data.get("connection") or {}).get("org")}


def _ipify():
    data = json.loads(socks_fetch("https://api.ipify.org?format=json"))
    return {"ok": True, "ip": data.get("ip"), "country": None,
            "country_name": None, "org": None}


def exit_info():
    errors = []
    for probe in (_cf_trace, _ipwho, _ipify):
        try:
            info = probe()
            if info.get("ip"):
                return info
        except Exception as exc:  # noqa: BLE001
            errors.append("%s: %s" % (probe.__name__.lstrip("_"), exc))
    return {"ok": False, "error": " | ".join(errors)}


# ---------------------------------------------------------------------------
# Tor control
# ---------------------------------------------------------------------------
class TorControl:
    def __init__(self, port=CONTROL_PORT, cookie_path=None):
        self.port = port
        self.cookie_path = Path(cookie_path) if cookie_path else None
        self.sock = None
        self.buf = b""

    def __enter__(self):
        if self.sock is None:
            self.connect()
        return self

    def __exit__(self, *exc):
        self.close()

    def connect(self):
        self.sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.sock.settimeout(20)
        self.command("PROTOCOLINFO 1")

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        self.buf = b""

    def _line(self):
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("control port closed")
            self.buf += chunk
        line, _, self.buf = self.buf.partition(b"\r\n")
        return line.decode("utf-8", "replace")

    def _reply(self):
        lines = []
        while True:
            line = self._line()
            lines.append(line)
            if len(line) >= 4 and line[3] == "-":
                continue
            break
        return "\n".join(lines)

    def command(self, line):
        self.sock.sendall((line + "\r\n").encode())
        return self._reply()

    def authenticate(self):
        token = self.cookie_path.read_bytes().hex() if self.cookie_path and self.cookie_path.exists() else ""
        reply = self.command("AUTHENTICATE " + token)
        if not reply.startswith("250"):
            raise RuntimeError("control auth failed: " + reply)

    def bootstrap(self):
        m = re.search(r"PROGRESS=(\d+)", self.command("GETINFO status/bootstrap-phase"))
        return int(m.group(1)) if m else -1


class TorService:
    def __init__(self):
        BASE.mkdir(parents=True, exist_ok=True)
        self.torrc = BASE / "torrc"
        self.cookie = BASE / "data" / "control_auth_cookie"
        self.log = BASE / "tor.log"
        self.state_file = BASE / "state.json"
        self.proc = None
        self.last_error = None

    def state(self):
        try:
            return json.loads(self.state_file.read_text())
        except Exception:  # noqa: BLE001
            return {}

    def save(self, **kw):
        st = self.state()
        st.update(kw)
        try:
            self.state_file.write_text(json.dumps(st))
        except OSError:
            pass

    def start(self):
        binary = shutil.which("tor") or "/usr/sbin/tor"
        if not Path(binary).exists():
            self.last_error = "khong tim thay binary tor"
            return False
        self.torrc.write_text(
            "SocksPort %s:%d\nControlPort %d\nCookieAuthentication 1\n"
            "DataDirectory %s\nLog notice file %s\n"
            % (SOCKS_HOST, SOCKS_PORT, CONTROL_PORT, BASE / "data", self.log))
        self.proc = subprocess.Popen([binary, "-f", str(self.torrc)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True

    def control(self):
        ctl = TorControl(cookie_path=self.cookie)
        try:
            ctl.connect()
            ctl.authenticate()
        except Exception:
            ctl.close()
            raise
        return ctl

    def bootstrap(self):
        try:
            with self.control() as ctl:
                return ctl.bootstrap()
        except Exception as exc:  # noqa: BLE001
            self.last_error = str(exc)
            return -1

    def set_country(self, cc):
        cc = (cc or "").strip().lower()
        with self.control() as ctl:
            if cc in ("", "off", "auto", "none"):
                ctl.command('SETCONF ExitNodes="" StrictNodes=0')
                self.save(country_lock=None)
                lock = None
            else:
                if not re.fullmatch(r"[a-z]{2}", cc):
                    raise RuntimeError("ma nuoc phai la 2 chu cai ISO")
                ctl.command("SETCONF ExitNodes={%s} StrictNodes=1" % cc.upper())
                self.save(country_lock=cc.upper())
                lock = cc.upper()
            ctl.command("SIGNAL NEWNYM")
        return lock

    def newip(self):
        with self.control() as ctl:
            ctl.command("SIGNAL NEWNYM")

    def status(self):
        boot = self.bootstrap()
        info = {"running": boot >= 0, "bootstrap": boot,
                "socks": "%s:%d" % (SOCKS_HOST, SOCKS_PORT),
                "country_lock": self.state().get("country_lock"),
                "error": self.last_error}
        if boot >= 100:
            info.update(exit_info())
        else:
            info["ok"] = False
            info.setdefault("error", "tor chua san sang")
        return info


TOR = TorService()


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ws_accept(key):
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()


def ws_send(sock, payload, opcode=0x2):
    if not payload:
        return
    head = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        head.append(n)
    elif n < 65536:
        head.append(126)
        head += struct.pack(">H", n)
    else:
        head.append(127)
        head += struct.pack(">Q", n)
    sock.sendall(bytes(head) + payload)


def ws_recv(rfile):
    head = rfile.read(2)
    if len(head) < 2:
        return None, b""
    opcode = head[0] & 0x0F
    masked = head[1] & 0x80
    n = head[1] & 0x7F
    if n == 126:
        n = struct.unpack(">H", rfile.read(2))[0]
    elif n == 127:
        n = struct.unpack(">Q", rfile.read(8))[0]
    mask = rfile.read(4) if masked else None
    data = rfile.read(n) if n else b""
    if mask:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return opcode, data


INDEX_HTML = """<!doctype html><html lang="vi"><meta charset="utf-8">
<title>Tor Route</title><style>
body{background:#101014;color:#e8e8ee;font:14px/1.5 system-ui,sans-serif;margin:0;padding:24px}
h1{font-size:18px;margin:0 0 4px}p{color:#8d8d9c;margin:4px 0 16px}
pre{background:#17171d;border:1px solid #26262f;border-radius:10px;padding:12px;overflow:auto;font-size:12px}
code{color:#7c5cff}</style>
<h1>Tor Route</h1><p>Tor chạy trên host này. Extension nối qua <code>torbridge.py</code> trên máy bạn.</p>
<pre id="s">dang tai...</pre><pre id="cmd"></pre>
<script>
fetch('/status').then(r=>r.json()).then(d=>{document.getElementById('s').textContent=JSON.stringify(d,null,2)})
.catch(e=>{document.getElementById('s').textContent='loi: '+e});
document.getElementById('cmd').textContent='python3 torbridge.py --server '+location.host+' --token <TOR_API_TOKEN>';
</script></html>"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "torweb/1.0"

    # --- helpers ---------------------------------------------------------
    def _json(self, payload, code=200):
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

    def _authorized(self, query):
        if not TOR_API_TOKEN:
            return True
        token = self.headers.get("X-Tor-Token") or (query.get("token") or [""])[0]
        return token == TOR_API_TOKEN

    # --- routes ----------------------------------------------------------
    def do_GET(self):  # noqa: N802
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path == "/healthz":
            return self._json({"ok": True})
        if u.path == "/":
            body = INDEX_HTML.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return self.wfile.write(body)
        if u.path == "/download/extension.zip":
            if not EXTENSION_FILE.exists():
                return self._json({"error": "chua co file extension.zip"}, 404)
            data = EXTENSION_FILE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", 'attachment; filename="tor-route-extension.zip"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        if not self._authorized(q):
            return self._json({"error": "sai token"}, 401)
        if u.path == "/ws":
            if not self._authorized(q):
                return self._json({"error": "sai token"}, 401)
            return self._ws()
        if u.path == "/status":
            return self._json(TOR.status())
        if u.path == "/exit":
            return self._json(exit_info())
        return self._json({"error": "khong co endpoint " + u.path}, 404)

    def do_POST(self):  # noqa: N802
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path == "/tunnel":
            if not self._authorized(q):
                return self._json({"error": "sai token"}, 401)
            return self._tunnel()
        if not self._authorized(q):
            return self._json({"error": "sai token"}, 401)
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}") if length else {}
        except json.JSONDecodeError:
            body = {}
        try:
            if u.path == "/country":
                lock = TOR.set_country(body.get("cc", ""))
                time.sleep(2)
                return self._json({"country_lock": lock, "exit": exit_info()})
            if u.path == "/newip":
                TOR.newip()
                time.sleep(2)
                return self._json({"message": "NEWNYM sent", "exit": exit_info()})
        except Exception as exc:  # noqa: BLE001
            return self._json({"error": str(exc)}, 500)
        return self._json({"error": "khong co endpoint " + u.path}, 404)

    # --- tunnel ----------------------------------------------------------
    def _tunnel(self):
        host, port = TUNNEL_UPSTREAM.split(":")
        try:
            upstream = socket.create_connection((host, int(port)), timeout=15)
        except OSError as exc:
            return self._json({"error": "upstream: %s" % exc}, 502)
        upstream.settimeout(None)

        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.flush()
        except OSError:
            upstream.close()
            return

        stop = threading.Event()

        def client_to_upstream():
            try:
                if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                    while not stop.is_set():
                        line = self.rfile.readline(65536)
                        if not line:
                            break
                        try:
                            size = int(line.strip().split(b";")[0] or b"0", 16)
                        except ValueError:
                            break
                        if size == 0:
                            self.rfile.readline(65536)
                            break
                        remaining = size
                        while remaining > 0 and not stop.is_set():
                            data = self.rfile.read(min(remaining, 65536))
                            if not data:
                                return
                            upstream.sendall(data)
                            remaining -= len(data)
                        self.rfile.readline(65536)
                else:
                    remaining = int(self.headers.get("Content-Length") or 0)
                    while remaining > 0 and not stop.is_set():
                        data = self.rfile.read(min(remaining, 65536))
                        if not data:
                            return
                        upstream.sendall(data)
                        remaining -= len(data)
            except OSError:
                pass
            finally:
                try:
                    upstream.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        threading.Thread(target=client_to_upstream, daemon=True).start()

        try:
            while not stop.is_set():
                data = upstream.recv(65536)
                if not data:
                    break
                self.wfile.write(b"%x\r\n" % len(data) + data + b"\r\n")
                self.wfile.flush()
        except OSError:
            pass
        finally:
            stop.set()
            try:
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except OSError:
                pass
            try:
                upstream.close()
            except OSError:
                pass
            # Dong han socket de client thay EOF va thread doc request body
            # dang block trong rfile duoc giai phong (neu khong, finish() treo).
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.close_connection = True


    # --- websocket tunnel (dung cho host chan stream request body, vd Render) ---
    def _ws(self):
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            return self._json({"error": "thieu Sec-WebSocket-Key"}, 400)
        host, port = TUNNEL_UPSTREAM.split(":")
        try:
            upstream = socket.create_connection((host, int(port)), timeout=15)
        except OSError as exc:
            return self._json({"error": "upstream: %s" % exc}, 502)
        upstream.settimeout(None)

        self.close_connection = True
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", ws_accept(key))
        self.end_headers()
        try:
            self.wfile.flush()
        except OSError:
            upstream.close()
            return

        self.connection.settimeout(None)
        stop = threading.Event()

        def upstream_to_ws():
            try:
                while not stop.is_set():
                    data = upstream.recv(65536)
                    if not data:
                        break
                    ws_send(self.connection, data, 0x2)
            except OSError:
                pass
            finally:
                stop.set()
                try:
                    ws_send(self.connection, b"", 0x8)
                except OSError:
                    pass
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        threading.Thread(target=upstream_to_ws, daemon=True).start()

        try:
            while not stop.is_set():
                opcode, data = ws_recv(self.rfile)
                if opcode is None:
                    break
                if opcode == 0x8:
                    break
                if opcode == 0x9:
                    ws_send(self.connection, data, 0xA)
                    continue
                if opcode in (0x1, 0x2) and data:
                    upstream.sendall(data)
        except OSError:
            pass
        finally:
            stop.set()
            try:
                upstream.close()
            except OSError:
                pass
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def main():
    if not TOR_API_TOKEN:
        print("CANH BAO: TOR_API_TOKEN trong, ai biet URL cung dung duoc tunnel.", file=sys.stderr)
    if TOR.start():
        print("tor dang khoi dong...", file=sys.stderr)
    else:
        print("khong bat duoc tor: %s" % TOR.last_error, file=sys.stderr)

    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    print("torweb nghe cong %d" % PORT, file=sys.stderr)
    server.serve_forever()


if __name__ == "__main__":
    main()
