#!/usr/bin/env python3
"""
torbridge - noi SOCKS5 tren may minh vao Tor dang chay tren host tu xa.

    python3 torbridge.py --server tor-route.onrender.com --token <TOR_API_TOKEN>

Sau khi chay, extension/trinh duyet tro vao 127.0.0.1:9050 nhu Tor cuc bo.
Mac dinh dung WebSocket qua HTTPS (cong 443) - chay duoc ca tren Render,
vi Render khong stream duoc request body kieu chunked.

Chi dung thu vien chuan Python 3.9+.
"""

import argparse
import base64
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.request

BUF = 65536


# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------
def ws_connect(host, port, token, use_tls=True, timeout=25):
    raw = socket.create_connection((host, port), timeout=timeout)
    if use_tls:
        sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
    else:
        sock = raw
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nX-Tor-Token: %s\r\n\r\n"
        % (host, key, token)
    )
    sock.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        data = sock.recv(4096)
        if not data:
            raise RuntimeError("server dong ket noi khi mo websocket")
        buf += data
    head, _, rest = buf.partition(b"\r\n\r\n")
    status = head.split(b"\r\n")[0].decode("utf-8", "replace")
    if " 101" not in status:
        raise RuntimeError("websocket bi tu choi: " + status)
    sock.settimeout(None)
    return sock, rest


def ws_send(sock, payload, opcode=0x2):
    if not payload:
        return
    mask = os.urandom(4)
    n = len(payload)
    head = bytearray([0x80 | opcode])
    if n < 126:
        head.append(0x80 | n)
    elif n < 65536:
        head.append(0x80 | 126)
        head += struct.pack(">H", n)
    else:
        head.append(0x80 | 127)
        head += struct.pack(">Q", n)
    body = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(head) + mask + body)


class FrameReader:
    """Doc frame WebSocket tu socket, giu lai phan du da doc."""

    def __init__(self, sock, initial=b""):
        self.sock = sock
        self.buf = initial

    def _need(self, n):
        while len(self.buf) < n:
            data = self.sock.recv(BUF)
            if not data:
                raise EOFError
            self.buf += data

    def read(self):
        self._need(2)
        opcode = self.buf[0] & 0x0F
        masked = self.buf[1] & 0x80
        n = self.buf[1] & 0x7F
        idx = 2
        if n == 126:
            self._need(4)
            n = struct.unpack(">H", self.buf[2:4])[0]
            idx = 4
        elif n == 127:
            self._need(10)
            n = struct.unpack(">Q", self.buf[2:10])[0]
            idx = 10
        mask = None
        if masked:
            self._need(idx + 4)
            mask = self.buf[idx:idx + 4]
            idx += 4
        self._need(idx + n)
        data = self.buf[idx:idx + n]
        self.buf = self.buf[idx + n:]
        if mask:
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        return opcode, data


# ---------------------------------------------------------------------------
# Cho service thuc day + Tor bootstrap xong
# ---------------------------------------------------------------------------
def api_status(host, port, token, use_tls, timeout=90):
    scheme = "https" if use_tls else "http"
    url = "%s://%s:%d/status" % (scheme, host, port)
    req = urllib.request.Request(url, headers={"X-Tor-Token": token})
    ctx = ssl.create_default_context() if use_tls else None
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as res:
        return json.loads(res.read().decode("utf-8", "replace"))


def wait_ready(host, port, token, use_tls, max_wait=300):
    """Render free ngu sau ~15 phut: danh thuc roi doi Tor bootstrap xong."""
    deadline = time.time() + max_wait
    last = ""
    while time.time() < deadline:
        try:
            st = api_status(host, port, token, use_tls)
            if st.get("ok"):
                print("[bridge] Tor san sang, exit %s (%s)" % (st.get("ip"), st.get("country")), flush=True)
                return True
            note = "bootstrap %s%%" % st.get("bootstrap")
        except Exception as exc:  # noqa: BLE001
            note = "dang danh thuc service (%s)" % type(exc).__name__
        if note != last:
            print("[bridge] %s" % note, flush=True)
            last = note
        time.sleep(6)
    print("[bridge] het thoi gian cho, van thu mo tunnel", flush=True)
    return False


# ---------------------------------------------------------------------------
# Bridge
# ---------------------------------------------------------------------------
def pipe_ws(client, host, port, token, use_tls):
    try:
        sock, rest = ws_connect(host, port, token, use_tls=use_tls)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write("[bridge] khong mo duoc tunnel: %s\n" % exc)
        try:
            client.close()
        except OSError:
            pass
        return

    def client_to_server():
        try:
            while True:
                data = client.recv(BUF)
                if not data:
                    break
                ws_send(sock, data, 0x2)
        except OSError:
            pass
        finally:
            try:
                ws_send(sock, b"", 0x8)
            except OSError:
                pass

    threading.Thread(target=client_to_server, daemon=True).start()

    reader = FrameReader(sock, rest)
    try:
        while True:
            opcode, data = reader.read()
            if opcode == 0x8:
                break
            if opcode == 0x9:
                ws_send(sock, data, 0xA)
                continue
            if data:
                client.sendall(data)
    except (EOFError, OSError):
        pass
    finally:
        # shutdown truoc close: close() khong gui FIN khi thread khac dang recv
        for s in (sock, client):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass


def main():
    ap = argparse.ArgumentParser(description="Cau SOCKS5 cua may vao Tor tren host")
    ap.add_argument("--server", required=True, help="host cua torweb, vd tor-route.onrender.com")
    ap.add_argument("--token", default="", help="TOR_API_TOKEN cua service")
    ap.add_argument("--listen", default="127.0.0.1:9050",
                    help="dia chi SOCKS5 noi bo (mac dinh 127.0.0.1:9050)")
    ap.add_argument("--port", type=int, default=443, help="cong cua server (mac dinh 443)")
    ap.add_argument("--no-tls", action="store_true", help="dung HTTP thuong (test noi bo)")
    ap.add_argument("--no-wait", action="store_true",
                    help="khong doi service thuc day / Tor bootstrap")
    ap.add_argument("--wait", type=int, default=300, help="so giay toi da doi (mac dinh 300)")
    args = ap.parse_args()

    listen_host, _, listen_port = args.listen.partition(":")
    listen_port = int(listen_port or 9050)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((listen_host, listen_port))
    srv.listen(128)
    print("torbridge: SOCKS5 %s:%d -> %s:%d/ws (%s)"
          % (listen_host, listen_port, args.server, args.port,
             "https" if not args.no_tls else "http"), flush=True)
    if not args.no_wait:
        wait_ready(args.server, args.port, args.token, not args.no_tls, args.wait)
    try:
        while True:
            client, _addr = srv.accept()
            threading.Thread(target=pipe_ws,
                             args=(client, args.server, args.port, args.token, not args.no_tls),
                             daemon=True).start()
    except KeyboardInterrupt:
        print("\ndung bridge")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
