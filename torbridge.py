#!/usr/bin/env python3
"""
torbridge - noi SOCKS5 tren may minh vao Tor dang chay tren host tu xa.

    python3 torbridge.py --server tor-route.onrender.com --token <TOR_API_TOKEN>

Sau khi chay, extension/trinh duyet tro vao 127.0.0.1:9050 nhu Tor cuc bo.
Moi ket noi TCP duoc boc qua HTTPS (cong 443) toi /tunnel cua torweb,
nen mang chan Tor truc tiep (DPI, firewall) van dung duoc.

Chi dung thu vien chuan Python 3.9+.
"""

import argparse
import socket
import ssl
import sys
import threading

BUF = 65536


class ChunkedReader:
    """Doc than response chunked tu socket."""

    def __init__(self, sock, initial=b""):
        self.sock = sock
        self.buf = initial
        self.done = False

    def _fill(self):
        data = self.sock.recv(BUF)
        if not data:
            self.done = True
            return False
        self.buf += data
        return True

    def _readline(self):
        while b"\r\n" not in self.buf:
            if not self._fill():
                return b""
        line, _, self.buf = self.buf.partition(b"\r\n")
        return line

    def read(self, n=BUF):
        if self.done:
            return b""
        while True:
            line = self._readline()
            if not line:
                self.done = True
                return b""
            try:
                size = int(line.strip().split(b";")[0] or b"0", 16)
            except ValueError:
                self.done = True
                return b""
            if size == 0:
                self.done = True
                return b""
            while len(self.buf) < size:
                if not self._fill():
                    self.done = True
                    return b""
            out, self.buf = self.buf[:size], self.buf[size:]
            if self.buf.startswith(b"\r\n"):
                self.buf = self.buf[2:]
            return out


def open_tunnel(host, port, token, path="/tunnel", use_tls=True, timeout=25):
    raw = socket.create_connection((host, port), timeout=timeout)
    if use_tls:
        ctx = ssl.create_default_context()
        sock = ctx.wrap_socket(raw, server_hostname=host)
    else:
        sock = raw
    sock.settimeout(None)
    req = (
        "POST %s HTTP/1.1\r\nHost: %s\r\nX-Tor-Token: %s\r\n"
        "Transfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\n"
        "Connection: keep-alive\r\n\r\n" % (path, host, token)
    )
    sock.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        data = sock.recv(4096)
        if not data:
            raise RuntimeError("server dong ket noi khi mo tunnel")
        buf += data
    head, _, rest = buf.partition(b"\r\n\r\n")
    status = head.split(b"\r\n")[0].decode("utf-8", "replace")
    if " 200" not in status:
        raise RuntimeError("tunnel bi tu choi: " + status)
    return sock, rest


def pipe_client(client, host, port, token, use_tls):
    try:
        sock, rest = open_tunnel(host, port, token, use_tls=use_tls)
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
                sock.sendall(b"%x\r\n" % len(data) + data + b"\r\n")
        except OSError:
            pass
        finally:
            try:
                sock.sendall(b"0\r\n\r\n")
            except OSError:
                pass

    threading.Thread(target=client_to_server, daemon=True).start()

    reader = ChunkedReader(sock, rest)
    try:
        while True:
            data = reader.read()
            if not data:
                break
            client.sendall(data)
    except OSError:
        pass
    finally:
        # shutdown truoc close: close() don thuan khong gui FIN khi thread khac
        # dang block trong recv, client se khong bao gio thay EOF.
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
    ap.add_argument("--listen", default="127.0.0.1:9050", help="dia chi SOCKS5 noi bo (mac dinh 127.0.0.1:9050)")
    ap.add_argument("--port", type=int, default=443, help="cong HTTPS cua server (mac dinh 443)")
    ap.add_argument("--no-tls", action="store_true", help="dung HTTP thuong (test noi bo)")
    args = ap.parse_args()

    listen_host, _, listen_port = args.listen.partition(":")
    listen_port = int(listen_port or 9050)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((listen_host, listen_port))
    srv.listen(128)
    print("torbridge: SOCKS5 %s:%d -> %s%s/tunnel"
          % (listen_host, listen_port, args.server, "" if not args.no_tls else " (http)"))
    try:
        while True:
            client, addr = srv.accept()
            threading.Thread(target=pipe_client,
                             args=(client, args.server, args.port, args.token, not args.no_tls),
                             daemon=True).start()
    except KeyboardInterrupt:
        print("\ndung bridge")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
