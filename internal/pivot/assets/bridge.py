import base64
import hashlib
import hmac
import json
import os
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "__BRIDGE_TOKEN__"
HEADER = "__BRIDGE_HEADER__"
EXPIRY = __BRIDGE_EXPIRY__
MODE = "__BRIDGE_MODE__"
NOT_FOUND = b"<!DOCTYPE html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"


def verify(handler):
    value = handler.headers.get(HEADER, "")
    parts = value.split(".")
    if len(parts) != 4:
        return None
    try:
        expiry = int(parts[0])
    except ValueError:
        return None
    if expiry > EXPIRY or expiry < int(time.time()):
        return None
    message = ".".join(parts[:3]).encode("utf-8")
    expected = hmac.new(TOKEN.encode("utf-8"), message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, parts[3]):
        return None
    try:
        target = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4)).decode("utf-8")
    except Exception:
        return None
    return parts[1], target


def split_target(target):
    index = target.rfind(":")
    if index <= 0:
        return None
    try:
        port = int(target[index + 1:])
    except ValueError:
        return None
    if port <= 0 or port > 65535:
        return None
    return target[:index], port


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def deny(self):
        self.send_response(404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(NOT_FOUND)))
        self.end_headers()
        self.wfile.write(NOT_FOUND)

    def do_POST(self):
        parsed = verify(self)
        if parsed is None:
            self.deny()
            return
        action, target = parsed
        if action == "ping":
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if action == "probe":
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(min(length, 4096)) if length else b""
            ports = []
            for text in raw.decode("utf-8", "replace").split(","):
                try:
                    port = int(text.strip())
                except ValueError:
                    continue
                if 0 < port < 65536:
                    ports.append(port)
                if len(ports) >= 32:
                    break
            open_ports = []
            for port in ports:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1.5)
                try:
                    sock.connect((target, port))
                    open_ports.append(port)
                except OSError:
                    pass
                finally:
                    sock.close()
            body = json.dumps(open_ports).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if action != "connect":
            self.deny()
            return
        endpoint = split_target(target)
        if endpoint is None:
            self.deny()
            return
        try:
            upstream = socket.create_connection(endpoint, timeout=10)
        except OSError:
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        try:
            self.relay(upstream)
        finally:
            upstream.close()
        self.close_connection = True

    def relay(self, upstream):
        import select
        sockets = [self.connection, upstream]
        open_read = {self.connection: True, upstream: True}
        while any(open_read.values()):
            readable, _, _ = select.select([s for s in sockets if open_read[s]], [], [], 1.0)
            for source in readable:
                try:
                    chunk = source.recv(65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    open_read[source] = False
                    if source is self.connection:
                        try:
                            upstream.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                    continue
                if source is self.connection:
                    upstream.sendall(chunk)
                else:
                    self.wfile.write(("%x\r\n" % len(chunk)).encode("ascii") + chunk + b"\r\n")
                    self.wfile.flush()
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()


def main():
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer((host, port), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
