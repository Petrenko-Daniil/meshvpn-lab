#!/usr/bin/env python3
"""HTTP sink behind the fixture's proxies (stdlib only, loopback only).

GET  /ping          -> "ok"
GET  /bytes/<n>     -> n bytes (n <= 256 MiB), Content-Length set
POST /upload        -> JSON {"bytes": n, "sha256": hex} of the request body
"""
import argparse
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX = 256 << 20
CHUNK = os.urandom(64 << 10)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # no access log: privacy and disk
        pass

    def _send(self, code, body, ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/ping":
            return self._send(200, b"ok\n")
        if self.path.startswith("/bytes/"):
            try:
                n = int(self.path[len("/bytes/"):])
            except ValueError:
                return self._send(400, b"bad size\n")
            if not 0 <= n <= MAX:
                return self._send(400, b"bad size\n")
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(n))
            self.end_headers()
            while n > 0:
                part = CHUNK[: min(n, len(CHUNK))]
                self.wfile.write(part)
                n -= len(part)
            return None
        return self._send(404, b"not found\n")

    def do_POST(self):
        if self.path != "/upload":
            return self._send(404, b"not found\n")
        try:
            n = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            n = -1
        if not 0 <= n <= MAX:
            return self._send(411, b"content-length required\n")
        h, got = hashlib.sha256(), 0
        while got < n:
            buf = self.rfile.read(min(n - got, 64 << 10))
            if not buf:
                break
            h.update(buf)
            got += len(buf)
        body = json.dumps({"bytes": got, "sha256": h.hexdigest()}).encode() + b"\n"
        return self._send(200, body, "application/json")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    a = ap.parse_args()
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer((a.listen, a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
