#!/usr/bin/env python3
"""Traffic generator/probe for the censorship lab (stdlib only).

Servers send a fixed amount of data (or echo a TLS ClientHello) to whoever
connects; clients count the bytes they receive until EOF, an error, or a
stall (no data for --stall seconds), and print one JSON line with the outcome.
"""
import argparse
import json
import socket
import struct
import sys
import threading
import time

CHUNK = 16384


def _serve_tcp_conn(conn, total):
    payload = b"x" * CHUNK
    try:
        conn.settimeout(30)
        sent = 0
        while sent < total:
            n = min(CHUNK, total - sent)
            conn.sendall(payload[:n])
            sent += n
        conn.shutdown(socket.SHUT_WR)
        # Wait for the client to close so the tail is not cut by RST.
        while conn.recv(CHUNK):
            pass
    except OSError:
        pass
    finally:
        conn.close()


def tcp_server(a):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.bind, a.port))
    srv.listen(32)
    while True:
        conn, _ = srv.accept()
        t = threading.Thread(
            target=_serve_tcp_conn, args=(conn, a.total), daemon=True
        )
        t.start()


def tcp_client(a):
    res = {"proto": "tcp", "target": a.connect, "port": a.port,
           "connected": False, "bytes": 0, "eof": False,
           "stalled": False, "reset": False, "error": None}
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if a.bind:
        s.bind((a.bind, 0))
    s.settimeout(a.connect_timeout)
    t0 = time.monotonic()
    try:
        s.connect((a.connect, a.port))
        res["connected"] = True
        s.settimeout(a.stall)
        while True:
            data = s.recv(65536)
            if not data:
                res["eof"] = True
                break
            res["bytes"] += len(data)
    except socket.timeout:
        if res["connected"]:
            res["stalled"] = True
        else:
            res["error"] = "connect-timeout"
    except ConnectionResetError:
        res["reset"] = True
        res["error"] = "reset"
    except OSError as e:
        res["error"] = type(e).__name__ + ": " + str(e)
    finally:
        s.close()
    res["seconds"] = round(time.monotonic() - t0, 2)
    print(json.dumps(res))


def build_client_hello(sni):
    """Build a minimal, well-formed TLS ClientHello with the given SNI."""
    sni_bytes = sni.encode("ascii")
    # SNI extension (0x0000): list_len(2) + type(1)=0x00 + name_len(2) + name
    sni_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sni_ext_data = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = b"\x00\x00" + struct.pack("!H", len(sni_ext_data)) + sni_ext_data

    # Static template: TLS 1.2 legacy version, 32-byte random, empty session ID,
    # 3 cipher suites, null compression, and the SNI extension.
    body = b"".join([
        b"\x03\x03",
        bytes(range(32)),
        b"\x00",
        b"\x00\x06",
        b"\x13\x01\xc0\x2f\x00\xff",
        b"\x01\x00",
        struct.pack("!H", len(sni_ext)),
        sni_ext,
    ])
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _serve_echo_conn(conn):
    try:
        conn.settimeout(30)
        data = conn.recv(65536)
        if data:
            conn.sendall(data)
        conn.shutdown(socket.SHUT_WR)
        while conn.recv(CHUNK):
            pass
    except OSError:
        pass
    finally:
        conn.close()


def echo_server(a):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.bind, a.port))
    srv.listen(32)
    while True:
        conn, _ = srv.accept()
        t = threading.Thread(
            target=_serve_echo_conn, args=(conn,), daemon=True
        )
        t.start()


def tls_client(a):
    hello = build_client_hello(a.sni)
    res = {"proto": "tls", "target": a.connect, "port": a.port, "sni": a.sni,
           "connected": False, "sent": len(hello), "bytes": 0,
           "eof": False, "stalled": False, "reset": False, "error": None}
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if a.bind:
        s.bind((a.bind, 0))
    s.settimeout(a.connect_timeout)
    t0 = time.monotonic()
    try:
        s.connect((a.connect, a.port))
        res["connected"] = True
        s.settimeout(a.stall)
        s.sendall(hello)
        while True:
            data = s.recv(65536)
            if not data:
                res["eof"] = True
                break
            res["bytes"] += len(data)
    except socket.timeout:
        if res["connected"]:
            res["stalled"] = True
        else:
            res["error"] = "connect-timeout"
    except ConnectionResetError:
        res["reset"] = True
        res["error"] = "reset"
    except OSError as e:
        res["error"] = type(e).__name__ + ": " + str(e)
    finally:
        s.close()
    res["seconds"] = round(time.monotonic() - t0, 2)
    print(json.dumps(res))


def udp_server(a):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((a.bind, a.port))
    payload = b"u" * a.size
    while True:
        _, peer = s.recvfrom(2048)
        for _ in range(a.count):
            s.sendto(payload, peer)
            time.sleep(0.001)  # stay well below veth/socket buffer limits


def udp_client(a):
    res = {"proto": "udp", "target": a.connect, "bytes": 0,
           "datagrams": 0, "stalled": False, "error": None}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(a.stall)
    t0 = time.monotonic()
    try:
        s.sendto(b"hello", (a.connect, a.port))
        while res["bytes"] < a.expect_total:
            data, _ = s.recvfrom(65536)
            res["bytes"] += len(data)
            res["datagrams"] += 1
    except socket.timeout:
        res["stalled"] = True
    except OSError as e:
        res["error"] = type(e).__name__ + ": " + str(e)
    res["seconds"] = round(time.monotonic() - t0, 2)
    print(json.dumps(res))


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="mode", required=True)
    ts = sub.add_parser("tcp-server")
    ts.add_argument("--bind", default="0.0.0.0")
    ts.add_argument("--port", type=int, required=True)
    ts.add_argument("--total", type=int, required=True)
    tc = sub.add_parser("tcp-client")
    tc.add_argument("--connect", required=True)
    tc.add_argument("--port", type=int, required=True)
    tc.add_argument("--connect-timeout", type=float, default=5)
    tc.add_argument("--stall", type=float, default=5)
    tc.add_argument("--bind", default="",
                     help="source IP to bind before connecting (e.g. to give the "
                          "client a loopback address distinct from the target's, "
                          "so a frozen/blocked target IP cannot alias the client's "
                          "own source address in rootless loopback-only tests)")
    es = sub.add_parser("echo-server")
    es.add_argument("--bind", default="0.0.0.0")
    es.add_argument("--port", type=int, required=True)
    lc = sub.add_parser("tls-client")
    lc.add_argument("--connect", required=True)
    lc.add_argument("--port", type=int, required=True)
    lc.add_argument("--sni", required=True)
    lc.add_argument("--connect-timeout", type=float, default=5)
    lc.add_argument("--stall", type=float, default=5)
    lc.add_argument("--bind", default="", help="see tcp-client --bind")
    us = sub.add_parser("udp-server")
    us.add_argument("--bind", default="0.0.0.0")
    us.add_argument("--port", type=int, required=True)
    us.add_argument("--count", type=int, required=True)
    us.add_argument("--size", type=int, default=1000)
    uc = sub.add_parser("udp-client")
    uc.add_argument("--connect", required=True)
    uc.add_argument("--port", type=int, required=True)
    uc.add_argument("--stall", type=float, default=3)
    uc.add_argument("--expect-total", type=int, required=True)
    a = p.parse_args()
    {"tcp-server": tcp_server, "tcp-client": tcp_client,
     "echo-server": echo_server, "tls-client": tls_client,
     "udp-server": udp_server, "udp-client": udp_client}[a.mode](a)


if __name__ == "__main__":
    sys.exit(main())
