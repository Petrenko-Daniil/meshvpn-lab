#!/usr/bin/env python3
"""Client-side probes for the S11 chain spike (stdlib only, SOCKS5 to a local Xray).

  probe.py rtt    SOCKS HOST PORT N          N sequential GET /ping, new connection each
  probe.py dl     SOCKS HOST PORT BYTES      one GET /bytes/BYTES, throughput
  probe.py up     SOCKS HOST PORT BYTES      one POST /upload of BYTES
  probe.py udp    SOCKS HOST PORT SIZES N    UDP echo via SOCKS5 UDP ASSOCIATE
  probe.py stream SOCKS HOST PORT SECONDS INTERVAL_MS BYTES
        a short-request stream (GET /ping every INTERVAL_MS) plus parallel
        back-to-back downloads of BYTES; prints a JSON timeline for switch tests.
All output is one JSON object on stdout.
"""
import json
import socket
import statistics
import struct
import sys
import threading
import time


def socks_connect(sport, host, port, timeout=10):
    s = socket.create_connection(("127.0.0.1", sport), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise OSError("socks auth")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack(">H", port))
    r = recvn(s, 10)
    if r[1] != 0:
        raise OSError(f"socks connect rep={r[1]}")
    return s


def recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise OSError("eof")
        b += c
    return b


def http(s, method, host, path, body=b""):
    req = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {len(body)}\r\n\r\n"
    s.sendall(req.encode())
    if body:
        mv = memoryview(body)
        for i in range(0, len(body), 1 << 16):
            s.sendall(mv[i:i + (1 << 16)])


def read_head(s):
    buf = b""
    while b"\r\n\r\n" not in buf:
        c = s.recv(65536)
        if not c:
            raise OSError("eof in head")
        buf += c
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.decode().split("\r\n")
    code = int(lines[0].split()[1])
    hdr = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:]}
    return code, hdr, rest


def one_ping(sport, host, port, timeout=10):
    t0 = time.monotonic()
    s = socks_connect(sport, host, port, timeout)
    try:
        http(s, "GET", host, "/ping")
        code, _, _ = read_head(s)
        return time.monotonic() - t0, code
    finally:
        s.close()


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def rtt(sport, host, port, n):
    ok, err = [], 0
    for _ in range(n):
        try:
            dt, code = one_ping(sport, host, port)
            if code == 200:
                ok.append(dt * 1000)
            else:
                err += 1
        except OSError:
            err += 1
    r = {"n": n, "errors": err}
    if ok:
        r.update(first_ms=round(ok[0], 1), p50_ms=round(pct(ok, 50), 1), p95_ms=round(pct(ok, 95), 1),
                 min_ms=round(min(ok), 1), max_ms=round(max(ok), 1))
    return r


def dl(sport, host, port, nbytes, progress=None, timeout=30):
    t0 = time.monotonic()
    s = socks_connect(sport, host, port, timeout)
    s.settimeout(timeout)
    try:
        http(s, "GET", host, f"/bytes/{nbytes}")
        code, hdr, rest = read_head(s)
        ttfb = time.monotonic() - t0
        got = len(rest)
        t1 = time.monotonic()
        while got < nbytes:
            c = s.recv(1 << 18)
            if not c:
                break
            got += len(c)
            if progress:
                progress(got)
        dt = time.monotonic() - t1
        return {"code": code, "bytes": got, "ttfb_ms": round(ttfb * 1000, 1),
                "secs": round(dt, 3), "mbit_s": round(got * 8 / dt / 1e6, 1) if dt else None,
                "complete": got == nbytes}
    finally:
        s.close()


def up(sport, host, port, nbytes):
    body = bytes(range(256)) * (nbytes // 256)
    t0 = time.monotonic()
    s = socks_connect(sport, host, port, 30)
    s.settimeout(60)
    try:
        http(s, "POST", host, "/upload", body)
        code, _, rest = read_head(s)
        dt = time.monotonic() - t0
        return {"code": code, "bytes": len(body), "secs": round(dt, 3),
                "mbit_s": round(len(body) * 8 / dt / 1e6, 1), "reply": rest.decode(errors="replace").strip()}
    finally:
        s.close()


def udp(sport, host, port, sizes, n):
    ctl = socket.create_connection(("127.0.0.1", sport), timeout=10)
    ctl.sendall(b"\x05\x01\x00")
    recvn(ctl, 2)
    ctl.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack(">H", 0))
    r = recvn(ctl, 10)
    if r[1] != 0:
        raise OSError(f"udp associate rep={r[1]}")
    relay = (socket.inet_ntoa(r[4:8]), struct.unpack(">H", r[8:10])[0])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2)
    hdr = b"\x00\x00\x00\x01" + socket.inet_aton(host) + struct.pack(">H", port)
    out = {}
    for size in sizes:
        rtts, lost, bad = [], 0, 0
        for i in range(n):
            payload = struct.pack(">I", i) + bytes((i + j) & 0xFF for j in range(size - 4))
            t0 = time.monotonic()
            u.sendto(hdr + payload, relay)
            try:
                while True:
                    data, _ = u.recvfrom(70000)
                    if data[10:14] == payload[:4]:
                        break
                rtts.append((time.monotonic() - t0) * 1000)
                if data[10:] != payload:
                    bad += 1
            except socket.timeout:
                lost += 1
        e = {"sent": n, "lost": lost, "corrupt": bad}
        if rtts:
            e.update(p50_ms=round(pct(rtts, 50), 1), p95_ms=round(pct(rtts, 95), 1))
        out[str(size)] = e
    ctl.close()
    return out


def stream(sport, host, port, secs, interval_ms, nbytes):
    t_start = time.monotonic()
    pings, dls = [], []
    stop = time.monotonic() + secs

    def pinger():
        while time.monotonic() < stop:
            t = time.monotonic() - t_start
            try:
                dt, code = one_ping(sport, host, port, timeout=5)
                pings.append([round(t, 3), round(dt * 1000, 1), code])
            except OSError as e:
                pings.append([round(t, 3), None, str(e)[:40]])
            time.sleep(interval_ms / 1000)

    def downloader():
        while time.monotonic() < stop:
            t = time.monotonic() - t_start
            last = [time.monotonic()]
            gaps = []

            def prog(_got):
                now = time.monotonic()
                if now - last[0] > 0.2:
                    gaps.append([round(last[0] - t_start, 3), round(now - last[0], 3)])
                last[0] = now
            try:
                r = dl(sport, host, port, nbytes, prog, timeout=8)
            except OSError as e:
                r = {"error": str(e)[:60]}
            r.update(start=round(t, 3), end=round(time.monotonic() - t_start, 3), stalls=gaps)
            dls.append(r)

    th = [threading.Thread(target=pinger), threading.Thread(target=downloader)]
    for x in th:
        x.start()
    for x in th:
        x.join()
    return {"pings": pings, "downloads": dls}


def main():
    a = sys.argv[1:]
    mode, sport, host, port = a[0], int(a[1]), a[2], int(a[3])
    if mode == "rtt":
        r = rtt(sport, host, port, int(a[4]))
    elif mode == "dl":
        r = dl(sport, host, port, int(a[4]))
    elif mode == "up":
        r = up(sport, host, port, int(a[4]))
    elif mode == "udp":
        r = udp(sport, host, port, [int(x) for x in a[4].split(",")], int(a[5]))
    elif mode == "stream":
        r = stream(sport, host, port, float(a[4]), float(a[5]), int(a[6]))
    else:
        raise SystemExit(__doc__)
    print(json.dumps(r))


if __name__ == "__main__":
    main()
