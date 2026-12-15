#!/usr/bin/env python3
"""Runs one matrix cell: start a client engine, push test traffic through its
mixed (SOCKS5) inbound to the fixture sink, print one JSON line.

    probe.py --bin ENGINE --config CFG --port LISTEN --sink-port N [--label TEXT]

Steps (each through a fresh curl process, socks5h, so the engine resolves):
  cold      first request after start: GET /ping, time to first byte
  warm      5 more GET /ping, median time to first byte
  dl_1m     GET /bytes/1048576, size must match
  up_1m     POST 1 MiB random body, sink's sha256 must match
  dl_16m    GET /bytes/16777216, throughput
A step "stalls" if no byte moves for STALL seconds (curl --speed-time).
Needs python3 and curl; no root.
"""
import argparse
import hashlib
import json
import os
import re
import socket
import statistics
import subprocess
import sys
import tempfile
import time

STALL = 8
IP_RX = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\[[0-9a-fA-F:]+\]")


def curl(port, url, max_time, extra=()):
    fmt = "%{http_code} %{size_download} %{size_upload} %{time_starttransfer} %{time_total} %{speed_download}"
    cmd = ["curl", "-sS", "-o", "/dev/null" if "--output-body" not in extra else "-",
           "--noproxy", "", "-x", f"socks5h://127.0.0.1:{port}", "--connect-timeout", "10", "-m", str(max_time),
           "--speed-limit", "1", "--speed-time", str(STALL), "-w", "\n" + fmt]
    cmd += [e for e in extra if e != "--output-body"] + [url]
    p = subprocess.run(cmd, capture_output=True, text=True)
    *body, last = p.stdout.rsplit("\n", 1) if "\n" in p.stdout else ("", p.stdout)
    f = last.split()
    r = {"rc": p.returncode, "http": int(f[0]) if f else 0}
    if len(f) == 6:
        r.update(bytes=int(f[1]), up=int(f[2]), ttfb=float(f[3]), total=float(f[4]),
                 mbps=round(float(f[5]) * 8 / 1e6, 2))
    if p.returncode:
        r["err"] = IP_RX.sub("ADDR", p.stderr.strip())[:160]
    if body:
        r["body"] = body[0].strip()
    return r


def rss(pid):
    out = {}
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith(("VmRSS:", "VmHWM:")):
                    out[line.split(":")[0].lower()] = int(line.split()[1]) // 1024
    except OSError:
        pass
    return out


def wait_port(port, timeout=8):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--config", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--sink-port", type=int, required=True)
    ap.add_argument("--label", default="")
    ap.add_argument("--quick", action="store_true", help="cold + dl_1m only")
    a = ap.parse_args()
    sink = f"http://127.0.0.1:{a.sink_port}"
    res = {"label": a.label, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    log = tempfile.NamedTemporaryFile(prefix="s6-engine-", suffix=".log", delete=False)
    eng = subprocess.Popen([a.bin, "run", "-c", a.config], stdout=log, stderr=log)
    try:
        if not wait_port(a.port):
            res["start"] = "fail"
            return finish(res, eng, log)
        res["start"] = "ok"
        time.sleep(0.2)
        res["rss_idle_mib"] = rss(eng.pid).get("vmrss")

        c = curl(a.port, f"{sink}/ping", 20)
        res["cold"] = c
        res["connect_ok"] = c["rc"] == 0 and c["http"] == 200
        if not res["connect_ok"]:
            return finish(res, eng, log)
        res["handshake_cold_ms"] = round(c["ttfb"] * 1000)

        if not a.quick:
            w = [curl(a.port, f"{sink}/ping", 20) for _ in range(5)]
            ok = [x["ttfb"] for x in w if x["rc"] == 0 and x["http"] == 200]
            res["warm_ok"] = f"{len(ok)}/5"
            if ok:
                res["handshake_warm_ms"] = round(statistics.median(ok) * 1000)

        d = curl(a.port, f"{sink}/bytes/1048576", 60)
        res["dl_1m"] = d
        res["dl_1m_ok"] = d["rc"] == 0 and d.get("bytes") == 1048576

        if not a.quick:
            data = os.urandom(1 << 20)
            with tempfile.NamedTemporaryFile(prefix="s6-up-") as f:
                f.write(data)
                f.flush()
                u = curl(a.port, f"{sink}/upload", 60,
                         ("--output-body", "--data-binary", f"@{f.name}",
                          "-H", "Content-Type: application/octet-stream"))
            want = hashlib.sha256(data).hexdigest()
            try:
                got = json.loads(u.pop("body", "") or "{}")
            except ValueError:
                got = {}
            res["up_1m"] = u
            res["up_1m_ok"] = u["rc"] == 0 and got.get("sha256") == want

            t = curl(a.port, f"{sink}/bytes/16777216", 120)
            res["dl_16m"] = t
            res["dl_16m_ok"] = t["rc"] == 0 and t.get("bytes") == 16777216
            res["deep_ok"] = res["up_1m_ok"] and res["dl_16m_ok"]
        r = rss(eng.pid)
        res["rss_mib"], res["rss_peak_mib"] = r.get("vmrss"), r.get("vmhwm")
        return finish(res, eng, log)
    finally:
        if eng.poll() is None:
            eng.kill()


def finish(res, eng, log):
    if eng.poll() is None:
        eng.terminate()
        try:
            eng.wait(5)
        except subprocess.TimeoutExpired:
            eng.kill()
    log.close()
    with open(log.name, errors="replace") as f:
        errs = [IP_RX.sub("ADDR", re.sub(r"\x1b\[[0-9;]*m", "", ln)).strip()
                for ln in f if "ERROR" in ln or "FATAL" in ln]
    os.unlink(log.name)
    res["engine_errors"] = len(errs)
    if errs:
        res["engine_last_error"] = errs[-1][-200:]
    print(json.dumps(res, sort_keys=True))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
