#!/usr/bin/env python3
"""Replaces fixture secrets and addresses in result lines (stdin -> stdout).

    scrub.py CLIENT_JSON < raw.jsonl > clean.jsonl
Results are committed; credentials and host addresses must never be.
"""
import json
import re
import sys

c = json.load(open(sys.argv[1]))
subs = {
    c["xhttp_path"].strip("/"): "XHTTP_PATH",
    c["uuid"]: "UUID",
    c["reality"]["public_key"]: "REALITY_PBK",
    c["reality"]["short_id"]: "SHORT_ID",
    c["hysteria2"]["password"]: "HY2_PASSWORD",
    c["server"]: "SERVER",
    c["reality"]["server_name"]: "REALITY_SNI",
}
uuid_rx = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ip_rx = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
for line in sys.stdin:
    for k, v in subs.items():
        if k:
            line = line.replace(k, v)
    line = uuid_rx.sub("SESSION", line)  # XHTTP session ids
    line = ip_rx.sub(lambda m: m.group(0) if m.group(0).startswith("127.") else "ADDR", line)
    line = re.sub(r"/tmp/s6-cfg\.\w+", "CONFIG", line)
    sys.stdout.write(line)
