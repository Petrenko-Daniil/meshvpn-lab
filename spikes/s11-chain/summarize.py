#!/usr/bin/env python3
"""Markdown table from run.sh JSONL: summarize.py results/matrix-*.jsonl"""
import json
import sys

rows = {}
for path in sys.argv[1:]:
    for line in open(path):
        d = json.loads(line)
        case, kind = d["case"].rsplit(" ", 1)
        rows.setdefault(case, {})[kind] = d

print("| case | req p50 / p95 ms (new conn each) | 16 MiB down Mbit/s (TTFB ms) | 8 MiB up Mbit/s | UDP echo p50 ms (64 B) | UDP lost of 20: 1400 / 1472 / 2000 / 8000 B |")
print("|---|---|---|---|---|---|")
for case, k in rows.items():
    r, dl, up, u = k.get("rtt", {}), k.get("dl16M", {}), k.get("up8M", {}), k.get("udp", {})
    lost = " / ".join(str(u.get(s, {}).get("lost", "-")) for s in ("1400", "1472", "2000", "8000"))
    print(f"| {case} | {r.get('p50_ms')} / {r.get('p95_ms')} (err {r.get('errors')}) | "
          f"{dl.get('mbit_s')} ({dl.get('ttfb_ms')}) | {up.get('mbit_s')} | {u.get('64', {}).get('p50_ms')} | {lost} |")
