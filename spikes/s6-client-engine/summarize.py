#!/usr/bin/env python3
"""Markdown table from results/*.jsonl: one row per base x transport.

    summarize.py results/lab-clean.jsonl [...]

ok columns show passed/total rounds; times and sizes are medians over the
rounds where the step passed. "rej" = the engine rejected the config.
"""
import json
import statistics
import sys
from collections import OrderedDict


def med(xs):
    xs = [x for x in xs if x is not None]
    return round(statistics.median(xs)) if xs else None


def frac(rows, key):
    if all(r.get("start") == "config-rejected" for r in rows):
        return "rej"
    return f"{sum(1 for r in rows if r.get(key))}/{len(rows)}"


def fmt(x, unit=""):
    return "–" if x is None else f"{x}{unit}"


def main():
    rows = []
    for path in sys.argv[1:]:
        with open(path) as f:
            rows += [json.loads(line) for line in f if line.strip()]
    cells = OrderedDict()
    for r in rows:
        cells.setdefault((r["censor"], r["base"], r["transport"]), []).append(r)
    print("| censor | base | transport | connect | 1 MiB down | deep (1 MiB up + 16 MiB down) "
          "| handshake cold / warm, ms | 16 MiB, Mbit/s | 1 MiB bytes got | RSS / peak, MiB | last error |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for (censor, base, tr), rs in cells.items():
        ok = [r for r in rs if r.get("connect_ok")]
        dl = [r.get("dl_1m", {}).get("bytes") for r in rs if r.get("dl_1m")]
        err = next(((r.get("dl_1m") or {}).get("err") or r.get("engine_last_error") or (r.get("cold") or {}).get("err")
                    for r in reversed(rs) if not r.get("connect_ok") or not r.get("dl_1m_ok")), "")
        if err:
            err = err.split("] ", 1)[-1].replace("|", "/")[-70:]
        deep = frac(rs, "deep_ok") if any("deep_ok" in r for r in rs) else "n/a"
        print(f"| {censor} | {base} | {tr} | {frac(rs, 'connect_ok')} | {frac(rs, 'dl_1m_ok')} | {deep} "
              f"| {fmt(med(r.get('handshake_cold_ms') for r in ok))} / {fmt(med(r.get('handshake_warm_ms') for r in ok))} "
              f"| {fmt(med((r.get('dl_16m') or {}).get('mbps') for r in ok if r.get('dl_16m_ok')))} "
              f"| {fmt(med(dl))} "
              f"| {fmt(med(r.get('rss_mib') for r in ok))} / {fmt(med(r.get('rss_peak_mib') for r in ok))} "
              f"| {err} |")


if __name__ == "__main__":
    main()
