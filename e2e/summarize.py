#!/usr/bin/env python3
"""Metrics of e2e scenario runs.

    summarize.py run OUT_DIR VERDICT     write OUT_DIR/run.json (run-scenario.sh calls it)
    summarize.py table OUT_DIR...        Markdown table, one row per scenario

A run directory holds what run-scenario.sh leaves there: meta.json,
report.json (lab/meter), bulk.log, events.jsonl (censor) and client.log
(meshvpn JSON log with "switch" lines). Times are taken from the censor
events and the kernel's switch timestamps, both on the same host clock.

Metrics per run:
  switch_ms      fault -> first TCP-primary switch after it (none: null);
                 with TARGET=active (one server blocked): fault -> first
                 switch to a path on another server (first_switch_ms keeps
                 the first switch of any kind)
  short_worst_ms worst outage of the short probes (closed gaps and the gap
                 still open at the end)
  bulk_worst_ms  longest stretch without a completed 256 KiB download
  flaps_after_clear  TCP-primary switches after the block was lifted
No addresses are read or written: servers appear by their fixture labels.
"""
import json
import os
import re
import sys
from datetime import datetime

VERDICTS = {0: "GREEN", 1: "RED"}


def ts(s):
    """RFC 3339 with up to 9 fractional digits -> epoch seconds."""
    m = re.fullmatch(r"(.*?T\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)", s)
    if not m:
        raise ValueError(f"bad time {s!r}")
    frac = (m.group(2) or "0")[:6].ljust(6, "0")
    tz = "+00:00" if m.group(3) == "Z" else m.group(3)
    return datetime.fromisoformat(f"{m.group(1)}.{frac}{tz}").timestamp()


def jsonl(path):
    out = []
    if not os.path.exists(path):
        return out
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def server_of(path_id):
    return path_id.split(".", 1)[0] if path_id and "." in path_id else None


def run(out_dir, verdict):
    meta = json.load(open(os.path.join(out_dir, "meta.json")))
    r = {"scenario": meta.get("scenario"), "verdict": VERDICTS.get(verdict, "ERROR"), "meta": meta}
    duration_ms = meta.get("duration_s", 40) * 1000
    rep = os.path.join(out_dir, "report.json")
    if os.path.exists(rep):
        s = json.load(open(rep))["streams"]["short"]
        r["short"] = {"p95_ms": round(s["p95_gap_ms"]), "max_ms": s["max_gap_ms"],
                      "open_ms": s.get("open_gap_ms", 0), "availability_pct": s["availability_pct"]}
        r["short_worst_ms"] = max(s["max_gap_ms"], s.get("open_gap_ms", 0))
        fault_ms = meta.get("fault_at_s", 10) * 1000
        r["gaps_before_fault"] = len([g for g in s.get("gaps") or [] if g["end_ms"] < fault_ms])
    bulk = os.path.join(out_dir, "bulk.log")
    if os.path.exists(bulk):
        ok = [0] + [int(t) for t, res in (ln.split() for ln in open(bulk) if ln.strip()) if res == "ok"]
        r["bulk_ok"] = len(ok) - 1
        r["bulk_worst_ms"] = max(b - a for a, b in zip(ok, ok[1:] + [duration_ms]))
    ev = jsonl(os.path.join(out_dir, "events.jsonl"))
    apply_t = next((ts(e["time"]) for e in ev if e.get("event") == "censor-apply"), None)
    clear_t = next((ts(e["time"]) for e in ev if e.get("event") == "censor-clear"), None)
    sw = [e for e in jsonl(os.path.join(out_dir, "client.log"))
          if e.get("msg") == "switch" and e.get("key") == "tcp"]
    for e in sw:
        e["_t"] = ts(e["at"])
    r["first_primary"] = sw[0]["to"] if sw else None
    if apply_t is not None:
        before = [e for e in sw if e["_t"] <= apply_t]
        after = [e for e in sw if e["_t"] > apply_t]
        active = before[-1]["to"] if before else None
        r["primary_at_fault"] = active
        r["blocked"] = server_of(active) if meta.get("target") == "active" else "all"
        first = after[0] if after else None
        r["first_switch_ms"] = round((first["_t"] - apply_t) * 1000) if first else None
        if r["blocked"] != "all":
            first = next((e for e in after if server_of(e["to"]) != r["blocked"]), None)
        r["switch_ms"] = round((first["_t"] - apply_t) * 1000) if first else None
        r["switch"] = ({"from": first["from"], "to": first["to"], "reason": first["reason"]}
                       if first else None)
        r["switches_after_fault"] = len(after)
        if clear_t is not None:
            r["flaps_after_clear"] = len([e for e in sw if e["_t"] > clear_t])
        r["final_primary"] = sw[-1]["to"] if sw else None
    with open(os.path.join(out_dir, "run.json"), "w") as f:
        json.dump(r, f, indent=2)
    return r


def pct(vals, p):
    """Nearest-rank percentile."""
    v = sorted(vals)
    k = max(0, min(len(v) - 1, -(-p * len(v) // 100) - 1))
    return v[k]


def sec(ms):
    return f"{ms / 1000:.1f}"


def triple(vals):
    if not vals:
        return "—"
    return f"{sec(pct(vals, 50))} / {sec(pct(vals, 95))} / {sec(max(vals))}"


def where(pid):
    """'server-b.hysteria2' -> 'server-b hysteria2' (label and transport, no SNI index)."""
    if not pid:
        return "—"
    srv, _, rest = pid.partition(".")
    return f"{srv} {rest.split('.')[0]}" if rest else pid


def table(dirs):
    runs = []
    for d in dirs:
        p = os.path.join(d, "run.json")
        if os.path.exists(p):
            runs.append(json.load(open(p)))
        elif os.path.exists(os.path.join(d, "meta.json")):
            m = json.load(open(os.path.join(d, "meta.json")))
            runs.append({"scenario": m.get("scenario"), "verdict": "ERROR", "meta": m})
    cells = {}
    for r in runs:
        cells.setdefault(r["scenario"], []).append(r)
    lines = ["| Scenario | Runs | GREEN / RED / ERROR | Switch time, s (p50 / p95 / max) | "
             "Worst short outage, s (p50 / p95 / max) | Longest bulk stall, s (p50 / p95 / max) | "
             "First switch lands on | Notes |",
             "|---|---|---|---|---|---|---|---|"]
    for sc in sorted(cells):
        rs = cells[sc]
        g = sum(r["verdict"] == "GREEN" for r in rs)
        red = sum(r["verdict"] == "RED" for r in rs)
        err = len(rs) - g - red
        ok = [r for r in rs if r["verdict"] != "ERROR"]
        swt = [r["switch_ms"] for r in ok if r.get("switch_ms") is not None]
        land = {}
        for r in ok:
            k = where((r.get("switch") or {}).get("to"))
            land[k] = land.get(k, 0) + 1
        notes = []
        noswitch = len(ok) - len(swt)
        if noswitch:
            notes.append(f"{noswitch} run(s) without a switch after the fault")
        blocked = {}
        for r in ok:
            if r.get("blocked") not in (None, "all"):
                blocked[r["blocked"]] = blocked.get(r["blocked"], 0) + 1
        if blocked:
            notes.append("blocked: " + ", ".join(f"{k}×{v}" for k, v in sorted(blocked.items())))
        fl = [r["flaps_after_clear"] for r in ok if "flaps_after_clear" in r]
        if fl:
            notes.append(f"switches after the lift: max {max(fl)}, total {sum(fl)}")
            back = sum(server_of(r.get("final_primary")) == server_of(r.get("primary_at_fault")) for r in ok)
            notes.append(f"ended on the pre-fault server: {back}/{len(ok)}")
        unstable = sum(1 for r in ok if r.get("gaps_before_fault"))
        if unstable:
            notes.append(f"{unstable} run(s) with gaps before the fault")
        lines.append(
            f"| {sc} | {len(rs)} | {g} / {red} / {err} | {triple(swt)} | "
            f"{triple([r['short_worst_ms'] for r in ok if 'short_worst_ms' in r])} | "
            f"{triple([r['bulk_worst_ms'] for r in ok if 'bulk_worst_ms' in r])} | "
            f"{', '.join(f'{k}×{v}' for k, v in sorted(land.items(), key=lambda x: -x[1]))} | "
            f"{'; '.join(notes)} |")
    commits = sorted({(r["meta"].get("scripts_commit", "?"), r["meta"].get("binary_revision", "?"),
                       r["meta"].get("binary_sha256", "?")[:12]) for r in runs})
    lines.append("")
    for sc_c, bin_c, sha in commits:
        lines.append(f"Scripts commit `{sc_c}`, binary built from `{bin_c}` (sha256 `{sha}…`).")
    return "\n".join(lines)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "run":
        json.dump(run(sys.argv[2], int(sys.argv[3])), sys.stdout, indent=2)
        print()
    elif len(sys.argv) >= 3 and sys.argv[1] == "table":
        print(table(sys.argv[2:]))
    else:
        print(__doc__, file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
