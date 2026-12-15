#!/usr/bin/env python3
"""Reads the declarative fixture file and prints one server's settings.

    fixture.py FILE list            # server names, one per line
    fixture.py FILE env NAME        # validated KEY='value' lines for deploy.sh

Accepts the YAML subset documented in servers.example.yaml (stdlib only, so
it runs on any lab host). Every value is validated here so that deploy.sh and
remote.sh can interpolate them without further quoting concerns.
"""
import re
import shlex
import sys

FIELDS = {
    "name": r"[a-z0-9][a-z0-9-]{0,30}",
    "ssh_host": r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}",
    "public_addr": r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}",
    "reality_target": r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}:[0-9]{1,5}",
    "reality_sni": r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}",
    "hy2_sni": r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}",
    "port_reality_vision": r"[0-9]{5}",
    "port_xhttp": r"[0-9]{5}",
    "port_hysteria2": r"[0-9]{5}",
    "port_sink": r"[0-9]{5}",
    "cpu_quota": r"[0-9]{1,3}%",
    "memory_max": r"[0-9]{1,5}[KMG]",
    # Optional: more names accepted by REALITY (serverNames) and put into the
    # Hysteria2 certificate, comma-separated. For field tests from networks
    # that only let whitelisted SNIs through.
    "extra_server_names": r"([A-Za-z0-9][A-Za-z0-9.-]{0,252})(,[A-Za-z0-9][A-Za-z0-9.-]{0,252})*",
    # Optional: host firewall to open the public fixture ports in. "none"
    # (default): no firewall changes. "ufw": additive `ufw allow <port>/<proto>
    # comment meshvpn-e2e` rules, removed again by `deploy.sh down`.
    "firewall": r"none|ufw",
}
OPTIONAL = {"extra_server_names": "", "firewall": "none"}
# Lab services use ports 18000-18999 only, so they never collide with other
# services already running on a shared server.
PORT_MIN, PORT_MAX = 18000, 18999


def die(msg):
    print(f"fixture.py: {msg}", file=sys.stderr)
    sys.exit(2)


def scalar(raw):
    raw = re.sub(r"\s+#.*$", "", raw).strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
        raw = raw[1:-1]
    return raw


def parse(text):
    """Top-level `key: value` pairs plus one `servers:` list of flat maps."""
    top, servers, cur, in_servers = {}, [], None, False
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if "\t" in line[: len(line) - len(line.lstrip())]:
            die(f"line {n}: tabs are not allowed")
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if indent == 0:
            m = re.fullmatch(r"([a-z_][a-z0-9_]*):(.*)", body)
            if not m:
                die(f"line {n}: expected 'key: value'")
            key, val = m.group(1), scalar(m.group(2))
            in_servers = key == "servers"
            if in_servers and val:
                die(f"line {n}: 'servers:' must be followed by a list")
            if not in_servers:
                top[key] = val
            continue
        if not in_servers:
            die(f"line {n}: unexpected indentation")
        if body.startswith("- "):
            cur = {}
            servers.append(cur)
            body = body[2:].strip()
        if cur is None:
            die(f"line {n}: list item expected")
        m = re.fullmatch(r"([a-z_][a-z0-9_]*):(.*)", body)
        if not m:
            die(f"line {n}: expected 'key: value'")
        if m.group(1) in cur:
            die(f"line {n}: duplicate key {m.group(1)}")
        cur[m.group(1)] = scalar(m.group(2))
    return top, servers


def validate(srv):
    for key in srv:
        if key not in FIELDS:
            die(f"server {srv.get('name', '?')}: unknown key {key}")
    for key, default in OPTIONAL.items():
        srv.setdefault(key, default)
    for key, rx in FIELDS.items():
        val = srv.get(key)
        if key in OPTIONAL and val == "":
            continue
        if val is None:
            die(f"server {srv.get('name', '?')}: missing {key}")
        if not re.fullmatch(rx, val):
            die(f"server {srv['name']}: bad {key}: {val!r}")
    ports = [int(srv[k]) for k in FIELDS if k.startswith("port_")]
    for p in ports:
        if not PORT_MIN <= p <= PORT_MAX:
            die(f"server {srv['name']}: port {p} outside {PORT_MIN}-{PORT_MAX}")
    if len(set(ports)) != len(ports):
        die(f"server {srv['name']}: ports must differ")
    if int(srv["reality_target"].rsplit(":", 1)[1]) > 65535:
        die(f"server {srv['name']}: bad reality_target port")


def main():
    if len(sys.argv) < 3:
        die("usage: fixture.py FILE list|env NAME")
    with open(sys.argv[1], encoding="utf-8") as f:
        _, servers = parse(f.read())
    names = [s.get("name") for s in servers]
    if len(set(names)) != len(names):
        die("server names must be unique")
    for s in servers:
        validate(s)
    cmd = sys.argv[2]
    if cmd == "list":
        print("\n".join(names))
    elif cmd == "env" and len(sys.argv) == 4:
        srv = next((s for s in servers if s["name"] == sys.argv[3]), None)
        if srv is None:
            die(f"no server named {sys.argv[3]}")
        for key in FIELDS:
            print(f"{key.upper()}={shlex.quote(srv[key])}")
    else:
        die("usage: fixture.py FILE list|env NAME")


if __name__ == "__main__":
    main()
