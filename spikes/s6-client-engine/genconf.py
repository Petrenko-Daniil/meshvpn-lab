#!/usr/bin/env python3
"""Renders a sing-box client config for one transport of the e2e fixture.

    genconf.py CLIENT_JSON TRANSPORT LISTEN_PORT [--server ADDR] [--reality-pq] [--bind-interface IF]

CLIENT_JSON is .private/e2e/<name>/client.json written by lab/e2e/deploy.sh.
TRANSPORT: reality-vision | xhttp-stream-up | xhttp-packet-up | hysteria2.
The config has one mixed (SOCKS/HTTP) inbound on 127.0.0.1:LISTEN_PORT, no
TUN, and routes everything to the proxy, so the engine runs without root.
--reality-pq sets sing-box-extended's `support_x25519mlkem768` (off by default
there; without it the REALITY ClientHello lacks the X25519MLKEM768 key share
that Xray >= 26.9.8 expects, sing-box issue #4520). Other bases reject the key.
"""
import argparse
import json

TRANSPORTS = ("reality-vision", "xhttp-stream-up", "xhttp-packet-up", "hysteria2")


def reality_tls(c, pq=False):
    r = c["reality"]
    tls = {
        "enabled": True,
        "server_name": r["server_name"],
        "utls": {"enabled": True, "fingerprint": "chrome"},
        "reality": {"enabled": True, "public_key": r["public_key"], "short_id": r["short_id"]},
    }
    if pq:
        tls["reality"]["support_x25519mlkem768"] = True
    return tls


def outbound(c, transport, server, pq=False):
    if transport == "reality-vision":
        return {
            "type": "vless", "tag": "proxy", "server": server,
            "server_port": c["ports"]["reality_vision"], "uuid": c["uuid"],
            "flow": "xtls-rprx-vision", "tls": reality_tls(c, pq),
        }
    if transport.startswith("xhttp-"):
        return {
            "type": "vless", "tag": "proxy", "server": server,
            "server_port": c["ports"]["xhttp"], "uuid": c["uuid"],
            "tls": reality_tls(c, pq),
            # Xray default padding; sing-box-extended rejects an unset range.
            "transport": {"type": "xhttp", "path": c["xhttp_path"], "mode": transport[len("xhttp-"):],
                          "x_padding_bytes": "100-1000"},
        }
    if transport == "hysteria2":
        h = c["hysteria2"]
        return {
            "type": "hysteria2", "tag": "proxy", "server": server,
            "server_port": c["ports"]["hysteria2"], "password": h["password"],
            "tls": {"enabled": True, "server_name": h["server_name"], "alpn": ["h3"],
                    "certificate": h["certificate"].strip().splitlines()},
        }
    raise SystemExit(f"unknown transport {transport}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("client_json")
    ap.add_argument("transport", choices=TRANSPORTS)
    ap.add_argument("listen_port", type=int)
    ap.add_argument("--server", help="override the address to dial")
    ap.add_argument("--reality-pq", action="store_true")
    ap.add_argument("--bind-interface", help="bind the proxy outbound to this interface "
                    "(bypasses another VPN's policy routing on the client host)")
    a = ap.parse_args()
    with open(a.client_json, encoding="utf-8") as f:
        c = json.load(f)
    cfg = {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": a.listen_port}],
        "outbounds": [outbound(c, a.transport, a.server or c["server"], a.reality_pq)],
        "route": {"final": "proxy"},
    }
    if a.bind_interface:
        cfg["outbounds"][0]["bind_interface"] = a.bind_interface
    print(json.dumps(cfg, indent=2))


if __name__ == "__main__":
    main()
