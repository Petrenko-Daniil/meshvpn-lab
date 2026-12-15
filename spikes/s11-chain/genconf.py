#!/usr/bin/env python3
"""Generate stock-Xray configs for the S11 two-hop chain spike.

    genconf.py PARAMS.json OUTDIR

PARAMS.json holds secrets (keys, uuid, public host) and lives outside git
(.private/s11/params.json); see params.example.json for the shape. Writes
OUTDIR/{entry,exit,client}.json.

Topology (all ports in the 18500-18599 lab range):

  client --VLESS-REALITY(vision)--> entry (host netns, public :18500)
     inner: client --VLESS-REALITY--> exit overlay 10.77.0.2:18510
  entry routing: dst 10.77.0.0/16 -> balancer "edge-exit"
     -> one of link-reality | link-xhttp | link-wg (selected by `xray api bo`)
  entry --link--> exit link inbounds on the inter-node veth (10.78.0.2)
  exit: link inbounds may only reach overlay client ports; the client inbound
     on 10.77.0.2:18510 egresses via freedom (sink 10.77.0.2:18580, UDP echo :18590).
"""
import json
import os
import sys

OVERLAY_NET = "10.77.0.0/16"
EXIT_OVERLAY = "10.77.0.2"
LINK_EXIT_IP = "10.78.0.2"
SNI = "www.microsoft.com"

P_ENTRY = 18500       # public, client -> entry
P_EXIT_CLIENT = 18510  # exit overlay client port
P_LINK_REALITY = 18520
P_LINK_XHTTP = 18521
P_LINK_WG = 18522
P_LINK_HY2 = 18523      # UDP (QUIC)
HY2_CERT_DIR = "/opt/meshvpn-s11"
P_SINK_EXIT = 18580   # on overlay, inside mv-s11x
P_UDP_EXIT = 18590
P_SINK_ENTRY = 18581  # 127.0.0.1 on the entry host, 1-hop baseline
P_UDP_ENTRY = 18591
P_API = 18599
P_CAMO = 18598        # entry-side forwarder to the REALITY target for the exit netns
CAMO = f"10.78.0.1:{P_CAMO}"
P_SOCKS_1HOP = 18601  # client side, loopback
P_SOCKS_2HOP = 18602


def reality_server(priv, sid, target=f"{SNI}:443"):
    return {"show": False, "target": target, "serverNames": [SNI],
            "privateKey": priv, "shortIds": [sid]}


def reality_client(pub, sid):
    return {"serverName": SNI, "fingerprint": "chrome", "publicKey": pub, "shortId": sid}


def log():
    return {"loglevel": "info", "access": "none"}


def entry(p):
    links = [
        {"tag": "link-reality", "protocol": "vless",
         "settings": {"vnext": [{"address": LINK_EXIT_IP, "port": P_LINK_REALITY,
                                 "users": [{"id": p["uuid"], "encryption": "none",
                                            "flow": "xtls-rprx-vision"}]}]},
         "streamSettings": {"network": "tcp", "security": "reality",
                            "realitySettings": reality_client(p["link_pub"], p["sid"])}},
        {"tag": "link-xhttp", "protocol": "vless",
         "settings": {"vnext": [{"address": LINK_EXIT_IP, "port": P_LINK_XHTTP,
                                 "users": [{"id": p["uuid"], "encryption": "none"}]}]},
         "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/s11x", "mode": "auto"},
                            "security": "reality",
                            "realitySettings": reality_client(p["link_pub"], p["sid"])}},
        {"tag": "link-wg", "protocol": "wireguard",
         "settings": {"secretKey": p["wg_entry_priv"], "address": ["10.79.0.1/32"],
                      "mtu": 1420, "noKernelTun": True,
                      "peers": [{"publicKey": p["wg_exit_pub"],
                                 "endpoint": f"{LINK_EXIT_IP}:{P_LINK_WG}",
                                 "allowedIPs": ["0.0.0.0/0"], "keepAlive": 15}]}},
        # Hysteria2 (Xray 26 native), self-signed cert pinned by its leaf SHA-256.
        {"tag": "link-hy2", "protocol": "hysteria",
         "settings": {"version": 2, "address": LINK_EXIT_IP, "port": P_LINK_HY2},
         "streamSettings": {"network": "hysteria",
                            "hysteriaSettings": {"version": 2, "auth": p["hy2_auth"]},
                            "security": "tls",
                            "tlsSettings": {"serverName": "s11.example", "alpn": ["h3"],
                                            "pinnedPeerCertSha256": p["hy2_pin"]}}},
    ]
    return {
        "log": log(),
        "api": {"tag": "api", "listen": f"127.0.0.1:{P_API}",
                "services": ["HandlerService", "RoutingService"]},
        "inbounds": [{
            "tag": "in-client", "listen": "0.0.0.0", "port": P_ENTRY, "protocol": "vless",
            "settings": {"clients": [{"id": p["uuid"], "flow": "xtls-rprx-vision"}],
                         "decryption": "none"},
            "streamSettings": {"network": "tcp", "security": "reality",
                               "realitySettings": reality_server(p["entry_priv"], p["sid"])},
            "sniffing": {"enabled": False}},
            # The emulated exit netns has no internet; REALITY servers dial their target
            # on every handshake, so the exit reaches it through this forwarder.
            {"tag": "camo-fwd", "listen": "10.78.0.1", "port": P_CAMO, "protocol": "dokodemo-door",
             "settings": {"address": SNI, "port": 443, "network": "tcp"}}],
        # Xray 26 freedom blocks private/loopback targets by default ("finalRules");
        # the 1-hop baseline target lives on loopback, so allow exactly that.
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}]
        + links + [
            {"tag": "block", "protocol": "blackhole"}],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                # Overlay addresses of nodes: only their client ports, via the current edge link.
                {"ruleTag": "overlay", "inboundTag": ["in-client"], "ip": [OVERLAY_NET],
                 "port": str(P_EXIT_CLIENT), "balancerTag": "edge-exit"},
                # 1-hop baseline target on the entry host itself.
                {"ruleTag": "baseline", "inboundTag": ["in-client"], "ip": ["127.0.0.1"],
                 "port": f"{P_SINK_ENTRY},{P_UDP_ENTRY}", "outboundTag": "direct"},
                {"ruleTag": "rest", "inboundTag": ["in-client"], "network": "tcp,udp",
                 "outboundTag": "block"},
            ],
            # The edge transport is chosen by the node (here: `xray api bo`), not by the
            # client. fallbackTag would need an observatory, so it is not set.
            "balancers": [{"tag": "edge-exit", "selector": ["link-"]}],
        },
    }


def exit_(p):
    link_client = {"id": p["uuid"], "flow": "xtls-rprx-vision"}
    return {
        "log": log(),
        "inbounds": [
            {"tag": "in-client", "listen": EXIT_OVERLAY, "port": P_EXIT_CLIENT, "protocol": "vless",
             "settings": {"clients": [{"id": p["uuid"]}], "decryption": "none"},
             "streamSettings": {"network": "tcp", "security": "reality",
                                "realitySettings": reality_server(p["exit_priv"], p["sid"], CAMO)}},
            {"tag": "link-reality", "listen": LINK_EXIT_IP, "port": P_LINK_REALITY,
             "protocol": "vless",
             "settings": {"clients": [link_client], "decryption": "none"},
             "streamSettings": {"network": "tcp", "security": "reality",
                                "realitySettings": reality_server(p["link_priv"], p["sid"], CAMO)}},
            {"tag": "link-xhttp", "listen": LINK_EXIT_IP, "port": P_LINK_XHTTP, "protocol": "vless",
             "settings": {"clients": [{"id": p["uuid"]}], "decryption": "none"},
             "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/s11x", "mode": "auto"},
                                "security": "reality",
                                "realitySettings": reality_server(p["link_priv"], p["sid"], CAMO)}},
            {"tag": "link-wg", "listen": LINK_EXIT_IP, "port": P_LINK_WG, "protocol": "wireguard",
             "settings": {"secretKey": p["wg_exit_priv"], "mtu": 1420, "noKernelTun": True,
                          "peers": [{"publicKey": p["wg_entry_pub"],
                                     "allowedIPs": ["10.79.0.1/32"]}]}},
            {"tag": "link-hy2", "listen": LINK_EXIT_IP, "port": P_LINK_HY2, "protocol": "hysteria",
             "settings": {"version": 2, "clients": [{"auth": p["hy2_auth"]}]},
             "streamSettings": {"network": "hysteria", "hysteriaSettings": {"version": 2},
                                "security": "tls",
                                "tlsSettings": {"alpn": ["h3"], "certificates": [
                                    {"certificateFile": f"{HY2_CERT_DIR}/hy2.crt",
                                     "keyFile": f"{HY2_CERT_DIR}/hy2.key"}]}}},
        ],
        # The exit's own overlay address is private: allow it explicitly in freedom.
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow", "ip": [f"{EXIT_OVERLAY}/32"]}]}},
                      {"tag": "block", "protocol": "blackhole"}],
        "routing": {"domainStrategy": "AsIs", "rules": [
            # Links from other nodes may only reach this node's overlay client port.
            {"inboundTag": ["link-reality", "link-xhttp", "link-wg", "link-hy2"], "ip": [f"{EXIT_OVERLAY}/32"],
             "port": str(P_EXIT_CLIENT), "network": "tcp", "outboundTag": "direct"},
            {"inboundTag": ["link-reality", "link-xhttp", "link-wg", "link-hy2"], "outboundTag": "block"},
            # Client sessions: here only the in-netns test targets exist (no internet egress).
            {"inboundTag": ["in-client"], "outboundTag": "direct"},
        ]},
    }


def client(p):
    return {
        "log": log(),
        "inbounds": [
            {"tag": "s-1hop", "listen": "127.0.0.1", "port": P_SOCKS_1HOP, "protocol": "socks",
             "settings": {"udp": True, "ip": "127.0.0.1"}},
            {"tag": "s-2hop", "listen": "127.0.0.1", "port": P_SOCKS_2HOP, "protocol": "socks",
             "settings": {"udp": True, "ip": "127.0.0.1"}},
        ],
        "outbounds": [
            {"tag": "entry", "protocol": "vless",
             "settings": {"vnext": [{"address": p["public_host"], "port": P_ENTRY,
                                     "users": [{"id": p["uuid"], "encryption": "none",
                                                "flow": "xtls-rprx-vision"}]}]},
             "streamSettings": {"network": "tcp", "security": "reality",
                                "realitySettings": reality_client(p["entry_pub"], p["sid"])}},
            # The next hop is addressed by the exit's overlay address only; the client
            # knows nothing about the entry->exit link or the exit's public address.
            {"tag": "exit", "protocol": "vless",
             "settings": {"vnext": [{"address": EXIT_OVERLAY, "port": P_EXIT_CLIENT,
                                     "users": [{"id": p["uuid"], "encryption": "none"}]}]},
             "streamSettings": {"network": "tcp", "security": "reality",
                                "realitySettings": reality_client(p["exit_pub"], p["sid"]),
                                "sockopt": {"dialerProxy": "entry"}}},
        ],
        "routing": {"rules": [
            {"inboundTag": ["s-1hop"], "outboundTag": "entry"},
            {"inboundTag": ["s-2hop"], "outboundTag": "exit"},
        ]},
    }


def main():
    params = json.load(open(sys.argv[1]))
    out = sys.argv[2]
    os.makedirs(out, exist_ok=True)
    for name, fn in (("entry", entry), ("exit", exit_), ("client", client)):
        with open(os.path.join(out, f"{name}.json"), "w") as f:
            json.dump(fn(params), f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
