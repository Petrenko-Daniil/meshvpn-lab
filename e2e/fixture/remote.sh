#!/usr/bin/env bash
# Server side of the e2e fixture. Runs as root on the lab host, driven by
# lab/e2e/deploy.sh. Everything it creates:
#   /opt/meshvpn-lab/e2e/                      binaries, configs, credentials
#   /etc/systemd/system/meshvpn-lab-e2e-*.service
#   with FIREWALL=ufw only: `ufw allow <port>/<proto> comment meshvpn-e2e`
#   for the public fixture ports (appended; nothing else is reordered)
# `down` removes exactly that. It never touches other units, other
# directories, other firewall rules or sysctls: the servers may carry other live services.
#
#   remote.sh up              install/refresh; idempotent (prints changed/unchanged)
#   remote.sh down            stop and remove everything listed above
#   remote.sh status          units, listeners, versions
#   remote.sh client-params   JSON with what a client needs (contains secrets)
set -euo pipefail
BASE=/opt/meshvpn-lab/e2e
UNITS=(meshvpn-lab-e2e-xray meshvpn-lab-e2e-hy2 meshvpn-lab-e2e-sink)
UNIT_DIR=/etc/systemd/system

die() { echo "remote.sh: $*" >&2; exit 2; }
[[ $EUID -eq 0 ]] || die "must run as root"
[[ $# -eq 1 ]] || die "usage: remote.sh up|down|status|client-params"

load_params() {
  [[ -f $BASE/params.env && -f $BASE/versions.env ]] || die "params.env/versions.env missing in $BASE"
  # Both files were validated by fixture.py on the deploying machine.
  # shellcheck source=/dev/null
  source "$BASE/params.env"
  # shellcheck source=/dev/null
  source "$BASE/versions.env"
}

ports() { echo "$PORT_REALITY_VISION/tcp $PORT_XHTTP/tcp $PORT_HYSTERIA2/udp $PORT_SINK/tcp"; }
# Ports clients reach from outside (the sink listens on loopback only).
public_ports() { echo "$PORT_REALITY_VISION/tcp $PORT_XHTTP/tcp $PORT_HYSTERIA2/udp"; }

UFW_COMMENT=meshvpn-e2e
# ufw rule numbers whose target is exactly PORT/PROTO and whose comment is
# ours, highest first (deleting from the end keeps the other numbers valid).
ufw_ours() { # port/proto
  ufw status numbered 2>/dev/null | awk -v pp="$1" -v c="# $UFW_COMMENT" '
    match($0, /^\[ *[0-9]+\]/) {
      n = substr($0, 2, RLENGTH - 2) + 0; rest = substr($0, RLENGTH + 1)
      sub(/^ +/, "", rest); split(rest, f, " ")
      if ((f[1] == pp || f[1] " " f[2] == pp " (v6)") && index($0, c) == length($0) - length(c) + 1) print n
    }' | sort -rn
}
# Any rule (ours or not) that already opens PORT/PROTO.
ufw_has_rule() { # port/proto
  ufw status 2>/dev/null | awk -v pp="$1" '$1 == pp && $2 == "ALLOW" {f = 1} END {exit !f}'
}

firewall_up() {
  [[ ${FIREWALL:-none} == ufw ]] || return 0
  command -v ufw >/dev/null || die "FIREWALL=ufw but ufw is not installed"
  local pp
  for pp in $(public_ports); do
    if [[ -n "$(ufw_ours "$pp")" ]]; then continue; fi
    if ufw_has_rule "$pp"; then echo "ufw: $pp already allowed by a foreign rule, not adding"; continue; fi
    ufw allow "$pp" comment "$UFW_COMMENT" >/dev/null
    echo "changed: ufw allow $pp comment $UFW_COMMENT"
  done
}

# Removes only rules that carry our comment on one of our ports. Works without
# params.env too (then: every rule with our comment), so a half-removed
# deployment can still be cleaned.
firewall_down() {
  command -v ufw >/dev/null || return 0
  local pps="" pp n
  if [[ -f $BASE/params.env ]]; then load_params; pps=$(public_ports)
  else pps=$(ufw status 2>/dev/null | awk -v c="# $UFW_COMMENT" 'index($0, c) {print $1}' | sort -u); fi
  for pp in $pps; do
    while n=$(ufw_ours "$pp" | head -1); [[ -n $n ]]; do
      ufw --force delete "$n" >/dev/null
      echo "removed: ufw rule $pp ($UFW_COMMENT)"
    done
  done
}

# A port is usable if nobody listens on it or the listener belongs to one of
# our own units (re-deploy). Anything else is a surprise: stop.
preflight() {
  local p proto pids pid owner
  for p in $(ports); do
    proto=${p#*/}; p=${p%/*}
    if [[ $proto == tcp ]]; then pids=$(ss -Htlnp "sport = :$p" | { grep -o 'pid=[0-9]*' || true; } | cut -d= -f2 | sort -u)
    else pids=$(ss -Hulnp "sport = :$p" | { grep -o 'pid=[0-9]*' || true; } | cut -d= -f2 | sort -u); fi
    for pid in $pids; do
      owner=$(grep -o 'meshvpn-lab-e2e-[a-z0-9]*\.service' "/proc/$pid/cgroup" 2>/dev/null || true)
      [[ -n $owner ]] || die "port $p/$proto is held by a foreign process (pid $pid); refusing"
    done
  done
  local avail_mb disk_mb
  avail_mb=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
  disk_mb=$(df -Pm /opt | awk 'NR==2 {print $4}')
  (( avail_mb >= 512 )) || die "only ${avail_mb} MiB RAM available; refusing"
  (( disk_mb >= 1024 )) || die "only ${disk_mb} MiB free on /opt; refusing"
}

# Credentials are generated once per deployment and live only in
# $BASE/state (0700). `down` deletes them; the next `up` makes new ones.
gen_creds() {
  local st=$BASE/state
  install -d -m 0700 "$st"
  if [[ ! -f $st/creds.env ]]; then
    local keys
    keys=$("$BASE/bin/xray" x25519)
    {
      echo "UUID=$("$BASE/bin/xray" uuid)"
      echo "REALITY_PRIVATE_KEY=$(awk -F': ' '/PrivateKey/ {print $2}' <<<"$keys")"
      echo "REALITY_PUBLIC_KEY=$(awk -F': ' '/Password/ {print $2}' <<<"$keys")"
      echo "SHORT_ID=$(openssl rand -hex 8)"
      echo "XHTTP_PATH=/$(openssl rand -hex 6)"
      echo "HY2_PASSWORD=$(openssl rand -hex 16)"
    } >"$st/creds.env.tmp"
    chmod 0600 "$st/creds.env.tmp"
    mv "$st/creds.env.tmp" "$st/creds.env"
    echo "creds: generated"
  fi
  local san="DNS:$HY2_SNI" n
  for n in ${EXTRA_SERVER_NAMES//,/ }; do san+=",DNS:$n"; done
  if [[ ! -f $st/hy2.crt || ! -f $st/hy2.key || "$(cat "$st/hy2.san" 2>/dev/null)" != "$san" ]]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
      -subj "/CN=$HY2_SNI" -addext "subjectAltName=$san" \
      -keyout "$st/hy2.key" -out "$st/hy2.crt" 2>/dev/null
    chmod 0600 "$st/hy2.key" "$st/hy2.crt"
    echo "$san" >"$st/hy2.san"
    HY2_CERT_CHANGED=1
    echo "hy2 cert: generated"
  fi
  # shellcheck source=/dev/null
  source "$st/creds.env"
}

render() {
  install -d -m 0700 "$BASE/etc"
  export EXTRA_SERVER_NAMES PORT_REALITY_VISION PORT_XHTTP PORT_HYSTERIA2 PORT_SINK REALITY_TARGET REALITY_SNI \
    UUID REALITY_PRIVATE_KEY SHORT_ID XHTTP_PATH HY2_PASSWORD HY2_SNI
  python3 - "$BASE/etc" <<'PY'
import json, os, sys
e = os.environ
out = sys.argv[1]
def reality():
    return {
        "target": e["REALITY_TARGET"],
        "serverNames": [e["REALITY_SNI"]] + [n for n in e["EXTRA_SERVER_NAMES"].split(",") if n],
        "privateKey": e["REALITY_PRIVATE_KEY"],
        "shortIds": [e["SHORT_ID"]],
    }
xray = {
    "log": {"loglevel": "warning", "access": "none"},
    "inbounds": [
        {
            "tag": "reality-vision", "listen": "0.0.0.0", "port": int(e["PORT_REALITY_VISION"]),
            "protocol": "vless",
            "settings": {"decryption": "none",
                         "clients": [{"id": e["UUID"], "flow": "xtls-rprx-vision", "email": "e2e-vision"}]},
            "streamSettings": {"network": "raw", "security": "reality", "realitySettings": reality()},
        },
        {
            # mode "auto" on the server accepts packet-up, stream-up and stream-one.
            "tag": "xhttp", "listen": "0.0.0.0", "port": int(e["PORT_XHTTP"]),
            "protocol": "vless",
            "settings": {"decryption": "none", "clients": [{"id": e["UUID"], "email": "e2e-xhttp"}]},
            "streamSettings": {"network": "xhttp", "security": "reality", "realitySettings": reality(),
                               "xhttpSettings": {"path": e["XHTTP_PATH"], "mode": "auto"}},
        },
    ],
    "outbounds": [
        # Since 26.x freedom refuses private destinations for proxied traffic;
        # allow exactly the local sink.
        {"tag": "direct", "protocol": "freedom",
         "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"], "port": e["PORT_SINK"]}]}},
    ],
}
cred = "/run/credentials/meshvpn-lab-e2e-hy2.service"
hy2 = {
    "log": {"level": "warn"},
    "inbounds": [{
        "type": "hysteria2", "tag": "hy2", "listen": "::", "listen_port": int(e["PORT_HYSTERIA2"]),
        "users": [{"name": "e2e", "password": e["HY2_PASSWORD"]}],
        "tls": {"enabled": True, "server_name": e["HY2_SNI"], "alpn": ["h3"],
                "certificate_path": f"{cred}/hy2.crt", "key_path": f"{cred}/hy2.key"},
    }],
    "outbounds": [{"type": "direct", "tag": "direct"}],
}
for name, doc in (("xray.json", xray), ("hy2.json", hy2)):
    with open(os.path.join(out, name + ".new"), "w") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write("\n")
PY
}

unit_text() { # name
  local common="NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
DynamicUser=yes
CPUQuota=$CPU_QUOTA
MemoryMax=$MEMORY_MAX
TasksMax=512
LimitNOFILE=65536
Restart=on-failure
RestartSec=2"
  case "$1" in
    meshvpn-lab-e2e-xray) cat <<EOF
[Unit]
Description=MeshVPN lab e2e fixture: Xray $XRAY_VERSION (VLESS REALITY Vision + XHTTP)
After=network-online.target

[Service]
LoadCredential=xray.json:$BASE/etc/xray.json
ExecStart=$BASE/bin/xray run -c %d/xray.json
$common

[Install]
WantedBy=multi-user.target
EOF
    ;;
    meshvpn-lab-e2e-hy2) cat <<EOF
[Unit]
Description=MeshVPN lab e2e fixture: sing-box $SINGBOX_VERSION (Hysteria2)
After=network-online.target

[Service]
LoadCredential=hy2.json:$BASE/etc/hy2.json
LoadCredential=hy2.crt:$BASE/state/hy2.crt
LoadCredential=hy2.key:$BASE/state/hy2.key
ExecStart=$BASE/bin/sing-box run -c %d/hy2.json
$common

[Install]
WantedBy=multi-user.target
EOF
    ;;
    meshvpn-lab-e2e-sink) cat <<EOF
[Unit]
Description=MeshVPN lab e2e fixture: HTTP sink on 127.0.0.1:$PORT_SINK

[Service]
ExecStart=/usr/bin/python3 $BASE/sink.py --listen 127.0.0.1 --port $PORT_SINK
$common

[Install]
WantedBy=multi-user.target
EOF
    ;;
  esac
}

# replace FILE.new -> FILE if different; prints the file name when changed.
swap_if_changed() {
  if [[ -f $1 ]] && cmp -s "$1" "$1.new"; then rm -f "$1.new"; return 1; fi
  mv "$1.new" "$1"; echo "changed: $1"; return 0
}

do_up() {
  load_params
  preflight
  # Binaries were staged by deploy.sh into $BASE/incoming.
  install -d -m 0755 "$BASE/bin"
  local restart_xray=0 restart_hy2=0 restart_sink=0 f
  for f in xray sing-box; do
    if [[ -f $BASE/incoming/$f ]]; then
      if ! cmp -s "$BASE/incoming/$f" "$BASE/bin/$f" 2>/dev/null; then
        install -m 0755 "$BASE/incoming/$f" "$BASE/bin/$f"; echo "changed: bin/$f"
        [[ $f == xray ]] && restart_xray=1 || restart_hy2=1
      fi
    fi
  done
  rm -rf "$BASE/incoming"
  [[ -x $BASE/bin/xray && -x $BASE/bin/sing-box ]] || die "binaries missing"
  if [[ -f $BASE/sink.py.new ]]; then swap_if_changed "$BASE/sink.py" && restart_sink=1 || true; fi
  HY2_CERT_CHANGED=0
  gen_creds
  (( HY2_CERT_CHANGED )) && restart_hy2=1
  render
  swap_if_changed "$BASE/etc/xray.json" && restart_xray=1 || true
  swap_if_changed "$BASE/etc/hy2.json" && restart_hy2=1 || true
  "$BASE/bin/xray" run -test -c "$BASE/etc/xray.json" >/dev/null || die "xray config test failed"
  "$BASE/bin/sing-box" check -c "$BASE/etc/hy2.json" 2>/dev/null || true # cert paths only exist inside the unit

  local u reload=0
  for u in "${UNITS[@]}"; do
    unit_text "$u" >"$UNIT_DIR/$u.service.new"
    if swap_if_changed "$UNIT_DIR/$u.service"; then
      reload=1
      case $u in *xray) restart_xray=1 ;; *hy2) restart_hy2=1 ;; *sink) restart_sink=1 ;; esac
    fi
  done
  (( reload )) && systemctl daemon-reload
  for u in "${UNITS[@]}"; do
    local r=0
    case $u in *xray) r=$restart_xray ;; *hy2) r=$restart_hy2 ;; *sink) r=$restart_sink ;; esac
    systemctl enable -q "$u"
    if (( r )); then systemctl restart "$u"; echo "restarted: $u"
    elif ! systemctl is-active -q "$u"; then systemctl start "$u"; echo "started: $u"; fi
  done
  sleep 1
  for u in "${UNITS[@]}"; do systemctl is-active -q "$u" || die "$u failed to start: $(journalctl -u "$u" -n 5 --no-pager)"; done
  firewall_up
  echo "up: ok"
}

do_down() {
  local u
  firewall_down
  for u in "${UNITS[@]}"; do
    systemctl disable --now -q "$u" 2>/dev/null || true
    rm -f "$UNIT_DIR/$u.service" "$UNIT_DIR/$u.service.new"
  done
  systemctl daemon-reload
  systemctl reset-failed "${UNITS[@]/%/.service}" 2>/dev/null || true
  rm -rf "$BASE"
  rmdir --ignore-fail-on-non-empty "$(dirname "$BASE")" 2>/dev/null || true # created by the first up
  echo "down: removed units ${UNITS[*]} and $BASE"
}

do_status() {
  local u
  for u in "${UNITS[@]}"; do
    printf '%-24s %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null || true)"
  done
  if [[ -f $BASE/params.env ]]; then
    load_params
    echo "versions: xray $("$BASE/bin/xray" version 2>/dev/null | head -1 | awk '{print $2}') (pinned $XRAY_VERSION)," \
      "sing-box $("$BASE/bin/sing-box" version 2>/dev/null | head -1 | awk '{print $3}') (pinned $SINGBOX_VERSION)"
    local p proto
    for p in $(ports); do
      proto=${p#*/}; p=${p%/*}
      if [[ $proto == tcp ]]; then ss -Htln "sport = :$p" | grep -q . && echo "listen $p/$proto: yes" || echo "listen $p/$proto: NO"
      else ss -Huln "sport = :$p" | grep -q . && echo "listen $p/$proto: yes" || echo "listen $p/$proto: NO"; fi
    done
    curl -fsS -m 5 "http://127.0.0.1:$PORT_SINK/ping" >/dev/null && echo "sink: ok" || echo "sink: FAIL"
    if [[ ${FIREWALL:-none} == ufw ]]; then
      for p in $(public_ports); do
        [[ -n "$(ufw_ours "$p")" ]] && echo "ufw $p: allowed ($UFW_COMMENT)" || echo "ufw $p: NOT allowed by us"
      done
    fi
  else
    echo "not deployed ($BASE/params.env missing)"
  fi
}

do_client_params() {
  load_params
  # shellcheck source=/dev/null
  source "$BASE/state/creds.env"
  export NAME PUBLIC_ADDR REALITY_SNI HY2_SNI PORT_REALITY_VISION PORT_XHTTP PORT_HYSTERIA2 PORT_SINK \
    UUID REALITY_PUBLIC_KEY SHORT_ID XHTTP_PATH HY2_PASSWORD XRAY_VERSION SINGBOX_VERSION
  python3 - "$BASE/state/hy2.crt" <<'PY'
import json, os, sys
e = os.environ
print(json.dumps({
    "name": e["NAME"], "server": e["PUBLIC_ADDR"],
    "xray_version": e["XRAY_VERSION"], "singbox_server_version": e["SINGBOX_VERSION"],
    "uuid": e["UUID"],
    "reality": {"public_key": e["REALITY_PUBLIC_KEY"], "short_id": e["SHORT_ID"], "server_name": e["REALITY_SNI"]},
    "ports": {"reality_vision": int(e["PORT_REALITY_VISION"]), "xhttp": int(e["PORT_XHTTP"]),
              "hysteria2": int(e["PORT_HYSTERIA2"]), "sink": int(e["PORT_SINK"])},
    "xhttp_path": e["XHTTP_PATH"],
    "hysteria2": {"password": e["HY2_PASSWORD"], "server_name": e["HY2_SNI"],
                  "certificate": open(sys.argv[1]).read()},
}, indent=2))
PY
}

case "$1" in
  up) do_up ;;
  down) do_down ;;
  status) do_status ;;
  client-params) do_client_params ;;
  *) die "usage: remote.sh up|down|status|client-params" ;;
esac
