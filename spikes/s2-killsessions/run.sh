#!/bin/sh
# Conformance run on the lab host (as root). Everything generated lives in
# /run/mvs2 (tmpfs, RAM only); binaries in /opt/meshvpn-spikes/s2.
# The client and server talk over a dummy interface mv-s2 that carries
# documentation addresses: server 192.0.2.1, client 198.51.100.7.
set -eu
S2=/opt/meshvpn-spikes/s2
RUN=/run/mvs2
XRAY=$S2/xray/xray
CLIENT_IP=198.51.100.7

for p in 18001 18002 18011 18012 18080 18085; do
  if ss -Htln "sport = :$p" | grep -q .; then echo "port $p busy" >&2; exit 1; fi
done

mkdir -p $RUN
touch $RUN/start-marker
sleep 1

ip link add mv-s2 type dummy
trap 'ip link del mv-s2 2>/dev/null || true' EXIT
ip addr add 192.0.2.1/32 dev mv-s2
ip addr add $CLIENT_IP/32 dev mv-s2
ip link set mv-s2 up

KEYS=$($XRAY x25519)
PRIV=$(echo "$KEYS" | awk -F': ' '/PrivateKey/ {print $2}')
PUB=$(echo "$KEYS" | awk -F': ' '/Password/ {print $2}')
sed "s|__PRIVATE_KEY__|$PRIV|" $S2/configs/server.json > $RUN/server.json
sed "s|__PUBLIC_KEY__|$PUB|" $S2/configs/client.json > $RUN/client.json

echo "kernel: $(uname -r); $(grep INET_DIAG_DESTROY /boot/config-$(uname -r))"
$S2/bin/s2kill -xray $XRAY -server $RUN/server.json -client $RUN/client.json || rc=$?

echo "== privacy check: files changed since start that contain the client IP"
hits=$(find /var/log /opt /tmp -xdev -type f -newer $RUN/start-marker 2>/dev/null | xargs -r grep -l -F "$CLIENT_IP" 2>/dev/null || true)
echo "files changed since start:"; find /var/log /opt /tmp -xdev -type f -newer $RUN/start-marker 2>/dev/null | sed 's/^/  /' 
echo "files containing client IP: ${hits:-none}"
echo "journal lines containing client IP: $(journalctl --since "$(date -r $RUN/start-marker '+%Y-%m-%d %H:%M:%S')" --no-pager 2>/dev/null | grep -c -F "$CLIENT_IP" || true)"
rm -f $RUN/server.json $RUN/client.json
exit ${rc:-0}
