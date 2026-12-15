#!/usr/bin/env bash
# Runs on the lab host from /opt/meshvpn-spikes/s1. Bulk add/remove benchmark.
# Usage: bench.sh N CONC
set -euo pipefail
N=${1:-10000}; C=${2:-8}
pid=$(systemctl show -p MainPID --value mvs1-xray-server)
res() { # RSS (MiB) and cumulative CPU seconds of the server Xray
  local rss ticks; rss=$(awk '/VmRSS/{print $2}' /proc/$pid/status)
  ticks=$(awk '{print $14+$15}' /proc/$pid/stat)
  printf 'rss=%dMiB cpu=%.2fs users=%s' $((rss/1024)) "$(echo "$ticks/$(getconf CLK_TCK)" | bc -l)" "$(./s1xrayapi count)"
}
echo "before:     $(res)"
./s1xrayapi add -n "$N" -conc "$C"
echo "after add:  $(res)"
sleep 5
echo "after 5s:   $(res)"
./s1xrayapi stats -pattern 'user>>>' || true
./s1xrayapi rm -n "$N" -conc "$C"
echo "after rm:   $(res)"
