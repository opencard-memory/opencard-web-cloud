#!/bin/bash
# OpenCard Web Cloud — Hurricane Electric 6in4 tunnel terminated on Oracle dc01 (Method A).
# HE pool traffic from Haman opencard containers arrives via WireGuard oc6 and exits via he6.
# Oracle's own default IPv6 routing (ens3) is left untouched: only HE pool/client prefixes use table 51910.
set -u
CONF=/etc/opencard-cloud-he.conf
PREFIXES_FILE=/etc/opencard-cloud-ipv6-prefixes.conf
RELAY_SCRIPT=/usr/local/sbin/opencard-cloud-ipv6-relay.sh
DEV=he6
TABLE=51910
HE_SERVER_IPV4=""; HE_CLIENT_IPV6=""; HE_PREFIX=""; HE_ROUTED48=""; HE_TUNNEL_ID=""; HE_UPDATE_KEY=""; HE_USERNAME=""; HE_LOCAL_IPV4=""
[ -f "$CONF" ] && . "$CONF"
POOL_PREFIX="${HE_ROUTED48:-$HE_PREFIX}"
if [ -z "$HE_SERVER_IPV4" ] || [ -z "$HE_PREFIX" ] || [ -z "$HE_CLIENT_IPV6" ]; then
  [ "${1:-status}" = "status" ] && echo "HE tunnel not configured ($CONF missing or incomplete)"
  exit 0
fi
CLIENT_NET=$(python3 - "$HE_CLIENT_IPV6" <<'PY'
import sys, ipaddress
a = sys.argv[1].split('/')[0]
print(ipaddress.ip_network(a + '/64', strict=False))
PY
)
CLIENT_ADDR="${HE_CLIENT_IPV6%%/*}"
case "${1:-status}" in
  up)
    ip tunnel del "$DEV" 2>/dev/null || true
    ip tunnel add "$DEV" mode sit local "${HE_LOCAL_IPV4:-0.0.0.0}" remote "$HE_SERVER_IPV4" ttl 64
    ip link set "$DEV" up mtu 1480
    sysctl -qw net.ipv6.conf.all.forwarding=1
    ip -6 addr replace "${CLIENT_ADDR}/64" dev "$DEV" nodad
    # HE client link prefix + default -> he6 in dedicated table; Oracle main default stays on ens3.
    ip -6 route replace table "$TABLE" "$CLIENT_NET" dev "$DEV"
    ip -6 route replace table "$TABLE" default dev "$DEV"
    ip -6 rule del from "$POOL_PREFIX" table "$TABLE" 2>/dev/null || true
    ip -6 rule add from "$POOL_PREFIX" table "$TABLE" pref 100
    ip -6 rule del from "$CLIENT_NET" table "$TABLE" 2>/dev/null || true
    ip -6 rule add from "$CLIENT_NET" table "$TABLE" pref 100
    grep -qxF "$POOL_PREFIX" "$PREFIXES_FILE" 2>/dev/null || echo "$POOL_PREFIX" >> "$PREFIXES_FILE"
    [ -x "$RELAY_SCRIPT" ] && "$RELAY_SCRIPT"
    # TCP MSS clamp for double-encapsulated paths (WireGuard oc6 MTU 1280 + 6in4 he6)
    for dir in "-o oc6" "-i oc6" "-o he6" "-i he6"; do
      ip6tables -t mangle -C FORWARD $dir -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1140 2>/dev/null || \
        ip6tables -t mangle -I FORWARD 1 $dir -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1140
    done
    echo "HE tunnel up (dc01): server=$HE_SERVER_IPV4 client=$CLIENT_ADDR pool=$POOL_PREFIX"
    ;;
  down)
    ip -6 rule del from "$POOL_PREFIX" table "$TABLE" 2>/dev/null || true
    ip -6 rule del from "$CLIENT_NET" table "$TABLE" 2>/dev/null || true
    ip tunnel del "$DEV" 2>/dev/null || true
    if [ -f "$PREFIXES_FILE" ] && [ "$(grep -vxF "$POOL_PREFIX" "$PREFIXES_FILE" | wc -l)" -gt 0 ]; then
      grep -vxF "$POOL_PREFIX" "$PREFIXES_FILE" > "$PREFIXES_FILE.tmp" && mv "$PREFIXES_FILE.tmp" "$PREFIXES_FILE"
    fi
    [ -x "$RELAY_SCRIPT" ] && "$RELAY_SCRIPT"
    echo "HE tunnel down (dc01)"
    ;;
  update-endpoint)
    [ -n "$HE_TUNNEL_ID" ] && [ -n "$HE_UPDATE_KEY" ] && [ -n "$HE_USERNAME" ] || { echo "HE_TUNNEL_ID/HE_UPDATE_KEY/HE_USERNAME not configured"; exit 0; }
    curl -fsS --max-time 15 "https://ipv4.tunnelbroker.net/nic/update?username=${HE_USERNAME}&hostname=${HE_TUNNEL_ID}&password=${HE_UPDATE_KEY}"; echo
    ;;
  status)
    ip tunnel show "$DEV" 2>/dev/null || true
    ip -6 addr show dev "$DEV" 2>/dev/null || true
    ip -6 rule show | grep -E "$POOL_PREFIX|$CLIENT_NET" || true
    ip -6 route show table "$TABLE" 2>/dev/null || true
    ;;
  *) echo "usage: $0 up|down|update-endpoint|status"; exit 2;;
esac
