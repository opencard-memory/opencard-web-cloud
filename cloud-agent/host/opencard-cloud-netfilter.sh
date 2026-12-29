#!/bin/sh
# OpenCard Web Cloud — WARP policy routing + container netfilter rules
# Only traffic ORIGINATING from the user container bridges (br-cloud, br-cloud-hdd) is
# marked and routed through the Cloudflare WARP WireGuard interface ("warp").
# Host traffic, SSH, nginx and inbound replies keep using the normal route.
set -u

WARP="warp"
TABLE="51820"
MARK="0x1"
# bridge:subnet pairs. br-cloud is the default docker daemon's network (SSD pool),
# br-cloud-hdd is the HDD-pool docker daemon's network (/mnt/e/docker).
BRIDGES="br-cloud:172.31.250.0/24 br-cloud-hdd:172.31.251.0/24"

up() {
  ip route replace default dev "$WARP" table "$TABLE" 2>/dev/null || true
  ip rule add fwmark "$MARK" lookup "$TABLE" priority 100 2>/dev/null || true
  sysctl -w net.ipv4.conf."$WARP".rp_filter=0 >/dev/null 2>&1 || true
  sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null 2>&1 || true

  # MSS clamp for TCP over the WireGuard tunnel
  iptables -t mangle -C FORWARD -o "$WARP" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null \
    || iptables -t mangle -A FORWARD -o "$WARP" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

  for pair in $BRIDGES; do
    BR="${pair%%:*}"
    SUBNET="${pair#*:}"
    # Mark NEW connections coming from containers, then restore the mark from connmark
    # so every packet of a container-initiated connection is policy-routed to WARP.
    iptables -t mangle -C PREROUTING -i "$BR" -m conntrack --ctstate NEW -j CONNMARK --set-mark "$MARK" 2>/dev/null \
      || iptables -t mangle -A PREROUTING -i "$BR" -m conntrack --ctstate NEW -j CONNMARK --set-mark "$MARK"
    iptables -t mangle -C PREROUTING -i "$BR" -m connmark --mark "$MARK" -j MARK --set-mark "$MARK" 2>/dev/null \
      || iptables -t mangle -A PREROUTING -i "$BR" -m connmark --mark "$MARK" -j MARK --set-mark "$MARK"

    # Outbound NAT when traffic leaves the bridge (host NIC for port-forward replies, or warp)
    iptables -t nat -C POSTROUTING -s "$SUBNET" ! -o "$BR" -j MASQUERADE 2>/dev/null \
      || iptables -t nat -A POSTROUTING -s "$SUBNET" ! -o "$BR" -j MASQUERADE
    iptables -t nat -C POSTROUTING -s "$SUBNET" -o "$WARP" -j MASQUERADE 2>/dev/null \
      || iptables -t nat -A POSTROUTING -s "$SUBNET" -o "$WARP" -j MASQUERADE

    # Isolate user containers from each other on the same bridge
    iptables -C FORWARD -i "$BR" -o "$BR" -j DROP 2>/dev/null \
      || iptables -I FORWARD 1 -i "$BR" -o "$BR" -j DROP

    # Allow container -> WARP and replies WARP -> container
    iptables -C FORWARD -i "$BR" -o "$WARP" -j ACCEPT 2>/dev/null \
      || iptables -I FORWARD 1 -i "$BR" -o "$WARP" -j ACCEPT
    iptables -C FORWARD -i "$WARP" -o "$BR" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null \
      || iptables -I FORWARD 1 -i "$WARP" -o "$BR" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  done

  # Keep the two pools (SSD promo pool and HDD general pool) from talking to each other
  for pair in "br-cloud:br-cloud-hdd" "br-cloud-hdd:br-cloud"; do
    A="${pair%%:*}"; B="${pair#*:}"
    iptables -C FORWARD -i "$A" -o "$B" -j DROP 2>/dev/null \
      || iptables -I FORWARD 1 -i "$A" -o "$B" -j DROP
  done
}

down() {
  iptables -t mangle -D FORWARD -o "$WARP" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
  for pair in $BRIDGES; do
    BR="${pair%%:*}"
    SUBNET="${pair#*:}"
    iptables -t mangle -D PREROUTING -i "$BR" -m conntrack --ctstate NEW -j CONNMARK --set-mark "$MARK" 2>/dev/null || true
    iptables -t mangle -D PREROUTING -i "$BR" -m connmark --mark "$MARK" -j MARK --set-mark "$MARK" 2>/dev/null || true
    iptables -t nat -D POSTROUTING -s "$SUBNET" ! -o "$BR" -j MASQUERADE 2>/dev/null || true
    iptables -t nat -D POSTROUTING -s "$SUBNET" -o "$WARP" -j MASQUERADE 2>/dev/null || true
    iptables -D FORWARD -i "$BR" -o "$BR" -j DROP 2>/dev/null || true
    iptables -D FORWARD -i "$BR" -o "$WARP" -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -i "$WARP" -o "$BR" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
  done
  for pair in "br-cloud:br-cloud-hdd" "br-cloud-hdd:br-cloud"; do
    A="${pair%%:*}"; B="${pair#*:}"
    iptables -D FORWARD -i "$A" -o "$B" -j DROP 2>/dev/null || true
  done
  ip rule del fwmark "$MARK" lookup "$TABLE" priority 100 2>/dev/null || true
  ip route del default dev "$WARP" table "$TABLE" 2>/dev/null || true
}

case "${1:-up}" in
  up) up ;;
  down) down ;;
  status)
    ip rule show
    ip route show table "$TABLE" || true
    iptables -t mangle -S PREROUTING | grep -E "br-cloud" || true
    iptables -t nat -S POSTROUTING | grep -E "$WARP|br-cloud-hdd" || true
    ;;
  *) echo "usage: $0 up|down|status" >&2; exit 2 ;;
esac
