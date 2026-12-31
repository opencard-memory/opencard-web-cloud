#!/bin/bash
# OpenCard Web Cloud — 함안 opencard 호스트 IPv6 수용 + 격리 규칙 (idempotent)
# - 접두사 목록: /etc/opencard-cloud-ipv6-prefixes.conf (기본: Oracle dc01 풀 /112, HE 터널 활성화 시 /48 추가됨)
# - 컨테이너 → 호스트 / 다른 컨테이너 / Tailscale·OCI·사설망 차단
# - OCI IPv4 정책과 동일하게 아웃바운드 TCP 25 차단 (실측: OCI IPv4 egress 25 timeout)
set -u
PREFIXES_FILE="/etc/opencard-cloud-ipv6-prefixes.conf"
[ -s "$PREFIXES_FILE" ] || printf '2603:c023:18:8bff:cafe::/112\n' > "$PREFIXES_FILE"
mapfile -t PREFIXES < <(grep -E '^[0-9a-fA-F:]+/[0-9]+$' "$PREFIXES_FILE")
OCI_NET="2603:c023:18:8bff::/64"
OCI_VCN="2603:c023:18:8b00::/56"
TS6="fd7a:115c:a1e0::/48"

# 1) sysctl: IPv6 forwarding (persist)
sysctl -qw net.ipv6.conf.all.forwarding=1
if [ ! -f /etc/sysctl.d/99-opencard-cloud-ipv6.conf ]; then
  printf 'net.ipv6.conf.all.forwarding=1\nnet.ipv6.conf.default.forwarding=1\n' > /etc/sysctl.d/99-opencard-cloud-ipv6.conf
fi

# 2) bridge multicast snooping off (NDP over docker bridge)
for br in br-cloud br-cloud-hdd; do
  ip link show dev "$br" >/dev/null 2>&1 && ip link set dev "$br" type bridge mcast_snooping 0
done

# 3) ip6tables: 호스트 보호 (INPUT)
ip6tables -N OC-V6HOST 2>/dev/null || ip6tables -F OC-V6HOST
ip6tables -C INPUT -j OC-V6HOST 2>/dev/null || ip6tables -I INPUT 1 -j OC-V6HOST
ip6tables -A OC-V6HOST -i lo -j ACCEPT
ip6tables -A OC-V6HOST -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
for P in "${PREFIXES[@]}"; do ip6tables -A OC-V6HOST -s "$P" -j DROP; done
ip6tables -A OC-V6HOST -s fe80::/10 -j DROP

# 4) ip6tables: 컨테이너 격리 + 허용 (FORWARD)
ip6tables -N OC-V6FWD 2>/dev/null || ip6tables -F OC-V6FWD
ip6tables -C FORWARD -j OC-V6FWD 2>/dev/null || ip6tables -I FORWARD 1 -j OC-V6FWD
for P in "${PREFIXES[@]}"; do
  ip6tables -A OC-V6FWD -s "$P" -d "$P" -j DROP
  ip6tables -A OC-V6FWD -s "$P" -d "$OCI_NET" -j DROP
  ip6tables -A OC-V6FWD -s "$P" -d "$OCI_VCN" -j DROP
  ip6tables -A OC-V6FWD -s "$P" -d fd00::/8 -j DROP
  ip6tables -A OC-V6FWD -s "$P" -d "$TS6" -j DROP
  ip6tables -A OC-V6FWD -s "$P" -d fe80::/10 -j DROP
  ip6tables -A OC-V6FWD -s "$P" -p tcp --dport 25 -j DROP
done
ip6tables -A OC-V6FWD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
for P in "${PREFIXES[@]}"; do
  ip6tables -A OC-V6FWD -s "$P" -j ACCEPT
  ip6tables -A OC-V6FWD -d "$P" -j ACCEPT
done

# 5) ip6tables mangle: TCP MSS clamp (wg/tailscale 및 6in4 이중 캡슐화 MTU 대응)
for dir in "-o oc6" "-i oc6" "-o he6" "-i he6"; do
  ip6tables -t mangle -C FORWARD $dir -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1140 2>/dev/null || \
    ip6tables -t mangle -I FORWARD 1 $dir -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1140
done

# 6) nft bridge: 같은 브리지 L2 경로로 컨테이너끼리 IPv6 직접 통신 차단 (IPv4 정책과 독립)
nft list table bridge oc_iso >/dev/null 2>&1 || { nft add table bridge oc_iso; nft add chain bridge oc_iso iso_fwd '{ type filter hook forward priority 0; policy accept; }'; }
nft flush chain bridge oc_iso iso_fwd
for P in "${PREFIXES[@]}"; do
  nft add rule bridge oc_iso iso_fwd ip6 saddr "$P" ip6 daddr "$P" drop
done

# 7) IPv4 격리 보강: 컨테이너 → 호스트 (INPUT), 컨테이너 → 사설망·dc01 (FORWARD)
iptables -N OC-V4HOST 2>/dev/null || iptables -F OC-V4HOST
iptables -C INPUT -j OC-V4HOST 2>/dev/null || iptables -I INPUT 1 -j OC-V4HOST
iptables -A OC-V4HOST -i lo -j ACCEPT
iptables -A OC-V4HOST -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A OC-V4HOST -s 172.31.250.0/24 -j DROP
iptables -A OC-V4HOST -s 172.31.251.0/24 -j DROP

iptables -N OC-V4ISO 2>/dev/null || iptables -F OC-V4ISO
iptables -C FORWARD -j OC-V4ISO 2>/dev/null || iptables -I FORWARD 1 -j OC-V4ISO
for net in 172.31.250.0/24 172.31.251.0/24; do
  for d in 10.0.0.0/8 100.64.0.0/10 192.168.0.0/16 172.30.0.0/16 127.0.0.0/8 169.254.0.0/16 138.2.50.92/32; do
    iptables -A OC-V4ISO -s "$net" -d "$d" -j DROP
  done
done
echo "opencard-cloud-ipv6-host rules ensured for prefixes: ${PREFIXES[*]}"
