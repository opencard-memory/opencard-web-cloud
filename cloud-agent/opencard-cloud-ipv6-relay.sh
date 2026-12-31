#!/bin/bash
# OpenCard Web Cloud — Oracle dc01 IPv6 릴레이 호스트 규칙 (idempotent)
# Oracle 풀(oracle provider = 신뢰 계정 전용)만 dc01이 담당한다. 일반 사용자(he_tunnel)는 함안 HE 터널로 직결.
set -u
PREFIXES_FILE="/etc/opencard-cloud-ipv6-prefixes.conf"
[ -s "$PREFIXES_FILE" ] || printf '2603:c023:18:8bff:cafe::/112\n' > "$PREFIXES_FILE"
mapfile -t PREFIXES < <(grep -E '^[0-9a-fA-F:]+/[0-9]+$' "$PREFIXES_FILE")
OCI_NET="2603:c023:18:8bff::/64"
OCI_VCN="2603:c023:18:8b00::/56"

sysctl -qw net.ipv6.conf.all.accept_ra=2
sysctl -qw net.ipv6.conf.default.accept_ra=2
sysctl -qw net.ipv6.conf.all.forwarding=1
sysctl -qw net.ipv6.conf.ens3.accept_ra=2
if [ ! -f /etc/sysctl.d/99-opencard-cloud-ipv6.conf ]; then
  printf 'net.ipv6.conf.all.forwarding=1\nnet.ipv6.conf.all.accept_ra=2\nnet.ipv6.conf.default.accept_ra=2\nnet.ipv6.conf.ens3.accept_ra=2\n' > /etc/sysctl.d/99-opencard-cloud-ipv6.conf
fi

# INPUT: 호스트 IPv6 가드 (이전 OCI 정책과 동일: 1024-65535 TCP/UDP만, 컨테이너 트래픽은 oc6에서 즉시 차단)
ip6tables -N OC-V6HOST 2>/dev/null || ip6tables -F OC-V6HOST
ip6tables -C INPUT -j OC-V6HOST 2>/dev/null || ip6tables -I INPUT 1 -j OC-V6HOST
ip6tables -A OC-V6HOST -i oc6 -j DROP
ip6tables -A OC-V6HOST -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
ip6tables -A OC-V6HOST -i lo -j ACCEPT
ip6tables -A OC-V6HOST -p ipv6-icmp -j ACCEPT
ip6tables -A OC-V6HOST -i tailscale0 -j ACCEPT
ip6tables -A OC-V6HOST -p tcp --dport 1024:65535 -j ACCEPT
ip6tables -A OC-V6HOST -p udp --dport 1024:65535 -j ACCEPT
ip6tables -A OC-V6HOST -j DROP

# FORWARD: 컨테이너 IPv6 격리/허용
ip6tables -N OC-V6FWD 2>/dev/null || ip6tables -F OC-V6FWD
ip6tables -C FORWARD -j OC-V6FWD 2>/dev/null || ip6tables -I FORWARD 1 -j OC-V6FWD
ip6tables -A OC-V6FWD -i oc6 -o oc6 -j DROP
for P in "${PREFIXES[@]}"; do
  ip6tables -A OC-V6FWD -s "$P" -d "$P" -j DROP
  ip6tables -A OC-V6FWD -s "$P" -d "$OCI_NET" -j DROP
  ip6tables -A OC-V6FWD -s "$P" -d "$OCI_VCN" -j DROP
  ip6tables -A OC-V6FWD -s "$P" -d fd00::/8 -j DROP
  ip6tables -A OC-V6FWD -s "$P" -d fd7a:115c:a1e0::/48 -j DROP
  ip6tables -A OC-V6FWD -s "$P" -d fe80::/10 -j DROP
  ip6tables -A OC-V6FWD -s "$P" -p tcp --dport 25 -j DROP
done
ip6tables -A OC-V6FWD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
for P in "${PREFIXES[@]}"; do
  ip6tables -A OC-V6FWD -s "$P" -j ACCEPT
  ip6tables -A OC-V6FWD -d "$P" -j ACCEPT
done

# mangle MSS clamp for tunnel traffic
for dir in "-o oc6" "-i oc6" "-o he6" "-i he6"; do
  ip6tables -t mangle -C FORWARD $dir -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1140 2>/dev/null || \
    ip6tables -t mangle -I FORWARD 1 $dir -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1140
done
echo "opencard-cloud-ipv6-relay rules ensured for prefixes: ${PREFIXES[*]}"
