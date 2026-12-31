#!/bin/bash
# OpenCard Web Cloud — Hurricane Electric (tunnelbroker.net) 무료 /48 6in4 터널 (일반 사용자 he_tunnel 전용)
# 설계: HE 6in4 터널을 dc01이 아니라 함안 opencard 호스트에 직접 연결한다.
#       → 일반 사용자 IPv6 트래픽과 *.cloud.opencard.uk(Cloudflare AAAA origin) HTTP/HTTPS가 dc01을 완전히 우회.
# 활성화 전에는 /etc/opencard-cloud-he.conf 가 없으므로 아무 것도 하지 않는다 (오라클/기존 서비스 영향 0).
# 설정 파일 예시(/etc/opencard-cloud-he.conf, 600 root):
#   HE_SERVER_IPV4=216.66.xx.xx          # HE Tunnel Details: Server IPv4 Address
#   HE_CLIENT_IPV6=2001:470:xxxx:yyyy::2 # HE Tunnel Details: Client IPv6 Address (/128)
#   HE_PREFIX=2001:470:xxxx:yyyy::/64    # HE Routed /48에서 이 터널에 위임된 /64 (Routed IPv6 Prefix)
#   HE_ROUTED48=2001:470:abcd::/48       # (선택) HE Routed /48 전체 — 컨테이너 풀은 이 /48 전체에서 배정 가능
#   HE_TUNNEL_ID=1234567                 # (선택) Advanced > Update URL용 Tunnel ID (엔드포인트 자동 갱신)
#   HE_UPDATE_KEY=xxxxxxxxxxxxxxxx       # (선택) Update Key (https://ipv4.tunnelbroker.net/nic/update?...)
#   HE_USERNAME=opencarduk               # (선택/필수: update 사용 시) HE 계정 사용자명 — 없으면 update가 HTTP 401
#   HE_LOCAL_IPV4=                        # (선택) 비우면 커널이 현재 공인 IPv4 자동 선택 (유동 IP 변경에 자동 적응)
set -u
CONF=/etc/opencard-cloud-he.conf
PREFIXES_FILE=/etc/opencard-cloud-ipv6-prefixes.conf
HOST_SCRIPT=/usr/local/sbin/opencard-cloud-ipv6-host.sh
DEV=he6
TABLE=51910
HE_SERVER_IPV4=""; HE_CLIENT_IPV6=""; HE_PREFIX=""; HE_ROUTED48=""; HE_TUNNEL_ID=""; HE_UPDATE_KEY=""; HE_USERNAME=""; HE_LOCAL_IPV4=""
[ -f "$CONF" ] && . "$CONF"
POOL_PREFIX="${HE_ROUTED48:-$HE_PREFIX}"
if [ -z "$HE_SERVER_IPV4" ] || [ -z "$HE_PREFIX" ] || [ -z "$HE_CLIENT_IPV6" ]; then
  [ "$1" = "status" ] && echo "HE tunnel not configured ($CONF missing or incomplete)"
  exit 0
fi
case "$1" in
  up)
    ip tunnel del $DEV 2>/dev/null || true
    ip tunnel add $DEV mode sit local "${HE_LOCAL_IPV4:-0.0.0.0}" remote "$HE_SERVER_IPV4" ttl 64
    ip link set $DEV up mtu 1480
    sysctl -qw net.ipv6.conf.all.forwarding=1
    ip -6 addr replace "$HE_CLIENT_IPV6/128" dev $DEV nodad
    # HE 풀(컨테이너 주소)에서 나가는 트래픽은 HE 터널로 직접 (source-based policy routing)
    ip -6 route replace table $TABLE default dev $DEV
    ip -6 rule del from "$POOL_PREFIX" table $TABLE 2>/dev/null || true
    ip -6 rule add from "$POOL_PREFIX" table $TABLE pref 100
    grep -qxF "$POOL_PREFIX" "$PREFIXES_FILE" 2>/dev/null || echo "$POOL_PREFIX" >> "$PREFIXES_FILE"
    "$HOST_SCRIPT"
    echo "HE tunnel up: server=$HE_SERVER_IPV4 prefix=$POOL_PREFIX"
    ;;
  down)
    ip -6 rule del from "$POOL_PREFIX" table $TABLE 2>/dev/null || true
    ip tunnel del $DEV 2>/dev/null || true
    if [ -f "$PREFIXES_FILE" ]; then grep -vxF "$POOL_PREFIX" "$PREFIXES_FILE" > "$PREFIXES_FILE.tmp" && mv "$PREFIXES_FILE.tmp" "$PREFIXES_FILE"; fi
    "$HOST_SCRIPT"
    echo "HE tunnel down"
    ;;
  update-endpoint)
    # 함안 유동 IPv4가 바뀌면 HE 터널 엔드포인트를 자동 갱신 (HE Update URL). systemd timer(5분)로 호출.
    [ -n "$HE_TUNNEL_ID" ] && [ -n "$HE_UPDATE_KEY" ] && [ -n "$HE_USERNAME" ] || { echo "HE_TUNNEL_ID/HE_UPDATE_KEY/HE_USERNAME not configured"; exit 0; }
    # HE 실측(2026-12-31): username 쿼리 파라미터가 없으면 HTTP 401. username=계정명 + hostname=TunnelID + password=UpdateKey → 200 "nochg <ip>"
    curl -fsS --max-time 15 "https://ipv4.tunnelbroker.net/nic/update?username=${HE_USERNAME}&hostname=${HE_TUNNEL_ID}&password=${HE_UPDATE_KEY}"; echo
    ;;
  status)
    ip tunnel show $DEV 2>/dev/null || true
    ip -6 rule show | grep "from $POOL_PREFIX" || true
    ip -6 route show table $TABLE 2>/dev/null || true
    ;;
  *) echo "usage: $0 up|down|update-endpoint|status"; exit 2;;
esac
