# nano VPN/Proxy — 호스트 에이전트 5Mbps 제한 · 감시 예외

제어 평면 문서 `docs/vpn-proxy-enforcement-sync.md`(opencardhomepage 저장소)의 호스트 측 계약을
`cloud-agent/agent.py` 에 구현한 내용을 정리합니다.

## 1. 대역폭 제한 (5Mbps) · `POST /instances/:id/bandwidth`

- 인증: 기존 `/instances*` 엔드포인트와 동일한 `Authorization: Bearer <AGENT_TOKEN>`.
- 요청 본문(제어 평면 훅): `{ "bandwidthMbps": 5, "vpnProxyApproved": true, "planSlug": "nano-vpn-proxy" }`
  - 승인 취소 시: `{ "bandwidthMbps": 10, "vpnProxyApproved": false }`
- 검증: `bandwidthMbps` 는 정수 `1..100` 만 허용(그 외 `400`), 없는 인스턴스는 `404`.
- 동작:
  - 컨테이너가 실행 중이면 기존 `apply_tc(cname, bandwidthMbps)` 로 veth `tc` 를 즉시 갱신합니다.
  - 값과 승인 메타데이터를 영속 상태 파일에 저장해 **에이전트·컨테이너 재시작 후에도 유지**합니다.
    - 파일 경로: `/opt/opencard-cloud-agent/bandwidth-state.json`
      (환경 변수 `AGENT_BANDWIDTH_STATE_FILE` 로 변경 가능)
    - 형식: `{ "version": 1, "instances": { "<instanceId>": { "bandwidthMbps": 5, "vpnProxyApproved": true, "planSlug": "nano-vpn-proxy", "updatedAt": "..." } } }`
  - 정지된 컨테이너는 `pending: true` 로 저장만 하고, 시작/재시작 시 적용합니다.
  - 응답: `{ "ok": true, "id": "...", "bandwidthMbps": 5, "applied": true, "running": true, "pending": false, "vpnProxyExempt": true, ... }`
    (`applied:false` 는 `tc` 적용 실패이며 `error`/`errors` 를 함께 반환)
- 새 인스턴스 생성 시 `opencard.cloud.bandwidth_mbps=<bandwidthMbps>` 라벨을 붙입니다.

### 대역폭 결정 순서 (`bandwidth_from_labels(cname)`)

1. 영속 상태 파일의 인스턴스별 `bandwidthMbps` (런타임 재정의 · 승인/복원 훅)
2. 컨테이너 라벨 `opencard.cloud.bandwidth_mbps`
3. 플랜 기본값: `opencard.cloud.plan_slug=nano-vpn-proxy` → **5Mbps**, 그 외(일반 `nano` 등) → **10Mbps**

`start_instance` · `restart_instance` · `ensure_tc_running` 모두 이 함수로 값을 읽으므로
재시작·호스트 재부팅 뒤에도 5Mbps 가 다시 적용됩니다. 일반 `nano` 기본 10Mbps 는 그대로입니다.

## 2. 감시 예외 (`monitor_once()`)

예외 대상 판정(`is_vpn_proxy_exempt(cname)`)은 아래 중 하나이며, 제어 평면 계약과 동일합니다.

- 컨테이너 라벨 `opencard.cloud.plan_slug=nano-vpn-proxy`, 또는
- `POST /instances/:id/bandwidth` 로 전달된 명시적 허용 메타(`planSlug=nano-vpn-proxy`, `vpnProxyApproved=true`)
  — 일반 `nano` 로 만들어진 뒤 연결된 인스턴스용
- `vpnProxyApproved=false` 로 승인이 취소되면 라벨이 남아 있어도 예외를 적용하지 않습니다(fail-closed).

예외 대상에서 **프록시·대역폭 신호만**(`abuse_proxy_process`, `abuse_proxy_hash`, `tx_sustained`,
`relay_bidir`, `hourly_traffic`, `net_sustained`) 감지되면:

- 컨테이너 `docker stop`(SUSPEND)을 **하지 않습니다**. 시작/재시작 차단도 적용되지 않습니다.
- 트래픽 리포트에 감지 상세(프로세스명·해시·rx/tx Mbps·연결 수·최근 60분 누적 등)를 그대로 싣고
  `trafficStatus: "suspended"`, `traffic.vpnProxyExempt: true`, `vpnProxyExempt: true` 로 보고합니다.
  제어 평면은 이를 계정 정지로 확정하지 않고 `trafficStatus: "normal"` + `vpn_proxy_monitored_hit`
  감사 로그로 기록합니다.
- 신호가 사라지면 다음 주기에 자동으로 `normal` 로 복귀합니다(운영자 `clear-flag` 불필요).
- 같은 인스턴스에 `cpu_sustained` · `conn_burst` 등 다른 위반이 함께 감지되면 기존과 동일하게
  하드 정지(`SUSPEND` + 컨테이너 stop)합니다. 일반 `nano` · `nano Plus` 인스턴스의 동작은
  변경되지 않습니다.

## 3. 호스트 배포 · 재시작

```sh
cd /path/to/opencard-web-cloud
sudo cp -a /opt/opencard-cloud-agent/agent.py /opt/opencard-cloud-agent/agent.py.bak.vpnproxy-$(date +%Y%m%d-%H%M%S)
sudo install -m 755 cloud-agent/agent.py /opt/opencard-cloud-agent/agent.py
sudo systemctl restart opencard-cloud-agent
sudo systemctl status opencard-cloud-agent --no-pager
curl -fsS http://127.0.0.1:18787/health
```

- 상태 파일(`/opt/opencard-cloud-agent/bandwidth-state.json`)은 첫 `POST .../bandwidth` 또는
  생성 시 자동으로 만들어지며, 수동 준비는 필요 없습니다.
- 재배포 후 제어 평면의 어드민 `vpnProxySync` 에서 `hostSyncStatus: applied` 를 확인하거나,
  승인 취소/재승인 시 `10Mbps` · `5Mbps` 가 번갈아 적용되는지 확인합니다.
- 롤백:

```sh
sudo systemctl stop opencard-cloud-agent
sudo cp -a /opt/opencard-cloud-agent/agent.py.bak.vpnproxy-<시각> /opt/opencard-cloud-agent/agent.py
sudo systemctl start opencard-cloud-agent
```
