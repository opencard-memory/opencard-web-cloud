# OpenCard Cloud — 프록시/VPN 실행 바이너리 SHA-256 해시 대조

## 개요
- `agent.py`는 매 모니터링 주기(기본 30초)마다 실행 중인 `oc-*` 컨테이너(SSD `docker` + HDD `docker-hdd` 둘 다)의
  `docker top` 프로세스 목록을 가져와 각 프로세스의 호스트 PID로 `/proc/<host_pid>/exe`의 **SHA-256 해시값만**
  계산하고, `proxy-hashes.json`의 알려진 금지 프록시/VPN 엔진 해시 목록과 대조합니다.
- 컨테이너 내부 파일의 내용은 열람·저장·전송하지 않으며, 실행 파일의 해시값만 메모리에서 비교합니다.
- `(st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns)` 키로 해시 결과를 메모리 캐시하므로 같은 바이너리는
  다시 해싱하지 않습니다. 150MB를 넘는 실행 파일은 안전 상한으로 건너뜁니다.
- 적발 시 `abuse_proxy_hash` 플래그로 기존 `abuse_proxy_process`와 동일한 자동 중지·알림·30일 보존·백업 다운로드
  흐름을 탑니다. 프로세스명 기반 적발(`abuse_proxy_process`)은 그대로 유지됩니다.

## 해시 DB
- 경로: `/opt/opencard-cloud-agent/proxy-hashes.json` (에이전트가 파일 변경 시 자동 재로드, 재기동 불필요)
- 구성: 공식 업스트림 GitHub Releases(Linux amd64/x86_64·musl), 공식 Snell 릴리스(dl.nssurge.com),
  공식 Dreamacro/clash Docker Hub 이미지(linux/amd64), 공식 Alpine Linux 저장소 패키지(community/testing, musl).
- 수집 대상(금지 목록): xray, v2ray, sing-box, hysteria(hysteria2 포함 v1/v2), clash, mihomo, frps,
  ssserver(shadowsocks-rust), ss-server(shadowsocks-libev), trojan, trojan-go, tuic-server, snell-server, naiveproxy.
- 각 항목에는 프로그램·버전·바이너리명·릴리스 URL·에셋 URL·에셋 SHA-256·검증 여부가 기록됩니다.
- GitHub API 에셋 digest 또는 공식 체크섬 파일(`*.sha256`, `*.sha256sum`, `hashes.txt`)과 대조 가능한 것은
  `archiveVerified: true`로 검증했습니다.

## 수동 갱신
```sh
# 전체(프로그램별 최근 2~3개 릴리스, 약 1GB 다운로드) — 권장: 필요할 때 수동 실행
sudo /usr/local/sbin/update-proxy-hashes.py

# 저부하: 프로그램별 최신 릴리스만 (약 400~500MB — mihomo 5종 변형 포함)
sudo /usr/local/sbin/update-proxy-hashes.py --latest

# 결과 미리보기(파일 미기록)
sudo /usr/local/sbin/update-proxy-hashes.py --latest --dry-run
```
- 실패하거나 수집 항목이 비정상적으로 적으면 기존 DB를 덮어쓰지 않습니다. 정상 갱신 시 직전 DB는
  `proxy-hashes.json.bak`으로 보관됩니다.
- GitHub API 익명 한도(시간당 60회)에 걸릴 수 있으므로 필요 시 `GITHUB_TOKEN=... sudo -E ...`로 실행하세요.
- 자동 주기 갱신은 기본 비활성화되어 있습니다. 원하면 예: `/etc/cron.d/opencard-proxy-hashes`에 주 1회
  `15 4 * * 0 root /usr/local/sbin/update-proxy-hashes.py --latest >> /var/log/opencard-proxy-hashes.log 2>&1` 추가.

## 롤백
```sh
sudo systemctl stop opencard-cloud-agent
sudo cp -a /opt/opencard-cloud-agent/agent.py.bak.proxyhash-<시각> /opt/opencard-cloud-agent/agent.py
sudo systemctl start opencard-cloud-agent
```
