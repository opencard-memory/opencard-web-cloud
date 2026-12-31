# OpenCard Web Cloud

[OpenCard Web Cloud](https://cloud.opencard.uk) is a free, tiny cloud for small projects: each person gets one Nano Alpine Linux container with SSH, a web console, an HTTPS endpoint, a dedicated public IPv6 address, and optional TCP/UDP port forwarding.

## Nano · Always Free

| Spec | Value |
| --- | --- |
| Compute | 0.1 vCPU (0.1 OCPU) |
| Memory | 256 MB RAM |
| Disk | 1 GB (5 GB free with the year-end promotion until Jan 3, 2027 23:59 KST — one per account, applied immediately) |
| Network | 10 Mbps, unlimited traffic |
| IPv6 | Dedicated public IPv6 address per instance (always on; ports 1–65535 open; outbound port 25 blocked; sensitive ports monitored) |
| OS | Alpine Linux |
| Region | South Korea home-server region (`kr-southeast`) |
| Limit | 1 instance per person |

## Features

- **Create in seconds** — choose an instance name and get `https://<name>.cloud.opencard.uk` and a dedicated SSH port automatically. On new instances the name becomes a regular Linux user account with `sudo` (`sudo -i` switches to root), root SSH login is disabled (`PermitRootLogin no`), the hostname is `opencard-web-cloud-nano`, and the prompt is green. Existing instances keep their root account.
- **Dashboard** — start, stop, reboot, and terminate; live CPU, memory, disk, network, process, and uptime metrics; password reset.
- **Web console** — run commands inside the container from the browser (`sh -c`, 20 s limit, 64 KB output limit).
- **Logs** — inspect recent container output (`docker logs`).
- **Domains** — fixed `https://<name>.cloud.opencard.uk` (wildcard HTTPS) plus custom domains via CNAME. **OpenCard Proxy (Cloudflare)** switch: OFF by default (direct IPv6 — all ports except 25, non-web protocols allowed, lowest latency); ON routes the domain through Cloudflare (reachable from IPv4-only networks, basic DDoS protection, hides the dedicated IPv6 address). With the current Cloudflare Universal SSL plan, HTTPS on 2-level subdomains behind the proxy needs Total TLS first, so OFF is recommended for now.
- **Ports / firewall** — the dedicated public IPv6 address allows all ports 1–65535 (outbound port 25 is blocked, sensitive ports are monitored); on the shared hostname you can open up to 5 additional ports (TCP, UDP, or both, 1024–65535) with 1:1 external-to-internal port mapping. Set a web service port (default 80) to put an app on 3000, 8080, etc. behind port 443.
- **ubuntu-to-alpine** — optional one-click install of a Ubuntu/Debian command shim: `apt`, `apt-get`, `dpkg`, `systemctl`, `service`, `ufw`, `useradd`, and more are translated to Alpine commands. Source: https://github.com/opencard-memory/ubuntu-to-alpine
- **Accounts** — OpenCard One account with email verification only; no card required. No names, phone numbers, addresses, or payment details are collected.

## How it works

1. The dashboard is a static site on Cloudflare Pages.
2. A control plane on a relay VM manages instances on the compute host.
3. Each instance runs as an Alpine Linux Docker container with CPU, memory, and PID limits and a 10 Mbps traffic cap.
4. Inbound web and SSH traffic is relayed through the relay VM, so the home server's IP is not exposed. Every instance additionally receives a dedicated public IPv6 address (/128): inbound IPv6 reaches the container, outbound IPv6 uses the instance's own address, and containers are isolated from the host, other containers and internal networks. Outbound port 25 is dropped.
5. A monitor samples CPU, bandwidth (RX/TX Mbps), outbound TCP connections and the container veth byte counters every 30 seconds. Sustained spikes get a warning and then automatic suspension to prevent abuse. Packet payloads are not stored. Bandwidth rules are name-agnostic, so a renamed proxy binary is still caught by its traffic pattern: sustained TX (≥ 2.5 Mbps for 4 samples; warning at ≥ 1.5 Mbps × 2), bidirectional relay with roughly symmetric RX+TX (both ≥ 1.5 Mbps for 3 samples; warning at ≥ 1.0 Mbps × 2), near-cap traffic with upload participation (≥ 8.5 Mbps × 3, TX ≥ 1.0 Mbps), and the last-60-minute cumulative veth bytes (≥ 1500 MB total with ≥ 300 MB TX; warning at ≥ 800 MB with ≥ 150 MB TX). Pure RX download bursts (`apk add`, `git clone`, `npm install` — RX spikes, TX stays tiny, then ends) never match a TX/relay rule and are not suspended for volume alone.
6. Without reading container files or data, the host agent also inspects process names from `docker top` on the host kernel (`xray`, `v2ray`, `sing-box`, `hysteria`, `hysteria2`, `clash`, `mihomo`, `frps`, `shadowsocks`, `ss-server`, `ssserver`, `trojan`, `trojan-go`, `tuic-server`, `snell-server`, `naiveproxy` — exact executable basenames only). Normal tools such as `cloudflared`, `nginx`, `caddy`, `sshd`, `docker-proxy`, `screen`, `node`, `python` are never matched; a match immediately suspends the instance with `abuse_proxy_process`. Bandwidth/relay suspensions are reported with `abuse_bandwidth` (flags `tx_sustained`, `relay_bidir`, `hourly_traffic`, `net_sustained`).
7. Suspended accounts can download their user-data paths (`/root`, `/home`, `/var/www`, `/app`, `/srv`, `/opt`, `/usr/src/app`, `/data`, `/workspace`) as a `.tar.gz` while the stopped container is retained during the 30-day appeal window. Archives are built with `docker cp` without starting the container, capped at 256 MB, rate-limited, and accessed through a signed token or signed-in session.
8. Same-IP multi-account detection enforces the one-account / one-instance rule.

## Limitations and fair use

- This is a **home-server region**: power cuts, ISP outages, or hardware failures can stop an instance without notice. There is **no SLA**. Back up important data outside the service.
- Prohibited: cryptocurrency mining, DDoS, port scanning, brute force, spam, illegal proxies/VPNs/torrents, excessive resource or traffic use, and any unlawful or infringing use.
- Automated suspension: sustained high CPU (≥ 92% of quota, 4 consecutive samples), sustained TX or bidirectional relay traffic (see item 5), bandwidth near the 10 Mbps cap with upload participation (≥ 8.5 Mbps, 3 consecutive samples), hourly cumulative relay traffic (≥ 1500 MB and ≥ 300 MB TX in the last 60 minutes), many outbound TCP connections (≥ 100, 3 consecutive samples; warning at ≥ 35), or running a dedicated proxy/VPN engine process can trigger auto-suspension. Appeals: flags@opencard.uk. Suspended containers are retained (stopped) for 30 days so you can download your files and appeal, then deleted if no appeal is submitted or the appeal is rejected.

## Links

- Service: https://cloud.opencard.uk
- OpenCard: https://www.opencard.uk
- Terms and privacy policy: https://cloud.opencard.uk
- Support: cloud@opencard.uk
- Status and incident history: https://status.opencard.uk
- Abuse reports: flags@opencard.uk
