# OpenCard Web Cloud

[OpenCard Web Cloud](https://cloud.opencard.uk) is a free, tiny cloud for small projects: each person gets one Nano Alpine Linux container with SSH, a web console, an HTTPS endpoint, and optional TCP/UDP port forwarding.

## Nano · Always Free

| Spec | Value |
| --- | --- |
| Compute | 0.1 vCPU (0.1 OCPU) |
| Memory | 256 MB RAM |
| Disk | 1 GB |
| Network | 10 Mbps, unlimited traffic |
| OS | Alpine Linux |
| Region | South Korea home-server region (`kr-southeast`) |
| Limit | 1 instance per person |

## Features

- **Create in seconds** — choose an instance name and get `https://<name>.cloud.opencard.uk` and a dedicated SSH port automatically.
- **Dashboard** — start, stop, reboot, and terminate; live CPU, memory, disk, network, process, and uptime metrics; root password reset.
- **Web console** — run commands inside the container from the browser (`sh -c`, 20 s limit, 64 KB output limit).
- **Logs** — inspect recent container output (`docker logs`).
- **Domains** — fixed `https://<name>.cloud.opencard.uk` (wildcard HTTPS) plus custom domains via CNAME.
- **Ports / firewall** — open up to 5 additional ports (TCP, UDP, or both, 1024–65535) with 1:1 external-to-internal port mapping. Set a web service port (default 80) to put an app on 3000, 8080, etc. behind port 443.
- **ubuntu-to-alpine** — optional one-click install of a Ubuntu/Debian command shim: `apt`, `apt-get`, `dpkg`, `systemctl`, `service`, `ufw`, `useradd`, and more are translated to Alpine commands. Source: https://github.com/opencard-memory/ubuntu-to-alpine
- **Accounts** — email + password with Firebase email verification. No names, phone numbers, addresses, or payment details are collected.

## How it works

1. The dashboard is a static site on Cloudflare Pages.
2. A control plane on an Oracle Cloud free-tier relay VM manages instances on the compute host.
3. Each instance runs as an Alpine Linux Docker container with CPU, memory, and PID limits and a 10 Mbps traffic cap.
4. Inbound web and SSH traffic is relayed through the Oracle relay VM, and outbound container traffic leaves through Cloudflare WARP — the home server's IP is not exposed.
5. A monitor samples CPU, bandwidth, and outbound TCP connections every 30 seconds. Sustained spikes get a warning and then automatic suspension to prevent abuse. Packet payloads are not stored.
6. Without reading container files or data, the host agent also inspects process names from `docker top` on the host kernel (`xray`, `v2ray`, `sing-box`, `hysteria`, `hysteria2`, `clash`, `mihomo`, `frps`, `shadowsocks`, `ss-server`, `ssserver`, `trojan`, `trojan-go`, `tuic-server`, `snell-server`, `naiveproxy` — exact executable basenames only). Normal tools such as `cloudflared`, `nginx`, `caddy`, `sshd`, `docker-proxy`, `screen`, `node`, `python` are never matched; a match immediately suspends the instance with `abuse_proxy_process`.
7. Suspended accounts can download their user-data paths (`/root`, `/home`, `/var/www`, `/app`, `/srv`, `/opt`, `/usr/src/app`, `/data`, `/workspace`) as a `.tar.gz` while the stopped container is retained during the 30-day appeal window. Archives are built with `docker cp` without starting the container, capped at 256 MB, rate-limited, and accessed through a signed token or signed-in session.
8. Same-IP multi-account detection enforces the one-account / one-instance rule.

## Limitations and fair use

- This is a **home-server region**: power cuts, ISP outages, or hardware failures can stop an instance without notice. There is **no SLA**. Back up important data outside the service.
- Prohibited: cryptocurrency mining, DDoS, port scanning, brute force, spam, illegal proxies/VPNs/torrents, excessive resource or traffic use, and any unlawful or infringing use.
- Automated suspension: sustained high CPU (≥ 92% of quota, 4 consecutive samples), bandwidth near the 10 Mbps cap (≥ 8.5 Mbps, 3 consecutive samples), many outbound TCP connections (≥ 100, 3 consecutive samples; warning at ≥ 35), or running a dedicated proxy/VPN engine process can trigger auto-suspension. Appeals: flags@opencard.uk. Suspended containers are retained (stopped) for 30 days so you can download your files and appeal, then deleted if no appeal is submitted or the appeal is rejected.

## Links

- Service: https://cloud.opencard.uk
- OpenCard: https://www.opencard.uk
- Terms and privacy policy: https://cloud.opencard.uk
- Support: cloud@opencard.uk
- Abuse reports: flags@opencard.uk
