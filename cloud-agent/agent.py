#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OpenCard Web Cloud Host Agent (compute host: opencard / opencard.duckdns.org)

- Listens on 127.0.0.1:18787 (exposed to dc01 only through Nginx HTTPS:
  https://opencard.duckdns.org/cloud-agent/ -> http://127.0.0.1:18787/)
- All /instances* endpoints require Authorization: Bearer <AGENT_TOKEN>
- Creates/manages Alpine containers on the dedicated Docker bridge
  "opencard-cloud-net" (br-cloud, 172.31.250.0/24). Outbound traffic of those
  containers is policy-routed through Cloudflare WARP (fwmark 0x1 -> table 51820);
  host traffic is never routed through WARP.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

LISTEN = os.environ.get("AGENT_LISTEN", "127.0.0.1")
PORT = int(os.environ.get("AGENT_PORT", "18787"))
TOKEN = os.environ.get("AGENT_TOKEN", "")
NETWORK = os.environ.get("AGENT_NETWORK", "opencard-cloud-net")
# HDD storage pool: a second Docker daemon (docker-hdd.service) whose data-root is the
# 1TB HDD (/mnt/e/docker, XFS pquota). General free (1GB) instances are created there;
# promo (5GB) / special gift (10GB) instances stay on the fast SSD pool (/var/lib/docker).
HDD_DOCKER_HOST = os.environ.get("AGENT_HDD_DOCKER_HOST", "unix:///var/run/docker-hdd.sock")
HDD_DOCKER_ROOT = os.environ.get("AGENT_HDD_DOCKER_ROOT", "/mnt/e/docker")
HDD_NETWORK = os.environ.get("AGENT_HDD_NETWORK", "opencard-cloud-hdd-net")
HDD_BRIDGE = os.environ.get("AGENT_HDD_BRIDGE", "br-cloud-hdd")
HDD_SUBNET = os.environ.get("AGENT_HDD_SUBNET", "172.31.251.0/24")
HDD_GATEWAY = os.environ.get("AGENT_HDD_GATEWAY", "172.31.251.1")
HDD_DISK_MAX_MB = int(os.environ.get("AGENT_HDD_DISK_MAX_MB", "1024"))
IMAGE = os.environ.get("AGENT_IMAGE", "opencard-alpine-ssh:latest")
NGINX_CONF_DIR = os.environ.get("AGENT_NGINX_CONF_DIR", "/etc/nginx/conf.d")
NGINX_CERT = os.environ.get("AGENT_NGINX_CERT", "/etc/nginx/cloud-certs/cloud-wildcard.crt")
NGINX_KEY = os.environ.get("AGENT_NGINX_KEY", "/etc/nginx/cloud-certs/cloud-wildcard.key")
DEFAULT_DOMAIN = os.environ.get("AGENT_DOMAIN", "cloud.opencard.uk")
SSH_PORT_MIN, SSH_PORT_MAX = 20001, 20100
# Loopback-only host port published by Docker for the container's port 80 (internal use).
# Kept clear of the user-facing port-forwarding ranges.
HTTP_PORT_MIN, HTTP_PORT_MAX = 22001, 22100
# User-managed port forwarding: 1:1 same-port reservation (external port == container port)
PORT_MIN, PORT_MAX = 1024, 65535
PORTS_STATE_FILE = os.environ.get("AGENT_PORTS_STATE_FILE", "/opt/opencard-cloud-agent/ports-state.json")
STORAGE_STATE_FILE = os.environ.get("AGENT_STORAGE_STATE_FILE", "/opt/opencard-cloud-agent/storage-state.json")
DEFAULT_WEB_PORT = 80
IPT_NAT_CHAIN = "OC-PORTS"
IPT_FWD_CHAIN = "OC-PORTS-FWD"
# Host ports that user instances may never reserve (ssh/web/db/host services + sysctl ranges).
# Live listeners on this host are additionally blocked at request time by sync_port_rules/add_instance_port.
RESERVED_PORTS = {
    22, 25, 53, 67, 68, 80, 111, 443, 523, 1042, 1082, 3306, 3350, 3389,
    5000, 8000, 8787, 8789, 9339, 9340, 9341, 9449, 11434, 12345, 18787, 20241, 33060, 51820,
}
RESERVED_RANGES = [(5000, 5100), (20001, 20100), (22001, 22100)]
ID_RE = re.compile(r"^[a-z0-9]{3,32}$")
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,18}[a-z0-9]$")
DOMAIN_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")

# ---------------- Traffic / abuse monitoring ----------------
# Bandwidth/relay monitoring is name-agnostic: it catches a renamed xray/sing-box binary
# purely from network rate + traffic-pattern (TX / bidirectional / veth byte counters).
# A pure RX download burst (apk add / git clone / npm install: RX spikes, TX stays tiny,
# then ends) never matches any bandwidth rule below.
MONITOR_INTERVAL = max(5, int(os.environ.get("AGENT_MONITOR_INTERVAL", "30")))
STATE_FILE = os.environ.get("AGENT_STATE_FILE", "/opt/opencard-cloud-agent/traffic-state.json")
TRAFFIC_CPU_WARN_PCT = float(os.environ.get("AGENT_TRAFFIC_CPU_WARN_PCT", "80"))
TRAFFIC_CPU_SUSPEND_PCT = float(os.environ.get("AGENT_TRAFFIC_CPU_SUSPEND_PCT", "92"))
TRAFFIC_CPU_WARN_STREAK = max(1, int(os.environ.get("AGENT_TRAFFIC_CPU_WARN_STREAK", "2")))
TRAFFIC_CPU_SUSPEND_STREAK = max(1, int(os.environ.get("AGENT_TRAFFIC_CPU_SUSPEND_STREAK", "4")))
TRAFFIC_NET_WARN_MBPS = float(os.environ.get("AGENT_TRAFFIC_NET_WARN_MBPS", "7.0"))
TRAFFIC_NET_SUSPEND_MBPS = float(os.environ.get("AGENT_TRAFFIC_NET_SUSPEND_MBPS", "8.5"))
TRAFFIC_NET_WARN_STREAK = max(1, int(os.environ.get("AGENT_TRAFFIC_NET_WARN_STREAK", "2")))
TRAFFIC_NET_SUSPEND_STREAK = max(1, int(os.environ.get("AGENT_TRAFFIC_NET_SUSPEND_STREAK", "3")))
# Near-cap net rule only counts when there is real upload/relay participation (TX >= this),
# so a pure RX download burst at full speed never trips net_high / net_sustained.
TRAFFIC_NET_TX_MIN_MBPS = float(os.environ.get("AGENT_TRAFFIC_NET_TX_MIN_MBPS", "1.0"))
# Sustained TX: proxy relays send to clients/targets continuously. 30s samples:
# warn >=1.5 Mbps x2 (60s), suspend >=2.5 Mbps x4 (120s).
TRAFFIC_TX_WARN_MBPS = float(os.environ.get("AGENT_TRAFFIC_TX_WARN_MBPS", "1.5"))
TRAFFIC_TX_SUSPEND_MBPS = float(os.environ.get("AGENT_TRAFFIC_TX_SUSPEND_MBPS", "2.5"))
TRAFFIC_TX_WARN_STREAK = max(1, int(os.environ.get("AGENT_TRAFFIC_TX_WARN_STREAK", "2")))
TRAFFIC_TX_SUSPEND_STREAK = max(1, int(os.environ.get("AGENT_TRAFFIC_TX_SUSPEND_STREAK", "4")))
# Bidirectional relay: RX and TX both high and roughly symmetric (classic proxy relay).
# warn both >=1.0 Mbps x2 (60s), suspend both >=1.5 Mbps x3 (90s).
TRAFFIC_RELAY_WARN_MBPS = float(os.environ.get("AGENT_TRAFFIC_RELAY_WARN_MBPS", "1.0"))
TRAFFIC_RELAY_SUSPEND_MBPS = float(os.environ.get("AGENT_TRAFFIC_RELAY_SUSPEND_MBPS", "1.5"))
TRAFFIC_RELAY_MIN_RATIO = float(os.environ.get("AGENT_TRAFFIC_RELAY_MIN_RATIO", "0.35"))
TRAFFIC_RELAY_WARN_STREAK = max(1, int(os.environ.get("AGENT_TRAFFIC_RELAY_WARN_STREAK", "2")))
TRAFFIC_RELAY_SUSPEND_STREAK = max(1, int(os.environ.get("AGENT_TRAFFIC_RELAY_SUSPEND_STREAK", "3")))
# Sliding-window cumulative traffic (last 60 min) from the container veth byte counters that
# Docker stats reports as NetIO. Catches a slow steady relay (e.g. 3-5 Mbps kept low/uneven)
# that slips under the short streaks. Requires a meaningful TX share, so a pure RX download
# (TX tiny) is never suspended for volume alone.
TRAFFIC_WINDOW_SEC = max(300, int(os.environ.get("AGENT_TRAFFIC_WINDOW_SEC", "3600")))
TRAFFIC_WINDOW_BUCKET_SEC = max(30, int(os.environ.get("AGENT_TRAFFIC_WINDOW_BUCKET_SEC", "300")))
TRAFFIC_HOURLY_WARN_MB = float(os.environ.get("AGENT_TRAFFIC_HOURLY_WARN_MB", "800"))
TRAFFIC_HOURLY_SUSPEND_MB = float(os.environ.get("AGENT_TRAFFIC_HOURLY_SUSPEND_MB", "1500"))
TRAFFIC_HOURLY_TX_WARN_MB = float(os.environ.get("AGENT_TRAFFIC_HOURLY_TX_WARN_MB", "150"))
TRAFFIC_HOURLY_TX_SUSPEND_MB = float(os.environ.get("AGENT_TRAFFIC_HOURLY_TX_SUSPEND_MB", "300"))
TRAFFIC_CONN_WARN = max(1, int(os.environ.get("AGENT_TRAFFIC_CONN_WARN", "35")))
TRAFFIC_CONN_SUSPEND = max(1, int(os.environ.get("AGENT_TRAFFIC_CONN_SUSPEND", "100")))
TRAFFIC_CONN_WARN_STREAK = max(1, int(os.environ.get("AGENT_TRAFFIC_CONN_WARN_STREAK", "2")))
TRAFFIC_CONN_SUSPEND_STREAK = max(1, int(os.environ.get("AGENT_TRAFFIC_CONN_SUSPEND_STREAK", "3")))
TRAFFIC_STREAK_KEYS = ("cpu", "net", "conn", "tx", "relay")
# Flags that mean bandwidth/relay abuse (mapped to abuse_bandwidth by control-plane enforcement).
BANDWIDTH_FLAGS = ("tx_sustained", "relay_bidir", "hourly_traffic", "net_sustained")
# Approved standalone "nano VPN/Proxy" instance: planSlug 'nano-vpn-proxy', 5 Mbps cap and
# proxy/bandwidth auto-suspend exemption (control-plane contract: POST /instances/:id/bandwidth).
VPN_PROXY_PLAN_SLUG = "nano-vpn-proxy"
VPN_PROXY_BANDWIDTH_MBPS = 5
DEFAULT_BANDWIDTH_MBPS = 10
BANDWIDTH_MIN_MBPS, BANDWIDTH_MAX_MBPS = 1, 100
BANDWIDTH_STATE_FILE = os.environ.get("AGENT_BANDWIDTH_STATE_FILE", "/opt/opencard-cloud-agent/bandwidth-state.json")
# Suspend flags that are audit-only (container keeps running) on an exempt VPN/Proxy instance.
VPN_PROXY_EXEMPT_SUSPEND_FLAGS = frozenset(
    ("abuse_proxy", "abuse_proxy_process", "abuse_proxy_hash", "abuse_bandwidth") + tuple(BANDWIDTH_FLAGS)
)
_BANDWIDTH_LOCK = threading.RLock()
_BANDWIDTH_STATE = {}
_BANDWIDTH_STATE_LOADED = False
SUSPEND_MSG = "트래픽·이용 정책 위반(악용 의심)으로 자동 중지된 인스턴스예요. 이의가 있으면 flags@opencard.uk 로 문의해 주세요."
# Proxy/VPN/tunnel engine process basenames detected from `docker top` on the host.
# Intentionally EXACT names only: normal web/app/tunnel tools such as cloudflared, nginx,
# caddy, sshd, docker-proxy, screen, node, python, httpd are never matched.
PROXY_PROCESS_NAMES = frozenset([
    "xray", "v2ray", "sing-box", "hysteria", "hysteria2", "clash", "mihomo",
    "frps", "shadowsocks", "ss-server", "ssserver", "trojan", "trojan-go",
    "tuic-server", "snell-server", "naiveproxy",
])

# Known-prohibited executable SHA-256 database (built from official upstream releases;
# see update-proxy-hashes.py). Only the SHA-256 of /proc/<pid>/exe is computed and
# compared — container file contents are never read, stored or transmitted.
PROXY_HASH_DB_FILE = os.environ.get("AGENT_PROXY_HASH_DB", "/opt/opencard-cloud-agent/proxy-hashes.json")
PROXY_HASH_MAX_BYTES = max(1024 * 1024, int(os.environ.get("AGENT_PROXY_HASH_MAX_BYTES", str(150 * 1024 * 1024))))
_PROXY_HASH_LOCK = threading.Lock()
_PROXY_HASH_DB = {"entries": {}, "meta": {}}
_PROXY_HASH_DB_SIG = None
_EXE_HASH_LOCK = threading.Lock()
_EXE_HASH_CACHE = {}
_EXE_HASH_CACHE_MAX = 2048
_PROXY_HASH_WARNED = set()

# ---------------- Suspended-instance user file download ----------------
# Built without starting/restarting the container: `docker cp` copies only user-data paths
# from the stopped container into a staging dir, then GNU tar writes a .tar.gz with size/rate caps.
ARCHIVE_DIR = os.environ.get("AGENT_ARCHIVE_DIR", "/opt/opencard-cloud-agent/archives")
ARCHIVE_MAX_MB = max(1, int(os.environ.get("AGENT_ARCHIVE_MAX_MB", "256")))
ARCHIVE_TTL_SEC = max(60, int(os.environ.get("AGENT_ARCHIVE_TTL_SEC", "900")))
ARCHIVE_RATE_MAX = max(1, int(os.environ.get("AGENT_ARCHIVE_RATE_MAX", "3")))
ARCHIVE_RATE_WINDOW = max(60, int(os.environ.get("AGENT_ARCHIVE_RATE_WINDOW", "3600")))
ARCHIVE_USER_PATHS = ("root", "home", "var/www", "app", "srv", "opt", "usr/src/app", "data", "workspace")

# ---------------- ubuntu-to-alpine (Ubuntu/Debian command shim for Alpine) ----------------
# Installs github.com/opencard-memory/ubuntu-to-alpine inside an instance so apt, systemctl,
# ufw, useradd ... can be typed as on Ubuntu/Debian. The script is served from the host's
# bundled copy first and GitHub raw as a fallback.
UBUNTU_TOOLS_BIN = "/usr/local/bin/ubuntu-to-alpine"
UBUNTU_TOOLS_DIR = os.environ.get("AGENT_UBUNTU_TOOLS_DIR", "/opt/opencard-cloud-agent/ubuntu-to-alpine")
UBUNTU_TOOLS_URL = os.environ.get("AGENT_UBUNTU_TOOLS_URL", "https://raw.githubusercontent.com/opencard-memory/ubuntu-to-alpine/main/ubuntu-to-alpine")
UBUNTU_TOOLS_STATE_FILE = os.environ.get("AGENT_UBUNTU_TOOLS_STATE_FILE", "/opt/opencard-cloud-agent/ubuntu-tools-state.json")
_UT_LOCK = threading.Lock()
_UT_STATE = {}
# Per-instance writable-layer quota (XFS pquota), e.g. {iid: 1024 or 5120}
_STORAGE_LOCK = threading.Lock()
_STORAGE = {}

# ---------------- Dedicated public IPv6 per instance (Oracle dc01 relay) ----------------
# Every instance gets its own globally routable IPv6 address from the Oracle dc01 relay
# prefix. The dc01 side forwards the prefix to this host over the wg tunnel "oc6" (Tailscale
# transport); this agent assigns the /128 inside the container netns, adds the host route
# to the container's veth and the permanent neighbor entries (no NDP dependency on bridges).
IPV6_NET = ipaddress.ip_network(os.environ.get("AGENT_IPV6_PREFIX", "2603:c023:18:8bff:cafe::/112"))
IPV6_PREFIX_STR = str(IPV6_NET)
IPV6_STATE_FILE = os.environ.get("AGENT_IPV6_STATE_FILE", "/opt/opencard-cloud-agent/ipv6-state.json")
# Ports whose being listened on (or mass outbound use) marks the instance for close monitoring.
IPV6_SENSITIVE_PORTS = tuple(int(x) for x in os.environ.get("AGENT_IPV6_SENSITIVE_PORTS", "25,465,587,53,123,161,1900,5353,389,3389").split(",") if x.strip().isdigit())
IPV6_SENSITIVE_OUT_PORTS = tuple(int(x) for x in os.environ.get("AGENT_IPV6_SENSITIVE_OUT_PORTS", "25,465,587,53").split(",") if x.strip().isdigit())
IPV6_SENSITIVE_OUT_WARN = max(1, int(os.environ.get("AGENT_IPV6_SENSITIVE_OUT_WARN", "10")))
_IPV6_LOCK = threading.RLock()
_IPV6 = {}          # iid -> "2603:...:cafe::xxxx"


def valid_ipv6_address(a):
    """Any global unicast IPv6 (Oracle dc01 /112 pool or HE tunnel /48 routed prefix)."""
    try:
        ip = ipaddress.IPv6Address(str(a or "").strip().lower())
    except Exception:
        return False
    if ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        return False
    if ip in ipaddress.ip_network("fc00::/7") or ip in ipaddress.ip_network("fe80::/10"):
        return False
    return ip.is_global


def load_ipv6_state():
    try:
        with open(IPV6_STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return
    except Exception as e:  # noqa
        sys.stderr.write("ipv6 state load failed: %s\n" % e)
        return
    if not isinstance(data, dict):
        return
    with _IPV6_LOCK:
        for iid, addr in data.items():
            if isinstance(iid, str) and ID_RE.match(iid) and valid_ipv6_address(addr):
                _IPV6[iid] = str(addr).strip().lower()


def save_ipv6_state():
    with _IPV6_LOCK:
        data = dict(_IPV6)
    try:
        d = os.path.dirname(IPV6_STATE_FILE)
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        tmp = IPV6_STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2, sort_keys=True)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, IPV6_STATE_FILE)
    except Exception as e:  # noqa
        sys.stderr.write("ipv6 state save failed: %s\n" % e)


def _ipv6_runtime(iid):
    """Resolve container netns pid, container MAC, host veth, bridge LL address/MAC."""
    cname = container_name(iid)
    dp = daemon_for(cname)
    rc, pid, _ = sh(dp + ["inspect", "-f", "{{.State.Pid}}", cname], timeout=10)
    pid = (pid or "").strip()
    if rc != 0 or not pid.isdigit() or pid == "0":
        return None
    rc, out, _ = sh(["nsenter", "-t", pid, "-n", "ip", "-o", "link", "show", "eth0"], timeout=10)
    m = re.search(r"eth0@if(\d+)", out)
    mm = re.search(r"link/ether ([0-9a-fA-F:]{17})", out)
    if rc != 0 or not m or not mm:
        return None
    iflink, cmac = m.group(1), mm.group(1).lower()
    veth = host_veth_for(cname)
    if not veth:
        rc2, out2, _ = sh(["ip", "-o", "link"], timeout=10)
        for line in out2.splitlines():
            m2 = re.match(r"^(\d+):\s+([^:@\s]+)", line)
            if m2 and m2.group(1) == iflink:
                veth = m2.group(2)
                break
    if not veth:
        return None
    ip = container_ip(iid) or ""
    br = HDD_BRIDGE if ip.startswith("172.31.251.") else "br-cloud"
    rc, out, _ = sh(["ip", "-6", "addr", "show", "dev", br, "scope", "link"], timeout=10)
    mb = re.search(r"inet6 ([0-9a-f:]+)/", out)
    if not mb:
        return None
    rc, macout, _ = sh(["cat", "/sys/class/net/%s/address" % br], timeout=10)
    return {"pid": pid, "cmac": cmac, "veth": veth, "bridge": br, "brll": mb.group(1), "brmac": (macout or "").strip().lower()}


def _ipv6_remove_host_route(addr, veth=None):
    if veth:
        sh(["ip", "-6", "neigh", "del", addr, "dev", veth], timeout=10)
        sh(["ip", "-6", "route", "del", addr + "/128", "dev", veth], timeout=10)


def apply_instance_ipv6(iid, address=None):
    """Assign the instance IPv6 /128 inside the container netns and host route/neigh."""
    with _IPV6_LOCK:
        addr = (address or _IPV6.get(iid) or "").strip().lower()
    if not valid_ipv6_address(addr):
        return {"ok": False, "error": "invalid_address"}
    rt = _ipv6_runtime(iid)
    if not rt:
        return {"ok": True, "applied": False, "running": False, "address": addr}
    errs = []
    p = rt["pid"]
    cmds = [
        ["nsenter", "-t", p, "-n", "sysctl", "-qw", "net.ipv6.conf.eth0.disable_ipv6=0"],
        ["nsenter", "-t", p, "-n", "ip", "-6", "addr", "replace", addr + "/128", "dev", "eth0", "nodad"],
        ["nsenter", "-t", p, "-n", "ip", "-6", "route", "replace", "default", "via", rt["brll"], "dev", "eth0"],
        ["nsenter", "-t", p, "-n", "ip", "-6", "neigh", "replace", rt["brll"], "dev", "eth0", "lladdr", rt["brmac"], "nud", "permanent"],
        ["ip", "-6", "neigh", "replace", addr, "dev", rt["veth"], "lladdr", rt["cmac"], "nud", "permanent"],
        ["ip", "-6", "route", "replace", addr + "/128", "dev", rt["veth"]],
    ]
    for c in cmds:
        rc, o, e = sh(c, timeout=15)
        if rc != 0:
            errs.append("%s: %s" % (" ".join(c[-5:]), (e or o)[-140:]))
    return {"ok": not errs, "applied": not errs, "running": True, "address": addr, "veth": rt["veth"], "errors": errs}


def remove_instance_ipv6(iid, address=None, drop_state=True):
    with _IPV6_LOCK:
        addr = (address or _IPV6.get(iid) or "").strip().lower()
        if drop_state:
            _IPV6.pop(iid, None)
            save_ipv6_state()
    if not valid_ipv6_address(addr):
        return {"ok": True, "address": addr}
    # Delete host route/neigh on whichever veth currently carries it.
    rc, out, _ = sh(["ip", "-6", "route", "show", "exact", addr + "/128"], timeout=10)
    m = re.search(r"dev\s+(\S+)", out or "")
    if rc == 0 and m:
        _ipv6_remove_host_route(addr, m.group(1))
    return {"ok": True, "address": addr}


def set_instance_ipv6(iid, address):
    addr = str(address or "").strip().lower()
    if not valid_ipv6_address(addr):
        raise ValueError("invalid ipv6 address")
    cname = container_name(iid)
    if not container_exists(cname):
        return None
    with _IPV6_LOCK:
        old = _IPV6.get(iid)
        _IPV6[iid] = addr
        save_ipv6_state()
    if old and old != addr:
        remove_instance_ipv6(iid, address=old, drop_state=False)
    res = apply_instance_ipv6(iid, addr)
    return {"ok": bool(res.get("ok")), "instanceId": iid, "ipv6Address": addr,
            "applied": bool(res.get("applied")), "running": bool(res.get("running")), "errors": res.get("errors") or []}


def sync_ipv6_assignments(assignments):
    """Replace the address map with authoritative dc01 assignments and apply to running containers."""
    clean = {}
    for iid, addr in (assignments or {}).items():
        if isinstance(iid, str) and ID_RE.match(iid) and valid_ipv6_address(addr):
            clean[iid] = str(addr).strip().lower()
    with _IPV6_LOCK:
        removed = [a for k, a in _IPV6.items() if k not in clean]
        _IPV6.clear()
        _IPV6.update(clean)
        save_ipv6_state()
    for a in removed:
        remove_instance_ipv6(None, address=a, drop_state=False)
    results = {}
    for iid in clean:
        if container_exists(container_name(iid)) and container_is_running(iid):
            r = apply_instance_ipv6(iid, clean[iid])
            results[iid] = {"applied": bool(r.get("applied")), "errors": r.get("errors") or []}
    return {"ok": True, "count": len(clean), "applied": results}


def reconcile_ipv6_all():
    """Re-apply IPv6 to running containers whose host /128 route disappeared (restart/reboot)."""
    ok_r, routes, _ = sh(["ip", "-6", "route", "show"], timeout=10)
    routes = routes or ""
    with _IPV6_LOCK:
        items = list(_IPV6.items())
    for iid, addr in items:
        try:
            if (addr + " dev ") in routes or (addr + "/128 dev ") in routes:
                continue
            if not container_is_running(iid):
                continue
            r = apply_instance_ipv6(iid, addr)
            sys.stderr.write("[ipv6] reconcile %s %s -> %s %s\n" % (iid, addr, r.get("applied"), r.get("errors")))
        except Exception as ex:  # noqa
            sys.stderr.write("[ipv6] reconcile error %s: %s\n" % (iid, ex))


def container_outbound_sensitive(cname, pid=None):
    """Count container outbound TCP sockets whose peer port is in IPV6_SENSITIVE_OUT_PORTS."""
    if pid is None:
        rc, pid, _ = sh(daemon_for(cname) + ["inspect", "-f", "{{.State.Pid}}", cname], timeout=10)
        if rc != 0 or not str(pid).isdigit() or pid == "0":
            return 0
    rc, out, _ = sh(["nsenter", "-t", str(pid), "-n", "ss", "-Htn"], timeout=10)
    if rc != 0:
        return 0
    states = ("ESTAB", "SYN-SENT", "SYN-RECV", "FIN-WAIT-1", "FIN-WAIT-2", "CLOSE-WAIT", "LAST-ACK", "TIME-WAIT", "CLOSING")
    n = 0
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] not in states:
            continue
        laddr, lport = _split_hostport(parts[3])
        paddr, pport = _split_hostport(parts[4])
        if lport in ("22", "80"):
            continue
        if paddr in ("127.0.0.1", "::1", "::ffff:127.0.0.1") or laddr.startswith("127."):
            continue
        try:
            if int(pport) in IPV6_SENSITIVE_OUT_PORTS:
                n += 1
        except (TypeError, ValueError):
            continue
    return n


class InstanceSuspendedError(RuntimeError):
    pass


class ConflictError(Exception):
    pass


class ArchiveRateLimitError(RuntimeError):
    pass


class ArchiveTooLargeError(RuntimeError):
    pass


class PortInUseError(ConflictError):
    """Raised when a requested host port is already occupied by another process/container."""
    def __init__(self, port, message=None):
        super().__init__(message or ("host port %d is already in use" % port))
        self.port = int(port)


_TRAFFIC_LOCK = threading.RLock()
_TRAFFIC = {}
_MONITOR_INFO = {"lastRun": None, "intervalSec": MONITOR_INTERVAL}


def iso_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _default_streaks():
    return {k: 0 for k in TRAFFIC_STREAK_KEYS}


def _normalize_traffic(e):
    """Fill fields added by newer agent versions on entries loaded from an older state file."""
    st = e.get("streaks")
    if not isinstance(st, dict):
        st = {}
    for k in TRAFFIC_STREAK_KEYS:
        if not isinstance(st.get(k), int):
            st[k] = 0
    e["streaks"] = st
    if not isinstance(e.get("window"), list):
        e["window"] = []
    for k in ("hourRxBytes", "hourTxBytes"):
        if not isinstance(e.get(k), int):
            e[k] = 0
    if not isinstance(e.get("proxyProcesses"), list):
        e["proxyProcesses"] = []
    if not isinstance(e.get("proxyHashMatches"), list):
        e["proxyHashMatches"] = []
    if not isinstance(e.get("listeningPorts"), list):
        e["listeningPorts"] = []
    if "listeningPortsAt" not in e:
        e["listeningPortsAt"] = None
    if not isinstance(e.get("sensitivePorts"), list):
        e["sensitivePorts"] = []
    if not isinstance(e.get("vpnProxyExempt"), bool):
        e["vpnProxyExempt"] = False
    return e


def _default_traffic():
    return {
        "status": "normal", "reason": "", "flags": [], "suspendedAt": None, "warningAt": None,
        "updatedAt": iso_now(), "rxBytes": None, "txBytes": None, "rxMbps": 0.0, "txMbps": 0.0,
        "connections": 0, "cpuPct": None, "cpuQuotaPct": None, "memBytes": None, "samples": 0,
        "proxyProcesses": [], "proxyHashMatches": [], "hourRxBytes": 0, "hourTxBytes": 0, "window": [],
        "listeningPorts": [], "listeningPortsAt": None, "sensitivePorts": [], "vpnProxyExempt": False,
        "streaks": _default_streaks(), "_ts": None,
    }


def traffic_ensure(iid):
    with _TRAFFIC_LOCK:
        e = _TRAFFIC.get(iid)
        if not e:
            e = _default_traffic()
            _TRAFFIC[iid] = e
        _normalize_traffic(e)
        return e


def traffic_public(iid):
    with _TRAFFIC_LOCK:
        e = _TRAFFIC.get(iid)
        if not e:
            return None
        return {k: e.get(k) for k in (
            "status", "reason", "flags", "suspendedAt", "warningAt", "updatedAt",
            "rxBytes", "txBytes", "rxMbps", "txMbps", "connections", "cpuPct",
            "cpuQuotaPct", "memBytes", "samples", "proxyProcesses", "proxyHashMatches",
            "hourRxBytes", "hourTxBytes", "sensitivePorts", "vpnProxyExempt")}


def traffic_status(iid):
    with _TRAFFIC_LOCK:
        e = _TRAFFIC.get(iid)
        return (e or {}).get("status") or "normal"


def is_traffic_suspended(iid):
    """True only for a hard suspension; an exempt VPN/Proxy audit hit keeps the container running."""
    with _TRAFFIC_LOCK:
        e = _TRAFFIC.get(iid) or {}
        return e.get("status") == "suspended" and e.get("vpnProxyExempt") is not True


def load_traffic_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            with _TRAFFIC_LOCK:
                for iid, e in data.items():
                    if isinstance(e, dict) and ID_RE.match(str(iid)):
                        d = _default_traffic()
                        d.update(e)
                        _normalize_traffic(d)
                        d["_ts"] = None  # reset rate baseline after agent restart
                        _TRAFFIC[str(iid)] = d
    except FileNotFoundError:
        pass
    except Exception as e:  # noqa
        sys.stderr.write("traffic state load failed: %s\n" % e)


def save_traffic_state():
    with _TRAFFIC_LOCK:
        data = {}
        for iid, e in _TRAFFIC.items():
            data[iid] = {k: v for k, v in e.items() if not k.startswith("_")}
    try:
        d = os.path.dirname(STATE_FILE)
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, STATE_FILE)
    except Exception as e:  # noqa
        sys.stderr.write("traffic state save failed: %s\n" % e)


def _split_hostport(v):
    if v.startswith("["):
        i = v.rfind("]:")
        return (v[1:i], v[i + 2:]) if i >= 0 else (v, "")
    i = v.rfind(":")
    return (v[:i], v[i + 1:]) if i > 0 else (v, "")


def container_processes(cname):
    """List (host_pid, args) for processes in the container's PID namespace via `docker top`."""
    rc, out, _ = sh(daemon_for(cname) + ["top", cname, "-eo", "pid,args"], timeout=15)
    if rc != 0 or not (out or "").strip():
        return []
    procs = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        args = parts[1].strip()
        if args:
            procs.append((parts[0], args))
    return procs


def detect_proxy_processes(cname, procs=None):
    """Detect prohibited proxy/VPN engine processes using host-side `docker top` only.

    Never reads the container filesystem or file contents. Only the executable basename
    (argv[0]) of each process in the container's PID namespace is compared against the
    exact allow-list of dedicated proxy/tunnel engines.
    """
    if procs is None:
        procs = container_processes(cname)
    hits = set()
    for _pid, args in procs:
        try:
            argv0 = shlex.split(args, posix=True)[0]
        except Exception:
            argv0 = args.split()[0]
        base = os.path.basename(argv0).strip().lower()
        if base in PROXY_PROCESS_NAMES:
            hits.add(base)
    return sorted(hits)


# ---------------- Container listening port inventory ----------------
# Host-side only: read the container network namespace socket tables through
# /proc/<host_pid>/net/{tcp,tcp6,udp,udp6} and resolve each listening socket's inode to
# the owning process name via /proc/<pid>/fd symlinks + /proc/<pid>/comm.
# Container filesystem contents and command arguments are never read or stored.
PORT_SERVICE_NAMES = {
    22: "SSH", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    111: "RPC", 123: "NTP", 143: "IMAP", 194: "IRC", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 587: "SMTP", 636: "LDAPS", 873: "rsync", 993: "IMAPS",
    995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL", 1521: "Oracle",
    1883: "MQTT", 2049: "NFS", 2375: "Docker API", 2376: "Docker TLS", 3000: "Web/Node",
    3128: "HTTP Proxy", 3306: "MySQL", 3389: "RDP", 4000: "Web", 4369: "Erlang",
    5000: "HTTP-alt", 5432: "PostgreSQL", 5601: "Kibana", 5672: "AMQP", 5900: "VNC",
    6379: "Redis", 6443: "Kubernetes", 8000: "HTTP-alt", 8080: "HTTP-alt",
    8081: "HTTP-alt", 8443: "HTTPS-alt", 8888: "HTTP-alt", 9000: "Metrics/App",
    9090: "Metrics/App", 9200: "Elasticsearch", 11211: "Memcached", 15672: "RabbitMQ UI",
    19132: "Minecraft Bedrock", 25565: "Minecraft", 27017: "MongoDB",
}
PROCESS_SERVICE_NAMES = {
    "sshd": "SSH", "dropbear": "SSH", "nginx": "HTTP", "httpd": "HTTP", "apache2": "HTTP",
    "lighttpd": "HTTP", "caddy": "HTTP", "mysqld": "MySQL", "mariadbd": "MySQL",
    "redis-server": "Redis", "postgres": "PostgreSQL", "mongod": "MongoDB",
    "node": "Node.js", "python3": "Python", "python": "Python", "dnsmasq": "DNS",
    "chronyd": "NTP", "ntpd": "NTP",
}
LISTENING_PORTS_MAX = 30
# Docker's embedded DNS resolver binds random loopback ports on 127.0.0.11 inside every
# container network namespace; it is infrastructure noise, not an instance service.
LISTENING_PORTS_IGNORE_BINDS = ("127.0.0.11",)


def _format_proc_addr(hexaddr, v6=False):
    """Convert /proc/net/{tcp,udp}[6] local_address hex into a printable IP string."""
    try:
        if not v6:
            if len(hexaddr) != 8:
                return ""
            return socket.inet_ntop(socket.AF_INET, bytes.fromhex(hexaddr)[::-1])
        if len(hexaddr) != 32:
            return ""
        raw = b"".join(bytes.fromhex(hexaddr[i:i + 8])[::-1] for i in range(0, 32, 8))
        return socket.inet_ntop(socket.AF_INET6, raw)
    except Exception:
        return ""


def _service_name_for_port(port, proto, process):
    name = PORT_SERVICE_NAMES.get(port)
    if name:
        return name
    if process:
        pn = PROCESS_SERVICE_NAMES.get(process.lower())
        if pn:
            return pn
        return process[:32]
    return "UDP" if proto == "udp" else "TCP"


def _merge_listening_port(found, entry):
    """Keep one row per (proto, port): prefer a wildcard bind and a known process name."""
    key = (entry["proto"], entry["port"])
    prev = found.get(key)
    if not prev:
        found[key] = entry
        return
    wild = ("0.0.0.0", "::")
    chosen = prev
    if prev["bind"] not in wild and entry["bind"] in wild:
        chosen = entry
    if not chosen.get("process") and entry.get("process"):
        chosen = dict(chosen, process=entry["process"],
                      service=_service_name_for_port(chosen["port"], chosen["proto"], entry["process"]))
    found[key] = chosen


def _container_socket_owners(pids):
    """Map socket inode -> host pid for sockets held open by the container's processes."""
    owners = {}
    for pid in pids:
        fddir = "/proc/%s/fd" % pid
        try:
            fds = os.listdir(fddir)
        except OSError:
            continue
        for fd in fds:
            try:
                link = os.readlink(os.path.join(fddir, fd))
            except OSError:
                continue
            if link.startswith("socket:[") and link.endswith("]"):
                inode = link[8:-1]
                if inode and inode not in owners:
                    owners[inode] = pid
    return owners


def _pid_process_name(pid, cache=None):
    if cache is not None and pid in cache:
        return cache[pid]
    name = ""
    try:
        with open("/proc/%s/comm" % pid, "r", encoding="utf-8", errors="replace") as f:
            name = f.read().strip()
    except OSError:
        pass
    if not name:
        try:
            name = os.path.basename(os.readlink("/proc/%s/exe" % pid))
            if name.endswith(" (deleted)"):
                name = name[:-10]
        except OSError:
            name = ""
    name = name.strip()[:32]
    if cache is not None:
        cache[pid] = name
    return name


def collect_listening_ports(cname, procs=None, pid=None):
    """List TCP LISTEN / bound-UDP sockets inside a container's network namespace.

    Only kernel socket tables (/proc/<host_pid>/net/{tcp,tcp6,udp,udp6}) and kernel
    process metadata (/proc/<pid>/fd symlink targets, /proc/<pid>/comm) are read.
    """
    if procs is None:
        procs = container_processes(cname)
    pids = [str(p) for p, _args in (procs or [])]
    if not pids:
        if pid is None:
            rc, pid, _ = sh(daemon_for(cname) + ["inspect", "-f", "{{.State.Pid}}", cname], timeout=10)
            if rc != 0 or not (pid or "").isdigit() or pid == "0":
                return []
        pids = [str(pid)]
    nspid = pids[0]
    owners = _container_socket_owners(pids)
    name_cache = {}
    found = {}
    for fn, proto, v6 in (("tcp", "tcp", False), ("tcp6", "tcp", True),
                          ("udp", "udp", False), ("udp6", "udp", True)):
        try:
            with open("/proc/%s/net/%s" % (nspid, fn), "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10:
                continue
            laddr_h, sep1, lport_h = parts[1].partition(":")
            raddr_h, sep2, rport_h = parts[2].partition(":")
            if not sep1 or not sep2:
                continue
            state = parts[3].upper()
            inode = parts[9]
            if proto == "tcp":
                if state != "0A":  # 0A = TCP_LISTEN
                    continue
            else:
                # Bound UDP listener = unconnected socket (remote address/port all zero)
                if rport_h.strip("0") or raddr_h.strip("0"):
                    continue
            try:
                port = int(lport_h, 16)
            except ValueError:
                continue
            if not (0 < port <= 65535):
                continue
            bind = _format_proc_addr(laddr_h, v6)
            if not bind or bind in LISTENING_PORTS_IGNORE_BINDS:
                continue
            owner = owners.get(inode)
            pname = _pid_process_name(owner, name_cache) if owner else ""
            entry = {"port": port, "proto": proto, "bind": bind,
                     "service": _service_name_for_port(port, proto, pname), "process": pname}
            _merge_listening_port(found, entry)
    items = list(found.values())
    items.sort(key=lambda x: (0 if x["proto"] == "tcp" else 1, 0 if x["port"] <= 1024 else 1, x["port"], x["bind"]))
    return items[:LISTENING_PORTS_MAX]


def _file_sig(path):
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        return None


def load_proxy_hash_db(force=False):
    """Load (or reload when the file changed) the known prohibited executable hash DB.

    A missing or corrupt file never crashes the monitor; the previous in-memory DB is kept.
    """
    global _PROXY_HASH_DB, _PROXY_HASH_DB_SIG
    path = PROXY_HASH_DB_FILE
    sig = _file_sig(path)
    if sig is None:
        if force or _PROXY_HASH_DB_SIG is not None:
            with _PROXY_HASH_LOCK:
                _PROXY_HASH_DB = {"entries": {}, "meta": {}}
                _PROXY_HASH_DB_SIG = None
            if force:
                sys.stderr.write("[proxy-hash] hash DB not found: %s\n" % path)
        return _PROXY_HASH_DB
    if not force and sig == _PROXY_HASH_DB_SIG:
        return _PROXY_HASH_DB
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        raw_entries = data.get("entries") if isinstance(data, dict) else None
        clean = {}
        if isinstance(raw_entries, dict):
            for h, meta in raw_entries.items():
                hh = str(h).strip().lower()
                if re.fullmatch(r"[0-9a-f]{64}", hh) and isinstance(meta, dict):
                    clean[hh] = {
                        "program": str(meta.get("program") or "proxy")[:40],
                        "version": str(meta.get("version") or "")[:48],
                        "binary": str(meta.get("binary") or "")[:48],
                    }
        with _PROXY_HASH_LOCK:
            _PROXY_HASH_DB = {"entries": clean, "meta": {
                "updatedAt": data.get("updatedAt") if isinstance(data, dict) else None,
                "count": len(clean), "loadedAt": iso_now(),
            }}
            _PROXY_HASH_DB_SIG = sig
        sys.stderr.write("[proxy-hash] loaded %d known proxy executable hashes from %s (updatedAt=%s)\n" % (
            len(clean), path, (_PROXY_HASH_DB.get("meta") or {}).get("updatedAt")))
    except Exception as ex:  # keep previous DB on corrupt/incomplete file
        key = "db:" + str(ex)[:80]
        if key not in _PROXY_HASH_WARNED:
            _PROXY_HASH_WARNED.add(key)
            sys.stderr.write("[proxy-hash] hash DB load failed (%s): %s\n" % (path, ex))
    return _PROXY_HASH_DB


def _exe_sha256(pid):
    """Return SHA-256 of /proc/<pid>/exe, cached by (dev, ino, size, mtime_ns, ctime_ns).

    Opens the executable through the process magic link and hashes from that same fd, so
    only the executable's hash ever enters agent memory — file contents are never stored.
    Files larger than PROXY_HASH_MAX_BYTES are skipped.
    """
    try:
        fd = os.open("/proc/%s/exe" % pid, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except PermissionError:
        if "perm" not in _PROXY_HASH_WARNED:
            _PROXY_HASH_WARNED.add("perm")
            sys.stderr.write("[proxy-hash] /proc/<pid>/exe not readable (agent needs root)\n")
        return None
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if st.st_size <= 0 or st.st_size > PROXY_HASH_MAX_BYTES:
            return None
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        with _EXE_HASH_LOCK:
            hit = _EXE_HASH_CACHE.get(key)
        if hit is not None:
            return hit
        h = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
        digest = h.hexdigest()
        with _EXE_HASH_LOCK:
            if len(_EXE_HASH_CACHE) >= _EXE_HASH_CACHE_MAX:
                for k in list(_EXE_HASH_CACHE.keys())[:max(1, _EXE_HASH_CACHE_MAX // 4)]:
                    _EXE_HASH_CACHE.pop(k, None)
            _EXE_HASH_CACHE[key] = digest
        return digest
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def detect_proxy_binary_hashes(procs):
    """Compare SHA-256 of each container process executable against the known-prohibited hash DB.

    Name-agnostic: detects a prohibited engine even if the file was renamed (e.g. `nginx`).
    Returns a list of {program, version, binary, sha256 (16 hex prefix)} matches.
    """
    if not procs:
        return []
    db = load_proxy_hash_db()
    entries = (db or {}).get("entries") or {}
    if not entries:
        return []
    found = {}
    for pid, _args in procs:
        digest = _exe_sha256(pid)
        if not digest:
            continue
        meta = entries.get(digest)
        if meta:
            key = (meta.get("program"), meta.get("version"), digest[:16])
            if key not in found:
                found[key] = {
                    "program": meta.get("program") or "proxy",
                    "version": meta.get("version") or "",
                    "binary": meta.get("binary") or "",
                    "sha256": digest[:16],
                }
    return sorted(found.values(), key=lambda x: (x["program"], x["version"], x["sha256"]))

def container_outbound_connections(cname, pid=None):
    """Count non-listening TCP sockets owned by the container that talk to non-loopback peers.

    Covers established, half-open (SYN-SENT), closing and TIME-WAIT sockets so port scans,
    spam and bot fan-out are visible even for short-lived connections.
    """
    if pid is None:
        rc, pid, _ = sh(daemon_for(cname) + ["inspect", "-f", "{{.State.Pid}}", cname], timeout=10)
        if rc != 0 or not pid.isdigit() or pid == "0":
            return None
    rc, out, _ = sh(["nsenter", "-t", pid, "-n", "ss", "-Htn"], timeout=10)
    if rc != 0:
        return None
    states = ("ESTAB", "SYN-SENT", "SYN-RECV", "FIN-WAIT-1", "FIN-WAIT-2", "CLOSE-WAIT",
              "LAST-ACK", "TIME-WAIT", "CLOSING")
    count = 0
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] not in states:
            continue
        laddr, lport = _split_hostport(parts[3])
        paddr, _pport = _split_hostport(parts[4])
        if lport in ("22", "80"):
            continue  # inbound connection to our SSH / HTTP listeners
        if paddr in ("127.0.0.1", "::1", "::ffff:127.0.0.1") or laddr.startswith("127.") or laddr == "::1":
            continue
        count += 1
    return count


def _window_add(e, now, rx_delta, tx_delta):
    """Add this sample's byte deltas to 5-minute aggregate buckets (veth byte counters)."""
    w = e.get("window")
    if not isinstance(w, list):
        w = []
    bucket = int(now // TRAFFIC_WINDOW_BUCKET_SEC) * TRAFFIC_WINDOW_BUCKET_SEC
    rx_delta = max(0, int(rx_delta))
    tx_delta = max(0, int(tx_delta))
    if w and isinstance(w[-1], list) and len(w[-1]) >= 3 and int(w[-1][0]) == bucket:
        w[-1][1] = int(w[-1][1]) + rx_delta
        w[-1][2] = int(w[-1][2]) + tx_delta
    else:
        w.append([bucket, rx_delta, tx_delta])
    cutoff = now - TRAFFIC_WINDOW_SEC - TRAFFIC_WINDOW_BUCKET_SEC
    w = [b for b in w if isinstance(b, list) and len(b) >= 3 and int(b[0]) >= cutoff][-24:]
    e["window"] = w
    return w


def window_hour_totals(e, now):
    """Sum of RX/TX bytes over the sliding window (last TRAFFIC_WINDOW_SEC, default 60 min)."""
    w = e.get("window") if isinstance(e.get("window"), list) else []
    lo = now - TRAFFIC_WINDOW_SEC
    rx = tx = 0
    for b in w:
        if isinstance(b, list) and len(b) >= 3 and int(b[0]) + TRAFFIC_WINDOW_BUCKET_SEC >= lo:
            rx += max(0, int(b[1]))
            tx += max(0, int(b[2]))
    return rx, tx


def evaluate_traffic_sample(e, now, rx_mbps, tx_mbps, cpu_quota_pct, conns, rx_delta=0, tx_delta=0):
    """Apply traffic/abuse rules to one monitor sample (pure logic, no docker calls).

    Updates e['streaks'], e['window'], e['hourRxBytes'], e['hourTxBytes'] and returns
    (suspend_flags, suspend_reasons, warn_flags, warn_reasons).

    With the default 30s interval:
      - sustained TX:  warn >=1.5 Mbps x2 (60s), suspend >=2.5 Mbps x4 (120s)
      - bidirectional relay (RX & TX roughly symmetric):
                       warn both >=1.0 Mbps x2 (60s), suspend both >=1.5 Mbps x3 (90s)
      - near-cap net:  warn >=7.0 Mbps x2, suspend >=8.5 Mbps x3, only when TX >=1.0 Mbps
      - last-60min cumulative (veth counters): warn >=800MB & TX>=150MB,
                       suspend >=1500MB & TX>=300MB
      - CPU (80%/92%) and outbound TCP (35/100) streaks as before.
    A pure RX download burst (apk add / git clone / npm install) has TX far below every
    TX/relay threshold and never reaches the hourly TX share, so it passes cleanly.
    """
    _normalize_traffic(e)
    streaks = e["streaks"]
    suspend_flags, suspend_reasons = [], []
    warn_flags, warn_reasons = [], []

    net_mbps = max(rx_mbps, tx_mbps)
    tx_active = tx_mbps >= TRAFFIC_NET_TX_MIN_MBPS
    low_dir, high_dir = (rx_mbps, tx_mbps) if rx_mbps <= tx_mbps else (tx_mbps, rx_mbps)
    relay_like = (high_dir > 0 and low_dir >= TRAFFIC_RELAY_WARN_MBPS
                  and (low_dir / high_dir) >= TRAFFIC_RELAY_MIN_RATIO)

    streaks["cpu"] = streaks["cpu"] + 1 if cpu_quota_pct >= TRAFFIC_CPU_WARN_PCT else 0
    streaks["net"] = streaks["net"] + 1 if (net_mbps >= TRAFFIC_NET_WARN_MBPS and tx_active) else 0
    streaks["conn"] = streaks["conn"] + 1 if conns >= TRAFFIC_CONN_WARN else 0
    if tx_mbps >= TRAFFIC_TX_WARN_MBPS:
        streaks["tx"] = streaks["tx"] + 1
        e["_txStreakSum"] = float(e.get("_txStreakSum") or 0.0) + tx_mbps
    else:
        streaks["tx"] = 0
        e["_txStreakSum"] = 0.0
    if relay_like:
        streaks["relay"] = streaks["relay"] + 1
        e["_relayStreakSum"] = float(e.get("_relayStreakSum") or 0.0) + low_dir
    else:
        streaks["relay"] = 0
        e["_relayStreakSum"] = 0.0
    # Average over the current streak so normal jitter around the threshold still counts.
    tx_avg = (e["_txStreakSum"] / streaks["tx"]) if streaks["tx"] else tx_mbps
    relay_avg = (e["_relayStreakSum"] / streaks["relay"]) if streaks["relay"] else low_dir

    if cpu_quota_pct >= TRAFFIC_CPU_SUSPEND_PCT and streaks["cpu"] >= TRAFFIC_CPU_SUSPEND_STREAK:
        suspend_flags.append("cpu_sustained")
        suspend_reasons.append("지속적인 CPU 과부하: 할당량의 %.1f%% (기준 %.0f%%) %d회 연속 — 채굴·매크로 의심" % (cpu_quota_pct, TRAFFIC_CPU_SUSPEND_PCT, streaks["cpu"]))
    elif streaks["cpu"] >= TRAFFIC_CPU_WARN_STREAK:
        warn_flags.append("cpu_high")
        warn_reasons.append("CPU 사용률 높음: 할당량의 %.1f%% %d회 연속" % (cpu_quota_pct, streaks["cpu"]))

    if net_mbps >= TRAFFIC_NET_SUSPEND_MBPS and tx_active and streaks["net"] >= TRAFFIC_NET_SUSPEND_STREAK:
        suspend_flags.append("net_sustained")
        suspend_reasons.append("대역폭 한계 근접 지속: %.2f Mbps %d회 연속 (수신 %.2f · 송신 %.2f Mbps) — 트래픽 남용·프록시 의심" % (net_mbps, streaks["net"], rx_mbps, tx_mbps))
    elif net_mbps >= TRAFFIC_NET_WARN_MBPS and tx_active and streaks["net"] >= TRAFFIC_NET_WARN_STREAK:
        warn_flags.append("net_high")
        warn_reasons.append("네트워크 사용량 급증: %.2f Mbps %d회 연속" % (net_mbps, streaks["net"]))

    if streaks["tx"] >= TRAFFIC_TX_SUSPEND_STREAK and (tx_mbps >= TRAFFIC_TX_SUSPEND_MBPS or tx_avg >= TRAFFIC_TX_SUSPEND_MBPS):
        suspend_flags.append("tx_sustained")
        suspend_reasons.append("지속적인 과다 송신(TX) 대역폭: %.2f Mbps (연속 평균 %.2f Mbps · 기준 %.1f Mbps) %d회 연속 — 업로드·프록시 릴레이 의심" % (tx_mbps, tx_avg, TRAFFIC_TX_SUSPEND_MBPS, streaks["tx"]))
    elif tx_mbps >= TRAFFIC_TX_WARN_MBPS and streaks["tx"] >= TRAFFIC_TX_WARN_STREAK:
        warn_flags.append("tx_high")
        warn_reasons.append("송신(TX) 대역폭 높음: %.2f Mbps %d회 연속" % (tx_mbps, streaks["tx"]))

    if streaks["relay"] >= TRAFFIC_RELAY_SUSPEND_STREAK and (low_dir >= TRAFFIC_RELAY_SUSPEND_MBPS or relay_avg >= TRAFFIC_RELAY_SUSPEND_MBPS):
        suspend_flags.append("relay_bidir")
        suspend_reasons.append("양방향 중계(릴레이) 트래픽 감지: 수신 %.2f Mbps · 송신 %.2f Mbps (양방향 연속 평균 %.2f Mbps · 기준 %.1f Mbps) %d회 연속 — 프록시 릴레이 의심" % (rx_mbps, tx_mbps, relay_avg, TRAFFIC_RELAY_SUSPEND_MBPS, streaks["relay"]))
    elif relay_like and streaks["relay"] >= TRAFFIC_RELAY_WARN_STREAK:
        warn_flags.append("relay_suspect")
        warn_reasons.append("양방향 트래픽 패턴 감지: 수신 %.2f Mbps · 송신 %.2f Mbps %d회 연속 — 중계 의심" % (rx_mbps, tx_mbps, streaks["relay"]))

    if conns >= TRAFFIC_CONN_SUSPEND and streaks["conn"] >= TRAFFIC_CONN_SUSPEND_STREAK:
        suspend_flags.append("conn_burst")
        suspend_reasons.append("아웃바운드 TCP 연결 급증: %d개 (기준 %d개) %d회 연속 — 포트스캔·스팸·봇 의심" % (conns, TRAFFIC_CONN_SUSPEND, streaks["conn"]))
    elif streaks["conn"] >= TRAFFIC_CONN_WARN_STREAK:
        warn_flags.append("conn_high")
        warn_reasons.append("아웃바운드 TCP 연결 증가: %d개 %d회 연속" % (conns, streaks["conn"]))

    # Sliding 60-minute cumulative traffic from veth byte counters.
    _window_add(e, now, rx_delta, tx_delta)
    hour_rx, hour_tx = window_hour_totals(e, now)
    e["hourRxBytes"] = int(hour_rx)
    e["hourTxBytes"] = int(hour_tx)
    hour_total_mb = (hour_rx + hour_tx) / 1e6
    hour_tx_mb = hour_tx / 1e6
    if hour_total_mb >= TRAFFIC_HOURLY_SUSPEND_MB and hour_tx_mb >= TRAFFIC_HOURLY_TX_SUSPEND_MB:
        suspend_flags.append("hourly_traffic")
        suspend_reasons.append("시간당 누적 트래픽 과다: 최근 60분 수신 %.0f MB · 송신 %.0f MB (합계 %.0f MB, 기준 %.0f MB · 송신 %.0f MB) — 지속 프록시 중계 의심" % (
            hour_rx / 1e6, hour_tx_mb, hour_total_mb, TRAFFIC_HOURLY_SUSPEND_MB, TRAFFIC_HOURLY_TX_SUSPEND_MB))
    elif hour_total_mb >= TRAFFIC_HOURLY_WARN_MB and hour_tx_mb >= TRAFFIC_HOURLY_TX_WARN_MB:
        warn_flags.append("hourly_high")
        warn_reasons.append("시간당 누적 트래픽 증가: 최근 60분 수신 %.0f MB · 송신 %.0f MB (합계 %.0f MB)" % (
            hour_rx / 1e6, hour_tx_mb, hour_total_mb))

    return suspend_flags, suspend_reasons, warn_flags, warn_reasons


def apply_traffic_verdict(e, suspend_flags, suspend_reasons, warn_flags, warn_reasons, now_iso):
    """Apply evaluated flags to a traffic-state entry.

    Returns 'suspend', 'warn', 'recover' or None (no status change). A suspended instance
    stays suspended until an operator runs clear-flag.
    """
    if e.get("status") == "suspended":
        return None
    if suspend_flags:
        e["status"] = "suspended"
        e["vpnProxyExempt"] = False
        e["flags"] = list(suspend_flags)
        e["reason"] = "; ".join(suspend_reasons)
        e["suspendedAt"] = now_iso
        e["warningAt"] = e.get("warningAt") or now_iso
        return "suspend"
    if warn_flags:
        was = e.get("status")
        e["status"] = "warning"
        e["vpnProxyExempt"] = False
        e["flags"] = list(warn_flags)
        e["reason"] = "; ".join(warn_reasons)
        if was != "warning":
            e["warningAt"] = now_iso
            return "warn"
        return None
    was_warn = e.get("status") == "warning"
    e["status"] = "normal"
    e["vpnProxyExempt"] = False
    e["flags"] = []
    e["reason"] = ""
    e["warningAt"] = None
    return "recover" if was_warn else None


def apply_exempt_traffic_verdict(e, suspend_flags, suspend_reasons, warn_flags, warn_reasons, now_iso):
    """Audit-only verdict for an exempt nano VPN/Proxy instance.

    Records the detected proxy/bandwidth signal in the public traffic report (status
    'suspended' + vpnProxyExempt=true so the control plane logs vpn_proxy_monitored_hit and
    keeps trafficStatus normal) without stopping the container or blocking start/restart.
    A previously hard-suspended entry is never downgraded here.
    """
    if e.get("status") == "suspended" and e.get("vpnProxyExempt") is not True:
        return None
    was_exempt_suspended = e.get("status") == "suspended" and e.get("vpnProxyExempt") is True
    if suspend_flags:
        e["status"] = "suspended"
        e["vpnProxyExempt"] = True
        e["flags"] = list(suspend_flags)
        e["reason"] = "; ".join(suspend_reasons)
        e["suspendedAt"] = e.get("suspendedAt") or now_iso
        e["warningAt"] = e.get("warningAt") or now_iso
        return "exempt"
    if warn_flags:
        was = e.get("status")
        e["status"] = "warning"
        e["vpnProxyExempt"] = False
        e["flags"] = list(warn_flags)
        e["reason"] = "; ".join(warn_reasons)
        if was != "warning":
            e["warningAt"] = now_iso
            return "warn"
        return None
    was_warn = e.get("status") == "warning"
    e["status"] = "normal"
    e["vpnProxyExempt"] = False
    e["flags"] = []
    e["reason"] = ""
    e["suspendedAt"] = None
    e["warningAt"] = None
    return "recover" if (was_exempt_suspended or was_warn) else None


def stop_container_for_abuse(cname):
    rc, out, err = sh(daemon_for(cname) + ["stop", "-t", "5", cname], timeout=45)
    if rc != 0:
        sys.stderr.write("[traffic] docker stop failed for %s: %s\n" % (cname, (err or out)[-200:]))
    return rc == 0


def clear_traffic_flag(iid):
    cname = container_name(iid)
    with _TRAFFIC_LOCK:
        exists = iid in _TRAFFIC
    if not exists and not container_exists(cname):
        return None
    with _TRAFFIC_LOCK:
        e = traffic_ensure(iid)
        e["status"] = "normal"
        e["reason"] = ""
        e["flags"] = []
        e["suspendedAt"] = None
        e["warningAt"] = None
        e["vpnProxyExempt"] = False
        e["proxyProcesses"] = []
        e["proxyHashMatches"] = []
        e["streaks"] = _default_streaks()
        e["window"] = []
        e["hourRxBytes"] = 0
        e["hourTxBytes"] = 0
        e["_txStreakSum"] = 0.0
        e["_relayStreakSum"] = 0.0
        e["updatedAt"] = iso_now()
        e["_ts"] = None
    save_traffic_state()
    sys.stderr.write("[traffic] CLEAR-FLAG %s\n" % iid)
    return traffic_public(iid)


def monitor_once():
    containers = {}
    all_daemons_ok = True
    for pref, is_hdd in ((["docker"], False), (hdd_docker(), True)):
        rc, names_out, _ = sh(pref + ["ps", "-a", "--filter", "label=opencard.cloud.instance",
                                      "--format", '{{.Names}}\t{{.Label "opencard.cloud.instance"}}\t{{.State}}'], timeout=20)
        if rc != 0:
            all_daemons_ok = False
            continue
        for ln in names_out.splitlines():
            p = ln.split("\t")
            if len(p) >= 3 and p[1].strip():
                containers[p[1].strip()] = {"name": p[0].strip(), "state": p[2].strip(), "hdd": is_hdd}
    # prune monitor state for deleted instances; make sure existing ones are tracked
    with _TRAFFIC_LOCK:
        if all_daemons_ok:
            for iid in list(_TRAFFIC.keys()):
                if iid not in containers:
                    del _TRAFFIC[iid]
        for iid in containers:
            if iid not in _TRAFFIC:
                _TRAFFIC[iid] = _default_traffic()
    running = [(iid, c["name"], c["hdd"]) for iid, c in containers.items() if c["state"] == "running"]
    stats = {}
    for is_hdd in (False, True):
        grp = [c for _, c, h in running if h == is_hdd]
        if not grp:
            continue
        pref = hdd_docker() if is_hdd else ["docker"]
        rc, out, _ = sh(pref + ["stats", "--no-stream", "--format",
                                "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}\t{{.PIDs}}"] + grp, timeout=40)
        if rc == 0:
            for ln in out.splitlines():
                p = ln.split("\t")
                if len(p) >= 5:
                    stats[p[0].strip()] = p[1:]
    now = time.time()
    now_iso = iso_now()
    stopped_this_cycle = set()
    for iid, cname, _is_hdd in running:
        try:
            e = traffic_ensure(iid)
            exempt = is_vpn_proxy_exempt(cname)
            # Host-kernel process check: `docker top` process names + SHA-256 of
            # /proc/<pid>/exe only (no container FS contents are read or stored).
            procs = container_processes(cname)
            proc_hits = detect_proxy_processes(cname, procs=procs)
            hash_hits = detect_proxy_binary_hashes(procs)
            e["proxyProcesses"] = proc_hits
            e["proxyHashMatches"] = hash_hits
            try:
                e["listeningPorts"] = collect_listening_ports(cname, procs=procs)
                e["listeningPortsAt"] = now_iso
            except Exception as lpe:  # noqa
                sys.stderr.write("[listening-ports] %s: %s\n" % (cname, lpe))
            suspend_flags, suspend_reasons = [], []
            warn_flags, warn_reasons = [], []
            # 민감·위험 포트(25/465/587/53/...) 리스닝 또는 다수 아웃바운드 → 집중 감시 경보
            try:
                sens = sorted({int(p.get("port")) for p in (e.get("listeningPorts") or [])
                               if isinstance(p, dict) and int(p.get("port") or 0) in IPV6_SENSITIVE_PORTS})
            except Exception:  # noqa
                sens = []
            e["sensitivePorts"] = sens
            if sens:
                warn_flags.append("sensitive_port")
                warn_reasons.append("민감·위험 포트 열림(집중 감시): " + ", ".join(str(x) for x in sens))
            try:
                sens_out = container_outbound_sensitive(cname)
            except Exception:  # noqa
                sens_out = 0
            if sens_out >= IPV6_SENSITIVE_OUT_WARN:
                warn_flags.append("sensitive_outbound")
                warn_reasons.append("민감 포트로 아웃바운드 연결 다수(집중 감시): %d개 (%s)" % (
                    sens_out, ",".join(str(x) for x in IPV6_SENSITIVE_OUT_PORTS)))
            if proc_hits:
                suspend_flags.append("abuse_proxy_process")
                suspend_reasons.append("금지된 프록시·VPN 프로그램 실행 감지: %s (프로세스명 기준) — 이용약관 제5조 위반" % ", ".join(proc_hits))
            if hash_hits:
                suspend_flags.append("abuse_proxy_hash")
                hdesc = ", ".join(
                    "%s%s (SHA-256 %s…)" % (
                        h.get("program", "proxy"),
                        (" " + h["version"]) if h.get("version") else "",
                        h.get("sha256", "")[:16],
                    ) for h in hash_hits)
                suspend_reasons.append("금지된 프록시·VPN 프로그램 실행 감지: %s (실행 바이너리 SHA-256 해시 일치) — 이용약관 제5조 위반" % hdesc)
            st = stats.get(cname)
            if st:
                cpu_pct = float(str(st[0]).replace("%", "").strip() or 0)
                rcq, nano, _ = sh(daemon_for(cname) + ["inspect", "-f", "{{.HostConfig.NanoCpus}}", cname], timeout=10)
                try:
                    quota_cpus = float(nano) / 1e9 if (rcq == 0 and nano and nano.strip() not in ("0", "<no value>")) else 0.1
                except ValueError:
                    quota_cpus = 0.1
                if quota_cpus <= 0:
                    quota_cpus = 0.1
                cpu_quota_pct = (cpu_pct / (quota_cpus * 100.0)) * 100.0
                mu = str(st[1]).split("/")
                mem_bytes = parse_size(mu[0]) if mu else None
                rx, tx = parse_io(st[2])
                prev_ts = e.get("_ts")
                rx_mbps = tx_mbps = 0.0
                rx_delta = tx_delta = 0
                if prev_ts and rx is not None and tx is not None and e.get("rxBytes") is not None and now > prev_ts:
                    dt = now - prev_ts
                    if 0 < dt <= max(300, MONITOR_INTERVAL * 6):
                        rx_delta = max(0, rx - e["rxBytes"])
                        tx_delta = max(0, tx - e.get("txBytes", 0))
                        rx_mbps = rx_delta * 8 / dt / 1e6
                        tx_mbps = tx_delta * 8 / dt / 1e6
                e["_ts"] = now
                conns = container_outbound_connections(cname)
                if conns is None:
                    conns = int(e.get("connections") or 0)
                e["cpuPct"] = round(cpu_pct, 3)
                e["cpuQuotaPct"] = round(cpu_quota_pct, 1)
                e["memBytes"] = mem_bytes
                e["rxBytes"] = rx
                e["txBytes"] = tx
                e["rxMbps"] = round(rx_mbps, 3)
                e["txMbps"] = round(tx_mbps, 3)
                e["connections"] = conns
                e["samples"] = int(e.get("samples") or 0) + 1

                s_flags, s_reasons, w_flags, w_reasons = evaluate_traffic_sample(
                    e, now, rx_mbps, tx_mbps, cpu_quota_pct, conns, rx_delta, tx_delta)
                suspend_flags.extend(s_flags)
                suspend_reasons.extend(s_reasons)
                warn_flags.extend(w_flags)
                warn_reasons.extend(w_reasons)
            e["updatedAt"] = now_iso

            exempt_hit = bool(exempt and suspend_flags
                              and all(f in VPN_PROXY_EXEMPT_SUSPEND_FLAGS for f in suspend_flags))
            if exempt_hit:
                act = apply_exempt_traffic_verdict(e, suspend_flags, suspend_reasons, warn_flags, warn_reasons, now_iso)
            else:
                # A prior audit-only exempt hit does not block a real violation (CPU, conn burst, ...).
                if exempt and e.get("status") == "suspended" and e.get("vpnProxyExempt") is True:
                    e["status"] = "normal"
                    e["vpnProxyExempt"] = False
                    e["flags"] = []
                    e["reason"] = ""
                    e["suspendedAt"] = None
                act = apply_traffic_verdict(e, suspend_flags, suspend_reasons, warn_flags, warn_reasons, now_iso)
            if act == "suspend":
                sys.stderr.write("[traffic] SUSPEND %s (%s): %s\n" % (iid, cname, e["reason"]))
                stop_container_for_abuse(cname)
                stopped_this_cycle.add(iid)
            elif act == "exempt":
                sys.stderr.write("[traffic] VPN-PROXY EXEMPT (monitored, container kept running) %s (%s): %s\n" % (iid, cname, e["reason"]))
            elif act == "warn":
                sys.stderr.write("[traffic] WARNING %s (%s): %s\n" % (iid, cname, e["reason"]))
            elif act == "recover":
                sys.stderr.write("[traffic] RECOVERED %s\n" % iid)
        except Exception as ex:  # noqa
            sys.stderr.write("[traffic] monitor error for %s: %s\n" % (iid, ex))
            traceback.print_exc()
    # keep suspended containers stopped even if something tried to start them
    for iid, c in containers.items():
        if c["state"] == "running" and iid not in stopped_this_cycle and is_traffic_suspended(iid):
            stop_container_for_abuse(c["name"])
    # stopped containers have no open ports inside their network namespace
    for iid, c in containers.items():
        if c["state"] != "running":
            e = traffic_ensure(iid)
            if e.get("listeningPorts"):
                e["listeningPorts"] = []
            if e.get("sensitivePorts"):
                e["sensitivePorts"] = []
            e["listeningPortsAt"] = now_iso
    # prune stored port rules of containers removed outside the agent, then reconcile iptables
    try:
        with _PORTS_LOCK:
            stale = [i for i in list(_PORTS.keys()) if i not in containers]
        if stale:
            with _PORTS_LOCK:
                for i in stale:
                    if not container_exists(container_name(i)):
                        _PORTS.pop(i, None)
                        _WEB_PORTS.pop(i, None)
            save_ports_state()
        sync_port_rules()
    except Exception as ex:  # noqa
        sys.stderr.write("[ports] monitor sync error: %s\n" % ex)
    # Re-apply per-container state that does not survive a host reboot: Docker's
    # --restart unless-stopped brings containers back with a fresh veth (tc lost) and
    # possibly a different bridge IP (nginx upstream must follow it).
    try:
        ensure_tc_running()
    except Exception as ex:  # noqa
        sys.stderr.write("[tc] monitor ensure error: %s\n" % ex)
    try:
        ensure_nginx_running()
    except Exception as ex:  # noqa
        sys.stderr.write("[nginx] monitor resync error: %s\n" % ex)
    try:
        reconcile_ipv6_all()
    except Exception as ex:  # noqa
        sys.stderr.write("[ipv6] monitor reconcile error: %s\n" % ex)
    try:
        prune_archives()
    except Exception as ex:  # noqa
        sys.stderr.write("[archive] prune error: %s\n" % ex)
    _MONITOR_INFO["lastRun"] = now_iso
    save_traffic_state()


def monitor_loop():
    db0 = load_proxy_hash_db()
    sys.stderr.write("[proxy-hash] monitor hash DB entries=%d file=%s\n" % (len((db0 or {}).get("entries") or {}), PROXY_HASH_DB_FILE))
    sys.stderr.write("[traffic] monitor started (interval=%ds, thresholds cpu>%s%%/%s x%s suspend, net>%s Mbps x%s suspend (TX>=%s), tx>%s/%s Mbps x%s suspend, bidir>%s/%s Mbps x%s suspend, hourly>%s MB & tx>%s MB suspend, conn>%s x%s suspend, proxy-process exact + exe sha256 hash)\n" % (
        MONITOR_INTERVAL, TRAFFIC_CPU_WARN_PCT, TRAFFIC_CPU_SUSPEND_PCT, TRAFFIC_CPU_SUSPEND_STREAK,
        TRAFFIC_NET_SUSPEND_MBPS, TRAFFIC_NET_SUSPEND_STREAK, TRAFFIC_NET_TX_MIN_MBPS,
        TRAFFIC_TX_WARN_MBPS, TRAFFIC_TX_SUSPEND_MBPS, TRAFFIC_TX_SUSPEND_STREAK,
        TRAFFIC_RELAY_WARN_MBPS, TRAFFIC_RELAY_SUSPEND_MBPS, TRAFFIC_RELAY_SUSPEND_STREAK,
        TRAFFIC_HOURLY_SUSPEND_MB, TRAFFIC_HOURLY_TX_SUSPEND_MB,
        TRAFFIC_CONN_SUSPEND, TRAFFIC_CONN_SUSPEND_STREAK))
    while True:
        try:
            monitor_once()
        except Exception:  # noqa
            traceback.print_exc()
        time.sleep(MONITOR_INTERVAL)


def sh(cmd, input_text=None, timeout=60):
    """Run a command (list or str). Returns (rc, stdout, stderr)."""
    if isinstance(cmd, str):
        cmd = ["/bin/sh", "-c", cmd]
    try:
        p = subprocess.run(cmd, input=input_text, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:  # noqa
        return 127, "", str(e)


def parse_size(val):
    if val is None:
        return None
    m = re.match(r"\s*([0-9.]+)\s*([a-zA-Z]*)", str(val))
    if not m:
        return None
    try:
        num = float(m.group(1))
    except ValueError:
        return None
    unit = m.group(2).lower()
    mult = {
        "": 1, "b": 1, "kb": 1000, "kib": 1024, "mb": 1000 ** 2, "mib": 1024 ** 2,
        "gb": 1000 ** 3, "gib": 1024 ** 3, "tb": 1000 ** 4, "tib": 1024 ** 4,
    }.get(unit)
    if mult is None:
        return None
    return int(num * mult)


def parse_io(val):
    """Docker NetIO format '1.2kB / 3.4kB' -> (rx, tx)."""
    if not val or "/" not in str(val):
        return None, None
    a, b = str(val).split("/", 1)
    return parse_size(a), parse_size(b)


def container_name(iid):
    return "oc-" + iid


def hdd_docker():
    """Docker CLI prefix for the HDD-pool daemon (docker-hdd.service)."""
    return ["docker", "-H", HDD_DOCKER_HOST]


def daemon_for(cname):
    """Docker CLI prefix of the daemon that owns container `cname` (HDD pool or default SSD pool)."""
    if cname and cname.startswith("oc-"):
        rc, out, _ = sh(hdd_docker() + ["inspect", "-f", "{{.Id}}", cname], timeout=15)
        if rc == 0 and out:
            return hdd_docker()
    return ["docker"]


def container_exists(cname):
    rc, out, _ = sh(["docker", "inspect", "-f", "{{.Id}}", cname])
    if rc == 0 and bool(out):
        return True
    rc, out, _ = sh(hdd_docker() + ["inspect", "-f", "{{.Id}}", cname])
    return rc == 0 and bool(out)


def hdd_pool_ready():
    """True when the HDD Docker daemon answers and its data-root is mounted."""
    if not os.path.isdir(HDD_DOCKER_ROOT):
        return False
    rc, _, _ = sh(hdd_docker() + ["info", "--format", "{{.ServerVersion}}"], timeout=10)
    return rc == 0


def ensure_hdd_network():
    rc, _, _ = sh(hdd_docker() + ["network", "inspect", HDD_NETWORK])
    if rc == 0:
        return
    rc, out, err = sh(hdd_docker() + [
        "network", "create", "--driver", "bridge",
        "--subnet", HDD_SUBNET, "--gateway", HDD_GATEWAY,
        "--opt", "com.docker.network.bridge.name=" + HDD_BRIDGE,
        HDD_NETWORK,
    ])
    if rc != 0:
        raise RuntimeError("hdd docker network create failed: " + (err or out))


def ensure_network():
    rc, _, _ = sh(["docker", "network", "inspect", NETWORK])
    if rc != 0:
        rc, out, err = sh([
            "docker", "network", "create", "--driver", "bridge",
            "--subnet", "172.31.250.0/24", "--gateway", "172.31.250.1",
            "--opt", "com.docker.network.bridge.name=br-cloud",
            NETWORK,
        ])
        if rc != 0:
            raise RuntimeError("docker network create failed: " + (err or out))
    try:
        ensure_hdd_network()
    except Exception as e:  # noqa
        sys.stderr.write("[hdd] network ensure failed: %s\n" % e)


def write_nginx_conf(iid, name, upstream_ip, web_port, domain, custom_domains=None):
    """Write the instance reverse proxy. Traffic is sent straight to the container's
    bridge IP on the user's chosen web port (default 80), so the public
    https://{name}.cloud.opencard.uk address never exposes an internal port."""
    custom = []
    for d in (custom_domains or []):
        d = str(d).strip().lower()
        if d and DOMAIN_RE.match(d) and len(d) <= 253 and re.match(r"^[a-z0-9.-]+$", d):
            if d not in custom:
                custom.append(d)
    names = " ".join([name + "." + domain] + custom)
    upstream = f"http://{upstream_ip}:{int(web_port)}"
    conf = f"""# managed by opencard-cloud-agent — instance {iid}
server {{
    listen 80;
    listen [::]:80;
    server_name {names};
    location / {{
        proxy_pass {upstream};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
        client_max_body_size 16m;
    }}
}}
server {{
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name {names};
    ssl_certificate {NGINX_CERT};
    ssl_certificate_key {NGINX_KEY};
    location / {{
        proxy_pass {upstream};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
        client_max_body_size 16m;
    }}
}}
"""
    path = os.path.join(NGINX_CONF_DIR, f"cloud-{iid}.conf")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(conf)
    os.replace(tmp, path)
    return nginx_reload()


def container_meta(cname):
    """Return labels-based metadata for an existing container."""
    rc, out, _ = sh(daemon_for(cname) + ["inspect", cname])
    if rc != 0:
        return None
    try:
        ins = json.loads(out)[0]
    except Exception:
        return None
    labels = (ins.get("Config") or {}).get("Labels") or {}
    return {
        "id": labels.get("opencard.cloud.instance") or "",
        "name": labels.get("opencard.cloud.name") or "",
        "domain": labels.get("opencard.cloud.domain") or DEFAULT_DOMAIN,
        "httpPort": int(labels.get("opencard.cloud.http_port") or 0),
        "running": bool((ins.get("State") or {}).get("Running")),
        "domainEnabled": (labels.get("opencard.cloud.domain_enabled") or "true").strip().lower() != "false",
        "subdomain": (labels.get("opencard.cloud.subdomain") or labels.get("opencard.cloud.name") or "").strip().lower(),
        "ipv6Address": labels.get("opencard.cloud.ipv6") or "",
    }


def set_custom_domains(iid, domains):
    cname = container_name(iid)
    meta = container_meta(cname)
    if meta is None:
        return None
    if not meta["name"]:
        raise RuntimeError("container metadata missing")
    if meta.get("domainEnabled") is False:
        return {"ok": True, "domains": [], "disabled": True, "webPort": web_port_for(iid),
                "message": "domain is disabled for this instance (created without domain)"}
    ip = container_ip(iid)
    if not ip:
        raise RuntimeError("container network address not found")
    ok, err = write_nginx_conf(iid, meta.get("subdomain") or meta["name"], ip, web_port_for(iid), meta["domain"], domains)
    if not ok:
        raise RuntimeError("nginx config test failed: " + err[-200:])
    return {"ok": True, "domains": domains or [], "webPort": web_port_for(iid)}


def remove_nginx_conf(iid):
    path = os.path.join(NGINX_CONF_DIR, f"cloud-{iid}.conf")
    try:
        if os.path.exists(path):
            os.remove(path)
            nginx_reload()
    except OSError:
        pass


def nginx_reload():
    rc, _, err = sh(["nginx", "-t"])
    if rc != 0:
        return False, err
    sh(["nginx", "-s", "reload"])
    time.sleep(0.4)  # let the reload take effect before reporting success
    return True, ""


# ---------------- Container IP / user port forwarding (TCP/UDP) ----------------
_PORTS_LOCK = threading.RLock()
_PORTS = {}        # iid -> [ {portId, extPort, protocol, internalPort, label, createdAt} ]
_WEB_PORTS = {}    # iid -> int (container port served behind https://{name}.cloud.opencard.uk)
_PORTS_SIG = None


def container_ip(iid):
    """Current bridge IP (172.31.250.x SSD pool / 172.31.251.x HDD pool) of the instance container, or None."""
    cname = container_name(iid)
    for pref, net in ((["docker"], NETWORK), (hdd_docker(), HDD_NETWORK)):
        rc, out, _ = sh(pref + ["inspect", "-f",
                                '{{with index .NetworkSettings.Networks "' + net + '"}}{{.IPAddress}}{{end}}',
                                cname], timeout=10)
        ip = (out or "").strip()
        if rc == 0 and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
            return ip
    return None


def container_is_running(iid):
    rc, out, _ = sh(daemon_for(container_name(iid)) + ["inspect", "-f", "{{.State.Running}}", container_name(iid)], timeout=10)
    return rc == 0 and (out or "").strip() == "true"


def web_port_for(iid):
    with _PORTS_LOCK:
        try:
            p = int(_WEB_PORTS.get(iid, DEFAULT_WEB_PORT))
        except (TypeError, ValueError):
            p = DEFAULT_WEB_PORT
    return p if 1 <= p <= 65535 else DEFAULT_WEB_PORT


def port_rules_for(iid):
    with _PORTS_LOCK:
        return [dict(r) for r in _PORTS.get(iid, [])]


def _proto_set(protocol):
    return {"tcp", "udp"} if protocol == "both" else {str(protocol)}


def is_reserved_port(port):
    if port < PORT_MIN or port > PORT_MAX:
        return True
    if port in RESERVED_PORTS:
        return True
    for a, b in RESERVED_RANGES:
        if a <= port <= b:
            return True
    return False


def host_listening_ports():
    """Return (tcp_ports, udp_ports) currently listening on this host."""
    tcp, udp = set(), set()
    for proto, flag in (("tcp", "-Hltn"), ("udp", "-Hlun")):
        rc, out, _ = sh(["ss", flag], timeout=10)
        if rc != 0:
            continue
        target = tcp if proto == "tcp" else udp
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            p = parts[3].rsplit(":", 1)[-1]
            if p.isdigit():
                target.add(int(p))
    return tcp, udp


def port_bindable_tcp(port):
    """Return True when the TCP port can actually be bound right now (socket bind probe)."""
    for fam, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        s = None
        try:
            s = socket.socket(fam, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if fam == socket.AF_INET6:
                try:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                except OSError:
                    pass
            s.bind((addr, port))
        except OSError:
            return False
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
    return True


def host_busy_ports():
    """TCP ports occupied on this host: ss listeners + Docker published ports (both pools)."""
    tcp, _ = host_listening_ports()
    busy = set(tcp)
    for pref in (["docker"], hdd_docker()):
        rc, out, _ = sh(pref + ["ps", "-a", "--format", "{{.Ports}}"], timeout=10)
        if rc == 0 and out:
            for m in re.finditer(r":(\d+)->", out):
                busy.add(int(m.group(1)))
    return busy


def load_storage_state():
    global _STORAGE
    try:
        with open(STORAGE_STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            clean = {}
            for k, v in data.items():
                if isinstance(k, str) and ID_RE.match(k):
                    try:
                        n = int(v)
                        if 1024 <= n <= 10240:
                            clean[k] = n
                    except (TypeError, ValueError):
                        pass
            with _STORAGE_LOCK:
                _STORAGE = clean
    except FileNotFoundError:
        pass
    except Exception as e:  # noqa
        sys.stderr.write("storage state load failed: %s\n" % e)


def save_storage_state():
    try:
        with _STORAGE_LOCK:
            data = {k: int(v) for k, v in _STORAGE.items()}
        d = os.path.dirname(STORAGE_STATE_FILE)
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        tmp = STORAGE_STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, STORAGE_STATE_FILE)
    except Exception as e:  # noqa
        sys.stderr.write("storage state save failed: %s\n" % e)


def load_ports_state():
    try:
        with open(PORTS_STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return
    except Exception as e:  # noqa
        sys.stderr.write("ports state load failed: %s\n" % e)
        return
    if not isinstance(data, dict):
        return
    with _PORTS_LOCK:
        for iid, rules in (data.get("ports") or {}).items():
            if not isinstance(iid, str) or not ID_RE.match(iid) or not isinstance(rules, list):
                continue
            clean = []
            for r in rules:
                if not isinstance(r, dict):
                    continue
                try:
                    proto = str(r.get("protocol") or "").lower()
                    port = int(r.get("port"))
                except (TypeError, ValueError):
                    continue
                pid = str(r.get("portId") or "")
                if proto not in ("tcp", "udp", "both") or not re.match(r"^[a-z0-9]{3,32}$", pid):
                    continue
                if not (PORT_MIN <= port <= PORT_MAX):
                    continue
                clean.append({"portId": pid, "port": port, "protocol": proto,
                              "label": str(r.get("label") or "")[:40], "createdAt": r.get("createdAt") or iso_now()})
            _PORTS[iid] = clean
        for iid, wp in (data.get("webPorts") or {}).items():
            if isinstance(iid, str) and ID_RE.match(iid):
                try:
                    wp = int(wp)
                except (TypeError, ValueError):
                    continue
                if 1 <= wp <= 65535:
                    _WEB_PORTS[iid] = wp


def save_ports_state():
    with _PORTS_LOCK:
        data = {"ports": {k: [dict(r) for r in v] for k, v in _PORTS.items() if v},
                "webPorts": {k: int(v) for k, v in _WEB_PORTS.items()}}
    try:
        d = os.path.dirname(PORTS_STATE_FILE)
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        tmp = PORTS_STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, PORTS_STATE_FILE)
    except Exception as e:  # noqa
        sys.stderr.write("ports state save failed: %s\n" % e)


def _desired_iptables_rules():
    """Build (nat_rules, fwd_rules) for every stored rule whose container is running."""
    nat_rules, fwd_rules = [], []
    with _PORTS_LOCK:
        snapshot = [(iid, [dict(r) for r in rules]) for iid, rules in _PORTS.items() if rules]
    for iid, rules in snapshot:
        if not container_is_running(iid):
            continue
        ip = container_ip(iid)
        if not ip:
            continue
        for r in rules:
            port = int(r["port"])
            for pr in sorted(_proto_set(r["protocol"])):
                comment = "occloud:%s:%s:%s" % (iid, r["portId"], pr)
                nat_rules.append(["-p", pr, "-m", pr, "--dport", str(port),
                                  "-m", "comment", "--comment", comment,
                                  "-j", "DNAT", "--to-destination", "%s:%d" % (ip, port)])
                fwd_rules.append(["-d", ip + "/32", "-p", pr, "-m", pr, "--dport", str(port),
                                  "-m", "comment", "--comment", comment, "-j", "ACCEPT"])
    return nat_rules, fwd_rules


def _iptables_chain_exists(table, chain):
    rc, _, _ = sh(["iptables", "-t", table, "-S", chain], timeout=10)
    return rc == 0


def _iptables_ensure_jump(table, hook, chain):
    rc, _, _ = sh(["iptables", "-t", table, "-C", hook, "-j", chain], timeout=10)
    if rc != 0:
        sh(["iptables", "-t", table, "-I", hook, "1", "-j", chain], timeout=10)


def _iptables_jump_present(table, hook, chain):
    if not _iptables_chain_exists(table, chain):
        return False
    rc, _, _ = sh(["iptables", "-t", table, "-C", hook, "-j", chain], timeout=10)
    return rc == 0


def _fwd_hook_chain():
    # Docker's DOCKER-USER chain is evaluated first in FORWARD (before Docker's own DROP rules).
    return "DOCKER-USER" if _iptables_chain_exists("filter", "DOCKER-USER") else "FORWARD"


def sync_port_rules(force=False):
    """Reconcile the kernel DNAT/FORWARD rules with the stored port rules.

    Uses two dedicated chains so flushing/rebuilding never touches other firewall rules:
      nat    OC-PORTS      (jumped from PREROUTING): external port -> container ip:internalPort
      filter OC-PORTS-FWD  (jumped from DOCKER-USER): allow new connections to the container port
    Only running containers get rules; a stopped container keeps its allocated ports and
    gets the rules back automatically on start / restart / agent boot.
    """
    global _PORTS_SIG
    nat_rules, fwd_rules = _desired_iptables_rules()
    hook = _fwd_hook_chain()
    sig = json.dumps([hook, nat_rules, fwd_rules], sort_keys=True)
    if not force and sig == _PORTS_SIG:
        if _iptables_jump_present("nat", "PREROUTING", IPT_NAT_CHAIN) and _iptables_jump_present("filter", hook, IPT_FWD_CHAIN):
            return {"applied": len(nat_rules), "errors": [], "changed": False}
    # ensure chains + jumps exist
    _iptables_chain_exists("nat", IPT_NAT_CHAIN) or sh(["iptables", "-t", "nat", "-N", IPT_NAT_CHAIN], timeout=10)
    _iptables_chain_exists("filter", IPT_FWD_CHAIN) or sh(["iptables", "-N", IPT_FWD_CHAIN], timeout=10)
    _iptables_ensure_jump("nat", "PREROUTING", IPT_NAT_CHAIN)
    _iptables_ensure_jump("filter", hook, IPT_FWD_CHAIN)
    errors = []
    rc, out, err = sh(["iptables", "-t", "nat", "-F", IPT_NAT_CHAIN], timeout=10)
    if rc != 0:
        errors.append("flush nat: " + (err or out)[-120:])
    rc, out, err = sh(["iptables", "-F", IPT_FWD_CHAIN], timeout=10)
    if rc != 0:
        errors.append("flush fwd: " + (err or out)[-120:])
    for r in nat_rules:
        rc, out, err = sh(["iptables", "-t", "nat", "-A", IPT_NAT_CHAIN] + r, timeout=10)
        if rc != 0:
            errors.append((err or out)[-160:])
    for r in fwd_rules:
        rc, out, err = sh(["iptables", "-A", IPT_FWD_CHAIN] + r, timeout=10)
        if rc != 0:
            errors.append((err or out)[-160:])
    _PORTS_SIG = sig if not errors else None
    if errors:
        sys.stderr.write("[ports] iptables sync errors: %s\n" % "; ".join(errors)[:600])
    return {"applied": len(nat_rules), "errors": errors, "changed": True}


def add_instance_port(iid, body):
    cname = container_name(iid)
    if not container_exists(cname):
        return None
    port_id = str(body.get("portId") or "").strip()
    if not re.match(r"^[a-z0-9]{3,32}$", port_id):
        raise ValueError("invalid portId")
    protocol = str(body.get("protocol") or "").strip().lower()
    if protocol not in ("tcp", "udp", "both"):
        raise ValueError("invalid protocol")
    try:
        port = int(body.get("port"))
    except (TypeError, ValueError):
        raise ValueError("invalid port")
    if not (PORT_MIN <= port <= PORT_MAX):
        raise ValueError("port must be between 1024 and 65535")
    label = str(body.get("label") or "").strip()
    if len(label) > 60:
        raise ValueError("label too long")
    if is_reserved_port(port):
        raise ConflictError("port %d is a reserved host port" % port)
    protos = _proto_set(protocol)
    tcp_live, udp_live = host_listening_ports()
    if ("tcp" in protos and port in tcp_live) or ("udp" in protos and port in udp_live):
        raise ConflictError("port %d is already in use on the host" % port)
    with _PORTS_LOCK:
        for other_iid, rules in _PORTS.items():
            for r in rules:
                if r.get("portId") == port_id:
                    raise ConflictError("port rule already exists")
                if int(r.get("port")) == port and (_proto_set(r.get("protocol")) & protos):
                    raise ConflictError("port %d is already reserved by another rule" % port)
        rule = {"portId": port_id, "port": port, "protocol": protocol,
                "label": label, "createdAt": iso_now()}
        _PORTS.setdefault(iid, []).append(rule)
    res = sync_port_rules(force=True)
    if res.get("errors"):
        with _PORTS_LOCK:
            _PORTS[iid] = [r for r in _PORTS.get(iid, []) if r.get("portId") != port_id]
        sync_port_rules(force=True)
        save_ports_state()
        raise RuntimeError("iptables apply failed: " + "; ".join(res["errors"])[:200])
    save_ports_state()
    sys.stderr.write("[ports] ADD %s %s port=%d proto=%s\n" % (iid, port_id, port, protocol))
    return {"port": rule, "ports": port_rules_for(iid), "webPort": web_port_for(iid), "running": container_is_running(iid)}


def remove_instance_port(iid, port_id):
    removed = False
    with _PORTS_LOCK:
        rules = _PORTS.get(iid, [])
        nxt = [r for r in rules if r.get("portId") != port_id]
        if len(nxt) != len(rules):
            removed = True
            if nxt:
                _PORTS[iid] = nxt
            else:
                _PORTS.pop(iid, None)
    sync_port_rules(force=True)
    save_ports_state()
    if removed:
        sys.stderr.write("[ports] DEL %s %s\n" % (iid, port_id))
    return {"removed": removed, "ports": port_rules_for(iid), "webPort": web_port_for(iid)}


def _read_custom_domains_from_conf(iid):
    path = os.path.join(NGINX_CONF_DIR, f"cloud-{iid}.conf")
    try:
        txt = open(path, "r", encoding="utf-8").read()
    except OSError:
        return []
    m = re.search(r"^\s*server_name\s+([^;]+);", txt, re.M)
    if not m:
        return []
    names = m.group(1).split()
    return names[1:] if len(names) > 1 else []


def set_instance_web_port(iid, web_port):
    cname = container_name(iid)
    meta = container_meta(cname)
    if meta is None:
        return None
    try:
        wp = int(web_port)
    except (TypeError, ValueError):
        raise ValueError("invalid webPort")
    if not (1 <= wp <= 65535):
        raise ValueError("webPort out of range")
    ip = container_ip(iid)
    if not ip:
        raise RuntimeError("container network address not found")
    if not meta["name"]:
        raise RuntimeError("container metadata missing")
    if meta.get("domainEnabled") is False:
        with _PORTS_LOCK:
            _WEB_PORTS[iid] = wp
        save_ports_state()
        return {"ok": True, "webPort": wp, "upstream": "%s:%d" % (ip, wp), "domainEnabled": False}
    path = os.path.join(NGINX_CONF_DIR, f"cloud-{iid}.conf")
    old = None
    try:
        old = open(path, "r", encoding="utf-8").read()
    except OSError:
        pass
    domains = _read_custom_domains_from_conf(iid)
    ok, err = write_nginx_conf(iid, meta.get("subdomain") or meta["name"], ip, wp, meta["domain"], domains)
    if not ok:
        if old is not None:
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(old)
                nginx_reload()
            except OSError:
                pass
        raise RuntimeError("nginx config test failed: " + err[-200:])
    with _PORTS_LOCK:
        _WEB_PORTS[iid] = wp
    save_ports_state()
    sys.stderr.write("[ports] WEBPORT %s -> %d (%s)\n" % (iid, wp, ip))
    return {"ok": True, "webPort": wp, "upstream": "%s:%d" % (ip, wp)}


def host_veth_for(cname):
    """Find host veth interface name of the container's eth0."""
    rc, pid, _ = sh(daemon_for(cname) + ["inspect", "-f", "{{.State.Pid}}", cname])
    if rc != 0 or not pid.isdigit() or pid == "0":
        return None
    rc, out, _ = sh(["nsenter", "-t", pid, "-n", "ip", "-o", "link", "show", "eth0"])
    m = re.search(r"eth0@if(\d+)", out)
    if not m:
        return None
    idx = m.group(1)
    rc, out, _ = sh(["ip", "-o", "link"])
    for line in out.splitlines():
        # "12: veth1a2b3c@if11: <BROADCAST..."
        if line.startswith(idx + ":"):
            m2 = re.match(r"(\d+):\s+([^:@\s]+)", line)
            if m2:
                return m2.group(2)
    return None


def apply_tc(cname, rate_mbps=10):
    """Apply a 10Mbps egress+ingress limit to the container veth (tc, best effort)."""
    veth = host_veth_for(cname)
    if not veth:
        return {"applied": False, "error": "veth not found"}
    rate = f"{int(rate_mbps)}mbit"
    cmds = [
        ["tc", "qdisc", "replace", "dev", veth, "root", "handle", "1:", "htb", "default", "1"],
        ["tc", "class", "replace", "dev", veth, "parent", "1:", "classid", "1:1", "htb", "rate", rate, "ceil", rate],
        ["tc", "qdisc", "replace", "dev", veth, "parent", "1:1", "handle", "10:", "fq_codel"],
        ["tc", "qdisc", "replace", "dev", veth, "handle", "ffff:", "ingress"],
        ["tc", "filter", "replace", "dev", veth, "parent", "ffff:", "protocol", "ip", "u32",
         "match", "u32", "0", "0", "police", "rate", rate, "burst", "64k", "drop", "flowid", ":1"],
    ]
    errors = []
    for c in cmds:
        rc, _, err = sh(c)
        if rc != 0:
            errors.append(err or ("rc=%d" % rc))
    return {"applied": not errors, "veth": veth, "errors": errors}


def tc_is_applied(cname):
    """True when the container's current host veth still carries the tc rules from apply_tc()."""
    veth = host_veth_for(cname)
    if not veth:
        return None
    rc, out, _ = sh(["tc", "qdisc", "show", "dev", veth], timeout=10)
    if rc != 0:
        return None
    return bool(re.search(r"qdisc htb 1:", out) and re.search(r"qdisc fq_codel 10:", out)
                and re.search(r"qdisc ingress ffff:", out))


def ensure_tc_running():
    """Re-apply the bandwidth tc limit to running instances whose veth lost its qdiscs.

    Containers auto-started by Docker (--restart unless-stopped) after a host reboot get a
    brand-new veth pair, so tc rules set at create/start time are gone until this runs.
    """
    rc, out, _ = sh(["docker", "ps", "--filter", "label=opencard.cloud.instance",
                     "--format", '{{.Names}}\t{{.Label "opencard.cloud.instance"}}'], timeout=20)
    if rc != 0:
        return
    hrc, hout, _ = sh(hdd_docker() + ["ps", "--filter", "label=opencard.cloud.instance",
                                      "--format", '{{.Names}}\t{{.Label "opencard.cloud.instance"}}'], timeout=20)
    out = out + ("\n" if out and hrc == 0 and hout else "") + (hout if hrc == 0 else "")
    for ln in out.splitlines():
        p = ln.split("\t")
        if len(p) < 2 or not p[0].strip():
            continue
        cname, iid = p[0].strip(), p[1].strip()
        try:
            if tc_is_applied(cname):
                continue
            res = apply_tc(cname, bandwidth_from_labels(cname))
            sys.stderr.write("[tc] re-applied %s (%s): %s\n" % (cname, iid, json.dumps(res, ensure_ascii=False)))
        except Exception as ex:  # noqa
            sys.stderr.write("[tc] ensure error for %s: %s\n" % (cname, ex))


def ensure_nginx_running():
    """Keep the nginx upstream IP in sync with running instances after a Docker restart."""
    rc, out, _ = sh(["docker", "ps", "--filter", "label=opencard.cloud.instance",
                     "--format", '{{.Names}}\t{{.Label "opencard.cloud.instance"}}'], timeout=20)
    hrc, hout, _ = sh(hdd_docker() + ["ps", "--filter", "label=opencard.cloud.instance",
                                      "--format", '{{.Names}}\t{{.Label "opencard.cloud.instance"}}'], timeout=20)
    if rc != 0 and hrc != 0:
        return
    out = (out if rc == 0 else "")
    if hrc == 0 and hout:
        out = out + ("\n" if out else "") + hout
    for ln in out.splitlines():
        p = ln.split("\t")
        if len(p) < 2 or not p[0].strip():
            continue
        cname, iid = p[0].strip(), p[1].strip()
        try:
            meta = container_meta(cname)
            if not meta or not meta.get("name") or not meta.get("running"):
                continue
            if meta.get("domainEnabled") is False:
                continue
            ip = container_ip(iid)
            if not ip:
                continue
            wp = web_port_for(iid)
            want = "proxy_pass http://%s:%d;" % (ip, wp)
            path = os.path.join(NGINX_CONF_DIR, f"cloud-{iid}.conf")
            try:
                cur = open(path, "r", encoding="utf-8").read()
            except OSError:
                cur = ""
            if want in cur:
                continue
            domains = _read_custom_domains_from_conf(iid)
            ok, err = write_nginx_conf(iid, meta.get("subdomain") or meta["name"], ip, wp, meta["domain"], domains)
            sys.stderr.write("[nginx] resynced %s upstream -> %s:%d ok=%s %s\n" % (iid, ip, wp, ok, err))
        except Exception as ex:  # noqa
            sys.stderr.write("[nginx] resync error for %s: %s\n" % (iid, ex))


def load_ubuntu_tools_state():
    global _UT_STATE
    try:
        with open(UBUNTU_TOOLS_STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            _UT_STATE = data
    except Exception:
        _UT_STATE = {}


def save_ubuntu_tools_state():
    try:
        with _UT_LOCK:
            data = json.dumps(_UT_STATE)
        tmp = UBUNTU_TOOLS_STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(data)
        os.replace(tmp, UBUNTU_TOOLS_STATE_FILE)
    except Exception as e:  # noqa
        sys.stderr.write("[ubuntu-tools] state save failed: %s\n" % e)


def _ubuntu_tools_probe(cname):
    """True/False when the container is running; None when it cannot be inspected now."""
    dp = daemon_for(cname)
    rc, out, _ = sh(dp + ["inspect", "-f", "{{.State.Running}}", cname], timeout=10)
    if rc != 0 or out.strip() != "true":
        return None
    rc, _, _ = sh(dp + ["exec", cname, "sh", "-c",
                        "test -x /usr/local/bin/ubuntu-to-alpine && test -e /usr/bin/apt && test -e /usr/bin/systemctl"], timeout=10)
    return rc == 0


def ubuntu_tools_installed(iid, cname):
    """Check the live container when running, otherwise fall back to the cached state."""
    v = _ubuntu_tools_probe(cname)
    if v is None:
        with _UT_LOCK:
            return bool(_UT_STATE.get(iid))
    with _UT_LOCK:
        changed = bool(_UT_STATE.get(iid)) != v
        if changed:
            if v:
                _UT_STATE[iid] = True
            else:
                _UT_STATE.pop(iid, None)
    if changed:
        save_ubuntu_tools_state()
    return v


def _ubuntu_tools_read_script():
    """Return (script_text, source). Local bundled file first, then GitHub raw."""
    local = os.path.join(UBUNTU_TOOLS_DIR, "ubuntu-to-alpine")
    if os.path.isfile(local):
        with open(local, "r", encoding="utf-8") as f:
            txt = f.read()
        if txt and "ubuntu-to-alpine" in txt:
            return txt, "local"
    import urllib.request
    req = urllib.request.Request(UBUNTU_TOOLS_URL, headers={"User-Agent": "opencard-cloud-agent"})
    with urllib.request.urlopen(req, timeout=20) as r:
        txt = r.read().decode("utf-8")
    if not txt or "ubuntu-to-alpine" not in txt:
        raise RuntimeError("ubuntu-to-alpine script is empty")
    return txt, "github"


def install_ubuntu_tools(iid):
    """Install ubuntu-to-alpine inside a running instance (docker exec --install)."""
    cname = container_name(iid)
    meta = container_meta(cname)
    if meta is None:
        return None
    if not meta["running"]:
        raise RuntimeError("instance is not running")
    script, src = _ubuntu_tools_read_script()
    if not script or len(script) < 100:
        raise RuntimeError("ubuntu-to-alpine script is unavailable")
    cmd = ("set -e; mkdir -p /usr/local/bin; cat > /usr/local/bin/ubuntu-to-alpine; "
           "chmod 755 /usr/local/bin/ubuntu-to-alpine; /usr/local/bin/ubuntu-to-alpine --install")
    rc, out, err = sh(daemon_for(cname) + ["exec", "-i", cname, "sh", "-c", cmd], input_text=script, timeout=60)
    if rc != 0:
        raise RuntimeError("ubuntu-to-alpine install failed: " + (err or out)[-300:])
    with _UT_LOCK:
        _UT_STATE[iid] = True
    save_ubuntu_tools_state()
    st = docker_status(cname)
    st["ubuntuToolsInstalled"] = True
    st["ubuntuToolsSource"] = src
    return st


def uninstall_ubuntu_tools(iid):
    """Remove ubuntu-to-alpine (and its /usr/bin links) from a running instance."""
    cname = container_name(iid)
    meta = container_meta(cname)
    if meta is None:
        return None
    if not meta["running"]:
        raise RuntimeError("instance is not running")
    # Prefer the tool's own uninstaller; fall back to removing the files it created.
    cmd = ("if [ -x /usr/local/bin/ubuntu-to-alpine ]; then /usr/local/bin/ubuntu-to-alpine --uninstall; rc=$?; "
           "[ -x /usr/local/bin/ubuntu-to-alpine ] && rm -f /usr/local/bin/ubuntu-to-alpine; exit $rc; fi; exit 0")
    rc, out, err = sh(daemon_for(cname) + ["exec", cname, "sh", "-c", cmd], timeout=60)
    if rc != 0:
        raise RuntimeError("ubuntu-to-alpine uninstall failed: " + (err or out)[-300:])
    # Clean up any leftover links that still point at the removed tool.
    sh(daemon_for(cname) + ["exec", cname, "sh", "-c",
        "for n in apt apt-get apt-cache apt-mark aptitude dpkg dpkg-query add-apt-repository apt-key ufw systemctl service useradd deluser addgroup delgroup update-alternatives lsb_release update-grub update-grub2 update-rc.d invoke-rc.d netplan; do "
        "[ -L /usr/bin/$n ] && [ \"$(readlink /usr/bin/$n)\" = /usr/local/bin/ubuntu-to-alpine ] && rm -f /usr/bin/$n; done; exit 0"], timeout=30)
    with _UT_LOCK:
        _UT_STATE.pop(iid, None)
    save_ubuntu_tools_state()
    st = docker_status(cname)
    st["ubuntuToolsInstalled"] = False
    return st


def docker_status(cname):
    """Inspect a container and return a compact status dict (without secrets)."""
    rc, out, _ = sh(daemon_for(cname) + ["inspect", cname])
    if rc != 0:
        return {"exists": False, "status": "missing"}
    try:
        arr = json.loads(out)
        ins = arr[0] if arr else {}
    except Exception:
        return {"exists": False, "status": "missing"}
    st = ins.get("State") or {}
    cfg = ins.get("Config") or {}
    labels = cfg.get("Labels") or {}
    status = st.get("Status") or "unknown"
    started_at = st.get("StartedAt") or ""
    res = {
        "exists": True,
        "container": cname,
        "id": labels.get("opencard.cloud.instance") or "",
        "name": labels.get("opencard.cloud.name") or "",
        "status": status,
        "running": bool(st.get("Running")),
        "restartCount": int(ins.get("RestartCount") or 0),
        "startedAt": started_at,
        "sshPort": int(labels.get("opencard.cloud.ssh_port") or 0) or None,
        "httpPort": int(labels.get("opencard.cloud.http_port") or 0) or None,
    }
    hc = ins.get("HostConfig") or {}
    try:
        mem_lim = int(hc.get("Memory") or 0)
        if mem_lim > 0:
            res["memoryMb"] = max(64, mem_lim // (1024 * 1024))
        nano = int(hc.get("NanoCpus") or 0)
        if nano > 0:
            res["ocpu"] = round(nano / 1e9, 2)
        else:
            cq, cp = int(hc.get("CpuQuota") or 0), int(hc.get("CpuPeriod") or 0)
            if cq > 0 and cp > 0:
                res["ocpu"] = round(cq / cp, 2)
    except Exception:
        pass
    if status == "running":
        rc, sout, _ = sh(daemon_for(cname) + ["stats", "--no-stream", "--format", "{{json .}}", cname], timeout=20)
        if rc == 0 and sout:
            try:
                s = json.loads(sout.splitlines()[0])
                res["cpuPct"] = float(str(s.get("CPUPerc", "0%")).replace("%", "").strip() or 0)
                mu = str(s.get("MemUsage", "")).split("/")
                if len(mu) == 2:
                    res["memUsageBytes"] = parse_size(mu[0])
                    res["memLimitBytes"] = parse_size(mu[1])
                rx, tx = parse_io(s.get("NetIO", ""))
                res["netRxBytes"] = rx
                res["netTxBytes"] = tx
                try:
                    res["pids"] = int(str(s.get("PIDs", "0")).strip() or 0)
                except ValueError:
                    res["pids"] = None
            except Exception:
                pass
        rc, dout, _ = sh(daemon_for(cname) + ["ps", "-a", "-s", "--no-trunc", "--filter", "name=^/" + cname + "$", "--format", "{{.Size}}"])
        if rc == 0 and dout:
            res["diskUsedBytes"] = parse_size(dout.split()[0])
        try:
            # Docker timestamps look like 2026-12-21T02:00:00.123456789Z
            ts = re.sub(r"\.\d+Z$", "Z", started_at)
            t0 = time.mktime(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
            res["uptimeSec"] = max(0, int(time.time() - t0))
        except Exception:
            res["uptimeSec"] = None
    iid = res.get("id") or ""
    if iid:
        with _STORAGE_LOCK:
            smb = _STORAGE.get(iid)
        if smb:
            res["diskMb"] = int(smb)
    with _IPV6_LOCK:
        res["ipv6Address"] = (_IPV6.get(iid) if iid else None) or None
    res["ipv6Enabled"] = True
    t = traffic_public(iid) if iid else None
    res["trafficStatus"] = (t.get("status") if t else None) or "normal"
    res["trafficReason"] = (t.get("reason") if t else None) or None
    res["traffic"] = t
    res["vpnProxyExempt"] = bool((t or {}).get("vpnProxyExempt"))
    if iid:
        with _TRAFFIC_LOCK:
            te = _TRAFFIC.get(iid) or {}
        res["listeningPorts"] = [dict(x) for x in (te.get("listeningPorts") or []) if isinstance(x, dict)]
        res["listeningPortsAt"] = te.get("listeningPortsAt")
    else:
        res["listeningPorts"] = []
        res["listeningPortsAt"] = None
    try:
        res["ubuntuToolsInstalled"] = ubuntu_tools_installed(iid or cname, cname)
    except Exception:
        res["ubuntuToolsInstalled"] = False
    return res


# ---------- OpenCard Cloud: hostname / green prompt / first user account (new instances) ----------
OPENCARD_PLAN_SLUG = os.environ.get("AGENT_PLAN_SLUG", "nano")
OPENCARD_HOST_PREFIX = os.environ.get("AGENT_HOSTNAME_PREFIX", "opencard-web-cloud-")
OPENCARD_PROMPT_FILE = "/etc/profile.d/90-opencard-prompt.sh"
OPENCARD_PROMPT_SH = (
    "_oc_green=$(printf '\\033[01;32m')\n"
    "_oc_blue=$(printf '\\033[01;34m')\n"
    "_oc_reset=$(printf '\\033[00m')\n"
    "PS1=\"${_oc_green}\\u@\\h${_oc_reset}:${_oc_blue}\\w${_oc_reset}\\$ \"\n"
    "export PS1\n"
    "unset _oc_green _oc_blue _oc_reset\n"
)
OPENCARD_RESERVED_USERS = {
    "root", "daemon", "bin", "sys", "adm", "tty", "disk", "lp", "mail", "news", "uucp", "operator", "man",
    "postmaster", "sshd", "nobody", "apk", "sudo", "wheel", "guest", "shutdown", "halt", "sync", "ftp", "cron",
    "games", "ntp", "oc",
}


def opencard_plan_slug(body=None):
    slug = str((body or {}).get("planSlug") or OPENCARD_PLAN_SLUG or "nano").strip().lower()
    slug = re.sub(r"[^a-z0-9-]", "-", slug).strip("-") or "nano"
    return slug[:32]


def opencard_container_hostname(body=None):
    return (OPENCARD_HOST_PREFIX + opencard_plan_slug(body))[:63]


def opencard_normalize_username(raw, fallback="user"):
    """Safe POSIX username from the user-chosen instance name (lowercase, [a-z0-9_-], reserved blocked)."""
    s = re.sub(r"[^a-z0-9_-]", "", str(raw or "").strip().lower())
    if not s or not re.match(r"^[a-z_]", s):
        s = ("u" + s) if s else fallback
    s = s[:24].rstrip("-_")
    if len(s) < 2:
        s = fallback
    if s in OPENCARD_RESERVED_USERS or s.startswith("oc-"):
        s = (s[:19] + "-user")[:24]
    if not re.match(r"^[a-z_][a-z0-9_-]{1,23}$", s):
        s = fallback
    return s


def container_login_user(cname):
    """Login user for new-style instances (label); empty for legacy instances (root login kept)."""
    rc, out, _ = sh(daemon_for(cname) + ["inspect", "-f", '{{index .Config.Labels "opencard.cloud.login_user"}}', cname], timeout=10)
    u = (out or "").strip()
    return u if re.match(r"^[a-z_][a-z0-9_-]{1,23}$", u) else ""


def _oc_exec(cname, script, input_text=None, timeout=30, user=None, daemon_prefix=None):
    cmd = (daemon_prefix or daemon_for(cname)) + ["exec", "-i"]
    if user:
        cmd += ["-u", user, "-e", "HOME=/home/" + user, "-w", "/home/" + user]
    cmd += [cname, "/bin/sh", "-c", script]
    return sh(cmd, input_text=input_text, timeout=timeout)


def _oc_write_prompt(cname, daemon_prefix=None):
    return _oc_exec(cname, "cat > " + OPENCARD_PROMPT_FILE + " && chmod 644 " + OPENCARD_PROMPT_FILE,
                    input_text=OPENCARD_PROMPT_SH, timeout=15, daemon_prefix=daemon_prefix)


def apply_container_hostname(iid, set_uts=True, daemon_prefix=None):
    """Set container hostname to opencard-web-cloud-<plan> without restarting (new + existing)."""
    cname = container_name(iid)
    dp = daemon_prefix or daemon_for(cname)
    meta = container_meta(cname)
    if meta is None or not meta.get("running"):
        return {"ok": False, "reason": "not_running"}
    chost = opencard_container_hostname()
    if set_uts:
        rc, pid, _ = sh(dp + ["inspect", "-f", "{{.State.Pid}}", cname], timeout=10)
        pid = (pid or "").strip()
        if pid.isdigit() and pid != "0":
            sh(["nsenter", "-t", pid, "-u", "hostname", chost], timeout=10)
    script = (
        "printf '%s\\n' " + chost + " > /etc/hostname 2>/dev/null || true; "
        "{ grep -v '^127\\.0\\.1\\.1' /etc/hosts 2>/dev/null; printf '127.0.1.1 %s\\n' " + chost + "; } > /tmp/.oc_hosts 2>/dev/null && cat /tmp/.oc_hosts > /etc/hosts 2>/dev/null || true; "
        "rm -f /tmp/.oc_hosts 2>/dev/null || true"
    )
    _oc_exec(cname, script, timeout=10, daemon_prefix=dp)
    _oc_write_prompt(cname, daemon_prefix=dp)
    return {"ok": True, "hostname": chost}


def reconcile_hostname_all():
    """Re-apply plan hostname + green prompt to every running OpenCard container (idempotent)."""
    done = 0
    for dp in (["docker"], hdd_docker()):
        rc, out, _ = sh(dp + ["ps", "-a", "--filter", "label=opencard.cloud.instance", "--format", '{{.Label "opencard.cloud.instance"}}'], timeout=15)
        if rc != 0:
            continue
        for line in (out or "").splitlines():
            iid = line.strip()
            if not iid or not ID_RE.match(iid):
                continue
            try:
                r = apply_container_hostname(iid, daemon_prefix=dp)
                if r and r.get("ok"):
                    done += 1
            except Exception as e:  # noqa
                sys.stderr.write("[hostname] reconcile %s failed: %s\n" % (iid, e))
    return done


def setup_new_instance_login(cname, username, password, ssh_keys):
    """New instances only: normal user + sudo(NOPASSWD) + green prompt + PermitRootLogin no (persisted)."""
    dp = daemon_for(cname)
    # 1) sudo package (forced install)
    rc, out, err = _oc_exec(cname, "command -v sudo >/dev/null 2>&1 || apk add --no-cache sudo >/dev/null 2>&1; command -v sudo >/dev/null 2>&1 && echo SUDO_OK || echo SUDO_MISSING", timeout=120, daemon_prefix=dp)
    sudo_installed = "SUDO_OK" in (out or "")
    # 2) normal user account
    rc, out, err = _oc_exec(cname, "id " + username + " >/dev/null 2>&1 || adduser -D -s /bin/sh " + username, timeout=25, daemon_prefix=dp)
    if rc != 0:
        raise RuntimeError("failed to create user %s: %s" % (username, (err or out or "")[-200:]))
    # 3) password for user + root (same one-time password the console shows)
    rc, out, err = sh(dp + ["exec", "-i", cname, "chpasswd"], input_text=("%s:%s\nroot:%s\n" % (username, password, password)), timeout=20)
    if rc != 0:
        raise RuntimeError("failed to set user password: " + (err or "")[-150:])
    # 4) sudoers: NOPASSWD ALL (so sudo -i goes straight to root from the web console / SSH)
    _oc_exec(cname, "mkdir -p /etc/sudoers.d && printf '%s\\n' '" + username + " ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/90-opencard-" + username + " && chmod 440 /etc/sudoers.d/90-opencard-" + username, timeout=15, daemon_prefix=dp)
    # 5) authorized_keys for the normal user
    if ssh_keys:
        keytext = "\n".join(ssh_keys) + "\n"
        _oc_exec(cname, "mkdir -p /home/" + username + "/.ssh && chmod 700 /home/" + username + "/.ssh && cat > /home/" + username + "/.ssh/authorized_keys && chmod 600 /home/" + username + "/.ssh/authorized_keys && chown -R " + username + ":" + username + " /home/" + username + "/.ssh", input_text=keytext, timeout=15, daemon_prefix=dp)
    # 6) PermitRootLogin no for live sshd + entrypoint (entrypoint rewrites sshd_config on every start)
    _oc_exec(cname, (
        "sed -i -E 's/^#?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config; "
        "grep -q '^PermitRootLogin' /etc/ssh/sshd_config || echo 'PermitRootLogin no' >> /etc/ssh/sshd_config; "
        "if [ -f /entrypoint.sh ]; then sed -i 's/PermitRootLogin yes/PermitRootLogin no/g' /entrypoint.sh; fi; "
        "for p in $(pidof sshd 2>/dev/null); do kill -HUP $p 2>/dev/null || true; done; echo SSH_PATCHED"
    ), timeout=20, daemon_prefix=dp)
    # 7) green prompt
    _oc_write_prompt(cname, daemon_prefix=dp)
    return {"ok": True, "username": username, "sudoInstalled": sudo_installed}


def create_instance(body):
    iid = str(body.get("id") or "").strip()
    name = str(body.get("name") or "").strip().lower()
    user_id = str(body.get("userId") or "").strip()
    domain = str(body.get("domain") or DEFAULT_DOMAIN).strip().lower()
    root_pw = body.get("rootPassword")
    if not ID_RE.match(iid):
        raise ValueError("invalid instance id")
    if not NAME_RE.match(name):
        raise ValueError("invalid instance name")
    if not DOMAIN_RE.match(domain):
        raise ValueError("invalid domain")
    if not isinstance(root_pw, str) or not (8 <= len(root_pw) <= 128) or not re.match(r"^[A-Za-z0-9!@#%^&*_.+-]+$", root_pw):
        raise ValueError("invalid rootPassword")
    try:
        ssh_port = int(body.get("sshPort"))
        http_port = int(body.get("httpPort"))
    except Exception:
        raise ValueError("invalid ports")
    if not (SSH_PORT_MIN <= ssh_port <= SSH_PORT_MAX):
        raise ValueError("sshPort out of range")
    if not (HTTP_PORT_MIN <= http_port <= HTTP_PORT_MAX):
        raise ValueError("httpPort out of range")
    try:
        cpu = float(body.get("cpu", 0.1))
        memory_mb = int(body.get("memoryMb", 256))
        memory_swap_mb = int(body.get("memorySwapMb", memory_mb))
        pids_limit = int(body.get("pidsLimit", 64))
        bandwidth = int(body.get("bandwidthMbps", 10))
        disk_mb = int(body.get("diskMb", 1024))
    except Exception:
        raise ValueError("invalid resource values")
    if not (0.05 <= cpu <= 1):
        raise ValueError("cpu out of range")
    if not (64 <= memory_mb <= 1024) or memory_swap_mb < memory_mb:
        raise ValueError("memory out of range")
    if not (16 <= pids_limit <= 512):
        raise ValueError("pidsLimit out of range")
    if not (1 <= bandwidth <= 100):
        raise ValueError("bandwidth out of range")
    if not (1024 <= disk_mb <= 10240):
        raise ValueError("diskMb out of range")
    disk_size_opt = ("%dG" % (disk_mb // 1024)) if disk_mb % 1024 == 0 else ("%dM" % disk_mb)
    # Storage tier: general free (1GB) instances go to the HDD pool (docker-hdd, /mnt/e/docker);
    # promo (5GB) and special gift (10GB) instances stay on the fast SSD pool (/var/lib/docker).
    use_hdd = disk_mb <= HDD_DISK_MAX_MB
    dp = hdd_docker() if use_hdd else ["docker"]
    net = HDD_NETWORK if use_hdd else NETWORK
    domain_enabled = body.get("domainEnabled") is not False
    subdomain = str(body.get("subdomain") or name).strip().lower()
    if not NAME_RE.match(subdomain):
        subdomain = name
    ipv6_addr = str(body.get("ipv6Address") or "").strip().lower()
    if not valid_ipv6_address(ipv6_addr):
        ipv6_addr = ""

    plan_slug = opencard_plan_slug(body)
    if body.get("bandwidthMbps") is None and plan_slug == VPN_PROXY_PLAN_SLUG:
        bandwidth = VPN_PROXY_BANDWIDTH_MBPS
    container_host = opencard_container_hostname(body)
    login_user = opencard_normalize_username(body.get("username") or name)
    cname = container_name(iid)
    if container_exists(cname):
        raise RuntimeError("container already exists")
    _bw_state_delete(iid)
    if use_hdd:
        if not hdd_pool_ready():
            raise RuntimeError("HDD storage pool (docker-hdd) is not available")
        ensure_hdd_network()
        rcI, _, _ = sh(hdd_docker() + ["image", "inspect", IMAGE], timeout=15)
        if rcI != 0:
            rcL, outL, errL = sh("docker save %s | docker -H %s load" % (IMAGE, HDD_DOCKER_HOST), timeout=180)
            if rcL != 0:
                raise RuntimeError("failed to copy image to HDD pool: " + ((errL or outL) or "")[-200:])
    # Port collision check: ss listeners + Docker published ports + a real socket bind probe.
    busy = host_busy_ports()
    for c in (ssh_port, http_port):
        if c in busy or not port_bindable_tcp(c):
            raise PortInUseError(c)
    if not use_hdd:
        ensure_network()
    cmd = dp + [
        "run", "-d", "--name", cname,
        "--hostname", container_host,
        "--network", net,
        "--cpus", str(cpu),
        "--memory", f"{memory_mb}m",
        "--memory-swap", f"{memory_swap_mb}m",
        "--pids-limit", str(pids_limit),
        # XFS pquota backing store on /var/lib/docker: hard cap on the container's writable layer
        # (default 1GB; accounts with the New Year 5GB promo get 5GB via diskMb=5120)
        "--storage-opt", "size=" + disk_size_opt,
        "--restart", "unless-stopped",
        "--label", f"opencard.cloud.instance={iid}",
        "--label", f"opencard.cloud.user={user_id}",
        "--label", f"opencard.cloud.name={name}",
        "--label", f"opencard.cloud.domain={domain}",
        "--label", f"opencard.cloud.ssh_port={ssh_port}",
        "--label", f"opencard.cloud.http_port={http_port}",
        "--label", f"opencard.cloud.domain_enabled={'true' if domain_enabled else 'false'}",
        "--label", f"opencard.cloud.subdomain={subdomain}",
        "--label", f"opencard.cloud.ipv6={ipv6_addr}",
        "--label", f"opencard.cloud.hostname={container_host}",
        "--label", f"opencard.cloud.login_user={login_user}",
        "--label", f"opencard.cloud.plan_slug={plan_slug}",
        "--label", f"opencard.cloud.bandwidth_mbps={bandwidth}",
        "-p", f"{ssh_port}:22",
        "-p", f"127.0.0.1:{http_port}:80",
        "-e", f"INSTANCE_NAME={name}",
        "-e", f"CLOUD_DOMAIN={domain}",
        IMAGE,
    ]
    rc, out, err = sh(cmd, timeout=90)
    if rc != 0:
        raise RuntimeError("docker run failed: " + (err or out)[-300:])
    # Set root password via stdin (never appears in process args or env)
    rc, _, err = sh(dp + ["exec", "-i", cname, "chpasswd"], input_text=f"root:{root_pw}\n", timeout=20)
    if rc != 0:
        sh(dp + ["rm", "-f", cname])
        raise RuntimeError("failed to set root password: " + err[-200:])
    ssh_keys = _clean_ssh_keys(body.get("sshPublicKeys") or body.get("sshKeys"))
    try:
        setup_new_instance_login(cname, login_user, root_pw, ssh_keys)
    except Exception as e:
        sh(dp + ["rm", "-f", cname])
        raise RuntimeError("failed to configure login user: " + str(e)[-200:])
    try:
        apply_container_hostname(iid, set_uts=False, daemon_prefix=dp)
    except Exception as e:  # noqa
        sys.stderr.write("[hostname] new instance %s failed: %s\n" % (iid, e))
    ssh_keys_ok = True
    if ssh_keys:
        rcK, _, errK = _write_authorized_keys(cname, ssh_keys)
        if rcK != 0:
            sys.stderr.write("[ssh-keys] inject failed for %s: %s\n" % (iid, (errK or "")[-200:]))
            ssh_keys_ok = False
    try:
        ip = container_ip(iid)
        if not ip:
            raise RuntimeError("container network address not found")
        with _PORTS_LOCK:
            _PORTS[iid] = []
            _WEB_PORTS[iid] = DEFAULT_WEB_PORT
        save_ports_state()
        if ipv6_addr:
            with _IPV6_LOCK:
                _IPV6[iid] = ipv6_addr
                save_ipv6_state()
            apply_instance_ipv6(iid)
        if domain_enabled:
            ok, err = write_nginx_conf(iid, subdomain, ip, DEFAULT_WEB_PORT, domain, body.get("domains") or [])
            if not ok:
                raise RuntimeError("nginx config test failed: " + err[-200:])
    except Exception as e:  # noqa
        sh(dp + ["rm", "-f", cname])
        remove_nginx_conf(iid)
        with _PORTS_LOCK:
            _PORTS.pop(iid, None)
            _WEB_PORTS.pop(iid, None)
        save_ports_state()
        raise RuntimeError("failed to configure nginx: " + str(e))
    tc_res = apply_tc(cname, bandwidth)
    ready = wait_web_ready(ip, DEFAULT_WEB_PORT, 8.0)
    traffic_ensure(iid)
    save_traffic_state()
    with _STORAGE_LOCK:
        _STORAGE[iid] = disk_mb
    save_storage_state()
    st = docker_status(cname)
    st["tc"] = tc_res
    st["httpReady"] = ready
    if bool(body.get("installUbuntuTools")):
        try:
            st2 = install_ubuntu_tools(iid)
            if st2:
                st = st2
            st["ubuntuToolsInstalled"] = True
        except Exception as e:  # noqa
            sys.stderr.write("[ubuntu-tools] auto install failed for %s: %s\n" % (iid, e))
            st["ubuntuToolsInstalled"] = False
            st["ubuntuToolsError"] = str(e)
    st["sshKeysInjected"] = len(ssh_keys) if ssh_keys_ok else 0
    st["ipv6Address"] = ipv6_addr or None
    st["domainEnabled"] = bool(domain_enabled)
    st["subdomain"] = subdomain if domain_enabled else None
    st["sshUser"] = login_user
    st["containerHostname"] = container_host
    return st


def wait_web_ready(host, web_port, timeout=8.0):
    """Wait until the container answers HTTP on its bridge IP and web port."""
    import urllib.request
    import urllib.error
    deadline = time.time() + timeout
    url = f"http://{host}:{int(web_port)}/"
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as r:
                if r.status:
                    return True
        except urllib.error.HTTPError:
            return True  # any HTTP response means the web app is listening
        except Exception:
            time.sleep(0.15)
    return False


def start_instance(iid, bandwidth=None):
    cname = container_name(iid)
    if not container_exists(cname):
        return None
    if is_traffic_suspended(iid):
        raise InstanceSuspendedError(SUSPEND_MSG)
    rc, out, err = sh(daemon_for(cname) + ["start", cname], timeout=45)
    if rc != 0:
        raise RuntimeError("docker start failed: " + (err or out)[-300:])
    try:
        apply_container_hostname(iid)
    except Exception as e:  # noqa
        sys.stderr.write("[hostname] start %s failed: %s\n" % (iid, e))
    bw = _coerce_bandwidth_mbps(bandwidth)
    if bw is None:
        bw = bandwidth_from_labels(cname)
    apply_tc(cname, bw)
    apply_instance_ipv6(iid)
    sync_port_rules(force=True)
    ip = container_ip(iid)
    if ip:
        wait_web_ready(ip, web_port_for(iid), 8.0)
    return docker_status(cname)


def stop_instance(iid):
    cname = container_name(iid)
    if not container_exists(cname):
        return None
    rc, out, err = sh(daemon_for(cname) + ["stop", "-t", "5", cname], timeout=45)
    if rc != 0:
        raise RuntimeError("docker stop failed: " + (err or out)[-300:])
    with _IPV6_LOCK:
        addr = _IPV6.get(iid)
    if addr:
        remove_instance_ipv6(iid, address=addr, drop_state=False)
    sync_port_rules(force=True)  # close forwarded ports while the instance is stopped
    return docker_status(cname)


def restart_instance(iid, bandwidth=None):
    cname = container_name(iid)
    if not container_exists(cname):
        return None
    if is_traffic_suspended(iid):
        raise InstanceSuspendedError(SUSPEND_MSG)
    rc, out, err = sh(daemon_for(cname) + ["restart", "-t", "5", cname], timeout=60)
    if rc != 0:
        raise RuntimeError("docker restart failed: " + (err or out)[-300:])
    try:
        apply_container_hostname(iid)
    except Exception as e:  # noqa
        sys.stderr.write("[hostname] restart %s failed: %s\n" % (iid, e))
    bw = _coerce_bandwidth_mbps(bandwidth)
    if bw is None:
        bw = bandwidth_from_labels(cname)
    apply_tc(cname, bw)
    apply_instance_ipv6(iid)
    sync_port_rules(force=True)
    ip = container_ip(iid)
    if ip:
        wait_web_ready(ip, web_port_for(iid), 8.0)
    return docker_status(cname)


def delete_instance(iid):
    cname = container_name(iid)
    existed = container_exists(cname)
    if existed:
        rc, out, err = sh(daemon_for(cname) + ["rm", "-f", cname], timeout=45)
        if rc != 0:
            raise RuntimeError("docker rm failed: " + (err or out)[-300:])
    remove_nginx_conf(iid)
    try:
        remove_instance_ipv6(iid)
    except Exception:
        pass
    try:
        _purge_archives_for_instance(iid)
    except Exception:
        pass
    with _TRAFFIC_LOCK:
        _TRAFFIC.pop(iid, None)
    save_traffic_state()
    _bw_state_delete(iid)
    with _PORTS_LOCK:
        had_ports = bool(_PORTS.pop(iid, None))
        _WEB_PORTS.pop(iid, None)
    with _UT_LOCK:
        _UT_STATE.pop(iid, None)
    save_ubuntu_tools_state()
    with _STORAGE_LOCK:
        _STORAGE.pop(iid, None)
    save_storage_state()
    sync_port_rules(force=True)
    save_ports_state()
    if had_ports:
        sys.stderr.write("[ports] cleaned up forwarded ports of deleted instance %s\n" % iid)
    return {"ok": True, "existed": existed}


_ARCHIVE_LOCK = threading.Lock()
_ARCHIVE_BUILDS = {}
_ARCHIVE_ACTIVE = 0


def prune_archives():
    """Remove expired archive files and metadata from the archive directory."""
    try:
        os.makedirs(ARCHIVE_DIR, exist_ok=True)
    except OSError:
        return
    now = time.time()
    try:
        names = os.listdir(ARCHIVE_DIR)
    except OSError:
        return
    for name in names:
        p = os.path.join(ARCHIVE_DIR, name)
        try:
            if os.path.isfile(p) and now - os.path.getmtime(p) > ARCHIVE_TTL_SEC + 60:
                os.remove(p)
        except OSError:
            pass


def _archive_rate_check(iid):
    now = time.time()
    with _ARCHIVE_LOCK:
        arr = [t for t in _ARCHIVE_BUILDS.get(iid, []) if now - t < ARCHIVE_RATE_WINDOW]
        if len(arr) >= ARCHIVE_RATE_MAX:
            raise ArchiveRateLimitError("파일 다운로드 요청이 너무 많아요. 잠시 후 다시 시도해 주세요.")
        arr.append(now)
        _ARCHIVE_BUILDS[iid] = arr


def _prune_empty_dirs(root):
    for cur, dirs, files in os.walk(root, topdown=False):
        if cur == root:
            continue
        try:
            if not os.listdir(cur):
                os.rmdir(cur)
        except OSError:
            pass


def _purge_archives_for_instance(iid):
    try:
        names = os.listdir(ARCHIVE_DIR)
    except OSError:
        return
    for name in names:
        if not name.endswith(".json"):
            continue
        p = os.path.join(ARCHIVE_DIR, name)
        try:
            with open(p, "r", encoding="utf-8") as f:
                meta = json.load(f)
            if meta.get("iid") == iid or meta.get("id") == iid:
                tok = name[:-5]
                for q in (p, os.path.join(ARCHIVE_DIR, tok + ".tar.gz")):
                    try:
                        os.remove(q)
                    except OSError:
                        pass
        except Exception:
            continue


def archive_instance(iid):
    """Create a .tar.gz of user-data paths from the stopped container (never starts it)."""
    global _ARCHIVE_ACTIVE
    cname = container_name(iid)
    meta = container_meta(cname)
    if meta is None:
        return None
    _archive_rate_check(iid)
    with _ARCHIVE_LOCK:
        if _ARCHIVE_ACTIVE >= 1:
            raise ArchiveRateLimitError("다른 파일 압축 요청을 처리 중이에요. 잠시 후 다시 시도해 주세요.")
        _ARCHIVE_ACTIVE += 1
    staging = None
    archive_path = None
    try:
        prune_archives()
        os.makedirs(ARCHIVE_DIR, exist_ok=True)
        try:
            os.chmod(ARCHIVE_DIR, 0o700)
        except OSError:
            pass
        token = secrets.token_hex(16)
        staging = os.path.join(ARCHIVE_DIR, ".staging-" + token)
        os.makedirs(staging, exist_ok=True)
        dp = daemon_for(cname)
        included = []
        for rel in ARCHIVE_USER_PATHS:
            dest = os.path.join(staging, rel)
            parent = os.path.dirname(dest)
            if parent:
                os.makedirs(parent, exist_ok=True)
            rc, out, err = sh(dp + ["cp", cname + ":/" + rel, dest], timeout=90)
            if rc == 0:
                included.append("/" + rel)
            else:
                try:
                    if os.path.isdir(dest) and not os.listdir(dest):
                        os.rmdir(dest)
                except OSError:
                    pass
        _prune_empty_dirs(staging)
        max_bytes = ARCHIVE_MAX_MB * 1024 * 1024
        rc, out, _ = sh(["du", "-sb", staging], timeout=30)
        total_bytes = 0
        if rc == 0 and out:
            try:
                total_bytes = int(out.split()[0])
            except (ValueError, IndexError):
                total_bytes = 0
        if total_bytes > max_bytes:
            raise ArchiveTooLargeError("내려받을 파일 크기(%.1f MB)가 최대 허용치(%d MB)를 초과해 다운로드할 수 없어요." % (total_bytes / 1048576.0, ARCHIVE_MAX_MB))
        try:
            with open(os.path.join(staging, "README-DOWNLOAD.txt"), "w", encoding="utf-8") as f:
                f.write("OpenCard Web Cloud — suspended instance file download\n")
                f.write("Instance: %s (%s)\n" % (meta.get("name") or iid, iid))
                f.write("Created: %s UTC\n" % iso_now())
                f.write("Included user-data paths: %s\n" % (", ".join(included) if included else "(none)"))
                f.write("This archive contains only user-data paths from the stopped container; system binaries were not copied.\n")
        except OSError:
            pass
        file_count = 0
        for _root, _dirs, files in os.walk(staging):
            file_count += len(files)
        safe_name = re.sub(r"[^a-z0-9-]+", "", (meta.get("name") or iid).lower()) or iid
        filename = "%s-files-%s.tar.gz" % (safe_name, time.strftime("%Y%m%d-%H%M%S"))
        archive_path = os.path.join(ARCHIVE_DIR, token + ".tar.gz")
        rc, out, err = sh(["tar", "-czf", archive_path, "-C", staging, "."], timeout=180)
        if rc != 0:
            raise RuntimeError("archive failed: " + ((err or out)[-200:]))
        size = os.path.getsize(archive_path)
        if size > max_bytes:
            raise ArchiveTooLargeError("압축된 파일 크기(%.1f MB)가 최대 허용치(%d MB)를 초과해 다운로드할 수 없어요." % (size / 1048576.0, ARCHIVE_MAX_MB))
        h = hashlib.sha256()
        with open(archive_path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        expires = time.time() + ARCHIVE_TTL_SEC
        res = {
            "ok": True, "id": iid, "name": meta.get("name") or "", "filename": filename,
            "sizeBytes": size, "sha256": h.hexdigest(), "downloadToken": token,
            "fileCount": file_count, "included": included,
            "expiresAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires)),
        }
        meta_out = dict(res)
        meta_out.update({"iid": iid, "createdAt": iso_now(), "expiresEpoch": expires})
        meta_path = os.path.join(ARCHIVE_DIR, token + ".json")
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump(meta_out, f, ensure_ascii=False)
        try:
            os.chmod(archive_path, 0o600)
            os.chmod(meta_path, 0o600)
        except OSError:
            pass
        return res
    except Exception:
        if archive_path:
            try:
                if os.path.exists(archive_path):
                    os.remove(archive_path)
            except OSError:
                pass
        raise
    finally:
        if staging:
            shutil.rmtree(staging, ignore_errors=True)
        with _ARCHIVE_LOCK:
            _ARCHIVE_ACTIVE = max(0, _ARCHIVE_ACTIVE - 1)


def get_archive(token):
    if not re.match(r"^[a-f0-9]{32}$", token or ""):
        return None
    meta_path = os.path.join(ARCHIVE_DIR, token + ".json")
    archive_path = os.path.join(ARCHIVE_DIR, token + ".tar.gz")
    try:
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
    except Exception:
        return None
    try:
        if float(meta.get("expiresEpoch") or 0) < time.time():
            for p in (meta_path, archive_path):
                try:
                    os.remove(p)
                except OSError:
                    pass
            return None
    except (TypeError, ValueError):
        return None
    if not os.path.isfile(archive_path):
        return None
    return archive_path, meta


def _container_upper_dir(cname):
    rc, out, _ = sh(daemon_for(cname) + ["inspect", cname, "--format", "{{.GraphDriver.Data.UpperDir}}"], timeout=15)
    if rc != 0:
        return None
    p = (out or "").strip()
    return p or None


def _project_id_of_path(path):
    rc, out, err = sh(["lsattr", "-pd", path], timeout=15)
    if rc != 0:
        raise RuntimeError("lsattr failed: " + ((err or out) or "")[-200:])
    m = re.match(r"^\s*(\d+)\s", out or "")
    if not m:
        raise RuntimeError("XFS project id not found")
    return int(m.group(1))


def _mountpoint_of(path):
    """Return the filesystem mount point that contains `path` (xfs_quota needs the mount point)."""
    best = "/"
    try:
        with open("/proc/mounts", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 2:
                    continue
                mp = parts[1].replace("\\040", " ")
                base = mp.rstrip("/") or "/"
                if (path == base or path.startswith(base + "/")) and len(base) >= len(best):
                    best = base
    except OSError:
        pass
    return best


def _storage_root_for(cname):
    """Filesystem mount point (xfs_quota target) that holds the container's writable layer."""
    return _mountpoint_of(HDD_DOCKER_ROOT) if daemon_for(cname) == hdd_docker() else _mountpoint_of("/var/lib/docker")


def _xfs_quota_report(projid, root="/var/lib/docker"):
    rc, out, _ = sh(["xfs_quota", "-x", "-c", "report -p -b", root], timeout=15)
    if rc != 0:
        return None
    for line in (out or "").splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == ("#%d" % projid):
            try:
                used_blocks, soft_blocks, hard_blocks = int(parts[1]), int(parts[2]), int(parts[3])
                return {"usedBytes": used_blocks * 1024, "softBytes": soft_blocks * 1024, "hardBytes": hard_blocks * 1024}
            except ValueError:
                return None
    return None


def _container_spec(cname):
    rc, out, _ = sh(daemon_for(cname) + ["inspect", cname, "--format",
                                         "{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}} {{.HostConfig.CpuQuota}} {{.HostConfig.CpuPeriod}} {{.HostConfig.MemorySwap}}"], timeout=15)
    if rc != 0:
        return None
    parts = (out or "").split()
    try:
        mem_bytes, nano, cq, cp, swap = int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3]), int(parts[4])
    except Exception:
        return None
    return {
        "memoryMb": int(mem_bytes // (1024 * 1024)) if mem_bytes > 0 else None,
        "memorySwapMb": int(swap // (1024 * 1024)) if swap > 0 else None,
        "ocpu": round(nano / 1e9, 2) if nano > 0 else (round(cq / cp, 3) if cq > 0 and cp > 0 else None),
    }


def resize_instance_resources(iid, disk_mb=None, memory_mb=None, ocpu=None):
    """Grow storage (XFS pquota), RAM (cgroup memory) and CPU (cgroup quota) of an existing container in place.

    - Storage: Docker applies --storage-opt size as an XFS pquota project limit on the container's
      overlay2 upper dir; raising it with xfs_quota applies immediately and survives docker restart.
    - RAM/CPU: docker update --memory/--memory-swap/--cpus applies live to the running cgroup.
    No container recreation or data copy is needed. Shrinking is refused.
    """
    cname = container_name(iid)
    if not container_exists(cname):
        return None
    spec = _container_spec(cname) or {}
    if disk_mb is not None:
        try:
            disk_mb = int(disk_mb)
        except Exception:
            raise ValueError("invalid diskMb")
        if not (1024 <= disk_mb <= 10240):
            raise ValueError("diskMb out of range (1024-10240)")
    if memory_mb is not None:
        try:
            memory_mb = int(memory_mb)
        except Exception:
            raise ValueError("invalid memoryMb")
        if not (128 <= memory_mb <= 4096):
            raise ValueError("memoryMb out of range (128-4096)")
        cur_mem = spec.get("memoryMb")
        if cur_mem and memory_mb < cur_mem:
            raise ValueError("memory shrink is not supported")
    if ocpu is not None:
        try:
            ocpu = round(float(ocpu), 2)
        except Exception:
            raise ValueError("invalid ocpu")
        if not (0.05 <= ocpu <= 1.0):
            raise ValueError("ocpu out of range (0.05-1.0)")
        cur_oc = spec.get("ocpu")
        if cur_oc and ocpu < cur_oc - 1e-9:
            raise ValueError("cpu shrink is not supported")
    projid = None
    fs_root = _storage_root_for(cname)
    if disk_mb is not None:
        with _STORAGE_LOCK:
            cur_state = _STORAGE.get(iid)
        if cur_state is not None and disk_mb < int(cur_state):
            raise ValueError("storage shrink is not supported")
        upper = _container_upper_dir(cname)
        if not upper or not os.path.isdir(upper):
            raise RuntimeError("container writable layer not found")
        projid = _project_id_of_path(upper)
        qrep = _xfs_quota_report(projid, fs_root)
        if qrep and qrep.get("hardBytes") and disk_mb * 1024 * 1024 < qrep["hardBytes"]:
            raise ValueError("storage shrink is not supported")
        size = ("%dG" % (disk_mb // 1024)) if disk_mb % 1024 == 0 else ("%dM" % disk_mb)
        rc, out, err = sh(["xfs_quota", "-x", "-c", "limit -p bhard=%s bsoft=%s %d" % (size, size, projid), fs_root], timeout=20)
        qafter = _xfs_quota_report(projid, fs_root)
        if rc != 0 or not qafter or int(qafter.get("hardBytes") or 0) < disk_mb * 1024 * 1024:
            raise RuntimeError("xfs_quota limit failed: " + ((err or out) or "")[-200:])
        with _STORAGE_LOCK:
            _STORAGE[iid] = disk_mb
        save_storage_state()
    upd = daemon_for(cname) + ["update"]
    upd_flags = 0
    if memory_mb is not None:
        upd += ["--memory", "%dm" % memory_mb, "--memory-swap", "%dm" % memory_mb]
        upd_flags += 1
    if ocpu is not None:
        upd += ["--cpus", ("%g" % ocpu)]
        upd_flags += 1
    if upd_flags:
        upd.append(cname)
        rc, out, err = sh(upd, timeout=20)
        if rc != 0:
            raise RuntimeError("docker update failed: " + ((err or out) or "")[-200:])
    st = docker_status(cname)
    if disk_mb is not None:
        st["diskMb"] = disk_mb
        st["storage"] = {"projectId": projid, "diskMb": disk_mb, "quota": _xfs_quota_report(projid, fs_root)}
    return st


def resize_instance_storage(iid, disk_mb):
    return resize_instance_resources(iid, disk_mb=disk_mb)


def exec_command(iid, command):
    cname = container_name(iid)
    meta = container_meta(cname)
    if meta is None:
        return None
    if not meta["running"]:
        raise RuntimeError("instance is not running")
    if not isinstance(command, str) or not command.strip() or len(command) > 4000:
        raise ValueError("invalid command")
    try:
        login_user = container_login_user(cname)
        ec = daemon_for(cname) + ["exec"]
        if login_user:
            ec += ["-u", login_user, "-e", "HOME=/home/" + login_user, "-w", "/home/" + login_user]
        ec += [cname, "/bin/sh", "-c", command]
        p = subprocess.run(ec, capture_output=True, text=True, timeout=20)
        out, err, rc = p.stdout or "", p.stderr or "", p.returncode
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or "") if isinstance(e.stdout, str) else ""
        err = ((e.stderr or "") if isinstance(e.stderr, str) else "") + "\n[timeout] 20\ucd08 \uc548\uc5d0 \ub05d\ub098\uc9c0 \uc54a\uc544 \uc911\ub2e8\ud588\uc5b4\uc694."
        rc = 124
    limit = 65536
    truncated = False
    if len(out) > limit:
        out = out[:limit]; truncated = True
    if len(err) > limit:
        err = err[:limit]; truncated = True
    output = out + (("\n" if out and err else "") + err if err else "")
    if len(output) > limit:
        output = output[:limit]; truncated = True
    return {"stdout": out, "stderr": err, "exitCode": rc, "output": output, "truncated": truncated}


def container_logs(iid, tail=100):
    cname = container_name(iid)
    if not container_exists(cname):
        return None
    try:
        p = subprocess.run(daemon_for(cname) + ["logs", "--tail", str(tail), "--timestamps", cname],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
        txt = (p.stdout or b"").decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        txt = "[timeout] docker logs"
    limit = 131072
    truncated = len(txt) > limit
    return {"logs": txt[:limit], "truncated": truncated}


def reset_root_password(iid, root_pw):
    cname = container_name(iid)
    meta = container_meta(cname)
    if meta is None:
        return None
    if not meta["running"]:
        raise RuntimeError("instance is not running")
    if not isinstance(root_pw, str) or not (8 <= len(root_pw) <= 128) or not re.match(r"^[A-Za-z0-9!@#%^&*_.+-]+$", root_pw):
        raise ValueError("invalid rootPassword")
    login_user = container_login_user(cname)
    payload = f"root:{root_pw}\n" + ((f"{login_user}:{root_pw}\n") if login_user else "")
    rc, _, err = sh(daemon_for(cname) + ["exec", "-i", cname, "chpasswd"], input_text=payload, timeout=20)
    if rc != 0:
        raise RuntimeError("failed to set root password: " + err[-200:])
    return {"ok": True}


SSH_KEY_LINE_RE = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|"
    r"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/=]{20,}(\s+[^\r\n]{1,160})?$"
)


def _clean_ssh_keys(keys):
    if keys is None:
        return []
    if not isinstance(keys, list):
        raise ValueError("sshPublicKeys must be a list")
    out = []
    for k in keys:
        if not isinstance(k, str):
            continue
        line = k.strip()
        if not line or len(line) > 2048 or "\n" in line or "\r" in line:
            raise ValueError("invalid ssh public key line")
        if not SSH_KEY_LINE_RE.match(line):
            raise ValueError("invalid ssh public key format")
        if line not in out:
            out.append(line)
    if len(out) > 20:
        raise ValueError("too many ssh keys")
    return out


def _write_authorized_keys(cname, keys):
    content = ("\n".join(keys) + "\n") if keys else ""
    rc, out, err = sh(
        daemon_for(cname) + ["exec", "-i", cname, "/bin/sh", "-c",
         "mkdir -p /root/.ssh && chmod 700 /root/.ssh && cat > /root/.ssh/authorized_keys && "
         "chmod 600 /root/.ssh/authorized_keys && chown -R root:root /root/.ssh"],
        input_text=content, timeout=20
    )
    if rc == 0:
        login_user = container_login_user(cname)
        if login_user:
            _oc_exec(cname, "mkdir -p /home/" + login_user + "/.ssh && chmod 700 /home/" + login_user + "/.ssh && cat > /home/" + login_user + "/.ssh/authorized_keys && chmod 600 /home/" + login_user + "/.ssh/authorized_keys && chown -R " + login_user + ":" + login_user + " /home/" + login_user + "/.ssh", input_text=content, timeout=15)
    return rc, out, err


def set_instance_ssh_keys(iid, keys):
    cname = container_name(iid)
    meta = container_meta(cname)
    if meta is None:
        return None
    if not meta["running"]:
        raise RuntimeError("instance is not running")
    cleaned = _clean_ssh_keys(keys)
    rc, _, err = _write_authorized_keys(cname, cleaned)
    if rc != 0:
        raise RuntimeError("failed to write authorized_keys: " + (err or "")[-200:])
    return {"ok": True, "count": len(cleaned), "keys": len(cleaned), "sshKeysInjected": len(cleaned)}


def _coerce_bandwidth_mbps(value):
    """Return an int Mbps in [1, 100], or None for invalid input (bools rejected)."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        v = value
    elif isinstance(value, float):
        if not value.is_integer():
            return None
        v = int(value)
    elif isinstance(value, str):
        s = value.strip()
        if not re.match(r"^\d{1,3}$", s):
            return None
        v = int(s)
    else:
        return None
    if BANDWIDTH_MIN_MBPS <= v <= BANDWIDTH_MAX_MBPS:
        return v
    return None


def load_bandwidth_state():
    """Load persisted per-instance bandwidth overrides/exemption metadata."""
    global _BANDWIDTH_STATE_LOADED
    with _BANDWIDTH_LOCK:
        _BANDWIDTH_STATE.clear()
        _BANDWIDTH_STATE_LOADED = True
    try:
        with open(BANDWIDTH_STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return
    except Exception as e:  # noqa
        sys.stderr.write("bandwidth state load failed: %s\n" % e)
        return
    insts = data.get("instances") if isinstance(data, dict) else None
    if not isinstance(insts, dict):
        insts = data if isinstance(data, dict) else {}
    with _BANDWIDTH_LOCK:
        for iid, rec in insts.items():
            if not ID_RE.match(str(iid)):
                continue
            if isinstance(rec, dict):
                e = {}
                mbps = _coerce_bandwidth_mbps(rec.get("bandwidthMbps"))
                if mbps is not None:
                    e["bandwidthMbps"] = mbps
                if isinstance(rec.get("vpnProxyApproved"), bool):
                    e["vpnProxyApproved"] = rec["vpnProxyApproved"]
                slug = rec.get("planSlug")
                if isinstance(slug, str) and slug.strip():
                    e["planSlug"] = re.sub(r"[^a-z0-9-]", "-", slug.strip().lower()).strip("-")[:32]
                if rec.get("updatedAt"):
                    e["updatedAt"] = rec["updatedAt"]
                if e:
                    _BANDWIDTH_STATE[str(iid)] = e
            else:
                mbps = _coerce_bandwidth_mbps(rec)
                if mbps is not None:
                    _BANDWIDTH_STATE[str(iid)] = {"bandwidthMbps": mbps}


def save_bandwidth_state():
    with _BANDWIDTH_LOCK:
        data = {"version": 1, "instances": {k: dict(v) for k, v in _BANDWIDTH_STATE.items()}}
    try:
        d = os.path.dirname(BANDWIDTH_STATE_FILE)
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        tmp = BANDWIDTH_STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, BANDWIDTH_STATE_FILE)
    except Exception as e:  # noqa
        sys.stderr.write("bandwidth state save failed: %s\n" % e)


def _bw_ensure_loaded():
    if not _BANDWIDTH_STATE_LOADED:
        load_bandwidth_state()


def _bw_state_get(iid):
    _bw_ensure_loaded()
    with _BANDWIDTH_LOCK:
        rec = _BANDWIDTH_STATE.get(str(iid or ""))
        return dict(rec) if isinstance(rec, dict) else {}


def _bw_state_delete(iid):
    _bw_ensure_loaded()
    with _BANDWIDTH_LOCK:
        existed = str(iid or "") in _BANDWIDTH_STATE
        if existed:
            _BANDWIDTH_STATE.pop(str(iid), None)
    if existed:
        save_bandwidth_state()
    return existed


def _bw_state_update(iid, mbps, vpn_proxy_approved=None, plan_slug=None):
    _bw_ensure_loaded()
    with _BANDWIDTH_LOCK:
        rec = dict(_BANDWIDTH_STATE.get(str(iid)) or {})
        rec["bandwidthMbps"] = int(mbps)
        if isinstance(vpn_proxy_approved, bool):
            rec["vpnProxyApproved"] = vpn_proxy_approved
            rec["planSlug"] = VPN_PROXY_PLAN_SLUG if vpn_proxy_approved else "nano"
        elif isinstance(plan_slug, str) and plan_slug.strip():
            rec["planSlug"] = re.sub(r"[^a-z0-9-]", "-", plan_slug.strip().lower()).strip("-")[:32]
        rec["updatedAt"] = iso_now()
        _BANDWIDTH_STATE[str(iid)] = rec
    save_bandwidth_state()
    return dict(rec)


def container_labels(cname):
    """Return the container's Docker labels dict (empty on any error)."""
    rc, out, _ = sh(daemon_for(cname) + ["inspect", "-f", "{{json .Config.Labels}}", cname], timeout=10)
    if rc != 0 or not out:
        return {}
    for ln in str(out).splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            labels = json.loads(ln)
        except Exception:
            continue
        if isinstance(labels, dict):
            return labels
    return {}


def bandwidth_from_labels(cname):
    """Resolve the instance bandwidth cap in Mbps.

    Precedence: persisted per-instance override (POST /instances/:id/bandwidth) >
    explicit opencard.cloud.bandwidth_mbps label > plan default (nano-vpn-proxy = 5,
    every other plan including plain nano = 10).
    """
    labels = container_labels(cname)
    iid = str(labels.get("opencard.cloud.instance") or "").strip()
    if not iid and cname and str(cname).startswith("oc-"):
        iid = str(cname)[3:]
    rec = _bw_state_get(iid) if iid else {}
    v = _coerce_bandwidth_mbps(rec.get("bandwidthMbps"))
    if v is not None:
        return v
    v = _coerce_bandwidth_mbps(labels.get("opencard.cloud.bandwidth_mbps"))
    if v is not None:
        return v
    slug = str(labels.get("opencard.cloud.plan_slug") or "").strip().lower()
    if slug == VPN_PROXY_PLAN_SLUG:
        return VPN_PROXY_BANDWIDTH_MBPS
    if (rec.get("vpnProxyApproved") is True
            and str(rec.get("planSlug") or "").strip().lower() == VPN_PROXY_PLAN_SLUG):
        return VPN_PROXY_BANDWIDTH_MBPS
    return DEFAULT_BANDWIDTH_MBPS


def is_vpn_proxy_exempt(cname):
    """True only for an approved standalone nano VPN/Proxy instance.

    Sources (aligned with the control-plane contract):
      - container label opencard.cloud.plan_slug=nano-vpn-proxy, or
      - persisted explicit approval metadata from POST /instances/:id/bandwidth
        (planSlug=nano-vpn-proxy, vpnProxyApproved=true) for linked instances whose
        original label is 'nano'.
    An explicit revocation (vpnProxyApproved=false) always disables the exemption.
    """
    labels = container_labels(cname)
    iid = str(labels.get("opencard.cloud.instance") or "").strip()
    if not iid and cname and str(cname).startswith("oc-"):
        iid = str(cname)[3:]
    rec = _bw_state_get(iid) if iid else {}
    if rec.get("vpnProxyApproved") is False:
        return False
    if str(labels.get("opencard.cloud.plan_slug") or "").strip().lower() == VPN_PROXY_PLAN_SLUG:
        return True
    if (rec.get("vpnProxyApproved") is True
            and str(rec.get("planSlug") or "").strip().lower() == VPN_PROXY_PLAN_SLUG):
        return True
    return False


def set_instance_bandwidth(iid, bandwidth_mbps, vpn_proxy_approved=None, plan_slug=None):
    """Apply and persist a bandwidth change for one instance (control-plane hook).

    Returns None when the instance does not exist; raises ValueError on an invalid value.
    """
    mbps = _coerce_bandwidth_mbps(bandwidth_mbps)
    if mbps is None:
        raise ValueError("bandwidthMbps must be an integer between %d and %d" % (BANDWIDTH_MIN_MBPS, BANDWIDTH_MAX_MBPS))
    cname = container_name(iid)
    if not container_exists(cname):
        return None
    running = bool(container_is_running(iid))
    rec = _bw_state_update(iid, mbps, vpn_proxy_approved=vpn_proxy_approved, plan_slug=plan_slug)
    res = {
        "ok": True, "id": iid, "bandwidthMbps": mbps,
        "running": running, "applied": True, "pending": not running,
        "vpnProxyExempt": bool(is_vpn_proxy_exempt(cname)),
        "vpnProxyApproved": rec.get("vpnProxyApproved") if isinstance(rec.get("vpnProxyApproved"), bool) else None,
        "planSlug": rec.get("planSlug") or None,
    }
    if running:
        tc_res = apply_tc(cname, mbps)
        res["tc"] = tc_res
        if not tc_res.get("applied"):
            res["applied"] = False
            errs = tc_res.get("errors")
            res["error"] = ((errs[0] if isinstance(errs, list) and errs else "") or tc_res.get("error") or "tc apply failed")
            if isinstance(errs, list) and errs:
                res["errors"] = errs
    return res


class Handler(BaseHTTPRequestHandler):
    server_version = "OpenCardCloudAgent/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # concise logs without headers/tokens
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, code, obj):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_archive(self, path, meta):
        size = os.path.getsize(path)
        fname = re.sub(r"[^A-Za-z0-9._-]+", "_", str(meta.get("filename") or "instance-files.tar.gz"))
        self.send_response(200)
        self.send_header("Content-Type", "application/gzip")
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % fname)
        self.send_header("Content-Length", str(size))
        self.send_header("X-Archive-SHA256", str(meta.get("sha256") or ""))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            with open(path, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _authed(self):
        if not TOKEN:
            return False
        h = self.headers.get("Authorization", "")
        m = re.match(r"^Bearer\s+(\S+)$", h)
        if not m:
            return False
        return hmac.compare_digest(m.group(1), TOKEN)

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            n = 0
        if n <= 0:
            return {}
        if n > 64 * 1024:
            raise ValueError("body too large")
        raw = self.rfile.read(n)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self):
        p = urlparse(self.path).path.rstrip("/") or "/"
        if p == "/health":
            rc, out, _ = sh(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=10)
            rcH, outH, _ = sh(hdd_docker() + ["info", "--format", "{{.ServerVersion}}"], timeout=10)
            rc2, addrs, _ = sh(["ip", "-4", "-o", "addr", "show", "dev", "warp"])
            rc3, names, _ = sh(["docker", "ps", "-a", "--filter", "label=opencard.cloud.instance", "--format", "{{.Names}}"])
            rc4, names_h, _ = sh(hdd_docker() + ["ps", "-a", "--filter", "label=opencard.cloud.instance", "--format", "{{.Names}}"])
            return self._send(200, {
                "ok": True, "service": "opencard-cloud-agent", "docker": rc == 0,
                "dockerVersion": out if rc == 0 else None,
                "containers": len([x for x in names.splitlines() if x.strip()]) + (len([x for x in names_h.splitlines() if x.strip()]) if rc4 == 0 else 0),
                "hddPool": {"ok": rcH == 0, "dockerVersion": outH if rcH == 0 else None,
                            "dataRoot": HDD_DOCKER_ROOT, "network": HDD_NETWORK,
                            "containers": len([x for x in names_h.splitlines() if x.strip()]) if rc4 == 0 else None},
                "warp": {"up": rc2 == 0 and "inet" in addrs},
                "trafficMonitor": dict(_MONITOR_INFO),
                "portRules": sum(len(v) for v in _PORTS.values()),
                "time": int(time.time()),
            })
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        if p == "/instances":
            rc, out, _ = sh(["docker", "ps", "-a", "--filter", "label=opencard.cloud.instance",
                             "--format", '{{.Label "opencard.cloud.instance"}}'])
            rcH, outH, _ = sh(hdd_docker() + ["ps", "-a", "--filter", "label=opencard.cloud.instance",
                                              "--format", '{{.Label "opencard.cloud.instance"}}'])
            ids = []
            for line in (out if rc == 0 else "").splitlines() + (outH if rcH == 0 else "").splitlines():
                x = line.strip()
                if x and x not in ids:
                    ids.append(x)
            items = []
            for iid in ids:
                items.append(docker_status(container_name(iid)))
            return self._send(200, {"instances": items})
        m = re.match(r"^/instances/([a-z0-9]+)/status$", p)
        if m:
            iid = m.group(1)
            if not ID_RE.match(iid):
                return self._send(400, {"error": "invalid id"})
            return self._send(200, docker_status(container_name(iid)))
        if p == "/ipv6":
            with _IPV6_LOCK:
                return self._send(200, {"ok": True, "prefix": IPV6_PREFIX_STR, "assignments": dict(_IPV6)})
        if p == "/used-ports":
            busy = sorted(x for x in host_busy_ports()
                          if (SSH_PORT_MIN <= x <= SSH_PORT_MAX) or (HTTP_PORT_MIN <= x <= HTTP_PORT_MAX))
            return self._send(200, {"ok": True, "ports": busy,
                                    "sshRange": [SSH_PORT_MIN, SSH_PORT_MAX],
                                    "httpOffset": HTTP_PORT_MIN - SSH_PORT_MIN})
        if p == "/traffic":
            with _TRAFFIC_LOCK:
                ids = list(_TRAFFIC.keys())
            items = []
            for iid in ids:
                t = traffic_public(iid) or {}
                it = {"id": iid}
                it.update(t)
                items.append(it)
            return self._send(200, {"instances": items, "monitor": dict(_MONITOR_INFO)})
        m = re.match(r"^/instances/([a-z0-9]+)/traffic$", p)
        if m:
            iid = m.group(1)
            if not ID_RE.match(iid):
                return self._send(400, {"error": "invalid id"})
            t = traffic_public(iid)
            if t is None:
                if not container_exists(container_name(iid)):
                    return self._send(404, {"error": "instance not found"})
                t = traffic_ensure(iid)
                t = traffic_public(iid)
            return self._send(200, {"id": iid, "traffic": t})
        m = re.match(r"^/archives/([a-f0-9]{32})$", p)
        if m:
            got = get_archive(m.group(1))
            if not got:
                return self._send(404, {"error": "archive not found or expired"})
            return self._send_archive(got[0], got[1])
        m = re.match(r"^/instances/([a-z0-9]+)/logs$", p)
        if m:
            iid = m.group(1)
            if not ID_RE.match(iid):
                return self._send(400, {"error": "invalid id"})
            qs = urlparse(self.path).query
            tail = 100
            for kv in qs.split("&"):
                if kv.startswith("tail="):
                    try:
                        tail = max(1, min(500, int(kv.split("=", 1)[1])))
                    except ValueError:
                        tail = 100
            r = container_logs(iid, tail)
            if r is None:
                return self._send(404, {"error": "instance not found"})
            return self._send(200, r)
        m = re.match(r"^/instances/([a-z0-9]+)/ports$", p)
        if m:
            iid = m.group(1)
            if not ID_RE.match(iid):
                return self._send(400, {"error": "invalid id"})
            if not container_exists(container_name(iid)):
                return self._send(404, {"error": "instance not found"})
            return self._send(200, {"ok": True, "id": iid, "ip": container_ip(iid),
                                    "running": container_is_running(iid), "webPort": web_port_for(iid),
                                    "range": {"min": PORT_MIN, "max": PORT_MAX},
                                    "ports": port_rules_for(iid)})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        p = urlparse(self.path).path.rstrip("/") or "/"
        try:
            if p == "/instances":
                body = self._body()
                st = create_instance(body)
                return self._send(201, st)
            m = re.match(r"^/instances/([a-z0-9]+)/(start|stop|restart)$", p)
            if m:
                iid, action = m.group(1), m.group(2)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                try:
                    if action == "start":
                        st = start_instance(iid)
                    elif action == "stop":
                        st = stop_instance(iid)
                    else:
                        st = restart_instance(iid)
                except InstanceSuspendedError as e:
                    return self._send(403, {"error": "instance_suspended", "message": str(e), "traffic": traffic_public(iid)})
                if st is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, st)
            m = re.match(r"^/instances/([a-z0-9]+)/bandwidth$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                body = self._body()
                res = set_instance_bandwidth(
                    iid, body.get("bandwidthMbps"),
                    vpn_proxy_approved=body.get("vpnProxyApproved"),
                    plan_slug=body.get("planSlug"),
                )
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                sys.stderr.write("[bandwidth] %s -> %sMbps applied=%s pending=%s exempt=%s\n" % (
                    iid, res.get("bandwidthMbps"), res.get("applied"), res.get("pending"), res.get("vpnProxyExempt")))
                return self._send(200, res)
            m = re.match(r"^/instances/([a-z0-9]+)/archive$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                try:
                    res = archive_instance(iid)
                except ArchiveRateLimitError as e:
                    return self._send(429, {"error": str(e), "code": "rate_limited"})
                except ArchiveTooLargeError as e:
                    return self._send(413, {"error": str(e), "code": "archive_too_large"})
                except ConflictError as e:
                    return self._send(409, {"error": str(e)})
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, res)
            m = re.match(r"^/instances/([a-z0-9]+)/clear-flag$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                t = clear_traffic_flag(iid)
                if t is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, {"ok": True, "traffic": t})
            if p == "/ipv6/sync":
                body = self._body()
                assignments = body.get("assignments") if isinstance(body.get("assignments"), dict) else {}
                return self._send(200, sync_ipv6_assignments(assignments))
            m = re.match(r"^/instances/([a-z0-9]+)/ipv6$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                body = self._body()
                res = set_instance_ipv6(iid, body.get("address"))
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, res)
            m = re.match(r"^/instances/([a-z0-9]+)/domains$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                body = self._body()
                domains = body.get("domains") if isinstance(body.get("domains"), list) else []
                res = set_custom_domains(iid, domains)
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, res)
            m = re.match(r"^/instances/([a-z0-9]+)/exec$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                body = self._body()
                command = body.get("command")
                try:
                    res = exec_command(iid, command)
                except RuntimeError as e:
                    return self._send(409, {"error": str(e)})
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, res)
            m = re.match(r"^/instances/([a-z0-9]+)/reset-password$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                body = self._body()
                try:
                    res = reset_root_password(iid, body.get("rootPassword"))
                except RuntimeError as e:
                    return self._send(409, {"error": str(e)})
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, res)
            m = re.match(r"^/instances/([a-z0-9]+)/install-ubuntu-tools$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                try:
                    res = install_ubuntu_tools(iid)
                except RuntimeError as e:
                    return self._send(409, {"error": str(e)})
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, res)
            m = re.match(r"^/instances/([a-z0-9]+)/uninstall-ubuntu-tools$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                try:
                    res = uninstall_ubuntu_tools(iid)
                except RuntimeError as e:
                    return self._send(409, {"error": str(e)})
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, res)
            m = re.match(r"^/instances/([a-z0-9]+)/ssh-keys$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                body = self._body()
                try:
                    res = set_instance_ssh_keys(iid, body.get("keys"))
                except RuntimeError as e:
                    return self._send(409, {"error": str(e)})
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, res)
            m = re.match(r"^/instances/([a-z0-9]+)/ports$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                body = self._body()
                res = add_instance_port(iid, body)
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(201, dict(res, ok=True))
            m = re.match(r"^/instances/([a-z0-9]+)/resources$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                body = self._body()
                try:
                    res = resize_instance_resources(iid, disk_mb=body.get("diskMb"), memory_mb=body.get("memoryMb"), ocpu=body.get("ocpu"))
                except RuntimeError as e:
                    return self._send(409, {"error": str(e)})
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, res)
            m = re.match(r"^/instances/([a-z0-9]+)/storage$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                body = self._body()
                try:
                    res = resize_instance_storage(iid, body.get("diskMb"))
                except RuntimeError as e:
                    return self._send(409, {"error": str(e)})
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, res)
            m = re.match(r"^/instances/([a-z0-9]+)/web-port$", p)
            if m:
                iid = m.group(1)
                if not ID_RE.match(iid):
                    return self._send(400, {"error": "invalid id"})
                body = self._body()
                res = set_instance_web_port(iid, body.get("webPort"))
                if res is None:
                    return self._send(404, {"error": "instance not found"})
                return self._send(200, res)
            return self._send(404, {"error": "not found"})
        except PortInUseError as e:
            return self._send(409, {"error": str(e), "code": "port_in_use", "port": e.port})
        except ConflictError as e:
            return self._send(409, {"error": str(e)})
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:  # noqa
            traceback.print_exc()
            return self._send(500, {"error": str(e)})

    def do_DELETE(self):
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        p = urlparse(self.path).path.rstrip("/") or "/"
        m = re.match(r"^/instances/([a-z0-9]+)/ports/([a-z0-9]+)$", p)
        if m:
            iid, port_id = m.group(1), m.group(2)
            if not ID_RE.match(iid):
                return self._send(400, {"error": "invalid id"})
            try:
                res = remove_instance_port(iid, port_id)
                return self._send(200, dict(res, ok=True))
            except Exception as e:  # noqa
                traceback.print_exc()
                return self._send(500, {"error": str(e)})
        m = re.match(r"^/instances/([a-z0-9]+)$", p)
        if m:
            iid = m.group(1)
            if not ID_RE.match(iid):
                return self._send(400, {"error": "invalid id"})
            try:
                return self._send(200, delete_instance(iid))
            except Exception as e:  # noqa
                traceback.print_exc()
                return self._send(500, {"error": str(e)})
        return self._send(404, {"error": "not found"})


def main():
    if not TOKEN or len(TOKEN) < 16:
        sys.stderr.write("AGENT_TOKEN is missing or too short\n")
        sys.exit(1)
    # Best-effort: make sure Docker network exists at boot
    try:
        ensure_network()
    except Exception as e:  # noqa
        sys.stderr.write("network ensure failed: %s\n" % e)
    load_traffic_state()
    load_bandwidth_state()
    load_proxy_hash_db(force=True)
    load_ports_state()
    load_ubuntu_tools_state()
    load_storage_state()
    load_ipv6_state()
    try:
        sync_port_rules(force=True)
    except Exception as e:  # noqa
        sys.stderr.write("ports initial sync failed: %s\n" % e)
    try:
        reconcile_ipv6_all()
    except Exception as e:  # noqa
        sys.stderr.write("ipv6 initial reconcile failed: %s\n" % e)
    try:
        n = reconcile_hostname_all()
        sys.stderr.write("[hostname] initial reconcile applied to %d container(s)\n" % n)
    except Exception as e:  # noqa
        sys.stderr.write("hostname initial reconcile failed: %s\n" % e)
    threading.Thread(target=monitor_loop, name="traffic-monitor", daemon=True).start()
    srv = ThreadingHTTPServer((LISTEN, PORT), Handler)
    srv.daemon_threads = True
    sys.stderr.write("opencard-cloud-agent listening on %s:%d\n" % (LISTEN, PORT))
    srv.serve_forever()


if __name__ == "__main__":
    main()

