#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenCard Web Cloud — proxy/VPN engine executable SHA-256 database builder.

Collects SHA-256 hashes of official Linux x86_64/amd64 (and musl/Alpine) binaries
for the proxy/VPN engines prohibited by OpenCard Cloud Terms Article 5, and writes
a JSON database consumed by the host agent (`/opt/opencard-cloud-agent/agent.py`).

Privacy: only public release archives are downloaded from official upstream
sources; no container or user data is ever read here. The agent later compares
the SHA-256 of `/proc/<pid>/exe` against this list.

Usage:
    python3 update-proxy-hashes.py [--output /opt/opencard-cloud-agent/proxy-hashes.json]
                                   [--cache-dir DIR] [--latest] [--allow-stale]

Failures never overwrite a valid existing database: the new DB is written to a
temp file and atomically renamed only when at least one entry was collected and
every program has entries (unless --allow-partial).
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

COLLECTOR = "opencard-proxy-hash-db/2.0"
UA = "opencard-proxy-hash-db/2.0 (official release hash list for OpenCard Cloud)"
GITHUB_API = "https://api.github.com"

# ---------------------------------------------------------------------------
# Upstream source definitions (must stay consistent with PROXY_PROCESS_NAMES
# in agent.py and Terms Article 5).
# ---------------------------------------------------------------------------
GITHUB_SOURCES = [
    {
        "program": "xray", "repo": "XTLS/Xray-core", "max_releases": 3, "stable_only": True,
        "asset_re": r"^Xray-linux-64\.zip$", "binary": "xray", "libc": "static",
    },
    {
        "program": "v2ray", "repo": "v2fly/v2ray-core", "max_releases": 3, "stable_only": True,
        "asset_re": r"^v2ray-linux-64\.zip$", "binary": "v2ray", "libc": "static",
    },
    {
        "program": "sing-box", "repo": "SagerNet/sing-box", "max_releases": 3, "stable_only": True,
        "asset_re": r"^sing-box-.*-linux-amd64(?:-(?:glibc|musl))?\.tar\.gz$", "binary": "sing-box",
    },
    {
        # Hysteria v2 (current, binary name `hysteria`) — tags app/v2.*
        "program": "hysteria", "repo": "apernet/hysteria", "max_releases": 2, "stable_only": True,
        "tag_prefix": "app/v2", "asset_re": r"^hysteria-linux-amd64(?:-avx)?$", "raw": True,
        "binary": "hysteria", "libc": "static", "checksum_asset": r"^hashes\.txt$",
    },
    {
        # Hysteria v1 (legacy tag v1.3.5, binary name `hysteria`)
        "program": "hysteria", "repo": "apernet/hysteria", "fixed_tags": ["v1.3.5"], "stable_only": True,
        "asset_re": r"^hysteria-linux-amd64(?:-avx)?$", "raw": True,
        "binary": "hysteria", "libc": "static", "checksum_asset": r"^hashes\.txt$",
    },
    {
        "program": "mihomo", "repo": "MetaCubeX/mihomo", "max_releases": 2, "stable_only": True,
        "asset_re": r"^mihomo-linux-amd64(?:-compatible|-v[123])?-v[0-9][0-9.]*\.gz$", "gzip_single": True,
        "binary": "mihomo", "libc": "static",
    },
    {
        "program": "frps", "repo": "fatedier/frp", "max_releases": 3, "stable_only": True,
        "asset_re": r"^frp_.*_linux_amd64\.tar\.gz$", "binary": "frps", "libc": "static",
    },
    {
        "program": "ssserver", "repo": "shadowsocks/shadowsocks-rust", "max_releases": 3, "stable_only": True,
        "asset_re": r"^shadowsocks-v.*\.x86_64-unknown-linux-(?:gnu|musl)\.tar\.xz$",
        "binaries": ["ssserver"], "libc": "gnu/musl", "checksum_asset": r"^%s\.sha256$",
    },
    {
        "program": "trojan", "repo": "trojan-gfw/trojan", "max_releases": 3, "stable_only": True,
        "asset_re": r"^trojan-.*-linux-amd64\.tar\.xz$", "binary": "trojan", "libc": "gnu",
    },
    {
        "program": "trojan-go", "repo": "p4gefau1t/trojan-go", "max_releases": 3, "stable_only": True,
        "asset_re": r"^trojan-go-linux-amd64\.zip$", "binary": "trojan-go", "libc": "static",
    },
    {
        "program": "tuic-server", "repo": "EAimTY/tuic", "fixed_tags": ["tuic-server-1.0.0"], "stable_only": True,
        "asset_re": r"^tuic-server-.*-x86_64-unknown-linux-(?:gnu|musl)$", "raw": True,
        "binary": "tuic-server", "checksum_asset": r"^%s\.sha256sum$",
    },
    {
        "program": "naiveproxy", "repo": "klzgrad/naiveproxy", "max_releases": 2, "stable_only": True,
        "asset_re": r"^naiveproxy-.*-linux-x64\.tar\.xz$", "binary": "naive", "libc": "gnu",
    },
]

# Official Snell server binaries published by Surge (developer of Snell).
SNELL_VERSIONS = ["v6.0.0", "v5.0.1", "v4.1.1"]
SNELL_URL = "https://dl.nssurge.com/snell/snell-server-%s-linux-amd64.zip"

# Official Dreamacro/clash Docker Hub images (GitHub release repo is no longer public).
CLASH_DOCKER_TAGS = ["v1.18.0", "v1.17.0"]

# Official Alpine Linux repository packages (musl builds commonly installed via `apk add`).
# edge/testing must be explicitly enabled by users; included because xray and
# shadowsocks-libev (ss-server) are distributed there as musl binaries.
ALPINE_REPOS = [("latest-stable", "community"), ("edge", "community"), ("edge", "testing")]
ALPINE_PACKAGES = {
    # package name -> binaries inside the apk to hash (program label match)
    "frp": ["frps"],
    "shadowsocks-rust-ssserver": ["ssserver"],
    "shadowsocks-libev": ["ss-server"],
    "sing-box": ["sing-box"],
    "v2ray": ["v2ray"],
    "xray": ["xray"],
    "hysteria": ["hysteria"],
}

PROGRAM_BINARY_HINT = {
    "xray": "xray", "v2ray": "v2ray", "sing-box": "sing-box", "hysteria": "hysteria",
    "clash": "clash", "mihomo": "mihomo", "frps": "frps", "ssserver": "ssserver",
    "ss-server": "ss-server", "shadowsocks": "shadowsocks", "trojan": "trojan",
    "trojan-go": "trojan-go", "tuic-server": "tuic-server", "snell-server": "snell-server",
    "naiveproxy": "naive",
}


def log(msg):
    sys.stderr.write("[update-proxy-hashes] %s\n" % msg)
    sys.stderr.flush()


def http_get(url, headers=None, timeout=60):
    hdr = {"User-Agent": UA}
    if headers:
        hdr.update(headers)
    req = urllib.request.Request(url, headers=hdr)
    return urllib.request.urlopen(req, timeout=timeout)


def http_json(url, headers=None, timeout=60):
    with http_get(url, headers=headers, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_stream(f):
    h = hashlib.sha256()
    while True:
        chunk = f.read(1024 * 1024)
        if not chunk:
            break
        h.update(chunk)
    return h.hexdigest()


def download_to(url, dest, timeout=120):
    """Download URL to dest with resume-free simple streaming. Returns size."""
    tmp = dest + ".part"
    with http_get(url, timeout=timeout) as r, open(tmp, "wb") as f:
        shutil.copyfileobj(r, f, length=1024 * 1024)
    os.replace(tmp, dest)
    return os.path.getsize(dest)


class Collector:
    def __init__(self, cache_dir=None, latest_only=False, allow_partial=False):
        self.cache_dir = cache_dir
        self.latest_only = latest_only
        self.allow_partial = allow_partial
        self.tmp_dir = tempfile.mkdtemp(prefix="oc-proxy-hashes-")
        self.entries = {}
        self.sources = []
        self.failures = []
        self.stats = {"assetsDownloaded": 0, "bytesDownloaded": 0, "archivesVerified": 0}
        self.github_hdr = {"Accept": "application/vnd.github+json"}
        tok = os.environ.get("GITHUB_TOKEN")
        if tok:
            self.github_hdr["Authorization"] = "Bearer " + tok
        self.api_cache = {}
        if cache_dir:
            os.makedirs(cache_dir, exist_ok=True)
            ap = os.path.join(cache_dir, "api")
            os.makedirs(ap, exist_ok=True)

    def cleanup(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _cache_path(self, key):
        if not self.cache_dir:
            return None
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", key)[:180]
        return os.path.join(self.cache_dir, "api", safe + ".json")

    def github_releases(self, repo):
        if repo in self.api_cache:
            return self.api_cache[repo]
        cp = self._cache_path("releases_" + repo)
        if cp and os.path.exists(cp):
            try:
                d = json.load(open(cp, encoding="utf-8"))
                if isinstance(d, list) and d:
                    self.api_cache[repo] = d
                    return d
            except Exception:
                pass
        url = "%s/repos/%s/releases?per_page=30" % (GITHUB_API, repo)
        d = http_json(url, headers=self.github_hdr, timeout=45)
        if not isinstance(d, list):
            raise RuntimeError("unexpected GitHub releases response for %s" % repo)
        self.api_cache[repo] = d
        if cp:
            try:
                json.dump(d, open(cp, "w", encoding="utf-8"))
            except Exception:
                pass
        return d

    def github_release_by_tag(self, repo, tag):
        url = "%s/repos/%s/releases/tags/%s" % (GITHUB_API, repo, urllib.request.quote(tag, safe=""))
        return http_json(url, headers=self.github_hdr, timeout=45)

    def fetch_asset(self, url, filename):
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", filename)[:150]
        if self.cache_dir:
            ddir = os.path.join(self.cache_dir, "dl")
            os.makedirs(ddir, exist_ok=True)
            # include short URL hash to avoid name collisions
            uh = hashlib.sha256(url.encode()).hexdigest()[:10]
            dest = os.path.join(ddir, uh + "_" + safe)
            if os.path.exists(dest) and os.path.getsize(dest) > 0:
                return dest, os.path.getsize(dest)
        else:
            dest = os.path.join(self.tmp_dir, hashlib.sha256(url.encode()).hexdigest()[:10] + "_" + safe)
        n = download_to(url, dest)
        self.stats["assetsDownloaded"] += 1
        self.stats["bytesDownloaded"] += n
        return dest, n

    def _parse_checksum_text(self, text, asset_name):
        """Find sha256 of asset_name in a checksum text (sha256sum/BSD/hashes.txt)."""
        target = asset_name.lower()
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                h, n = parts[0].lower(), parts[1].lstrip("*").lower()
                if re.fullmatch(r"[0-9a-f]{64}", h) and (n == target or n.endswith("/" + target)):
                    return h
            # BSD style: SHA256 (file) = hash
            m = re.match(r"SHA256\s*\((.+?)\)\s*=\s*([0-9a-fA-F]{64})", line)
            if m and m.group(1).lower() == target:
                return m.group(2).lower()
            # single hash only
            if re.fullmatch(r"[0-9a-fA-F]{64}", line):
                return line.lower()
        return None

    def _verify_asset(self, path, asset, release):
        """Verify asset against GitHub digest and/or release checksum sidecar."""
        actual = sha256_file(path)
        verified = False
        digest = asset.get("digest")
        if isinstance(digest, str) and digest.startswith("sha256:"):
            if digest.split(":", 1)[1].lower() != actual:
                raise RuntimeError("asset digest mismatch for %s: %s != %s" % (asset["name"], actual, digest))
            verified = True
            self.stats["archivesVerified"] += 1
        # checksum sidecar (optional)
        for a in release.get("assets", []) if release else []:
            if a.get("name") == asset["name"] + ".sha256" or a.get("name") == asset["name"] + ".sha256sum":
                try:
                    cp, _ = self.fetch_asset(a["browser_download_url"], a["name"])
                    txt = open(cp, encoding="utf-8", errors="replace").read()
                    want = self._parse_checksum_text(txt, asset["name"])
                    if want:
                        if want != actual:
                            raise RuntimeError("sidecar checksum mismatch for %s: %s != %s" % (asset["name"], actual, want))
                        verified = True
                        self.stats["archivesVerified"] += 1
                except RuntimeError:
                    raise
                except Exception as ex:
                    log("sidecar check skipped for %s: %s" % (asset["name"], ex))
        return actual, verified

    def _hash_member_from_zip(self, path, wanted):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                base = os.path.basename(info.filename).lower()
                if base in wanted:
                    with zf.open(info) as f:
                        return base, sha256_stream(f), info.file_size
        raise RuntimeError("binary %s not found in zip %s" % (sorted(wanted), os.path.basename(path)))

    def _hash_members_from_tar(self, path, wanted):
        found = {}
        with tarfile.open(path, "r:*") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                base = os.path.basename(m.name).lower()
                if base in wanted and base not in found:
                    f = tf.extractfile(m)
                    if f is None:
                        continue
                    found[base] = (sha256_stream(f), m.size)
                    if len(found) == len(wanted):
                        break
        missing = wanted - set(found)
        if missing:
            raise RuntimeError("binary %s not found in tar %s (found %s)" % (sorted(missing), os.path.basename(path), sorted(found)))
        return found

    def _hash_members_from_gzip_single(self, path):
        with gzip.open(path, "rb") as f:
            h = hashlib.sha256()
            size = 0
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                size += len(chunk)
            return h.hexdigest(), size

    def add_entry(self, sha, meta):
        if sha in self.entries:
            # keep first; record alternate asset
            alt = self.entries[sha].setdefault("alsoAssets", [])
            label = meta.get("asset")
            if label and label != self.entries[sha].get("asset") and label not in alt:
                alt.append(label)
            return
        self.entries[sha] = meta

    def collect_github(self):
        for src in GITHUB_SOURCES:
            program = src["program"]
            repo = src["repo"]
            try:
                if src.get("fixed_tags"):
                    rels = []
                    for tag in src["fixed_tags"]:
                        try:
                            rels.append(self.github_release_by_tag(repo, tag))
                        except Exception as ex:
                            log("tag fetch failed %s %s: %s" % (repo, tag, ex))
                else:
                    rels = self.github_releases(repo)
                if src.get("stable_only"):
                    rels = [r for r in rels if not r.get("prerelease")]
                if src.get("tag_prefix"):
                    rels = [r for r in rels if str(r.get("tag_name", "")).startswith(src["tag_prefix"])]
                rels = [r for r in rels if r.get("assets")]
                limit = 1 if self.latest_only else int(src.get("max_releases", 1))
                rels = rels[:limit]
                if not rels:
                    raise RuntimeError("no matching releases")
                asset_re = re.compile(src["asset_re"])
                count_before = len(self.entries)
                for rel in rels:
                    tag = rel.get("tag_name", "")
                    assets = [a for a in rel.get("assets", []) if asset_re.match(a.get("name", ""))]
                    # raw vs archive: skip checksum sidecar files automatically via regex
                    if not assets:
                        log("WARN %s %s: no matching assets" % (program, tag))
                        continue
                    checksum_text = None
                    # Shared checksum asset (e.g. hysteria hashes.txt). Per-asset sidecars
                    # (<asset>.sha256, <asset>.sha256sum) are handled in _verify_asset.
                    if src.get("checksum_asset") and "%s" not in src["checksum_asset"]:
                        for a in rel.get("assets", []):
                            if re.match(src["checksum_asset"], a["name"]):
                                cp, _ = self.fetch_asset(a["browser_download_url"], a["name"])
                                checksum_text = open(cp, encoding="utf-8", errors="replace").read()
                                break
                    for a in assets:
                        aname = a["name"]
                        try:
                            path, size = self.fetch_asset(a["browser_download_url"], aname)
                            asset_sha, verified = self._verify_asset(path, a, rel)
                            if checksum_text:
                                want = self._parse_checksum_text(checksum_text, aname)
                                if want and want != asset_sha:
                                    raise RuntimeError("release checksum mismatch for %s: %s != %s" % (aname, asset_sha, want))
                                if want:
                                    verified = True
                                    self.stats["archivesVerified"] += 1
                            libc = src.get("libc")
                            if "musl" in aname.lower():
                                libc = "musl"
                            elif "glibc" in aname.lower() and libc != "musl":
                                libc = "glibc" if libc != "static" else libc
                            combos = []
                            if src.get("raw"):
                                b = src["binary"].lower()
                                combos.append((b, sha256_file(path), os.path.getsize(path), aname))
                            elif src.get("gzip_single"):
                                h, sz = self._hash_members_from_gzip_single(path)
                                combos.append((src["binary"].lower(), h, sz, aname))
                            elif aname.lower().endswith(".zip"):
                                if src.get("binaries"):
                                    wanted = set(x.lower() for x in src["binaries"])
                                    with zipfile.ZipFile(path) as zf:
                                        for zi in zf.infolist():
                                            if not zi.is_dir() and os.path.basename(zi.filename).lower() in wanted:
                                                with zf.open(zi) as f:
                                                    combos.append((os.path.basename(zi.filename).lower(), sha256_stream(f), zi.file_size, aname))
                                    if not combos:
                                        raise RuntimeError("binaries %s not found in %s" % (sorted(wanted), aname))
                                else:
                                    b, h, sz = self._hash_member_from_zip(path, {src["binary"].lower()})
                                    combos.append((b, h, sz, aname))
                            elif aname.lower().endswith(".gz"):
                                h, sz = self._hash_members_from_gzip_single(path)
                                combos.append((src["binary"].lower(), h, sz, aname))
                            else:
                                wanted = set(x.lower() for x in (src.get("binaries") or [src["binary"]]))
                                found = self._hash_members_from_tar(path, wanted)
                                for b, (h, sz) in found.items():
                                    combos.append((b, h, sz, aname))
                            for b, h, sz, asset_label in combos:
                                self.add_entry(h, {
                                    "program": program, "binary": b, "version": tag,
                                    "release": rel.get("html_url") or ("https://github.com/%s/releases/tag/%s" % (repo, tag)),
                                    "asset": asset_label, "assetUrl": a["browser_download_url"],
                                    "assetSha256": asset_sha, "archiveVerified": bool(verified),
                                    "libc": libc or "static", "os": "linux", "arch": "amd64",
                                    "binarySize": sz,
                                    "source": "github-release:%s" % repo,
                                    "collectedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                })
                        except Exception as ex:
                            log("WARN asset failed %s %s %s: %s" % (program, tag, aname, ex))
                            self.failures.append("%s %s %s: %s" % (program, tag, aname, ex))
                got = len(self.entries) - count_before
                log("%s (%s): +%d hashes" % (program, repo, got))
                if got:
                    self.sources.append({"program": program, "repo": repo, "releases": [r.get("tag_name") for r in rels], "hashes": got, "kind": "github-release"})
                else:
                    self.failures.append("%s: no hashes collected" % program)
            except Exception as ex:
                log("ERROR %s (%s): %s" % (program, repo, ex))
                self.failures.append("%s (%s): %s" % (program, repo, ex))

    def collect_snell(self):
        program = "snell-server"
        versions = SNELL_VERSIONS[:1] if self.latest_only else SNELL_VERSIONS
        got = 0
        for ver in versions:
            url = SNELL_URL % ver
            aname = "snell-server-%s-linux-amd64.zip" % ver
            try:
                path, _ = self.fetch_asset(url, aname)
                asset_sha = sha256_file(path)
                b, h, sz = self._hash_member_from_zip(path, {"snell-server"})
                self.add_entry(h, {
                    "program": program, "binary": b, "version": ver,
                    "release": "https://kb.nssurge.com/surge-knowledge-base/release-notes/snell",
                    "asset": aname, "assetUrl": url, "assetSha256": asset_sha,
                    "archiveVerified": False, "libc": "glibc", "os": "linux", "arch": "amd64",
                    "binarySize": sz, "source": "official-release:dl.nssurge.com",
                    "collectedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                })
                got += 1
            except Exception as ex:
                log("WARN snell %s: %s" % (ver, ex))
                self.failures.append("snell-server %s: %s" % (ver, ex))
        log("%s: +%d hashes" % (program, got))
        if got:
            self.sources.append({"program": program, "repo": "dl.nssurge.com/snell", "releases": versions[:got], "hashes": got, "kind": "official-release"})

    def collect_clash_docker(self):
        program = "clash"
        tags = CLASH_DOCKER_TAGS[:1] if self.latest_only else CLASH_DOCKER_TAGS
        got = 0
        for tag in tags:
            try:
                tok = http_json("https://auth.docker.io/token?service=registry.docker.io&scope=repository:dreamacro/clash:pull", timeout=30)["token"]
                hdr = {"Authorization": "Bearer " + tok}
                base = "https://registry-1.docker.io/v2/dreamacro/clash"
                idx = http_json(base + "/manifests/" + tag, headers=dict(hdr, Accept="application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"), timeout=30)
                amd = None
                for m in idx.get("manifests", []):
                    p = m.get("platform") or {}
                    if p.get("os") == "linux" and p.get("architecture") == "amd64":
                        amd = m
                        break
                if not amd:
                    raise RuntimeError("no linux/amd64 manifest")
                man = http_json(base + "/manifests/" + amd["digest"], headers=dict(hdr, Accept="application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"), timeout=30)
                blob = None
                blob_size = 0
                for layer in man.get("layers", []):
                    ldig = layer["digest"]
                    lpath = os.path.join(self.tmp_dir, "clash_layer_" + ldig.split(":")[1][:12] + ".tar.gz")
                    cache_key = "docker_dreamacro_clash_" + ldig.split(":")[1][:16] + ".tar.gz"
                    if self.cache_dir:
                        ddir = os.path.join(self.cache_dir, "dl")
                        os.makedirs(ddir, exist_ok=True)
                        cdest = os.path.join(ddir, cache_key)
                        if not (os.path.exists(cdest) and os.path.getsize(cdest) > 0):
                            with http_get(base + "/blobs/" + ldig, headers=hdr, timeout=120) as r, open(cdest + ".part", "wb") as f:
                                shutil.copyfileobj(r, f, length=1024 * 1024)
                            os.replace(cdest + ".part", cdest)
                            self.stats["assetsDownloaded"] += 1
                            self.stats["bytesDownloaded"] += os.path.getsize(cdest)
                        lpath = cdest
                    else:
                        with http_get(base + "/blobs/" + ldig, headers=hdr, timeout=120) as r, open(lpath, "wb") as f:
                            shutil.copyfileobj(r, f, length=1024 * 1024)
                        self.stats["assetsDownloaded"] += 1
                        self.stats["bytesDownloaded"] += os.path.getsize(lpath)
                    with tarfile.open(lpath, "r:*") as tf:
                        for m in tf.getmembers():
                            if m.isfile() and os.path.basename(m.name) == "clash":
                                f = tf.extractfile(m)
                                if f is not None:
                                    blob = f.read()
                                    blob_size = m.size
                        # whiteout for clash in later layer
                        for m in tf.getmembers():
                            if os.path.basename(m.name).startswith(".wh.") and "clash" in os.path.basename(m.name):
                                blob = None
                if blob is None:
                    raise RuntimeError("clash binary not found in image layers")
                h = hashlib.sha256(blob).hexdigest()
                self.add_entry(h, {
                    "program": program, "binary": "clash", "version": tag,
                    "release": "https://hub.docker.com/r/dreamacro/clash/tags/" + tag,
                    "asset": "docker.io/dreamacro/clash:" + tag + " (linux/amd64)",
                    "assetUrl": "https://hub.docker.com/r/dreamacro/clash",
                    "assetSha256": amd["digest"], "archiveVerified": True,
                    "libc": "static", "os": "linux", "arch": "amd64",
                    "binarySize": blob_size, "source": "official-docker-image:dreamacro/clash",
                    "collectedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                })
                got += 1
            except Exception as ex:
                log("WARN clash %s: %s" % (tag, ex))
                self.failures.append("clash %s: %s" % (tag, ex))
        log("clash: +%d hashes" % got)
        if got:
            self.sources.append({"program": "clash", "repo": "hub.docker.com/r/dreamacro/clash", "releases": tags[:got], "hashes": got, "kind": "official-docker-image"})

    def collect_alpine(self):
        # Alpine indexes/packages are small (a few MB) and keep ss-server/xray coverage,
        # so all configured repos are always checked even in --latest mode.
        repos = ALPINE_REPOS
        total = 0
        for br, repo in repos:
            url = "https://dl-cdn.alpinelinux.org/alpine/%s/%s/x86_64/APKINDEX.tar.gz" % (br, repo)
            try:
                raw = http_get(url, timeout=60).read()
                tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")
                txt = tf.extractfile("APKINDEX").read().decode("utf-8", "replace")
            except Exception as ex:
                log("WARN alpine index %s: %s" % (br, ex))
                self.failures.append("alpine index %s: %s" % (br, ex))
                continue
            idx = {}
            for blk in txt.split("\n\n"):
                pm = re.search(r"^P:(.+)$", blk, re.M)
                if not pm:
                    continue
                p = pm.group(1).strip()
                if p in ALPINE_PACKAGES:
                    vm = re.search(r"^V:(.+)$", blk, re.M)
                    fm = re.search(r"^F:(.+)$", blk, re.M)
                    ver = vm.group(1).strip() if vm else "?"
                    fname = (fm.group(1).strip() if fm else "") or ("%s-%s.apk" % (p, ver))
                    idx[p] = (ver, fname)
            for pkg, bins in ALPINE_PACKAGES.items():
                if pkg not in idx:
                    continue
                ver, fname = idx[pkg]
                if not fname:
                    continue
                aurl = "https://dl-cdn.alpinelinux.org/alpine/%s/%s/x86_64/%s" % (br, repo, fname)
                try:
                    path, _ = self.fetch_asset(aurl, fname)
                    asset_sha = sha256_file(path)
                    wanted = set(b.lower() for b in bins)
                    found = {}
                    with tarfile.open(path, "r:gz") as tf:
                        for m in tf.getmembers():
                            if not m.isfile():
                                continue
                            base = os.path.basename(m.name).lower()
                            if base in wanted and base not in found:
                                f = tf.extractfile(m)
                                if f is not None:
                                    found[base] = (sha256_stream(f), m.size)
                    if not found:
                        raise RuntimeError("no binaries %s in apk" % sorted(wanted))
                    for b, (h, sz) in found.items():
                        self.add_entry(h, {
                            "program": b, "binary": b, "version": ver,
                            "release": "https://pkgs.alpinelinux.org/packages?name=%s&branch=%s&repo=%s&arch=x86_64" % (pkg, br, repo),
                            "asset": fname, "assetUrl": aurl, "assetSha256": asset_sha,
                            "archiveVerified": False, "libc": "musl", "os": "linux", "arch": "amd64",
                            "binarySize": sz, "source": "alpine-package:%s/%s/%s" % (br, repo, pkg),
                            "collectedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        })
                        total += 1
                    log("alpine %s/%s %s %s: +%d" % (br, repo, pkg, ver, len(found)))
                except Exception as ex:
                    log("WARN alpine %s %s: %s" % (br, pkg, ex))
                    self.failures.append("alpine %s %s: %s" % (br, pkg, ex))
        if total:
            self.sources.append({"program": "alpine-packages", "repo": "dl-cdn.alpinelinux.org", "releases": ["%s/%s" % r for r in repos], "hashes": total, "kind": "alpine-packages"})

    def build(self):
        self.collect_github()
        self.collect_snell()
        self.collect_clash_docker()
        self.collect_alpine()
        return self.database()

    def database(self):
        programs = {}
        for h, e in self.entries.items():
            p = programs.setdefault(e["program"], {"count": 0, "versions": []})
            p["count"] += 1
            if e["version"] not in p["versions"]:
                p["versions"].append(e["version"])
        for p in programs.values():
            p["versions"].sort()
        return {
            "schema": 1,
            "collector": COLLECTOR,
            "updatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "count": len(self.entries),
            "programs": programs,
            "sources": self.sources,
            "recentFailures": self.failures[:50],
            "entries": self.entries,
        }


def write_db(db, output):
    out_dir = os.path.dirname(os.path.abspath(output))
    if out_dir and not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".proxy-hashes-", suffix=".tmp", dir=out_dir or ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(db, f, ensure_ascii=False, indent=1, sort_keys=False)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, output)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def main():
    ap = argparse.ArgumentParser(description="Build/update OpenCard Cloud proxy executable SHA-256 database")
    ap.add_argument("--output", default="/opt/opencard-cloud-agent/proxy-hashes.json")
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--latest", action="store_true", help="Only the latest release per program (low-bandwidth update)")
    ap.add_argument("--allow-partial", action="store_true", help="Write DB even if some programs failed")
    ap.add_argument("--dry-run", action="store_true", help="Collect and print summary; do not write output")
    args = ap.parse_args()

    c = Collector(cache_dir=args.cache_dir, latest_only=args.latest, allow_partial=args.allow_partial)
    try:
        db = c.build()
    finally:
        c.cleanup()
    log("collected %d unique hashes across %d programs (%d archives downloaded, %.1f MB)" % (
        db["count"], len(db["programs"]), c.stats["assetsDownloaded"], c.stats["bytesDownloaded"] / 1e6))
    for p, info in sorted(db["programs"].items()):
        log("  %-14s %3d hashes  versions=%s" % (p, info["count"], ",".join(info["versions"][-5:])))
    if c.failures:
        log("failures: %d (first: %s)" % (len(c.failures), c.failures[0]))
    if args.dry_run:
        return 0
    min_count = 20 if args.latest else 40
    if db["count"] < min_count or (c.failures and not args.allow_partial and db["count"] < min_count + 10):
        log("refusing to write: too few hashes (%d < %d) or too many failures (existing DB kept)" % (db["count"], min_count))
        return 1
    # If an existing DB is present and new count is suspiciously smaller (e.g. total failure),
    # refuse to shrink; a normal --latest refresh (~half the full DB) is allowed. Keep .bak.
    if os.path.exists(args.output):
        try:
            old = json.load(open(args.output, encoding="utf-8"))
            if int(old.get("count", 0)) > max(db["count"] * 3, 40) and not args.allow_partial:
                log("refusing to shrink DB from %s to %s (use --allow-partial to override)" % (old.get("count"), db["count"]))
                return 1
        except Exception:
            pass
        shutil.copy2(args.output, args.output + ".bak")
    write_db(db, args.output)
    log("wrote %s (%d hashes)" % (args.output, db["count"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
