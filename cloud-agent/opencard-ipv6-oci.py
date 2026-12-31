#!/usr/bin/env python3
"""Oracle Cloud VNIC IPv6 address sync for OpenCard Web Cloud (oracle provider only).

Oracle 풀(신뢰 계정 전용) 주소만 VNIC에 개별 /128로 할당/회수한다.
일반 사용자(he_tunnel) 주소는 이 스크립트가 절대 건드리지 않는다(접두사 밖 주소는 무시).
stdin: JSON payload, stdout last line: JSON result
"""
import ipaddress
import json
import sys

import oci

VNIC_ID = "ocid1.vnic.oc1.ap-osaka-1.abvwsljrwhw56kqjrrqfdi4hg3dtbvi2xi67a7qymsinnd52oqxo4lxaeyma"
PREFIX = "2603:c023:18:8bff:cafe::/112"
NET = ipaddress.ip_network(PREFIX)


def in_prefix(a):
    try:
        ip = ipaddress.IPv6Address(str(a or "").strip().lower())
    except Exception:
        return False
    return ip in NET and ip != NET.network_address


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "list"
    payload = {}
    try:
        raw = sys.stdin.read().strip()
        if raw:
            payload = json.loads(raw)
    except Exception:
        payload = {}
    c = oci.core.VirtualNetworkClient(oci.config.from_file())
    try:
        cur = {ip.ip_address: ip.id for ip in c.list_ipv6s(vnic_id=VNIC_ID).data}
    except Exception as e:  # noqa
        print(json.dumps({"ok": False, "error": "oci list failed: %s" % str(e)[:200]}))
        return 1

    def create(addr):
        r = c.create_ipv6(oci.core.models.CreateIpv6Details(
            vnic_id=VNIC_ID, ip_address=addr, display_name="oc-" + addr.split(":")[-1]))
        return r.data.ip_address

    if cmd == "list":
        print(json.dumps({"ok": True, "assigned": sorted(cur.keys())}))
        return 0
    if cmd == "ensure":
        addr = str(payload.get("address") or "").strip().lower()
        if not in_prefix(addr):
            print(json.dumps({"ok": False, "error": "address outside oracle pool"}))
            return 1
        if addr in cur:
            print(json.dumps({"ok": True, "assigned": addr, "created": []}))
            return 0
        try:
            create(addr)
            print(json.dumps({"ok": True, "assigned": addr, "created": [addr]}))
            return 0
        except oci.exceptions.ServiceError as e:
            out = {"ok": False, "error": str(e.message)[:300], "code": e.code}
            if e.code == "LimitExceeded":
                out["limitReached"] = True
            print(json.dumps(out))
            return 3
    if cmd == "sync":
        want = sorted(set(str(a).strip().lower() for a in (payload.get("addresses") or []) if in_prefix(a)))
        created, removed, errors, limit = [], [], [], False
        for addr, ip_id in list(cur.items()):
            if in_prefix(addr) and addr not in want:
                try:
                    c.delete_ipv6(ip_id)
                    removed.append(addr)
                except oci.exceptions.ServiceError as e:
                    errors.append("del %s: %s" % (addr, str(e.message)[:120]))
        for addr in want:
            if addr in cur and addr not in removed:
                continue
            try:
                create(addr)
                created.append(addr)
            except oci.exceptions.ServiceError as e:
                errors.append("add %s: %s" % (addr, str(e.message)[:160]))
                if e.code == "LimitExceeded":
                    limit = True
        out = {"ok": not errors, "created": created, "removed": removed, "errors": errors}
        if limit:
            out["limitReached"] = True
        print(json.dumps(out))
        return 0 if out["ok"] else 3
    print(json.dumps({"ok": False, "error": "unknown command"}))
    return 2


if __name__ == "__main__":
    sys.exit(main())
