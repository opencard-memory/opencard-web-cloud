#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the nano VPN/Proxy 5 Mbps cap, bandwidth endpoint and monitor exemption."""
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import agent  # noqa: E402


class AgentTestBase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="oc-agent-test-")
        self.addCleanup(shutil.rmtree, self.tmpdir, True)
        self.state_file = os.path.join(self.tmpdir, "bandwidth-state.json")
        self._orig = {}
        for name, value in (
            ("BANDWIDTH_STATE_FILE", self.state_file),
            ("_BANDWIDTH_STATE", {}),
            ("_BANDWIDTH_STATE_LOADED", True),
            ("TOKEN", "test-agent-token-0123456789"),
            ("_TRAFFIC", {}),
            ("_PORTS", {}),
            ("_WEB_PORTS", {}),
        ):
            self._orig[name] = getattr(agent, name)
            setattr(agent, name, value)
        self.addCleanup(self._restore)

    def _restore(self):
        for name, value in self._orig.items():
            setattr(agent, name, value)

    def _write_state(self, data):
        with open(self.state_file, "w", encoding="utf-8") as f:
            json.dump(data, f)


class BandwidthFromLabelsTests(AgentTestBase):
    def test_plain_nano_defaults_to_10(self):
        labels = {"opencard.cloud.instance": "abc", "opencard.cloud.plan_slug": "nano"}
        with mock.patch.object(agent, "container_labels", return_value=labels):
            self.assertEqual(agent.bandwidth_from_labels("oc-abc"), 10)

    def test_nano_vpn_proxy_defaults_to_5(self):
        labels = {"opencard.cloud.instance": "abc", "opencard.cloud.plan_slug": "nano-vpn-proxy"}
        with mock.patch.object(agent, "container_labels", return_value=labels):
            self.assertEqual(agent.bandwidth_from_labels("oc-abc"), 5)

    def test_explicit_label_wins_over_plan_default(self):
        labels = {
            "opencard.cloud.instance": "abc",
            "opencard.cloud.plan_slug": "nano-vpn-proxy",
            "opencard.cloud.bandwidth_mbps": "7",
        }
        with mock.patch.object(agent, "container_labels", return_value=labels):
            self.assertEqual(agent.bandwidth_from_labels("oc-abc"), 7)

    def test_persisted_override_wins_over_label(self):
        labels = {
            "opencard.cloud.instance": "abc",
            "opencard.cloud.plan_slug": "nano-vpn-proxy",
            "opencard.cloud.bandwidth_mbps": "5",
        }
        self._write_state({"version": 1, "instances": {"abc": {"bandwidthMbps": 10}}})
        agent.load_bandwidth_state()
        with mock.patch.object(agent, "container_labels", return_value=labels):
            self.assertEqual(agent.bandwidth_from_labels("oc-abc"), 10)

    def test_state_file_reload_after_restart(self):
        self._write_state({"version": 1, "instances": {"abc": {
            "bandwidthMbps": 5, "vpnProxyApproved": True, "planSlug": "nano-vpn-proxy"}}})
        agent._BANDWIDTH_STATE = {}
        agent._BANDWIDTH_STATE_LOADED = False
        agent.load_bandwidth_state()
        labels = {"opencard.cloud.instance": "abc", "opencard.cloud.plan_slug": "nano"}
        with mock.patch.object(agent, "container_labels", return_value=labels):
            self.assertEqual(agent.bandwidth_from_labels("oc-abc"), 5)
            self.assertTrue(agent.is_vpn_proxy_exempt("oc-abc"))


class BandwidthEndpointTests(AgentTestBase):
    def setUp(self):
        super().setUp()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), agent.Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def _post(self, iid, payload, token=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "Authorization": "Bearer " + (token or agent.TOKEN),
        }
        conn.request("POST", "/instances/%s/bandwidth" % iid, body=body, headers=headers)
        r = conn.getresponse()
        raw = r.read().decode("utf-8")
        conn.close()
        return r.status, json.loads(raw or "{}")

    def test_apply_5_then_restore_10(self):
        labels = {"opencard.cloud.instance": "abc", "opencard.cloud.plan_slug": "nano"}
        tc_calls = []
        with mock.patch.object(agent, "container_exists", return_value=True), \
                mock.patch.object(agent, "container_is_running", return_value=True), \
                mock.patch.object(agent, "container_labels", return_value=labels), \
                mock.patch.object(agent, "apply_tc", side_effect=lambda c, m: (tc_calls.append((c, m)) or
                                                                             {"applied": True, "veth": "veth0"})):
            st, body = self._post("abc", {"bandwidthMbps": 5, "vpnProxyApproved": True, "planSlug": "nano-vpn-proxy"})
            self.assertEqual(st, 200)
            self.assertEqual(body["bandwidthMbps"], 5)
            self.assertTrue(body["applied"])
            self.assertTrue(body["vpnProxyExempt"])
            self.assertEqual(tc_calls[-1], ("oc-abc", 5))
            self.assertEqual(agent.bandwidth_from_labels("oc-abc"), 5)
            self.assertTrue(agent.is_vpn_proxy_exempt("oc-abc"))

            st2, body2 = self._post("abc", {"bandwidthMbps": 10, "vpnProxyApproved": False})
            self.assertEqual(st2, 200)
            self.assertEqual(body2["bandwidthMbps"], 10)
            self.assertTrue(body2["applied"])
            self.assertFalse(body2["vpnProxyExempt"])
            self.assertEqual(tc_calls[-1], ("oc-abc", 10))
            self.assertEqual(agent.bandwidth_from_labels("oc-abc"), 10)
            self.assertFalse(agent.is_vpn_proxy_exempt("oc-abc"))

        with open(self.state_file, "r", encoding="utf-8") as f:
            persisted = json.load(f)
        self.assertEqual(persisted["instances"]["abc"]["bandwidthMbps"], 10)
        self.assertIs(persisted["instances"]["abc"]["vpnProxyApproved"], False)

    def test_invalid_bandwidth_returns_400(self):
        with mock.patch.object(agent, "container_exists", return_value=True), \
                mock.patch.object(agent, "container_is_running", return_value=True), \
                mock.patch.object(agent, "container_labels", return_value={}):
            for bad in (0, 101, -5, "abc", None, True, 2.5):
                st, body = self._post("abc", {"bandwidthMbps": bad})
                self.assertEqual(st, 400, "value=%r" % (bad,))
                self.assertIn("error", body)

    def test_missing_instance_returns_404(self):
        with mock.patch.object(agent, "container_exists", return_value=False):
            st, body = self._post("missing", {"bandwidthMbps": 5})
            self.assertEqual(st, 404)
            self.assertIn("error", body)

    def test_requires_auth(self):
        st, body = self._post("abc", {"bandwidthMbps": 5}, token="wrong")
        self.assertEqual(st, 401)


class MonitorExemptionTests(AgentTestBase):
    def setUp(self):
        super().setUp()
        self.stop_calls = []
        self.labels = {"opencard.cloud.instance": "abc", "opencard.cloud.plan_slug": "nano-vpn-proxy"}
        self.proc_hits = ["xray"]
        self.eval_override = None
        self.stats_cpu = "5%"
        self._orig_eval = agent.evaluate_traffic_sample

        def fake_sh(cmd, input_text=None, timeout=60):
            if isinstance(cmd, str):
                cmd = cmd.split()
            joined = " ".join(cmd)
            if "-H" in cmd:
                return 0, "", ""
            if "ps" in cmd and "--filter" in cmd:
                return 0, "oc-abc\tabc\trunning\n", ""
            if "stats" in cmd:
                return 0, "oc-abc\t%s\t10MiB / 256MiB\t100kB / 200kB\t3\n" % self.stats_cpu, ""
            if "inspect" in cmd and "NanoCpus" in joined:
                return 0, "100000000", ""
            if "inspect" in cmd and "{{.Id}}" in joined:
                return 0, "containerid", ""
            return 0, "", ""

        def fake_eval(e, now, rx_mbps, tx_mbps, cpu_quota_pct, conns, rx_delta=0, tx_delta=0):
            if self.eval_override is not None:
                return self.eval_override
            return self._orig_eval(e, now, rx_mbps, tx_mbps, cpu_quota_pct, conns, rx_delta, tx_delta)

        patches = [
            mock.patch.object(agent, "sh", side_effect=fake_sh),
            mock.patch.object(agent, "container_exists", return_value=True),
            mock.patch.object(agent, "container_labels", side_effect=lambda c: dict(self.labels)),
            mock.patch.object(agent, "container_processes", return_value=[]),
            mock.patch.object(agent, "detect_proxy_processes", side_effect=lambda c, procs=None: list(self.proc_hits)),
            mock.patch.object(agent, "detect_proxy_binary_hashes", return_value=[]),
            mock.patch.object(agent, "collect_listening_ports", return_value=[]),
            mock.patch.object(agent, "container_outbound_sensitive", return_value=0),
            mock.patch.object(agent, "container_outbound_connections", return_value=1),
            mock.patch.object(agent, "evaluate_traffic_sample", side_effect=fake_eval),
            mock.patch.object(agent, "stop_container_for_abuse", side_effect=lambda c: self.stop_calls.append(c)),
            mock.patch.object(agent, "sync_port_rules", return_value=None),
            mock.patch.object(agent, "ensure_tc_running", return_value=None),
            mock.patch.object(agent, "ensure_nginx_running", return_value=None),
            mock.patch.object(agent, "reconcile_ipv6_all", return_value=None),
            mock.patch.object(agent, "prune_archives", return_value=None),
            mock.patch.object(agent, "save_traffic_state", return_value=None),
            mock.patch.object(agent, "save_ports_state", return_value=None),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_exempt_nano_vpn_proxy_records_audit_without_stopping(self):
        agent.monitor_once()
        self.assertEqual(self.stop_calls, [])
        e = agent.traffic_public("abc")
        self.assertEqual(e["status"], "suspended")
        self.assertIs(e["vpnProxyExempt"], True)
        self.assertIn("abuse_proxy_process", e["flags"])
        self.assertEqual(e["proxyProcesses"], ["xray"])
        self.assertIn("rxMbps", e)
        self.assertIn("txMbps", e)
        self.assertFalse(agent.is_traffic_suspended("abc"))

    def test_exempt_hit_recovers_when_signal_clears(self):
        agent.monitor_once()
        self.assertEqual(agent.traffic_public("abc")["vpnProxyExempt"], True)
        self.proc_hits = []
        agent.monitor_once()
        self.assertEqual(self.stop_calls, [])
        e = agent.traffic_public("abc")
        self.assertEqual(e["status"], "normal")
        self.assertIs(e["vpnProxyExempt"], False)
        self.assertEqual(e["flags"], [])

    def test_plain_nano_still_suspends_and_stops(self):
        self.labels = {"opencard.cloud.instance": "abc", "opencard.cloud.plan_slug": "nano"}
        agent.monitor_once()
        self.assertEqual(self.stop_calls, ["oc-abc"])
        e = agent.traffic_public("abc")
        self.assertEqual(e["status"], "suspended")
        self.assertIs(e["vpnProxyExempt"], False)
        self.assertTrue(agent.is_traffic_suspended("abc"))

    def test_exempt_instance_other_violation_still_stops(self):
        # proxy hit + a non-exempt CPU violation → normal hard suspension (fail-safe).
        self.proc_hits = ["xray"]
        self.eval_override = (["cpu_sustained"], ["cpu overload"], [], [])
        agent.monitor_once()
        self.assertEqual(self.stop_calls, ["oc-abc"])
        e = agent.traffic_public("abc")
        self.assertEqual(e["status"], "suspended")
        self.assertIs(e["vpnProxyExempt"], False)
        self.assertTrue(agent.is_traffic_suspended("abc"))

    def test_revoked_exemption_is_not_exempt(self):
        self.labels = {"opencard.cloud.instance": "abc", "opencard.cloud.plan_slug": "nano-vpn-proxy"}
        agent._BANDWIDTH_STATE["abc"] = {"bandwidthMbps": 10, "vpnProxyApproved": False, "planSlug": "nano"}
        agent.monitor_once()
        self.assertEqual(self.stop_calls, ["oc-abc"])
        self.assertFalse(agent.is_vpn_proxy_exempt("oc-abc"))


class RestartBandwidthTests(AgentTestBase):
    def test_restart_reapplies_5mbps_for_vpn_proxy(self):
        labels = {"opencard.cloud.instance": "abc", "opencard.cloud.plan_slug": "nano-vpn-proxy"}
        tc_calls = []
        with mock.patch.object(agent, "container_labels", return_value=labels), \
                mock.patch.object(agent, "container_exists", return_value=True), \
                mock.patch.object(agent, "sh", return_value=(0, "", "")), \
                mock.patch.object(agent, "apply_container_hostname", return_value=None), \
                mock.patch.object(agent, "apply_tc", side_effect=lambda c, m: tc_calls.append((c, m))), \
                mock.patch.object(agent, "apply_instance_ipv6", return_value=None), \
                mock.patch.object(agent, "sync_port_rules", return_value=None), \
                mock.patch.object(agent, "container_ip", return_value=None), \
                mock.patch.object(agent, "docker_status", return_value={"exists": True}):
            agent.restart_instance("abc")
            self.assertEqual(tc_calls[-1], ("oc-abc", 5))
            agent.start_instance("abc")
            self.assertEqual(tc_calls[-1], ("oc-abc", 5))

    def test_restart_uses_restored_10mbps_override(self):
        labels = {"opencard.cloud.instance": "abc", "opencard.cloud.plan_slug": "nano-vpn-proxy"}
        agent._BANDWIDTH_STATE["abc"] = {"bandwidthMbps": 10, "vpnProxyApproved": False, "planSlug": "nano"}
        tc_calls = []
        with mock.patch.object(agent, "container_labels", return_value=labels), \
                mock.patch.object(agent, "container_exists", return_value=True), \
                mock.patch.object(agent, "sh", return_value=(0, "", "")), \
                mock.patch.object(agent, "apply_container_hostname", return_value=None), \
                mock.patch.object(agent, "apply_tc", side_effect=lambda c, m: tc_calls.append((c, m))), \
                mock.patch.object(agent, "apply_instance_ipv6", return_value=None), \
                mock.patch.object(agent, "sync_port_rules", return_value=None), \
                mock.patch.object(agent, "container_ip", return_value=None), \
                mock.patch.object(agent, "docker_status", return_value={"exists": True}):
            agent.restart_instance("abc")
            self.assertEqual(tc_calls[-1], ("oc-abc", 10))


class ReportingPayloadTests(AgentTestBase):
    def test_docker_status_reports_exempt_audit_hit(self):
        agent._TRAFFIC["abc"] = agent._default_traffic()
        agent._TRAFFIC["abc"].update({
            "status": "suspended", "vpnProxyExempt": True, "flags": ["abuse_proxy_process"],
            "proxyProcesses": ["xray"], "rxMbps": 1.5, "txMbps": 2.2, "reason": "proxy detected",
        })
        ins = [{
            "State": {"Running": True, "Status": "running", "StartedAt": "2027-01-02T00:00:00Z"},
            "Config": {"Labels": {
                "opencard.cloud.instance": "abc",
                "opencard.cloud.name": "vpnbox",
                "opencard.cloud.plan_slug": "nano-vpn-proxy",
            }},
            "HostConfig": {"Memory": 268435456, "NanoCpus": 100000000},
            "RestartCount": 0,
        }]

        def fake_sh(cmd, input_text=None, timeout=60):
            if "-H" in cmd:
                return 1, "", ""
            if "inspect" in cmd and "-f" not in cmd and "--format" not in cmd:
                return 0, json.dumps(ins), ""
            if "stats" in cmd:
                return 0, json.dumps({"CPUPerc": "5%", "MemUsage": "10MiB / 256MiB",
                                      "NetIO": "1kB / 2kB", "PIDs": "3"}), ""
            return 0, "", ""

        with mock.patch.object(agent, "sh", side_effect=fake_sh), \
                mock.patch.object(agent, "ubuntu_tools_installed", return_value=False):
            st = agent.docker_status("oc-abc")
        self.assertEqual(st["trafficStatus"], "suspended")
        self.assertIs(st["vpnProxyExempt"], True)
        self.assertIs(st["traffic"]["vpnProxyExempt"], True)
        self.assertIn("abuse_proxy_process", st["traffic"]["flags"])
        self.assertEqual(st["traffic"]["proxyProcesses"], ["xray"])
        self.assertEqual(st["traffic"]["rxMbps"], 1.5)
        self.assertEqual(st["traffic"]["txMbps"], 2.2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
