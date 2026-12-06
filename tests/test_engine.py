#!/usr/bin/env python3
"""
Unit tests for TCP Optimizer's batch sysctl engine, diff-only parameter writes,
rollback SnapshotManager, loopback HTTP server security, and UI semantics.
"""

import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(project_root))

import tcp_optimizer
from tcp_optimizer import (
    IncidentLogManager,
    MACOS_DEFAULTS,
    ScopedHelperServer,
    SnapshotManager,
    TCPOptimizerEngine,
    _build_ping_cmd,
    _parse_single_ping_rtt,
    create_http_server,
    order_sysctl_writes,
    parse_batch_sysctl_output,
    prepare_sysctl_diff,
    send_helper_request,
    validate_helper_operation,
)
from ui import render_app_html


class TestSysctlAndSnapshots(unittest.TestCase):

    def test_parse_batch_sysctl_output_macos_and_linux_formats(self):
        sample = (
            "net.inet.tcp.sendspace: 262144\n"
            "net.inet.tcp.recvspace = 131072\n"
            "kern.ipc.maxsockbuf: 8388608\n"
            "some.unrelated.oid: 999\n"
        )
        parsed = parse_batch_sysctl_output(sample)
        self.assertEqual(parsed["net.inet.tcp.sendspace"], "262144")
        self.assertEqual(parsed["net.inet.tcp.recvspace"], "131072")
        self.assertEqual(parsed["kern.ipc.maxsockbuf"], "8388608")
        self.assertIsNone(parsed["net.inet.tcp.l4s"])
        self.assertNotIn("some.unrelated.oid", parsed)

    def test_prepare_sysctl_diff_filters_unchanged_and_orders_maxsockbuf_first(self):
        live = {k: str(v) for k, v in MACOS_DEFAULTS.items()}
        requested = {
            "net.inet.tcp.sendspace": 131072,       # unchanged -> omitted
            "net.inet.tcp.autorcvbufmax": 8388608,  # changed
            "kern.ipc.maxsockbuf": 16777216,        # changed -> must be first
        }
        diff = prepare_sysctl_diff(requested, current_sysctls=live)
        self.assertEqual(list(diff.keys()), ["kern.ipc.maxsockbuf", "net.inet.tcp.autorcvbufmax"])
        self.assertEqual(diff["kern.ipc.maxsockbuf"], 16777216)
        self.assertEqual(diff["net.inet.tcp.autorcvbufmax"], 8388608)

    def test_prepare_sysctl_diff_rejects_invalid_keys_types_and_bounds(self):
        live = {k: str(v) for k, v in MACOS_DEFAULTS.items()}
        with self.assertRaises(ValueError):
            prepare_sysctl_diff({"net.inet.tcp.unknown": 1}, current_sysctls=live)
        with self.assertRaises(ValueError):
            prepare_sysctl_diff({"net.inet.tcp.ecn": True}, current_sysctls=live)
        with self.assertRaises(ValueError):
            prepare_sysctl_diff({"net.inet.tcp.sendspace": "not-an-int"}, current_sysctls=live)
        with self.assertRaises(ValueError):
            prepare_sysctl_diff({"net.inet.tcp.win_scale_factor": 99}, current_sysctls=live)

    def test_order_sysctl_writes_bidirectional_for_xnu_sbreserve(self):
        # Raising ceiling: maxsockbuf must precede child buffers
        raising = order_sysctl_writes(
            {
                "net.inet.tcp.sendspace": 524288,
                "net.inet.tcp.autorcvbufmax": 16777216,
                "kern.ipc.maxsockbuf": 33554432,
            },
            current_sysctls={"kern.ipc.maxsockbuf": "8388608"},
        )
        self.assertEqual(
            list(raising.keys()),
            ["kern.ipc.maxsockbuf", "net.inet.tcp.autorcvbufmax", "net.inet.tcp.sendspace"],
        )

        # Lowering ceiling (e.g. High-Throughput -> macOS Default): child buffers must drop BEFORE maxsockbuf
        lowering = order_sysctl_writes(
            {
                "kern.ipc.maxsockbuf": 8388608,
                "net.inet.tcp.autorcvbufmax": 4194304,
                "net.inet.tcp.sendspace": 131072,
            },
            current_sysctls={"kern.ipc.maxsockbuf": "33554432"},
        )
        self.assertEqual(
            list(lowering.keys()),
            ["net.inet.tcp.sendspace", "net.inet.tcp.autorcvbufmax", "kern.ipc.maxsockbuf"],
        )

    def test_prepare_sysctl_diff_auto_raises_maxsockbuf_and_rejects_explicit_conflict(self):
        live = {k: str(v) for k, v in MACOS_DEFAULTS.items()}
        # Live maxsockbuf is 8 MB; requesting 16 MB autorcvbufmax auto-raises maxsockbuf to 32 MB first
        diff = prepare_sysctl_diff({"net.inet.tcp.autorcvbufmax": 16777216}, current_sysctls=live)
        self.assertEqual(list(diff.keys()), ["kern.ipc.maxsockbuf", "net.inet.tcp.autorcvbufmax"])
        self.assertEqual(diff["kern.ipc.maxsockbuf"], 33554432)

        # Explicit maxsockbuf smaller than requested child buffer raises ValueError
        with self.assertRaises(ValueError):
            prepare_sysctl_diff(
                {"kern.ipc.maxsockbuf": 4194304, "net.inet.tcp.autorcvbufmax": 8388608},
                current_sysctls=live,
            )

    def test_ipv6_link_local_ping_command_and_avg_rtt_parser(self):
        cmd_v6 = _build_ping_cmd("fe80::1", iface="en0", count=2, interval=0.15, wait_ms=1000)
        self.assertEqual(cmd_v6[0], "ping6")
        self.assertIn("-X", cmd_v6)
        self.assertEqual(cmd_v6[-1], "fe80::1%en0")

        cmd_v4 = _build_ping_cmd("192.168.1.1", iface="en0", count=1, wait_ms=1000)
        self.assertEqual(cmd_v4, ["ping", "-c", "1", "-W", "1000", "192.168.1.1"])

        multi_out = (
            "64 bytes from fe80::1%en0: icmp_seq=0 hlim=64 time=9.400 ms\n"
            "64 bytes from fe80::1%en0: icmp_seq=1 hlim=64 time=1.600 ms\n"
            "round-trip min/avg/max/std-dev = 1.600/5.500/9.400/3.900 ms\n"
        )
        self.assertAlmostEqual(_parse_single_ping_rtt(multi_out), 5.5)

    def test_snapshot_manager_multi_ring_and_selective_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap_file = Path(tmp) / "snapshots.json"
            mgr = SnapshotManager(path=snap_file)
            for label in ("Baseline 1", "Change 2", "Change 3"):
                mgr.save(
                    reason=label,
                    sysctls={"net.inet.tcp.sendspace": "131072", "kern.ipc.maxsockbuf": "8388608"},
                    services_detail=[{"name": "Wi-Fi", "device": "en0", "dns_raw_list": ["Empty"], "mtu_int": 1500}],
                )

            summary = mgr.summary()
            self.assertEqual(summary["count"], 3)
            self.assertEqual([h["reason"] for h in summary["history"]], ["Change 3", "Change 2", "Baseline 1"])

            mid_id = summary["history"][1]["id"]
            with mock.patch.object(tcp_optimizer, "run_privileged", return_value=(True, "", "")):
                ok, _ = mgr.restore(snapshot_id=mid_id)
                self.assertTrue(ok)

            # Restoring Change 2 unwinds Change 3 and Change 2, preserving older Baseline 1
            after_mid = mgr.summary()
            self.assertEqual(after_mid["count"], 1)
            self.assertEqual(after_mid["reason"], "Baseline 1")

            with mock.patch.object(tcp_optimizer, "run_privileged", return_value=(True, "", "")):
                ok2, _ = mgr.restore()
                self.assertTrue(ok2)
            self.assertFalse(snap_file.exists())

    def test_snapshot_manager_save_permissions_and_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap_file = Path(tmp) / "sub" / "last_snapshot.json"
            mgr = SnapshotManager(path=snap_file)
            self.assertIsNone(mgr.summary())

            summary = mgr.save(
                reason="Apply profile: Balanced Gigabit",
                sysctls={"net.inet.tcp.sendspace": "131072", "kern.ipc.maxsockbuf": "8388608"},
                services_detail=[
                    {
                        "name": "Wi-Fi",
                        "device": "en0",
                        "dns_raw_list": ["1.1.1.1", "1.0.0.1"],
                        "mtu_int": 1500,
                    },
                    {
                        "name": "USB 10/100/1000 LAN",
                        "device": "en8",
                        "dns_raw_list": ["Empty"],
                        "mtu_int": 1420,
                    },
                ],
            )
            self.assertIsNotNone(summary)
            self.assertEqual(summary["reason"], "Apply profile: Balanced Gigabit")

            mode = stat.S_IMODE(os.stat(snap_file).st_mode)
            self.assertEqual(mode, 0o600)

            loaded = mgr.load()
            cmds = mgr.build_restore_commands(loaded)
            joined = " ; ".join(cmds)
            # maxsockbuf restored before sendspace
            self.assertLess(joined.index("kern.ipc.maxsockbuf=8388608"), joined.index("net.inet.tcp.sendspace=131072"))
            self.assertIn("networksetup -setdnsservers Wi-Fi 1.1.1.1 1.0.0.1", joined)
            self.assertIn("networksetup -setMTU 'USB 10/100/1000 LAN' 1420", joined)
            self.assertIn("networksetup -ordernetworkservices Wi-Fi 'USB 10/100/1000 LAN'", joined)

            with mock.patch.object(tcp_optimizer, "run_privileged", return_value=(True, "", "")) as mock_priv:
                ok, msg = mgr.restore()
                self.assertTrue(ok)
                self.assertIn("Restored settings", msg)
                mock_priv.assert_called_once()
                self.assertFalse(snap_file.exists())


class TestLoopbackServerAndUI(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.baseline_file = Path(self.tmp.name) / "baseline.json"
        self.profiles_file = Path(self.tmp.name) / "profiles.json"
        self.history_file = Path(self.tmp.name) / "history.json"
        self.incidents_file = Path(self.tmp.name) / "incidents.json"
        self.settings_file = Path(self.tmp.name) / "settings.json"
        self.helper_sock_file = Path(self.tmp.name) / "absent-helper.sock"
        self.engine = TCPOptimizerEngine(
            snapshot_manager=SnapshotManager(path=Path(self.tmp.name) / "snap.json"),
            baseline_path=self.baseline_file,
            profiles_path=self.profiles_file,
            history_path=self.history_file,
            incidents_path=self.incidents_file,
            settings_path=self.settings_file,
            helper_sock_path=self.helper_sock_file,
        )
        self.engine.get_current_network_signature = lambda services=None: {
            "service": "Wi-Fi",
            "interface": "en0",
            "gateway_ip": "10.0.0.1",
            "gateway_hw": "aa:bb:cc:dd:ee:ff",
            "fingerprint": "Wi-Fi|en0|aa:bb:cc:dd:ee:ff",
            "label": "Wi-Fi · 10.0.0.1 (en0)",
            "matched_profile": None,
            "matched_profile_id": None,
        }
        # Stub out live OS subprocess calls on the engine so tests run fast on macOS & Linux CI
        self.engine.get_full_state = lambda force_refresh=False: {
            "app_version": "2.3.0",
            "is_macos": True,
            "platform_version": "15.0",
            "tcp_keys": tcp_optimizer.TCP_KEYS,
            "presets": tcp_optimizer.PRESETS,
            "macos_defaults": tcp_optimizer.MACOS_DEFAULTS,
            "sysctls": {k: str(v) for k, v in tcp_optimizer.MACOS_DEFAULTS.items()},
            "services": [{"name": "Wi-Fi", "device": "en0", "enabled": True, "active": True, "primary": True, "port": "Wi-Fi", "dns": "1.1.1.1", "dns_raw_list": ["1.1.1.1"], "mtu": "1500 bytes", "mtu_int": 1500}],
            "network": self.engine.get_current_network_signature(),
            "network_profiles": self.engine.profiles.list_profiles(),
            "helper": self.engine.get_helper_status(),
            "settings": dict(self.engine.settings),
            "incidents": self.engine.incidents.list_recent(hours=24)[:50],
            "incident_summary": self.engine.incidents.summary_24h(),
            "persistence": {"installed": False, "legacy": False, "profile": None, "path": "", "detail": ""},
            "snapshot": None,
            "baseline_findings": [],
            "baseline_timestamp": self.engine.baseline_data.get("timestamp") if self.engine.baseline_data else None,
            "baseline_network": self.engine.baseline_data.get("network") if self.engine.baseline_data else None,
            "benchmark_history": self.engine.bench_history.list_entries(),
        }
        self.server, self.token = create_http_server(self.engine, host="127.0.0.1", port=0, session_token="test-secret-token")
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_root_serves_html_with_security_headers_and_web_standards(self):
        with urlopen(f"{self.base_url}/", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("Content-Security-Policy", resp.headers)
            html_doc = resp.read().decode("utf-8")

        self.assertIn('<meta name="color-scheme" content="light dark">', html_doc)
        self.assertIn("@layer reset, tokens, base, layout, components, utilities;", html_doc)
        # No global `*` reset
        self.assertIsNone(re.search(r"^\s*\*\s*\{", html_doc, re.MULTILINE))
        # No ARIA tablist misuse for primary page navigation
        self.assertNotIn('role="tablist"', html_doc)
        # Native dialog without redundant role="dialog" or aria-modal
        self.assertIn('<dialog id="restore-dialog" closedby="any"', html_doc)
        self.assertNotIn('role="dialog"', html_doc)
        self.assertNotIn("aria-modal", html_doc)
        # Semantic <search>, accessible scrollable table regions, skip link to #view-title, and :user-invalid validation
        self.assertIn("<search", html_doc)
        self.assertIn('role="region" aria-labelledby="overview-sysctl-caption"', html_doc)
        self.assertIn('id="overview-sysctl-caption" class="visually-hidden">', html_doc)
        self.assertIn('href="#view-title"', html_doc)
        self.assertIn(":user-invalid", html_doc)
        # Single h1 inside <main>
        main_part = html_doc.split("<main", 1)[1].split("</main>", 1)[0]
        self.assertEqual(len(re.findall(r"<h1\b", main_part)), 1)

    def test_api_rejects_missing_token_and_cross_origin_requests(self):
        # Missing X-Session-Token -> 403
        req_no_tok = Request(f"{self.base_url}/api/state")
        with self.assertRaises(HTTPError) as ctx:
            urlopen(req_no_tok, timeout=5)
        self.assertEqual(ctx.exception.code, 403)
        ctx.exception.close()

        # Valid token but cross-origin Origin header -> 403
        req_bad_origin = Request(
            f"{self.base_url}/api/state",
            headers={
                "X-Session-Token": self.token,
                "Origin": "https://malicious.example",
            },
        )
        with self.assertRaises(HTTPError) as ctx2:
            urlopen(req_bad_origin, timeout=5)
        self.assertEqual(ctx2.exception.code, 403)
        ctx2.exception.close()

        # Valid token + loopback Origin -> 200
        req_ok = Request(
            f"{self.base_url}/api/state",
            headers={
                "X-Session-Token": self.token,
                "Origin": f"http://127.0.0.1:{self.port}",
            },
        )
        with urlopen(req_ok, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(data["ok"])
            self.assertEqual(data["state"]["app_version"], "2.3.0")

    def test_api_bdp_cancel_and_persistent_baseline_lifecycle(self):
        headers = {
            "X-Session-Token": self.token,
            "Origin": f"http://127.0.0.1:{self.port}",
            "Content-Type": "application/json",
        }
        # 1. POST /api/bdp
        req_bdp = Request(
            f"{self.base_url}/api/bdp",
            data=json.dumps({"bandwidth_mbps": 500, "rtt_ms": 24}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urlopen(req_bdp, timeout=5) as resp:
            bdp_res = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(bdp_res["ok"])
            self.assertEqual(bdp_res["bdp"]["bdp_bytes"], 1500000)
            self.assertIn("kern.ipc.maxsockbuf", bdp_res["bdp"]["recommended"])

        # 2. POST /api/diag/cancel
        req_cancel = Request(
            f"{self.base_url}/api/diag/cancel",
            data=b"{}",
            headers=headers,
            method="POST",
        )
        with urlopen(req_cancel, timeout=5) as resp:
            cancel_res = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(cancel_res["ok"])

        # 3. Persistent baseline reload across engine restarts + POST /api/benchmark/clear
        with mock.patch.object(
            self.engine,
            "collect_benchmark_suite",
            return_value={"downlink_mbps": 450.0, "dns_ms": 11.0},
        ):
            rep = self.engine.capture_baseline()
            self.assertEqual(rep.status, "OK")
            self.assertTrue(self.baseline_file.exists())
            self.assertEqual(stat.S_IMODE(os.stat(self.baseline_file).st_mode), 0o600)

        reloaded = TCPOptimizerEngine(
            snapshot_manager=SnapshotManager(path=Path(self.tmp.name) / "snap.json"),
            baseline_path=self.baseline_file,
        )
        self.assertEqual(reloaded.baseline_benchmark, {"downlink_mbps": 450.0, "dns_ms": 11.0})

        req_clear = Request(
            f"{self.base_url}/api/benchmark/clear",
            data=b"{}",
            headers=headers,
            method="POST",
        )
        with urlopen(req_clear, timeout=5) as resp:
            clear_res = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(clear_res["ok"])
        self.assertFalse(self.baseline_file.exists())

    def test_network_profiles_save_batch_apply_and_delete(self):
        headers = {
            "X-Session-Token": self.token,
            "Origin": f"http://127.0.0.1:{self.port}",
            "Content-Type": "application/json",
        }
        fake_services = [{"name": "Wi-Fi", "device": "en0", "primary": True, "active": True, "dns_raw_list": ["Empty"], "mtu_int": 1500}]
        with mock.patch.object(self.engine, "list_services_with_details", return_value=fake_services), \
             mock.patch.object(tcp_optimizer, "read_all_tcp_sysctls", return_value={k: str(v) for k, v in MACOS_DEFAULTS.items()}):
            req_save = Request(
                f"{self.base_url}/api/profiles/save",
                data=json.dumps({
                    "name": "Home Fiber",
                    "service": "Wi-Fi",
                    "preset": "Balanced Gigabit",
                    "dns_mode": "preset",
                    "dns_servers": ["1.1.1.1", "1.0.0.1"],
                    "mtu": 1500,
                    "bind_current": True,
                }).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            with urlopen(req_save, timeout=5) as resp:
                saved = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(saved["ok"])
                prof_id = saved["profile"]["id"]

            self.assertEqual(stat.S_IMODE(os.stat(self.profiles_file).st_mode), 0o600)

            with mock.patch.object(tcp_optimizer, "run_privileged", return_value=(True, "", "")) as mock_priv:
                req_apply = Request(
                    f"{self.base_url}/api/profiles/apply",
                    data=json.dumps({"id": prof_id}).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                with urlopen(req_apply, timeout=5) as resp:
                    applied = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(applied["ok"])
                mock_priv.assert_called_once()
                shell_cmd = mock_priv.call_args[0][0]
                self.assertIn("kern.ipc.maxsockbuf=16777216", shell_cmd)
                self.assertIn("networksetup -setdnsservers Wi-Fi 1.1.1.1 1.0.0.1", shell_cmd)
                self.assertIn("networksetup -setMTU Wi-Fi 1500", shell_cmd)

            req_del = Request(
                f"{self.base_url}/api/profiles/delete",
                data=json.dumps({"id": prof_id}).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            with urlopen(req_del, timeout=5) as resp:
                deleted = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(deleted["ok"])
            self.assertFalse(self.profiles_file.exists())

    def test_benchmark_history_sqm_and_menu_status_endpoints(self):
        headers = {
            "X-Session-Token": self.token,
            "Origin": f"http://127.0.0.1:{self.port}",
            "Content-Type": "application/json",
        }
        # 1. Capture two baselines and select the first from history
        with mock.patch.object(self.engine, "collect_benchmark_suite", side_effect=[
            {"downlink_mbps": 310.0, "uplink_mbps": 25.0, "dns_ms": 14.0},
            {"downlink_mbps": 580.0, "uplink_mbps": 45.0, "dns_ms": 9.0},
        ]):
            self.engine.capture_baseline()
            time_entries_1 = self.engine.bench_history.list_entries()
            first_id = time_entries_1[0]["id"]
            self.engine.capture_baseline()

        entries = self.engine.bench_history.list_entries()
        self.assertEqual(len(entries), 2)
        self.assertEqual(self.engine.baseline_benchmark["downlink_mbps"], 580.0)

        req_sel = Request(
            f"{self.base_url}/api/benchmark/select-baseline",
            data=json.dumps({"id": first_id}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urlopen(req_sel, timeout=5) as resp:
            sel_res = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(sel_res["ok"])
        self.assertEqual(self.engine.baseline_benchmark["downlink_mbps"], 310.0)

        # 2. POST /api/sqm
        req_sqm = Request(
            f"{self.base_url}/api/sqm",
            data=json.dumps({"downlink_mbps": 400, "uplink_mbps": 40, "link_type": "docsis"}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urlopen(req_sqm, timeout=5) as resp:
            sqm_res = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(sqm_res["ok"])
            self.assertEqual(sqm_res["sqm"]["download_shaper_mbps"], 360.0)
            self.assertEqual(sqm_res["sqm"]["cake_keyword"], "docsis")

        # 3. GET /api/menu-status
        with mock.patch.object(self.engine, "pulse", return_value={"gw_ms": 2.4, "inet_ms": 8.2}):
            req_menu = Request(f"{self.base_url}/api/menu-status", headers=headers)
            with urlopen(req_menu, timeout=5) as resp:
                menu_res = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(menu_res["ok"])
                self.assertEqual(menu_res["status"], "OK")
                self.assertEqual(menu_res["badge"], "8 ms")

    def test_render_app_html_escapes_script_breakout_sequences(self):
        rendered = render_app_html('tok"en', {"evil": "</script><script>alert(1)</script>"})
        self.assertIn("tok&quot;en", rendered)
        self.assertNotIn("</script><script>alert(1)", rendered)
        self.assertIn("<\\/script>", rendered)

    def test_scoped_helper_server_socket_roundtrip_and_strict_allowlist(self):
        # Validate strict allowlist rejections raise ValueError before touching sockets
        with self.assertRaises(ValueError):
            validate_helper_operation({"verb": "exec_shell", "cmd": "id"})
        with self.assertRaises(ValueError):
            validate_helper_operation({"verb": "set_sysctls", "values": {"kern.hostname": 1}})
        with self.assertRaises(ValueError):
            validate_helper_operation({"verb": "set_mtu", "service": "Wi-Fi", "mtu": 100})
        with self.assertRaises(ValueError):
            validate_helper_operation({"verb": "set_dns", "service": "Wi-Fi", "servers": ["1.1.1.1; rm -rf /"]})

        recorded_cmds = []

        def fake_exec(cmd_argv):
            recorded_cmds.append(list(cmd_argv))
            return True, "", ""

        # Use /tmp directly so AF_UNIX sun_path stays well under macOS's 104-byte cap
        with tempfile.TemporaryDirectory(prefix="tcpopt-", dir="/tmp") as sock_dir:
            sock_path = Path(sock_dir) / "helper.sock"
            srv = ScopedHelperServer(sock_path, allowed_uid=os.getuid(), executor=fake_exec)
            srv.start_background()
            try:
                ping_res = send_helper_request(sock_path, {"verb": "ping"}, timeout=2.0)
                self.assertIsNotNone(ping_res)
                self.assertTrue(ping_res["ok"])
                self.assertEqual(ping_res["version"], tcp_optimizer.APP_VERSION)

                batch_res = send_helper_request(
                    sock_path,
                    {
                        "verb": "batch",
                        "ops": [
                            {"verb": "set_sysctls", "values": {"net.inet.tcp.delayed_ack": 0}},
                            {"verb": "set_dns", "service": "Wi-Fi", "servers": ["1.1.1.1"]},
                            {"verb": "set_mtu", "service": "Wi-Fi", "mtu": 1420, "sync_mss": True},
                        ],
                    },
                    timeout=3.0,
                )
                self.assertTrue(batch_res["ok"])
                self.assertIn(["/usr/sbin/sysctl", "-w", "net.inet.tcp.delayed_ack=0"], recorded_cmds)
                self.assertIn(["/usr/sbin/networksetup", "-setdnsservers", "Wi-Fi", "1.1.1.1"], recorded_cmds)
                self.assertIn(["/usr/sbin/networksetup", "-setMTU", "Wi-Fi", "1420"], recorded_cmds)
                self.assertIn(["/usr/sbin/sysctl", "-w", "net.inet.tcp.mssdflt=1380"], recorded_cmds)

                bad_res = send_helper_request(
                    sock_path,
                    {"verb": "batch", "ops": [{"verb": "set_sysctls", "values": {"kern.maxproc": 9999}}]},
                    timeout=2.0,
                )
                self.assertFalse(bad_res["ok"])
                self.assertIn("Unsupported sysctl key", bad_res["error"])
            finally:
                srv.stop()

    def test_incident_log_manager_transitions_and_http_endpoints(self):
        import time

        headers = {
            "X-Session-Token": self.token,
            "Origin": f"http://127.0.0.1:{self.port}",
            "Content-Type": "application/json",
        }
        mgr = self.engine.incidents
        base_ts = time.time() - 30.0
        # Baseline healthy sample
        self.assertIsNone(mgr.observe_sample(2.0, 12.0, network_label="en0 · 10.0.0.1", now_ts=base_ts))
        # Upstream outage transition
        outage = mgr.observe_sample(2.2, None, network_label="en0 · 10.0.0.1", now_ts=base_ts + 4.0)
        self.assertIsNotNone(outage)
        self.assertEqual(outage["severity"], "ERROR")
        self.assertEqual(outage["kind"], "upstream_outage")
        # Staying in outage does not spam duplicate rows
        self.assertIsNone(mgr.observe_sample(2.3, None, network_label="en0 · 10.0.0.1", now_ts=base_ts + 8.0))

        # Recovery 10s later records outage duration
        rec = mgr.observe_sample(2.0, 11.2, network_label="en0 · 10.0.0.1", now_ts=base_ts + 14.0)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["kind"], "recovered")
        self.assertIn("10s", rec["headline"])

        # High-latency hysteresis: spike -> 92 ms stays in HIGH_LATENCY -> 50 ms recovers
        spike = mgr.observe_sample(2.0, 140.0, network_label="en0 · 10.0.0.1", now_ts=base_ts + 18.0)
        self.assertIsNotNone(spike)
        self.assertEqual(spike["kind"], "latency_spike")
        self.assertIsNone(mgr.observe_sample(2.0, 92.0, network_label="en0 · 10.0.0.1", now_ts=base_ts + 20.0))
        rec2 = mgr.observe_sample(2.0, 50.0, network_label="en0 · 10.0.0.1", now_ts=base_ts + 24.0)
        self.assertIsNotNone(rec2)
        self.assertEqual(rec2["kind"], "recovered")

        # GET /api/incidents
        req_get = Request(f"{self.base_url}/api/incidents", headers=headers)
        with urlopen(req_get, timeout=5) as resp:
            inc_res = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(inc_res["ok"])
            self.assertEqual(len(inc_res["incidents"]), 4)
            self.assertEqual(inc_res["summary"]["outages"], 1)
            self.assertEqual(inc_res["summary"]["warnings"], 1)

        # POST /api/incidents/clear
        req_clr = Request(f"{self.base_url}/api/incidents/clear", data=b"{}", headers=headers, method="POST")
        with urlopen(req_clr, timeout=5) as resp:
            clr_res = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(clr_res["ok"])
        self.assertEqual(len(self.engine.incidents.list_recent(hours=24)), 0)

    def test_route_change_auto_switch_captive_guard_and_settings(self):
        headers = {
            "X-Session-Token": self.token,
            "Origin": f"http://127.0.0.1:{self.port}",
            "Content-Type": "application/json",
        }
        executed = []

        def fake_exec(cmd_argv):
            executed.append(list(cmd_argv))
            return True, "", ""

        with tempfile.TemporaryDirectory(prefix="tcpopt-", dir="/tmp") as sock_dir:
            sock_path = Path(sock_dir) / "helper.sock"
            srv = ScopedHelperServer(sock_path, allowed_uid=os.getuid(), executor=fake_exec)
            srv.start_background()
            try:
                self.engine.helper_sock_path = sock_path
                prof = self.engine.profiles.save_profile(
                    name="Hotel Wi-Fi",
                    fingerprint="Wi-Fi|en0|11:22:33:44:55:66",
                    network_label="Wi-Fi · 172.16.0.1 (en0)",
                    service="Wi-Fi",
                    preset="Low-Latency / Gaming",
                    dns_servers=["1.1.1.1"],
                    auto_apply=True,
                )
                fake_services = [
                    {"name": "Wi-Fi", "device": "en0", "primary": True, "active": True, "dns_raw_list": ["Empty"], "mtu_int": 1500}
                ]
                self.engine.get_current_network_signature = lambda services=None: {
                    "service": "Wi-Fi",
                    "interface": "en0",
                    "gateway_ip": "172.16.0.1",
                    "gateway_hw": "11:22:33:44:55:66",
                    "fingerprint": "Wi-Fi|en0|11:22:33:44:55:66",
                    "label": "Wi-Fi · 172.16.0.1 (en0)",
                    "matched_profile": prof["name"],
                    "matched_profile_id": prof["id"],
                }

                # 1. Captive portal active -> static DNS must be skipped while sysctls still apply via helper
                captive_rep = tcp_optimizer.DiagnosticReport(
                    title="Captive Portal Check",
                    status="WARNING",
                    summary="Captive portal detected.",
                    meta={"captive_detected": True, "portal_url": "http://portal.hotel.example/login"},
                )
                with mock.patch.object(self.engine, "list_services_with_details", return_value=fake_services), \
                     mock.patch.object(tcp_optimizer, "read_all_tcp_sysctls", return_value={k: str(v) for k, v in MACOS_DEFAULTS.items()}), \
                     mock.patch.object(self.engine, "collect_captive_portal", return_value=(captive_rep, "http")):
                    req_rc = Request(
                        f"{self.base_url}/api/network/route-changed",
                        data=json.dumps({"trigger": "nwpath"}).encode("utf-8"),
                        headers=headers,
                        method="POST",
                    )
                    with urlopen(req_rc, timeout=5) as resp:
                        rc_res = json.loads(resp.read().decode("utf-8"))
                        self.assertTrue(rc_res["ok"])
                        self.assertTrue(rc_res["switched"])
                        self.assertTrue(rc_res["captive_skipped_dns"])

                self.assertFalse(any("-setdnsservers" in c for c in executed))
                self.assertTrue(any("net.inet.tcp.delayed_ack=0" in " ".join(c) for c in executed))

                # 2. POST /api/settings toggles auto_switch_profiles
                req_set = Request(
                    f"{self.base_url}/api/settings",
                    data=json.dumps({"auto_switch_profiles": False}).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                with urlopen(req_set, timeout=5) as resp:
                    set_res = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(set_res["ok"])
                    self.assertFalse(set_res["state"]["settings"]["auto_switch_profiles"])
            finally:
                srv.stop()


if __name__ == "__main__":
    unittest.main()
