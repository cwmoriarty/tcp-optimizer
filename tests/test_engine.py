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
    MACOS_DEFAULTS,
    SnapshotManager,
    TCPOptimizerEngine,
    create_http_server,
    parse_batch_sysctl_output,
    prepare_sysctl_diff,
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
        self.engine = TCPOptimizerEngine(
            snapshot_manager=SnapshotManager(path=Path(self.tmp.name) / "snap.json")
        )
        # Stub out live OS subprocess calls on the engine so tests run fast on macOS & Linux CI
        self.engine.get_full_state = lambda: {
            "app_version": "2.0.0",
            "is_macos": True,
            "platform_version": "15.0",
            "tcp_keys": tcp_optimizer.TCP_KEYS,
            "presets": tcp_optimizer.PRESETS,
            "macos_defaults": tcp_optimizer.MACOS_DEFAULTS,
            "sysctls": {k: str(v) for k, v in tcp_optimizer.MACOS_DEFAULTS.items()},
            "services": [{"name": "Wi-Fi", "device": "en0", "enabled": True, "port": "Wi-Fi", "dns": "1.1.1.1", "mtu": "1500 bytes"}],
            "persistence": {"installed": False, "legacy": False, "path": "", "detail": ""},
            "snapshot": None,
            "baseline_findings": [],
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
            self.assertEqual(data["state"]["app_version"], "2.0.0")

    def test_render_app_html_escapes_script_breakout_sequences(self):
        rendered = render_app_html('tok"en', {"evil": "</script><script>alert(1)</script>"})
        self.assertIn("tok&quot;en", rendered)
        self.assertNotIn("</script><script>alert(1)", rendered)
        self.assertIn("<\\/script>", rendered)


if __name__ == "__main__":
    unittest.main()
