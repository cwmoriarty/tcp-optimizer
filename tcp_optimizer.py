#!/usr/bin/env python3
"""
TCP Optimizer for macOS
-----------------------
Diagnostic, network remediation, and kernel TCP/UDP tuning tool for macOS.

Separates physical Wi-Fi, Ethernet negotiation, DNS, MTU, packet-loss, and
bufferbloat bottlenecks from kernel socket buffer limits, provides one-click
remediations with multi-point rollback snapshots, and hosts a native macOS
WKWebView desktop interface (with browser fallback and `--cli` mode) using
only Python's standard library.

Run desktop app:   python3 tcp_optimizer.py
Run in browser:    python3 tcp_optimizer.py --browser
Run headless CLI:  python3 tcp_optimizer.py --cli
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import HTTPRedirectHandler, Request as UrlRequest, build_opener

from diagnostics import (
    DiagnosticReport,
    _active_devices_from_ifconfig,
    calculate_bdp_recommendation,
    calculate_sqm_recommendation,
    compare_benchmarks,
    extract_benchmark_metrics,
    extract_default_gateway,
    format_benchmark_findings,
    format_benchmark_raw,
    parse_captive_portal_output,
    parse_dns_output,
    parse_ifconfig_output,
    parse_nettop_output,
    parse_network_services,
    parse_networkquality_output,
    parse_ping_output,
    parse_pmtud_output,
    parse_service_order_output,
    parse_tcp_stats_output,
    parse_traceroute_output,
    parse_wifi_output,
    synthesize_diagnostics,
)
from ui import launch_ui, render_app_html

APP_NAME = "TCP Optimizer"
APP_VERSION = "2.3.0"
LAUNCH_DAEMON_LABEL = "com.cwmoriarty.tcpoptimizer"
LEGACY_LAUNCH_DAEMON_LABEL = "com.punksm4ck.tcpoptimizer"
LAUNCH_DAEMON_PATH = f"/Library/LaunchDaemons/{LAUNCH_DAEMON_LABEL}.plist"
LEGACY_LAUNCH_DAEMON_PATH = f"/Library/LaunchDaemons/{LEGACY_LAUNCH_DAEMON_LABEL}.plist"
SCRIPT_INSTALL_PATH = "/usr/local/sbin/tcpoptimizer-apply.sh"

HELPER_DAEMON_LABEL = "com.cwmoriarty.tcpoptimizer.helper"
HELPER_DAEMON_PLIST = f"/Library/LaunchDaemons/{HELPER_DAEMON_LABEL}.plist"
HELPER_BIN_PATH = "/usr/local/sbin/tcpoptimizer-helper"
HELPER_SOCK_DIR = "/var/run/tcpoptimizer"
DEFAULT_HELPER_SOCK = Path(f"{HELPER_SOCK_DIR}/helper.sock")

CONFIG_DIR = Path.home() / ".config" / "tcp-optimizer"
DEFAULT_SNAPSHOT_PATH = CONFIG_DIR / "snapshots.json"
LEGACY_SNAPSHOT_PATH = CONFIG_DIR / "last_snapshot.json"
DEFAULT_BASELINE_PATH = CONFIG_DIR / "baseline.json"
DEFAULT_PROFILES_PATH = CONFIG_DIR / "network_profiles.json"
DEFAULT_BENCH_HISTORY_PATH = CONFIG_DIR / "benchmark_history.json"
DEFAULT_INCIDENTS_PATH = CONFIG_DIR / "incidents.json"
DEFAULT_SETTINGS_PATH = CONFIG_DIR / "settings.json"
MAX_SNAPSHOT_HISTORY = 10
MAX_NETWORK_PROFILES = 25
MAX_BENCH_HISTORY = 30
MAX_INCIDENTS = 200

AIRPORT_BIN = (
    "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/"
    "Current/Resources/airport"
)

# Canonical top-to-bottom network layer order for automated full runs (`Run all checks`)
CHECK_SEQUENCE = [
    "wifi",
    "ifconfig",
    "services",
    "ping",
    "nettop",
    "captive",
    "dns",
    "pmtud",
    "tcp_stats",
    "networkquality",
]

# Full set of runnable diagnostic checks (includes on-demand MTR-style `traceroute`)
ALL_CHECK_IDS = [
    "wifi",
    "ifconfig",
    "services",
    "ping",
    "nettop",
    "traceroute",
    "captive",
    "dns",
    "pmtud",
    "tcp_stats",
    "networkquality",
]

# ---------------------------------------------------------------------------
# Supported macOS sysctl keys with documented bounds.
# ---------------------------------------------------------------------------
TCP_KEYS = {
    "net.inet.tcp.sendspace": {
        "label": "Send buffer (bytes)",
        "min": 16384,
        "max": 4194304,
        "kind": "int",
        "help": "Initial per-socket send buffer; macOS auto-tunes above this when window scaling is active.",
    },
    "net.inet.tcp.recvspace": {
        "label": "Receive buffer (bytes)",
        "min": 16384,
        "max": 4194304,
        "kind": "int",
        "help": "Initial per-socket receive buffer.",
    },
    "net.inet.tcp.autorcvbufmax": {
        "label": "Auto-tune recv buffer max (bytes)",
        "min": 65536,
        "max": 16777216,
        "kind": "int",
        "help": "Ceiling for automatic receive-window growth on high bandwidth-delay links.",
    },
    "net.inet.tcp.autosndbufmax": {
        "label": "Auto-tune send buffer max (bytes)",
        "min": 65536,
        "max": 16777216,
        "kind": "int",
        "help": "Ceiling for automatic send-window growth.",
    },
    "net.inet.tcp.win_scale_factor": {
        "label": "Window scale factor",
        "min": 0,
        "max": 8,
        "kind": "int",
        "help": "RFC 1323 window scaling exponent; nonzero enables scaling above 64 KB.",
    },
    "net.inet.tcp.delayed_ack": {
        "label": "Delayed ACK mode",
        "min": 0,
        "max": 3,
        "kind": "int",
        "help": "0 disables delayed ACKs (lower interactive latency); 3 is the macOS heuristic default.",
    },
    "net.inet.tcp.mssdflt": {
        "label": "Default MSS (bytes)",
        "min": 512,
        "max": 1460,
        "kind": "int",
        "help": "Default TCP maximum segment size before Path MTU Discovery completes.",
    },
    "net.inet.tcp.ecn": {
        "label": "ECN mode (0=off, 1=on)",
        "min": 0,
        "max": 2,
        "kind": "int",
        "help": "Explicit Congestion Notification allows routers to signal queue pressure without dropping packets.",
    },
    "net.inet.tcp.l4s": {
        "label": "L4S mode (0=off, 1=on)",
        "min": 0,
        "max": 1,
        "kind": "int",
        "help": "Low Latency, Low Loss, Scalable Throughput signaling on supported links.",
    },
    "net.inet.tcp.accurate_ecn": {
        "label": "Accurate ECN (0=off, 1=on)",
        "min": 0,
        "max": 1,
        "kind": "int",
        "help": "Finer congestion feedback reporting for ECN/L4S flows.",
    },
    "net.inet.udp.recvspace": {
        "label": "UDP/QUIC recv buffer (bytes)",
        "min": 42080,
        "max": 8388608,
        "kind": "int",
        "help": "Incoming UDP socket buffer ceiling (affects HTTP/3 QUIC, FaceTime, and WireGuard).",
    },
    "kern.ipc.maxsockbuf": {
        "label": "Max socket buffer (bytes)",
        "min": 2097152,
        "max": 33554432,
        "kind": "int",
        "help": "Global kernel socket buffer ceiling; must be >= autorcvbufmax and autosndbufmax.",
    },
}

REMOVED_UNSUPPORTED_KEYS = ["net.inet.tcp.rfc1323", "net.inet.tcp.slowstart_flightsize"]

PRESETS = {
    "Balanced Gigabit": {
        "kern.ipc.maxsockbuf": 16777216,
        "net.inet.tcp.sendspace": 262144,
        "net.inet.tcp.recvspace": 262144,
        "net.inet.tcp.autorcvbufmax": 8388608,
        "net.inet.tcp.autosndbufmax": 8388608,
        "net.inet.tcp.win_scale_factor": 6,
        "net.inet.tcp.delayed_ack": 3,
        "net.inet.tcp.ecn": 1,
    },
    "High-Throughput / Large Downloads": {
        "kern.ipc.maxsockbuf": 33554432,
        "net.inet.tcp.sendspace": 524288,
        "net.inet.tcp.recvspace": 524288,
        "net.inet.tcp.autorcvbufmax": 16777216,
        "net.inet.tcp.autosndbufmax": 16777216,
        "net.inet.udp.recvspace": 4194304,
        "net.inet.tcp.win_scale_factor": 8,
        "net.inet.tcp.delayed_ack": 3,
        "net.inet.tcp.ecn": 1,
    },
    "Low-Latency / Gaming": {
        "net.inet.tcp.sendspace": 131072,
        "net.inet.tcp.recvspace": 131072,
        "net.inet.tcp.autorcvbufmax": 4194304,
        "net.inet.tcp.autosndbufmax": 4194304,
        "net.inet.tcp.win_scale_factor": 4,
        "net.inet.tcp.delayed_ack": 0,
        "net.inet.tcp.ecn": 1,
        "net.inet.tcp.l4s": 1,
        "net.inet.tcp.accurate_ecn": 1,
    },
    "macOS Default (reset)": None,
}

MACOS_DEFAULTS = {
    "kern.ipc.maxsockbuf": 8388608,
    "net.inet.tcp.sendspace": 131072,
    "net.inet.tcp.recvspace": 131072,
    "net.inet.tcp.autorcvbufmax": 4194304,
    "net.inet.tcp.autosndbufmax": 4194304,
    "net.inet.udp.recvspace": 786896,
    "net.inet.tcp.win_scale_factor": 3,
    "net.inet.tcp.delayed_ack": 3,
    "net.inet.tcp.mssdflt": 512,
    "net.inet.tcp.ecn": 1,
    "net.inet.tcp.l4s": 0,
    "net.inet.tcp.accurate_ecn": 0,
}

BUFFER_CHILD_KEYS = (
    "net.inet.tcp.autorcvbufmax",
    "net.inet.tcp.autosndbufmax",
    "net.inet.tcp.sendspace",
    "net.inet.tcp.recvspace",
    "net.inet.udp.recvspace",
)


def is_macos():
    return platform.system() == "Darwin"


def run(cmd, timeout=15, cancel_event=None, proc_registry=None):
    """
    Run a non-privileged command and return `(ok, stdout, stderr)`.
    When `cancel_event` or `proc_registry` is provided, tracks the child process
    so in-flight long-running checks (like `networkQuality`) can be cancelled
    immediately without waiting for `timeout`.
    """
    if cancel_event is not None and cancel_event.is_set():
        return False, "", "Cancelled"

    if cancel_event is None and proc_registry is None:
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return p.returncode == 0, p.stdout.strip(), p.stderr.strip()
        except subprocess.TimeoutExpired as e:
            out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
            err = e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
            timeout_msg = f"Command timed out after {timeout}s"
            err_msg = f"{err.strip()}\n{timeout_msg}".strip() if err.strip() else timeout_msg
            return False, out.strip(), err_msg
        except Exception as e:
            return False, "", str(e)

    proc = None
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if proc_registry is not None:
            proc_registry.add(proc)
        deadline = time.monotonic() + timeout
        while True:
            if cancel_event is not None and cancel_event.is_set():
                proc.terminate()
                try:
                    out, err = proc.communicate(timeout=1.5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    out, err = proc.communicate()
                return False, (out or "").strip(), "Cancelled"
            rem = deadline - time.monotonic()
            if rem <= 0:
                proc.terminate()
                try:
                    out, err = proc.communicate(timeout=1.5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    out, err = proc.communicate()
                timeout_msg = f"Command timed out after {timeout}s"
                err_s = (err or "").strip()
                return False, (out or "").strip(), (f"{err_s}\n{timeout_msg}" if err_s else timeout_msg)
            try:
                out, err = proc.communicate(timeout=min(0.25, rem))
                return proc.returncode == 0, (out or "").strip(), (err or "").strip()
            except subprocess.TimeoutExpired:
                continue
    except Exception as e:
        return False, "", str(e)
    finally:
        if proc is not None and proc_registry is not None:
            proc_registry.discard(proc)


def run_privileged(shell_command):
    """
    Execute a shell command as root via macOS's native authentication dialog
    (`osascript ... with administrator privileges`). Passwords are never read
    or stored by this process.
    """
    escaped = shell_command.replace("\\", "\\\\").replace('"', '\\"')
    osa = f'do shell script "{escaped}" with administrator privileges'
    return run(["osascript", "-e", osa], timeout=90)


def parse_batch_sysctl_output(stdout_text, keys=None):
    """
    Parse batched `sysctl key1 key2 ...` output (`key: value` on macOS or
    `key = value` on Linux) into `{key: str_val_or_None}`.
    """
    target_keys = list(keys) if keys is not None else list(TCP_KEYS.keys())
    parsed = {k: None for k in target_keys}
    for line in (stdout_text or "").splitlines():
        m = re.match(r"^([a-zA-Z0-9_.]+)\s*[:=]\s*(.+)$", line.strip())
        if m:
            k, v = m.group(1), m.group(2).strip()
            if k in parsed:
                parsed[k] = v
    return parsed


def read_sysctl(key):
    ok, out, _ = run(["sysctl", "-n", key], timeout=5)
    return out if ok else None


def read_all_tcp_sysctls():
    """
    Read all supported `TCP_KEYS` in a single `sysctl` subprocess (~5 ms)
    instead of spawning 12 separate processes.
    """
    keys = list(TCP_KEYS.keys())
    _, out, _ = run(["sysctl", *keys], timeout=5)
    return parse_batch_sysctl_output(out, keys=keys)


def order_sysctl_writes(values, current_sysctls=None):
    """
    Order sysctl writes safely in BOTH directions for macOS XNU:
    - When raising `kern.ipc.maxsockbuf` (or when live value is unknown):
      `maxsockbuf` -> `autorcvbufmax`/`autosndbufmax` -> `sendspace`/`recvspace`/`udp` -> others.
    - When lowering `kern.ipc.maxsockbuf` below its current live value:
      `sendspace`/`recvspace`/`udp` -> `autorcvbufmax`/`autosndbufmax` -> `maxsockbuf` -> others,
      preventing XNU from rejecting a lowered ceiling while larger child buffers are active.
    """
    if not values:
        return {}

    lowering_max = False
    if "kern.ipc.maxsockbuf" in values and current_sysctls:
        cur_raw = current_sysctls.get("kern.ipc.maxsockbuf")
        if cur_raw is not None:
            try:
                lowering_max = int(values["kern.ipc.maxsockbuf"]) < int(cur_raw)
            except (TypeError, ValueError):
                lowering_max = False

    sock_init = ("net.inet.tcp.sendspace", "net.inet.tcp.recvspace", "net.inet.udp.recvspace")
    auto_ceil = ("net.inet.tcp.autorcvbufmax", "net.inet.tcp.autosndbufmax")

    if lowering_max:
        priority = [*sock_init, *auto_ceil, "kern.ipc.maxsockbuf"]
    else:
        priority = ["kern.ipc.maxsockbuf", *auto_ceil, *sock_init]

    ordered = {}
    for k in priority:
        if k in values:
            ordered[k] = values[k]
    for k, v in values.items():
        if k not in ordered:
            ordered[k] = v
    return ordered


def prepare_sysctl_diff(requested_values, current_sysctls=None):
    """
    Validate requested `{key: value}` bounds against `TCP_KEYS`, check cross-key
    `kern.ipc.maxsockbuf` headroom (auto-raising `maxsockbuf` when a raised
    child buffer exceeds the live ceiling, or raising `ValueError` if an
    explicitly requested `maxsockbuf` is smaller than a requested child buffer),
    filter out unchanged keys, and order writes safely.
    """
    if not isinstance(requested_values, dict):
        raise ValueError("Expected a mapping of sysctl keys to integer values.")

    live = current_sysctls if current_sysctls is not None else read_all_tcp_sysctls()
    validated_all = {}
    for key, raw_val in requested_values.items():
        if key not in TCP_KEYS:
            raise ValueError(f"Unsupported sysctl key: {key}")
        meta = TCP_KEYS[key]
        if isinstance(raw_val, bool):
            raise ValueError(f"{key}: '{raw_val}' is not a valid integer.")
        try:
            val = int(raw_val)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{key}: '{raw_val}' is not a valid integer.") from exc
        if not (meta["min"] <= val <= meta["max"]):
            raise ValueError(
                f"{key}: {val} is outside the safe range {meta['min']}–{meta['max']}."
            )
        validated_all[key] = val

    # Cross-key headroom check between child buffers and kern.ipc.maxsockbuf
    effective = {}
    for k in TCP_KEYS:
        if k in validated_all:
            effective[k] = validated_all[k]
        elif live.get(k) is not None:
            try:
                effective[k] = int(live[k])
            except ValueError:
                pass

    requested_children = [validated_all[k] for k in BUFFER_CHILD_KEYS if k in validated_all]
    if requested_children:
        max_req_child = max(requested_children)
        eff_maxsock = effective.get("kern.ipc.maxsockbuf")
        if "kern.ipc.maxsockbuf" in validated_all:
            if validated_all["kern.ipc.maxsockbuf"] < max_req_child:
                raise ValueError(
                    f"kern.ipc.maxsockbuf ({validated_all['kern.ipc.maxsockbuf']:,}) must be >= "
                    f"requested socket buffer ceiling ({max_req_child:,})."
                )
        elif eff_maxsock is not None and eff_maxsock < max_req_child:
            # Automatically raise maxsockbuf (with XNU sbreserve headroom) so child write succeeds
            validated_all["kern.ipc.maxsockbuf"] = min(
                TCP_KEYS["kern.ipc.maxsockbuf"]["max"],
                max(max_req_child, min(33554432, max_req_child * 2)),
            )

    diff_only = {}
    for key, val in validated_all.items():
        if live.get(key) is not None and str(live[key]) == str(val):
            continue
        diff_only[key] = val

    return order_sysctl_writes(diff_only, current_sysctls=live)


def apply_sysctl_values(values, current_sysctls=None):
    """
    Apply `{sysctl_key: int_val}` in a single privileged call, isolating each
    write with `;` so an unsupported OID on a specific macOS release cannot
    abort the rest of the batch.
    """
    if not values:
        return True, [], [], ""
    ordered = order_sysctl_writes(values, current_sysctls=current_sysctls)
    parts = []
    for k, v in ordered.items():
        if k not in TCP_KEYS:
            raise ValueError(f"Unsupported sysctl key: {k}")
        int_v = int(v)
        parts.append(f"(sysctl -w {k}={int_v} >/dev/null 2>&1 && echo APPLIED:{k}) || echo FAILED:{k}")

    ok, out, err = run_privileged(" ; ".join(parts))
    if not ok and not out:
        return False, [], list(ordered.keys()), err or out

    applied, failed = [], []
    for line in out.splitlines():
        if line.startswith("APPLIED:"):
            applied.append(line.split(":", 1)[1])
        elif line.startswith("FAILED:"):
            failed.append(line.split(":", 1)[1])
    return (len(failed) == 0), applied, failed, out


def _format_ping_target(ip, iface=None):
    """Format IPv4/IPv6 ping target, attaching `%iface` to IPv6 link-local addresses."""
    if not ip:
        return None
    if ":" in ip and ip.lower().startswith("fe80:") and "%" not in ip and iface:
        return f"{ip}%{iface}"
    return ip


def _build_ping_cmd(ip, iface=None, count=1, interval=None, wait_ms=1000):
    """Construct macOS `ping` or `ping6` command with proper timeout flags."""
    target = _format_ping_target(ip, iface)
    if ":" in target:
        cmd = ["ping6", "-c", str(count), "-X", str(max(1, int(round(wait_ms / 1000.0))))]
        if interval is not None and count > 1:
            cmd.extend(["-i", str(interval)])
        cmd.append(target)
        return cmd
    cmd = ["ping", "-c", str(count), "-W", str(wait_ms)]
    if interval is not None and count > 1:
        cmd.extend(["-i", str(interval)])
    cmd.append(target)
    return cmd


def _parse_single_ping_rtt(out):
    """Extract average RTT (when summary present) or single-probe RTT in ms."""
    m_avg = re.search(
        r"round-trip min/avg/max/std-?dev\s*=\s*[\d\.]+/([\d\.]+)/",
        out or "",
    )
    if m_avg:
        return float(m_avg.group(1))
    m = re.search(r"time[=<]([\d\.]+)\s*ms", out or "")
    return float(m.group(1)) if m else None


def _parse_mtu_int(mtu_output):
    """Extract numeric MTU from `networksetup -getMTU <service>` output."""
    m = re.search(r"Current Setting:\s*(\d+)", mtu_output or "")
    return int(m.group(1)) if m else None


def _parse_dns_servers_list(dns_output):
    """Parse `networksetup -getdnsservers <service>` into server list or `['Empty']`."""
    if not dns_output or "There aren't any DNS Servers" in dns_output:
        return ["Empty"]
    servers = [line.strip() for line in dns_output.splitlines() if line.strip()]
    return servers if servers else ["Empty"]


def _write_private_json(path, payload):
    """Atomically write JSON with `0700` parent dir and `0600` file permissions."""
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(parent))
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


class SnapshotManager:
    """
    Persists a bounded ring of up to `MAX_SNAPSHOT_HISTORY` pre-change network
    snapshots (`0600` permissions) so users can revert either their most recent
    change or an earlier baseline (such as original pre-tuning settings).
    """

    def __init__(self, path=None):
        self.path = Path(path) if path is not None else DEFAULT_SNAPSHOT_PATH
        self._legacy_path = LEGACY_SNAPSHOT_PATH if path is None else None

    def _load_all(self):
        target = self.path
        if not target.exists() and self._legacy_path and self._legacy_path.exists():
            target = self._legacy_path
        if not target.exists():
            return []
        try:
            with open(target, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError):
            return []

        if isinstance(data, dict) and isinstance(data.get("snapshots"), list):
            return [s for s in data["snapshots"] if isinstance(s, dict)]
        if isinstance(data, dict) and "timestamp" in data:
            if "id" not in data:
                data["id"] = "legacy-0"
            return [data]
        return []

    def _save_all(self, snapshots):
        if not snapshots:
            for p in (self.path, self._legacy_path):
                if p and p.exists():
                    try:
                        p.unlink()
                    except OSError:
                        pass
            return
        _write_private_json(self.path, {"snapshots": snapshots[:MAX_SNAPSHOT_HISTORY]})
        if self._legacy_path and self._legacy_path != self.path and self._legacy_path.exists():
            try:
                self._legacy_path.unlink()
            except OSError:
                pass

    def list_snapshots(self):
        items = []
        for s in self._load_all():
            items.append({
                "id": s.get("id") or s.get("timestamp"),
                "timestamp": s.get("timestamp"),
                "reason": s.get("reason") or "Configuration change",
                "sysctl_count": len(s.get("sysctls") or {}),
                "service_count": len(s.get("services") or {}),
            })
        return items

    def load(self, snapshot_id=None):
        snaps = self._load_all()
        if not snaps:
            return None
        if snapshot_id:
            for s in snaps:
                if s.get("id") == snapshot_id or s.get("timestamp") == snapshot_id:
                    return s
            return None
        return snaps[0]

    def summary(self):
        snaps = self.list_snapshots()
        if not snaps:
            return None
        latest = snaps[0]
        return {
            "id": latest["id"],
            "timestamp": latest["timestamp"],
            "reason": latest["reason"],
            "count": len(snaps),
            "history": snaps,
        }

    def save(self, reason, sysctls, services_detail):
        clean_sysctls = {}
        for k, v in (sysctls or {}).items():
            if k in TCP_KEYS and v is not None:
                try:
                    clean_sysctls[k] = int(v)
                except ValueError:
                    pass

        svc_map = {}
        svc_order = []
        for s in services_detail or []:
            name = s["name"]
            svc_order.append(name)
            svc_map[name] = {
                "dns_servers": s.get("dns_raw_list") or ["Empty"],
                "mtu": s.get("mtu_int"),
            }

        entry = {
            "id": f"snap-{int(time.time() * 1000)}-{secrets.token_hex(3)}",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "reason": reason,
            "sysctls": clean_sysctls,
            "service_order": svc_order,
            "services": svc_map,
        }

        existing = self._load_all()
        updated = [entry, *existing][:MAX_SNAPSHOT_HISTORY]
        self._save_all(updated)
        return self.summary()

    def build_restore_commands(self, snapshot, current_sysctls=None):
        """Construct shell command list to restore `snapshot` in a single admin prompt."""
        cmds = []
        sysctls = order_sysctl_writes(snapshot.get("sysctls") or {}, current_sysctls=current_sysctls)
        for k, v in sysctls.items():
            if k in TCP_KEYS:
                cmds.append(f"(sysctl -w {k}={int(v)} >/dev/null 2>&1 || true)")

        for svc_name, cfg in (snapshot.get("services") or {}).items():
            dns_list = cfg.get("dns_servers") or ["Empty"]
            dns_args = " ".join(shlex.quote(str(x)) for x in dns_list)
            cmds.append(f"(networksetup -setdnsservers {shlex.quote(svc_name)} {dns_args} >/dev/null 2>&1 || true)")
            mtu_int = cfg.get("mtu")
            if isinstance(mtu_int, int) and 576 <= mtu_int <= 9000:
                cmds.append(f"(networksetup -setMTU {shlex.quote(svc_name)} {mtu_int} >/dev/null 2>&1 || true)")

        order = snapshot.get("service_order") or []
        if order:
            order_args = " ".join(shlex.quote(str(n)) for n in order)
            cmds.append(f"(networksetup -ordernetworkservices {order_args} >/dev/null 2>&1 || true)")

        cmds.append("(dscacheutil -flushcache >/dev/null 2>&1; killall -HUP mDNSResponder >/dev/null 2>&1 || true)")
        return cmds

    def build_restore_ops(self, snapshot, current_sysctls=None):
        """Build allowlisted structured helper operations to restore `snapshot`."""
        ops = []
        sysctls = order_sysctl_writes(snapshot.get("sysctls") or {}, current_sysctls=current_sysctls)
        if sysctls:
            ops.append({"verb": "set_sysctls", "values": {k: int(v) for k, v in sysctls.items() if k in TCP_KEYS}})

        for svc_name, cfg in (snapshot.get("services") or {}).items():
            dns_list = cfg.get("dns_servers") or ["Empty"]
            ops.append({"verb": "set_dns", "service": svc_name, "servers": [str(x) for x in dns_list]})
            mtu_int = cfg.get("mtu")
            if isinstance(mtu_int, int) and 576 <= mtu_int <= 9000:
                ops.append({"verb": "set_mtu", "service": svc_name, "mtu": mtu_int})

        order = snapshot.get("service_order") or []
        if order:
            ops.append({"verb": "order_services", "services": [str(n) for n in order]})

        ops.append({"verb": "flush_dns"})
        return ops

    def restore(self, snapshot_id=None, helper_sock_path=None):
        snaps = self._load_all()
        if not snaps:
            return False, "No saved snapshot found to restore."

        target_idx = 0
        if snapshot_id:
            found = None
            for idx, s in enumerate(snaps):
                if s.get("id") == snapshot_id or s.get("timestamp") == snapshot_id:
                    found = idx
                    break
            if found is None:
                return False, f"Snapshot '{snapshot_id}' was not found."
            target_idx = found

        snap = snaps[target_idx]
        live_sysctls = read_all_tcp_sysctls()
        used_helper = False
        if helper_sock_path:
            ops = self.build_restore_ops(snap, current_sysctls=live_sysctls)
            h_res = send_helper_request(helper_sock_path, {"verb": "batch", "ops": ops})
            if h_res is not None:
                used_helper = True
                if not h_res.get("ok"):
                    return False, h_res.get("error") or "Helper failed to restore snapshot."

        if not used_helper:
            cmds = self.build_restore_commands(snap, current_sysctls=live_sysctls)
            ok, out, err = run_privileged(" ; ".join(cmds))
            if not ok:
                return False, err or out or "Administrator authorization cancelled."

        # Unwind snapshots up through the restored point while keeping older baselines intact
        remaining = snaps[target_idx + 1:]
        self._save_all(remaining)
        return True, f"Restored settings captured {snap.get('timestamp', 'earlier')}."


# ---------------------------------------------------------------------------
# Scoped Privileged Helper (AF_UNIX + LOCAL_PEERCRED + Strict Allowlist)
# ---------------------------------------------------------------------------
def _validate_service_name(name):
    if not isinstance(name, str):
        raise ValueError("Service name must be a string.")
    clean = name.strip()
    if not clean or len(clean) > 128 or any(ch in clean for ch in ("\x00", "\n", "\r")):
        raise ValueError("Invalid network service name.")
    return clean


def validate_helper_operation(op, key_specs=None):
    """
    Validate a single structured helper operation dict and translate it into
    an allowlisted list of `(argv_list, tolerate_error, label)` tuples.
    Never constructs shell strings (`shell=False` execution only).
    """
    specs = key_specs or TCP_KEYS
    if not isinstance(op, dict):
        raise ValueError("Operation must be a JSON object.")
    verb = op.get("verb")

    if verb == "set_sysctls":
        values = op.get("values")
        if not isinstance(values, dict) or not values:
            raise ValueError("set_sysctls requires a non-empty values mapping.")
        plan = []
        for k, raw_v in values.items():
            if k not in specs:
                raise ValueError(f"Unsupported sysctl key: {k}")
            if isinstance(raw_v, bool):
                raise ValueError(f"{k}: boolean not allowed.")
            val = int(raw_v)
            meta = specs[k]
            if not (meta["min"] <= val <= meta["max"]):
                raise ValueError(f"{k}: {val} outside allowed range {meta['min']}-{meta['max']}.")
            plan.append((["/usr/sbin/sysctl", "-w", f"{k}={val}"], True, k))
        return plan

    if verb == "set_dns":
        svc = _validate_service_name(op.get("service"))
        servers = op.get("servers")
        if not isinstance(servers, list) or not servers or len(servers) > 8:
            raise ValueError("set_dns requires 1 to 8 resolver entries.")
        clean_servers = []
        for s in servers:
            if not isinstance(s, str) or not re.match(r"^(Empty|[0-9a-fA-F:.]+)$", s):
                raise ValueError(f"Invalid DNS server address: {s}")
            clean_servers.append(s)
        return [
            (["/usr/sbin/networksetup", "-setdnsservers", svc, *clean_servers], False, f"dns:{svc}"),
            (["/usr/bin/dscacheutil", "-flushcache"], True, "flush_cache"),
            (["/usr/bin/killall", "-HUP", "mDNSResponder"], True, "hup_mdns"),
        ]

    if verb == "flush_dns":
        return [
            (["/usr/bin/dscacheutil", "-flushcache"], True, "flush_cache"),
            (["/usr/bin/killall", "-HUP", "mDNSResponder"], True, "hup_mdns"),
        ]

    if verb == "set_mtu":
        svc = _validate_service_name(op.get("service"))
        raw_mtu = op.get("mtu")
        if isinstance(raw_mtu, bool):
            raise ValueError("Invalid MTU.")
        mtu_int = int(raw_mtu)
        if not (576 <= mtu_int <= 9000):
            raise ValueError("MTU must be between 576 and 9000 bytes.")
        plan = [(["/usr/sbin/networksetup", "-setMTU", svc, str(mtu_int)], False, f"mtu:{svc}")]
        if op.get("sync_mss"):
            mss = max(512, min(1460, mtu_int - 40))
            plan.append((["/usr/sbin/sysctl", "-w", f"net.inet.tcp.mssdflt={mss}"], True, "net.inet.tcp.mssdflt"))
        return plan

    if verb == "renew_dhcp":
        dev = op.get("device")
        if not isinstance(dev, str) or not re.match(r"^en\d{1,2}$", dev):
            raise ValueError(f"Invalid interface device for DHCP renewal: {dev}")
        return [(["/usr/sbin/ipconfig", "set", dev, "DHCP"], False, f"dhcp:{dev}")]

    if verb == "order_services":
        svcs = op.get("services") or op.get("order")
        if not isinstance(svcs, list) or not svcs or len(svcs) > 32:
            raise ValueError("order_services requires a non-empty list of services.")
        clean_svcs = [_validate_service_name(s) for s in svcs]
        return [(["/usr/sbin/networksetup", "-ordernetworkservices", *clean_svcs], False, "order_services")]

    raise ValueError(f"Unsupported helper verb: {verb}")


def send_helper_request(sock_path, payload, timeout=15.0):
    """
    Send a JSON request over the scoped UNIX domain socket helper.
    Returns parsed response dict, or `None` if the helper socket is unavailable.
    """
    path_str = str(sock_path)
    if not path_str or not os.path.exists(path_str):
        return None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
            cli.settimeout(timeout)
            cli.connect(path_str)
            cli.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            chunks = []
            while True:
                data = cli.recv(4096)
                if not data:
                    break
                chunks.append(data)
                if b"\n" in data:
                    break
            raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
            return json.loads(raw) if raw else None
    except (OSError, json.JSONDecodeError):
        return None


class ScopedHelperServer:
    """
    Local UNIX-socket privileged helper server. Validates peer UID via
    macOS `LOCAL_PEERCRED` (plus `0600` socket permissions) and executes ONLY
    validated allowlist operations with `shell=False`.
    """

    LOCAL_PEERCRED = 0x001

    def __init__(self, sock_path, allowed_uid=None, executor=None):
        self.sock_path = Path(sock_path)
        self.allowed_uid = int(allowed_uid) if allowed_uid is not None else None
        self.executor = executor or self._default_executor
        self._stop = threading.Event()
        self._sock = None

    @staticmethod
    def _default_executor(argv):
        p = subprocess.run(argv, capture_output=True, text=True, timeout=20, shell=False)
        return p.returncode == 0, (p.stdout or "").strip(), (p.stderr or "").strip()

    def _check_peer_uid(self, conn):
        if self.allowed_uid is None:
            return True
        if sys.platform == "darwin":
            try:
                raw = conn.getsockopt(0, self.LOCAL_PEERCRED, 76)
                _, cr_uid = struct.unpack("II", raw[:8])
                return cr_uid in (0, self.allowed_uid)
            except OSError:
                return False
        return True

    def handle_payload(self, req):
        if not isinstance(req, dict):
            return {"ok": False, "error": "Request must be a JSON object."}
        verb = req.get("verb")
        if verb == "ping":
            return {"ok": True, "version": APP_VERSION, "allowed_uid": self.allowed_uid}

        if verb == "batch":
            ops = req.get("ops")
            if not isinstance(ops, list) or not ops or len(ops) > 32:
                return {"ok": False, "error": "batch requires 1 to 32 operations."}
            full_plan = []
            try:
                for op in ops:
                    full_plan.extend(validate_helper_operation(op))
            except (TypeError, ValueError) as exc:
                return {"ok": False, "error": str(exc)}

            applied = []
            failed = []
            last_err = ""
            for argv, tolerate, label in full_plan:
                try:
                    ok, out, err = self.executor(argv)
                except Exception as exc:
                    ok, out, err = False, "", str(exc)
                if ok:
                    applied.append(label)
                else:
                    failed.append(label)
                    last_err = err or out or f"Command failed: {label}"
                    if not tolerate:
                        return {
                            "ok": False,
                            "applied": applied,
                            "failed": failed,
                            "error": last_err,
                        }
            return {
                "ok": len(applied) > 0 or len(failed) == 0,
                "applied": applied,
                "failed": failed,
                "error": "" if not failed else last_err,
            }

        return {"ok": False, "error": f"Unknown helper verb: {verb}"}

    def start_listening(self):
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.sock_path))
        if self.allowed_uid is not None and os.geteuid() == 0:
            try:
                os.chown(str(self.sock_path), self.allowed_uid, 0)
            except OSError:
                pass
        os.chmod(str(self.sock_path), 0o600)
        srv.listen(8)
        srv.settimeout(0.3)
        self._sock = srv
        return srv

    def start_background(self):
        self.start_listening()
        t = threading.Thread(target=self.serve_forever, daemon=True)
        t.start()
        return t

    def serve_forever(self):
        if self._sock is None:
            self.start_listening()
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(5.0)
                if not self._check_peer_uid(conn):
                    conn.sendall(b'{"ok":false,"error":"Unauthorized peer UID."}\n')
                    continue
                try:
                    chunks = []
                    total = 0
                    while total < 32768:
                        data = conn.recv(4096)
                        if not data:
                            break
                        chunks.append(data)
                        total += len(data)
                        if b"\n" in data:
                            break
                    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
                    req = json.loads(raw) if raw else {}
                    resp = self.handle_payload(req)
                except Exception as exc:
                    resp = {"ok": False, "error": str(exc)}
                try:
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                except OSError:
                    pass

    def stop(self):
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass


def render_standalone_helper_script(python_executable):
    """
    Generate a self-contained root-owned `/usr/local/sbin/tcpoptimizer-helper`
    executable containing ONLY the allowlisted TCP_KEYS bounds and UNIX-socket
    dispatcher (zero imports from user-writable directories).
    """
    bounds_json = json.dumps(
        {k: {"min": v["min"], "max": v["max"]} for k, v in TCP_KEYS.items()},
        indent=2,
    )
    return f"""#!{python_executable}
\"\"\"TCP Optimizer scoped root helper daemon (allowlisted sysctl & networksetup only).\"\"\"
import argparse
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys

APP_VERSION = {APP_VERSION!r}
KEY_BOUNDS = {bounds_json}
LOCAL_PEERCRED = 0x001


def _clean_service(name):
    if not isinstance(name, str):
        raise ValueError("Service must be a string.")
    s = name.strip()
    if not s or len(s) > 128 or any(c in s for c in ("\\x00", "\\n", "\\r")):
        raise ValueError("Invalid service name.")
    return s


def build_plan(op):
    if not isinstance(op, dict):
        raise ValueError("Operation must be an object.")
    verb = op.get("verb")
    if verb == "set_sysctls":
        vals = op.get("values")
        if not isinstance(vals, dict) or not vals:
            raise ValueError("set_sysctls requires non-empty values.")
        plan = []
        for k, rv in vals.items():
            if k not in KEY_BOUNDS or isinstance(rv, bool):
                raise ValueError(f"Disallowed sysctl key/value: {{k}}")
            v = int(rv)
            b = KEY_BOUNDS[k]
            if not (b["min"] <= v <= b["max"]):
                raise ValueError(f"{{k}} out of bounds.")
            plan.append((["/usr/sbin/sysctl", "-w", f"{{k}}={{v}}"], True, k))
        return plan
    if verb == "set_dns":
        svc = _clean_service(op.get("service"))
        srvs = op.get("servers")
        if not isinstance(srvs, list) or not srvs or len(srvs) > 8:
            raise ValueError("Invalid DNS server list.")
        clean = []
        for s in srvs:
            if not isinstance(s, str) or not re.match(r"^(Empty|[0-9a-fA-F:.]+)$", s):
                raise ValueError(f"Invalid DNS IP: {{s}}")
            clean.append(s)
        return [
            (["/usr/sbin/networksetup", "-setdnsservers", svc, *clean], False, f"dns:{{svc}}"),
            (["/usr/bin/dscacheutil", "-flushcache"], True, "flush_cache"),
            (["/usr/bin/killall", "-HUP", "mDNSResponder"], True, "hup_mdns"),
        ]
    if verb == "flush_dns":
        return [
            (["/usr/bin/dscacheutil", "-flushcache"], True, "flush_cache"),
            (["/usr/bin/killall", "-HUP", "mDNSResponder"], True, "hup_mdns"),
        ]
    if verb == "set_mtu":
        svc = _clean_service(op.get("service"))
        rv = op.get("mtu")
        if isinstance(rv, bool):
            raise ValueError("Invalid MTU.")
        m = int(rv)
        if not (576 <= m <= 9000):
            raise ValueError("MTU out of range.")
        plan = [(["/usr/sbin/networksetup", "-setMTU", svc, str(m)], False, f"mtu:{{svc}}")]
        if op.get("sync_mss"):
            mss = max(512, min(1460, m - 40))
            plan.append((["/usr/sbin/sysctl", "-w", f"net.inet.tcp.mssdflt={{mss}}"], True, "net.inet.tcp.mssdflt"))
        return plan
    if verb == "renew_dhcp":
        dev = op.get("device")
        if not isinstance(dev, str) or not re.match(r"^en\\d{{1,2}}$", dev):
            raise ValueError("Invalid interface device.")
        return [(["/usr/sbin/ipconfig", "set", dev, "DHCP"], False, f"dhcp:{{dev}}")]
    if verb == "order_services":
        svcs = op.get("services") or op.get("order")
        if not isinstance(svcs, list) or not svcs or len(svcs) > 32:
            raise ValueError("Invalid service order list.")
        return [(["/usr/sbin/networksetup", "-ordernetworkservices", *[_clean_service(x) for x in svcs]], False, "order")]
    raise ValueError(f"Unknown verb: {{verb}}")


def handle(req, allowed_uid):
    if not isinstance(req, dict):
        return {{"ok": False, "error": "Invalid request."}}
    if req.get("verb") == "ping":
        return {{"ok": True, "version": APP_VERSION, "allowed_uid": allowed_uid}}
    if req.get("verb") != "batch":
        return {{"ok": False, "error": "Unsupported verb."}}
    ops = req.get("ops")
    if not isinstance(ops, list) or not ops or len(ops) > 32:
        return {{"ok": False, "error": "Invalid batch ops."}}
    plan = []
    try:
        for op in ops:
            plan.extend(build_plan(op))
    except (TypeError, ValueError) as exc:
        return {{"ok": False, "error": str(exc)}}
    applied, failed, last_err = [], [], ""
    for argv, tolerate, label in plan:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=20, shell=False)
        if p.returncode == 0:
            applied.append(label)
        else:
            failed.append(label)
            last_err = (p.stderr or p.stdout or "").strip() or f"Failed: {{label}}"
            if not tolerate:
                return {{"ok": False, "applied": applied, "failed": failed, "error": last_err}}
    return {{"ok": len(applied) > 0 or not failed, "applied": applied, "failed": failed, "error": "" if not failed else last_err}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", required=True)
    ap.add_argument("--allowed-uid", type=int, required=True)
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.socket), mode=0o755, exist_ok=True)
    if os.path.exists(args.socket):
        os.unlink(args.socket)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(args.socket)
    os.chown(args.socket, args.allowed_uid, 0)
    os.chmod(args.socket, 0o600)
    srv.listen(8)

    def _shutdown(*_):
        try:
            srv.close()
        except OSError:
            pass
        if os.path.exists(args.socket):
            try:
                os.unlink(args.socket)
            except OSError:
                pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    while True:
        conn, _ = srv.accept()
        with conn:
            conn.settimeout(5.0)
            try:
                raw_cred = conn.getsockopt(0, LOCAL_PEERCRED, 76)
                _, peer_uid = struct.unpack("II", raw_cred[:8])
                if peer_uid not in (0, args.allowed_uid):
                    conn.sendall(b'{{"ok":false,"error":"Unauthorized UID."}}\\n')
                    continue
                chunks = []
                total = 0
                while total < 32768:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if b"\\n" in chunk:
                        break
                req = json.loads(b"".join(chunks).decode("utf-8", errors="replace").strip() or "{{}}")
                resp = handle(req, args.allowed_uid)
            except Exception as exc:
                resp = {{"ok": False, "error": str(exc)}}
            try:
                conn.sendall((json.dumps(resp) + "\\n").encode("utf-8"))
            except OSError:
                pass


if __name__ == "__main__":
    main()
"""


class IncidentLogManager:
    """
    Records network health state transitions (outages, gateway drops, latency
    spikes, captive portals, profile auto-switches, and recoveries with outage
    duration) into a bounded rolling JSON log (`0600` permissions).
    """

    def __init__(self, path=None):
        self.path = Path(path) if path is not None else DEFAULT_INCIDENTS_PATH
        self._lock = threading.Lock()
        self._health_state = "OK"
        self._state_since = time.time()
        self._last_event_keys = {}  # dedupe_key -> monotonic_ts

    def _load_raw(self):
        if not self.path.exists():
            return []
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("incidents"), list):
                return [i for i in data["incidents"] if isinstance(i, dict)]
        except (OSError, json.JSONDecodeError):
            pass
        return []

    def record(self, severity, kind, title, detail, network=None, dedupe_key=None, cooldown_sec=0.0, now_ts=None):
        with self._lock:
            now_mono = time.monotonic()
            if dedupe_key and cooldown_sec > 0:
                prev_ts = self._last_event_keys.get(dedupe_key)
                if prev_ts is not None and (now_mono - prev_ts) < cooldown_sec:
                    return None
                self._last_event_keys[dedupe_key] = now_mono

            now_epoch = float(now_ts) if now_ts is not None else time.time()
            entry = {
                "id": f"inc-{int(now_epoch * 1000)}-{secrets.token_hex(3)}",
                "timestamp": datetime.fromtimestamp(now_epoch).strftime("%Y-%m-%d %H:%M:%S"),
                "epoch": round(now_epoch, 2),
                "severity": severity,
                "kind": kind,
                "title": title,
                "headline": title,
                "detail": detail,
                "network": network or "Local Mac",
            }
            cutoff = now_epoch - (7 * 86400)
            existing = [i for i in self._load_raw() if float(i.get("epoch") or 0) >= cutoff]
            updated = [entry, *existing][:MAX_INCIDENTS]
            _write_private_json(self.path, {"incidents": updated})
            return entry

    def observe_sample(self, gw_ms, inet_ms, network_label="Local Mac", now_ts=None):
        """
        Evaluate a gateway/internet ICMP sample and record only state
        transitions (`OK -> ERROR/WARNING` and `ERROR/WARNING -> OK`).
        """
        now = float(now_ts) if now_ts is not None else time.time()
        if inet_ms is None and gw_ms is None:
            new_state = "GATEWAY_LOSS"
        elif inet_ms is None and gw_ms is not None:
            new_state = "UPSTREAM_DOWN"
        elif (inet_ms is not None and inet_ms > 100.0) or (gw_ms is not None and gw_ms > 35.0):
            new_state = "HIGH_LATENCY"
        else:
            new_state = "OK"

        with self._lock:
            prev_state = self._health_state
            prev_since = self._state_since
            if new_state == prev_state:
                return None
            # Require inet_ms <= 85 ms to leave HIGH_LATENCY (hysteresis against flapping)
            if prev_state == "HIGH_LATENCY" and new_state == "OK" and inet_ms is not None and inet_ms > 85.0:
                return None
            self._health_state = new_state
            self._state_since = now

        if new_state == "GATEWAY_LOSS":
            return self.record(
                "ERROR",
                "gateway_loss",
                "Local link or gateway dropout",
                f"Both local gateway and 1.1.1.1 stopped responding on {network_label}.",
                network=network_label,
                now_ts=now,
            )
        if new_state == "UPSTREAM_DOWN":
            return self.record(
                "ERROR",
                "upstream_outage",
                "ISP upstream unreachable",
                f"Local gateway responded ({gw_ms:.1f} ms) while 1.1.1.1 timed out on {network_label}.",
                network=network_label,
                now_ts=now,
            )
        if new_state == "HIGH_LATENCY":
            gw_note = f", gateway {gw_ms:.1f} ms" if gw_ms is not None else ""
            return self.record(
                "WARNING",
                "latency_spike",
                "Latency spike detected",
                f"Internet RTT spiked to {inet_ms:.1f} ms{gw_note} on {network_label}.",
                network=network_label,
                now_ts=now,
            )
        # Transitioned back to OK from an anomaly
        dur_s = max(1, int(round(now - prev_since)))
        dur_str = f"{dur_s // 60}m {dur_s % 60}s" if dur_s >= 60 else f"{dur_s}s"
        return self.record(
            "OK",
            "recovered",
            f"Path recovered ({dur_str})",
            f"Normal reachability restored ({inet_ms:.1f} ms RTT) on {network_label}.",
            network=network_label,
            now_ts=now,
        )

    def list_recent(self, hours=24):
        cutoff = time.time() - (hours * 3600)
        return [i for i in self._load_raw() if float(i.get("epoch") or 0) >= cutoff]

    def summary_24h(self):
        recent = self.list_recent(hours=24)
        outages = sum(1 for i in recent if i.get("severity") == "ERROR")
        warnings = sum(1 for i in recent if i.get("severity") == "WARNING")
        recoveries = sum(1 for i in recent if i.get("kind") == "recovered")
        latest_alert = next((i for i in recent if i.get("severity") in ("ERROR", "WARNING")), None)
        return {
            "total": len(recent),
            "outages": outages,
            "warnings": warnings,
            "recoveries": recoveries,
            "latest_alert": latest_alert,
        }

    def clear(self):
        with self._lock:
            self._health_state = "OK"
            self._state_since = time.time()
            self._last_event_keys.clear()
        if self.path.exists():
            try:
                self.path.unlink()
            except OSError:
                pass


class NetworkProfileManager:
    """
    Persists named per-network profiles (`0600` permissions) binding DNS
    resolvers, MTU, and sysctl tuning presets to specific network fingerprints
    (home fiber, office dock, hotel Wi-Fi, VPN).
    """

    def __init__(self, path=None):
        self.path = Path(path) if path is not None else DEFAULT_PROFILES_PATH

    def list_profiles(self):
        if not self.path.exists():
            return []
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("profiles"), list):
                return [p for p in data["profiles"] if isinstance(p, dict)]
        except (OSError, json.JSONDecodeError):
            pass
        return []

    def get_profile(self, profile_id):
        for p in self.list_profiles():
            if p.get("id") == profile_id:
                return p
        return None

    def save_profile(
        self,
        name,
        fingerprint=None,
        network_label=None,
        service=None,
        preset=None,
        sysctls=None,
        dns_servers=None,
        mtu=None,
        auto_apply=True,
        profile_id=None,
    ):
        clean_name = (name or "").strip()
        if not clean_name or len(clean_name) > 64:
            raise ValueError("Profile name must be between 1 and 64 characters.")

        if preset is not None and preset != "" and preset not in PRESETS:
            raise ValueError(f"Unknown tuning profile: {preset}")

        clean_sysctls = None
        if isinstance(sysctls, dict) and sysctls:
            clean_sysctls = {}
            for k, v in sysctls.items():
                if k in TCP_KEYS and v is not None:
                    val = int(v)
                    if TCP_KEYS[k]["min"] <= val <= TCP_KEYS[k]["max"]:
                        clean_sysctls[k] = val

        clean_dns = None
        if isinstance(dns_servers, list) and dns_servers:
            for s in dns_servers:
                if not isinstance(s, str) or not re.match(r"^(Empty|[0-9a-fA-F:.]+)$", s):
                    raise ValueError(f"Invalid DNS server address: {s}")
            clean_dns = list(dns_servers)

        clean_mtu = None
        if mtu is not None and mtu != "":
            mtu_int = int(mtu)
            if not (576 <= mtu_int <= 9000):
                raise ValueError("MTU must be between 576 and 9,000 bytes.")
            clean_mtu = mtu_int

        existing = self.list_profiles()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        pid = profile_id or f"prof-{int(time.time() * 1000)}-{secrets.token_hex(3)}"

        # Replace existing profile when updating by ID or matching name + fingerprint
        filtered = []
        for item in existing:
            if profile_id and item.get("id") == profile_id:
                pid = profile_id
                continue
            if item.get("name") == clean_name and item.get("fingerprint") == (fingerprint or None):
                pid = item.get("id") or pid
                continue
            filtered.append(item)

        entry = {
            "id": pid,
            "name": clean_name,
            "fingerprint": fingerprint or None,
            "network_label": network_label or None,
            "service": service or None,
            "preset": preset if preset else None,
            "sysctls": clean_sysctls,
            "dns_servers": clean_dns,
            "mtu": clean_mtu,
            "auto_apply": bool(auto_apply) if fingerprint else False,
            "updated_at": now_str,
        }
        updated = [entry, *filtered][:MAX_NETWORK_PROFILES]
        _write_private_json(self.path, {"profiles": updated})
        return entry

    def delete_profile(self, profile_id):
        existing = self.list_profiles()
        remaining = [p for p in existing if p.get("id") != profile_id]
        if len(remaining) == len(existing):
            return False
        if remaining:
            _write_private_json(self.path, {"profiles": remaining})
        elif self.path.exists():
            try:
                self.path.unlink()
            except OSError:
                pass
        return True


class BenchmarkHistoryManager:
    """
    Persists up to `MAX_BENCH_HISTORY` timestamped benchmark runs tagged with
    network identity so users can track ISP trends and compare against any run.
    """

    def __init__(self, path=None):
        self.path = Path(path) if path is not None else DEFAULT_BENCH_HISTORY_PATH

    def _load_raw(self):
        if not self.path.exists():
            return []
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("entries"), list):
                return [e for e in data["entries"] if isinstance(e, dict)]
        except (OSError, json.JSONDecodeError):
            pass
        return []

    def list_entries(self):
        return self._load_raw()[:MAX_BENCH_HISTORY]

    def get_entry(self, entry_id):
        for e in self._load_raw():
            if e.get("id") == entry_id:
                return e
        return None

    def append_entry(self, label, network, metrics, timestamp=None):
        if not metrics:
            return None
        ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = {
            "id": f"bench-{int(time.time() * 1000)}-{secrets.token_hex(3)}",
            "timestamp": ts,
            "label": label or "Benchmark",
            "network": network or "Local Mac",
            "metrics": dict(metrics),
            "findings": [{"key": k, "value": v} for k, v in format_benchmark_findings(metrics)],
        }
        updated = [entry, *self._load_raw()][:MAX_BENCH_HISTORY]
        _write_private_json(self.path, {"entries": updated})
        return entry

    def clear(self):
        if self.path.exists():
            try:
                self.path.unlink()
            except OSError:
                pass


class _NoRedirectHandler(HTTPRedirectHandler):
    """Return HTTP 301/302/303/307/308 responses directly instead of following captive redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class TCPOptimizerEngine:
    """Thread-safe diagnostic, remediation, and sysctl tuning engine."""

    def __init__(
        self,
        snapshot_manager=None,
        baseline_path=None,
        profiles_path=None,
        history_path=None,
        incidents_path=None,
        settings_path=None,
        helper_sock_path=None,
    ):
        self.snapshots = snapshot_manager or SnapshotManager()
        self.baseline_path = Path(baseline_path) if baseline_path is not None else DEFAULT_BASELINE_PATH
        self.profiles = NetworkProfileManager(path=profiles_path)
        self.bench_history = BenchmarkHistoryManager(path=history_path)
        self.incidents = IncidentLogManager(path=incidents_path)
        self.settings_path = Path(settings_path) if settings_path is not None else DEFAULT_SETTINGS_PATH
        self.helper_sock_path = Path(helper_sock_path) if helper_sock_path is not None else DEFAULT_HELPER_SOCK
        self._lock = threading.Lock()
        self.baseline_data = self._load_persisted_baseline()
        self.settings = self._load_settings()
        self._gw_cache = (0.0, None, None)  # (monotonic_ts, gw_ip, gw_iface)
        self._services_cache = (0.0, None)  # (monotonic_ts, services_list)
        self._last_route_fingerprint = None
        self._cancel_event = threading.Event()
        self._active_procs = set()
        self._busy_count = 0

    def _load_settings(self):
        defaults = {"auto_switch_profiles": True}
        if not self.settings_path.exists():
            return defaults
        try:
            with open(self.settings_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                defaults.update({k: bool(v) for k, v in data.items() if k in defaults})
        except (OSError, json.JSONDecodeError):
            pass
        return defaults

    def update_settings(self, patch):
        if not isinstance(patch, dict):
            return False, "Invalid settings payload."
        with self._lock:
            for k in ("auto_switch_profiles",):
                if k in patch:
                    self.settings[k] = bool(patch[k])
            snapshot = dict(self.settings)
        _write_private_json(self.settings_path, snapshot)
        return True, "Updated preferences."

    def get_helper_status(self):
        ping = send_helper_request(self.helper_sock_path, {"verb": "ping"}, timeout=0.6)
        active = bool(ping and ping.get("ok"))
        installed = active or os.path.exists(HELPER_DAEMON_PLIST)
        return {
            "installed": installed,
            "active": active,
            "version": ping.get("version") if active else None,
            "socket": str(self.helper_sock_path),
            "label": HELPER_DAEMON_LABEL,
        }

    def _execute_privileged_ops(self, ops, fallback_shell_cmd):
        """
        Execute allowlisted privileged operations through the scoped root
        helper socket when installed and active; otherwise fall back to
        macOS's native `osascript ... with administrator privileges` dialog.
        """
        h_res = send_helper_request(self.helper_sock_path, {"verb": "batch", "ops": ops}, timeout=25.0)
        if h_res is not None:
            ok = bool(h_res.get("ok"))
            return ok, ", ".join(h_res.get("applied") or []), h_res.get("error") or ""
        return run_privileged(fallback_shell_cmd)

    def _apply_sysctls_via_helper_or_priv(self, diff_values, current_sysctls=None):
        ordered = order_sysctl_writes(diff_values, current_sysctls=current_sysctls)
        if not ordered:
            return True, [], [], ""
        h_res = send_helper_request(
            self.helper_sock_path,
            {"verb": "batch", "ops": [{"verb": "set_sysctls", "values": {k: int(v) for k, v in ordered.items()}}]},
            timeout=20.0,
        )
        if h_res is not None:
            applied = h_res.get("applied") or []
            failed = h_res.get("failed") or []
            return (len(failed) == 0 and bool(h_res.get("ok"))), applied, failed, h_res.get("error") or ""
        return apply_sysctl_values(ordered, current_sysctls=current_sysctls)

    def install_privileged_helper(self):
        """Install the root-owned allowlisted UNIX-socket helper via one-time admin auth."""
        py_bin = sys.executable or "/usr/bin/python3"
        uid = os.getuid()
        helper_src = render_standalone_helper_script(py_bin)
        plist_content = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{HELPER_DAEMON_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{py_bin}</string>
        <string>{HELPER_BIN_PATH}</string>
        <string>--socket</string>
        <string>{self.helper_sock_path}</string>
        <string>--allowed-uid</string>
        <string>{uid}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
"""
        with tempfile.TemporaryDirectory(prefix="tcpopt-helper-") as tmpdir:
            tmp_bin = os.path.join(tmpdir, "tcpoptimizer-helper")
            tmp_plist = os.path.join(tmpdir, "helper.plist")
            with open(tmp_bin, "w", encoding="utf-8") as fh:
                fh.write(helper_src)
            with open(tmp_plist, "w", encoding="utf-8") as fh:
                fh.write(plist_content)

            cmd = (
                f"launchctl unload -w {HELPER_DAEMON_PLIST} 2>/dev/null; "
                f"mkdir -p {shlex.quote(os.path.dirname(HELPER_BIN_PATH))} {shlex.quote(HELPER_SOCK_DIR)} && "
                f"cp {shlex.quote(tmp_bin)} {HELPER_BIN_PATH} && "
                f"chown root:wheel {HELPER_BIN_PATH} && "
                f"chmod 755 {HELPER_BIN_PATH} && "
                f"cp {shlex.quote(tmp_plist)} {HELPER_DAEMON_PLIST} && "
                f"chown root:wheel {HELPER_DAEMON_PLIST} && "
                f"chmod 644 {HELPER_DAEMON_PLIST} && "
                f"launchctl load -w {HELPER_DAEMON_PLIST}"
            )
            ok, out, err = run_privileged(cmd)
        if not ok:
            return False, err or out or "Privileged helper installation cancelled or failed."
        # Wait briefly for LaunchDaemon socket bind
        for _ in range(15):
            if self.get_helper_status()["active"]:
                break
            time.sleep(0.15)
        return True, "Installed scoped privileged helper (no repeated password prompts for tuning or profile switches)."

    def uninstall_privileged_helper(self):
        cmd = (
            f"launchctl unload -w {HELPER_DAEMON_PLIST} 2>/dev/null; "
            f"rm -f {HELPER_DAEMON_PLIST} {HELPER_BIN_PATH} {shlex.quote(str(self.helper_sock_path))}"
        )
        ok, out, err = run_privileged(cmd)
        if ok:
            return True, "Removed scoped privileged helper."
        return False, err or out or "Failed to remove privileged helper."

    def _load_persisted_baseline(self):
        if not self.baseline_path.exists():
            return None
        try:
            with open(self.baseline_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("metrics"), dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
        return None

    @property
    def baseline_benchmark(self):
        return self.baseline_data.get("metrics") if self.baseline_data else None

    def invalidate_caches(self):
        with self._lock:
            self._services_cache = (0.0, None)
            self._gw_cache = (0.0, None, None)

    def cancel_active_diagnostics(self):
        """Signal active diagnostic/benchmark runners to abort and terminate child processes."""
        self._cancel_event.set()
        for proc in list(self._active_procs):
            try:
                proc.terminate()
            except OSError:
                pass
        return True

    def _begin_diag_op(self):
        with self._lock:
            self._cancel_event.clear()
            self._busy_count += 1
            return self._cancel_event

    def _end_diag_op(self):
        with self._lock:
            self._busy_count = max(0, self._busy_count - 1)

    @property
    def is_measuring(self):
        return self._busy_count > 0

    # ------------------------------------------------------------------ #
    # State & Inspection
    # ------------------------------------------------------------------ #
    def _read_persisted_profile_name(self):
        if not os.path.exists(SCRIPT_INSTALL_PATH):
            return None
        try:
            with open(SCRIPT_INSTALL_PATH, "r", encoding="utf-8") as fh:
                for _ in range(5):
                    line = fh.readline()
                    if not line:
                        break
                    m = re.match(r"^#\s*Profile:\s*(.+)$", line.strip())
                    if m:
                        return m.group(1).strip()
        except OSError:
            pass
        return None

    def get_persistence_status(self):
        profile = self._read_persisted_profile_name()
        if os.path.exists(LAUNCH_DAEMON_PATH):
            ok, out, _ = run(["launchctl", "list", LAUNCH_DAEMON_LABEL], timeout=4)
            return {
                "installed": True,
                "legacy": False,
                "profile": profile,
                "path": LAUNCH_DAEMON_PATH,
                "detail": out if ok else "",
            }
        if os.path.exists(LEGACY_LAUNCH_DAEMON_PATH):
            ok, out, _ = run(["launchctl", "list", LEGACY_LAUNCH_DAEMON_LABEL], timeout=4)
            return {
                "installed": True,
                "legacy": True,
                "profile": profile,
                "path": LEGACY_LAUNCH_DAEMON_PATH,
                "detail": out if ok else "",
            }
        return {
            "installed": False,
            "legacy": False,
            "profile": None,
            "path": LAUNCH_DAEMON_PATH,
            "detail": "",
        }

    def list_services_with_details(self, force_refresh=False, max_age=10.0):
        now = time.monotonic()
        with self._lock:
            cached_ts, cached_val = self._services_cache
            if not force_refresh and cached_val is not None and (now - cached_ts) < max_age:
                return list(cached_val)

        with ThreadPoolExecutor(max_workers=3) as pre_pool:
            f_order = pre_pool.submit(run, ["networksetup", "-listnetworkserviceorder"], 8)
            f_if = pre_pool.submit(run, ["ifconfig"], 6)
            f_gw = pre_pool.submit(self._get_cached_gateway, 10.0)
            ok, out, _ = f_order.result()
            _, if_out, _ = f_if.result()
            _, gw_iface = f_gw.result()

        enabled = [s for s in parse_network_services(out) if s["enabled"]] if ok else []
        if not enabled:
            with self._lock:
                self._services_cache = (time.monotonic(), [])
            return []

        active_devs = _active_devices_from_ifconfig(if_out)

        def inspect_one(svc):
            name = svc["name"]
            dev = svc["device"]
            _, dns_out, _ = run(["networksetup", "-getdnsservers", name], timeout=4)
            mtu_out = ""
            if dev:
                _, mtu_out, _ = run(["networksetup", "-getMTU", name], timeout=4)
            dns_list = _parse_dns_servers_list(dns_out)
            dns_disp = "DHCP automatic" if dns_list == ["Empty"] else ", ".join(dns_list[:3])
            mtu_int = _parse_mtu_int(mtu_out) if dev else None
            is_active = bool(dev and dev in active_devs)
            is_primary = bool(dev and gw_iface and dev == gw_iface)
            if mtu_int and mtu_int > 0:
                mtu_disp = f"{mtu_int} bytes"
            elif not dev:
                mtu_disp = "Tunnel / virtual"
            elif not is_active:
                mtu_disp = "Inactive (unplugged)"
            else:
                mtu_disp = mtu_out.strip() or "Standard (1500)"
            return {
                **svc,
                "active": is_active,
                "primary": is_primary,
                "dns": dns_disp,
                "dns_raw_list": dns_list,
                "mtu": mtu_disp,
                "mtu_int": mtu_int if (mtu_int and mtu_int >= 576) else None,
            }

        with ThreadPoolExecutor(max_workers=min(6, len(enabled))) as pool:
            result = list(pool.map(inspect_one, enabled))

        with self._lock:
            self._services_cache = (time.monotonic(), result)
        return list(result)

    def get_current_network_signature(self, services=None):
        """
        Build a stable identity for the currently active network route so
        per-network profiles and benchmark history rows attach to the right link.
        """
        svc_list = services if services is not None else self.list_services_with_details()
        gw_ip, gw_iface = self._get_cached_gateway(max_age=10.0)
        primary_svc = (
            next((s for s in svc_list if s.get("primary")), None)
            or next((s for s in svc_list if s.get("active")), None)
            or (svc_list[0] if svc_list else None)
        )
        svc_name = primary_svc["name"] if primary_svc else None
        dev = gw_iface or (primary_svc.get("device") if primary_svc else None)
        clean_gw = (gw_ip or "").split("%", 1)[0]

        gw_hw = None
        if clean_gw and ":" not in clean_gw:
            ok_arp, arp_out, _ = run(["arp", "-n", clean_gw], timeout=2)
            if ok_arp and arp_out:
                m_mac = re.search(r"\bat\s+([0-9a-fA-F:]{11,17})\b", arp_out)
                if m_mac and m_mac.group(1) != "(incomplete)":
                    gw_hw = m_mac.group(1).lower()

        fp_anchor = gw_hw or clean_gw or "offline"
        fingerprint = f"{svc_name or 'net'}|{dev or ''}|{fp_anchor}"
        if svc_name and clean_gw:
            label = f"{svc_name} · {clean_gw}{f' ({dev})' if dev else ''}"
        elif svc_name:
            label = f"{svc_name}{f' ({dev})' if dev else ''}"
        elif dev:
            label = dev
        else:
            label = "Offline"

        profiles = self.profiles.list_profiles()
        matched = next((p for p in profiles if p.get("fingerprint") == fingerprint), None)
        return {
            "service": svc_name,
            "interface": dev,
            "gateway_ip": clean_gw or None,
            "gateway_hw": gw_hw,
            "fingerprint": fingerprint,
            "label": label,
            "matched_profile": matched.get("name") if matched else None,
            "matched_profile_id": matched.get("id") if matched else None,
        }

    def handle_route_change(self, trigger="watcher"):
        """
        Called when `NWPathMonitor` or background telemetry detects a route
        change. If a matching `auto_apply` profile exists and the scoped helper
        is active, applies it silently—unless a captive portal requires DHCP DNS.
        """
        self.invalidate_caches()
        net_sig = self.get_current_network_signature()
        fp = net_sig.get("fingerprint")
        with self._lock:
            prev_fp = self._last_route_fingerprint
            self._last_route_fingerprint = fp
            auto_enabled = bool(self.settings.get("auto_switch_profiles", True))

        if not fp or fp == prev_fp or not auto_enabled:
            return {"switched": False, "network": net_sig, "reason": "No route transition or auto-switch disabled."}

        matched_id = net_sig.get("matched_profile_id")
        if not matched_id:
            return {"switched": False, "network": net_sig, "reason": "No profile bound to this route."}

        prof = self.profiles.get_profile(matched_id)
        if not prof or not prof.get("auto_apply", True):
            return {"switched": False, "network": net_sig, "reason": "Matched profile has auto-apply disabled."}

        if not self.get_helper_status()["active"]:
            return {
                "switched": False,
                "network": net_sig,
                "reason": "Install the scoped privileged helper to enable automatic background switching.",
            }

        # Captive-portal safety guard before applying custom non-DHCP DNS
        dns_servers = prof.get("dns_servers")
        wants_static_dns = bool(dns_servers and dns_servers != ["Empty"])
        skip_dns = False
        if wants_static_dns:
            cap_rep, _ = self.collect_captive_portal()
            if cap_rep.meta.get("captive_detected"):
                skip_dns = True
                self.incidents.record(
                    "WARNING",
                    "captive_portal",
                    f"Captive portal paused DNS for '{prof['name']}'",
                    f"Kept DHCP DNS on {net_sig['label']} so portal login page ({cap_rep.meta.get('portal_url') or 'captive.apple.com'}) can load.",
                    network=net_sig["label"],
                    dedupe_key=f"captive:{fp}",
                    cooldown_sec=300.0,
                )

        ok, msg = self.apply_network_profile(matched_id, skip_dns=skip_dns)
        if ok:
            self.incidents.record(
                "INFO",
                "profile_switched",
                f"Auto-applied '{prof['name']}'",
                f"{msg} (route: {net_sig['label']}, trigger: {trigger}).",
                network=net_sig["label"],
                dedupe_key=f"switch:{fp}:{matched_id}",
                cooldown_sec=60.0,
            )
        return {"switched": ok, "message": msg, "captive_skipped_dns": skip_dns, "network": net_sig}

    def get_menu_bar_status(self):
        """Fast status summary polled by the native macOS NSStatusItem menu bar companion."""
        net_sig = self.get_current_network_signature()
        fp = net_sig.get("fingerprint")
        with self._lock:
            prev_fp = self._last_route_fingerprint
        if prev_fp is not None and fp and fp != prev_fp and not self.is_measuring:
            self.handle_route_change(trigger="poll")
        elif prev_fp is None and fp:
            with self._lock:
                self._last_route_fingerprint = fp

        inc_summary = self.incidents.summary_24h()
        if self.is_measuring:
            return {
                "status": "OK",
                "badge": "Testing",
                "headline": "Running diagnostics…",
                "network_label": net_sig["label"],
                "matched_profile": net_sig["matched_profile"],
                "outages_24h": inc_summary["outages"],
                "latest_alert": inc_summary["latest_alert"],
            }
        p = self.pulse()
        inet_ms = p.get("inet_ms")
        gw_ms = p.get("gw_ms")
        inc_summary = self.incidents.summary_24h()
        if inet_ms is None and gw_ms is None:
            status = "ERROR"
            badge = "Offline"
            headline = "No ICMP reachability"
        elif inet_ms is None:
            status = "WARNING"
            badge = f"{round(gw_ms)} ms"
            headline = f"Upstream unreachable (gateway {gw_ms:.1f} ms)"
        elif inet_ms > 90.0 or (gw_ms is not None and gw_ms > 25.0):
            status = "WARNING"
            badge = f"! {round(inet_ms)} ms"
            headline = f"Elevated latency · {inet_ms:.1f} ms"
        else:
            status = "OK"
            badge = f"{round(inet_ms)} ms"
            headline = f"Path healthy · {inet_ms:.1f} ms"

        return {
            "status": status,
            "badge": badge,
            "headline": headline,
            "network_label": net_sig["label"],
            "matched_profile": net_sig["matched_profile"],
            "gw_ms": gw_ms,
            "inet_ms": inet_ms,
            "outages_24h": inc_summary["outages"],
            "latest_alert": inc_summary["latest_alert"],
        }

    def get_full_state(self, force_refresh=False):
        with ThreadPoolExecutor(max_workers=4) as pool:
            f_sys = pool.submit(read_all_tcp_sysctls)
            f_svc = pool.submit(self.list_services_with_details, force_refresh)
            f_per = pool.submit(self.get_persistence_status)
            f_hlp = pool.submit(self.get_helper_status)
            sysctls = f_sys.result()
            services = f_svc.result()
            persistence = f_per.result()
            helper_status = f_hlp.result()

        b_metrics = self.baseline_benchmark
        baseline_findings = [
            {"key": k, "value": v}
            for k, v in format_benchmark_findings(b_metrics)
        ]
        net_sig = self.get_current_network_signature(services=services)
        with self._lock:
            if self._last_route_fingerprint is None and net_sig.get("fingerprint"):
                self._last_route_fingerprint = net_sig["fingerprint"]
            cur_settings = dict(self.settings)

        return {
            "app_version": APP_VERSION,
            "is_macos": is_macos(),
            "platform_version": platform.mac_ver()[0] or platform.release(),
            "tcp_keys": TCP_KEYS,
            "presets": PRESETS,
            "macos_defaults": MACOS_DEFAULTS,
            "sysctls": sysctls,
            "services": services,
            "network": net_sig,
            "network_profiles": self.profiles.list_profiles(),
            "helper": helper_status,
            "settings": cur_settings,
            "incidents": self.incidents.list_recent(hours=24)[:50],
            "incident_summary": self.incidents.summary_24h(),
            "persistence": persistence,
            "snapshot": self.snapshots.summary(),
            "baseline_findings": baseline_findings,
            "baseline_timestamp": self.baseline_data.get("timestamp") if self.baseline_data else None,
            "baseline_network": self.baseline_data.get("network") if self.baseline_data else None,
            "benchmark_history": self.bench_history.list_entries(),
        }

    def _capture_snapshot_before_change(self, reason):
        sysctls = read_all_tcp_sysctls()
        services = self.list_services_with_details(force_refresh=True)
        return self.snapshots.save(reason=reason, sysctls=sysctls, services_detail=services)

    # ------------------------------------------------------------------ #
    # Fast Path Probe & Live 2s Pulse
    # ------------------------------------------------------------------ #
    def _get_cached_gateway(self, max_age=15.0):
        now = time.monotonic()
        ts, gw_ip, gw_iface = self._gw_cache
        if gw_ip and (now - ts) < max_age:
            return gw_ip, gw_iface
        ok, out, _ = run(["route", "-n", "get", "default"], timeout=3)
        gw_ip, gw_iface = extract_default_gateway(out) if ok else (None, None)
        self._gw_cache = (now, gw_ip, gw_iface)
        return gw_ip, gw_iface

    def pulse(self):
        """Lightweight concurrent 1-packet ICMP sample for the 2-second waveform monitor."""
        if self.is_measuring:
            return {"skipped": True}
        gw_ip, gw_iface = self._get_cached_gateway()

        def ping_gw():
            if not gw_ip:
                return None, True
            cmd = _build_ping_cmd(gw_ip, gw_iface, count=1, wait_ms=1000)
            ok, out, _ = run(cmd, timeout=2)
            rtt = _parse_single_ping_rtt(out) if ok else None
            return rtt, (rtt is None)

        def ping_inet():
            cmd = _build_ping_cmd("1.1.1.1", count=1, wait_ms=1000)
            ok, out, _ = run(cmd, timeout=2)
            rtt = _parse_single_ping_rtt(out) if ok else None
            return rtt, (rtt is None)

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_gw = pool.submit(ping_gw)
            f_in = pool.submit(ping_inet)
            gw_ms, gw_lost = f_gw.result()
            inet_ms, inet_lost = f_in.result()
            net_label = f"{gw_iface or 'route'} · {(gw_ip or 'offline').split('%', 1)[0]}"
            new_incident = self.incidents.observe_sample(gw_ms, inet_ms, network_label=net_label)
            return {
                "gw_ip": gw_ip,
                "gw_iface": gw_iface,
                "gw_ms": gw_ms,
                "inet_ms": inet_ms,
                "gw_lost": gw_lost,
                "inet_lost": inet_lost,
                "incident": new_incident,
            }

    def probe_path(self):
        """Fast (~350 ms) parallel 4-hop probe for the Overview Network Path strip."""
        gw_ip, gw_iface = self._get_cached_gateway(max_age=0.0)

        def probe_link():
            iface = gw_iface or "en0"
            ok, out, _ = run(["ifconfig", iface], timeout=3)
            if not ok:
                return {"headline": iface, "detail": "No active route", "status": "WARNING"}
            m_ip = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)", out)
            m_mtu = re.search(r"\bmtu\s+(\d+)", out)
            m_media = re.search(r"media:\s*([^\n\r]+)", out)
            ip_str = m_ip.group(1) if m_ip else "IPv6 / link"
            mtu_str = f"MTU {m_mtu.group(1)}" if m_mtu else ""
            media = m_media.group(1).strip() if m_media else ""
            status = "OK"
            if ip_str.startswith("169.254.") or "half-duplex" in media.lower():
                status = "ERROR"
            elif "100basetx" in media.lower() or (m_mtu and int(m_mtu.group(1)) < 1500):
                status = "WARNING"
            return {
                "headline": iface,
                "detail": " · ".join(x for x in [ip_str, mtu_str] if x),
                "status": status,
            }

        def probe_gw():
            if not gw_ip:
                return {"ip": None, "rtt_ms": None, "detail": "No default gateway", "status": "ERROR"}
            cmd = _build_ping_cmd(gw_ip, gw_iface, count=2, interval=0.15, wait_ms=1000)
            ok, out, _ = run(cmd, timeout=3)
            rtt = _parse_single_ping_rtt(out) if ok else None
            status = "OK" if (rtt is not None and rtt < 20.0) else "WARNING"
            return {
                "ip": gw_ip,
                "rtt_ms": rtt,
                "detail": gw_ip.split("%", 1)[0],
                "status": status,
            }

        def probe_inet():
            cmd = _build_ping_cmd("1.1.1.1", count=2, interval=0.15, wait_ms=1000)
            ok, out, _ = run(cmd, timeout=3)
            rtt = _parse_single_ping_rtt(out) if ok else None
            status = "OK" if (rtt is not None and rtt < 80.0) else ("WARNING" if rtt is not None else "ERROR")
            return {
                "rtt_ms": rtt,
                "detail": "Cloudflare 1.1.1.1",
                "status": status,
            }

        def probe_dns():
            if shutil.which("dig"):
                t0 = time.monotonic()
                ok, out, err = run(["dig", "+tries=1", "+time=2", "example.com"], timeout=4)
                elapsed = (time.monotonic() - t0) * 1000.0
                rep = parse_dns_output(ok, out, err, elapsed_ms=elapsed)
            else:
                t0 = time.monotonic()
                ok, out, err = run(["nslookup", "example.com"], timeout=4)
                elapsed = (time.monotonic() - t0) * 1000.0
                rep = parse_dns_output(ok, out, err, elapsed_ms=elapsed)
            qms = rep.meta.get("query_time_ms")
            srv = rep.meta.get("dns_server") or "System resolver"
            return {
                "ms": qms,
                "detail": srv.split("#", 1)[0].split("%", 1)[0],
                "status": rep.status if rep.status in ("OK", "WARNING", "ERROR") else "OK",
            }

        with ThreadPoolExecutor(max_workers=4) as pool:
            f_link = pool.submit(probe_link)
            f_gw = pool.submit(probe_gw)
            f_inet = pool.submit(probe_inet)
            f_dns = pool.submit(probe_dns)
            return {
                "link": f_link.result(),
                "gateway": f_gw.result(),
                "internet": f_inet.result(),
                "dns": f_dns.result(),
            }

    # ------------------------------------------------------------------ #
    # Parallelized Diagnostic Collectors
    # ------------------------------------------------------------------ #
    def collect_wifi(self, sysctls=None, cancel_event=None):
        if os.path.exists(AIRPORT_BIN):
            cmd = f"{AIRPORT_BIN} -I"
            ok, out, err = run([AIRPORT_BIN, "-I"], timeout=10, cancel_event=cancel_event, proc_registry=self._active_procs)
        else:
            cmd = "system_profiler SPAirPortDataType"
            ok, out, err = run(["system_profiler", "SPAirPortDataType"], timeout=15, cancel_event=cancel_event, proc_registry=self._active_procs)
        live_sys = sysctls if sysctls is not None else read_all_tcp_sysctls()
        return parse_wifi_output(ok, out, err, cmd=cmd, sysctls=live_sys), cmd

    def collect_networkquality(self, sysctls=None, cancel_event=None):
        cmd = "networkQuality -v"
        ok, out, err = run(["networkQuality", "-v"], timeout=60, cancel_event=cancel_event, proc_registry=self._active_procs)
        live_sys = sysctls if sysctls is not None else read_all_tcp_sysctls()
        return parse_networkquality_output(ok, out, err, cmd=cmd, sysctls=live_sys), cmd

    def collect_ifconfig(self, sysctls=None, ifconfig_res=None, cancel_event=None):
        cmd = "ifconfig"
        ok, out, err = ifconfig_res if ifconfig_res is not None else run(["ifconfig"], timeout=8, cancel_event=cancel_event)
        live_sys = sysctls if sysctls is not None else read_all_tcp_sysctls()
        return parse_ifconfig_output(ok, out, err, cmd=cmd, sysctls=live_sys), cmd

    def collect_dns(self, sysctls=None, cancel_event=None):
        has_dig = shutil.which("dig") is not None

        def run_primary():
            if has_dig:
                c = "dig +tries=1 +time=3 example.com"
                t0 = time.monotonic()
                ok, out, err = run(["dig", "+tries=1", "+time=3", "example.com"], timeout=6, cancel_event=cancel_event)
                return c, ok, out, err, (time.monotonic() - t0) * 1000.0
            c = "nslookup example.com"
            t0 = time.monotonic()
            ok, out, err = run(["nslookup", "example.com"], timeout=6, cancel_event=cancel_event)
            return c, ok, out, err, (time.monotonic() - t0) * 1000.0

        def run_comp():
            if not has_dig:
                return False, None
            c_ok, c_out, _ = run(["dig", "+tries=1", "+time=3", "@1.1.1.1", "example.com"], timeout=5, cancel_event=cancel_event)
            return c_ok, (c_out if c_ok else None)

        def run_scutil():
            s_ok, s_out, _ = run(["scutil", "--dns"], timeout=5, cancel_event=cancel_event)
            return s_out if s_ok else None

        with ThreadPoolExecutor(max_workers=3) as pool:
            f_pri = pool.submit(run_primary)
            f_cmp = pool.submit(run_comp)
            f_scu = pool.submit(run_scutil)
            cmd, ok, out, err, elapsed_ms = f_pri.result()
            comp_ok, comp_out = f_cmp.result()
            scutil_out = f_scu.result()

        report = parse_dns_output(
            ok,
            out,
            err,
            cmd=cmd,
            elapsed_ms=elapsed_ms,
            comparison_ok=comp_ok,
            comparison_out=comp_out,
            scutil_out=scutil_out,
        )
        return report, cmd

    def collect_ping(self, sysctls=None, cancel_event=None):
        gw_ip, gw_iface = self._get_cached_gateway(max_age=5.0)
        inet_target = "1.1.1.1"

        def run_gw():
            if not gw_ip:
                return False, "", "No default gateway"
            cmd = _build_ping_cmd(gw_ip, gw_iface, count=5, interval=0.2, wait_ms=1200)
            return run(cmd, timeout=8, cancel_event=cancel_event, proc_registry=self._active_procs)

        def run_inet():
            cmd = _build_ping_cmd(inet_target, count=5, interval=0.2, wait_ms=1200)
            return run(cmd, timeout=8, cancel_event=cancel_event, proc_registry=self._active_procs)

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_gw = pool.submit(run_gw)
            f_in = pool.submit(run_inet)
            gw_ok, gw_out, gw_err = f_gw.result()
            inet_ok, inet_out, inet_err = f_in.result()

        report = parse_ping_output(
            gw_ip,
            gw_iface,
            gw_ok,
            gw_out,
            gw_err,
            inet_ok,
            inet_out,
            inet_err,
            inet_target=inet_target,
        )
        gw_bin = "ping6" if gw_ip and ":" in gw_ip else "ping"
        cmd = f"{gw_bin} -c 5 {_format_ping_target(gw_ip, gw_iface) or '<none>'} ; ping -c 5 {inet_target}"
        return report, cmd

    def collect_tcp_stats(self, sysctls=None, cancel_event=None):
        with ThreadPoolExecutor(max_workers=3) as pool:
            f_in = pool.submit(run, ["netstat", "-in"], 8, cancel_event)
            f_s = pool.submit(run, ["netstat", "-s", "-p", "tcp"], 8, cancel_event)
            f_anv = pool.submit(run, ["netstat", "-anv", "-p", "tcp"], 8, cancel_event)
            in_ok, in_out, in_err = f_in.result()
            s_ok, s_out, s_err = f_s.result()
            anv_ok, anv_out, anv_err = f_anv.result()

        live_sys = sysctls if sysctls is not None else read_all_tcp_sysctls()
        report = parse_tcp_stats_output(
            in_ok,
            in_out,
            in_err,
            s_ok,
            s_out,
            s_err,
            anv_ok,
            anv_out,
            anv_err,
            sysctls=live_sys,
        )
        return report, "netstat -in ; netstat -s -p tcp ; netstat -anv -p tcp"

    def collect_pmtud(self, sysctls=None, ifconfig_res=None, cancel_event=None):
        target = "1.1.1.1"
        probes = []
        ok, out, err = run(
            ["ping", "-D", "-c", "1", "-W", "1200", "-s", "1472", target],
            timeout=4,
            cancel_event=cancel_event,
            proc_registry=self._active_procs,
        )
        probes.append((1472, ok, out, err))
        if not ok and not (cancel_event and cancel_event.is_set()):
            lo, hi = 548, 1471
            while lo <= hi:
                if cancel_event and cancel_event.is_set():
                    break
                mid = (lo + hi) // 2
                p_ok, p_out, p_err = run(
                    ["ping", "-D", "-c", "1", "-W", "1000", "-s", str(mid), target],
                    timeout=4,
                    cancel_event=cancel_event,
                    proc_registry=self._active_procs,
                )
                probes.append((mid, p_ok, p_out, p_err))
                if p_ok:
                    lo = mid + 1
                else:
                    hi = mid - 1

        iface_mtu = None
        _, gw_iface = self._get_cached_gateway(max_age=10.0)
        if gw_iface:
            if_out = ifconfig_res[1] if ifconfig_res is not None else run(["ifconfig", gw_iface], timeout=3)[1]
            m_mtu = re.search(rf"^{re.escape(gw_iface)}:\s*flags=\d+<[^>]+>\s*mtu\s*(\d+)", if_out or "", re.MULTILINE)
            if m_mtu:
                iface_mtu = int(m_mtu.group(1))

        live_sys = sysctls if sysctls is not None else read_all_tcp_sysctls()
        report = parse_pmtud_output(probes, target=target, sysctls=live_sys, interface_mtu=iface_mtu)
        return report, f"ping -D -c 1 -s <size> {target}"

    def collect_services(self, sysctls=None, ifconfig_res=None, cancel_event=None):
        with ThreadPoolExecutor(max_workers=4) as pool:
            f_svc = pool.submit(run, ["networksetup", "-listnetworkserviceorder"], 8, cancel_event)
            f_if = pool.submit(run, ["ifconfig"], 8, cancel_event) if ifconfig_res is None else None
            f_prx = pool.submit(run, ["scutil", "--proxy"], 5, cancel_event)
            f_nc = pool.submit(run, ["scutil", "--nc", "list"], 5, cancel_event)

            ok, out, err = f_svc.result()
            _, if_out, _ = ifconfig_res if ifconfig_res is not None else f_if.result()
            _, proxy_out, _ = f_prx.result()
            _, nc_out, _ = f_nc.result()

        report = parse_service_order_output(
            ok,
            out,
            err,
            ifconfig_out=if_out,
            proxy_out=proxy_out,
            nc_out=nc_out,
        )
        return report, "networksetup -listnetworkserviceorder ; scutil --proxy ; scutil --nc list"

    def collect_captive_portal(self, sysctls=None, cancel_event=None):
        probe_url = "http://captive.apple.com/hotspot-detect.html"
        cmd = f"GET {probe_url}"
        if cancel_event and cancel_event.is_set():
            return parse_captive_portal_output(None, err="Cancelled", probe_url=probe_url), cmd

        services = self.list_services_with_details()
        primary = (
            next((s for s in services if s.get("primary")), None)
            or next((s for s in services if s.get("active")), None)
            or (services[0] if services else None)
        )
        static_dns = (primary.get("dns_raw_list") if primary else None) or []

        opener = build_opener(_NoRedirectHandler())
        req = UrlRequest(probe_url, headers={"User-Agent": "CaptiveNetworkSupport-1.0 wispr"})
        t0 = time.monotonic()
        status_code = None
        body = ""
        headers = {}
        err_msg = ""
        try:
            with opener.open(req, timeout=3.5) as resp:
                status_code = getattr(resp, "status", 200)
                headers = dict(resp.headers.items())
                body = resp.read(4096).decode("utf-8", errors="replace")
        except HTTPError as http_err:
            status_code = http_err.code
            headers = dict(http_err.headers.items()) if http_err.headers else {}
            try:
                body = http_err.read(2048).decode("utf-8", errors="replace")
            finally:
                http_err.close()
        except URLError as url_err:
            err_msg = str(url_err.reason or url_err)
        except Exception as exc:
            err_msg = str(exc)

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        report = parse_captive_portal_output(
            status_code=status_code,
            body=body,
            headers=headers,
            err=err_msg,
            static_dns=static_dns,
            probe_url=probe_url,
            elapsed_ms=elapsed_ms,
        )
        return report, cmd

    def collect_traceroute(self, sysctls=None, cancel_event=None):
        target = "1.1.1.1"
        cmd_list = ["traceroute", "-n", "-q", "3", "-w", "1", "-m", "16", target]
        cmd_str = " ".join(cmd_list)
        ok, out, err = run(
            cmd_list,
            timeout=25,
            cancel_event=cancel_event,
            proc_registry=self._active_procs,
        )
        return parse_traceroute_output(ok, out, err, target=target, cmd=cmd_str), cmd_str

    def collect_nettop(self, sysctls=None, cancel_event=None):
        cmd_list = [
            "nettop", "-P", "-x", "-L", "2", "-s", "1",
            "-J", "bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx",
        ]
        cmd_str = " ".join(cmd_list)
        t0 = time.monotonic()
        ok, out, err = run(
            cmd_list,
            timeout=10,
            cancel_event=cancel_event,
            proc_registry=self._active_procs,
        )
        elapsed = max(0.8, min(3.0, time.monotonic() - t0))
        return parse_nettop_output(ok, out, err, interval_sec=1.0 if elapsed < 1.6 else elapsed, cmd=cmd_str), cmd_str

    def run_check_by_name(self, name):
        dispatch = {
            "wifi": self.collect_wifi,
            "ifconfig": self.collect_ifconfig,
            "services": self.collect_services,
            "nettop": self.collect_nettop,
            "captive": self.collect_captive_portal,
            "dns": self.collect_dns,
            "ping": self.collect_ping,
            "traceroute": self.collect_traceroute,
            "pmtud": self.collect_pmtud,
            "tcp_stats": self.collect_tcp_stats,
            "networkquality": self.collect_networkquality,
        }
        if name not in dispatch:
            raise ValueError(f"Unknown diagnostic check: {name}")
        cancel_ev = self._begin_diag_op()
        try:
            rep, cmd = dispatch[name](cancel_event=cancel_ev)
            d = rep.to_dict(cmd=cmd)
            d["check_id"] = name
            return d
        finally:
            self._end_diag_op()

    def stream_all_checks(self, include_networkquality=True):
        """
        Generator yielding streaming event dicts:
        - Phase 1: Single batch `sysctl` + shared `ifconfig`, then 9 fast checks
          concurrently so they complete in ~1.5–2.5s without saturating the link.
        - Phase 2: `networkQuality -v` afterward so throughput saturation never
          skews ping/DNS latency measurements.
        - Phase 3: `synthesis` root-cause verdict across all collected reports.
        """
        cancel_ev = self._begin_diag_op()
        try:
            sequence = CHECK_SEQUENCE if include_networkquality else [c for c in CHECK_SEQUENCE if c != "networkquality"]
            total = len(sequence)
            yield {
                "type": "init",
                "sequence": sequence,
                "total": total,
            }
            yield {
                "type": "status",
                "message": f"Running parallel link, traffic, portal, DNS, ping, and MTU checks (0/{total})",
                "total": total,
            }

            sysctls = read_all_tcp_sysctls()
            ifconfig_res = run(["ifconfig"], timeout=8, cancel_event=cancel_ev)

            fast_jobs = {
                "ifconfig": lambda: self.collect_ifconfig(sysctls=sysctls, ifconfig_res=ifconfig_res, cancel_event=cancel_ev),
                "services": lambda: self.collect_services(sysctls=sysctls, ifconfig_res=ifconfig_res, cancel_event=cancel_ev),
                "nettop": lambda: self.collect_nettop(sysctls=sysctls, cancel_event=cancel_ev),
                "captive": lambda: self.collect_captive_portal(sysctls=sysctls, cancel_event=cancel_ev),
                "dns": lambda: self.collect_dns(sysctls=sysctls, cancel_event=cancel_ev),
                "ping": lambda: self.collect_ping(sysctls=sysctls, cancel_event=cancel_ev),
                "pmtud": lambda: self.collect_pmtud(sysctls=sysctls, ifconfig_res=ifconfig_res, cancel_event=cancel_ev),
                "tcp_stats": lambda: self.collect_tcp_stats(sysctls=sysctls, cancel_event=cancel_ev),
                "wifi": lambda: self.collect_wifi(sysctls=sysctls, cancel_event=cancel_ev),
            }

            collected = {}
            report_dicts = []
            with ThreadPoolExecutor(max_workers=len(fast_jobs)) as pool:
                fut_map = {pool.submit(fn): key for key, fn in fast_jobs.items()}
                for fut in as_completed(fut_map):
                    if cancel_ev.is_set():
                        break
                    key = fut_map[fut]
                    try:
                        rep, cmd = fut.result()
                    except Exception as exc:
                        rep = DiagnosticReport(
                            title=f"Check Error ({key})",
                            status="ERROR",
                            summary=str(exc),
                            issues=[("ERROR", str(exc))],
                            raw=str(exc),
                        )
                        cmd = key
                    collected[key] = rep
                    r_dict = rep.to_dict(cmd=cmd)
                    r_dict["check_id"] = key
                    report_dicts.append(r_dict)
                    yield {"type": "report", "check_id": key, "report": r_dict}

            if cancel_ev.is_set():
                yield {"type": "cancelled", "message": "Diagnostic run stopped"}
                return

            # Update Overview path strip from freshly collected reports
            wifi_meta = collected.get("wifi").meta if "wifi" in collected else {}
            ping_meta = collected.get("ping").meta if "ping" in collected else {}
            dns_meta = collected.get("dns").meta if "dns" in collected else {}
            gw_stats = ping_meta.get("gw_stats") or {}
            inet_stats = ping_meta.get("inet_stats") or {}

            link_headline = wifi_meta.get("band") or ping_meta.get("gw_iface") or "Active"
            link_detail_parts = [p for p in [wifi_meta.get("ssid"), wifi_meta.get("phy_mode")] if p and p != "<redacted>"]
            yield {
                "type": "hop",
                "hop": {
                    "link": {
                        "headline": link_headline,
                        "detail": " · ".join(link_detail_parts) if link_detail_parts else "Primary interface",
                        "status": collected["wifi"].status if "wifi" in collected and collected["wifi"].status not in ("INFO", "WARNING") else "OK",
                    },
                    "gateway": {
                        "ip": ping_meta.get("gw_ip"),
                        "rtt_ms": gw_stats.get("avg"),
                        "detail": (ping_meta.get("gw_ip") or "Default gateway").split("%", 1)[0],
                        "status": collected["ping"].status if "ping" in collected else "OK",
                    },
                    "internet": {
                        "rtt_ms": inet_stats.get("avg"),
                        "detail": ping_meta.get("inet_target", "1.1.1.1"),
                        "status": "OK" if (inet_stats.get("loss") == 0.0) else "WARNING",
                    },
                    "dns": {
                        "ms": dns_meta.get("query_time_ms"),
                        "detail": (dns_meta.get("dns_server") or "System resolver").split("#", 1)[0].split("%", 1)[0],
                        "status": collected["dns"].status if "dns" in collected else "OK",
                    },
                },
            }

            # Emit interim synthesis before saturation test starts
            interim = synthesize_diagnostics(report_dicts)
            if interim:
                yield {"type": "synthesis", "synthesis": interim}

            if include_networkquality and not cancel_ev.is_set():
                yield {
                    "type": "status",
                    "message": f"Running networkQuality throughput & responsiveness test ({total}/{total}, ~20–30s)",
                    "total": total,
                }
                nq_rep, nq_cmd = self.collect_networkquality(sysctls=sysctls, cancel_event=cancel_ev)
                if cancel_ev.is_set():
                    yield {"type": "cancelled", "message": "Diagnostic run stopped"}
                    return
                nq_dict = nq_rep.to_dict(cmd=nq_cmd)
                nq_dict["check_id"] = "networkquality"
                report_dicts.append(nq_dict)
                yield {"type": "report", "check_id": "networkquality", "report": nq_dict}

                final_syn = synthesize_diagnostics(report_dicts)
                if final_syn:
                    yield {"type": "synthesis", "synthesis": final_syn}
        finally:
            self._end_diag_op()

    # ------------------------------------------------------------------ #
    # Benchmark Suite (Persisted Across Restarts & Reboots)
    # ------------------------------------------------------------------ #
    def collect_benchmark_suite(self, cancel_event=None):
        """Measure DNS + Ping in parallel first, then `networkQuality -v`."""
        gw_ip, gw_iface = self._get_cached_gateway(max_age=5.0)
        has_dig = shutil.which("dig") is not None

        def run_dns():
            t0 = time.monotonic()
            if has_dig:
                ok, out, _ = run(["dig", "+tries=1", "+time=3", "example.com"], timeout=6, cancel_event=cancel_event)
            else:
                ok, out, _ = run(["nslookup", "example.com"], timeout=6, cancel_event=cancel_event)
            return ok, out, (time.monotonic() - t0) * 1000.0

        def run_gw():
            if not gw_ip:
                return False, ""
            cmd = _build_ping_cmd(gw_ip, gw_iface, count=5, interval=0.2, wait_ms=1200)
            ok, out, _ = run(cmd, timeout=8, cancel_event=cancel_event, proc_registry=self._active_procs)
            return ok, out

        def run_inet():
            cmd = _build_ping_cmd("1.1.1.1", count=5, interval=0.2, wait_ms=1200)
            ok, out, _ = run(cmd, timeout=8, cancel_event=cancel_event, proc_registry=self._active_procs)
            return ok, out

        with ThreadPoolExecutor(max_workers=3) as pool:
            f_dns = pool.submit(run_dns)
            f_gw = pool.submit(run_gw)
            f_in = pool.submit(run_inet)
            dns_ok, dns_out, dns_ms = f_dns.result()
            gw_ok, gw_out = f_gw.result()
            inet_ok, inet_out = f_in.result()

        if cancel_event and cancel_event.is_set():
            return {}

        nq_ok, nq_out, _ = run(["networkQuality", "-v"], timeout=60, cancel_event=cancel_event, proc_registry=self._active_procs)
        return extract_benchmark_metrics(
            nq_ok=nq_ok,
            nq_out=nq_out,
            gw_ping_ok=gw_ok,
            gw_ping_out=gw_out,
            inet_ping_ok=inet_ok,
            inet_ping_out=inet_out,
            dns_ok=dns_ok,
            dns_out=dns_out,
            dns_elapsed_ms=dns_ms,
        )

    def capture_baseline(self):
        cancel_ev = self._begin_diag_op()
        try:
            metrics = self.collect_benchmark_suite(cancel_event=cancel_ev)
            if cancel_ev.is_set():
                return DiagnosticReport(
                    title="Baseline Cancelled",
                    status="INFO",
                    summary="Baseline measurement was cancelled.",
                )
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            net_sig = self.get_current_network_signature()
            payload = {"timestamp": ts, "network": net_sig["label"], "metrics": metrics}
            with self._lock:
                self.baseline_data = payload if metrics else None
            if metrics:
                _write_private_json(self.baseline_path, payload)
                self.bench_history.append_entry(
                    label="Baseline",
                    network=net_sig["label"],
                    metrics=metrics,
                    timestamp=ts,
                )
            findings = format_benchmark_findings(metrics)
            return DiagnosticReport(
                title="Baseline Benchmark Saved",
                status="OK" if metrics else "WARNING",
                summary=(
                    f"Baseline captured at {ts} on {net_sig['label']}. Apply fixes or profiles, then run comparison."
                    if metrics
                    else "No benchmark metrics could be captured."
                ),
                findings=findings,
                raw=format_benchmark_raw(metrics, label="Baseline"),
            )
        finally:
            self._end_diag_op()

    def clear_baseline(self):
        with self._lock:
            self.baseline_data = None
        if self.baseline_path.exists():
            try:
                self.baseline_path.unlink()
            except OSError:
                pass
        return True, "Cleared saved benchmark baseline."

    def select_baseline_from_history(self, entry_id):
        entry = self.bench_history.get_entry(entry_id)
        if not entry or not entry.get("metrics"):
            return False, "Benchmark history entry not found."
        payload = {
            "timestamp": entry.get("timestamp"),
            "network": entry.get("network"),
            "metrics": dict(entry["metrics"]),
        }
        with self._lock:
            self.baseline_data = payload
        _write_private_json(self.baseline_path, payload)
        return True, f"Selected {entry.get('timestamp')} ({entry.get('network')}) as active baseline."

    def clear_benchmark_history(self):
        self.bench_history.clear()
        return True, "Cleared benchmark history."

    def compare_to_baseline(self):
        with self._lock:
            baseline = dict(self.baseline_benchmark) if self.baseline_benchmark else None
        if not baseline:
            raise ValueError("Capture a baseline benchmark first before running comparison.")
        cancel_ev = self._begin_diag_op()
        try:
            after = self.collect_benchmark_suite(cancel_event=cancel_ev)
            if cancel_ev.is_set():
                raise ValueError("Comparison run cancelled.")
            if after:
                net_sig = self.get_current_network_signature()
                self.bench_history.append_entry(
                    label="Post-change",
                    network=net_sig["label"],
                    metrics=after,
                )
            return compare_benchmarks(baseline, after)
        finally:
            self._end_diag_op()

    # ------------------------------------------------------------------ #
    # Per-Network Profiles (DNS + MTU + Sysctl Preset in One Batch)
    # ------------------------------------------------------------------ #
    def save_network_profile(self, payload):
        net_sig = self.get_current_network_signature()
        bind_current = bool(payload.get("bind_current", True))
        svc, _ = self._resolve_target_service(payload.get("service"))

        dns_mode = payload.get("dns_mode", "current")
        if dns_mode == "keep":
            dns_servers = None
        elif dns_mode == "current":
            dns_servers = (svc.get("dns_raw_list") if svc else None) or ["Empty"]
        elif isinstance(payload.get("dns_servers"), list):
            dns_servers = payload["dns_servers"]
        else:
            dns_servers = None

        mtu_val = payload.get("mtu")
        if mtu_val == "current":
            mtu_val = svc.get("mtu_int") if svc else None
        elif mtu_val in ("keep", "", None):
            mtu_val = None

        preset = payload.get("preset")
        sysctls = None
        if preset == "current":
            preset = None
            live = read_all_tcp_sysctls()
            sysctls = {k: int(v) for k, v in live.items() if v is not None and str(v).isdigit()}
        elif preset in ("keep", ""):
            preset = None

        try:
            entry = self.profiles.save_profile(
                name=payload.get("name", ""),
                fingerprint=net_sig["fingerprint"] if bind_current else None,
                network_label=net_sig["label"] if bind_current else "Any network",
                service=svc["name"] if svc else None,
                preset=preset,
                sysctls=sysctls,
                dns_servers=dns_servers,
                mtu=mtu_val,
                auto_apply=bool(payload.get("auto_apply", True)),
                profile_id=payload.get("id"),
            )
            return True, f"Saved network profile '{entry['name']}'.", entry
        except (TypeError, ValueError) as exc:
            return False, str(exc), None

    def apply_network_profile(self, profile_id, skip_dns=False):
        prof = self.profiles.get_profile(profile_id)
        if not prof:
            return False, "Network profile not found."

        svc, services = self._resolve_target_service(prof.get("service"))
        live_sys = read_all_tcp_sysctls()
        cmds = []
        ops = []
        summary_parts = []

        target_sys = None
        if prof.get("preset") in PRESETS:
            target_sys = PRESETS[prof["preset"]] if PRESETS[prof["preset"]] is not None else MACOS_DEFAULTS
        elif isinstance(prof.get("sysctls"), dict):
            target_sys = prof["sysctls"]

        if target_sys:
            diff = prepare_sysctl_diff(target_sys, current_sysctls=live_sys)
            if diff:
                ops.append({"verb": "set_sysctls", "values": {k: int(v) for k, v in diff.items()}})
                for k, v in diff.items():
                    cmds.append(f"(sysctl -w {k}={int(v)} >/dev/null 2>&1 || true)")
                summary_parts.append(f"{len(diff)} sysctl key{'s' if len(diff) != 1 else ''}")

        if svc and prof.get("dns_servers") and not skip_dns:
            dns_args = " ".join(shlex.quote(s) for s in prof["dns_servers"])
            ops.append({"verb": "set_dns", "service": svc["name"], "servers": list(prof["dns_servers"])})
            cmds.append(
                f"networksetup -setdnsservers {shlex.quote(svc['name'])} {dns_args} && "
                "(dscacheutil -flushcache >/dev/null 2>&1; killall -HUP mDNSResponder >/dev/null 2>&1 || true)"
            )
            dns_label = "DHCP DNS" if prof["dns_servers"] == ["Empty"] else ", ".join(prof["dns_servers"][:2])
            summary_parts.append(dns_label)

        if svc and prof.get("mtu"):
            mtu_int = int(prof["mtu"])
            mss = max(512, min(1460, mtu_int - 40))
            ops.append({"verb": "set_mtu", "service": svc["name"], "mtu": mtu_int, "sync_mss": True})
            cmds.append(f"networksetup -setMTU {shlex.quote(svc['name'])} {mtu_int}")
            cmds.append(f"(sysctl -w net.inet.tcp.mssdflt={mss} >/dev/null 2>&1 || true)")
            summary_parts.append(f"MTU {mtu_int}")

        if not ops:
            note = " (DNS skipped while captive portal active)" if skip_dns else ""
            return True, f"Settings in '{prof['name']}' already match active configuration{note}."

        self.snapshots.save(
            reason=f"Apply network profile: {prof['name']}",
            sysctls=live_sys,
            services_detail=services,
        )
        ok, out, err = self._execute_privileged_ops(ops, " ; ".join(cmds))
        self.invalidate_caches()
        if not ok:
            return False, err or out or f"Failed to apply network profile '{prof['name']}'."
        note = " (kept DHCP DNS for captive portal)" if skip_dns else ""
        return True, f"Applied profile '{prof['name']}' ({', '.join(summary_parts)}){note}."

    def delete_network_profile(self, profile_id):
        if self.profiles.delete_profile(profile_id):
            return True, "Deleted network profile."
        return False, "Network profile not found."

    # ------------------------------------------------------------------ #
    # Tuning, Quick Fixes & Persistence Actions
    # ------------------------------------------------------------------ #
    def apply_preset(self, name):
        if name not in PRESETS:
            return False, f"Unknown profile: {name}"
        target = PRESETS[name] if PRESETS[name] is not None else MACOS_DEFAULTS
        current = read_all_tcp_sysctls()
        diff = prepare_sysctl_diff(target, current_sysctls=current)
        if not diff:
            return True, f"All supported parameters in '{name}' are already active."

        self._capture_snapshot_before_change(f"Apply profile: {name}")
        all_ok, applied, failed, raw = self._apply_sysctls_via_helper_or_priv(diff, current_sysctls=current)
        if all_ok:
            return True, f"Applied '{name}' ({len(applied)} parameter{'s' if len(applied) != 1 else ''} updated)."
        if applied:
            return True, (
                f"Applied '{name}' ({len(applied)} set; skipped unsupported OIDs: {', '.join(failed)})."
            )
        return False, f"Failed to apply '{name}': {raw}"

    def apply_custom_sysctls(self, values):
        current = read_all_tcp_sysctls()
        try:
            diff = prepare_sysctl_diff(values, current_sysctls=current)
        except ValueError as exc:
            return False, str(exc)

        if not diff:
            return True, "No parameter values differed from live kernel settings."

        self._capture_snapshot_before_change("Manual sysctl parameter update")
        all_ok, applied, failed, raw = self._apply_sysctls_via_helper_or_priv(diff, current_sysctls=current)
        if all_ok:
            return True, f"Updated {len(applied)} parameter{'s' if len(applied) != 1 else ''}: {', '.join(applied)}."
        if applied:
            return True, f"Updated {', '.join(applied)}; unsupported/rejected: {', '.join(failed)}."
        return False, f"Failed to apply parameters: {raw}"

    def _resolve_target_service(self, service_name=None):
        services = self.list_services_with_details(force_refresh=True)
        if not services:
            return None, services
        if service_name:
            for s in services:
                if s["name"] == service_name or s["device"] == service_name:
                    return s, services
        for s in services:
            if s.get("primary"):
                return s, services
        for s in services:
            if s.get("active"):
                return s, services
        return services[0], services

    def fix_set_dns(self, service_name, servers):
        if not servers or not isinstance(servers, list):
            return False, "Specify at least one DNS resolver IP (or ['Empty'] for DHCP)."
        for s in servers:
            if not isinstance(s, str) or not re.match(r"^(Empty|[0-9a-fA-F:.]+)$", s):
                return False, f"Invalid DNS server address: {s}"

        svc, services = self._resolve_target_service(service_name)
        if not svc:
            return False, "No enabled macOS network service found."

        self.snapshots.save(
            reason=f"Update DNS on {svc['name']}",
            sysctls=read_all_tcp_sysctls(),
            services_detail=services,
        )
        args = " ".join(shlex.quote(s) for s in servers)
        cmd = (
            f"networksetup -setdnsservers {shlex.quote(svc['name'])} {args} && "
            "dscacheutil -flushcache && (killall -HUP mDNSResponder || true)"
        )
        ops = [{"verb": "set_dns", "service": svc["name"], "servers": list(servers)}]
        ok, out, err = self._execute_privileged_ops(ops, cmd)
        self.invalidate_caches()
        if not ok:
            return False, err or out or "Failed to update DNS servers."
        label = "DHCP automatic" if servers == ["Empty"] else ", ".join(servers[:2])
        return True, f"Set DNS on '{svc['name']}' to {label} and flushed resolver cache."

    def fix_flush_dns(self):
        ok, out, err = self._execute_privileged_ops(
            [{"verb": "flush_dns"}],
            "dscacheutil -flushcache && (killall -HUP mDNSResponder || true)",
        )
        if ok:
            return True, "Flushed macOS DNS cache."
        return False, err or out or "Failed to flush DNS cache."

    def fix_set_mtu(self, service_name, mtu, sync_mss=True):
        try:
            mtu_int = int(mtu)
        except (TypeError, ValueError):
            return False, f"Invalid MTU value: {mtu}"
        if not (576 <= mtu_int <= 9000):
            return False, f"MTU {mtu_int} is outside the allowed range (576–9000 bytes)."

        svc, services = self._resolve_target_service(service_name)
        if not svc:
            return False, "No enabled macOS network service found."

        self.snapshots.save(
            reason=f"Set MTU {mtu_int} on {svc['name']}",
            sysctls=read_all_tcp_sysctls(),
            services_detail=services,
        )
        cmds = [f"networksetup -setMTU {shlex.quote(svc['name'])} {mtu_int}"]
        mss = max(512, min(1460, mtu_int - 40))
        if sync_mss:
            cmds.append(f"(sysctl -w net.inet.tcp.mssdflt={mss} >/dev/null 2>&1 || true)")
        ops = [{"verb": "set_mtu", "service": svc["name"], "mtu": mtu_int, "sync_mss": bool(sync_mss)}]
        ok, out, err = self._execute_privileged_ops(ops, " && ".join(cmds))
        self.invalidate_caches()
        if not ok:
            return False, err or out or "Failed to set MTU (hardware may not support custom MTU)."
        mss_note = f" and net.inet.tcp.mssdflt={mss}" if sync_mss else ""
        return True, f"Set MTU on '{svc['name']}' to {mtu_int} bytes{mss_note}."

    def fix_renew_dhcp(self, service_or_device=None):
        svc, _ = self._resolve_target_service(service_or_device)
        device = None
        label = service_or_device or ""
        if svc and svc.get("device"):
            device = svc["device"]
            label = f"{svc['name']} ({device})"
        elif service_or_device and re.match(r"^en\d+$", str(service_or_device)):
            device = str(service_or_device)
            label = device

        if not device:
            return False, "Select a physical network service (such as en0) to renew DHCP."

        ok, out, err = self._execute_privileged_ops(
            [{"verb": "renew_dhcp", "device": device}],
            f"ipconfig set {shlex.quote(device)} DHCP",
        )
        self.invalidate_caches()
        if ok:
            return True, f"Requested fresh DHCP lease on {label}."
        return False, err or out or "Failed to renew DHCP lease."

    def fix_prioritize_ethernet(self):
        services = self.list_services_with_details(force_refresh=True)
        if not services:
            return False, "No enabled macOS network services found."

        wired = []
        others = []
        for s in services:
            dev = s["device"]
            nl = (s["name"] + " " + s["port"]).lower()
            is_wifi = "wi-fi" in nl or "airport" in nl
            is_wired = (
                dev.startswith("en")
                and not is_wifi
                and "thunderbolt bridge" not in nl
                and "iphone usb" not in nl
            )
            if is_wired:
                wired.append(s["name"])
            else:
                others.append(s["name"])

        if not wired:
            return False, "No wired Ethernet or USB-C LAN service detected."
        new_order = wired + others
        if new_order == [s["name"] for s in services]:
            return True, "Wired Ethernet is already ordered ahead of Wi-Fi."

        self.snapshots.save(
            reason="Prioritize Ethernet over Wi-Fi",
            sysctls=read_all_tcp_sysctls(),
            services_detail=services,
        )
        args = " ".join(shlex.quote(n) for n in new_order)
        ok, out, err = self._execute_privileged_ops(
            [{"verb": "order_services", "services": list(new_order)}],
            f"networksetup -ordernetworkservices {args}",
        )
        self.invalidate_caches()
        if ok:
            return True, f"Updated service priority: {' -> '.join(new_order[:4])}."
        return False, err or out or "Failed to reorder network services."

    def install_persistence(self, preset_name):
        if preset_name == "Current live values":
            live = read_all_tcp_sysctls()
            raw_map = {}
            for k, v in live.items():
                if v is not None:
                    try:
                        raw_map[k] = int(v)
                    except ValueError:
                        pass
            if not raw_map:
                return False, "Unable to read live sysctl parameters."
            values = order_sysctl_writes(raw_map)
        elif preset_name in PRESETS:
            values = order_sysctl_writes(PRESETS[preset_name] or MACOS_DEFAULTS)
        else:
            return False, f"Unknown profile: {preset_name}"

        safe_comment = re.sub(r"[\r\n]", " ", preset_name)
        script_lines = [
            "#!/bin/sh",
            f"# Profile: {safe_comment}",
            *[f"sysctl -w {k}={int(v)} || true" for k, v in values.items()],
        ]
        script_content = "\n".join(script_lines) + "\n"

        plist_content = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCH_DAEMON_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>{SCRIPT_INSTALL_PATH}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
"""
        with tempfile.TemporaryDirectory(prefix="tcpoptimizer-") as tmpdir:
            tmp_script = os.path.join(tmpdir, "tcpoptimizer-apply.sh")
            tmp_plist = os.path.join(tmpdir, "tcpoptimizer.plist")
            with open(tmp_script, "w", encoding="utf-8") as fh:
                fh.write(script_content)
            with open(tmp_plist, "w", encoding="utf-8") as fh:
                fh.write(plist_content)

            cmd = (
                f"launchctl unload -w {LAUNCH_DAEMON_PATH} 2>/dev/null; "
                f"launchctl unload -w {LEGACY_LAUNCH_DAEMON_PATH} 2>/dev/null; "
                f"rm -f {LEGACY_LAUNCH_DAEMON_PATH} && "
                f"mkdir -p {shlex.quote(os.path.dirname(SCRIPT_INSTALL_PATH))} && "
                f"cp {shlex.quote(tmp_script)} {SCRIPT_INSTALL_PATH} && "
                f"chmod 755 {SCRIPT_INSTALL_PATH} && "
                f"cp {shlex.quote(tmp_plist)} {LAUNCH_DAEMON_PATH} && "
                f"chown root:wheel {LAUNCH_DAEMON_PATH} && "
                f"chmod 644 {LAUNCH_DAEMON_PATH} && "
                f"launchctl load -w {LAUNCH_DAEMON_PATH}"
            )
            ok, out, err = run_privileged(cmd)
        if ok:
            return True, f"Installed boot daemon for '{preset_name}'."
        return False, err or out or "LaunchDaemon installation failed."

    def uninstall_persistence(self):
        cmd = (
            f"launchctl unload -w {LAUNCH_DAEMON_PATH} 2>/dev/null; "
            f"launchctl unload -w {LEGACY_LAUNCH_DAEMON_PATH} 2>/dev/null; "
            f"rm -f {LAUNCH_DAEMON_PATH} {LEGACY_LAUNCH_DAEMON_PATH} {SCRIPT_INSTALL_PATH}"
        )
        ok, out, err = run_privileged(cmd)
        if ok:
            return True, "Removed boot-time LaunchDaemon."
        return False, err or out or "LaunchDaemon removal failed."

    def execute_inline_action(self, payload):
        action_id = payload.get("id")
        svc = payload.get("service")
        if action_id == "apply_preset":
            return self.apply_preset(payload.get("preset", ""))
        if action_id == "set_sysctl":
            return self.apply_custom_sysctls(payload.get("values") or {})
        if action_id == "set_dns":
            return self.fix_set_dns(svc, payload.get("servers") or [])
        if action_id == "flush_dns":
            return self.fix_flush_dns()
        if action_id == "set_mtu":
            return self.fix_set_mtu(svc, payload.get("mtu"), sync_mss=bool(payload.get("sync_mss", True)))
        if action_id == "renew_dhcp":
            return self.fix_renew_dhcp(payload.get("device") or svc)
        if action_id == "prioritize_ethernet":
            return self.fix_prioritize_ethernet()
        return False, f"Unknown inline action: {action_id}"


# ---------------------------------------------------------------------------
# Hardened Local Loopback HTTP Server
# ---------------------------------------------------------------------------
def create_http_server(engine, host="127.0.0.1", port=0, session_token=None):
    """
    Create a loopback-only `ThreadingHTTPServer` guarded by a per-session
    `X-Session-Token` header and `Origin` verification.
    """
    token = session_token or os.environ.get("TCP_OPTIMIZER_TOKEN") or secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _send_json(self, status_code, payload):
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _verify_api_auth(self):
            supplied = self.headers.get("X-Session-Token", "")
            if not supplied or not hmac.compare_digest(supplied, token):
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid session token."})
                return False

            origin = self.headers.get("Origin")
            if origin:
                srv_port = self.server.server_address[1]
                allowed = {
                    f"http://127.0.0.1:{srv_port}",
                    f"http://localhost:{srv_port}",
                }
                if origin not in allowed:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Origin rejected."})
                    return False
            return True

        def _read_json_body(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            if length > 65536:
                raise ValueError("Payload too large.")
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/":
                html_doc = render_app_html(token, engine.get_full_state()).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_doc)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'",
                )
                self.end_headers()
                self.wfile.write(html_doc)
                return

            if path == "/favicon.ico":
                self.send_response(HTTPStatus.NO_CONTENT)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if not path.startswith("/api/"):
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})
                return

            if not self._verify_api_auth():
                return

            if path == "/api/state":
                fresh = qs.get("fresh", ["0"])[0] == "1"
                self._send_json(HTTPStatus.OK, {"ok": True, "state": engine.get_full_state(force_refresh=fresh)})
            elif path == "/api/path-probe":
                self._send_json(HTTPStatus.OK, {"ok": True, "hop": engine.probe_path()})
            elif path == "/api/pulse":
                self._send_json(HTTPStatus.OK, {"ok": True, **engine.pulse()})
            elif path == "/api/menu-status":
                self._send_json(HTTPStatus.OK, {"ok": True, **engine.get_menu_bar_status()})
            elif path == "/api/incidents":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "incidents": engine.incidents.list_recent(hours=24)[:50],
                        "summary": engine.incidents.summary_24h(),
                    },
                )
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Unknown API endpoint."})

        def do_POST(self):
            parsed = urlparse(self.path)
            path = parsed.path

            if not path.startswith("/api/"):
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})
                return

            if not self._verify_api_auth():
                return

            if path == "/api/diag-all":
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                try:
                    for event in engine.stream_all_checks(include_networkquality=True):
                        line = (json.dumps(event) + "\n").encode("utf-8")
                        self.wfile.write(line)
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    engine.cancel_active_diagnostics()
                return

            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Invalid JSON: {exc}"})
                return

            if path == "/api/diag/cancel":
                engine.cancel_active_diagnostics()
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "Stopped active diagnostic checks."})
                return

            if path.startswith("/api/diag/"):
                check_name = path.split("/api/diag/", 1)[1]
                try:
                    rep_dict = engine.run_check_by_name(check_name)
                    self._send_json(HTTPStatus.OK, {"ok": True, "report": rep_dict})
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return

            if path == "/api/bdp":
                try:
                    rec = calculate_bdp_recommendation(
                        body.get("bandwidth_mbps", 500),
                        body.get("rtt_ms", 20),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "bdp": rec})
                except (TypeError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return

            if path == "/api/sqm":
                try:
                    rec = calculate_sqm_recommendation(
                        body.get("downlink_mbps", 300),
                        body.get("uplink_mbps", 30),
                        idle_ms=body.get("idle_ms"),
                        loaded_ms=body.get("loaded_ms"),
                        link_type=body.get("link_type", "ethernet"),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "sqm": rec})
                except (TypeError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return

            if path == "/api/profiles/save":
                ok, msg, prof = engine.save_network_profile(body)
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "profile": prof, "state": engine.get_full_state()})
                return

            if path == "/api/profiles/apply":
                ok, msg = engine.apply_network_profile(body.get("id", ""))
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state(force_refresh=True)})
                return

            if path == "/api/profiles/delete":
                ok, msg = engine.delete_network_profile(body.get("id", ""))
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/preset":
                ok, msg = engine.apply_preset(body.get("name", ""))
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/sysctls":
                ok, msg = engine.apply_custom_sysctls(body.get("values") or {})
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/fix/dns":
                ok, msg = engine.fix_set_dns(body.get("service"), body.get("servers") or [])
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/fix/flush-dns":
                ok, msg = engine.fix_flush_dns()
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg})
                return

            if path == "/api/fix/mtu":
                ok, msg = engine.fix_set_mtu(body.get("service"), body.get("mtu"), sync_mss=bool(body.get("sync_mss", True)))
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/fix/renew-dhcp":
                ok, msg = engine.fix_renew_dhcp(body.get("service"))
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/fix/prioritize-ethernet":
                ok, msg = engine.fix_prioritize_ethernet()
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/persistence/install":
                ok, msg = engine.install_persistence(body.get("preset", ""))
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/persistence/uninstall":
                ok, msg = engine.uninstall_persistence()
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/incidents/clear":
                engine.incidents.clear()
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "message": "Cleared 24-hour incident log.", "state": engine.get_full_state()},
                )
                return

            if path == "/api/helper/install":
                ok, msg = engine.install_privileged_helper()
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/helper/uninstall":
                ok, msg = engine.uninstall_privileged_helper()
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/network/route-changed":
                res = engine.handle_route_change(trigger=body.get("trigger", "watcher"))
                self._send_json(HTTPStatus.OK, {"ok": True, **res, "state": engine.get_full_state(force_refresh=True)})
                return

            if path == "/api/settings":
                ok, msg = engine.update_settings(body)
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/snapshot/restore":
                ok, msg = engine.snapshots.restore(snapshot_id=body.get("id"), helper_sock_path=engine.helper_sock_path)
                engine.invalidate_caches()
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state(force_refresh=True)})
                return

            if path == "/api/action":
                ok, msg = engine.execute_inline_action(body)
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/benchmark/baseline":
                rep = engine.capture_baseline()
                self._send_json(HTTPStatus.OK, {"ok": True, "report": rep.to_dict(), "state": engine.get_full_state()})
                return

            if path == "/api/benchmark/clear":
                ok, msg = engine.clear_baseline()
                self._send_json(HTTPStatus.OK, {"ok": ok, "message": msg, "state": engine.get_full_state()})
                return

            if path == "/api/benchmark/select-baseline":
                ok, msg = engine.select_baseline_from_history(body.get("id", ""))
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
                return

            if path == "/api/benchmark/clear-history":
                ok, msg = engine.clear_benchmark_history()
                self._send_json(HTTPStatus.OK, {"ok": ok, "message": msg, "state": engine.get_full_state()})
                return

            if path == "/api/benchmark/compare":
                try:
                    rep = engine.compare_to_baseline()
                    self._send_json(HTTPStatus.OK, {"ok": True, "report": rep.to_dict(), "state": engine.get_full_state()})
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Unknown API endpoint."})

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server, token


# ---------------------------------------------------------------------------
# Headless CLI Runner
# ---------------------------------------------------------------------------
def run_cli(args):
    engine = TCPOptimizerEngine()
    sysctls = read_all_tcp_sysctls()

    if args.check:
        rep_dict = engine.run_check_by_name(args.check)
        if args.json:
            print(json.dumps({"sysctls": sysctls, "reports": [rep_dict]}, indent=2))
        else:
            rep = DiagnosticReport(
                title=rep_dict["title"],
                status=rep_dict["status"],
                summary=rep_dict["summary"],
                findings=[(f["key"], f["value"]) for f in rep_dict["findings"]],
                issues=[(i["severity"], i["description"]) for i in rep_dict["issues"]],
                recommendations=rep_dict["recommendations"],
                raw=rep_dict["raw"],
            )
            print(rep.format_text(cmd=rep_dict["cmd"], include_raw=args.raw))
        return 0

    reports_by_id = {}
    synthesis = None
    for event in engine.stream_all_checks(include_networkquality=args.full):
        if event["type"] == "report":
            reports_by_id[event["check_id"]] = event["report"]
        elif event["type"] == "synthesis":
            synthesis = event["synthesis"]

    ordered_reports = [reports_by_id[cid] for cid in CHECK_SEQUENCE if cid in reports_by_id]

    if args.json:
        print(json.dumps({"sysctls": sysctls, "synthesis": synthesis, "reports": ordered_reports}, indent=2))
        return 0

    if synthesis:
        print("Path Diagnosis")
        print("-" * 72)
        print(f"  [{synthesis['status']}] {synthesis['headline']}")
        print(f"  {synthesis['detail']}")
        print()

    print("Kernel TCP/UDP Parameters")
    print("-" * 72)
    for key, meta in TCP_KEYS.items():
        val = sysctls.get(key)
        default_val = MACOS_DEFAULTS.get(key)
        tag = " (tuned)" if val is not None and str(val) != str(default_val) else ""
        print(f"  {key:34s} = {str(val if val is not None else 'unavailable'):>10s}{tag}  [{meta['label']}]")
    print()

    for r in ordered_reports:
        rep = DiagnosticReport(
            title=r["title"],
            status=r["status"],
            summary=r["summary"],
            findings=[(f["key"], f["value"]) for f in r["findings"]],
            issues=[(i["severity"], i["description"]) for i in r["issues"]],
            recommendations=r["recommendations"],
            raw=r["raw"],
        )
        print(rep.format_text(cmd=r["cmd"], include_raw=args.raw))
    return 0


def parse_args(argv=None):
    cleaned = [a for a in (argv if argv is not None else sys.argv[1:]) if not a.startswith("-psn_")]
    parser = argparse.ArgumentParser(
        description="macOS network diagnostic, remediation, and TCP/UDP tuning tool."
    )
    parser.add_argument("--cli", action="store_true", help="Run diagnostics in terminal and exit.")
    parser.add_argument("--full", action="store_true", help="Include networkQuality saturation test in --cli mode.")
    parser.add_argument("--check", choices=ALL_CHECK_IDS, help="Run a single check in --cli mode.")
    parser.add_argument("--raw", action="store_true", help="Include raw CLI output in --cli text reports.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output in --cli mode.")
    parser.add_argument("--browser", action="store_true", help="Open UI in default browser instead of native WKWebView.")
    parser.add_argument("--no-open", action="store_true", help="Start local server without launching a window.")
    parser.add_argument("--port", type=int, default=0, help="Bind local server to a specific port on 127.0.0.1.")
    return parser.parse_args(cleaned)


def main(argv=None):
    args = parse_args(argv)
    if args.cli:
        sys.exit(run_cli(args))

    engine = TCPOptimizerEngine()
    server, srv_token = create_http_server(engine, host="127.0.0.1", port=args.port)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"

    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        if args.no_open:
            print(f"{APP_NAME} listening on {url} (Ctrl+C to stop)", flush=True)
            while srv_thread.is_alive():
                time.sleep(0.5)
        else:
            mode, host_proc = launch_ui(url, prefer_browser=args.browser, session_token=srv_token)
            if mode == "native" and host_proc is not None:
                host_proc.wait()
            else:
                print(f"{APP_NAME} opened in browser at {url} (Ctrl+C to stop)", flush=True)
                while srv_thread.is_alive():
                    time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        engine.cancel_active_diagnostics()
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
