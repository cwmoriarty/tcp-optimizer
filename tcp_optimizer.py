#!/usr/bin/env python3
"""
TCP Optimizer for macOS
-----------------------
Diagnostic, network remediation, and kernel TCP/UDP tuning tool for macOS.

Separates physical Wi-Fi, Ethernet negotiation, DNS, MTU, packet-loss, and
bufferbloat bottlenecks from kernel socket buffer limits, provides one-click
remediations with pre-change rollback snapshots, and hosts a native macOS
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
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlparse

from diagnostics import (
    DiagnosticReport,
    _active_devices_from_ifconfig,
    compare_benchmarks,
    extract_benchmark_metrics,
    extract_default_gateway,
    format_benchmark_findings,
    format_benchmark_raw,
    parse_dns_output,
    parse_ifconfig_output,
    parse_network_services,
    parse_networkquality_output,
    parse_ping_output,
    parse_pmtud_output,
    parse_service_order_output,
    parse_tcp_stats_output,
    parse_wifi_output,
)
from ui import launch_ui, render_app_html

APP_NAME = "TCP Optimizer"
APP_VERSION = "2.0.0"
LAUNCH_DAEMON_LABEL = "com.cwmoriarty.tcpoptimizer"
LEGACY_LAUNCH_DAEMON_LABEL = "com.punksm4ck.tcpoptimizer"
LAUNCH_DAEMON_PATH = f"/Library/LaunchDaemons/{LAUNCH_DAEMON_LABEL}.plist"
LEGACY_LAUNCH_DAEMON_PATH = f"/Library/LaunchDaemons/{LEGACY_LAUNCH_DAEMON_LABEL}.plist"
SCRIPT_INSTALL_PATH = "/usr/local/sbin/tcpoptimizer-apply.sh"
DEFAULT_SNAPSHOT_PATH = Path.home() / ".config" / "tcp-optimizer" / "last_snapshot.json"

AIRPORT_BIN = (
    "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/"
    "Current/Resources/airport"
)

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


def is_macos():
    return platform.system() == "Darwin"


def run(cmd, timeout=15):
    """Run a non-privileged command and return `(ok, stdout, stderr)`."""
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
    instead of spawning 12 separate processes. Unknown OIDs on older/newer
    macOS versions emit to stderr while valid OIDs still print on stdout.
    """
    keys = list(TCP_KEYS.keys())
    _, out, _ = run(["sysctl", *keys], timeout=5)
    return parse_batch_sysctl_output(out, keys=keys)


def order_sysctl_writes(values):
    """Ensure `kern.ipc.maxsockbuf` is applied first when raising socket buffers."""
    if "kern.ipc.maxsockbuf" not in values:
        return dict(values)
    ordered = {"kern.ipc.maxsockbuf": values["kern.ipc.maxsockbuf"]}
    for k, v in values.items():
        if k != "kern.ipc.maxsockbuf":
            ordered[k] = v
    return ordered


def prepare_sysctl_diff(requested_values, current_sysctls=None):
    """
    Validate requested `{key: value}` bounds against `TCP_KEYS`, filter out
    keys that already match `current_sysctls`, and order `kern.ipc.maxsockbuf`
    first. Raises `ValueError` on invalid keys or out-of-range values.
    """
    if not isinstance(requested_values, dict):
        raise ValueError("Expected a mapping of sysctl keys to integer values.")

    live = current_sysctls if current_sysctls is not None else read_all_tcp_sysctls()
    validated = {}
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
        if live.get(key) is not None and str(live[key]) == str(val):
            continue
        validated[key] = val

    return order_sysctl_writes(validated)


def apply_sysctl_values(values):
    """
    Apply `{sysctl_key: int_val}` in a single privileged call, isolating each
    write with `;` so an unsupported OID on a specific macOS release cannot
    abort the rest of the batch.
    """
    if not values:
        return True, [], [], ""
    ordered = order_sysctl_writes(values)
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


def _parse_single_ping_rtt(out):
    """Extract single-probe RTT in ms from `ping -c 1` output."""
    m = re.search(r"time[=<]([\d\.]+)\s*ms", out or "")
    if m:
        return float(m.group(1))
    m_avg = re.search(
        r"round-trip min/avg/max/stddev\s*=\s*[\d\.]+/([\d\.]+)/",
        out or "",
    )
    return float(m_avg.group(1)) if m_avg else None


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


class SnapshotManager:
    """
    Persists pre-change sysctl, DNS, MTU, and service-priority state to disk
    (`0600` permissions) so privileged modifications can be reverted in one click.
    """

    def __init__(self, path=None):
        self.path = Path(path) if path is not None else DEFAULT_SNAPSHOT_PATH

    def load(self):
        if not self.path.exists():
            return None
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError):
            return None

    def summary(self):
        snap = self.load()
        if not snap:
            return None
        return {
            "timestamp": snap.get("timestamp"),
            "reason": snap.get("reason"),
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

        payload = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "reason": reason,
            "sysctls": clean_sysctls,
            "service_order": svc_order,
            "services": svc_map,
        }

        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass

        fd, tmp_name = tempfile.mkstemp(prefix=".snap-", dir=str(parent))
        try:
            os.chmod(tmp_name, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
            os.replace(tmp_name, self.path)
        finally:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
        return self.summary()

    def build_restore_commands(self, snapshot):
        """Construct shell command list to restore `snapshot` in a single admin prompt."""
        cmds = []
        sysctls = order_sysctl_writes(snapshot.get("sysctls") or {})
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

    def restore(self):
        snap = self.load()
        if not snap:
            return False, "No saved snapshot found to restore."
        cmds = self.build_restore_commands(snap)
        ok, out, err = run_privileged(" ; ".join(cmds))
        if not ok:
            return False, err or out or "Administrator authorization cancelled."
        try:
            self.path.unlink()
        except OSError:
            pass
        return True, f"Restored settings captured {snap.get('timestamp', 'earlier')}."


class TCPOptimizerEngine:
    """Thread-safe diagnostic, remediation, and sysctl tuning engine."""

    def __init__(self, snapshot_manager=None):
        self.snapshots = snapshot_manager or SnapshotManager()
        self.baseline_benchmark = None
        self._lock = threading.Lock()
        self._gw_cache = (0.0, None, None)  # (monotonic_ts, gw_ip, gw_iface)

    # ------------------------------------------------------------------ #
    # State & Inspection
    # ------------------------------------------------------------------ #
    def get_persistence_status(self):
        if os.path.exists(LAUNCH_DAEMON_PATH):
            ok, out, _ = run(["launchctl", "list", LAUNCH_DAEMON_LABEL], timeout=4)
            return {"installed": True, "legacy": False, "path": LAUNCH_DAEMON_PATH, "detail": out if ok else ""}
        if os.path.exists(LEGACY_LAUNCH_DAEMON_PATH):
            ok, out, _ = run(["launchctl", "list", LEGACY_LAUNCH_DAEMON_LABEL], timeout=4)
            return {"installed": True, "legacy": True, "path": LEGACY_LAUNCH_DAEMON_PATH, "detail": out if ok else ""}
        return {"installed": False, "legacy": False, "path": LAUNCH_DAEMON_PATH, "detail": ""}

    def list_services_with_details(self):
        with ThreadPoolExecutor(max_workers=3) as pre_pool:
            f_order = pre_pool.submit(run, ["networksetup", "-listnetworkserviceorder"], 8)
            f_if = pre_pool.submit(run, ["ifconfig"], 6)
            f_gw = pre_pool.submit(self._get_cached_gateway, 10.0)
            ok, out, _ = f_order.result()
            _, if_out, _ = f_if.result()
            _, gw_iface = f_gw.result()

        enabled = [s for s in parse_network_services(out) if s["enabled"]] if ok else []
        if not enabled:
            return []

        active_devs = _active_devices_from_ifconfig(if_out)

        def inspect_one(svc):
            name = svc["name"]
            dev = svc["device"]
            _, dns_out, _ = run(["networksetup", "-getdnsservers", name], timeout=4)
            _, mtu_out, _ = run(["networksetup", "-getMTU", name], timeout=4)
            dns_list = _parse_dns_servers_list(dns_out)
            dns_disp = "DHCP automatic" if dns_list == ["Empty"] else ", ".join(dns_list[:3])
            mtu_int = _parse_mtu_int(mtu_out)
            is_active = bool(dev and dev in active_devs)
            is_primary = bool(dev and gw_iface and dev == gw_iface)
            if mtu_int and mtu_int > 0:
                mtu_disp = f"{mtu_int} bytes"
            elif not is_active and dev:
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
            return list(pool.map(inspect_one, enabled))

    def get_full_state(self):
        with ThreadPoolExecutor(max_workers=3) as pool:
            f_sys = pool.submit(read_all_tcp_sysctls)
            f_svc = pool.submit(self.list_services_with_details)
            f_per = pool.submit(self.get_persistence_status)
            sysctls = f_sys.result()
            services = f_svc.result()
            persistence = f_per.result()

        baseline_findings = [
            {"key": k, "value": v}
            for k, v in format_benchmark_findings(self.baseline_benchmark)
        ]

        return {
            "app_version": APP_VERSION,
            "is_macos": is_macos(),
            "platform_version": platform.mac_ver()[0] or platform.release(),
            "tcp_keys": TCP_KEYS,
            "presets": PRESETS,
            "macos_defaults": MACOS_DEFAULTS,
            "sysctls": sysctls,
            "services": services,
            "persistence": persistence,
            "snapshot": self.snapshots.summary(),
            "baseline_findings": baseline_findings,
        }

    def _capture_snapshot_before_change(self, reason):
        sysctls = read_all_tcp_sysctls()
        services = self.list_services_with_details()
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
        gw_ip, gw_iface = self._get_cached_gateway()

        def ping_gw():
            if not gw_ip:
                return None
            ping_bin = "ping6" if ":" in gw_ip else "ping"
            args = [ping_bin, "-c", "1", gw_ip] if ping_bin == "ping6" else ["ping", "-c", "1", "-W", "1000", gw_ip]
            ok, out, _ = run(args, timeout=2)
            return _parse_single_ping_rtt(out) if ok else None

        def ping_inet():
            ok, out, _ = run(["ping", "-c", "1", "-W", "1000", "1.1.1.1"], timeout=2)
            return _parse_single_ping_rtt(out) if ok else None

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_gw = pool.submit(ping_gw)
            f_in = pool.submit(ping_inet)
            return {
                "gw_ip": gw_ip,
                "gw_iface": gw_iface,
                "gw_ms": f_gw.result(),
                "inet_ms": f_in.result(),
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
            ping_bin = "ping6" if ":" in gw_ip else "ping"
            cmd = [ping_bin, "-c", "2", "-i", "0.15", gw_ip]
            ok, out, _ = run(cmd, timeout=3)
            rtt = _parse_single_ping_rtt(out) if ok else None
            status = "OK" if (rtt is not None and rtt < 20.0) else ("WARNING" if rtt is not None else "WARNING")
            return {
                "ip": gw_ip,
                "rtt_ms": rtt,
                "detail": gw_ip,
                "status": status,
            }

        def probe_inet():
            ok, out, _ = run(["ping", "-c", "2", "-i", "0.15", "1.1.1.1"], timeout=3)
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
    def collect_wifi(self, sysctls=None):
        if os.path.exists(AIRPORT_BIN):
            cmd = f"{AIRPORT_BIN} -I"
            ok, out, err = run([AIRPORT_BIN, "-I"], timeout=10)
        else:
            cmd = "system_profiler SPAirPortDataType"
            ok, out, err = run(["system_profiler", "SPAirPortDataType"], timeout=15)
        live_sys = sysctls if sysctls is not None else read_all_tcp_sysctls()
        return parse_wifi_output(ok, out, err, cmd=cmd, sysctls=live_sys), cmd

    def collect_networkquality(self, sysctls=None):
        cmd = "networkQuality -v"
        ok, out, err = run(["networkQuality", "-v"], timeout=60)
        live_sys = sysctls if sysctls is not None else read_all_tcp_sysctls()
        return parse_networkquality_output(ok, out, err, cmd=cmd, sysctls=live_sys), cmd

    def collect_ifconfig(self, sysctls=None, ifconfig_res=None):
        cmd = "ifconfig"
        ok, out, err = ifconfig_res if ifconfig_res is not None else run(["ifconfig"], timeout=8)
        live_sys = sysctls if sysctls is not None else read_all_tcp_sysctls()
        return parse_ifconfig_output(ok, out, err, cmd=cmd, sysctls=live_sys), cmd

    def collect_dns(self, sysctls=None):
        has_dig = shutil.which("dig") is not None

        def run_primary():
            if has_dig:
                c = "dig +tries=1 +time=3 example.com"
                t0 = time.monotonic()
                ok, out, err = run(["dig", "+tries=1", "+time=3", "example.com"], timeout=6)
                return c, ok, out, err, (time.monotonic() - t0) * 1000.0
            c = "nslookup example.com"
            t0 = time.monotonic()
            ok, out, err = run(["nslookup", "example.com"], timeout=6)
            return c, ok, out, err, (time.monotonic() - t0) * 1000.0

        def run_comp():
            if not has_dig:
                return False, None
            c_ok, c_out, _ = run(["dig", "+tries=1", "+time=3", "@1.1.1.1", "example.com"], timeout=5)
            return c_ok, (c_out if c_ok else None)

        def run_scutil():
            s_ok, s_out, _ = run(["scutil", "--dns"], timeout=5)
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

    def collect_ping(self, sysctls=None):
        gw_ip, gw_iface = self._get_cached_gateway(max_age=5.0)
        inet_target = "1.1.1.1"

        def run_gw():
            if not gw_ip:
                return False, "", "No default gateway"
            ping_bin = "ping6" if ":" in gw_ip else "ping"
            return run([ping_bin, "-c", "5", "-i", "0.2", gw_ip], timeout=8)

        def run_inet():
            return run(["ping", "-c", "5", "-i", "0.2", inet_target], timeout=8)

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
        cmd = f"{gw_bin} -c 5 {gw_ip or '<none>'} ; ping -c 5 {inet_target}"
        return report, cmd

    def collect_tcp_stats(self, sysctls=None):
        with ThreadPoolExecutor(max_workers=3) as pool:
            f_in = pool.submit(run, ["netstat", "-in"], 8)
            f_s = pool.submit(run, ["netstat", "-s", "-p", "tcp"], 8)
            f_anv = pool.submit(run, ["netstat", "-anv", "-p", "tcp"], 8)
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

    def collect_pmtud(self, sysctls=None):
        target = "1.1.1.1"
        probes = []
        ok, out, err = run(["ping", "-D", "-c", "1", "-W", "1200", "-s", "1472", target], timeout=4)
        probes.append((1472, ok, out, err))
        if not ok:
            lo, hi = 548, 1471
            while lo <= hi:
                mid = (lo + hi) // 2
                p_ok, p_out, p_err = run(
                    ["ping", "-D", "-c", "1", "-W", "1000", "-s", str(mid), target],
                    timeout=4,
                )
                probes.append((mid, p_ok, p_out, p_err))
                if p_ok:
                    lo = mid + 1
                else:
                    hi = mid - 1
        live_sys = sysctls if sysctls is not None else read_all_tcp_sysctls()
        report = parse_pmtud_output(probes, target=target, sysctls=live_sys)
        return report, f"ping -D -c 1 -s <size> {target}"

    def collect_services(self, sysctls=None, ifconfig_res=None):
        with ThreadPoolExecutor(max_workers=4) as pool:
            f_svc = pool.submit(run, ["networksetup", "-listnetworkserviceorder"], 8)
            f_if = pool.submit(run, ["ifconfig"], 8) if ifconfig_res is None else None
            f_prx = pool.submit(run, ["scutil", "--proxy"], 5)
            f_nc = pool.submit(run, ["scutil", "--nc", "list"], 5)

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

    def run_check_by_name(self, name):
        dispatch = {
            "wifi": self.collect_wifi,
            "ifconfig": self.collect_ifconfig,
            "services": self.collect_services,
            "dns": self.collect_dns,
            "ping": self.collect_ping,
            "pmtud": self.collect_pmtud,
            "tcp_stats": self.collect_tcp_stats,
            "networkquality": self.collect_networkquality,
        }
        if name not in dispatch:
            raise ValueError(f"Unknown diagnostic check: {name}")
        rep, cmd = dispatch[name]()
        return rep.to_dict(cmd=cmd)

    def stream_all_checks(self, include_networkquality=True):
        """
        Generator yielding streaming event dicts:
        - Phase 1: Single batch `sysctl` + shared `ifconfig`, then 7 fast checks
          concurrently so they complete in ~1.5–2.5s without saturating the link.
        - Phase 2: `networkQuality -v` afterward so throughput saturation never
          skews ping/DNS latency measurements.
        """
        total = 8 if include_networkquality else 7
        yield {
            "type": "status",
            "message": f"Running parallel link, DNS, ping, and MTU checks (0/{total})...",
            "total": total,
        }

        sysctls = read_all_tcp_sysctls()
        ifconfig_res = run(["ifconfig"], timeout=8)

        fast_jobs = {
            "ifconfig": lambda: self.collect_ifconfig(sysctls=sysctls, ifconfig_res=ifconfig_res),
            "services": lambda: self.collect_services(sysctls=sysctls, ifconfig_res=ifconfig_res),
            "dns": lambda: self.collect_dns(sysctls=sysctls),
            "ping": lambda: self.collect_ping(sysctls=sysctls),
            "pmtud": lambda: self.collect_pmtud(sysctls=sysctls),
            "tcp_stats": lambda: self.collect_tcp_stats(sysctls=sysctls),
            "wifi": lambda: self.collect_wifi(sysctls=sysctls),
        }

        collected = {}
        with ThreadPoolExecutor(max_workers=len(fast_jobs)) as pool:
            fut_map = {pool.submit(fn): key for key, fn in fast_jobs.items()}
            for fut in as_completed(fut_map):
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
                yield {"type": "report", "report": rep.to_dict(cmd=cmd)}

        # Update Overview path strip from the freshly collected reports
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
                    "status": collected["wifi"].status if "wifi" in collected and collected["wifi"].status != "INFO" else "OK",
                },
                "gateway": {
                    "ip": ping_meta.get("gw_ip"),
                    "rtt_ms": gw_stats.get("avg"),
                    "detail": ping_meta.get("gw_ip") or "Default gateway",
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

        if include_networkquality:
            yield {
                "type": "status",
                "message": "Running networkQuality throughput & responsiveness test (8/8, ~20–30s)...",
                "total": total,
            }
            nq_rep, nq_cmd = self.collect_networkquality(sysctls=sysctls)
            yield {"type": "report", "report": nq_rep.to_dict(cmd=nq_cmd)}

    # ------------------------------------------------------------------ #
    # Benchmark Suite
    # ------------------------------------------------------------------ #
    def collect_benchmark_suite(self):
        """Measure DNS + Ping in parallel first, then `networkQuality -v`."""
        gw_ip, _ = self._get_cached_gateway(max_age=5.0)
        has_dig = shutil.which("dig") is not None

        def run_dns():
            t0 = time.monotonic()
            if has_dig:
                ok, out, _ = run(["dig", "+tries=1", "+time=3", "example.com"], timeout=6)
            else:
                ok, out, _ = run(["nslookup", "example.com"], timeout=6)
            return ok, out, (time.monotonic() - t0) * 1000.0

        def run_gw():
            if not gw_ip:
                return False, ""
            ping_bin = "ping6" if ":" in gw_ip else "ping"
            ok, out, _ = run([ping_bin, "-c", "5", "-i", "0.2", gw_ip], timeout=8)
            return ok, out

        def run_inet():
            ok, out, _ = run(["ping", "-c", "5", "-i", "0.2", "1.1.1.1"], timeout=8)
            return ok, out

        with ThreadPoolExecutor(max_workers=3) as pool:
            f_dns = pool.submit(run_dns)
            f_gw = pool.submit(run_gw)
            f_in = pool.submit(run_inet)
            dns_ok, dns_out, dns_ms = f_dns.result()
            gw_ok, gw_out = f_gw.result()
            inet_ok, inet_out = f_in.result()

        nq_ok, nq_out, _ = run(["networkQuality", "-v"], timeout=60)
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
        metrics = self.collect_benchmark_suite()
        with self._lock:
            self.baseline_benchmark = metrics
        findings = format_benchmark_findings(metrics)
        rep = DiagnosticReport(
            title="Baseline Benchmark Saved",
            status="OK" if metrics else "WARNING",
            summary=(
                "Baseline captured. Apply fixes or tuning profiles, then compare against baseline."
                if metrics
                else "No benchmark metrics could be captured."
            ),
            findings=findings,
            raw=format_benchmark_raw(metrics, label="Baseline"),
        )
        return rep

    def compare_to_baseline(self):
        with self._lock:
            baseline = dict(self.baseline_benchmark) if self.baseline_benchmark else None
        if not baseline:
            raise ValueError("Capture a baseline benchmark first before running comparison.")
        after = self.collect_benchmark_suite()
        return compare_benchmarks(baseline, after)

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
        all_ok, applied, failed, raw = apply_sysctl_values(diff)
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
        all_ok, applied, failed, raw = apply_sysctl_values(diff)
        if all_ok:
            return True, f"Updated {len(applied)} parameter{'s' if len(applied) != 1 else ''}: {', '.join(applied)}."
        if applied:
            return True, f"Updated {', '.join(applied)}; unsupported/rejected: {', '.join(failed)}."
        return False, f"Failed to apply parameters: {raw}"

    def _resolve_target_service(self, service_name=None):
        services = self.list_services_with_details()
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
        ok, out, err = run_privileged(cmd)
        if not ok:
            return False, err or out or "Failed to update DNS servers."
        label = "DHCP automatic" if servers == ["Empty"] else ", ".join(servers[:2])
        return True, f"Set DNS on '{svc['name']}' to {label} and flushed resolver cache."

    def fix_flush_dns(self):
        ok, out, err = run_privileged("dscacheutil -flushcache && (killall -HUP mDNSResponder || true)")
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
        ok, out, err = run_privileged(" && ".join(cmds))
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

        ok, out, err = run_privileged(f"ipconfig set {shlex.quote(device)} DHCP")
        if ok:
            return True, f"Requested fresh DHCP lease on {label}."
        return False, err or out or "Failed to renew DHCP lease."

    def fix_prioritize_ethernet(self):
        services = self.list_services_with_details()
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
        ok, out, err = run_privileged(f"networksetup -ordernetworkservices {args}")
        if ok:
            return True, f"Updated service priority: {' -> '.join(new_order[:4])}."
        return False, err or out or "Failed to reorder network services."

    def install_persistence(self, preset_name):
        if preset_name not in PRESETS:
            return False, f"Unknown profile: {preset_name}"
        values = order_sysctl_writes(PRESETS[preset_name] or MACOS_DEFAULTS)
        script_lines = ["#!/bin/sh"] + [f"sysctl -w {k}={int(v)} || true" for k, v in values.items()]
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
    token = session_token or secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            # Silence per-request stdout noise (especially 2s pulse polling)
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
                self._send_json(HTTPStatus.OK, {"ok": True, "state": engine.get_full_state()})
            elif path == "/api/path-probe":
                self._send_json(HTTPStatus.OK, {"ok": True, "hop": engine.probe_path()})
            elif path == "/api/pulse":
                self._send_json(HTTPStatus.OK, {"ok": True, **engine.pulse()})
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
                except BrokenPipeError:
                    pass
                return

            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Invalid JSON: {exc}"})
                return

            if path.startswith("/api/diag/"):
                check_name = path.split("/api/diag/", 1)[1]
                try:
                    rep_dict = engine.run_check_by_name(check_name)
                    self._send_json(HTTPStatus.OK, {"ok": True, "report": rep_dict})
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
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

            if path == "/api/snapshot/restore":
                ok, msg = engine.snapshots.restore()
                code = HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"ok": ok, "message": msg, "error": None if ok else msg, "state": engine.get_full_state()})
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

            if path == "/api/benchmark/compare":
                try:
                    rep = engine.compare_to_baseline()
                    self._send_json(HTTPStatus.OK, {"ok": True, "report": rep.to_dict()})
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

    reports = []
    for event in engine.stream_all_checks(include_networkquality=args.full):
        if event["type"] == "report":
            reports.append(event["report"])

    if args.json:
        print(json.dumps({"sysctls": sysctls, "reports": reports}, indent=2))
        return 0

    print("Kernel TCP/UDP Parameters")
    print("-" * 72)
    for key, meta in TCP_KEYS.items():
        val = sysctls.get(key)
        default_val = MACOS_DEFAULTS.get(key)
        tag = " (tuned)" if val is not None and str(val) != str(default_val) else ""
        print(f"  {key:34s} = {str(val if val is not None else 'unavailable'):>10s}{tag}  [{meta['label']}]")
    print()

    for r in reports:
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
    # Filter macOS Finder / py2app `-psn_0_...` process serial number argument
    cleaned = [a for a in (argv if argv is not None else sys.argv[1:]) if not a.startswith("-psn_")]
    parser = argparse.ArgumentParser(
        description="macOS network diagnostic, remediation, and TCP/UDP tuning tool."
    )
    parser.add_argument("--cli", action="store_true", help="Run diagnostics in terminal and exit.")
    parser.add_argument("--full", action="store_true", help="Include networkQuality saturation test in --cli mode.")
    parser.add_argument("--check", choices=[
        "wifi", "ifconfig", "services", "dns", "ping", "pmtud", "tcp_stats", "networkquality"
    ], help="Run a single check in --cli mode.")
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
    server, _ = create_http_server(engine, host="127.0.0.1", port=args.port)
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
            mode, host_proc = launch_ui(url, prefer_browser=args.browser)
            if mode == "native" and host_proc is not None:
                host_proc.wait()
            else:
                print(f"{APP_NAME} opened in browser at {url} (Ctrl+C to stop)", flush=True)
                while srv_thread.is_alive():
                    time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
