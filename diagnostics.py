"""
Diagnostic output parsers and bottleneck detectors for macOS TCP Optimizer.

Each parser turns raw CLI tool output into a structured `DiagnosticReport`
highlighting status, key metrics, misconfigurations, bottlenecks, and
actionable recommendations before presenting the raw CLI output.
"""

import ipaddress
import re


def _derive_status(issues, default="OK"):
    """Derive overall report status from the highest-severity issue present."""
    severities = {sev for sev, _ in issues}
    if "ERROR" in severities:
        return "ERROR"
    if "WARNING" in severities:
        return "WARNING"
    return default


def clean_cli_output(text):
    """
    Resolve terminal carriage-return ('\\r') line overwrites (such as
    networkQuality progress updates) while preserving normal newlines.
    """
    if not text:
        return ""
    cleaned_lines = []
    for line in text.replace("\r\n", "\n").split("\n"):
        if "\r" in line:
            parts = [p for p in line.split("\r") if p.strip()]
            if parts:
                cleaned_lines.append(parts[-1])
        else:
            cleaned_lines.append(line)
    return "\n".join(cleaned_lines)


class DiagnosticReport:
    """Structured report extracted from CLI tool diagnostic output."""

    def __init__(
        self,
        title,
        status="INFO",
        summary="",
        findings=None,
        issues=None,
        recommendations=None,
        raw="",
        actions=None,
        meta=None,
    ):
        self.title = title
        self.status = status  # "OK", "WARNING", "ERROR", "INFO"
        self.summary = summary
        self.findings = findings or []  # list of (key, value) pairs
        self.issues = issues or []  # list of (severity, description) tuples
        self.recommendations = recommendations or []  # list of strings
        self.raw = raw
        self.actions = actions or []  # list of {"id": str, "label": str, ...} dicts
        self.meta = meta or {}

    def to_dict(self, cmd=""):
        return {
            "title": self.title,
            "status": self.status,
            "summary": self.summary,
            "findings": [{"key": k, "value": v} for k, v in self.findings],
            "issues": [{"severity": sev, "description": desc} for sev, desc in self.issues],
            "recommendations": list(self.recommendations),
            "actions": list(self.actions),
            "meta": dict(self.meta),
            "cmd": cmd,
            "raw": self.raw,
        }

    def format_text(self, cmd="", include_raw=True):
        lines = []
        lines.append("-" * 72)
        lines.append(f"Diagnostic Report: {self.title}")
        lines.append("-" * 72)
        lines.append(f"Status: [{self.status}] {self.summary}")
        lines.append("")

        if self.findings:
            lines.append("Key Findings:")
            for k, v in self.findings:
                lines.append(f"  - {k:22s}: {v}")
            lines.append("")

        lines.append("Issues & Misconfigurations:")
        if self.issues:
            for severity, desc in self.issues:
                lines.append(f"  - [{severity}] {desc}")
        else:
            lines.append("  - None detected.")
        lines.append("")

        if self.recommendations:
            lines.append("Recommendations:")
            for rec in self.recommendations:
                lines.append(f"  -> {rec}")
            lines.append("")

        if include_raw:
            cmd_label = f" ({cmd})" if cmd else ""
            lines.append("-" * 72)
            lines.append(f"Raw CLI Output{cmd_label}")
            lines.append("-" * 72)
            lines.append(self.raw.strip() if self.raw.strip() else "(no output)")
        lines.append("-" * 72)
        lines.append("\n")
        return "\n".join(lines)


def _extract_current_network_block(out):
    """
    Extract only the indented block under `Current Network Information:` from
    `system_profiler SPAirPortDataType`, stopping before `Other Local Wi-Fi
    Networks:` or any sibling section so neighboring APs never leak into
    current connection metrics.
    """
    lines = out.splitlines()
    start_idx = None
    header_indent = 0
    for i, line in enumerate(lines):
        if "Current Network Information:" in line:
            start_idx = i + 1
            header_indent = len(line) - len(line.lstrip())
            break
    if start_idx is None:
        return None, ""

    block_lines = []
    ssid = None
    for line in lines[start_idx:]:
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if indent <= header_indent:
            break
        if ssid is None:
            stripped = line.strip()
            ssid = stripped[:-1] if stripped.endswith(":") else stripped
        block_lines.append(line)
    return ssid, "\n".join(block_lines)


def parse_wifi_output(ok, out, err, cmd="", sysctls=None):
    """Parse Wi-Fi CLI output (airport -I or system_profiler SPAirPortDataType)."""
    raw = out if ok else (err or out)
    if not ok:
        return DiagnosticReport(
            title="Wi-Fi Link Info",
            status="ERROR",
            summary="Failed to query Wi-Fi status.",
            issues=[("ERROR", f"Command failed: {err or out}")],
            recommendations=["Verify Wi-Fi hardware is enabled in macOS System Settings."],
            raw=raw,
        )

    findings = []
    issues = []
    recommendations = []

    is_airport = "agrCtlRSSI" in out or "lastTxRate" in out

    ssid = None
    channel_str = None
    channel_num = None
    band = None
    width = None
    phy_mode = None
    rssi = None
    noise = None
    tx_rate = None
    mcs = None
    security = None
    status = None

    if is_airport:
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("SSID:"):
                ssid = line.split(":", 1)[1].strip()
            elif line.startswith("agrCtlRSSI:"):
                try:
                    rssi = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif line.startswith("agrCtlNoise:"):
                try:
                    noise = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif line.startswith("lastTxRate:"):
                try:
                    tx_rate = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif line.startswith("MCS:"):
                try:
                    mcs = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif line.startswith("link auth:"):
                security = line.split(":", 1)[1].strip()
            elif line.startswith("channel:"):
                channel_str = line.split(":", 1)[1].strip()
                m_ch = re.match(r"(\d+)(?:,([+-]?\d+))?", channel_str)
                if m_ch:
                    channel_num = int(m_ch.group(1))
                    if m_ch.group(2) in ("20", "40", "80", "160", "320"):
                        width = f"{m_ch.group(2)}MHz"
            elif line.startswith("state:"):
                status = "Connected" if line.split(":", 1)[1].strip() == "running" else "Disconnected"
    else:
        m_status = re.search(r"Status:\s*([^\n\r]+)", out)
        if m_status:
            status = m_status.group(1).strip()

        parsed_ssid, curr_block = _extract_current_network_block(out)
        if parsed_ssid is not None:
            ssid = parsed_ssid
            status = "Connected"

        search_scope = curr_block if curr_block else ""
        if search_scope:
            m_phy = re.search(r"PHY Mode:\s*([^\n\r]+)", search_scope)
            if m_phy:
                phy_mode = m_phy.group(1).strip()

            m_chan = re.search(r"Channel:\s*([^\n\r]+)", search_scope)
            if m_chan:
                channel_str = m_chan.group(1).strip()
                m_num = re.search(r"(\d+)", channel_str)
                if m_num:
                    channel_num = int(m_num.group(1))
                if "2GHz" in channel_str or "2.4GHz" in channel_str:
                    band = "2.4 GHz"
                elif "5GHz" in channel_str:
                    band = "5 GHz"
                elif "6GHz" in channel_str:
                    band = "6 GHz"
                m_w = re.search(r"(\d+MHz)", channel_str)
                if m_w:
                    width = m_w.group(1)

            m_sec = re.search(r"Security:\s*([^\n\r]+)", search_scope)
            if m_sec:
                security = m_sec.group(1).strip()

            m_sig = re.search(r"Signal\s*/\s*Noise:\s*(-?\d+)\s*dBm\s*/\s*(-?\d+)\s*dBm", search_scope)
            if m_sig:
                rssi = int(m_sig.group(1))
                noise = int(m_sig.group(2))

            m_tx = re.search(r"Transmit Rate:\s*(\d+)", search_scope)
            if m_tx:
                tx_rate = int(m_tx.group(1))

            m_mcs = re.search(r"MCS Index:\s*(\d+)", search_scope)
            if m_mcs:
                mcs = int(m_mcs.group(1))

    # Deduce band from channel number if not explicitly found in string
    if band is None and channel_num is not None:
        if 1 <= channel_num <= 14:
            band = "2.4 GHz"
        elif 32 <= channel_num <= 177:
            band = "5 GHz"
        elif channel_num > 177:
            band = "6 GHz"

    # Evaluate Connection State
    if status != "Connected" and not ssid:
        return DiagnosticReport(
            title="Wi-Fi Link Info",
            status="WARNING" if "Off" in str(status) else "INFO",
            summary=f"Wi-Fi is {status or 'Not Connected'}.",
            findings=[("Wi-Fi Status", status or "Disconnected")],
            issues=[("WARNING", "Wi-Fi is not connected to any network.")],
            recommendations=[
                "If using a wired Ethernet connection, this is expected.",
                "If Wi-Fi is intended, connect to an available network in macOS Settings.",
            ],
            raw=raw,
        )

    if status == "Connected" and not any([channel_num, phy_mode, rssi is not None, tx_rate is not None]):
        return DiagnosticReport(
            title="Wi-Fi Link Info",
            status="INFO",
            summary="Wi-Fi appears connected, but detailed link metrics were not reported.",
            findings=[("Wi-Fi Status", status), ("Network Name (SSID)", ssid or "Unknown")],
            issues=[("INFO", "Unable to extract channel, PHY mode, or signal metrics from tool output.")],
            raw=raw,
        )

    # Findings
    if ssid == "<redacted>":
        findings.append(("Network Name (SSID)", "<redacted> (macOS hides SSID without Location Services access)"))
    else:
        findings.append(("Network Name (SSID)", ssid or "Unknown"))

    if band:
        chan_disp = f"{channel_num} ({band}{f', {width}' if width else ''})" if channel_num else band
        findings.append(("Channel & Band", chan_disp))
    elif channel_str:
        findings.append(("Channel", channel_str))

    if phy_mode:
        findings.append(("Wi-Fi Standard", phy_mode))

    if tx_rate is not None:
        eff_tp = int(tx_rate * 0.68)
        findings.append(("Transmit Rate", f"{tx_rate} Mbps (Est. TCP throughput: ~{eff_tp} Mbps)"))

    if rssi is not None and noise is not None:
        snr = rssi - noise
        sig_quality = (
            "Excellent" if rssi >= -60 else ("Good" if rssi >= -70 else ("Fair" if rssi >= -80 else "Poor"))
        )
        findings.append(("Signal Strength", f"{rssi} dBm ({sig_quality}) / Noise: {noise} dBm (SNR: {snr} dB)"))
    elif rssi is not None:
        findings.append(("Signal (RSSI)", f"{rssi} dBm"))

    if mcs is not None:
        findings.append(("MCS Index", str(mcs)))
    if security:
        findings.append(("Security", security))

    # Bottleneck & Misconfiguration Analysis
    report_status = "OK"

    # 1. 2.4 GHz bottleneck (do not confuse 6 GHz channels 1-14 with 2.4 GHz)
    if band == "2.4 GHz" or (band is None and channel_num and channel_num <= 14):
        report_status = "WARNING"
        issues.append((
            "WARNING",
            f"Connected to 2.4 GHz band (Channel {channel_num or 1}). 2.4 GHz suffers from high interference, "
            "narrow channel width (20 MHz), and typical real-world speeds capped at 50–100 Mbps. "
            "TCP stack tuning cannot overcome this physical wireless bottleneck."
        ))
        recommendations.append(
            "Connect to your router's 5 GHz or 6 GHz Wi-Fi SSID for gigabit-class throughput."
        )
    elif band in ("5 GHz", "6 GHz") and width == "20MHz":
        report_status = "WARNING"
        issues.append((
            "WARNING",
            f"Narrow 20 MHz channel width on {band} (Channel {channel_num}). High-speed Wi-Fi 5/6 typically "
            "uses 80 MHz or 160 MHz channels; 20 MHz significantly restricts maximum throughput."
        ))
        recommendations.append(
            "Check your router's 5 GHz / 6 GHz channel width setting (80 MHz recommended for throughput)."
        )

    # 2. Legacy PHY mode
    is_modern_wifi = any(m in (phy_mode or "").lower() for m in ["802.11ac", "802.11ax", "802.11be"])
    is_legacy_wifi = not is_modern_wifi and bool(re.search(r"802\.11[abgn]\b", (phy_mode or "").lower()))
    if is_legacy_wifi:
        if report_status != "ERROR":
            report_status = "WARNING"
        issues.append((
            "WARNING",
            f"Legacy Wi-Fi standard ({phy_mode}). Modern high-speed connections require Wi-Fi 5 (802.11ac) "
            "or Wi-Fi 6/6E (802.11ax) to achieve speeds above 150 Mbps."
        ))

    # 3. Weak signal or low SNR
    if rssi is not None and rssi < -75:
        report_status = "WARNING"
        issues.append((
            "WARNING",
            f"Weak Wi-Fi signal ({rssi} dBm). Weak reception causes packet retransmissions, frame drops, "
            "and triggers TCP congestion window collapses."
        ))
        recommendations.append(
            "Move closer to your Wi-Fi access point or eliminate physical obstructions."
        )
    elif rssi is not None and noise is not None and (rssi - noise) < 18:
        report_status = "WARNING"
        issues.append((
            "WARNING",
            f"Low Signal-to-Noise Ratio (SNR: {rssi - noise} dB). RF noise/interference is degrading connection reliability."
        ))

    # 4. Low link rate
    if tx_rate is not None and tx_rate < 150:
        if report_status != "ERROR":
            report_status = "WARNING"
        issues.append((
            "WARNING",
            f"Physical link transmit rate is only {tx_rate} Mbps. Your TCP throughput cannot exceed ~{int(tx_rate * 0.68)} Mbps."
        ))

    # 5. Insecure security
    if security and any(weak in security.lower() for weak in ["none", "open", "wep"]):
        report_status = "WARNING"
        issues.append((
            "WARNING",
            f"Insecure Wi-Fi security ({security}). Traffic is unencrypted over the air."
        ))
        recommendations.append("Configure WPA2 or WPA3 encryption on your router.")

    report_status = _derive_status(issues)
    if report_status == "OK":
        summary = "Wi-Fi link is healthy with modern standard and good signal."
    else:
        summary = "Wi-Fi bottleneck detected (check frequency band, channel width, link rate, or signal)."

    return DiagnosticReport(
        title="Wi-Fi Link Info",
        status=report_status,
        summary=summary,
        findings=findings,
        issues=issues,
        recommendations=recommendations,
        raw=raw,
        meta={
            "ssid": ssid,
            "band": band,
            "width": width,
            "channel": channel_num,
            "phy_mode": phy_mode,
            "rssi": rssi,
            "noise": noise,
            "tx_rate": tx_rate,
        },
    )


def _to_mbps(val, unit):
    """Normalize throughput value to Mbps."""
    if val is None or not unit:
        return None
    u = unit.lower()
    if "g" in u:
        return val * 1000.0
    elif "k" in u:
        return val / 1000.0
    return val


def parse_networkquality_output(ok, out, err, cmd="", sysctls=None):
    """Parse networkQuality CLI output."""
    cleaned_out = clean_cli_output(out)
    raw = cleaned_out if cleaned_out.strip() else clean_cli_output(err or out)

    has_partial_metrics = bool(
        cleaned_out and ("Downlink capacity:" in cleaned_out or "Uplink capacity:" in cleaned_out or "capacity " in cleaned_out)
    )

    if not ok and not has_partial_metrics:
        if "command not found" in (err or out).lower():
            return DiagnosticReport(
                title="Network Quality Test",
                status="INFO",
                summary="networkQuality command not available on this macOS version.",
                issues=[("INFO", "networkQuality requires macOS 12 (Monterey) or later.")],
                recommendations=["Upgrade macOS to Monterey or later to use the built-in responsiveness test."],
                raw=raw,
            )
        return DiagnosticReport(
            title="Network Quality Test",
            status="ERROR",
            summary="Network quality test failed or timed out.",
            issues=[("ERROR", f"Test error: {err or out}")],
            recommendations=["Verify active internet connectivity and test server accessibility."],
            raw=raw,
        )

    findings = []
    issues = []
    recommendations = []

    # Uplink / Downlink capacity (supports both summary lines and progress lines on timeout)
    ul_match = re.search(r"Uplink capacity:\s*([\d\.]+)\s*(\w+ps)", cleaned_out)
    if not ul_match:
        ul_match = re.search(r"Uplink:\s*capacity\s*([\d\.]+)\s*(\w+ps)", cleaned_out)
    dl_match = re.search(r"Downlink capacity:\s*([\d\.]+)\s*(\w+ps)", cleaned_out)
    if not dl_match:
        dl_match = re.search(r"Downlink:\s*capacity\s*([\d\.]+)\s*(\w+ps)", cleaned_out)

    ul_val = float(ul_match.group(1)) if ul_match else None
    ul_unit = ul_match.group(2) if ul_match else "Mbps"
    dl_val = float(dl_match.group(1)) if dl_match else None
    dl_unit = dl_match.group(2) if dl_match else "Mbps"

    ul_mbps = _to_mbps(ul_val, ul_unit)
    dl_mbps = _to_mbps(dl_val, dl_unit)

    # Responsiveness
    resp_rating = None
    resp_ms = None
    resp_rpm = None
    m_resp1 = re.search(r"Responsiveness:\s*(\w+)\s*\(([\d\.]+)\s*milliseconds\s*\|\s*(\d+)\s*RPM\)", cleaned_out)
    if m_resp1:
        resp_rating = m_resp1.group(1)
        resp_ms = float(m_resp1.group(2))
        resp_rpm = int(m_resp1.group(3))
    else:
        m_resp2 = re.search(r"Responsiveness:\s*(\w+)\s*\n\s*(\d+)\s*RPM\s*\(([\d\.]+)\s*milliseconds\)", cleaned_out)
        if m_resp2:
            resp_rating = m_resp2.group(1)
            resp_rpm = int(m_resp2.group(2))
            resp_ms = float(m_resp2.group(3))
        else:
            m_resp3 = re.search(r"Responsiveness:\s*(\w+)", cleaned_out)
            if m_resp3:
                resp_rating = m_resp3.group(1)
            else:
                m_prog_rpm = re.search(r"responsiveness\s+(\d+)\s+RPM", cleaned_out)
                if m_prog_rpm:
                    resp_rpm = int(m_prog_rpm.group(1))

    # Idle Latency
    idle_ms = None
    idle_rpm = None
    m_idle1 = re.search(r"Idle Latency:\s*([\d\.]+)\s*milliseconds(?:\s*\|\s*(\d+)\s*RPM)?", cleaned_out)
    if m_idle1:
        idle_ms = float(m_idle1.group(1))
        if m_idle1.group(2):
            idle_rpm = int(m_idle1.group(2))
    else:
        m_idle2 = re.search(r"Idle Latency:\s*\n\s*(?:(\d+)\s*RPM\s*\()?([\d\.]+)\s*milliseconds", cleaned_out)
        if m_idle2:
            idle_ms = float(m_idle2.group(2))
            if m_idle2.group(1):
                idle_rpm = int(m_idle2.group(1))

    # Endpoint & Interface
    ep_match = re.search(r"Test Endpoint:\s*([^\n\r]+)", cleaned_out)
    test_ep = ep_match.group(1).strip() if ep_match else None
    iface_match = re.search(r"Interface:\s*([^\n\r]+)", cleaned_out)
    test_iface = iface_match.group(1).strip() if iface_match else None

    # ECN / L4S
    ecn_match = re.search(r"ECN\s*(Disabled|Enabled)", cleaned_out, re.IGNORECASE)
    ecn_status = ecn_match.group(1) if ecn_match else None

    # Compile findings
    if dl_val is not None:
        findings.append(("Downlink Speed", f"{dl_val:.2f} {dl_unit}"))
    if ul_val is not None:
        findings.append(("Uplink Speed", f"{ul_val:.2f} {ul_unit}"))

    if resp_rating:
        detail = []
        if resp_rpm is not None:
            detail.append(f"{resp_rpm} RPM")
        if resp_ms is not None:
            detail.append(f"{resp_ms:.1f} ms loaded latency")
        resp_str = f"{resp_rating} ({', '.join(detail)})" if detail else resp_rating
        findings.append(("Responsiveness", resp_str))
    elif resp_rpm is not None:
        findings.append(("Responsiveness", f"{resp_rpm} RPM (partial)"))

    if idle_ms is not None:
        findings.append(("Idle Latency", f"{idle_ms:.1f} ms{f' ({idle_rpm} RPM)' if idle_rpm else ''}"))

    sqm_rec = None
    if dl_mbps is not None and ul_mbps is not None:
        sqm_rec = calculate_sqm_recommendation(dl_mbps, ul_mbps, idle_ms=idle_ms, loaded_ms=resp_ms)

    if idle_ms is not None and resp_ms is not None:
        bloat_ms = resp_ms - idle_ms
        findings.append(("Bufferbloat Delta", f"+{bloat_ms:.1f} ms additional delay under saturation"))
        if sqm_rec and (resp_rating in ("Low", "Medium") or bloat_ms >= 30.0):
            findings.append((
                "Router SQM Target",
                f"Download {sqm_rec['download_shaper_mbps']} Mbps / Upload {sqm_rec['upload_shaper_mbps']} Mbps (CAKE)"
            ))
    elif sqm_rec and resp_rating in ("Low", "Medium"):
        findings.append((
            "Router SQM Target",
            f"Download {sqm_rec['download_shaper_mbps']} Mbps / Upload {sqm_rec['upload_shaper_mbps']} Mbps (CAKE)"
        ))

    if test_ep:
        findings.append(("Test Endpoint", test_ep))
    if test_iface:
        findings.append(("Tested Interface", test_iface))
    if ecn_status:
        findings.append(("ECN Status", ecn_status))

    # Evaluate issues
    report_status = "OK"

    actions = []

    if not ok and has_partial_metrics:
        report_status = "WARNING"
        issues.append((
            "WARNING",
            f"Test timed out before completion ({err or 'timeout'}); showing partial metrics captured so far."
        ))

    # Bufferbloat evaluation
    if resp_rating == "Low" or (resp_rpm is not None and resp_rpm < 100) or (resp_ms is not None and resp_ms > 250):
        report_status = "WARNING"
        bloat_str = f" (+{resp_ms - idle_ms:.0f} ms bloat)" if (idle_ms is not None and resp_ms is not None) else ""
        issues.append((
            "WARNING",
            f"Severe Bufferbloat Detected: Responsiveness rated Low ({resp_rpm or 'N/A'} RPM, {resp_ms or 'N/A'} ms loaded latency){bloat_str}. "
            "Network queues in your router/modem are filling with packets, causing ping spikes, video call lag, and stuttering during downloads."
        ))
        recommendations.append(
            "Enable Smart Queue Management (SQM, e.g. CAKE or FQ-CoDel) on your home router."
        )
        if sysctls and sysctls.get("net.inet.tcp.delayed_ack") not in (None, "0"):
            recommendations.append(
                f"Current net.inet.tcp.delayed_ack is {sysctls['net.inet.tcp.delayed_ack']}. "
                "Apply the 'Low-Latency / Gaming' preset (delayed_ack=0) to prioritize responsiveness."
            )
            actions.append({
                "id": "apply_preset",
                "preset": "Low-Latency / Gaming",
                "label": "Apply Low-Latency preset",
            })
        else:
            recommendations.append(
                "The 'Low-Latency / Gaming' preset sets delayed_ack=0 to prioritize responsiveness."
            )
    elif resp_rating == "Medium":
        issues.append((
            "INFO",
            f"Moderate Bufferbloat: Responsiveness rated Medium ({resp_rpm or 'N/A'} RPM). Noticeable delay may occur during large file transfers."
        ))

    # Low capacity
    if dl_mbps is not None and dl_mbps < 25.0:
        if report_status != "ERROR":
            report_status = "WARNING"
        issues.append((
            "WARNING",
            f"Low Downlink Capacity ({dl_val:.1f} {dl_unit}). If you pay for high-speed broadband, the bottleneck is "
            "likely Wi-Fi band/interference, cable limitations, or ISP congestion rather than TCP window settings."
        ))
        recommendations.append("Check Wi-Fi band (switch to 5 GHz) or test via a direct wired Ethernet cable.")

    # High idle ping
    if idle_ms is not None and idle_ms > 80.0:
        issues.append((
            "WARNING",
            f"High Base Latency ({idle_ms:.1f} ms). Idle ping to test server is elevated, suggesting upstream routing delays or geographic distance."
        ))

    # Cross-tab sysctl correlation
    if sysctls and sysctls.get("net.inet.tcp.win_scale_factor") == "0":
        if report_status != "ERROR":
            report_status = "WARNING"
        issues.append((
            "WARNING",
            "TCP Window Scaling is disabled (net.inet.tcp.win_scale_factor = 0), capping TCP receive windows at 64 KB "
            "and bottlenecking high-bandwidth links."
        ))
        recommendations.append("Apply 'Balanced Gigabit' or reset to macOS Default.")
        actions.append({
            "id": "apply_preset",
            "preset": "Balanced Gigabit",
            "label": "Enable window scaling (Balanced Gigabit)",
        })

    report_status = _derive_status(issues)
    if report_status == "OK":
        summary = "Network capacity and latency responsiveness are optimal."
    else:
        summary = "Network issues detected (bufferbloat, high latency, timeout, or limited throughput)."

    return DiagnosticReport(
        title="Network Quality Test",
        status=report_status,
        summary=summary,
        findings=findings,
        issues=issues,
        recommendations=recommendations,
        raw=raw,
        actions=actions,
        meta={
            "downlink_mbps": dl_mbps,
            "uplink_mbps": ul_mbps,
            "resp_rating": resp_rating,
            "resp_rpm": resp_rpm,
            "resp_ms": resp_ms,
            "idle_ms": idle_ms,
            "interface": test_iface,
            "endpoint": test_ep,
            "sqm": sqm_rec,
        },
    )


def parse_ifconfig_output(ok, out, err, cmd="", sysctls=None):
    """Parse ifconfig CLI output and correlate MTU with sysctl net.inet.tcp.mssdflt."""
    raw = out if ok else (err or out)
    if not ok:
        return DiagnosticReport(
            title="Interfaces + MTU",
            status="ERROR",
            summary="Failed to run ifconfig.",
            issues=[("ERROR", f"Command error: {err or out}")],
            recommendations=["Verify network permissions."],
            raw=raw,
        )

    blocks = {}
    current_if = None
    for line in out.splitlines():
        m = re.match(r"^([a-zA-Z0-9]+):\s*flags=\d+<([^>]+)>\s*mtu\s*(\d+)", line)
        if m:
            current_if = m.group(1)
            blocks[current_if] = {
                "name": current_if,
                "flags": m.group(2).split(","),
                "mtu": int(m.group(3)),
                "ipv4": [],
                "ipv6": [],
                "status": None,
                "media": None,
                "mac": None,
            }
        elif current_if:
            s_line = line.strip()
            if s_line.startswith("status:"):
                blocks[current_if]["status"] = s_line.split("status:", 1)[1].strip()
            elif s_line.startswith("media:"):
                blocks[current_if]["media"] = s_line.split("media:", 1)[1].strip()
            elif s_line.startswith("ether "):
                blocks[current_if]["mac"] = s_line.split("ether ", 1)[1].strip()
            elif s_line.startswith("inet "):
                parts = s_line.split()
                if len(parts) >= 2:
                    ip = parts[1]
                    netmask = parts[3] if "netmask" in parts and len(parts) > parts.index("netmask") + 1 else None
                    blocks[current_if]["ipv4"].append((ip, netmask))
            elif s_line.startswith("inet6 "):
                parts = s_line.split()
                if len(parts) >= 2:
                    blocks[current_if]["ipv6"].append(parts[1])

    findings = []
    issues = []
    recommendations = []
    report_status = "OK"

    active_physical = []
    active_tunnels = []
    active_internal = []

    internal_prefixes = ("awdl", "llw", "ap", "p2p", "bridge")

    for name, data in blocks.items():
        if name == "lo0":
            continue
        has_routable_ip6 = any(not ip6.startswith("fe80:") for ip6 in data["ipv6"])
        is_active = (data["status"] == "active") or bool(data["ipv4"]) or has_routable_ip6
        if is_active:
            if name.startswith("utun"):
                active_tunnels.append(data)
            elif name.startswith(internal_prefixes) and not data["ipv4"] and not has_routable_ip6:
                active_internal.append(data)
            else:
                active_physical.append(data)

    if not active_physical and not active_tunnels:
        return DiagnosticReport(
            title="Interfaces + MTU",
            status="ERROR",
            summary="No active network interfaces detected.",
            issues=[("ERROR", "All network interfaces are inactive or missing IP addresses.")],
            recommendations=["Check network cable or reconnect to Wi-Fi in macOS System Settings."],
            raw=raw,
        )

    mssdflt_val = None
    if sysctls and sysctls.get("net.inet.tcp.mssdflt"):
        try:
            mssdflt_val = int(sysctls["net.inet.tcp.mssdflt"])
        except ValueError:
            pass

    actions = []
    for iface in active_physical:
        name = iface["name"]
        mtu = iface["mtu"]
        ipv4_strs = [f"{ip}" for ip, _ in iface["ipv4"]]
        routable_ipv6 = [ip6 for ip6 in iface["ipv6"] if not ip6.startswith("fe80:")]
        media_val = iface["media"] or "N/A"

        desc = f"MTU {mtu}"
        if ipv4_strs:
            desc += f", IPv4: {', '.join(ipv4_strs)}"
        if routable_ipv6:
            desc += f", IPv6: {', '.join(routable_ipv6[:2])}"
        if iface["media"]:
            desc += f", Media: {iface['media']}"
        findings.append((f"Interface {name}", desc))

        # Check for APIPA / DHCP failure (169.254.x.x)
        for ip, _ in iface["ipv4"]:
            if ip.startswith("169.254."):
                report_status = "ERROR"
                issues.append((
                    "ERROR",
                    f"Self-assigned IP address ({ip}) on {name}. Device failed to receive a valid DHCP lease from your router."
                ))
                recommendations.append(
                    "Renew DHCP lease, verify Wi-Fi credentials, or restart your router."
                )
                actions.append({
                    "id": "renew_dhcp",
                    "device": name,
                    "label": f"Renew DHCP lease ({name})",
                })

        # Check for 100baseTX Ethernet Bottleneck
        if "100basetx" in media_val.lower():
            report_status = "WARNING"
            issues.append((
                "WARNING",
                f"Wired Ethernet link on {name} negotiated at 100 Mbps (100baseTX) instead of Gigabit (1000baseT). "
                "This physically caps download and upload speeds to ~94 Mbps, typically due to a damaged 8-pin Ethernet cable, "
                "poor wall jack termination, or a 10/100 switch."
            ))
            recommendations.append(
                "Replace Ethernet cable with a Cat5e or Cat6 cable, test another router port, or check USB-C Ethernet adapter."
            )

        # Check for Half-Duplex
        if "half-duplex" in media_val.lower():
            report_status = "ERROR"
            issues.append((
                "ERROR",
                f"Interface {name} is running in half-duplex. Ethernet collisions cause severe packet loss and throughput collapse."
            ))
            recommendations.append("Force full-duplex negotiation in Network Settings > Hardware or replace cable.")

        # Check MTU anomalies
        if mtu < 1500:
            if report_status != "ERROR":
                report_status = "WARNING"
            mss_note = ""
            target_mss = max(512, mtu - 40)
            if mssdflt_val is not None and mssdflt_val > target_mss:
                mss_note = f" Currently net.inet.tcp.mssdflt={mssdflt_val} exceeds MTU-40 ({target_mss})."
                actions.append({
                    "id": "set_sysctl",
                    "values": {"net.inet.tcp.mssdflt": target_mss},
                    "label": f"Set TCP default MSS to {target_mss} B",
                })
            issues.append((
                "WARNING",
                f"Sub-standard MTU ({mtu} bytes) on {name} (standard Ethernet is 1500). Packets larger than {mtu} bytes will be "
                f"fragmented. If Path MTU Discovery (PMTUD) is blocked by intermediate firewalls, connections may hang or stall.{mss_note}"
            ))
            recommendations.append(
                f"Adjust net.inet.tcp.mssdflt to {target_mss} bytes (MTU - 40) if connections stall."
            )
        elif mtu > 1500:
            findings.append((f"Jumbo MTU on {name}", f"{mtu} bytes (Ensure all LAN switches support Jumbo Frames)"))

    if active_tunnels:
        tun_names = [t["name"] for t in active_tunnels]
        tun_mtus = [f"{t['name']}: {t['mtu']}" for t in active_tunnels[:4]]
        findings.append(("Active VPN Tunnels", f"{len(active_tunnels)} tunnel(s) active ({', '.join(tun_names[:4])})"))
        findings.append(("Tunnel MTUs", ", ".join(tun_mtus)))
        issues.append((
            "INFO",
            f"{len(active_tunnels)} active tunnel interface(s) (VPN or iCloud Private Relay). "
            "VPN tunnel encapsulation and encryption overhead can reduce peak throughput."
        ))

    if active_internal:
        findings.append(("Apple P2P/Internal", ", ".join(f"{i['name']} (MTU {i['mtu']})" for i in active_internal)))

    report_status = _derive_status(issues)
    if report_status == "OK":
        summary = f"All {len(active_physical)} active primary interface(s) configured normally."
    else:
        summary = "Interface misconfiguration or physical speed limitation detected."

    return DiagnosticReport(
        title="Interfaces + MTU",
        status=report_status,
        summary=summary,
        findings=findings,
        issues=issues,
        recommendations=recommendations,
        raw=raw,
        actions=actions,
    )


def _extract_dig_metrics(out):
    """Extract (status, query_time_ms, server, resolved_ips) from dig output."""
    dns_status = None
    query_time_ms = None
    dns_server = None
    resolved_ips = []

    m_status = re.search(r"status:\s*([A-Z]+)", out)
    if m_status:
        dns_status = m_status.group(1)

    m_time = re.search(r";;\s*Query time:\s*(\d+)\s*msec", out)
    if m_time:
        query_time_ms = int(m_time.group(1))

    m_srv = re.search(r";;\s*SERVER:\s*([^\n\r]+)", out)
    if m_srv:
        dns_server = m_srv.group(1).strip()

    in_answer = False
    for line in out.splitlines():
        if line.startswith(";; ANSWER SECTION:"):
            in_answer = True
            continue
        elif in_answer and line.startswith(";;"):
            in_answer = False
        elif in_answer and line.strip():
            parts = line.split()
            if len(parts) >= 5 and parts[3] in ("A", "AAAA"):
                resolved_ips.append(parts[4])

    return dns_status, query_time_ms, dns_server, resolved_ips


def _parse_scutil_dns(scutil_out):
    """Extract primary nameserver(s) and search domains from `scutil --dns`."""
    nameservers = []
    search_domains = []
    for line in scutil_out.splitlines():
        s = line.strip()
        m_ns = re.match(r"nameserver\[\d+\]\s*:\s*(.+)", s)
        if m_ns:
            ns = m_ns.group(1).strip()
            if ns not in nameservers:
                nameservers.append(ns)
        m_sd = re.match(r"search domain\[\d+\]\s*:\s*(.+)", s)
        if m_sd:
            sd = m_sd.group(1).strip()
            if sd not in search_domains:
                search_domains.append(sd)
    return nameservers, search_domains


def parse_dns_output(
    ok,
    out,
    err,
    cmd="",
    elapsed_ms=None,
    comparison_ok=None,
    comparison_out=None,
    scutil_out=None,
):
    """
    Parse DNS CLI output (dig or nslookup), optional elapsed_ms fallback timing,
    optional direct public resolver comparison (e.g. @1.1.1.1), and optional
    `scutil --dns` configuration output.
    """
    raw_sections = [out if ok else (err or out)]
    if comparison_out:
        raw_sections.append("\n--- Direct Public Resolver Comparison (1.1.1.1) ---\n" + comparison_out.strip())
    if scutil_out:
        raw_sections.append("\n--- System DNS Configuration (scutil --dns) ---\n" + scutil_out.strip())
    raw = "\n".join(s for s in raw_sections if s)

    findings = []
    issues = []
    recommendations = []
    actions = []

    if not ok:
        issues.append(("ERROR", f"System DNS lookup failed: {err or out or 'no response'}"))
        recommendations.extend([
            "Check DNS resolver settings in macOS System Settings > Network.",
            "Configure reliable public DNS servers like Cloudflare (1.1.1.1) or Google (8.8.8.8).",
        ])
        actions.append({
            "id": "set_dns",
            "provider": "cloudflare",
            "servers": ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
            "label": "Switch DNS to Cloudflare (1.1.1.1)",
        })
        if comparison_ok and comparison_out:
            comp_status, comp_time, _, _ = _extract_dig_metrics(comparison_out)
            if comp_status == "NOERROR":
                findings.append(("Cloudflare 1.1.1.1", f"{comp_time} ms (succeeded directly)"))
                issues.append((
                    "ERROR",
                    "Internet connectivity works (direct query to 1.1.1.1 succeeded), "
                    "so your configured DNS server is unreachable or broken."
                ))
        if scutil_out:
            nameservers, search_domains = _parse_scutil_dns(scutil_out)
            if nameservers:
                findings.append(("Configured Resolvers", ", ".join(nameservers[:4])))
            if search_domains:
                findings.append(("Search Domains", ", ".join(search_domains[:4])))
        return DiagnosticReport(
            title="DNS Lookup",
            status="ERROR",
            summary="System DNS resolution failed.",
            findings=findings,
            issues=issues,
            recommendations=recommendations,
            raw=raw,
            actions=actions,
        )

    is_dig = ";; ->>HEADER<<-" in out or ";; Query time:" in out

    query_time_ms = None
    dns_server = None
    dns_status = None
    resolved_ips = []

    if is_dig:
        dns_status, query_time_ms, dns_server, resolved_ips = _extract_dig_metrics(out)
    else:
        m_srv = re.search(r"Server:\s*([^\n\r]+)", out)
        m_addr = re.search(r"Address:\s*([^\n\r]+)", out)
        if m_srv:
            dns_server = m_srv.group(1).strip()
            if m_addr:
                dns_server += f" ({m_addr.group(1).strip()})"
        # Only collect Address lines from the answer section (after `Name:`)
        after_name = out.split("Name:", 1)[1] if "Name:" in out else ""
        for m in re.finditer(r"Address:\s*([0-9a-fA-F:\.]+)", after_name):
            resolved_ips.append(m.group(1).strip())
        if "** server can't find" in out or "connection timed out" in out.lower():
            dns_status = "SERVFAIL"
        else:
            dns_status = "NOERROR"
        if elapsed_ms is not None:
            query_time_ms = int(round(elapsed_ms))

    if query_time_ms is None and elapsed_ms is not None:
        query_time_ms = int(round(elapsed_ms))

    if dns_status and dns_status != "NOERROR":
        issues.append((
            "ERROR",
            f"DNS query returned error status: {dns_status}. Hostnames cannot be resolved."
        ))
        recommendations.append("Switch DNS resolver to 1.1.1.1 or 8.8.8.8 in macOS Network Settings.")

    if query_time_ms is not None:
        if query_time_ms < 25:
            speed_rating = "Excellent (Fast)"
        elif query_time_ms < 60:
            speed_rating = "Good (Normal)"
        elif query_time_ms < 150:
            speed_rating = "Moderate / Sluggish"
        else:
            speed_rating = "High Latency (Slow)"
        findings.append(("Query Latency", f"{query_time_ms} ms ({speed_rating})"))

        if query_time_ms > 150:
            issues.append((
                "WARNING",
                f"Slow DNS Resolution ({query_time_ms} ms). High DNS lookup latency adds delay to every new connection "
                "before TCP handshake begins, making web browsing and network apps feel sluggish."
            ))
            recommendations.append(
                "Configure faster DNS resolvers such as Cloudflare (1.1.1.1, 1.0.0.1) or Google (8.8.8.8, 8.8.4.4)."
            )
        elif query_time_ms > 60:
            issues.append((
                "INFO",
                f"Slightly elevated DNS latency ({query_time_ms} ms). Public anycast DNS may offer faster lookups."
            ))

    if dns_server:
        findings.append(("DNS Resolver", dns_server))
        is_private = False
        server_ip_str = None
        m_ip = re.search(r"(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+:[0-9a-fA-F:]*)", dns_server.split("#", 1)[0])
        if m_ip:
            server_ip_str = m_ip.group(1)
            try:
                ip_obj = ipaddress.ip_address(server_ip_str)
                is_private = ip_obj.is_private
            except ValueError:
                pass
        if is_private and query_time_ms and query_time_ms > 40:
            issues.append((
                "INFO",
                f"DNS queries are relayed through local router ({server_ip_str}). Some consumer routers have weak DNS proxy performance."
            ))

    if dns_status:
        findings.append(("Response Status", dns_status))
    if resolved_ips:
        findings.append(("Resolved Addresses", ", ".join(resolved_ips[:4])))

    # Direct 1.1.1.1 comparison
    if comparison_ok and comparison_out:
        comp_status, comp_time, _, _ = _extract_dig_metrics(comparison_out)
        if comp_status == "NOERROR" and comp_time is not None:
            findings.append(("Cloudflare 1.1.1.1", f"{comp_time} ms (direct comparison)"))
            if query_time_ms is not None and query_time_ms > 80 and comp_time < 40:
                issues.append((
                    "WARNING",
                    f"Configured DNS resolver ({query_time_ms} ms) is significantly slower than direct 1.1.1.1 ({comp_time} ms). "
                    "Your ISP or router DNS forwarder is adding unnecessary latency."
                ))
                recommendations.append("Switch your Mac or router DNS to 1.1.1.1 / 8.8.8.8.")

    # System scutil --dns info
    if scutil_out:
        nameservers, search_domains = _parse_scutil_dns(scutil_out)
        if nameservers:
            findings.append(("Configured Resolvers", ", ".join(nameservers[:4])))
        if search_domains:
            findings.append(("Search Domains", ", ".join(search_domains[:4])))

    report_status = _derive_status(issues)
    if report_status in ("WARNING", "ERROR") and not actions:
        actions.append({
            "id": "set_dns",
            "provider": "cloudflare",
            "servers": ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
            "label": "Switch DNS to Cloudflare (1.1.1.1)",
        })
        actions.append({"id": "flush_dns", "label": "Flush DNS cache"})

    if report_status == "OK":
        summary = f"DNS resolution is fast and functional ({query_time_ms if query_time_ms is not None else '<25'} ms)."
    elif report_status == "WARNING":
        summary = f"DNS latency is elevated ({query_time_ms} ms)."
    else:
        summary = f"DNS resolution failed ({dns_status or 'Error'})."

    return DiagnosticReport(
        title="DNS Lookup",
        status=report_status,
        summary=summary,
        findings=findings,
        issues=issues,
        recommendations=recommendations,
        raw=raw,
        actions=actions,
        meta={
            "query_time_ms": query_time_ms,
            "dns_server": dns_server,
            "dns_status": dns_status,
            "resolved_ips": resolved_ips[:4],
        },
    )


def extract_default_gateway(route_out):
    """Extract (gateway_ip, interface) from `route -n get default` output."""
    gw = None
    iface = None
    for line in (route_out or "").splitlines():
        s = line.strip()
        if s.startswith("gateway:"):
            gw = s.split(":", 1)[1].strip()
        elif s.startswith("interface:"):
            iface = s.split(":", 1)[1].strip()
    return gw, iface


def _parse_single_ping(out):
    """Parse macOS `ping` output into stats dict."""
    tx = rx = loss = None
    rtt_min = rtt_avg = rtt_max = rtt_stddev = None

    m_pkt = re.search(
        r"(\d+)\s+packets transmitted,\s+(\d+)\s+packets received,\s+([\d\.]+)%\s+packet loss",
        out,
    )
    if m_pkt:
        tx = int(m_pkt.group(1))
        rx = int(m_pkt.group(2))
        loss = float(m_pkt.group(3))

    m_rtt = re.search(
        r"round-trip min/avg/max/std-?dev\s*=\s*([\d\.]+)/([\d\.]+)/([\d\.]+)/([\d\.]+)\s*ms",
        out,
    )
    if m_rtt:
        rtt_min = float(m_rtt.group(1))
        rtt_avg = float(m_rtt.group(2))
        rtt_max = float(m_rtt.group(3))
        rtt_stddev = float(m_rtt.group(4))

    return {
        "tx": tx,
        "rx": rx,
        "loss": loss,
        "min": rtt_min,
        "avg": rtt_avg,
        "max": rtt_max,
        "stddev": rtt_stddev,
    }


def parse_ping_output(
    gw_ip,
    gw_iface,
    gw_ok,
    gw_out,
    gw_err,
    inet_ok,
    inet_out,
    inet_err,
    inet_target="1.1.1.1",
):
    """
    Parse gateway and internet ICMP ping results to separate local LAN/Wi-Fi
    packet loss & jitter from upstream ISP latency or packet loss.
    """
    sections = []
    if gw_ip:
        sections.append(f"--- Default Gateway ({gw_ip} via {gw_iface or '?'}) ---\n{(gw_out if gw_ok else (gw_err or gw_out)).strip()}")
    else:
        sections.append("--- Default Gateway ---\n(no default gateway found)")
    sections.append(f"--- Internet Target ({inet_target}) ---\n{(inet_out if inet_ok else (inet_err or inet_out)).strip()}")
    raw = "\n\n".join(sections)

    findings = []
    issues = []
    recommendations = []
    report_status = "OK"

    gw_stats = None
    if gw_ip:
        findings.append(("Default Gateway", f"{gw_ip}{f' ({gw_iface})' if gw_iface else ''}"))
        gw_stats = _parse_single_ping(gw_out)
        if gw_stats["loss"] is not None:
            rtt_part = (
                f", avg {gw_stats['avg']:.1f} ms (jitter/stddev {gw_stats['stddev']:.1f} ms, max {gw_stats['max']:.1f} ms)"
                if gw_stats["avg"] is not None
                else ""
            )
            findings.append(("Gateway Ping", f"{gw_stats['loss']:.1f}% loss{rtt_part}"))

            if gw_stats["loss"] > 0:
                issues.append((
                    "ERROR" if gw_stats["loss"] >= 25.0 else "WARNING",
                    f"Local Packet Loss to Gateway ({gw_stats['loss']:.1f}% loss to {gw_ip}). "
                    "Packets are dropping inside your local Wi-Fi or Ethernet link before even reaching the internet. "
                    "Even small local packet loss causes TCP congestion control to slash throughput."
                ))
                recommendations.append(
                    "Check Wi-Fi signal/band (switch from 2.4 GHz to 5 GHz), or inspect Ethernet cables and switch ports."
                )
            elif gw_stats["stddev"] is not None and gw_stats["stddev"] > 10.0:
                issues.append((
                    "WARNING",
                    f"High Local Network Jitter (stddev {gw_stats['stddev']:.1f} ms, max {gw_stats['max']:.1f} ms to {gw_ip}). "
                    "Indicates wireless interference or AP contention."
                ))
                recommendations.append("Use 5 GHz Wi-Fi on a clean channel or test over wired Ethernet.")
        elif not gw_ok:
            issues.append(("WARNING", f"Gateway {gw_ip} did not respond to ping ({gw_err or 'timeout'})."))
    else:
        issues.append(("ERROR", "No default gateway found in routing table."))
        recommendations.append("Verify Wi-Fi or Ethernet connection and DHCP lease in Network Settings.")

    inet_stats = _parse_single_ping(inet_out)
    if inet_stats["loss"] is not None:
        rtt_part = (
            f", avg {inet_stats['avg']:.1f} ms (jitter {inet_stats['stddev']:.1f} ms, max {inet_stats['max']:.1f} ms)"
            if inet_stats["avg"] is not None
            else ""
        )
        findings.append((f"Internet Ping ({inet_target})", f"{inet_stats['loss']:.1f}% loss{rtt_part}"))

        if inet_stats["loss"] > 0:
            gw_clean = gw_stats is not None and gw_stats.get("loss") == 0.0
            if gw_clean:
                issues.append((
                    "WARNING",
                    f"Upstream Packet Loss ({inet_stats['loss']:.1f}% loss to {inet_target} while local gateway had 0% loss). "
                    "The packet loss is occurring on your ISP/modem line or upstream routing, not on your Mac or LAN."
                ))
                recommendations.append("Check modem signal levels / coax or fiber connections, or contact your ISP.")
            else:
                issues.append((
                    "ERROR" if inet_stats["loss"] >= 25.0 else "WARNING",
                    f"Internet packet loss detected ({inet_stats['loss']:.1f}% to {inet_target})."
                ))
        elif inet_stats["avg"] is not None and inet_stats["avg"] > 80.0:
            issues.append((
                "WARNING",
                f"High Internet Ping ({inet_stats['avg']:.1f} ms avg to {inet_target})."
            ))
    elif not inet_ok:
        issues.append(("ERROR", f"Unable to ping internet target {inet_target}: {inet_err or 'no response'}"))
        recommendations.append("Verify internet connectivity and firewall ICMP rules.")

    report_status = _derive_status(issues)
    if report_status == "OK":
        summary = "Zero packet loss and low latency to both local gateway and internet."
    elif report_status == "WARNING":
        summary = "Packet loss or latency jitter detected on the network path."
    else:
        summary = "Network reachability error or severe packet loss detected."

    return DiagnosticReport(
        title="Gateway + Internet Ping",
        status=report_status,
        summary=summary,
        findings=findings,
        issues=issues,
        recommendations=recommendations,
        raw=raw,
        meta={
            "gw_ip": gw_ip,
            "gw_iface": gw_iface,
            "gw_stats": gw_stats,
            "inet_target": inet_target,
            "inet_stats": inet_stats,
        },
    )


def parse_tcp_stats_output(
    in_ok,
    in_out,
    in_err,
    s_ok,
    s_out,
    s_err,
    anv_ok,
    anv_out,
    anv_err,
    sysctls=None,
):
    """
    Parse interface error counters (`netstat -in`), TCP stack stats (`netstat -s -p tcp`),
    and active socket queues/windows (`netstat -anv -p tcp`).
    """
    raw_parts = [
        f"--- Interface Packet & Error Counters (netstat -in) ---\n{(in_out if in_ok else (in_err or in_out)).strip()}",
        f"--- TCP Stack Summary (netstat -s -p tcp) ---\n{(s_out if s_ok else (s_err or s_out)).strip()}",
    ]
    if anv_ok and anv_out:
        anv_lines = anv_out.splitlines()
        preview = "\n".join(anv_lines[:40])
        if len(anv_lines) > 40:
            preview += f"\n... ({len(anv_lines) - 40} more socket lines truncated)"
        raw_parts.append(f"--- Active TCP Sockets (netstat -anv -p tcp) ---\n{preview}")
    raw = "\n\n".join(raw_parts)

    findings = []
    issues = []
    recommendations = []
    report_status = "OK"

    # 1. Parse netstat -in link counters
    total_ipkts = 0
    total_opkts = 0
    error_ifaces = []
    if in_ok and in_out:
        for line in in_out.splitlines():
            if "<Link#" not in line:
                continue
            parts = line.split()
            if len(parts) < 9:
                continue
            name = parts[0].rstrip("*")
            if name == "lo0":
                continue
            try:
                ipkts = int(parts[-5])
                ierrs = int(parts[-4])
                opkts = int(parts[-3])
                oerrs = int(parts[-2])
                coll = int(parts[-1])
            except ValueError:
                continue
            total_ipkts += ipkts
            total_opkts += opkts
            if ierrs > 0 or oerrs > 0 or coll > 0:
                error_ifaces.append((name, ipkts, ierrs, opkts, oerrs, coll))

        findings.append(("Interface Traffic", f"{total_ipkts:,} pkts in / {total_opkts:,} pkts out (non-loopback)"))
        if error_ifaces:
            report_status = "WARNING"
            for name, ipkts, ierrs, opkts, oerrs, coll in error_ifaces:
                issues.append((
                    "WARNING",
                    f"Hardware/Link Errors on {name}: {ierrs} input errors, {oerrs} output errors, {coll} collisions."
                ))
            recommendations.append("Check Ethernet cables/ports or Wi-Fi interference if interface error counts are growing.")

    # 2. Parse netstat -s -p tcp
    if s_ok and s_out:
        m_open = re.search(r"(\d+)\s+open TCP sockets", s_out)
        if m_open:
            findings.append(("Open TCP Sockets", m_open.group(1)))

        m_data = re.search(r"(\d+)\s+data packets?\s+\(", s_out)
        m_retx = re.search(r"(\d+)\s+data packets?\s+\([^)]+\)\s+retransmitted", s_out)
        m_ooo = re.search(r"(\d+)\s+out-of-order packets?", s_out)
        m_dupack = re.search(r"(\d+)\s+duplicate acks?", s_out)

        data_pkts = int(m_data.group(1)) if m_data else 0
        retx_pkts = int(m_retx.group(1)) if m_retx else 0
        ooo_pkts = int(m_ooo.group(1)) if m_ooo else 0
        dupack_cnt = int(m_dupack.group(1)) if m_dupack else 0

        if data_pkts == 0 and total_opkts > 100:
            findings.append(("Kernel TCP Counters", "Restricted (macOS zeroes per-packet TCP stats unprivileged)"))
        elif data_pkts > 0:
            retx_pct = (retx_pkts / data_pkts) * 100.0
            findings.append(("TCP Retransmissions", f"{retx_pkts:,} of {data_pkts:,} data pkts ({retx_pct:.2f}%)"))
            findings.append(("Out-of-Order / DupACK", f"{ooo_pkts:,} out-of-order, {dupack_cnt:,} dup ACKs"))
            if retx_pct > 2.0:
                report_status = "WARNING"
                issues.append((
                    "WARNING",
                    f"Elevated TCP Retransmission Rate ({retx_pct:.2f}%). Packet loss or severe congestion is forcing frequent resends."
                ))
                recommendations.append("Run the Gateway + Internet Ping check to locate where packets are dropping.")

    # 3. Parse netstat -anv -p tcp
    if anv_ok and anv_out:
        state_counts = {}
        max_rhiwat = 0
        max_shiwat = 0
        queued_sockets = 0
        for line in anv_out.splitlines():
            if not line.startswith("tcp"):
                continue
            parts = line.split()
            if len(parts) < 10:
                continue
            try:
                recv_q = int(parts[1])
                send_q = int(parts[2])
            except ValueError:
                continue
            state = parts[5]
            state_counts[state] = state_counts.get(state, 0) + 1
            if state != "LISTEN" and (recv_q > 65536 or send_q > 65536):
                queued_sockets += 1
            try:
                rhiwat = int(parts[8])
                shiwat = int(parts[9])
                if rhiwat > max_rhiwat:
                    max_rhiwat = rhiwat
                if shiwat > max_shiwat:
                    max_shiwat = shiwat
            except ValueError:
                pass

        if state_counts:
            top_states = ", ".join(f"{k}: {v}" for k, v in sorted(state_counts.items(), key=lambda kv: -kv[1])[:4])
            findings.append(("Socket States", top_states))
        if max_rhiwat or max_shiwat:
            findings.append((
                "Observed Auto-Buffers",
                f"max recv high-water: {max_rhiwat:,} B / max send high-water: {max_shiwat:,} B"
            ))
        if queued_sockets > 0:
            if report_status == "OK":
                report_status = "WARNING"
            issues.append((
                "WARNING",
                f"{queued_sockets} TCP socket(s) currently have >64 KB queued in Recv-Q/Send-Q, indicating stalled transfer or backpressure."
            ))

    # 4. Cross-tab sysctl checks
    actions = []
    if sysctls:
        if sysctls.get("net.inet.tcp.win_scale_factor") == "0":
            report_status = "WARNING"
            issues.append((
                "WARNING",
                "TCP window scaling is disabled (net.inet.tcp.win_scale_factor=0), limiting effective receive windows to 64 KB."
            ))
            recommendations.append("Apply 'Balanced Gigabit' or reset to macOS Default to re-enable window scaling.")
            actions.append({
                "id": "apply_preset",
                "preset": "Balanced Gigabit",
                "label": "Enable window scaling (Balanced Gigabit)",
            })

    if not in_ok and not s_ok and not anv_ok:
        return DiagnosticReport(
            title="TCP Stack + Interface Stats",
            status="ERROR",
            summary="Failed to collect netstat diagnostics.",
            issues=[("ERROR", in_err or s_err or anv_err or "netstat failed")],
            raw=raw,
        )

    report_status = _derive_status(issues)
    if report_status == "OK":
        summary = "No interface errors, socket stalls, or TCP stack misconfigurations observed."
    else:
        summary = "Interface errors, socket backpressure, or TCP stack warnings detected."

    return DiagnosticReport(
        title="TCP Stack + Interface Stats",
        status=report_status,
        summary=summary,
        findings=findings,
        issues=issues,
        recommendations=recommendations,
        raw=raw,
        actions=actions,
    )


def parse_network_services(out):
    """
    Parse `networksetup -listnetworkserviceorder` into ordered list of dicts:
    [{"order": int, "name": str, "enabled": bool, "port": str, "device": str}, ...]
    """
    services = []
    current = None
    for line in (out or "").splitlines():
        s = line.strip()
        m_svc = re.match(r"^\((\d+|\*)\)\s+(.+)$", s)
        if m_svc:
            if current:
                services.append(current)
            order_tok = m_svc.group(1)
            current = {
                "order": None if order_tok == "*" else int(order_tok),
                "name": m_svc.group(2).strip(),
                "enabled": order_tok != "*",
                "port": "",
                "device": "",
            }
            continue
        m_hw = re.match(r"^\(Hardware Port:\s*(.+?),\s*Device:\s*(.*?)\)$", s)
        if m_hw and current is not None:
            current["port"] = m_hw.group(1).strip()
            current["device"] = m_hw.group(2).strip()
    if current:
        services.append(current)
    return services


def _active_devices_from_ifconfig(ifconfig_out):
    """Return set of device names (e.g. {'en0', 'en8'}) with status: active or IPv4."""
    active = set()
    curr = None
    for line in (ifconfig_out or "").splitlines():
        m = re.match(r"^([a-zA-Z0-9]+):\s*flags=", line)
        if m:
            curr = m.group(1)
        elif curr:
            s = line.strip()
            if s == "status: active" or s.startswith("inet "):
                active.add(curr)
    return active


def parse_service_order_output(
    ok,
    out,
    err,
    ifconfig_out="",
    proxy_out="",
    nc_out="",
):
    """
    Parse network service priority (`networksetup -listnetworkserviceorder`),
    HTTP/SOCKS proxies (`scutil --proxy`), and VPN service state (`scutil --nc list`).
    """
    raw_parts = [f"--- Network Service Order ---\n{(out if ok else (err or out)).strip()}"]
    if proxy_out:
        raw_parts.append(f"--- System Proxies (scutil --proxy) ---\n{proxy_out.strip()}")
    if nc_out:
        raw_parts.append(f"--- Network Connections (scutil --nc list) ---\n{nc_out.strip()}")
    raw = "\n\n".join(raw_parts)

    if not ok:
        return DiagnosticReport(
            title="Service Order + Proxies",
            status="ERROR",
            summary="Failed to inspect network service order.",
            issues=[("ERROR", err or out or "networksetup failed")],
            raw=raw,
        )

    services = parse_network_services(out)
    active_devs = _active_devices_from_ifconfig(ifconfig_out)
    findings = []
    issues = []
    recommendations = []

    enabled_svcs = [s for s in services if s["enabled"]]
    if enabled_svcs:
        order_items = []
        for s in enabled_svcs[:6]:
            dev = s["device"]
            order_items.append(f"{s['name']} ({dev})" if dev else s["name"])
        findings.append(("Service Priority", " > ".join(order_items)))

    # Detect Wi-Fi prioritized above an active wired Ethernet/USB/Thunderbolt NIC
    wifi_idx = None
    active_wired = []
    for idx, s in enumerate(enabled_svcs):
        dev = s["device"]
        name_l = (s["name"] + " " + s["port"]).lower()
        is_wifi = "wi-fi" in name_l or "airport" in name_l
        is_wired = (
            dev.startswith("en")
            and not is_wifi
            and "thunderbolt bridge" not in name_l
            and "iphone usb" not in name_l
        )
        if is_wifi and wifi_idx is None:
            wifi_idx = idx
        elif is_wired and (dev in active_devs):
            active_wired.append((idx, s))

    actions = []
    if wifi_idx is not None:
        for eth_idx, eth_svc in active_wired:
            if wifi_idx < eth_idx:
                issues.append((
                    "WARNING",
                    f"Wi-Fi is prioritized ahead of active wired interface '{eth_svc['name']}' ({eth_svc['device']}). "
                    "macOS routes traffic through the first active service in the list, so you may still be using slower Wi-Fi while plugged into Ethernet."
                ))
                recommendations.append(
                    "Prioritize wired Ethernet over Wi-Fi in Quick Fixes (or reorder services in System Settings > Network)."
                )
                if not actions:
                    actions.append({
                        "id": "prioritize_ethernet",
                        "label": "Prioritize Ethernet over Wi-Fi",
                    })

    # Parse scutil --proxy for active throttling/filtering proxies
    if proxy_out:
        active_proxies = []
        for pkey, plabel in [
            ("HTTPEnable", "HTTP Proxy"),
            ("HTTPSEnable", "HTTPS Proxy"),
            ("SOCKSEnable", "SOCKS Proxy"),
            ("ProxyAutoConfigEnable", "PAC Auto-Config"),
        ]:
            if re.search(rf"{pkey}\s*:\s*1\b", proxy_out):
                active_proxies.append(plabel)
        if active_proxies:
            findings.append(("Active System Proxies", ", ".join(active_proxies)))
            issues.append((
                "INFO",
                f"Active system proxy configured ({', '.join(active_proxies)}). Proxies intercept traffic and can throttle speed or increase latency."
            ))
        else:
            findings.append(("System Proxies", "None enabled"))

    # Parse scutil --nc list for active VPNs
    if nc_out:
        connected_vpns = []
        for line in nc_out.splitlines():
            if "(Connected)" in line:
                m_q = re.search(r'"([^"]+)"', line)
                connected_vpns.append(m_q.group(1) if m_q else line.strip())
        if connected_vpns:
            findings.append(("Connected VPNs", ", ".join(connected_vpns)))

    report_status = _derive_status(issues)
    if report_status == "OK":
        summary = "Network service priority and proxy configuration look clean."
    else:
        summary = "Service routing priority issue detected (Wi-Fi ahead of active Ethernet)."

    return DiagnosticReport(
        title="Service Order + Proxies",
        status=report_status,
        summary=summary,
        findings=findings,
        issues=issues,
        recommendations=recommendations,
        raw=raw,
        actions=actions,
    )


def parse_pmtud_output(probes, target="1.1.1.1", sysctls=None, interface_mtu=None):
    """
    Parse Don't Fragment (`ping -D -s <payload>`) probes into true Path MTU.
    `probes` is a list of (payload_bytes, ok, out, err).
    """
    raw_lines = []
    passed_payloads = []
    for payload, ok, out, err in probes:
        mtu_equiv = payload + 28
        raw_lines.append(f"payload={payload} (MTU={mtu_equiv}): {'OK' if ok else 'FAIL'}  {err or ''}".strip())
        if ok:
            passed_payloads.append(payload)
    raw = "\n".join(raw_lines)

    if not passed_payloads:
        return DiagnosticReport(
            title="Path MTU Discovery",
            status="ERROR",
            summary=f"All Don't-Fragment ICMP probes to {target} failed.",
            issues=[("ERROR", f"Unable to determine Path MTU to {target} (ICMP blocked or no connectivity).")],
            recommendations=["Verify internet connectivity or check if ICMP is blocked by a firewall."],
            raw=raw,
        )

    max_payload = max(passed_payloads)
    path_mtu = max_payload + 28
    findings = [
        ("Target Host", target),
        ("Max Unfragmented Payload", f"{max_payload} bytes (ICMP/IP overhead: 28 B)"),
        ("Discovered Path MTU", f"{path_mtu} bytes (Optimal TCP MSS: {path_mtu - 40} bytes)"),
    ]
    if interface_mtu is not None:
        findings.append(("Configured Interface MTU", f"{interface_mtu} bytes"))

    issues = []
    recommendations = []
    actions = []

    mssdflt_val = None
    if sysctls and sysctls.get("net.inet.tcp.mssdflt"):
        try:
            mssdflt_val = int(sysctls["net.inet.tcp.mssdflt"])
        except ValueError:
            pass

    if path_mtu < 1500:
        optimal_mss = max(512, path_mtu - 40)
        issues.append((
            "WARNING",
            f"Path MTU is constrained to {path_mtu} bytes (below standard 1500 Ethernet MTU). "
            f"Packets larger than {path_mtu} bytes will fragment or drop if Path MTU Discovery fails on intermediate hops."
        ))
        recommendations.append(
            f"Set interface MTU to {path_mtu} and align net.inet.tcp.mssdflt to {optimal_mss}."
        )
        actions.append({
            "id": "set_mtu",
            "mtu": path_mtu,
            "sync_mss": True,
            "label": f"Align MTU to {path_mtu} B (MSS {optimal_mss} B)",
        })
        if mssdflt_val is not None and mssdflt_val > path_mtu - 40:
            issues.append((
                "WARNING",
                f"Current net.inet.tcp.mssdflt={mssdflt_val} exceeds discovered optimal MSS ({path_mtu - 40})."
            ))
    elif interface_mtu is not None and interface_mtu < 1500:
        issues.append((
            "INFO",
            f"Upstream path supports 1500 MTU, though interface is currently configured to MTU {interface_mtu}."
        ))

    report_status = _derive_status(issues)
    if report_status == "OK":
        summary = f"Path supports full {path_mtu}-byte standard MTU with zero fragmentation."
    else:
        summary = f"Constrained Path MTU detected ({path_mtu} bytes)."

    return DiagnosticReport(
        title="Path MTU Discovery",
        status=report_status,
        summary=summary,
        findings=findings,
        issues=issues,
        recommendations=recommendations,
        raw=raw,
        actions=actions,
        meta={"path_mtu": path_mtu, "optimal_mss": max(512, path_mtu - 40)},
    )


def extract_benchmark_metrics(
    nq_ok=False,
    nq_out="",
    gw_ping_ok=False,
    gw_ping_out="",
    inet_ping_ok=False,
    inet_ping_out="",
    dns_ok=False,
    dns_out="",
    dns_elapsed_ms=None,
):
    """Extract numeric benchmark metrics from live tool outputs for before/after comparison."""
    metrics = {}

    if nq_ok and nq_out:
        cleaned = clean_cli_output(nq_out)
        dl_m = re.search(r"Downlink capacity:\s*([\d\.]+)\s*(\w+ps)", cleaned)
        ul_m = re.search(r"Uplink capacity:\s*([\d\.]+)\s*(\w+ps)", cleaned)
        if dl_m:
            metrics["downlink_mbps"] = _to_mbps(float(dl_m.group(1)), dl_m.group(2))
        if ul_m:
            metrics["uplink_mbps"] = _to_mbps(float(ul_m.group(1)), ul_m.group(2))
        resp_m = re.search(r"Responsiveness:\s*(\w+)\s*\(([\d\.]+)\s*milliseconds\s*\|\s*(\d+)\s*RPM\)", cleaned)
        if not resp_m:
            resp_m2 = re.search(r"Responsiveness:\s*(\w+)\s*\n\s*(\d+)\s*RPM\s*\(([\d\.]+)\s*milliseconds\)", cleaned)
            if resp_m2:
                metrics["resp_rpm"] = int(resp_m2.group(2))
                metrics["resp_ms"] = float(resp_m2.group(3))
        else:
            metrics["resp_ms"] = float(resp_m.group(2))
            metrics["resp_rpm"] = int(resp_m.group(3))
        idle_m = re.search(r"Idle Latency:\s*([\d\.]+)\s*milliseconds", cleaned)
        if not idle_m:
            idle_m = re.search(r"Idle Latency:\s*\n\s*(?:\d+\s*RPM\s*\()?([\d\.]+)\s*milliseconds", cleaned)
        if idle_m:
            metrics["idle_ms"] = float(idle_m.group(1))

    if gw_ping_out:
        gw = _parse_single_ping(gw_ping_out)
        if gw["loss"] is not None:
            metrics["gw_loss"] = gw["loss"]
        if gw["avg"] is not None:
            metrics["gw_avg_ms"] = gw["avg"]
        if gw["stddev"] is not None:
            metrics["gw_jitter_ms"] = gw["stddev"]

    if inet_ping_out:
        inet = _parse_single_ping(inet_ping_out)
        if inet["loss"] is not None:
            metrics["inet_loss"] = inet["loss"]
        if inet["avg"] is not None:
            metrics["inet_avg_ms"] = inet["avg"]

    if dns_ok and dns_out:
        _, qtime, _, _ = _extract_dig_metrics(dns_out)
        if qtime is not None:
            metrics["dns_ms"] = float(qtime)
        elif dns_elapsed_ms is not None:
            metrics["dns_ms"] = round(float(dns_elapsed_ms), 1)

    return metrics


BENCHMARK_SPECS = [
    ("downlink_mbps", "Downlink Capacity", "Mbps", True, 5.0),
    ("uplink_mbps", "Uplink Capacity", "Mbps", True, 5.0),
    ("resp_rpm", "Responsiveness", "RPM", True, 20.0),
    ("resp_ms", "Loaded Latency", "ms", False, 15.0),
    ("idle_ms", "Idle Latency", "ms", False, 5.0),
    ("gw_avg_ms", "Gateway Ping", "ms", False, 2.0),
    ("gw_jitter_ms", "Gateway Jitter", "ms", False, 2.0),
    ("gw_loss", "Gateway Loss", "%", False, 0.5),
    ("inet_avg_ms", "Internet Ping", "ms", False, 5.0),
    ("inet_loss", "Internet Loss", "%", False, 0.5),
    ("dns_ms", "DNS Latency", "ms", False, 5.0),
]


def format_benchmark_findings(metrics):
    """Format a benchmark metrics dict into human-readable (label, value_str) pairs."""
    if not metrics:
        return []
    findings = []
    seen = set()
    for key, label, unit, _, _ in BENCHMARK_SPECS:
        if key in metrics and metrics[key] is not None:
            val = metrics[key]
            seen.add(key)
            if unit == "RPM":
                findings.append((label, f"{int(round(val))} {unit}"))
            else:
                findings.append((label, f"{val:.2f} {unit}"))
    for key, val in metrics.items():
        if key not in seen and val is not None:
            findings.append((key, f"{val:.2f}" if isinstance(val, float) else str(val)))
    return findings


def format_benchmark_raw(metrics, label="Baseline"):
    """Format a benchmark metrics dict as clean plain-text telemetry lines."""
    if not metrics:
        return f"{label}: (no metrics captured)"
    lines = [f"--- {label} Telemetry Snapshot ---"]
    for k, v in format_benchmark_findings(metrics):
        lines.append(f"{k:22s}: {v}")
    return "\n".join(lines)


def compare_benchmarks(before, after, before_label="Baseline", after_label="After Changes"):
    """Compare two benchmark metric dicts and return a DiagnosticReport summarizing deltas."""
    findings = []
    issues = []
    deltas = []
    improvements = 0
    regressions = 0
    raw_lines = [
        format_benchmark_raw(before, label=before_label),
        "",
        format_benchmark_raw(after, label=after_label),
    ]

    for key, label, unit, higher_is_better, sig_threshold in BENCHMARK_SPECS:
        if key not in before or key not in after:
            continue
        b_val = before[key]
        a_val = after[key]
        delta = a_val - b_val
        sign = "+" if delta > 0 else ""
        pct = None
        pct_str = ""
        if b_val > 0 and abs(delta) >= sig_threshold:
            pct = (delta / b_val) * 100.0
            pct_str = f" ({'+' if pct > 0 else ''}{pct:.1f}%)"

        improved = (delta >= sig_threshold) if higher_is_better else (delta <= -sig_threshold)
        regressed = (delta <= -sig_threshold) if higher_is_better else (delta >= sig_threshold)
        tag = "IMPROVED" if improved else ("REGRESSED" if regressed else "UNCHANGED")
        if improved:
            improvements += 1
        elif regressed:
            regressions += 1

        deltas.append({
            "key": key,
            "label": label,
            "unit": unit,
            "before": round(float(b_val), 2),
            "after": round(float(a_val), 2),
            "delta": round(float(delta), 2),
            "pct": round(float(pct), 1) if pct is not None else None,
            "higher_is_better": higher_is_better,
            "status": tag.lower(),
        })
        findings.append((label, f"{b_val:.2f} -> {a_val:.2f} {unit} ({sign}{delta:.2f} {unit}{pct_str}) [{tag}]"))
        if regressed:
            issues.append(("WARNING", f"{label} worsened from {b_val:.2f} to {a_val:.2f} {unit} ({sign}{delta:.2f} {unit})."))

    if not findings:
        return DiagnosticReport(
            title="Before / After Comparison",
            status="INFO",
            summary="No overlapping benchmark metrics available to compare.",
            issues=[("INFO", "Ensure both baseline and comparison runs completed.")],
            raw="\n".join(raw_lines),
            meta={"deltas": [], "improvements": 0, "regressions": 0},
        )

    if regressions > 0 and improvements == 0:
        status = "WARNING"
        summary = f"Performance regressed on {regressions} metric(s) — consider reverting changes."
    elif improvements > 0 and regressions == 0:
        status = "OK"
        summary = f"Measured improvement across {improvements} metric(s) with no regressions."
    elif improvements > 0 and regressions > 0:
        status = "INFO"
        summary = f"Mixed results: {improvements} metric(s) improved, {regressions} regressed."
    else:
        status = "OK"
        summary = "Metrics remained essentially unchanged from baseline."

    return DiagnosticReport(
        title="Before / After Comparison",
        status=status,
        summary=summary,
        findings=findings,
        issues=issues,
        raw="\n".join(raw_lines),
        meta={
            "deltas": deltas,
            "improvements": improvements,
            "regressions": regressions,
        },
    )


def calculate_bdp_recommendation(bandwidth_mbps, rtt_ms):
    """
    Compute Bandwidth-Delay Product (BDP) and recommended macOS TCP/UDP socket
    buffer parameters for a link of `bandwidth_mbps` and `rtt_ms`.
    """
    bw = max(1.0, min(100000.0, float(bandwidth_mbps)))
    rtt = max(0.5, min(2000.0, float(rtt_ms)))

    # BDP in bytes = (Mbps * 1e6 / 8) * (ms / 1000) = Mbps * ms * 125
    bdp_bytes = int(round(bw * rtt * 125.0))

    # Target auto-tuning ceiling >= 2x BDP to absorb Wi-Fi aggregation & jitter,
    # rounded to clean power-of-two tiers within [4 MB, 16 MB].
    target_window = max(4194304, bdp_bytes * 2)
    if target_window <= 4194304:
        auto_max = 4194304
    elif target_window <= 8388608:
        auto_max = 8388608
    else:
        auto_max = 16777216

    # XNU sbreserve scales SB_MAX by ~256/288; 2x headroom prevents silent clipping.
    maxsockbuf = min(33554432, max(8388608, auto_max * 2))

    # Smallest RFC 1323 shift w in [3, 8] such that 65535 * 2^w >= auto_max
    win_scale = 3
    while win_scale < 8 and (65535 << win_scale) < auto_max:
        win_scale += 1

    if bw <= 250:
        init_buf = 131072
        udp_recv = 786896
    elif bw <= 1000:
        init_buf = 262144
        udp_recv = 2097152
    else:
        init_buf = 524288
        udp_recv = 4194304

    bdp_kb = bdp_bytes / 1024.0
    bdp_disp = f"{bdp_bytes / 1048576.0:.2f} MB" if bdp_bytes >= 1048576 else f"{bdp_kb:.0f} KB"
    auto_mb = auto_max // 1048576

    return {
        "bandwidth_mbps": round(bw, 1),
        "rtt_ms": round(rtt, 1),
        "bdp_bytes": bdp_bytes,
        "bdp_display": bdp_disp,
        "recommended": {
            "kern.ipc.maxsockbuf": maxsockbuf,
            "net.inet.tcp.autorcvbufmax": auto_max,
            "net.inet.tcp.autosndbufmax": auto_max,
            "net.inet.tcp.sendspace": init_buf,
            "net.inet.tcp.recvspace": init_buf,
            "net.inet.tcp.win_scale_factor": win_scale,
            "net.inet.udp.recvspace": udp_recv,
        },
        "rationale": (
            f"A {bw:g} Mbps path at {rtt:g} ms RTT holds {bdp_disp} in flight. "
            f"Setting auto-buffer ceilings to {auto_mb} MB (scale factor {win_scale}) provides >=2x headroom for burst jitter."
        ),
    }


def calculate_sqm_recommendation(
    downlink_mbps,
    uplink_mbps,
    idle_ms=None,
    loaded_ms=None,
    link_type="ethernet",
):
    """
    Compute router Smart Queue Management (SQM / CAKE / FQ-CoDel) shaper targets
    and packet-framing overhead settings to eliminate upstream/downstream bufferbloat.
    """
    dl = max(1.0, min(100000.0, float(downlink_mbps)))
    ul = max(0.5, min(100000.0, float(uplink_mbps)))

    bloat_ms = None
    if idle_ms is not None and loaded_ms is not None:
        bloat_ms = max(0.0, float(loaded_ms) - float(idle_ms))

    if bloat_ms is None:
        severity = "unmeasured"
        grade = "Unmeasured"
    elif bloat_ms < 15.0:
        severity = "minimal"
        grade = "A (Minimal bloat)"
    elif bloat_ms < 60.0:
        severity = "moderate"
        grade = "B (Moderate bloat)"
    elif bloat_ms < 200.0:
        severity = "high"
        grade = "C (High bloat)"
    else:
        severity = "severe"
        grade = "D (Severe bufferbloat)"

    # Severe bloat on variable-rate cable/wireless links benefits from 85% ceiling;
    # standard links use 90% so the router's CAKE/FQ-CoDel queue owns the bottleneck.
    factor = 0.85 if severity == "severe" else 0.90
    dl_shaper = round(dl * factor, 1)
    ul_shaper = round(ul * factor, 1)

    framing_table = {
        "ethernet": {"overhead_bytes": 44, "cake_keyword": "ethernet", "label": "Fiber / Ethernet ONT"},
        "docsis": {"overhead_bytes": 18, "cake_keyword": "docsis", "label": "Cable Modem (DOCSIS)"},
        "pppoe": {"overhead_bytes": 34, "cake_keyword": "pppoe-ptm", "label": "PPPoE Fiber / VDSL"},
        "wireless": {"overhead_bytes": 0, "cake_keyword": "raw", "label": "Fixed Wireless / 5G / Satellite"},
    }
    framing = framing_table.get(str(link_type).lower(), framing_table["ethernet"])
    pct_label = int(round(factor * 100))

    return {
        "downlink_mbps": round(dl, 1),
        "uplink_mbps": round(ul, 1),
        "bloat_ms": round(bloat_ms, 1) if bloat_ms is not None else None,
        "severity": severity,
        "grade": grade,
        "headroom_pct": 100 - pct_label,
        "download_shaper_mbps": dl_shaper,
        "upload_shaper_mbps": ul_shaper,
        "download_shaper_kbps": int(round(dl_shaper * 1000)),
        "upload_shaper_kbps": int(round(ul_shaper * 1000)),
        "overhead_bytes": framing["overhead_bytes"],
        "cake_keyword": framing["cake_keyword"],
        "link_label": framing["label"],
        "rationale": (
            f"Shape router SQM (CAKE / FQ-CoDel) to {dl_shaper:g} Mbps down / {ul_shaper:g} Mbps up "
            f"({pct_label}% of measured capacity, overhead {framing['overhead_bytes']} B `{framing['cake_keyword']}`) "
            "so packets queue in your router's fair scheduler instead of oversized modem buffers."
        ),
    }


def parse_captive_portal_output(
    status_code,
    body="",
    headers=None,
    err="",
    static_dns=None,
    probe_url="http://captive.apple.com/hotspot-detect.html",
    elapsed_ms=None,
):
    """
    Evaluate Apple Captive Network Assistant (`captive.apple.com`) HTTP probe
    to detect hotel, café, or airline captive portals and static-DNS sign-in blocks.
    """
    hdrs = headers or {}
    static_list = [s for s in (static_dns or []) if s and s != "Empty"]
    dns_mode_str = f"Custom ({', '.join(static_list[:2])})" if static_list else "DHCP automatic"

    raw_lines = [f"Probe URL: {probe_url}", f"Active DNS Mode: {dns_mode_str}"]
    if status_code is not None:
        raw_lines.append(f"HTTP Status: {status_code}")
    for hk, hv in list(hdrs.items())[:8]:
        if hk.lower() in ("location", "server", "content-type", "cache-control"):
            raw_lines.append(f"{hk}: {hv}")
    if body:
        snippet = re.sub(r"\s+", " ", body.strip())[:280]
        raw_lines.append(f"Body Snippet: {snippet}")
    if err:
        raw_lines.append(f"Error: {err}")
    raw = "\n".join(raw_lines)

    findings = [("DNS Resolver Mode", dns_mode_str)]
    if elapsed_ms is not None and status_code is not None:
        findings.append(("Probe Latency", f"{elapsed_ms:.0f} ms"))

    issues = []
    recommendations = []
    actions = []

    if status_code == 200 and "Success" in (body or ""):
        findings.insert(0, ("Portal State", "Unrestricted internet (no captive portal)"))
        return DiagnosticReport(
            title="Captive Portal Check",
            status="OK",
            summary="Direct internet HTTP connectivity verified with no captive portal intercept.",
            findings=findings,
            raw=raw,
            meta={"captive_detected": False, "portal_url": None, "static_dns": bool(static_list)},
        )

    location = hdrs.get("Location") or hdrs.get("location")
    if status_code is not None:
        portal_target = location or probe_url
        findings.insert(0, ("Portal State", f"Captive portal intercept (HTTP {status_code})"))
        if location:
            findings.append(("Login Redirect", location))

        if static_list:
            issues.append((
                "WARNING",
                f"Captive portal login required while custom DNS ({', '.join(static_list[:2])}) is active. "
                "Public Wi-Fi networks often require their local DHCP DNS server to load the sign-in page."
            ))
            recommendations.append(
                "Temporarily switch DNS to DHCP automatic, complete Wi-Fi sign-in in your browser, then restore your preferred DNS."
            )
            actions.append({
                "id": "set_dns",
                "servers": ["Empty"],
                "label": "Use DHCP DNS for portal login",
            })
        else:
            issues.append((
                "WARNING",
                f"Captive portal intercept detected ({portal_target}). Network traffic is gated until you sign in."
            ))
            recommendations.append(
                "Open http://captive.apple.com in Safari or your default browser to complete network sign-in."
            )

        return DiagnosticReport(
            title="Captive Portal Check",
            status="WARNING",
            summary="Captive portal login required before full internet access is available.",
            findings=findings,
            issues=issues,
            recommendations=recommendations,
            raw=raw,
            actions=actions,
            meta={"captive_detected": True, "portal_url": portal_target, "static_dns": bool(static_list)},
        )

    # status_code is None -> connection or DNS failure
    err_l = (err or "").lower()
    dns_blocked_hint = any(
        tok in err_l
        for tok in ("nodename nor servname", "name or service not known", "gaierror", "nxdomain", "timed out", "timeout")
    )
    if static_list and dns_blocked_hint:
        findings.insert(0, ("Portal State", "Probe unreachable with static DNS"))
        issues.append((
            "WARNING",
            f"HTTP connectivity probe failed while static DNS ({', '.join(static_list[:2])}) is active ({err or 'timeout'}). "
            "On hotel, café, or guest Wi-Fi, firewalls frequently block external DNS on port 53."
        ))
        recommendations.append(
            "Switch DNS to DHCP automatic to test whether a local captive portal or DNS firewall is blocking external resolvers."
        )
        actions.append({
            "id": "set_dns",
            "servers": ["Empty"],
            "label": "Switch to DHCP DNS",
        })
        return DiagnosticReport(
            title="Captive Portal Check",
            status="WARNING",
            summary="Connectivity probe failed under static DNS (possible captive portal or DNS block).",
            findings=findings,
            issues=issues,
            recommendations=recommendations,
            raw=raw,
            actions=actions,
            meta={"captive_detected": False, "dns_suspect": True, "portal_url": None, "static_dns": True},
        )

    findings.insert(0, ("Portal State", "Unreachable"))
    issues.append(("ERROR", f"Unable to reach {probe_url}: {err or 'connection failed'}"))
    recommendations.append("Verify Wi-Fi or Ethernet link status and default gateway reachability.")
    return DiagnosticReport(
        title="Captive Portal Check",
        status="ERROR",
        summary="HTTP connectivity check failed.",
        findings=findings,
        issues=issues,
        recommendations=recommendations,
        raw=raw,
        meta={"captive_detected": False, "portal_url": None, "static_dns": bool(static_list)},
    )


def _is_private_hop_ip(ip):
    """Return True if `ip` is RFC1918, CGNAT, or IPv6 link-local/ULA."""
    if not ip or ip == "*":
        return False
    low = ip.lower()
    if low.startswith(("10.", "192.168.", "169.254.", "fe80:", "fc", "fd")):
        return True
    m172 = re.match(r"^172\.(\d+)\.", ip)
    if m172 and 16 <= int(m172.group(1)) <= 31:
        return True
    return False


def parse_traceroute_output(ok, out, err, target="1.1.1.1", cmd=""):
    """
    Parse `traceroute -n -q 3 -w 1` output into hop-by-hop RTT, latency jump,
    and persistent packet-loss telemetry (distinguishing real downstream loss
    from benign transit ICMP TTL rate-limiting).
    """
    raw = (out if out else err) or ""
    if not out and not ok:
        return DiagnosticReport(
            title="Route Hops (Traceroute)",
            status="ERROR",
            summary=f"Failed to trace route to {target}.",
            issues=[("ERROR", err or "traceroute command failed")],
            raw=raw,
        )

    raw_hops = []
    current_hop = None

    for line in (out or "").splitlines():
        if line.strip().lower().startswith("traceroute to "):
            continue
        m_hop = re.match(r"^\s*(\d+)\s+(.+)$", line)
        if m_hop:
            if current_hop is not None:
                raw_hops.append(current_hop)
            current_hop = {
                "hop": int(m_hop.group(1)),
                "segments": [m_hop.group(2).strip()],
            }
        elif current_hop is not None and line.startswith("   ") and line.strip():
            current_hop["segments"].append(line.strip())

    if current_hop is not None:
        raw_hops.append(current_hop)

    if not raw_hops:
        return DiagnosticReport(
            title="Route Hops (Traceroute)",
            status="ERROR",
            summary=f"No route hops captured toward {target}.",
            issues=[("ERROR", err or "No hop responses returned by traceroute.")],
            raw=raw,
        )

    hops = []
    prev_avg = None

    for item in raw_hops:
        hop_num = item["hop"]
        combined = " ".join(item["segments"])

        # Remove parenthesized annotations if any and extract RTTs + timeouts
        rtts = [float(x) for x in re.findall(r"([\d\.]+)\s*ms\b", combined)]
        # Strip `<num> ms` phrases before counting standalone `*` timeouts or IP tokens
        stripped = re.sub(r"[\d\.]+\s*ms\b", " ", combined)
        # Also remove `!H`, `!N`, `!X` ICMP unreachable annotations
        stripped = re.sub(r"![A-Z0-9]*", " ", stripped)
        stars = re.findall(r"(?:^|\s)\*(?=\s|$)", stripped)

        ips = []
        for tok in stripped.split():
            if tok == "*":
                continue
            cand = tok.strip("(),")
            if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", cand) or (":" in cand and re.match(r"^[0-9a-fA-F:%]+$", cand)):
                if cand not in ips:
                    ips.append(cand)

        primary_ip = ips[0] if ips else "*"
        received = len(rtts)
        timeouts = len(stars)
        sent = max(1, received + timeouts)
        loss_pct = round((timeouts / sent) * 100.0, 1) if received > 0 else 100.0

        if rtts:
            min_ms = round(min(rtts), 2)
            avg_ms = round(sum(rtts) / len(rtts), 2)
            max_ms = round(max(rtts), 2)
            delta_ms = round(avg_ms - prev_avg, 2) if prev_avg is not None else round(avg_ms, 2)
            prev_avg = avg_ms
        else:
            min_ms = avg_ms = max_ms = delta_ms = None

        if primary_ip == target:
            zone = "Destination"
        elif hop_num == 1 or _is_private_hop_ip(primary_ip):
            zone = "Local LAN"
        elif hop_num <= 3:
            zone = "ISP Access"
        else:
            zone = "Transit"

        hops.append({
            "hop": hop_num,
            "ip": primary_ip,
            "extra_ips": ips[1:],
            "zone": zone,
            "sent": sent,
            "received": received,
            "loss_pct": loss_pct,
            "min_ms": min_ms,
            "avg_ms": avg_ms,
            "max_ms": max_ms,
            "delta_ms": delta_ms,
        })

    responding_hops = [h for h in hops if h["avg_ms"] is not None]
    reached_dest = any(h["ip"] == target for h in hops)
    dest_hop = next((h for h in reversed(hops) if h["ip"] == target), responding_hops[-1] if responding_hops else hops[-1])

    findings = [
        ("Target Destination", f"{target} ({'Reached' if reached_dest else 'Incomplete path'})"),
        ("Total Hops Inspected", f"{len(hops)} ({len(responding_hops)} responding)"),
    ]
    if dest_hop and dest_hop["avg_ms"] is not None:
        findings.append((
            "End-to-End Hop RTT",
            f"{dest_hop['avg_ms']:.1f} ms avg ({dest_hop['loss_pct']:.0f}% loss at hop {dest_hop['hop']})"
        ))

    issues = []
    recommendations = []

    if not responding_hops:
        return DiagnosticReport(
            title="Route Hops (Traceroute)",
            status="ERROR",
            summary=f"All traceroute probes to {target} timed out.",
            findings=findings,
            issues=[("ERROR", "Every hop returned * (ICMP/UDP outbound probes blocked or link offline).")],
            recommendations=["Run Gateway + Internet Ping to check whether basic ICMP echo is permitted."],
            raw=raw,
            meta={"hops": hops, "target": target, "reached_destination": False},
        )

    # 1. Distinguish real persistent packet loss from benign intermediate ICMP deprioritization
    filtered_mid = [h for h in hops[:-1] if h["loss_pct"] > 0]
    if dest_hop["loss_pct"] > 0 and dest_hop["ip"] != "*":
        # Walk backward from dest_hop to find the earliest contiguous hop where loss started
        onset = dest_hop
        dest_idx = hops.index(dest_hop)
        for idx in range(dest_idx - 1, -1, -1):
            if hops[idx]["loss_pct"] > 0 and hops[idx]["ip"] != "*":
                onset = hops[idx]
            else:
                break
        sev = "ERROR" if dest_hop["loss_pct"] >= 34.0 else "WARNING"
        issues.append((
            sev,
            f"Persistent packet loss ({dest_hop['loss_pct']:.0f}% at destination) begins at Hop {onset['hop']} "
            f"({onset['ip']} — {onset['zone']})."
        ))
        if onset["hop"] == 1:
            recommendations.append("Packet loss starts at Hop 1 (your local router/Wi-Fi). Check Wi-Fi band/signal or Ethernet cabling.")
        elif onset["hop"] <= 3:
            recommendations.append("Packet loss starts on your ISP first-mile node (Hops 2–3). Inspect modem signal levels or share this hop table with ISP support.")
        else:
            recommendations.append("Packet loss begins on an upstream transit/peering link beyond your home network.")
    elif filtered_mid:
        findings.append((
            "ICMP Rate-Limited Hops",
            f"{len(filtered_mid)} transit hop(s) omitted TTL replies while final destination had 0% loss (normal)"
        ))

    # 2. Pinpoint largest hop-to-hop latency jump
    hop1 = next((h for h in hops if h["hop"] == 1 and h["avg_ms"] is not None), None)
    if hop1 and hop1["avg_ms"] > 20.0:
        issues.append((
            "WARNING",
            f"High Hop 1 Local Latency ({hop1['avg_ms']:.1f} ms to {hop1['ip']}). Delay originates between this Mac and your local router."
        ))
        recommendations.append("Switch from 2.4 GHz to 5/6 GHz Wi-Fi or test over wired Ethernet.")

    later_jumps = [h for h in responding_hops if h["hop"] > 1 and h["delta_ms"] is not None]
    if later_jumps:
        biggest = max(later_jumps, key=lambda h: h["delta_ms"])
        findings.append((
            "Largest Hop Step",
            f"+{biggest['delta_ms']:.1f} ms at Hop {biggest['hop']} ({biggest['ip']} · {biggest['zone']})"
        ))
        if biggest["delta_ms"] >= 40.0 and (dest_hop["avg_ms"] or 0) > 75.0:
            issues.append((
                "WARNING",
                f"Large latency jump (+{biggest['delta_ms']:.1f} ms) at Hop {biggest['hop']} ({biggest['ip']} — {biggest['zone']})."
            ))
            recommendations.append(
                "High upstream hop latency reflects ISP routing or geographic distance rather than local macOS socket settings."
            )

    status = _derive_status(issues)
    if status == "OK":
        summary = (
            f"Clean {len(hops)}-hop path to {target} ({dest_hop['avg_ms']:.1f} ms end-to-end, 0% destination loss)."
            if dest_hop["avg_ms"] is not None
            else f"Traced {len(hops)} hops toward {target}."
        )
    else:
        summary = f"Path anomaly detected along {len(hops)}-hop route to {target}."

    return DiagnosticReport(
        title="Route Hops (Traceroute)",
        status=status,
        summary=summary,
        findings=findings,
        issues=issues,
        recommendations=recommendations,
        raw=raw,
        meta={
            "hops": hops,
            "target": target,
            "reached_destination": reached_dest,
        },
    )


def _format_bytes_compact(num_bytes):
    n = float(num_bytes or 0)
    if n >= 1073741824:
        return f"{n / 1073741824.0:.2f} GB"
    if n >= 1048576:
        return f"{n / 1048576.0:.1f} MB"
    if n >= 1024:
        return f"{n / 1024.0:.0f} KB"
    return f"{int(n)} B"


def _format_rate_compact(bps_bytes_per_sec):
    mbps = (bps_bytes_per_sec * 8.0) / 1_000_000.0
    if mbps >= 1.0:
        return f"{mbps:.2f} Mbps"
    kbps = bps_bytes_per_sec / 1024.0
    if kbps >= 1.0:
        return f"{kbps:.1f} KB/s"
    if bps_bytes_per_sec > 0:
        return f"{int(round(bps_bytes_per_sec))} B/s"
    return "0 B/s"


def parse_nettop_output(ok, out, err, interval_sec=1.0, cmd=""):
    """
    Parse `nettop -P -x -L 2 -s 1 -J bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx`
    CSV snapshots into live per-process upload/download rates and TCP
    retransmission ratios to spot local bandwidth hogs or lossy sockets.
    """
    raw = (out if out else err) or ""
    if not out and not ok:
        return DiagnosticReport(
            title="Local App Traffic (nettop)",
            status="ERROR",
            summary="Failed to sample per-process network usage.",
            issues=[("ERROR", err or "nettop command failed")],
            raw=raw,
        )

    samples = []
    current_sample = None

    for line in (out or "").splitlines():
        s = line.strip()
        if not s:
            continue
        if "bytes_in" in s and "bytes_out" in s:
            if current_sample is not None:
                samples.append(current_sample)
            current_sample = {}
            continue
        if current_sample is None:
            current_sample = {}

        parts = [p.strip() for p in s.split(",")]
        if len(parts) < 6 or not parts[0]:
            continue
        raw_key = parts[0]
        try:
            b_in = int(parts[1] or 0)
            b_out = int(parts[2] or 0)
            rx_dupe = int(parts[3] or 0)
            rx_ooo = int(parts[4] or 0)
            re_tx = int(parts[5] or 0)
        except ValueError:
            continue

        if "." in raw_key and raw_key.rsplit(".", 1)[1].isdigit():
            proc_name, pid_str = raw_key.rsplit(".", 1)
            pid = int(pid_str)
        else:
            proc_name = raw_key
            pid = None

        current_sample[raw_key] = {
            "key": raw_key,
            "name": proc_name,
            "pid": pid,
            "bytes_in": b_in,
            "bytes_out": b_out,
            "rx_dupe": rx_dupe,
            "rx_ooo": rx_ooo,
            "re_tx": re_tx,
        }

    if current_sample is not None:
        samples.append(current_sample)

    if not samples:
        return DiagnosticReport(
            title="Local App Traffic (nettop)",
            status="INFO",
            summary="No active network socket processes reported by nettop.",
            raw=raw,
            meta={"processes": [], "has_live_delta": False},
        )

    dt = max(0.2, float(interval_sec or 1.0))
    has_delta = len(samples) >= 2
    first = samples[0] if has_delta else {}
    latest = samples[-1]

    rows = []
    total_down_bps = 0.0
    total_up_bps = 0.0

    for raw_key, cur in latest.items():
        total_in = cur["bytes_in"]
        total_out = cur["bytes_out"]
        retx = cur["re_tx"]
        ooo = cur["rx_ooo"]
        dupe = cur["rx_dupe"]
        if total_in == 0 and total_out == 0 and retx == 0 and ooo == 0:
            continue

        if has_delta:
            prev = first.get(raw_key)
            d_in = max(0, total_in - prev["bytes_in"]) if prev else total_in
            d_out = max(0, total_out - prev["bytes_out"]) if prev else total_out
            d_retx = max(0, retx - prev["re_tx"]) if prev else retx
            down_bps = d_in / dt
            up_bps = d_out / dt
        else:
            d_in = d_out = d_retx = 0
            down_bps = up_bps = 0.0

        total_down_bps += down_bps
        total_up_bps += up_bps

        retx_pct = round((retx / total_out) * 100.0, 2) if total_out >= 65536 else 0.0
        rows.append({
            "name": cur["name"],
            "pid": cur["pid"],
            "down_bps": round(down_bps, 1),
            "up_bps": round(up_bps, 1),
            "down_mbps": round((down_bps * 8.0) / 1_000_000.0, 2),
            "up_mbps": round((up_bps * 8.0) / 1_000_000.0, 2),
            "down_rate_str": _format_rate_compact(down_bps),
            "up_rate_str": _format_rate_compact(up_bps),
            "total_in": total_in,
            "total_out": total_out,
            "total_in_str": _format_bytes_compact(total_in),
            "total_out_str": _format_bytes_compact(total_out),
            "retx_bytes": retx,
            "retx_delta_bytes": d_retx,
            "retx_pct": retx_pct,
            "ooo_bytes": ooo,
            "dupe_bytes": dupe,
        })

    rows.sort(
        key=lambda r: (
            r["down_bps"] + r["up_bps"],
            r["retx_delta_bytes"],
            r["total_in"] + r["total_out"],
        ),
        reverse=True,
    )
    top_rows = rows[:12]

    total_down_mbps = (total_down_bps * 8.0) / 1_000_000.0
    total_up_mbps = (total_up_bps * 8.0) / 1_000_000.0

    findings = [
        ("Active Socket Processes", str(len(rows))),
    ]
    if has_delta:
        findings.append((
            "Live Local Throughput",
            f"Down {_format_rate_compact(total_down_bps)} / Up {_format_rate_compact(total_up_bps)}"
        ))
    if top_rows:
        lead = top_rows[0]
        pid_part = f" (PID {lead['pid']})" if lead["pid"] is not None else ""
        findings.append((
            "Top Bandwidth Process",
            f"{lead['name']}{pid_part} — Down {lead['down_rate_str']}, Up {lead['up_rate_str']} "
            f"(Session: {lead['total_in_str']} in / {lead['total_out_str']} out)"
        ))

    issues = []
    recommendations = []

    if has_delta and top_rows:
        top_up = max(rows, key=lambda r: r["up_mbps"])
        if top_up["up_mbps"] >= 5.0:
            pid_part = f" (PID {top_up['pid']})" if top_up["pid"] is not None else ""
            issues.append((
                "WARNING",
                f"Local process '{top_up['name']}'{pid_part} is actively uploading at {top_up['up_mbps']:.1f} Mbps. "
                "Heavy background uploads (cloud sync, backups, or VPN relays) frequently saturate asymmetric ISP upload links and cause latency spikes."
            ))
            recommendations.append(
                f"Pause or throttle '{top_up['name']}' uploads, or configure router SQM upload shaping so background syncs cannot stall interactive traffic."
            )

        top_down = max(rows, key=lambda r: r["down_mbps"])
        if top_down["down_mbps"] >= 25.0:
            pid_part = f" (PID {top_down['pid']})" if top_down["pid"] is not None else ""
            issues.append((
                "WARNING",
                f"Local process '{top_down['name']}'{pid_part} is actively downloading at {top_down['down_mbps']:.1f} Mbps during inspection."
            ))
            recommendations.append(
                f"Wait for '{top_down['name']}' transfers to finish before running baseline speed or latency benchmarks."
            )

    lossy_procs = [
        r for r in rows
        if r["total_out"] >= 2_097_152 and r["retx_pct"] >= 5.0 and (not has_delta or r["retx_delta_bytes"] > 0 or r["retx_pct"] >= 8.0)
    ]
    if lossy_procs:
        worst = max(lossy_procs, key=lambda r: r["retx_pct"])
        pid_part = f" (PID {worst['pid']})" if worst["pid"] is not None else ""
        issues.append((
            "WARNING",
            f"Elevated TCP retransmissions on '{worst['name']}'{pid_part}: {worst['retx_pct']:.1f}% of sent bytes "
            f"({_format_bytes_compact(worst['retx_bytes'])} retransmitted)."
        ))
        recommendations.append(
            "If retransmissions are isolated to one app while Gateway + Internet Ping shows 0% loss, the remote server or VPN peer is congested rather than your local link."
        )

    status = _derive_status(issues)
    if status == "OK":
        summary = (
            f"No local bandwidth hogs detected ({_format_rate_compact(total_down_bps)} down / {_format_rate_compact(total_up_bps)} up across {len(rows)} processes)."
            if has_delta
            else f"Inspected {len(rows)} local socket processes with no abnormal retransmission rates."
        )
    else:
        summary = "Active local bandwidth saturation or elevated per-process TCP retransmissions detected."

    return DiagnosticReport(
        title="Local App Traffic (nettop)",
        status=status,
        summary=summary,
        findings=findings,
        issues=issues,
        recommendations=recommendations,
        raw=raw,
        meta={
            "processes": top_rows,
            "has_live_delta": has_delta,
            "total_down_mbps": round(total_down_mbps, 2),
            "total_up_mbps": round(total_up_mbps, 2),
        },
    )


def synthesize_diagnostics(report_dicts):
    """
    Synthesize a list of `DiagnosticReport.to_dict()` objects into a single
    prioritized root-cause summary Ordered from physical link -> routing ->
    captive portal -> MTU/DNS -> router queue -> kernel stack.
    """
    if not report_dicts:
        return None

    by_title = {r.get("title"): r for r in report_dicts if isinstance(r, dict)}

    # Determine if wired Ethernet is active so a disconnected Wi-Fi radio isn't
    # misreported as a problem on docked Macs or Mac desktops.
    wifi_rep = by_title.get("Wi-Fi Link Info")
    ping_rep = by_title.get("Gateway + Internet Ping")
    wired_active = False
    if ping_rep and ping_rep.get("status") == "OK" and wifi_rep:
        wifi_summary = (wifi_rep.get("summary") or "").lower()
        if "not connected" in wifi_summary or "off" in wifi_summary or "disconnected" in wifi_summary:
            wired_active = True

    counts = {"ok": 0, "warning": 0, "error": 0, "info": 0}
    for r in report_dicts:
        st = (r.get("status") or "INFO").lower()
        if wired_active and r.get("title") == "Wi-Fi Link Info" and st == "warning":
            st = "info"
        counts[st if st in counts else "info"] += 1

    priority_titles = [
        "Interfaces + MTU",
        "Service Order + Proxies",
        "Wi-Fi Link Info",
        "Gateway + Internet Ping",
        "Local App Traffic (nettop)",
        "Route Hops (Traceroute)",
        "Captive Portal Check",
        "Path MTU Discovery",
        "DNS Lookup",
        "Network Quality Test",
        "TCP Stack + Interface Stats",
    ]

    ordered = []
    seen = set()
    for t in priority_titles:
        if t in by_title:
            ordered.append(by_title[t])
            seen.add(t)
    for r in report_dicts:
        if r.get("title") not in seen:
            ordered.append(r)

    primary_issue = None
    primary_title = None
    primary_severity = None

    for target_sev in ("ERROR", "WARNING"):
        for r in ordered:
            if wired_active and r.get("title") == "Wi-Fi Link Info":
                continue
            for iss in r.get("issues") or []:
                if iss.get("severity") == target_sev:
                    primary_issue = iss.get("description")
                    primary_title = r.get("title")
                    primary_severity = target_sev
                    break
            if primary_issue:
                break
        if primary_issue:
            break

    actions = []
    seen_action_labels = set()
    for r in ordered:
        if wired_active and r.get("title") == "Wi-Fi Link Info":
            continue
        for act in r.get("actions") or []:
            lbl = act.get("label")
            if lbl and lbl not in seen_action_labels:
                seen_action_labels.add(lbl)
                actions.append(act)

    nq_meta = (by_title.get("Network Quality Test") or {}).get("meta") or {}
    ping_meta = (by_title.get("Gateway + Internet Ping") or {}).get("meta") or {}
    measured_bw = nq_meta.get("downlink_mbps")
    measured_ul = nq_meta.get("uplink_mbps")
    measured_rtt = nq_meta.get("idle_ms") or ((ping_meta.get("inet_stats") or {}).get("avg"))
    measured_loaded = nq_meta.get("resp_ms")

    if primary_issue:
        short_issue = primary_issue.split(". ", 1)[0].rstrip(".")
        status = primary_severity
        headline = f"Primary bottleneck in {primary_title}: {short_issue}"
        detail = primary_issue
    else:
        status = "OK"
        perf_bits = []
        if measured_bw:
            perf_bits.append(f"{measured_bw:.0f} Mbps downlink")
        if nq_meta.get("resp_rating"):
            perf_bits.append(f"{nq_meta['resp_rating'].lower()} responsiveness")
        if measured_rtt:
            perf_bits.append(f"{measured_rtt:.1f} ms base RTT")
        perf_suffix = f" ({', '.join(perf_bits)})" if perf_bits else ""
        headline = f"No misconfigurations or physical bottlenecks detected across {len(report_dicts)} check{'s' if len(report_dicts) != 1 else ''}{perf_suffix}"
        detail = "Link negotiation, routing order, captive portal check, MTU, DNS lookup, and ICMP reachability are healthy."

    return {
        "status": status,
        "headline": headline,
        "detail": detail,
        "counts": counts,
        "actions": actions[:4],
        "measured_downlink_mbps": measured_bw,
        "measured_uplink_mbps": measured_ul,
        "measured_rtt_ms": measured_rtt,
        "measured_loaded_ms": measured_loaded,
    }


