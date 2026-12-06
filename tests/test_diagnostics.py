#!/usr/bin/env python3
"""
Unit tests for TCP Optimizer's diagnostic output parsers and bottleneck detectors.
"""

import sys
import unittest
from pathlib import Path

# Add project root to sys.path so we can import diagnostics directly (no Tk needed)
project_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(project_root))

from diagnostics import (
    DiagnosticReport,
    calculate_bdp_recommendation,
    calculate_sqm_recommendation,
    clean_cli_output,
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


class TestDiagnosticParsers(unittest.TestCase):

    # ------------------------------------------------------------------ #
    # Wi-Fi Parser Tests
    # ------------------------------------------------------------------ #
    def test_wifi_system_profiler_2ghz_bottleneck(self):
        sample = """
      Interfaces:
        en0:
          Card Type: Wi-Fi  (0x14E4, 0x4387)
          MAC Address: 1e:ea:1c:5c:ab:2a
          Status: Connected
          Current Network Information:
            Home_Network_2G:
              PHY Mode: 802.11n
              Channel: 1 (2GHz, 20MHz)
              Country Code: US
              Network Type: Infrastructure
              Security: WPA2/WPA3 Personal
              Signal / Noise: -64 dBm / -96 dBm
              Transmit Rate: 144
              MCS Index: 15
        """
        rep = parse_wifi_output(True, sample, "", "system_profiler SPAirPortDataType")
        self.assertEqual(rep.status, "WARNING")
        findings_dict = dict(rep.findings)
        self.assertEqual(findings_dict.get("Network Name (SSID)"), "Home_Network_2G")
        self.assertEqual(findings_dict.get("Wi-Fi Standard"), "802.11n")
        self.assertIn("144 Mbps", findings_dict.get("Transmit Rate", ""))
        self.assertIn("-64 dBm", findings_dict.get("Signal Strength", ""))

        issue_texts = " ".join(desc for _, desc in rep.issues)
        self.assertIn("2.4 GHz band", issue_texts)
        self.assertIn("802.11n", issue_texts)
        self.assertIn("144 Mbps", issue_texts)
        self.assertTrue(any("5 GHz" in r for r in rep.recommendations))

    def test_wifi_system_profiler_5ghz_healthy(self):
        sample = """
      Interfaces:
        en0:
          Card Type: Wi-Fi  (0x14E4, 0x4387)
          Status: Connected
          Current Network Information:
            FastOffice_5G:
              PHY Mode: 802.11ax
              Channel: 36 (5GHz, 80MHz)
              Security: WPA3 Personal
              Signal / Noise: -50 dBm / -95 dBm
              Transmit Rate: 1200
              MCS Index: 11
        """
        rep = parse_wifi_output(True, sample, "", "system_profiler SPAirPortDataType")
        self.assertEqual(rep.status, "OK")
        self.assertEqual(len(rep.issues), 0)
        findings_dict = dict(rep.findings)
        self.assertEqual(findings_dict.get("Network Name (SSID)"), "FastOffice_5G")
        self.assertEqual(findings_dict.get("Wi-Fi Standard"), "802.11ax")
        self.assertIn("1200 Mbps", findings_dict.get("Transmit Rate", ""))

    def test_wifi_scopes_to_current_network_and_handles_colons_and_redacted(self):
        sample = """
      Interfaces:
        en0:
          Status: Connected
          Current Network Information:
            My:Home:Net:
              PHY Mode: 802.11ax
              Channel: 149 (5GHz, 80MHz)
              Security: WPA3 Personal
              Signal / Noise: -55 dBm / -92 dBm
              Transmit Rate: 960
          Other Local Wi-Fi Networks:
            Neighbor_2G:
              PHY Mode: 802.11b/g/n
              Channel: 1 (2GHz, 20MHz)
              Signal / Noise: -88 dBm / -90 dBm
        """
        rep = parse_wifi_output(True, sample, "", "system_profiler SPAirPortDataType")
        self.assertEqual(rep.status, "OK")
        findings_dict = dict(rep.findings)
        self.assertEqual(findings_dict.get("Network Name (SSID)"), "My:Home:Net")
        self.assertIn("5 GHz", findings_dict.get("Channel & Band", ""))

        # Verify neighbor AP does not leak when current network lacks optional fields
        sample_redacted = """
      Interfaces:
        en0:
          Status: Connected
          Current Network Information:
            <redacted>:
              Channel: 36 (5GHz, 20MHz)
              Transmit Rate: 286
          Other Local Wi-Fi Networks:
            Neighbor_Legacy:
              PHY Mode: 802.11b/g/n
              Channel: 6 (2GHz, 20MHz)
        """
        rep_red = parse_wifi_output(True, sample_redacted, "", "system_profiler SPAirPortDataType")
        findings_red = dict(rep_red.findings)
        self.assertIn("Location Services", findings_red.get("Network Name (SSID)", ""))
        self.assertNotIn("Wi-Fi Standard", findings_red)
        # Should warn on narrow 20MHz on 5GHz, NOT on neighbor's 2.4 GHz
        issue_texts = " ".join(desc for _, desc in rep_red.issues)
        self.assertIn("20 MHz channel width on 5 GHz", issue_texts)
        self.assertNotIn("2.4 GHz", issue_texts)

    def test_wifi_airport_legacy_format(self):
        sample = """
agrCtlRSSI: -78
agrCtlNoise: -92
state: running
op mode: station
lastTxRate: 54
maxRate: 54
lastAssocStatus: 0
802.11 auth: open
link auth: none
BSSID: 00:11:22:33:44:55
SSID: Cafe_Guest
MCS: 7
channel: 6,20
        """
        rep = parse_wifi_output(True, sample, "", "airport -I")
        self.assertEqual(rep.status, "WARNING")
        findings_dict = dict(rep.findings)
        self.assertEqual(findings_dict.get("Network Name (SSID)"), "Cafe_Guest")
        self.assertIn("54 Mbps", findings_dict.get("Transmit Rate", ""))

        issue_texts = " ".join(desc for _, desc in rep.issues)
        self.assertIn("2.4 GHz", issue_texts)
        self.assertIn("Weak Wi-Fi signal", issue_texts)
        self.assertIn("Insecure Wi-Fi", issue_texts)

    def test_wifi_disconnected(self):
        sample = """
      Interfaces:
        en0:
          Card Type: Wi-Fi
          Status: Not Associated
        """
        rep = parse_wifi_output(True, sample, "", "system_profiler SPAirPortDataType")
        self.assertIn(rep.status, ("INFO", "WARNING"))
        self.assertTrue(any("not connected" in desc.lower() for _, desc in rep.issues))

    def test_wifi_command_failure(self):
        rep = parse_wifi_output(False, "", "device not found", "airport -I")
        self.assertEqual(rep.status, "ERROR")
        self.assertTrue(any("device not found" in desc for _, desc in rep.issues))

    # ------------------------------------------------------------------ #
    # Network Quality Parser Tests
    # ------------------------------------------------------------------ #
    def test_networkquality_bufferbloat_and_low_capacity_with_sysctl_correlation(self):
        sample = (
            "Downlink: capacity 0.000 Mbps\rDownlink: capacity 4.424 Mbps\n"
            "==== SUMMARY ====\n"
            "Uplink capacity: 31.836 Mbps\n"
            "Downlink capacity: 4.424 Mbps\n"
            "Responsiveness: Low (679.367 milliseconds | 88 RPM)\n"
            "Idle Latency: 24.318 milliseconds | 2467 RPM\n"
        )
        rep = parse_networkquality_output(
            True,
            sample,
            "",
            "networkQuality -v",
            sysctls={"net.inet.tcp.delayed_ack": "3", "net.inet.tcp.win_scale_factor": "0"},
        )
        self.assertEqual(rep.status, "WARNING")
        self.assertNotIn("\r", rep.raw)
        self.assertNotIn("0.000 Mbps", rep.raw)

        findings_dict = dict(rep.findings)
        self.assertEqual(findings_dict.get("Downlink Speed"), "4.42 Mbps")
        self.assertEqual(findings_dict.get("Uplink Speed"), "31.84 Mbps")
        self.assertIn("88 RPM", findings_dict.get("Responsiveness", ""))
        self.assertIn("679.4 ms", findings_dict.get("Responsiveness", ""))
        self.assertIn("+655.0 ms", findings_dict.get("Bufferbloat Delta", ""))

        issue_texts = " ".join(desc for _, desc in rep.issues)
        self.assertIn("Bufferbloat Detected", issue_texts)
        self.assertIn("Low Downlink Capacity", issue_texts)
        self.assertIn("Window Scaling is disabled", issue_texts)
        self.assertTrue(any("Smart Queue Management" in r for r in rep.recommendations))
        self.assertTrue(any("delayed_ack is 3" in r for r in rep.recommendations))

    def test_networkquality_partial_output_on_timeout(self):
        partial = "Downlink: capacity 42.500 Mbps, responsiveness 110 RPM - Uplink: capacity 15.200 Mbps, responsiveness 110 RPM"
        rep = parse_networkquality_output(False, partial, "Command timed out after 60s", "networkQuality -v")
        self.assertEqual(rep.status, "WARNING")
        findings_dict = dict(rep.findings)
        self.assertEqual(findings_dict.get("Downlink Speed"), "42.50 Mbps")
        self.assertEqual(findings_dict.get("Uplink Speed"), "15.20 Mbps")
        self.assertTrue(any("timed out before completion" in desc for _, desc in rep.issues))

    def test_networkquality_optimal_gigabit(self):
        sample = """
==== SUMMARY ====
Uplink capacity: 540.210 Mbps
Downlink capacity: 924.500 Mbps
Responsiveness: High (15.200 milliseconds | 3947 RPM)
Idle Latency: 11.400 milliseconds | 5263 RPM
        """
        rep = parse_networkquality_output(True, sample, "", "networkQuality -v")
        self.assertEqual(rep.status, "OK")
        self.assertEqual(len(rep.issues), 0)
        findings_dict = dict(rep.findings)
        self.assertEqual(findings_dict.get("Downlink Speed"), "924.50 Mbps")
        self.assertIn("High", findings_dict.get("Responsiveness", ""))

    def test_networkquality_verbose_multiline(self):
        sample = """
==== Verbose Results ====
---
Capacity:
---
   Uplink capacity: 45.120 Mbps
   Downlink capacity: 120.450 Mbps
---
Latency:
---
   Idle Latency:
      2400 RPM (25.000 milliseconds)
   Responsiveness: Low
      85 RPM (705.882 milliseconds)
---
Transport-layer info:
---
    ECN Disabled: 100%, L4S Disabled: 100%
---
Other Info:
---
   Test Endpoint: edge-server.apple.com
   Interface: en0
        """
        rep = parse_networkquality_output(True, sample, "", "networkQuality -v")
        self.assertEqual(rep.status, "WARNING")
        findings_dict = dict(rep.findings)
        self.assertEqual(findings_dict.get("Downlink Speed"), "120.45 Mbps")
        self.assertIn("85 RPM", findings_dict.get("Responsiveness", ""))
        self.assertEqual(findings_dict.get("Test Endpoint"), "edge-server.apple.com")
        self.assertEqual(findings_dict.get("Tested Interface"), "en0")

    def test_networkquality_not_found_old_macos(self):
        rep = parse_networkquality_output(False, "", "networkQuality: command not found", "networkQuality -v")
        self.assertEqual(rep.status, "INFO")
        self.assertTrue(any("Monterey" in desc for _, desc in rep.issues))

    # ------------------------------------------------------------------ #
    # Ifconfig Parser Tests
    # ------------------------------------------------------------------ #
    def test_ifconfig_normal_gigabit(self):
        sample = """
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether a0:b1:c2:d3:e4:f5
	inet 192.168.1.150 netmask 0xffffff00 broadcast 192.168.1.255
	media: autoselect (1000baseT <full-duplex>)
	status: active
en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	media: none
	status: inactive
        """
        rep = parse_ifconfig_output(True, sample, "", "ifconfig")
        self.assertEqual(rep.status, "OK")
        self.assertEqual(len(rep.issues), 0)
        findings_dict = dict(rep.findings)
        self.assertIn("Interface en0", findings_dict)
        self.assertIn("1000baseT", findings_dict["Interface en0"])
        self.assertIn("192.168.1.150", findings_dict["Interface en0"])

    def test_ifconfig_100basetx_bottleneck(self):
        sample = """
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.1.150 netmask 0xffffff00 broadcast 192.168.1.255
	media: autoselect (100baseTX <full-duplex>)
	status: active
        """
        rep = parse_ifconfig_output(True, sample, "", "ifconfig")
        self.assertEqual(rep.status, "WARNING")
        issue_texts = " ".join(desc for _, desc in rep.issues)
        self.assertIn("100baseTX", issue_texts)
        self.assertIn("94 Mbps", issue_texts)
        self.assertTrue(any("Cat5e" in r or "Cat6" in r for r in rep.recommendations))

    def test_ifconfig_half_duplex_error(self):
        sample = """
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.1.150 netmask 0xffffff00 broadcast 192.168.1.255
	media: autoselect (1000baseT <half-duplex>)
	status: active
        """
        rep = parse_ifconfig_output(True, sample, "", "ifconfig")
        self.assertEqual(rep.status, "ERROR")
        issue_texts = " ".join(desc for _, desc in rep.issues)
        self.assertIn("half-duplex", issue_texts.lower())

    def test_ifconfig_apipa_dhcp_failure(self):
        sample = """
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 169.254.42.12 netmask 0xffff0000 broadcast 169.254.255.255
	status: active
        """
        rep = parse_ifconfig_output(True, sample, "", "ifconfig")
        self.assertEqual(rep.status, "ERROR")
        issue_texts = " ".join(desc for _, desc in rep.issues)
        self.assertIn("Self-assigned IP", issue_texts)
        self.assertIn("DHCP", issue_texts)

    def test_ifconfig_substandard_mtu_with_sysctl_correlation(self):
        sample = """
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1400
	inet 10.0.0.5 netmask 0xffffff00 broadcast 10.0.0.255
	media: autoselect
	status: active
        """
        rep = parse_ifconfig_output(
            True,
            sample,
            "",
            "ifconfig",
            sysctls={"net.inet.tcp.mssdflt": "1460"},
        )
        self.assertEqual(rep.status, "WARNING")
        issue_texts = " ".join(desc for _, desc in rep.issues)
        self.assertIn("Sub-standard MTU (1400 bytes)", issue_texts)
        self.assertIn("mssdflt=1460 exceeds MTU-40 (1360)", issue_texts)

    def test_ifconfig_vpn_tunnels(self):
        sample = """
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 10.0.0.5 netmask 0xffffff00 broadcast 10.0.0.255
	status: active
utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
	inet 10.8.0.2 --> 10.8.0.1 netmask 0xffffffff
utun1: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
	inet6 fe80::1%utun1 prefixlen 64
        """
        rep = parse_ifconfig_output(True, sample, "", "ifconfig")
        self.assertEqual(rep.status, "OK")
        findings_dict = dict(rep.findings)
        self.assertIn("Active VPN Tunnels", findings_dict)
        self.assertIn("utun0", findings_dict["Active VPN Tunnels"])

    # ------------------------------------------------------------------ #
    # DNS Parser Tests
    # ------------------------------------------------------------------ #
    def test_dns_dig_fast(self):
        sample = """
; <<>> DiG 9.10.6 <<>> example.com
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12345
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; ANSWER SECTION:
example.com.		300	IN	A	93.184.215.14

;; Query time: 8 msec
;; SERVER: 1.1.1.1#53(1.1.1.1)
        """
        rep = parse_dns_output(True, sample, "", "dig example.com")
        self.assertEqual(rep.status, "OK")
        findings_dict = dict(rep.findings)
        self.assertIn("8 ms", findings_dict.get("Query Latency", ""))
        self.assertEqual(findings_dict.get("Response Status"), "NOERROR")
        self.assertIn("1.1.1.1", findings_dict.get("DNS Resolver", ""))
        self.assertIn("93.184.215.14", findings_dict.get("Resolved Addresses", ""))

    def test_dns_dig_slow_latency_and_comparison_and_scutil(self):
        sample = """
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12345
;; ANSWER SECTION:
example.com.		300	IN	A	93.184.215.14
;; Query time: 240 msec
;; SERVER: 192.168.1.1#53(192.168.1.1)
        """
        comp_sample = """
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 54321
;; Query time: 11 msec
;; SERVER: 1.1.1.1#53(1.1.1.1)
        """
        scutil_sample = """
resolver #1
  search domain[0] : home.arpa
  nameserver[0] : 192.168.1.1
        """
        rep = parse_dns_output(
            True,
            sample,
            "",
            "dig example.com",
            comparison_ok=True,
            comparison_out=comp_sample,
            scutil_out=scutil_sample,
        )
        self.assertEqual(rep.status, "WARNING")
        findings_dict = dict(rep.findings)
        self.assertEqual(findings_dict.get("Cloudflare 1.1.1.1"), "11 ms (direct comparison)")
        self.assertEqual(findings_dict.get("Configured Resolvers"), "192.168.1.1")
        self.assertEqual(findings_dict.get("Search Domains"), "home.arpa")
        issue_texts = " ".join(desc for _, desc in rep.issues)
        self.assertIn("Slow DNS Resolution (240 ms)", issue_texts)
        self.assertIn("significantly slower than direct 1.1.1.1", issue_texts)
        self.assertTrue(any("Cloudflare" in r or "Google" in r for r in rep.recommendations))

    def test_dns_dig_servfail(self):
        sample = """
;; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 12345
;; Query time: 100 msec
;; SERVER: 8.8.8.8#53(8.8.8.8)
        """
        rep = parse_dns_output(True, sample, "", "dig example.com")
        self.assertEqual(rep.status, "ERROR")
        issue_texts = " ".join(desc for _, desc in rep.issues)
        self.assertIn("SERVFAIL", issue_texts)

    def test_dns_nslookup_fallback_with_elapsed_ms(self):
        sample = """
Server:		192.168.1.1
Address:	192.168.1.1#53

Non-authoritative answer:
Name:	example.com
Address: 93.184.215.14
        """
        rep = parse_dns_output(True, sample, "", "nslookup example.com", elapsed_ms=18.4)
        self.assertEqual(rep.status, "OK")
        findings_dict = dict(rep.findings)
        self.assertIn("18 ms", findings_dict.get("Query Latency", ""))
        self.assertIn("192.168.1.1", findings_dict.get("DNS Resolver", ""))
        self.assertIn("93.184.215.14", findings_dict.get("Resolved Addresses", ""))

    # ------------------------------------------------------------------ #
    # Gateway + Internet Ping Parser Tests
    # ------------------------------------------------------------------ #
    def test_extract_default_gateway_and_ping_healthy(self):
        route_out = """
   route to: default
destination: default
    gateway: 192.168.8.1
  interface: en0
        """
        gw, iface = extract_default_gateway(route_out)
        self.assertEqual(gw, "192.168.8.1")
        self.assertEqual(iface, "en0")

        gw_ping = """
--- 192.168.8.1 ping statistics ---
6 packets transmitted, 6 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 1.100/2.300/4.200/1.050 ms
        """
        inet_ping = """
--- 1.1.1.1 ping statistics ---
6 packets transmitted, 6 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 10.200/14.500/19.800/3.100 ms
        """
        rep = parse_ping_output(gw, iface, True, gw_ping, "", True, inet_ping, "")
        self.assertEqual(rep.status, "OK")
        self.assertEqual(len(rep.issues), 0)

    def test_ping_local_vs_upstream_loss(self):
        gw_ping_clean = """
--- 192.168.8.1 ping statistics ---
6 packets transmitted, 6 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 1.0/2.0/3.0/0.5 ms
        """
        inet_ping_loss = """
--- 1.1.1.1 ping statistics ---
6 packets transmitted, 4 packets received, 33.3% packet loss
round-trip min/avg/max/stddev = 12.0/18.0/25.0/4.0 ms
        """
        rep_upstream = parse_ping_output("192.168.8.1", "en0", True, gw_ping_clean, "", True, inet_ping_loss, "")
        self.assertEqual(rep_upstream.status, "WARNING")
        self.assertIn("Upstream Packet Loss", " ".join(d for _, d in rep_upstream.issues))

        gw_ping_loss = """
--- 192.168.8.1 ping statistics ---
6 packets transmitted, 4 packets received, 33.3% packet loss
round-trip min/avg/max/stddev = 2.0/15.0/40.0/12.0 ms
        """
        rep_local = parse_ping_output("192.168.8.1", "en0", True, gw_ping_loss, "", True, inet_ping_loss, "")
        self.assertEqual(rep_local.status, "ERROR")
        self.assertIn("Local Packet Loss to Gateway", " ".join(d for _, d in rep_local.issues))

    # ------------------------------------------------------------------ #
    # TCP + Socket Stats Parser Tests
    # ------------------------------------------------------------------ #
    def test_tcp_stats_unprivileged_and_interface_errors_and_queue_backpressure(self):
        netstat_in = """
Name       Mtu   Network       Address            Ipkts Ierrs    Opkts Oerrs  Coll
lo0        16384 <Link#1>                         1000     0     1000     0     0
en0        1500  <Link#14>   0e:5f:3a:5c:4f:7f  500000     4   600000     1     2
        """
        netstat_s = """
tcp:
	0 data packet (0 byte)
	91 open TCP sockets
        """
        netstat_anv = """
Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat
tcp4       0 131072  192.168.8.187.50000    1.1.1.1.443            ESTABLISHED         1000         2000  262144 1048576
        """
        rep = parse_tcp_stats_output(
            True, netstat_in, "",
            True, netstat_s, "",
            True, netstat_anv, "",
            sysctls={"net.inet.tcp.win_scale_factor": "6"},
        )
        self.assertEqual(rep.status, "WARNING")
        findings_dict = dict(rep.findings)
        self.assertEqual(findings_dict.get("Open TCP Sockets"), "91")
        self.assertIn("Restricted", findings_dict.get("Kernel TCP Counters", ""))
        self.assertIn("1,048,576 B", findings_dict.get("Observed Auto-Buffers", ""))

        issue_texts = " ".join(d for _, d in rep.issues)
        self.assertIn("Hardware/Link Errors on en0", issue_texts)
        self.assertIn("Recv-Q/Send-Q", issue_texts)

    def test_tcp_stats_populated_retransmissions(self):
        netstat_in = """
Name       Mtu   Network       Address            Ipkts Ierrs    Opkts Oerrs  Coll
en0        1500  <Link#14>   0e:5f:3a:5c:4f:7f   10000     0    10000     0     0
        """
        netstat_s = """
tcp:
	1000 data packets (1000000 bytes)
	50 data packets (50000 bytes) retransmitted
	12 out-of-order packets
	30 duplicate acks
	15 open TCP sockets
        """
        rep = parse_tcp_stats_output(True, netstat_in, "", True, netstat_s, "", True, "", "")
        self.assertEqual(rep.status, "WARNING")
        issue_texts = " ".join(d for _, d in rep.issues)
        self.assertIn("5.00%", issue_texts)

    # ------------------------------------------------------------------ #
    # Formatter & Clean Helper Tests
    # ------------------------------------------------------------------ #
    def test_clean_cli_output_resolves_carriage_returns(self):
        raw = "step 1\rstep 2\rfinal step\nnext line"
        self.assertEqual(clean_cli_output(raw), "final step\nnext line")

    def test_report_format_text_includes_sections_and_raw_toggle(self):
        raw_cmd_output = "raw output line 1\nraw output line 2"
        rep = DiagnosticReport(
            title="Sample Test",
            status="WARNING",
            summary="Potential bottleneck detected.",
            findings=[("Key1", "Val1"), ("Key2", "Val2")],
            issues=[("WARNING", "Bottleneck issue occurred.")],
            recommendations=["Try fixing setting X."],
            raw=raw_cmd_output,
        )
        formatted = rep.format_text(cmd="sample_tool -v", include_raw=True)
        self.assertIn("Diagnostic Report: Sample Test", formatted)
        self.assertIn("Status: [WARNING] Potential bottleneck detected.", formatted)
        self.assertIn("Key1                  : Val1", formatted)
        self.assertIn("- [WARNING] Bottleneck issue occurred.", formatted)
        self.assertIn("-> Try fixing setting X.", formatted)
        self.assertIn("Raw CLI Output (sample_tool -v)", formatted)
        self.assertIn(raw_cmd_output, formatted)

        no_raw = rep.format_text(cmd="sample_tool -v", include_raw=False)
        self.assertNotIn("Raw CLI Output", no_raw)
        self.assertNotIn(raw_cmd_output, no_raw)

    # ------------------------------------------------------------------ #
    # Audit Regression Tests
    # ------------------------------------------------------------------ #
    def test_wifi_6ghz_low_channel_not_flagged_as_2ghz(self):
        sample = """
      Interfaces:
        en0:
          Status: Connected
          Current Network Information:
            Home_6E:
              PHY Mode: 802.11ax
              Channel: 5 (6GHz, 160MHz)
              Security: WPA3 Personal
              Signal / Noise: -52 dBm / -94 dBm
              Transmit Rate: 2400
        """
        rep = parse_wifi_output(True, sample, "", "system_profiler SPAirPortDataType")
        self.assertEqual(rep.status, "OK")
        self.assertEqual(len(rep.issues), 0)
        self.assertIn("6 GHz", dict(rep.findings).get("Channel & Band", ""))

    def test_wifi_airport_negative_offset_and_connected_empty_block(self):
        sample_airport = """
agrCtlRSSI: -58
agrCtlNoise: -92
state: running
lastTxRate: 866
SSID: Studio_5G
channel: 44,-1
        """
        rep = parse_wifi_output(True, sample_airport, "", "airport -I")
        self.assertEqual(rep.status, "OK")
        self.assertNotIn("-1MHz", dict(rep.findings).get("Channel & Band", ""))

        sample_empty_connected = """
      Interfaces:
        en0:
          Status: Connected
        """
        rep_empty = parse_wifi_output(True, sample_empty_connected, "", "system_profiler SPAirPortDataType")
        self.assertEqual(rep_empty.status, "INFO")

    def test_networkquality_high_idle_latency_sets_warning_status(self):
        sample = """
==== SUMMARY ====
Uplink capacity: 100.000 Mbps
Downlink capacity: 250.000 Mbps
Responsiveness: High (45.000 milliseconds | 1333 RPM)
Idle Latency: 110.500 milliseconds | 543 RPM
        """
        rep = parse_networkquality_output(True, sample, "", "networkQuality -v")
        self.assertEqual(rep.status, "WARNING")
        self.assertTrue(any("High Base Latency" in desc for _, desc in rep.issues))

    def test_ifconfig_separates_apple_p2p_and_detects_ipv6_only_vpn(self):
        sample = """
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.1.50 netmask 0xffffff00 broadcast 192.168.1.255
	inet6 2600:1234::5 prefixlen 64 autoconf secured
	status: active
awdl0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet6 fe80::1%awdl0 prefixlen 64 scopeid 0x10
	status: active
utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
	inet6 fd00:1234::2 prefixlen 64
        """
        rep = parse_ifconfig_output(True, sample, "", "ifconfig")
        self.assertEqual(rep.status, "OK")
        self.assertIn("1 active primary interface", rep.summary)
        findings_dict = dict(rep.findings)
        self.assertIn("2600:1234::5", findings_dict.get("Interface en0", ""))
        self.assertIn("awdl0", findings_dict.get("Apple P2P/Internal", ""))
        self.assertIn("utun5", findings_dict.get("Active VPN Tunnels", ""))

    def test_dns_failed_primary_still_reports_1111_comparison_and_nslookup_ips(self):
        comp_sample = """
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1
;; Query time: 12 msec
;; SERVER: 1.1.1.1#53(1.1.1.1)
        """
        rep_fail = parse_dns_output(
            False, "", "connection timed out", "dig example.com",
            comparison_ok=True, comparison_out=comp_sample,
        )
        self.assertEqual(rep_fail.status, "ERROR")
        issue_texts = " ".join(d for _, d in rep_fail.issues)
        self.assertIn("direct query to 1.1.1.1 succeeded", issue_texts)

        nslookup_sample = """
Server:		1.1.1.1
Address:	1.1.1.1#53

Non-authoritative answer:
Name:	example.com
Address: 1.1.1.10
Address: 2606:2800:220:1:248:1893:25c8:1946
        """
        rep_ns = parse_dns_output(True, nslookup_sample, "", "nslookup example.com", elapsed_ms=10.0)
        resolved = dict(rep_ns.findings).get("Resolved Addresses", "")
        self.assertIn("1.1.1.10", resolved)
        self.assertIn("2606:2800:220:1:248:1893:25c8:1946", resolved)

    def test_tcp_stats_ignores_listen_socket_backlog_for_backpressure(self):
        netstat_in = """
Name       Mtu   Network       Address            Ipkts Ierrs    Opkts Oerrs  Coll
en0        1500  <Link#14>   0e:5f:3a:5c:4f:7f  100000     0   100000     0     0
        """
        netstat_anv = """
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat
tcp4       0 131072  127.0.0.1.8080         *.*                    LISTEN                 0            0  262144  262144
        """
        rep = parse_tcp_stats_output(True, netstat_in, "", True, "", "", True, netstat_anv, "")
        self.assertEqual(rep.status, "OK")
        self.assertEqual(len(rep.issues), 0)

    # ------------------------------------------------------------------ #
    # Service Order, PMTUD & Benchmark Tests
    # ------------------------------------------------------------------ #
    def test_service_order_detects_wifi_above_active_ethernet_and_proxies(self):
        svc_out = """
An asterisk (*) denotes that a network service is disabled.
(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(2) USB 10/100/1000 LAN
(Hardware Port: USB 10/100/1000 LAN, Device: en8)

(*) Disabled Service
(Hardware Port: Ethernet, Device: en9)
        """
        services = parse_network_services(svc_out)
        self.assertEqual(len(services), 3)
        self.assertTrue(services[0]["enabled"])
        self.assertFalse(services[2]["enabled"])

        ifconfig_out = """
en0: flags=8863<UP> mtu 1500
	status: active
en8: flags=8863<UP> mtu 1500
	inet 192.168.1.25 netmask 0xffffff00
	status: active
        """
        proxy_out = "<dictionary> {\n  HTTPEnable : 1\n  SOCKSEnable : 0\n}"
        nc_out = '* (Connected)   1234 VPN "WorkVPN" [VPN]'
        rep = parse_service_order_output(
            True, svc_out, "",
            ifconfig_out=ifconfig_out,
            proxy_out=proxy_out,
            nc_out=nc_out,
        )
        self.assertEqual(rep.status, "WARNING")
        issue_texts = " ".join(d for _, d in rep.issues)
        self.assertIn("Wi-Fi is prioritized ahead of active wired interface", issue_texts)
        self.assertIn("HTTP Proxy", dict(rep.findings).get("Active System Proxies", ""))
        self.assertIn("WorkVPN", dict(rep.findings).get("Connected VPNs", ""))

    def test_pmtud_full_and_constrained(self):
        rep_ok = parse_pmtud_output([(1472, True, "ok", "")], target="1.1.1.1")
        self.assertEqual(rep_ok.status, "OK")
        self.assertIn("1500 bytes", dict(rep_ok.findings).get("Discovered Path MTU", ""))

        rep_low = parse_pmtud_output(
            [(1472, False, "", "frag"), (1392, True, "ok", ""), (1420, False, "", "frag")],
            target="1.1.1.1",
            sysctls={"net.inet.tcp.mssdflt": "1460"},
        )
        self.assertEqual(rep_low.status, "WARNING")
        self.assertIn("1420 bytes", dict(rep_low.findings).get("Discovered Path MTU", ""))
        issue_texts = " ".join(d for _, d in rep_low.issues)
        self.assertIn("constrained to 1420 bytes", issue_texts)
        self.assertIn("mssdflt=1460 exceeds discovered optimal MSS (1380)", issue_texts)

    def test_benchmark_extraction_and_comparison(self):
        before = extract_benchmark_metrics(
            nq_ok=True,
            nq_out="Downlink capacity: 120.000 Mbps\nUplink capacity: 25.000 Mbps\nResponsiveness: Low (350.000 milliseconds | 171 RPM)\nIdle Latency: 25.000 milliseconds | 2400 RPM",
            dns_ok=True,
            dns_out=";; Query time: 180 msec",
        )
        after = extract_benchmark_metrics(
            nq_ok=True,
            nq_out="Downlink capacity: 320.000 Mbps\nUplink capacity: 45.000 Mbps\nResponsiveness: High (40.000 milliseconds | 1500 RPM)\nIdle Latency: 20.000 milliseconds | 3000 RPM",
            dns_ok=True,
            dns_out=";; Query time: 12 msec",
        )
        rep = compare_benchmarks(before, after)
        self.assertEqual(rep.status, "OK")
        self.assertIn("Measured improvement", rep.summary)
        self.assertIn("IMPROVED", dict(rep.findings).get("DNS Latency", ""))
        self.assertTrue(len(rep.meta.get("deltas", [])) >= 4)
        dns_delta = next(d for d in rep.meta["deltas"] if d["key"] == "dns_ms")
        self.assertEqual(dns_delta["status"], "improved")
        self.assertEqual(dns_delta["before"], 180.0)
        self.assertEqual(dns_delta["after"], 12.0)

        human_base = dict(format_benchmark_findings(before))
        self.assertEqual(human_base.get("Downlink Capacity"), "120.00 Mbps")
        self.assertEqual(human_base.get("Responsiveness"), "171 RPM")
        self.assertIn("Downlink Capacity", format_benchmark_raw(before, label="Baseline"))

    def test_structured_remediation_actions_on_bottlenecks(self):
        # 1. Service priority action
        svc_out = "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n(2) USB LAN\n(Hardware Port: USB LAN, Device: en8)\n"
        if_out = "en0: flags=8863<UP> mtu 1500\n\tstatus: active\nen8: flags=8863<UP> mtu 1500\n\tinet 192.168.1.9\n\tstatus: active\n"
        rep_svc = parse_service_order_output(True, svc_out, "", ifconfig_out=if_out)
        self.assertEqual([a["id"] for a in rep_svc.actions], ["prioritize_ethernet"])

        # 2. PMTUD action
        rep_mtu = parse_pmtud_output([(1472, False, "", "frag"), (1392, True, "ok", "")], target="1.1.1.1")
        self.assertEqual(rep_mtu.actions[0]["id"], "set_mtu")
        self.assertEqual(rep_mtu.actions[0]["mtu"], 1420)

        # 3. TCP stats window scaling action
        rep_tcp = parse_tcp_stats_output(
            True, "Name Mtu Network Address Ipkts Ierrs Opkts Oerrs Coll\nen0 1500 <Link#1> aa 10 0 10 0 0", "",
            True, "", "", True, "", "",
            sysctls={"net.inet.tcp.win_scale_factor": "0"},
        )
        self.assertEqual(rep_tcp.actions[0]["id"], "apply_preset")
        self.assertEqual(rep_tcp.actions[0]["preset"], "Balanced Gigabit")

    # ------------------------------------------------------------------ #
    # v2.1.0 Audit Tests: IPv6 ping6, BDP Advisor & Root-Cause Synthesis
    # ------------------------------------------------------------------ #
    def test_ping6_hyphenated_std_dev_parsing(self):
        gw_ping6 = """
--- fe80::1%en0 ping6 statistics ---
5 packets transmitted, 5 packets received, 0.0% packet loss
round-trip min/avg/max/std-dev = 1.120/2.450/4.800/0.950 ms
        """
        inet_ping = """
--- 1.1.1.1 ping statistics ---
5 packets transmitted, 5 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 9.500/11.200/14.000/1.300 ms
        """
        rep = parse_ping_output("fe80::1", "en0", True, gw_ping6, "", True, inet_ping, "")
        self.assertEqual(rep.status, "OK")
        gw_stats = rep.meta.get("gw_stats") or {}
        self.assertAlmostEqual(gw_stats.get("avg"), 2.45)
        self.assertAlmostEqual(gw_stats.get("stddev"), 0.95)
        findings_dict = dict(rep.findings)
        self.assertIn("avg 2.5 ms", findings_dict.get("Gateway Ping", ""))
        self.assertIn("jitter/stddev 0.9 ms", findings_dict.get("Gateway Ping", ""))

        bench = extract_benchmark_metrics(gw_ping_ok=True, gw_ping_out=gw_ping6)
        self.assertAlmostEqual(bench.get("gw_avg_ms"), 2.45)
        self.assertAlmostEqual(bench.get("gw_jitter_ms"), 0.95)

    def test_calculate_bdp_recommendation_tiers(self):
        low = calculate_bdp_recommendation(100, 15)
        self.assertEqual(low["bdp_bytes"], 187500)
        self.assertEqual(low["recommended"]["net.inet.tcp.autorcvbufmax"], 4194304)
        self.assertEqual(low["recommended"]["kern.ipc.maxsockbuf"], 8388608)
        self.assertGreaterEqual(65535 << low["recommended"]["net.inet.tcp.win_scale_factor"], 4194304)

        gig = calculate_bdp_recommendation(1000, 30)
        self.assertEqual(gig["bdp_bytes"], 3750000)
        self.assertEqual(gig["recommended"]["net.inet.tcp.autorcvbufmax"], 8388608)
        self.assertEqual(gig["recommended"]["kern.ipc.maxsockbuf"], 16777216)
        self.assertEqual(gig["recommended"]["net.inet.tcp.sendspace"], 262144)

        multigig = calculate_bdp_recommendation(2500, 40)
        self.assertEqual(multigig["bdp_bytes"], 12500000)
        self.assertEqual(multigig["recommended"]["net.inet.tcp.autorcvbufmax"], 16777216)
        self.assertEqual(multigig["recommended"]["kern.ipc.maxsockbuf"], 33554432)
        self.assertEqual(multigig["recommended"]["net.inet.tcp.sendspace"], 524288)
        self.assertEqual(multigig["recommended"]["net.inet.udp.recvspace"], 4194304)

    def test_synthesize_diagnostics_wired_wifi_suppression_and_osi_priority(self):
        # 1. Docked/Desktop Mac on healthy Ethernet with Wi-Fi disconnected -> OK (no false warning)
        wired_reports = [
            {
                "title": "Gateway + Internet Ping",
                "status": "OK",
                "summary": "Local gateway and upstream internet reachability are healthy.",
                "issues": [],
                "actions": [],
                "meta": {"inet_stats": {"avg": 11.4}},
            },
            {
                "title": "Wi-Fi Link Info",
                "status": "WARNING",
                "summary": "Wi-Fi is not connected to any network.",
                "issues": [{"severity": "WARNING", "description": "Wi-Fi is not connected."}],
                "actions": [],
                "meta": {},
            },
        ]
        syn_ok = synthesize_diagnostics(wired_reports)
        self.assertEqual(syn_ok["status"], "OK")
        self.assertEqual(syn_ok["counts"]["warning"], 0)
        self.assertAlmostEqual(syn_ok["measured_rtt_ms"], 11.4)

        # 2. Physical link bottleneck prioritized ahead of downstream TCP stack warning + deduplicated actions
        layered_reports = [
            {
                "title": "TCP Stack + Interface Stats",
                "status": "WARNING",
                "summary": "Window scaling warning.",
                "issues": [{"severity": "WARNING", "description": "TCP window scaling is disabled."}],
                "actions": [{"id": "apply_preset", "label": "Fix action"}],
            },
            {
                "title": "Interfaces + MTU",
                "status": "WARNING",
                "summary": "Fast Ethernet cap.",
                "issues": [{"severity": "WARNING", "description": "100baseTX link caps speed at 94 Mbps. Check Ethernet cable."}],
                "actions": [{"id": "renew_dhcp", "label": "Fix action"}],
            },
        ]
        syn_warn = synthesize_diagnostics(layered_reports)
        self.assertEqual(syn_warn["status"], "WARNING")
        self.assertIn("Interfaces + MTU", syn_warn["headline"])
        self.assertIn("100baseTX", syn_warn["headline"])
        self.assertEqual(len(syn_warn["actions"]), 1)

    # ------------------------------------------------------------------ #
    # v2.2.0 Tests: Router SQM, Captive Portal & Hop-by-Hop Traceroute
    # ------------------------------------------------------------------ #
    def test_calculate_sqm_recommendation_grades_and_framing(self):
        clean = calculate_sqm_recommendation(500, 50, idle_ms=12.0, loaded_ms=20.0, link_type="ethernet")
        self.assertEqual(clean["severity"], "minimal")
        self.assertEqual(clean["download_shaper_mbps"], 450.0)
        self.assertEqual(clean["upload_shaper_mbps"], 45.0)
        self.assertEqual(clean["overhead_bytes"], 44)
        self.assertEqual(clean["cake_keyword"], "ethernet")

        severe_cable = calculate_sqm_recommendation(300, 20, idle_ms=15.0, loaded_ms=340.0, link_type="docsis")
        self.assertEqual(severe_cable["severity"], "severe")
        self.assertEqual(severe_cable["download_shaper_mbps"], 255.0)  # 85% ceiling for severe bloat
        self.assertEqual(severe_cable["upload_shaper_mbps"], 17.0)
        self.assertEqual(severe_cable["overhead_bytes"], 18)
        self.assertEqual(severe_cable["cake_keyword"], "docsis")

    def test_captive_portal_parser_clean_redirect_and_static_dns_block(self):
        # 1. Unrestricted Apple CNA response
        ok_rep = parse_captive_portal_output(
            200,
            "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>",
            headers={"Content-Type": "text/html"},
            static_dns=["1.1.1.1"],
            elapsed_ms=42.0,
        )
        self.assertEqual(ok_rep.status, "OK")
        self.assertFalse(ok_rep.meta["captive_detected"])

        # 2. Hotel HTTP 302 redirect while custom DNS is configured -> offers DHCP DNS bypass
        redir_rep = parse_captive_portal_output(
            302,
            "",
            headers={"Location": "http://wifi.hotel.example/login"},
            static_dns=["1.1.1.1", "1.0.0.1"],
        )
        self.assertEqual(redir_rep.status, "WARNING")
        self.assertTrue(redir_rep.meta["captive_detected"])
        self.assertEqual(redir_rep.meta["portal_url"], "http://wifi.hotel.example/login")
        self.assertEqual(redir_rep.actions[0]["id"], "set_dns")
        self.assertEqual(redir_rep.actions[0]["servers"], ["Empty"])

        # 3. DNS resolution blocked under static DNS -> warns about captive/firewall DNS block
        dns_blk = parse_captive_portal_output(
            None,
            err="nodename nor servname provided, or not known",
            static_dns=["8.8.8.8"],
        )
        self.assertEqual(dns_blk.status, "WARNING")
        self.assertTrue(dns_blk.meta.get("dns_suspect"))
        self.assertEqual(dns_blk.actions[0]["servers"], ["Empty"])

    def test_traceroute_parser_ignores_benign_transit_icmp_filtering_and_detects_persistent_loss(self):
        # 1. Intermediate Hop 3 drops ICMP TTL-expired (* * *), but final Hop 4 has 0% loss -> OK!
        benign_trace = """
traceroute to 1.1.1.1 (1.1.1.1), 16 hops max, 52 byte packets
 1  10.0.0.1  2.100 ms  1.900 ms  2.000 ms
 2  96.120.10.1  9.400 ms  10.100 ms  9.800 ms
 3  * * *
 4  1.1.1.1  12.200 ms  11.800 ms  12.000 ms
        """
        rep_ok = parse_traceroute_output(True, benign_trace, "", target="1.1.1.1")
        self.assertEqual(rep_ok.status, "OK")
        self.assertEqual(len(rep_ok.issues), 0)
        self.assertEqual(len(rep_ok.meta["hops"]), 4)
        self.assertEqual(rep_ok.meta["hops"][0]["zone"], "Local LAN")
        self.assertEqual(rep_ok.meta["hops"][2]["ip"], "*")
        self.assertEqual(rep_ok.meta["hops"][3]["zone"], "Destination")

        # 2. Real packet loss beginning at Hop 2 (ISP Access) and persisting through Destination
        lossy_trace = """
traceroute to 1.1.1.1 (1.1.1.1), 16 hops max, 52 byte packets
 1  192.168.1.1  1.800 ms  2.000 ms  1.900 ms
 2  96.120.10.1  14.000 ms  *  15.200 ms
 3  68.86.90.5  22.100 ms  *  *
 4  1.1.1.1  24.000 ms  *  25.000 ms
        """
        rep_loss = parse_traceroute_output(True, lossy_trace, "", target="1.1.1.1")
        self.assertIn(rep_loss.status, ("WARNING", "ERROR"))
        issue_text = " ".join(d for _, d in rep_loss.issues)
        self.assertIn("begins at Hop 2 (96.120.10.1 — ISP Access)", issue_text)

    # ------------------------------------------------------------------ #
    # v2.3.0 Tests: Per-Process Bandwidth & Retransmission Inspector
    # ------------------------------------------------------------------ #
    def test_nettop_parser_live_delta_dotted_names_upload_hog_and_retx(self):
        # Sample 1 -> Sample 2 (1 second apart):
        # - Dropbox.1842 uploads +1,250,000 B/s = 10.0 Mbps (upload hog >= 5 Mbps)
        # - io.tailscale.ip.50097 has 6.0% TCP retransmissions on 10 MB sent
        # - Safari.412 downloads +250,000 B/s = 2.0 Mbps (healthy)
        sample = "\n".join([
            ",bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx,",
            "Dropbox.1842,500000,10000000,0,0,10000,",
            "io.tailscale.ip.50097,2000000,10000000,0,0,600000,",
            "Safari.412,3000000,200000,0,0,0,",
            ",bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx,",
            "Dropbox.1842,520000,11250000,0,0,12000,",
            "io.tailscale.ip.50097,2010000,10050000,0,0,603000,",
            "Safari.412,3250000,210000,0,0,0,",
        ])
        rep = parse_nettop_output(True, sample, "", interval_sec=1.0, cmd="nettop -P -x -L 2 -s 1")
        self.assertEqual(rep.status, "WARNING")
        procs = rep.meta.get("processes", [])
        self.assertEqual(len(procs), 3)

        by_name = {p["name"]: p for p in procs}
        self.assertIn("io.tailscale.ip", by_name)
        self.assertEqual(by_name["io.tailscale.ip"]["pid"], 50097)
        self.assertAlmostEqual(by_name["Dropbox"]["up_mbps"], 10.0, places=1)
        self.assertAlmostEqual(by_name["Safari"]["down_mbps"], 2.0, places=1)
        self.assertGreaterEqual(by_name["io.tailscale.ip"]["retx_pct"], 5.0)

        issue_text = " ".join(desc for _, desc in rep.issues)
        self.assertIn("Dropbox", issue_text)
        self.assertIn("uploading", issue_text)
        self.assertIn("io.tailscale.ip", issue_text)
        self.assertIn("retransmission", issue_text)

        # Verify synthesis surfaces Local App Traffic (nettop) above TCP stack warnings
        syn = synthesize_diagnostics([
            {
                "title": "TCP Stack + Interface Stats",
                "status": "WARNING",
                "summary": "Stack note.",
                "issues": [{"severity": "WARNING", "description": "Minor stack warning."}],
            },
            rep.to_dict(),
        ])
        self.assertEqual(syn["status"], "WARNING")
        self.assertIn("Local App Traffic (nettop)", syn["headline"])

    def test_nettop_parser_quiet_link_is_healthy(self):
        sample = "\n".join([
            ",bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx,",
            "mDNSResponder.310,12000,8000,0,0,0,",
            ",bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx,",
            "mDNSResponder.310,12400,8200,0,0,0,",
        ])
        rep = parse_nettop_output(True, sample, "", interval_sec=1.0)
        self.assertEqual(rep.status, "OK")
        self.assertEqual(len(rep.issues), 0)


if __name__ == "__main__":
    unittest.main()
