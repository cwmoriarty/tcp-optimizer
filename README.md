# TCP Optimizer (macOS)

A zero-dependency macOS network diagnostic, remediation, and TCP/UDP kernel tuning tool.

Modern macOS auto-tunes TCP send and receive socket windows for most connections. When a connection feels slow or unstable, the bottleneck is usually physical Wi-Fi band/channel width, Ethernet link negotiation, router bufferbloat, DNS lookup delay, or a constrained VPN/PPPoE MTU rather than kernel buffer limits. TCP Optimizer isolates the actual bottleneck first, offers one-click fixes with automatic rollback snapshots, and lets you tune and benchmark `sysctl` parameters when kernel limits apply.

## Features

- **Overview, Menu Bar Companion & 24-Hour Incident Log** — 4-hop live path strip (`This Mac` → `Local gateway` → `Internet` → `DNS resolver`), optional 2-second ICMP round-trip, jitter, and loss waveform monitor, a 24-hour outage and latency incident log (`~/.config/tcp-optimizer/incidents.json`) with ISP Markdown export, live `sysctl` comparison table, and a native macOS `NSStatusItem` menu bar companion with optional `UNUserNotificationCenter` dropout banners.
- **Diagnostics, Local App Traffic & Hop-by-Hop Pinpointing** — Runs fast link, interface/MTU, service priority, per-process live bandwidth and TCP retransmission inspection (`nettop`), captive portal, DNS, gateway/internet ping, Path MTU Discovery (`ping -D`), and `netstat` socket checks concurrently into fixed display slots first, followed by `networkQuality -v` saturation testing. Includes an on-demand MTR-style **Route Hops (`traceroute -n`)** table that separates benign transit ICMP rate-limiting from persistent packet loss, plus an **Executive Path Diagnosis** verdict, **Issues only** filtering, and Markdown report export.
- **Automatic Profile Switching, Captive Portal Safety & Scoped Helper** — Detects hotel, café, and airline captive portals (`captive.apple.com`) before static DNS blocks sign-in pages, saves named per-network profiles (`~/.config/tcp-optimizer/network_profiles.json`) matching your active route signature, and watches route transitions via macOS `NWPathMonitor`. Installing the optional root-owned scoped privileged helper (`/usr/local/sbin/tcpoptimizer-helper` on `/var/run/tcpoptimizer/helper.sock`, `0600` + `LOCAL_PEERCRED` UID verification, strict JSON allowlist with `shell=False`) switches matched profiles automatically and eliminates repeated password prompts while pausing static DNS whenever a captive portal is active.
- **Kernel Tuning, BDP & Router SQM Advisors** — Apply validated profiles (`Balanced Gigabit`, `High-Throughput / Large Downloads`, `Low-Latency / Gaming`, `macOS Default`) with a live diff preview, calculate socket buffer ceilings with the **Bandwidth-Delay Product (BDP) Advisor**, compute router **Smart Queue Management (`CAKE` / `FQ-CoDel`)** shaper speeds (~85–90% of measured capacity) to eliminate bufferbloat, edit individual `sysctl` keys with bidirectional `kern.ipc.maxsockbuf` ordering, and manage the boot `LaunchDaemon` (`com.cwmoriarty.tcpoptimizer`).
- **Benchmark & Persistent History** — Capture pre-change baselines (`~/.config/tcp-optimizer/baseline.json`) and up to 30 timestamped historical runs tagged by network (`~/.config/tcp-optimizer/benchmark_history.json`), select any past run as your comparison baseline, and verify throughput and latency deltas.
- **Rollback History** — Before any privileged `sysctl`, DNS, MTU, or service-order change, current settings are recorded in a bounded 10-entry snapshot history (`~/.config/tcp-optimizer/snapshots.json`, `0600` permissions) for selective restoration.

## Requirements

- macOS 12 Monterey or later (`networkQuality` requires Monterey+).
- Any Python 3 installation (`/usr/bin/python3`, Homebrew `python3`, or python.org). Tkinter is **not** required.
- Zero third-party `pip` packages (Python standard library only).
- When Xcode Command Line Tools (`/usr/bin/swiftc`) are present, TCP Optimizer compiles and caches a lightweight native Cocoa `WKWebView` app window automatically (`~/Library/Caches/com.cwmoriarty.tcpoptimizer/`). Otherwise, it opens in your default browser.

## Usage

Launch the native desktop window:

```bash
python3 tcp_optimizer.py
```

Open in your default web browser instead of the native window:

```bash
python3 tcp_optimizer.py --browser
```

Run headless diagnostics in the terminal (or emit JSON for scripts):

```bash
python3 tcp_optimizer.py --cli
python3 tcp_optimizer.py --cli --check dns --raw
python3 tcp_optimizer.py --cli --full --json
```

Keyboard shortcuts inside the app:
- `⌘1` – `⌘5`: Switch between Overview, Diagnostics, Quick Fixes, Kernel Tuning, and Benchmark
- `⌘R`: Run all diagnostic checks
- `⌘P`: Probe network path

## Standalone Universal `.app` & `.dmg` Packaging

Build a signed native Universal (`arm64` + `x86_64`) `dist/TCP Optimizer.app` bundle (with `Icon.icns` and embedded menu bar host, zero `pip` or Xcode project dependencies):

```bash
./scripts/build_app.sh
```

Include a compressed `dist/TCP-Optimizer-2.3.0.dmg` drag-to-Applications disk image (and optionally embed a relocatable Python runtime so clean Macs never trigger an Xcode Command Line Tools prompt):

```bash
./scripts/build_app.sh --dmg
./scripts/build_app.sh --dmg --bundle-python /path/to/cpython-standalone.tar.gz
```

For Developer ID signing, Hardened Runtime, and Apple notarization:

```bash
APP_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
NOTARY_PROFILE="your-notarytool-profile" \
./scripts/notarize_app.sh
```

## Security & Safety Notes

- **Privileged operations**: Kernel `sysctl -w` writes, `networksetup` DNS/MTU/service-order changes, DHCP renewal, and `LaunchDaemon` management prompt through macOS's native `osascript ... with administrator privileges` dialog. TCP Optimizer never reads or stores your password.
- **Scope of changes**: Kernel Tuning modifies `sysctl` socket buffer, window scaling, MSS, delayed ACK, and ECN/L4S parameters. Quick Fixes explicitly modify macOS DNS resolvers, interface MTU, DHCP leases, or network service routing priority when triggered by you, after recording a local rollback snapshot. Firewall rules (`pf` / Application Firewall) are never modified.
- **Loopback API hardening**: The local UI server binds strictly to `127.0.0.1` and requires both a per-launch cryptographic `X-Session-Token` header and loopback `Origin` verification on every `/api/*` request.
- **Boot persistence**: Removing the `LaunchDaemon` deletes `/Library/LaunchDaemons/com.cwmoriarty.tcpoptimizer.plist` and `/usr/local/sbin/tcpoptimizer-apply.sh` (plus any legacy `com.punksm4ck.tcpoptimizer` plist). Use **macOS Default (reset)** or **Restore previous settings** to revert live kernel values immediately without rebooting.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
