# TCP Optimizer (macOS)

A zero-dependency macOS network diagnostic, remediation, and TCP/UDP kernel tuning tool.

Modern macOS auto-tunes TCP send and receive socket windows for most connections. When a connection feels slow or unstable, the bottleneck is usually physical Wi-Fi band/channel width, Ethernet link negotiation, router bufferbloat, DNS lookup delay, or a constrained VPN/PPPoE MTU rather than kernel buffer limits. TCP Optimizer isolates the actual bottleneck first, offers one-click fixes with automatic rollback snapshots, and lets you tune and benchmark `sysctl` parameters when kernel limits apply.

## Features

- **Overview** — 4-hop live path strip (`This Mac` → `Local gateway` → `Internet` → `DNS resolver`), optional 2-second ICMP round-trip and jitter waveform monitor, and a live table comparing all 12 supported `sysctl` parameters against stock macOS defaults.
- **Diagnostics** — Runs fast link, interface/MTU, service priority, DNS, gateway/internet ping, Path MTU Discovery (`ping -D`), and `netstat` socket checks concurrently first, followed by `networkQuality -v` saturation testing so throughput load never skews latency readings. Each card surfaces structured findings, detected misconfigurations, inline remediation buttons, and collapsible raw CLI output.
- **Quick Fixes** — Switch DNS resolvers (Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9`, or DHCP automatic) and flush `mDNSResponder`, align interface MTU with optional `net.inet.tcp.mssdflt` (`MTU - 40`) sync, renew DHCP leases, and reorder wired Ethernet ahead of Wi-Fi.
- **Kernel Tuning** — Apply validated profiles (`Balanced Gigabit`, `High-Throughput / Large Downloads`, `Low-Latency / Gaming`, `macOS Default`) with a live diff preview, edit individual `sysctl` keys (diff-only writes with `kern.ipc.maxsockbuf` ordered first), and install or remove the root-owned boot `LaunchDaemon` (`com.cwmoriarty.tcpoptimizer`).
- **Benchmark** — Capture a pre-change baseline across DNS, ICMP ping, throughput, and loaded responsiveness, apply fixes or profiles, and run a paired comparison chart and delta table to confirm whether changes helped.
- **Automatic Rollback Snapshot** — Before any privileged `sysctl`, DNS, MTU, or service-order change, current settings are saved to `~/.config/tcp-optimizer/last_snapshot.json` (`0600` permissions) for one-click restoration.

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

## Optional `.app` Bundle

To build a standalone Finder `.app` bundle with `py2app`:

```bash
pip3 install py2app
python3 setup.py py2app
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
