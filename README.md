# TCP Optimizer (macOS)

A zero-dependency macOS network diagnostic, remediation, and TCP/UDP kernel tuning tool.

Modern macOS auto-tunes TCP send and receive socket windows for most connections. When a connection feels slow or unstable, the bottleneck is usually physical Wi-Fi band/channel width, Ethernet link negotiation, router bufferbloat, DNS lookup delay, or a constrained VPN/PPPoE MTU rather than kernel buffer limits. TCP Optimizer isolates the actual bottleneck first, offers one-click fixes with automatic rollback snapshots, and lets you tune and benchmark `sysctl` parameters when kernel limits apply.

## Features

- **Overview** — 4-hop live path strip (`This Mac` → `Local gateway` → `Internet` → `DNS resolver`), optional 2-second ICMP round-trip, jitter, and loss waveform monitor (auto-paused during active benchmarks so background pings never skew throughput readings), and a live table comparing all 12 supported `sysctl` parameters against stock macOS defaults.
- **Diagnostics** — Runs fast link, interface/MTU, service priority, DNS, gateway/internet ping (IPv4 and IPv6 link-local), Path MTU Discovery (`ping -D`), and `netstat` socket checks concurrently into fixed display slots first, followed by `networkQuality -v` saturation testing. Synthesizes an **Executive Path Diagnosis** root-cause verdict ordered from physical link to kernel stack, supports mid-run cancellation, an **Issues only** filter, inline remediation buttons, collapsible raw CLI output, and Markdown report export.
- **Quick Fixes** — Switch DNS resolvers (Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9`, or DHCP automatic) and flush `mDNSResponder`, align interface MTU with optional `net.inet.tcp.mssdflt` (`MTU - 40`) sync, renew DHCP leases, and reorder wired Ethernet ahead of Wi-Fi. Defaults automatically to the active primary route interface.
- **Kernel Tuning** — Apply validated profiles (`Balanced Gigabit`, `High-Throughput / Large Downloads`, `Low-Latency / Gaming`, `macOS Default`) with a live diff preview, compute optimal socket buffer ceilings from link speed and RTT with the **Bandwidth-Delay Product (BDP) Advisor**, edit individual `sysctl` keys with bidirectional `kern.ipc.maxsockbuf` ordering and automatic ceiling headroom checks, and install or remove the root-owned boot `LaunchDaemon` (`com.cwmoriarty.tcpoptimizer`) for any profile or current live values.
- **Benchmark** — Capture a persistent pre-change baseline (`~/.config/tcp-optimizer/baseline.json`) across DNS, ICMP ping/jitter, throughput, and loaded responsiveness, survive reboots when testing boot daemons, and run a paired comparison chart and delta table to confirm whether changes helped.
- **Rollback History** — Before any privileged `sysctl`, DNS, MTU, or service-order change, current settings are recorded in a bounded 10-entry snapshot history (`~/.config/tcp-optimizer/snapshots.json`, `0600` permissions) so you can revert either the latest change or an earlier baseline.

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
