"""
Native macOS WKWebView host and zero-dependency web UI for TCP Optimizer.

Provides:
- `render_app_html(session_token, initial_state)`: Complete single-page UI
  built with semantic HTML, layered CSS (`milkweed.app` green + graphite
  telemetry palette, light/dark support), and vanilla JS.
- `launch_ui(url, prefer_browser=False)`: Compiles and caches a small native
  macOS Cocoa/WKWebView window host via `/usr/bin/swiftc` when available,
  falling back cleanly to the system web browser.
"""

import hashlib
import html
import json
import os
import shutil
import subprocess
import tempfile
import webbrowser
from pathlib import Path

CACHE_DIR = Path.home() / "Library" / "Caches" / "com.cwmoriarty.tcpoptimizer"

MACOS_HOST_SWIFT = r"""
import Cocoa
import WebKit

final class AppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate {
    var window: NSWindow!
    var webView: WKWebView!
    let targetURL: URL

    init(url: URL) {
        self.targetURL = url
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenu()

        let config = WKWebViewConfiguration()
        config.preferences.setValue(true, forKey: "developerExtrasEnabled")

        let rect = NSRect(x: 0, y: 0, width: 1200, height: 800)
        window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "TCP Optimizer"
        window.minSize = NSSize(width: 900, height: 600)
        window.setFrameAutosaveName("TCPOptimizerMainWindow")
        if !window.setFrameUsingName("TCPOptimizerMainWindow") {
            window.center()
        }

        webView = WKWebView(frame: rect, configuration: config)
        webView.autoresizingMask = [.width, .height]
        webView.navigationDelegate = self
        if #available(macOS 13.3, *) {
            webView.isInspectable = false
        }

        window.contentView = webView
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)

        webView.load(URLRequest(url: targetURL))
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return true
    }

    @objc func reloadPage(_ sender: Any?) {
        webView.reload()
    }

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        // Application Menu
        let appMenuItem = NSMenuItem()
        mainMenu.addItem(appMenuItem)
        let appMenu = NSMenu()
        appMenu.addItem(
            withTitle: "About TCP Optimizer",
            action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)),
            keyEquivalent: ""
        )
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(
            withTitle: "Hide TCP Optimizer",
            action: #selector(NSApplication.hide(_:)),
            keyEquivalent: "h"
        )
        let hideOthers = appMenu.addItem(
            withTitle: "Hide Others",
            action: #selector(NSApplication.hideOtherApplications(_:)),
            keyEquivalent: "h"
        )
        hideOthers.keyEquivalentModifierMask = [.command, .option]
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(
            withTitle: "Quit TCP Optimizer",
            action: #selector(NSApplication.terminate(_:)),
            keyEquivalent: "q"
        )
        appMenuItem.submenu = appMenu

        // Edit Menu (required for Cmd+C / Cmd+V / Cmd+A in WKWebView)
        let editMenuItem = NSMenuItem()
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu

        // View Menu
        let viewMenuItem = NSMenuItem()
        mainMenu.addItem(viewMenuItem)
        let viewMenu = NSMenu(title: "View")
        let reloadItem = NSMenuItem(
            title: "Reload Interface",
            action: #selector(reloadPage(_:)),
            keyEquivalent: "r"
        )
        reloadItem.keyEquivalentModifierMask = [.command, .shift]
        viewMenu.addItem(reloadItem)
        viewMenuItem.submenu = viewMenu

        // Window Menu
        let winMenuItem = NSMenuItem()
        mainMenu.addItem(winMenuItem)
        let winMenu = NSMenu(title: "Window")
        winMenu.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        winMenu.addItem(withTitle: "Close Window", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winMenuItem.submenu = winMenu
        NSApp.windowsMenu = winMenu

        NSApp.mainMenu = mainMenu
    }
}

guard CommandLine.arguments.count > 1, let url = URL(string: CommandLine.arguments[1]) else {
    fputs("Usage: TCPOptimizerHost <url>\n", stderr)
    exit(2)
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate(url: url)
app.delegate = delegate
app.run()
"""


def ensure_native_host_binary():
    """
    Compile the native Cocoa/WKWebView window host once per Swift source hash
    into ~/Library/Caches/com.cwmoriarty.tcpoptimizer/. Returns the executable
    path, or None if `/usr/bin/swiftc` is unavailable or compilation fails.
    """
    swiftc = shutil.which("swiftc")
    if not swiftc:
        return None

    digest = hashlib.sha256(MACOS_HOST_SWIFT.encode("utf-8")).hexdigest()[:16]
    bin_name = f"TCPOptimizerHost-{digest}"
    target_bin = CACHE_DIR / bin_name
    if target_bin.exists() and os.access(target_bin, os.X_OK):
        return str(target_bin)

    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        # Prune stale binaries from earlier hashes
        for old in CACHE_DIR.glob("TCPOptimizerHost-*"):
            if old.name != bin_name:
                try:
                    old.unlink()
                except OSError:
                    pass

        with tempfile.TemporaryDirectory(prefix="tcpopt-swift-") as tmpdir:
            src_path = os.path.join(tmpdir, "host.swift")
            tmp_bin = os.path.join(tmpdir, bin_name)
            with open(src_path, "w", encoding="utf-8") as fh:
                fh.write(MACOS_HOST_SWIFT)
            proc = subprocess.run(
                [swiftc, "-O", "-framework", "Cocoa", "-framework", "WebKit", src_path, "-o", tmp_bin],
                capture_output=True,
                text=True,
                timeout=45,
            )
            if proc.returncode != 0 or not os.path.exists(tmp_bin):
                return None
            os.chmod(tmp_bin, 0o755)
            shutil.move(tmp_bin, str(target_bin))
            return str(target_bin)
    except Exception:
        return None


def launch_ui(url, prefer_browser=False):
    """
    Open the UI either in the native macOS WKWebView app window or in the
    user's default browser. Returns `(mode, popen_or_none)`.
    """
    if not prefer_browser:
        host_bin = ensure_native_host_binary()
        if host_bin:
            try:
                proc = subprocess.Popen(
                    [host_bin, url],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return "native", proc
            except OSError:
                pass

    webbrowser.open(url)
    return "browser", None


APP_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <meta name="session-token" content="__SESSION_TOKEN__">
  <title>TCP Optimizer</title>
  <style>
    @layer reset, tokens, base, layout, components, utilities;

    @layer reset {
      html {
        box-sizing: border-box;
        -webkit-text-size-adjust: 100%;
      }
      body, h1, h2, h3, p, ul, ol, dl, dd, figure, pre, dialog, fieldset {
        margin: 0;
        padding: 0;
      }
      body :where(
        div, section, article, aside, header, footer, nav, main, form,
        button, input, select, details, summary, table, thead, tbody, tr, th, td,
        pre, code, span, label, ul, li, dl, dt, dd, svg
      ) {
        box-sizing: border-box;
      }
      ul[role="list"] {
        list-style: none;
      }
      button, input, select {
        font: inherit;
        color: inherit;
      }
      table {
        border-collapse: collapse;
      }
    }

    @layer tokens {
      :root {
        color-scheme: light dark;

        /* Fallback light tokens */
        --bg: #f4f4f5;
        --surface: #ffffff;
        --surface-subtle: #fafafa;
        --surface-raised: #ededf0;
        --ink: #141416;
        --ink-secondary: #52525b;
        --ink-muted: #71717a;
        --border: rgba(20, 20, 22, 0.09);
        --border-strong: rgba(20, 20, 22, 0.17);

        /* milkweed.app ecosystem green */
        --accent: #2d6a4f;
        --accent-hover: #23533d;
        --accent-tint: rgba(45, 106, 79, 0.11);
        --accent-ink: #ffffff;

        /* Semantic status colors */
        --ok: #2d6a4f;
        --ok-tint: rgba(45, 106, 79, 0.11);
        --warn: #b45309;
        --warn-tint: rgba(180, 83, 9, 0.11);
        --err: #b91c1c;
        --err-tint: rgba(185, 28, 28, 0.11);
        --info: #52525b;
        --info-tint: rgba(82, 82, 91, 0.10);

        --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.04);
        --shadow-lg: 0 18px 42px rgba(0, 0, 0, 0.18);

        --radius-sm: 6px;
        --radius-md: 8px;
        --radius-lg: 10px;

        --font-sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", system-ui, sans-serif;
        --font-mono: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
      }

      @media (prefers-color-scheme: dark) {
        :root {
          --bg: #0f0f10;
          --surface: #161618;
          --surface-subtle: #121214;
          --surface-raised: #1f1f22;
          --ink: #ededef;
          --ink-secondary: #a1a1aa;
          --ink-muted: #71717a;
          --border: rgba(255, 255, 255, 0.08);
          --border-strong: rgba(255, 255, 255, 0.16);

          --accent: #74c69d;
          --accent-hover: #8fd4b2;
          --accent-tint: rgba(116, 198, 157, 0.14);
          --accent-ink: #0c1f17;

          --ok: #74c69d;
          --ok-tint: rgba(116, 198, 157, 0.14);
          --warn: #f59e0b;
          --warn-tint: rgba(245, 158, 11, 0.14);
          --err: #f87171;
          --err-tint: rgba(248, 113, 113, 0.14);
          --info: #a1a1aa;
          --info-tint: rgba(161, 161, 170, 0.12);

          --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.28);
          --shadow-lg: 0 20px 48px rgba(0, 0, 0, 0.55);
        }
      }

      @supports (color: light-dark(white, black)) {
        :root {
          --bg: light-dark(#f4f4f5, #0f0f10);
          --surface: light-dark(#ffffff, #161618);
          --surface-subtle: light-dark(#fafafa, #121214);
          --surface-raised: light-dark(#ededf0, #1f1f22);
          --ink: light-dark(#141416, #ededef);
          --ink-secondary: light-dark(#52525b, #a1a1aa);
          --ink-muted: light-dark(#71717a, #71717a);
          --border: light-dark(rgba(20, 20, 22, 0.09), rgba(255, 255, 255, 0.08));
          --border-strong: light-dark(rgba(20, 20, 22, 0.17), rgba(255, 255, 255, 0.16));

          --accent: light-dark(#2d6a4f, #74c69d);
          --accent-hover: light-dark(#23533d, #8fd4b2);
          --accent-tint: light-dark(rgba(45, 106, 79, 0.11), rgba(116, 198, 157, 0.14));
          --accent-ink: light-dark(#ffffff, #0c1f17);

          --ok: light-dark(#2d6a4f, #74c69d);
          --ok-tint: light-dark(rgba(45, 106, 79, 0.11), rgba(116, 198, 157, 0.14));
          --warn: light-dark(#b45309, #f59e0b);
          --warn-tint: light-dark(rgba(180, 83, 9, 0.11), rgba(245, 158, 11, 0.14));
          --err: light-dark(#b91c1c, #f87171);
          --err-tint: light-dark(rgba(185, 28, 28, 0.11), rgba(248, 113, 113, 0.14));
          --info: light-dark(#52525b, #a1a1aa);
          --info-tint: light-dark(rgba(82, 82, 91, 0.10), rgba(161, 161, 170, 0.12));
        }
      }

      :root[data-theme="light"] {
        color-scheme: light;
        --bg: #f4f4f5;
        --surface: #ffffff;
        --surface-subtle: #fafafa;
        --surface-raised: #ededf0;
        --ink: #141416;
        --ink-secondary: #52525b;
        --ink-muted: #71717a;
        --border: rgba(20, 20, 22, 0.09);
        --border-strong: rgba(20, 20, 22, 0.17);
        --accent: #2d6a4f;
        --accent-hover: #23533d;
        --accent-tint: rgba(45, 106, 79, 0.11);
        --accent-ink: #ffffff;
        --ok: #2d6a4f;
        --ok-tint: rgba(45, 106, 79, 0.11);
        --warn: #b45309;
        --warn-tint: rgba(180, 83, 9, 0.11);
        --err: #b91c1c;
        --err-tint: rgba(185, 28, 28, 0.11);
        --info: #52525b;
        --info-tint: rgba(82, 82, 91, 0.10);
      }

      :root[data-theme="dark"] {
        color-scheme: dark;
        --bg: #0f0f10;
        --surface: #161618;
        --surface-subtle: #121214;
        --surface-raised: #1f1f22;
        --ink: #ededef;
        --ink-secondary: #a1a1aa;
        --ink-muted: #71717a;
        --border: rgba(255, 255, 255, 0.08);
        --border-strong: rgba(255, 255, 255, 0.16);
        --accent: #74c69d;
        --accent-hover: #8fd4b2;
        --accent-tint: rgba(116, 198, 157, 0.14);
        --accent-ink: #0c1f17;
        --ok: #74c69d;
        --ok-tint: rgba(116, 198, 157, 0.14);
        --warn: #f59e0b;
        --warn-tint: rgba(245, 158, 11, 0.14);
        --err: #f87171;
        --err-tint: rgba(248, 113, 113, 0.14);
        --info: #a1a1aa;
        --info-tint: rgba(161, 161, 170, 0.12);
      }
    }

    @layer base {
      body {
        background-color: var(--bg);
        color: var(--ink);
        font-family: var(--font-sans);
        font-size: 14px;
        line-height: 1.5;
        min-height: 100vh;
        -webkit-font-smoothing: antialiased;
      }

      code, pre, .mono {
        font-family: var(--font-mono);
        font-variant-numeric: tabular-nums;
      }

      .num {
        font-variant-numeric: tabular-nums;
      }

      /* Never transition scrollbar-color (WebKit flicker bug) */
      :focus-visible {
        outline: 2px solid var(--accent);
        outline-offset: 2px;
      }

      main:focus {
        outline: none;
      }

      input[type="checkbox"],
      input[type="radio"],
      input[type="range"],
      progress {
        accent-color: var(--accent);
      }

      @supports not (accent-color: #2d6a4f) {
        .check-field input[type="checkbox"] {
          appearance: none;
          width: 16px;
          height: 16px;
          border: 1.5px solid var(--border-strong);
          border-radius: 4px;
          background-color: var(--surface);
        }
        .check-field input[type="checkbox"]:checked {
          background-color: var(--accent);
          border-color: var(--accent);
        }
      }
    }

    @layer layout {
      .app-shell {
        display: grid;
        grid-template-columns: 236px minmax(0, 1fr);
        min-height: 100vh;
      }

      .sidebar {
        background-color: var(--surface-subtle);
        border-right: 1px solid var(--border);
        display: flex;
        flex-direction: column;
        justify-content: space-between;
        padding: 16px 12px;
        position: sticky;
        top: 0;
        height: 100vh;
      }

      .workspace {
        min-width: 0;
        padding: 24px 32px 48px;
        max-width: 1120px;
      }

      .topbar {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 16px;
        padding-bottom: 20px;
        border-bottom: 1px solid var(--border);
        margin-bottom: 24px;
      }

      .topbar-title {
        font-size: 20px;
        font-weight: 600;
        letter-spacing: -0.015em;
        line-height: 1.25;
      }

      .topbar-subtitle {
        color: var(--ink-secondary);
        font-size: 13.5px;
        margin-top: 4px;
        max-width: 65ch;
      }

      .topbar-actions {
        display: flex;
        align-items: center;
        gap: 8px;
        flex-shrink: 0;
      }

      .stack-lg {
        display: flex;
        flex-direction: column;
        gap: 24px;
      }

      .stack-md {
        display: flex;
        flex-direction: column;
        gap: 16px;
      }

      .grid-2 {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 16px;
      }

      .grid-4 {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 12px;
      }

      @media (max-width: 960px) {
        .app-shell {
          grid-template-columns: 1fr;
        }
        .sidebar {
          position: static;
          height: auto;
          border-right: none;
          border-bottom: 1px solid var(--border);
        }
        .grid-4 {
          grid-template-columns: repeat(2, minmax(0, 1fr));
        }
        .grid-2 {
          grid-template-columns: 1fr;
        }
      }
    }

    @layer components {
      /* Brand Header */
      .brand {
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 6px 8px 16px;
      }

      .brand-mark {
        width: 28px;
        height: 28px;
        border-radius: 7px;
        background-color: var(--accent-tint);
        color: var(--accent);
        display: inline-flex;
        align-items: center;
        justify-content: center;
        border: 1px solid var(--border);
        flex-shrink: 0;
      }

      .brand-name {
        font-weight: 600;
        font-size: 14px;
        letter-spacing: -0.01em;
      }

      .brand-meta {
        font-size: 11.5px;
        color: var(--ink-muted);
      }

      /* Primary Navigation (buttons with aria-current="page", NOT WAI-ARIA tabs) */
      .nav-list {
        display: flex;
        flex-direction: column;
        gap: 3px;
      }

      .nav-btn {
        width: 100%;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
        padding: 8px 10px;
        border-radius: var(--radius-sm);
        border: 1px solid transparent;
        background: transparent;
        color: var(--ink-secondary);
        cursor: pointer;
        text-align: left;
        font-size: 13.5px;
        font-weight: 500;
        transition: background-color 120ms ease, color 120ms ease;
      }

      .nav-btn:not([aria-current="page"]):hover:not(:disabled) {
        background-color: var(--surface-raised);
        color: var(--ink);
      }

      .nav-btn[aria-current="page"] {
        background-color: var(--accent-tint);
        color: var(--accent);
        font-weight: 600;
      }

      .nav-btn-label {
        display: inline-flex;
        align-items: center;
        gap: 9px;
      }

      .kbd {
        font-family: var(--font-mono);
        font-size: 11px;
        font-variant-numeric: tabular-nums;
        color: var(--ink-muted);
        background-color: var(--surface);
        border: 1px solid var(--border);
        border-radius: 4px;
        padding: 1px 5px;
        line-height: 1.3;
      }

      .sidebar-footer {
        display: flex;
        flex-direction: column;
        gap: 10px;
        padding-top: 12px;
        border-top: 1px solid var(--border);
      }

      .sidebar-status {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 6px 8px;
        font-size: 12px;
        color: var(--ink-secondary);
      }

      .theme-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 0 8px;
        gap: 8px;
      }

      .theme-row label {
        font-size: 12px;
        color: var(--ink-muted);
      }

      .select-compact {
        background-color: var(--surface);
        border: 1px solid var(--border-strong);
        border-radius: var(--radius-sm);
        padding: 3px 8px;
        font-size: 12px;
        color: var(--ink);
      }

      /* Signal Dots & Status Pills */
      .dot {
        width: 8px;
        height: 8px;
        border-radius: 999px;
        display: inline-block;
        flex-shrink: 0;
        background-color: var(--info);
      }
      .dot-ok { background-color: var(--ok); }
      .dot-warning { background-color: var(--warn); }
      .dot-error { background-color: var(--err); }
      .dot-info { background-color: var(--info); }

      .pill {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 2px 8px;
        border-radius: 999px;
        font-size: 12px;
        font-weight: 500;
        line-height: 1.4;
        font-variant-numeric: tabular-nums;
      }
      .pill-ok { background-color: var(--ok-tint); color: var(--ok); }
      .pill-warning { background-color: var(--warn-tint); color: var(--warn); }
      .pill-error { background-color: var(--err-tint); color: var(--err); }
      .pill-info { background-color: var(--info-tint); color: var(--ink-secondary); }

      /* Cards */
      .card {
        background-color: var(--surface);
        border: 1px solid var(--border);
        border-radius: var(--radius-lg);
        padding: 18px 20px;
        box-shadow: var(--shadow-sm);
      }

      .card-header {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 12px;
        margin-bottom: 14px;
      }

      .card-title {
        font-size: 15px;
        font-weight: 600;
        letter-spacing: -0.01em;
      }

      .card-desc {
        font-size: 13px;
        color: var(--ink-secondary);
        margin-top: 2px;
        max-width: 68ch;
      }

      /* Snapshot Banner */
      .snapshot-banner {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 16px;
        padding: 12px 16px;
        border-radius: var(--radius-md);
        background-color: var(--accent-tint);
        border: 1px solid var(--border-strong);
        margin-bottom: 20px;
      }

      .snapshot-text {
        font-size: 13px;
        color: var(--ink);
      }

      .snapshot-meta {
        color: var(--ink-secondary);
        font-size: 12px;
      }

      /* Toast / Feedback Banner */
      .notice-bar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        padding: 10px 14px;
        border-radius: var(--radius-md);
        border: 1px solid var(--border-strong);
        background-color: var(--surface);
        margin-bottom: 16px;
        font-size: 13px;
      }
      .notice-bar[data-tone="ok"] { border-left: 3px solid var(--ok); }
      .notice-bar[data-tone="warning"] { border-left: 3px solid var(--warn); }
      .notice-bar[data-tone="error"] { border-left: 3px solid var(--err); }

      /* Buttons */
      .btn {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 7px;
        padding: 7px 13px;
        border-radius: var(--radius-sm);
        font-size: 13px;
        font-weight: 500;
        line-height: 1.3;
        cursor: pointer;
        border: 1px solid var(--border-strong);
        background-color: var(--surface);
        color: var(--ink);
        transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
        white-space: nowrap;
      }

      .btn:hover:not(:disabled) {
        background-color: var(--surface-raised);
      }

      .btn:disabled {
        opacity: 0.48;
        cursor: not-allowed;
      }

      .btn-primary {
        background-color: var(--accent);
        border-color: var(--accent);
        color: var(--accent-ink);
        font-weight: 600;
      }

      .btn-primary:hover:not(:disabled) {
        background-color: var(--accent-hover);
        border-color: var(--accent-hover);
      }

      .btn-primary .kbd {
        background-color: rgba(0, 0, 0, 0.16);
        border-color: transparent;
        color: inherit;
      }

      .btn-quiet {
        border-color: transparent;
        background-color: transparent;
        color: var(--ink-secondary);
      }

      .btn-quiet:hover:not(:disabled) {
        background-color: var(--surface-raised);
        color: var(--ink);
      }

      .btn-sm {
        padding: 5px 10px;
        font-size: 12.5px;
      }

      .btn-row {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 8px;
      }

      /* Network Path Strip (Moment 1) */
      .path-strip {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 10px;
      }

      .hop-card {
        background-color: var(--surface-subtle);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        padding: 12px 14px;
        display: flex;
        flex-direction: column;
        gap: 6px;
        position: relative;
      }

      .hop-top {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 6px;
        font-size: 12px;
        color: var(--ink-secondary);
        font-weight: 500;
      }

      .hop-metric {
        font-family: var(--font-mono);
        font-size: 19px;
        font-weight: 600;
        letter-spacing: -0.02em;
        font-variant-numeric: tabular-nums;
        color: var(--ink);
      }

      .hop-sub {
        font-size: 12px;
        color: var(--ink-muted);
        font-variant-numeric: tabular-nums;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }

      @media (max-width: 820px) {
        .path-strip {
          grid-template-columns: repeat(2, minmax(0, 1fr));
        }
      }

      /* Live Waveform Monitor */
      .waveform-wrap {
        background-color: var(--surface-subtle);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        padding: 12px 14px;
      }

      .waveform-legend {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        margin-bottom: 8px;
        font-size: 12px;
        color: var(--ink-secondary);
      }

      .legend-items {
        display: flex;
        align-items: center;
        gap: 16px;
      }

      .legend-swatch {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        font-variant-numeric: tabular-nums;
      }

      .swatch-line {
        width: 14px;
        height: 2.5px;
        border-radius: 2px;
        display: inline-block;
      }
      .swatch-inet { background-color: var(--accent); }
      .swatch-gw { background-color: var(--ink-muted); }

      .waveform-svg {
        width: 100%;
        height: 128px;
        display: block;
      }

      /* Tables */
      .table-wrap {
        overflow-x: auto;
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
      }

      .data-table {
        width: 100%;
        font-size: 13px;
      }

      .data-table th {
        text-align: left;
        font-weight: 600;
        font-size: 12px;
        color: var(--ink-secondary);
        background-color: var(--surface-subtle);
        padding: 9px 12px;
        border-bottom: 1px solid var(--border);
      }

      .data-table th.num-col,
      .data-table td.num-col {
        text-align: right;
        font-variant-numeric: tabular-nums;
      }

      .data-table td {
        padding: 9px 12px;
        border-bottom: 1px solid var(--border);
        vertical-align: middle;
      }

      .data-table tbody tr:last-child td {
        border-bottom: none;
      }

      /* Progress Bar */
      .progress-strip {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 10px 14px;
        background-color: var(--surface-subtle);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        font-size: 13px;
      }

      .progress-strip progress {
        width: 180px;
        height: 8px;
      }

      /* Diagnostic Report Cards */
      .diag-card {
        background-color: var(--surface);
        border: 1px solid var(--border);
        border-radius: var(--radius-lg);
        padding: 18px 20px;
        display: flex;
        flex-direction: column;
        gap: 14px;
      }

      .diag-head {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 12px;
      }

      .diag-title-row {
        display: flex;
        align-items: center;
        gap: 9px;
      }

      .diag-summary {
        color: var(--ink-secondary);
        font-size: 13.5px;
        margin-top: 3px;
      }

      .findings-grid {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(240px, 1fr));
        gap: 8px 16px;
        padding: 12px 14px;
        background-color: var(--surface-subtle);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
      }

      .finding-item {
        display: flex;
        flex-direction: column;
        gap: 1px;
      }

      .finding-key {
        font-size: 11.5px;
        color: var(--ink-muted);
      }

      .finding-val {
        font-size: 13px;
        font-weight: 500;
        font-variant-numeric: tabular-nums;
        color: var(--ink);
        word-break: break-word;
      }

      .issue-list {
        display: flex;
        flex-direction: column;
        gap: 8px;
        list-style: none;
      }

      .issue-item {
        display: flex;
        align-items: flex-start;
        gap: 10px;
        padding: 10px 12px;
        border-radius: var(--radius-md);
        font-size: 13px;
        background-color: var(--surface-subtle);
        border: 1px solid var(--border);
      }

      .issue-item[data-sev="ERROR"] {
        background-color: var(--err-tint);
        border-color: var(--border);
      }

      .issue-item[data-sev="WARNING"] {
        background-color: var(--warn-tint);
        border-color: var(--border);
      }

      .rec-list {
        padding-left: 18px;
        color: var(--ink-secondary);
        font-size: 13px;
        display: flex;
        flex-direction: column;
        gap: 4px;
      }

      /* Accordion (<details> + <summary>) per modern-web-guidance */
      .raw-disclosure {
        border-top: 1px solid var(--border);
        padding-top: 10px;
      }

      .raw-summary {
        list-style: none;
        cursor: pointer;
        display: inline-flex;
        align-items: center;
        gap: 7px;
        font-size: 12.5px;
        font-weight: 500;
        color: var(--ink-secondary);
        padding: 4px 6px;
        border-radius: var(--radius-sm);
        user-select: none;
      }

      .raw-summary::-webkit-details-marker {
        display: none;
      }

      .raw-summary:hover {
        color: var(--ink);
        background-color: var(--surface-subtle);
      }

      .raw-summary::before {
        content: "";
        width: 12px;
        height: 12px;
        display: inline-block;
        background-color: currentColor;
        -webkit-mask: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='none' stroke='black' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M6 4l4 4-4 4'/%3E%3C/svg%3E") no-repeat center / contain;
        mask: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='none' stroke='black' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M6 4l4 4-4 4'/%3E%3C/svg%3E") no-repeat center / contain;
        transition: transform 140ms ease;
      }

      .raw-disclosure[open] > .raw-summary::before {
        transform: rotate(90deg);
      }

      .raw-panel {
        margin-top: 8px;
        position: relative;
      }

      .cli-pre {
        background-color: var(--surface-subtle);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        padding: 12px 14px;
        font-size: 12px;
        line-height: 1.5;
        overflow-x: auto;
        max-height: 300px;
        color: var(--ink-secondary);
      }

      /* Form Fields */
      .field-group {
        display: flex;
        flex-direction: column;
        gap: 4px;
      }

      .field-label {
        font-size: 13px;
        font-weight: 500;
        color: var(--ink);
      }

      .field-hint {
        font-size: 12px;
        color: var(--ink-muted);
      }

      .text-input,
      .select-input {
        background-color: var(--surface);
        border: 1px solid var(--border-strong);
        border-radius: var(--radius-sm);
        padding: 6px 10px;
        font-size: 13px;
        color: var(--ink);
        min-height: 34px;
      }

      .text-input.num-input {
        font-family: var(--font-mono);
        font-variant-numeric: tabular-nums;
        width: 150px;
      }

      .text-input[data-dirty="true"] {
        border-color: var(--accent);
        background-color: var(--accent-tint);
      }

      .check-field {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        cursor: pointer;
        font-size: 13px;
        color: var(--ink-secondary);
        user-select: none;
      }

      /* Preset Cards */
      .preset-grid {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 12px;
      }

      .preset-card {
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        padding: 14px 16px;
        background-color: var(--surface-subtle);
        display: flex;
        flex-direction: column;
        justify-content: space-between;
        gap: 12px;
      }

      .preset-card[data-selected="true"] {
        border-color: var(--accent);
        background-color: var(--accent-tint);
      }

      @media (max-width: 780px) {
        .preset-grid {
          grid-template-columns: 1fr;
        }
      }

      /* Sysctl Editor Rows */
      .sysctl-list {
        display: flex;
        flex-direction: column;
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        overflow: hidden;
      }

      .sysctl-row {
        display: grid;
        grid-template-columns: minmax(0, 1fr) auto;
        gap: 16px;
        align-items: center;
        padding: 12px 16px;
        border-bottom: 1px solid var(--border);
        background-color: var(--surface);
      }

      .sysctl-row:last-child {
        border-bottom: none;
      }

      .sysctl-key {
        font-family: var(--font-mono);
        font-size: 12px;
        color: var(--ink-muted);
      }

      /* Benchmark Comparison Bars */
      .delta-chart {
        display: flex;
        flex-direction: column;
        gap: 14px;
      }

      .delta-row {
        display: grid;
        grid-template-columns: 160px minmax(0, 1fr) 170px;
        gap: 14px;
        align-items: center;
        font-size: 13px;
      }

      .delta-bars-svg {
        width: 100%;
        height: 26px;
        display: block;
      }

      /* Modal Dialog per modern-web-guidance */
      dialog {
        margin: auto;
        border: 1px solid var(--border-strong);
        border-radius: var(--radius-lg);
        background-color: var(--surface);
        color: var(--ink);
        padding: 22px 24px;
        max-width: 460px;
        width: calc(100% - 32px);
        box-shadow: var(--shadow-lg);
      }

      dialog:modal {
        overscroll-behavior: contain;
      }

      dialog::backdrop {
        background-color: rgba(0, 0, 0, 0.48);
        overflow: hidden;
        overscroll-behavior: contain;
      }

      .dialog-title {
        font-size: 17px;
        font-weight: 600;
        letter-spacing: -0.01em;
        margin-bottom: 8px;
      }

      .dialog-body {
        font-size: 13.5px;
        color: var(--ink-secondary);
        margin-bottom: 18px;
      }

      .dialog-actions {
        display: flex;
        justify-content: flex-end;
        gap: 8px;
      }

      .empty-state {
        padding: 28px 20px;
        text-align: center;
        color: var(--ink-muted);
        border: 1px dashed var(--border-strong);
        border-radius: var(--radius-md);
        font-size: 13.5px;
      }
    }

    @layer utilities {
      .visually-hidden:where(:not(:focus-within, :active)) {
        clip-path: inset(50%);
        height: 1px;
        overflow: hidden;
        position: absolute;
        white-space: nowrap;
        width: 1px;
      }

      .skip-link:focus,
      .skip-link:active {
        position: fixed;
        top: 10px;
        left: 10px;
        z-index: 1000;
        padding: 8px 12px;
        background-color: var(--accent);
        color: var(--accent-ink);
        border-radius: var(--radius-sm);
        text-decoration: none;
        font-weight: 600;
      }

      [hidden] {
        display: none !important;
      }
    }
  </style>
</head>
<body>
  <a class="skip-link visually-hidden" href="#main-content">Skip to main content</a>
  <div id="live-announcer" class="visually-hidden" aria-live="polite" aria-atomic="true"></div>

  <div class="app-shell">
    <aside class="sidebar">
      <div>
        <div class="brand">
          <span class="brand-mark" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
              <path d="M2 12h4l3-7 4 14 3-7h6"/>
            </svg>
          </span>
          <div>
            <div class="brand-name">TCP Optimizer</div>
            <div class="brand-meta" id="os-badge">macOS Telemetry</div>
          </div>
        </div>

        <nav aria-label="Primary">
          <ul class="nav-list" role="list">
            <li>
              <button type="button" class="nav-btn" data-view="overview" aria-current="page">
                <span class="nav-btn-label">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
                    <rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/>
                  </svg>
                  <span>Overview</span>
                </span>
                <span class="kbd" aria-hidden="true">⌘1</span>
              </button>
            </li>
            <li>
              <button type="button" class="nav-btn" data-view="diagnostics">
                <span class="nav-btn-label">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
                    <circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/>
                  </svg>
                  <span>Diagnostics</span>
                </span>
                <span class="kbd" aria-hidden="true">⌘2</span>
              </button>
            </li>
            <li>
              <button type="button" class="nav-btn" data-view="fixes">
                <span class="nav-btn-label">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
                    <path d="M14.7 6.3a4 4 0 0 0-5.4 5.4l-6.3 6.3 2.8 2.8 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.6 2.6-2.8-2.8z"/>
                  </svg>
                  <span>Quick Fixes</span>
                </span>
                <span class="kbd" aria-hidden="true">⌘3</span>
              </button>
            </li>
            <li>
              <button type="button" class="nav-btn" data-view="tuning">
                <span class="nav-btn-label">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
                    <line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/>
                  </svg>
                  <span>Kernel Tuning</span>
                </span>
                <span class="kbd" aria-hidden="true">⌘4</span>
              </button>
            </li>
            <li>
              <button type="button" class="nav-btn" data-view="benchmark">
                <span class="nav-btn-label">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
                    <path d="M3 3v18h18"/><path d="M7 16l4-5 4 3 5-7"/>
                  </svg>
                  <span>Benchmark</span>
                </span>
                <span class="kbd" aria-hidden="true">⌘5</span>
              </button>
            </li>
          </ul>
        </nav>
      </div>

      <div class="sidebar-footer">
        <div class="sidebar-status">
          <span class="dot dot-ok" id="link-health-dot" aria-hidden="true"></span>
          <span id="link-health-text">Ready to inspect</span>
        </div>
        <div class="theme-row">
          <label for="theme-select">Appearance</label>
          <select id="theme-select" class="select-compact">
            <option value="system">System</option>
            <option value="light">Light</option>
            <option value="dark">Dark</option>
          </select>
        </div>
      </div>
    </aside>

    <main id="main-content" class="workspace" tabindex="-1">
      <header class="topbar">
        <div>
          <h1 id="view-title" class="topbar-title">Overview</h1>
          <p id="view-subtitle" class="topbar-subtitle">
            Inspect active link hops, live round-trip latency, and macOS TCP/UDP socket buffer ceilings.
          </p>
        </div>
        <div class="topbar-actions">
          <button type="button" id="top-probe-btn" class="btn">
            <span>Probe path</span>
            <span class="kbd" aria-hidden="true">⌘P</span>
          </button>
          <button type="button" id="top-run-all-btn" class="btn btn-primary">
            <span>Run all checks</span>
            <span class="kbd" aria-hidden="true">⌘R</span>
          </button>
        </div>
      </header>

      <div id="snapshot-banner" class="snapshot-banner" hidden>
        <div>
          <div class="snapshot-text">
            <strong>Previous settings backed up</strong>
          </div>
          <div id="snapshot-meta" class="snapshot-meta"></div>
        </div>
        <button type="button" id="open-restore-btn" class="btn btn-sm">Restore previous settings</button>
      </div>

      <div id="notice-bar" class="notice-bar" data-tone="ok" hidden>
        <span id="notice-text"></span>
        <button type="button" id="notice-dismiss-btn" class="btn btn-quiet btn-sm">Dismiss</button>
      </div>

      <!-- VIEW 1: OVERVIEW -->
      <section id="view-overview" class="stack-lg">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Network path telemetry</h2>
              <p class="card-desc">
                Separates local Wi-Fi or Ethernet hops from upstream ISP routing and DNS lookup time before touching kernel parameters.
              </p>
            </div>
            <span id="path-updated-pill" class="pill pill-info">Probing...</span>
          </div>

          <div class="path-strip">
            <div class="hop-card">
              <div class="hop-top">
                <span>This Mac</span>
                <span class="dot dot-info" id="hop-mac-dot" aria-hidden="true"></span>
              </div>
              <div class="hop-metric" id="hop-mac-metric">—</div>
              <div class="hop-sub" id="hop-mac-sub">Checking active link</div>
            </div>

            <div class="hop-card">
              <div class="hop-top">
                <span>Local gateway</span>
                <span class="dot dot-info" id="hop-gw-dot" aria-hidden="true"></span>
              </div>
              <div class="hop-metric" id="hop-gw-metric">—</div>
              <div class="hop-sub" id="hop-gw-sub">Default route</div>
            </div>

            <div class="hop-card">
              <div class="hop-top">
                <span>Internet (1.1.1.1)</span>
                <span class="dot dot-info" id="hop-inet-dot" aria-hidden="true"></span>
              </div>
              <div class="hop-metric" id="hop-inet-metric">—</div>
              <div class="hop-sub" id="hop-inet-sub">ICMP reachability</div>
            </div>

            <div class="hop-card">
              <div class="hop-top">
                <span>DNS resolver</span>
                <span class="dot dot-info" id="hop-dns-dot" aria-hidden="true"></span>
              </div>
              <div class="hop-metric" id="hop-dns-metric">—</div>
              <div class="hop-sub" id="hop-dns-sub">Lookup timing</div>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Live latency &amp; jitter monitor</h2>
              <p class="card-desc">
                Samples ICMP round-trip time every 2 seconds to reveal local Wi-Fi spikes vs. upstream ISP congestion in real time.
              </p>
            </div>
            <label class="check-field">
              <input type="checkbox" id="live-monitor-toggle">
              <span>Live 2s monitor</span>
            </label>
          </div>

          <div class="waveform-wrap">
            <div class="waveform-legend">
              <div class="legend-items">
                <span class="legend-swatch">
                  <span class="swatch-line swatch-inet" aria-hidden="true"></span>
                  <span id="legend-inet-text">Internet RTT: —</span>
                </span>
                <span class="legend-swatch">
                  <span class="swatch-line swatch-gw" aria-hidden="true"></span>
                  <span id="legend-gw-text">Gateway RTT: —</span>
                </span>
              </div>
              <span id="legend-scale-text" class="mono">60-sample window</span>
            </div>
            <svg id="waveform-svg" class="waveform-svg" viewBox="0 0 720 128" preserveAspectRatio="none" aria-hidden="true" focusable="false">
              <line x1="0" y1="32" x2="720" y2="32" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="3 3"/>
              <line x1="0" y1="64" x2="720" y2="64" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="3 3"/>
              <line x1="0" y1="96" x2="720" y2="96" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="3 3"/>
              <polyline id="wave-gw-line" fill="none" stroke="var(--ink-muted)" stroke-width="1.6" points=""/>
              <polyline id="wave-inet-line" fill="none" stroke="var(--accent)" stroke-width="2.2" points=""/>
            </svg>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Kernel TCP/UDP stack parameters</h2>
              <p class="card-desc">
                macOS auto-tunes socket windows for most connections. Values differing from stock macOS defaults are highlighted below.
              </p>
            </div>
            <button type="button" id="refresh-sysctls-btn" class="btn btn-sm">Refresh values</button>
          </div>

          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">Parameter</th>
                  <th scope="col">OID</th>
                  <th scope="col" class="num-col">Current</th>
                  <th scope="col" class="num-col">macOS default</th>
                  <th scope="col">State</th>
                </tr>
              </thead>
              <tbody id="overview-sysctl-tbody"></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- VIEW 2: DIAGNOSTICS -->
      <section id="view-diagnostics" class="stack-md" hidden>
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Diagnostic checks</h2>
              <p class="card-desc">
                Fast local, routing, DNS, and MTU checks run concurrently first; saturation testing (networkQuality) runs afterward so latency readings stay clean.
              </p>
            </div>
            <div class="btn-row">
              <button type="button" id="expand-all-raw-btn" class="btn btn-sm" aria-expanded="false">Expand all raw output</button>
              <button type="button" id="clear-diag-btn" class="btn btn-quiet btn-sm">Clear</button>
            </div>
          </div>

          <div class="btn-row" id="diag-check-buttons">
            <button type="button" class="btn btn-sm" data-check="wifi">Wi-Fi link</button>
            <button type="button" class="btn btn-sm" data-check="ifconfig">Interfaces &amp; MTU</button>
            <button type="button" class="btn btn-sm" data-check="services">Service priority</button>
            <button type="button" class="btn btn-sm" data-check="dns">DNS latency</button>
            <button type="button" class="btn btn-sm" data-check="ping">Gateway &amp; ping</button>
            <button type="button" class="btn btn-sm" data-check="pmtud">Path MTU</button>
            <button type="button" class="btn btn-sm" data-check="tcp_stats">TCP &amp; sockets</button>
            <button type="button" class="btn btn-sm" data-check="networkquality">Network quality</button>
          </div>
        </div>

        <div id="diag-progress" class="progress-strip" hidden>
          <progress id="diag-progress-bar" max="8" value="0"></progress>
          <span id="diag-progress-label" class="num">Running checks...</span>
        </div>

        <div id="diag-results" class="stack-md">
          <div class="empty-state">
            Select an individual check above or press <strong>Run all checks</strong> (<span class="mono">⌘R</span>) to inspect your network path.
          </div>
        </div>
      </section>

      <!-- VIEW 3: QUICK FIXES -->
      <section id="view-fixes" class="stack-lg" hidden>
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Target network service</h2>
              <p class="card-desc">
                Choose which active macOS network service receives DNS, MTU, or DHCP updates. Changes prompt via macOS Authentication and save a rollback snapshot automatically.
              </p>
            </div>
            <button type="button" id="refresh-services-btn" class="btn btn-sm">Refresh services</button>
          </div>

          <div class="grid-2">
            <div class="field-group">
              <label class="field-label" for="service-select">Active macOS service</label>
              <span id="service-select-hint" class="field-hint">Applies to DNS server and interface MTU controls below.</span>
              <select id="service-select" class="select-input" aria-describedby="service-select-hint"></select>
            </div>
            <div class="findings-grid" id="selected-service-summary"></div>
          </div>
        </div>

        <div class="grid-2">
          <div class="card stack-md">
            <div>
              <h2 class="card-title">DNS resolvers &amp; cache</h2>
              <p class="card-desc">
                Replace slow router DNS forwarders with low-latency public anycast resolvers and flush <code>mDNSResponder</code>.
              </p>
            </div>
            <div class="btn-row">
              <button type="button" class="btn btn-sm" data-dns-preset="cloudflare">Cloudflare (1.1.1.1)</button>
              <button type="button" class="btn btn-sm" data-dns-preset="google">Google (8.8.8.8)</button>
              <button type="button" class="btn btn-sm" data-dns-preset="quad9">Quad9 (9.9.9.9)</button>
              <button type="button" class="btn btn-sm" data-dns-preset="dhcp">Reset to DHCP</button>
            </div>
            <div class="btn-row">
              <button type="button" id="flush-dns-btn" class="btn btn-sm">Flush macOS DNS cache</button>
            </div>
          </div>

          <div class="card stack-md">
            <div>
              <h2 class="card-title">Service routing priority</h2>
              <p class="card-desc">
                macOS routes default traffic over the highest-ordered active service. Ensure wired Ethernet sits ahead of Wi-Fi when docked.
              </p>
            </div>
            <div id="service-order-preview" class="field-hint mono"></div>
            <div class="btn-row">
              <button type="button" id="prioritize-eth-btn" class="btn btn-sm">Prioritize wired Ethernet over Wi-Fi</button>
            </div>
          </div>
        </div>

        <div class="card stack-md">
          <div>
            <h2 class="card-title">Interface MTU &amp; DHCP lease</h2>
            <p class="card-desc">
              Align packet size on VPN, PPPoE, or cellular links where standard 1500-byte frames fragment, or request a fresh router DHCP lease.
            </p>
          </div>

          <div class="btn-row">
            <button type="button" class="btn btn-sm" data-mtu-preset="1500">Set MTU 1500 (Standard)</button>
            <button type="button" class="btn btn-sm" data-mtu-preset="1420">Set MTU 1420 (VPN / WireGuard)</button>
            <button type="button" id="renew-dhcp-btn" class="btn btn-sm">Renew DHCP lease</button>
          </div>

          <div class="grid-2">
            <div class="field-group">
              <label class="field-label" for="custom-mtu-input">Custom MTU (bytes)</label>
              <span id="custom-mtu-hint" class="field-hint">Allowed range: 576 to 9000 bytes.</span>
              <div class="btn-row">
                <input type="number" id="custom-mtu-input" class="text-input num-input" min="576" max="9000" value="1500" aria-describedby="custom-mtu-hint">
                <button type="button" id="apply-custom-mtu-btn" class="btn btn-sm">Apply custom MTU</button>
              </div>
            </div>
            <div class="field-group">
              <span class="field-label">TCP segment alignment</span>
              <span class="field-hint">Keeps un-probed TCP SYN segments inside the interface frame ceiling.</span>
              <label class="check-field">
                <input type="checkbox" id="sync-mss-checkbox" checked>
                <span>Sync net.inet.tcp.mssdflt to MTU − 40</span>
              </label>
            </div>
          </div>
        </div>
      </section>

      <!-- VIEW 4: KERNEL TUNING -->
      <section id="view-tuning" class="stack-lg" hidden>
        <div class="card stack-md">
          <div class="card-header">
            <div>
              <h2 class="card-title">Tuning profiles</h2>
              <p class="card-desc">
                Apply a validated bundle of <code>sysctl</code> socket buffer, window scaling, and congestion signaling parameters. Select a profile to preview its diff against live kernel values.
              </p>
            </div>
          </div>
          <div class="preset-grid" id="preset-cards-grid"></div>
          <div id="preset-diff-box" class="table-wrap" hidden>
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">Parameter</th>
                  <th scope="col" class="num-col">Current</th>
                  <th scope="col" class="num-col">Target</th>
                </tr>
              </thead>
              <tbody id="preset-diff-tbody"></tbody>
            </table>
          </div>
        </div>

        <div class="card stack-md">
          <div class="card-header">
            <div>
              <h2 class="card-title">Per-parameter editor</h2>
              <p class="card-desc">
                Only modified keys are written to <code>sysctl -w</code>, with <code>kern.ipc.maxsockbuf</code> ordered first so raised auto-tuning ceilings succeed cleanly.
              </p>
            </div>
            <div class="btn-row">
              <button type="button" id="reset-sysctl-edits-btn" class="btn btn-sm" disabled>Reset edits</button>
              <button type="button" id="apply-sysctl-edits-btn" class="btn btn-primary btn-sm" disabled>Apply changes</button>
            </div>
          </div>

          <div id="sysctl-editor-list" class="sysctl-list"></div>
        </div>

        <div class="card stack-md">
          <div class="card-header">
            <div>
              <h2 class="card-title">Boot persistence (LaunchDaemon)</h2>
              <p class="card-desc">
                Kernel <code>sysctl -w</code> changes reset on macOS reboot. Install a root-owned LaunchDaemon (<code>com.cwmoriarty.tcpoptimizer</code>) to re-apply a profile automatically at startup.
              </p>
            </div>
            <span id="persistence-pill" class="pill pill-info">Checking...</span>
          </div>

          <div class="grid-2">
            <div class="field-group">
              <label class="field-label" for="persist-preset-select">Profile to apply at boot</label>
              <span id="persist-preset-hint" class="field-hint">Writes <code>/usr/local/sbin/tcpoptimizer-apply.sh</code> and loads <code>/Library/LaunchDaemons/com.cwmoriarty.tcpoptimizer.plist</code>.</span>
              <select id="persist-preset-select" class="select-input" aria-describedby="persist-preset-hint"></select>
            </div>
            <div class="btn-row">
              <button type="button" id="install-persist-btn" class="btn btn-sm">Install boot daemon</button>
              <button type="button" id="uninstall-persist-btn" class="btn btn-sm">Remove boot daemon</button>
            </div>
          </div>
        </div>
      </section>

      <!-- VIEW 5: BENCHMARK -->
      <section id="view-benchmark" class="stack-lg" hidden>
        <div class="card stack-md">
          <div class="card-header">
            <div>
              <h2 class="card-title">Before &amp; after verification</h2>
              <p class="card-desc">
                Capture a baseline across DNS latency, gateway/internet ping, throughput, and loaded responsiveness, apply your changes, then run a comparison to verify real impact.
              </p>
            </div>
            <div class="btn-row">
              <button type="button" id="capture-baseline-btn" class="btn">1. Capture baseline</button>
              <button type="button" id="run-compare-btn" class="btn btn-primary" disabled>2. Compare against baseline</button>
            </div>
          </div>

          <div id="benchmark-progress" class="progress-strip" hidden>
            <progress></progress>
            <span id="benchmark-progress-label">Measuring DNS, ping, and networkQuality (~25s)...</span>
          </div>

          <div id="baseline-summary-box" hidden>
            <h3 class="card-title">Baseline snapshot</h3>
            <div id="baseline-findings-grid" class="findings-grid"></div>
          </div>
        </div>

        <div id="comparison-card" class="card stack-md" hidden>
          <div class="card-header">
            <div>
              <h2 class="card-title">Measured delta</h2>
              <p id="comparison-summary-text" class="card-desc"></p>
            </div>
            <span id="comparison-verdict-pill" class="pill pill-info"></span>
          </div>

          <div id="comparison-bars" class="delta-chart"></div>

          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">Metric</th>
                  <th scope="col" class="num-col">Baseline</th>
                  <th scope="col" class="num-col">Current</th>
                  <th scope="col" class="num-col">Delta</th>
                  <th scope="col">Result</th>
                </tr>
              </thead>
              <tbody id="comparison-tbody"></tbody>
            </table>
          </div>
        </div>
      </section>
    </main>
  </div>

  <dialog id="restore-dialog" closedby="any" aria-labelledby="restore-dialog-title">
    <h1 id="restore-dialog-title" class="dialog-title">Restore previous network settings?</h1>
    <p id="restore-dialog-desc" class="dialog-body">
      This reverts sysctl values, DNS servers, MTU, and service priority to the snapshot captured prior to your last change.
    </p>
    <form method="dialog" class="dialog-actions">
      <button type="submit" value="cancel" class="btn" autofocus>Cancel</button>
      <button type="submit" value="confirm" class="btn btn-primary">Restore settings</button>
    </form>
  </dialog>

  <script type="application/json" id="initial-state">__INITIAL_STATE_JSON__</script>
  <script>
    (() => {
      "use strict";

      const TOKEN = document.querySelector('meta[name="session-token"]')?.content || "";
      const state = JSON.parse(document.getElementById("initial-state").textContent || "{}");

      const VIEW_META = {
        overview: {
          title: "Overview",
          subtitle: "Inspect active link hops, live round-trip latency, and macOS TCP/UDP socket buffer ceilings."
        },
        diagnostics: {
          title: "Diagnostics",
          subtitle: "Isolate Wi-Fi, Ethernet cable, DNS, MTU, or bufferbloat bottlenecks before tuning kernel buffers."
        },
        fixes: {
          title: "Quick Fixes",
          subtitle: "Apply macOS network remediations for DNS resolvers, MTU alignment, DHCP leases, and Ethernet routing priority."
        },
        tuning: {
          title: "Kernel Tuning",
          subtitle: "Apply validated TCP/UDP profiles, tune individual sysctl parameters, or configure boot-time persistence."
        },
        benchmark: {
          title: "Benchmark",
          subtitle: "Verify whether changes measurably improved throughput, idle ping, DNS speed, or loaded responsiveness."
        }
      };

      const PRESET_DESCRIPTIONS = {
        "Balanced Gigabit": "Raises auto-tuning socket buffers to 8 MB with window scale 6 and ECN enabled for fiber and gigabit Wi-Fi 6/6E.",
        "High-Throughput / Large Downloads": "Expands TCP auto-buffers to 16 MB and UDP/QUIC receive buffers to 4 MB for high bandwidth-delay transfers.",
        "Low-Latency / Gaming": "Disables delayed ACKs (delayed_ack=0) and enables ECN + L4S congestion signaling for interactive traffic.",
        "macOS Default (reset)": "Restores out-of-the-box macOS kernel buffer sizes, window scaling, and heuristic delayed ACKs."
      };

      const DNS_PRESETS = {
        cloudflare: ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
        google: ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
        quad9: ["9.9.9.9", "149.112.112.112"],
        dhcp: ["Empty"]
      };

      let activeView = "overview";
      let diagBusy = false;
      let selectedPresetPreview = "Balanced Gigabit";
      let waveSamples = [];
      let liveMonitorTimer = null;
      let liveProbeInFlight = false;
      let allRawExpanded = false;

      // --- Helpers ---
      function el(tag, attrs = {}, children = []) {
        const node = document.createElement(tag);
        for (const [k, v] of Object.entries(attrs)) {
          if (v === null || v === undefined || v === false) continue;
          if (k === "className") node.className = v;
          else if (k === "textContent") node.textContent = v;
          else if (k === "dataset") {
            for (const [dk, dv] of Object.entries(v)) node.dataset[dk] = dv;
          } else if (v === true) node.setAttribute(k, "");
          else node.setAttribute(k, String(v));
        }
        for (const child of children) {
          if (child === null || child === undefined) continue;
          node.append(typeof child === "string" ? document.createTextNode(child) : child);
        }
        return node;
      }

      function announce(msg) {
        const region = document.getElementById("live-announcer");
        if (region) region.textContent = msg;
      }

      function showNotice(msg, tone = "ok") {
        const bar = document.getElementById("notice-bar");
        const txt = document.getElementById("notice-text");
        bar.dataset.tone = tone;
        txt.textContent = msg;
        bar.hidden = false;
        announce(msg);
      }

      function formatBytesHuman(key, val) {
        if (val === null || val === undefined || val === "") return "unavailable";
        const n = Number(val);
        if (!Number.isFinite(n)) return String(val);
        const meta = state.tcp_keys?.[key];
        if (meta && meta.label.includes("bytes")) {
          if (n >= 1048576) {
            const mb = (n / 1048576).toFixed(n % 1048576 === 0 ? 0 : 2);
            return `${n.toLocaleString()} (${mb} MB)`;
          }
          if (n >= 1024) {
            const kb = (n / 1024).toFixed(n % 1024 === 0 ? 0 : 1);
            return `${n.toLocaleString()} (${kb} KB)`;
          }
        }
        return n.toLocaleString();
      }

      function statusLabel(status) {
        if (status === "OK") return "Healthy";
        if (status === "WARNING") return "Attention";
        if (status === "ERROR") return "Fault";
        return "Info";
      }

      function statusClass(status) {
        const s = (status || "INFO").toLowerCase();
        if (s === "ok") return "ok";
        if (s === "warning") return "warning";
        if (s === "error") return "error";
        return "info";
      }

      async function api(path, method = "GET", body = null) {
        const headers = { "X-Session-Token": TOKEN };
        const opts = { method, headers };
        if (body !== null) {
          headers["Content-Type"] = "application/json";
          opts.body = JSON.stringify(body);
        }
        const res = await fetch(path, opts);
        const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
        if (!res.ok && !data.error) {
          data.error = `Request failed (${res.status})`;
        }
        return data;
      }

      // --- Navigation ---
      function switchView(view) {
        if (!VIEW_META[view]) return;
        activeView = view;
        document.getElementById("view-title").textContent = VIEW_META[view].title;
        document.getElementById("view-subtitle").textContent = VIEW_META[view].subtitle;

        for (const btn of document.querySelectorAll(".nav-btn[data-view]")) {
          if (btn.dataset.view === view) {
            btn.setAttribute("aria-current", "page");
          } else {
            btn.removeAttribute("aria-current");
          }
        }
        for (const key of Object.keys(VIEW_META)) {
          const sec = document.getElementById(`view-${key}`);
          if (sec) sec.hidden = key !== view;
        }
        window.scrollTo(0, 0);
      }

      // --- Theme ---
      function initTheme() {
        const select = document.getElementById("theme-select");
        const saved = localStorage.getItem("tcpopt-theme") || "system";
        select.value = saved;
        applyTheme(saved);
        select.addEventListener("change", () => {
          const val = select.value;
          localStorage.setItem("tcpopt-theme", val);
          applyTheme(val);
        });
      }

      function applyTheme(mode) {
        if (mode === "light" || mode === "dark") {
          document.documentElement.dataset.theme = mode;
        } else {
          delete document.documentElement.dataset.theme;
        }
      }

      // --- Snapshot Banner & Modal Dialog ---
      function renderSnapshotBanner() {
        const banner = document.getElementById("snapshot-banner");
        const meta = document.getElementById("snapshot-meta");
        const snap = state.snapshot;
        if (snap && snap.timestamp) {
          meta.textContent = `Captured ${snap.timestamp} before "${snap.reason || "configuration change"}"`;
          banner.hidden = false;
        } else {
          banner.hidden = true;
        }
      }

      function initRestoreDialog() {
        const dialog = document.getElementById("restore-dialog");
        const openBtn = document.getElementById("open-restore-btn");

        openBtn.addEventListener("click", () => {
          const snap = state.snapshot;
          if (snap) {
            document.getElementById("restore-dialog-desc").textContent =
              `This restores sysctl parameters, DNS resolvers, MTU, and service priority captured ${snap.timestamp} (before "${snap.reason || "last change"}").`;
          }
          dialog.showModal();
        });

        dialog.addEventListener("close", async () => {
          const choice = dialog.returnValue;
          dialog.returnValue = "";
          if (choice === "confirm") {
            const res = await api("/api/snapshot/restore", "POST", {});
            if (res.ok) {
              if (res.state) Object.assign(state, res.state);
              renderAllFromState();
              showNotice(res.message || "Restored previous network settings.", "ok");
            } else {
              showNotice(res.error || "Failed to restore snapshot.", "error");
            }
          }
        });

        // Safari / WebKit fallback when closedBy is not implemented
        if (!("closedBy" in HTMLDialogElement.prototype)) {
          let downOutside = false;
          dialog.addEventListener("pointerdown", (e) => {
            if (e.target !== dialog) {
              downOutside = false;
              return;
            }
            const r = dialog.getBoundingClientRect();
            downOutside = e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
          });
          dialog.addEventListener("pointerup", (e) => {
            if (!downOutside || e.target !== dialog) return;
            const r = dialog.getBoundingClientRect();
            const upOutside = e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
            if (upOutside) dialog.close("dismiss");
          });
        }
      }

      // --- Overview Sysctl Table ---
      function renderOverviewSysctls() {
        const tbody = document.getElementById("overview-sysctl-tbody");
        tbody.replaceChildren();
        const keys = state.tcp_keys || {};
        const current = state.sysctls || {};
        const defaults = state.macos_defaults || {};

        for (const [key, meta] of Object.entries(keys)) {
          const curVal = current[key];
          const defVal = defaults[key];
          const isModified = curVal !== null && curVal !== undefined && defVal !== undefined && String(curVal) !== String(defVal);

          const tr = el("tr", {}, [
            el("td", { textContent: meta.label }),
            el("td", {}, [el("code", { textContent: key })]),
            el("td", { className: "num-col mono", textContent: formatBytesHuman(key, curVal) }),
            el("td", { className: "num-col mono", textContent: formatBytesHuman(key, defVal) }),
            el("td", {}, [
              el("span", {
                className: `pill ${isModified ? "pill-ok" : "pill-info"}`,
                textContent: curVal === null || curVal === undefined ? "Unsupported" : (isModified ? "Tuned" : "Default")
              })
            ])
          ]);
          tbody.append(tr);
        }
      }

      // --- Network Path Telemetry & Waveform ---
      function updateHopUI(hop) {
        if (!hop) return;

        // Mac / Link hop
        if (hop.link) {
          document.getElementById("hop-mac-metric").textContent = hop.link.headline || "Active";
          document.getElementById("hop-mac-sub").textContent = hop.link.detail || "";
          document.getElementById("hop-mac-dot").className = `dot dot-${statusClass(hop.link.status)}`;
        }

        // Gateway hop
        if (hop.gateway) {
          document.getElementById("hop-gw-metric").textContent =
            hop.gateway.rtt_ms !== null && hop.gateway.rtt_ms !== undefined
              ? `${hop.gateway.rtt_ms.toFixed(1)} ms`
              : (hop.gateway.ip ? "Timeout" : "None");
          document.getElementById("hop-gw-sub").textContent = hop.gateway.detail || "Default gateway";
          document.getElementById("hop-gw-dot").className = `dot dot-${statusClass(hop.gateway.status)}`;
        }

        // Internet hop
        if (hop.internet) {
          document.getElementById("hop-inet-metric").textContent =
            hop.internet.rtt_ms !== null && hop.internet.rtt_ms !== undefined
              ? `${hop.internet.rtt_ms.toFixed(1)} ms`
              : "Unreachable";
          document.getElementById("hop-inet-sub").textContent = hop.internet.detail || "1.1.1.1";
          document.getElementById("hop-inet-dot").className = `dot dot-${statusClass(hop.internet.status)}`;
        }

        // DNS hop
        if (hop.dns) {
          document.getElementById("hop-dns-metric").textContent =
            hop.dns.ms !== null && hop.dns.ms !== undefined ? `${Math.round(hop.dns.ms)} ms` : "Failed";
          document.getElementById("hop-dns-sub").textContent = hop.dns.detail || "System resolver";
          document.getElementById("hop-dns-dot").className = `dot dot-${statusClass(hop.dns.status)}`;
        }

        // Overall health dot in sidebar
        const statuses = [hop.link?.status, hop.gateway?.status, hop.internet?.status, hop.dns?.status];
        let overall = "OK";
        if (statuses.includes("ERROR")) overall = "ERROR";
        else if (statuses.includes("WARNING")) overall = "WARNING";

        document.getElementById("link-health-dot").className = `dot dot-${statusClass(overall)}`;
        document.getElementById("link-health-text").textContent =
          overall === "OK" ? "Path healthy" : (overall === "WARNING" ? "Bottleneck detected" : "Link fault");

        const pill = document.getElementById("path-updated-pill");
        pill.className = `pill pill-${statusClass(overall)}`;
        pill.textContent = statusLabel(overall);

        if (hop.gateway?.rtt_ms !== undefined || hop.internet?.rtt_ms !== undefined) {
          pushWaveSample(hop.gateway?.rtt_ms ?? null, hop.internet?.rtt_ms ?? null);
        }
      }

      function pushWaveSample(gwMs, inetMs) {
        waveSamples.push({ gw: gwMs, inet: inetMs });
        if (waveSamples.length > 60) waveSamples.shift();
        renderWaveform();
      }

      function renderWaveform() {
        const gwLine = document.getElementById("wave-gw-line");
        const inetLine = document.getElementById("wave-inet-line");
        const gwLegend = document.getElementById("legend-gw-text");
        const inetLegend = document.getElementById("legend-inet-text");
        const scaleLegend = document.getElementById("legend-scale-text");

        if (!waveSamples.length) {
          gwLine.setAttribute("points", "");
          inetLine.setAttribute("points", "");
          return;
        }

        const vals = [];
        for (const s of waveSamples) {
          if (typeof s.gw === "number") vals.push(s.gw);
          if (typeof s.inet === "number") vals.push(s.inet);
        }
        const ceiling = Math.max(25, ...(vals.length ? vals : [25])) * 1.18;
        scaleLegend.textContent = `0–${Math.round(ceiling)} ms scale (${waveSamples.length}/60 samples)`;

        const last = waveSamples[waveSamples.length - 1];
        gwLegend.textContent = typeof last.gw === "number" ? `Gateway RTT: ${last.gw.toFixed(1)} ms` : "Gateway RTT: —";
        inetLegend.textContent = typeof last.inet === "number" ? `Internet RTT: ${last.inet.toFixed(1)} ms` : "Internet RTT: —";

        const width = 720;
        const height = 128;
        const padY = 10;
        const stepX = width / 59;

        const buildPoints = (field) => {
          const pts = [];
          waveSamples.forEach((s, idx) => {
            const v = s[field];
            if (typeof v !== "number") return;
            const x = idx * stepX;
            const y = height - padY - (Math.min(v, ceiling) / ceiling) * (height - padY * 2);
            pts.push(`${x.toFixed(1)},${y.toFixed(1)}`);
          });
          return pts.join(" ");
        };

        gwLine.setAttribute("points", buildPoints("gw"));
        inetLine.setAttribute("points", buildPoints("inet"));
      }

      async function runPathProbe(quiet = false) {
        const btn = document.getElementById("top-probe-btn");
        btn.disabled = true;
        try {
          const res = await api("/api/path-probe");
          if (res.ok && res.hop) {
            updateHopUI(res.hop);
            if (!quiet) announce("Network path telemetry updated.");
          }
        } finally {
          btn.disabled = false;
        }
      }

      async function tickLivePulse() {
        if (liveProbeInFlight) return;
        liveProbeInFlight = true;
        try {
          const res = await api("/api/pulse");
          if (res.ok) {
            pushWaveSample(res.gw_ms, res.inet_ms);
            if (typeof res.gw_ms === "number") {
              document.getElementById("hop-gw-metric").textContent = `${res.gw_ms.toFixed(1)} ms`;
            }
            if (typeof res.inet_ms === "number") {
              document.getElementById("hop-inet-metric").textContent = `${res.inet_ms.toFixed(1)} ms`;
            }
          }
        } finally {
          liveProbeInFlight = false;
        }
      }

      function initLiveMonitor() {
        const toggle = document.getElementById("live-monitor-toggle");
        toggle.addEventListener("change", () => {
          if (toggle.checked) {
            tickLivePulse();
            liveMonitorTimer = setInterval(tickLivePulse, 2000);
            announce("Live 2-second latency monitor started.");
          } else if (liveMonitorTimer) {
            clearInterval(liveMonitorTimer);
            liveMonitorTimer = null;
            announce("Live latency monitor paused.");
          }
        });
      }

      // --- Diagnostics ---
      function setDiagBusy(busy, labelText = "", step = 0, total = 8) {
        diagBusy = busy;
        document.getElementById("top-run-all-btn").disabled = busy;
        for (const b of document.querySelectorAll("#diag-check-buttons button")) {
          b.disabled = busy;
        }
        const prog = document.getElementById("diag-progress");
        const bar = document.getElementById("diag-progress-bar");
        const lbl = document.getElementById("diag-progress-label");
        if (busy) {
          prog.hidden = false;
          bar.max = total;
          bar.value = step;
          lbl.textContent = labelText;
        } else {
          prog.hidden = true;
        }
      }

      function createReportCard(rep) {
        const stClass = statusClass(rep.status);

        const headLeft = el("div", {}, [
          el("div", { className: "diag-title-row" }, [
            el("span", { className: `dot dot-${stClass}`, "aria-hidden": "true" }),
            el("h3", { className: "card-title", textContent: rep.title }),
            el("span", { className: `pill pill-${stClass}`, textContent: statusLabel(rep.status) })
          ]),
          el("p", { className: "diag-summary", textContent: rep.summary })
        ]);

        const cmdCode = rep.cmd ? el("code", { className: "kbd", textContent: rep.cmd }) : null;
        const header = el("div", { className: "diag-head" }, [headLeft, cmdCode]);

        const cardChildren = [header];

        if (rep.findings && rep.findings.length) {
          const dl = el("dl", { className: "findings-grid" });
          for (const item of rep.findings) {
            dl.append(
              el("div", { className: "finding-item" }, [
                el("dt", { className: "finding-key", textContent: item.key }),
                el("dd", { className: "finding-val", textContent: item.value })
              ])
            );
          }
          cardChildren.push(dl);
        }

        if (rep.issues && rep.issues.length) {
          const ul = el("ul", { className: "issue-list" });
          for (const iss of rep.issues) {
            const sevTone = statusClass(iss.severity);
            ul.append(
              el("li", { className: "issue-item", dataset: { sev: iss.severity } }, [
                el("span", { className: `pill pill-${sevTone}`, textContent: statusLabel(iss.severity) }),
                el("span", { textContent: iss.description })
              ])
            );
          }
          cardChildren.push(ul);
        }

        if (rep.recommendations && rep.recommendations.length) {
          const recs = el("ul", { className: "rec-list" },
            rep.recommendations.map((r) => el("li", { textContent: r }))
          );
          cardChildren.push(recs);
        }

        // Inline 1-click remediation buttons
        if (rep.actions && rep.actions.length) {
          const actRow = el("div", { className: "btn-row" });
          for (const act of rep.actions) {
            const btn = el("button", {
              type: "button",
              className: "btn btn-primary btn-sm",
              textContent: act.label
            });
            btn.addEventListener("click", () => executeInlineAction(act, btn));
            actRow.append(btn);
          }
          cardChildren.push(actRow);
        }

        // Native <details> + <summary> raw CLI disclosure (no headings inside summary)
        const rawText = (rep.raw || "").trim() || "(no output)";
        const copyBtn = el("button", { type: "button", className: "btn btn-quiet btn-sm", textContent: "Copy raw output" });
        copyBtn.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(rawText);
            copyBtn.textContent = "Copied";
            setTimeout(() => { copyBtn.textContent = "Copy raw output"; }, 1500);
          } catch {
            showNotice("Clipboard access unavailable.", "warning");
          }
        });

        const details = el("details", { className: "raw-disclosure", open: allRawExpanded }, [
          el("summary", { className: "raw-summary" }, [
            el("span", { textContent: "Raw CLI output" })
          ]),
          el("div", { className: "raw-panel stack-md" }, [
            el("pre", {
              className: "cli-pre",
              role: "region",
              "aria-label": `${rep.title} raw CLI output`,
              tabindex: "0"
            }, [el("code", { textContent: rawText })]),
            el("div", { className: "btn-row" }, [copyBtn])
          ])
        ]);
        details.addEventListener("toggle", syncExpandAllButtonState);
        cardChildren.push(details);

        return el("article", { className: "diag-card" }, cardChildren);
      }

      function appendReportCard(rep, clearFirst = false) {
        const container = document.getElementById("diag-results");
        if (clearFirst || container.querySelector(".empty-state")) {
          container.replaceChildren();
        }
        container.append(createReportCard(rep));
      }

      function syncExpandAllButtonState() {
        const disclosures = [...document.querySelectorAll("#diag-results details.raw-disclosure")];
        const expandBtn = document.getElementById("expand-all-raw-btn");
        if (!disclosures.length) {
          allRawExpanded = false;
          expandBtn.setAttribute("aria-expanded", "false");
          expandBtn.textContent = "Expand all raw output";
          return;
        }
        const everyOpen = disclosures.every((d) => d.open);
        allRawExpanded = everyOpen;
        expandBtn.setAttribute("aria-expanded", String(everyOpen));
        expandBtn.textContent = everyOpen ? "Collapse all raw output" : "Expand all raw output";
      }

      async function runSingleCheck(checkName) {
        if (diagBusy) return;
        switchView("diagnostics");
        const isSlow = checkName === "networkquality";
        setDiagBusy(
          true,
          isSlow ? "Running networkQuality saturation test (~20–30s)..." : `Running ${checkName} check...`,
          0,
          1
        );
        try {
          const res = await api(`/api/diag/${encodeURIComponent(checkName)}`, "POST", {});
          if (res.ok && res.report) {
            appendReportCard(res.report, false);
            announce(`Completed ${res.report.title}: ${res.report.status}`);
          } else {
            showNotice(res.error || "Diagnostic check failed.", "error");
          }
        } finally {
          setDiagBusy(false);
        }
      }

      async function runAllChecks() {
        if (diagBusy) return;
        switchView("diagnostics");
        const container = document.getElementById("diag-results");
        container.replaceChildren();
        setDiagBusy(true, "Running parallel link, routing, DNS, and MTU checks (1/8)...", 0, 8);

        try {
          const res = await fetch("/api/diag-all", {
            method: "POST",
            headers: { "X-Session-Token": TOKEN }
          });
          if (!res.ok || !res.body) {
            showNotice(`Failed to start diagnostics (${res.status})`, "error");
            return;
          }
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";
          let completed = 0;

          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split("\n");
            buffer = lines.pop() || "";

            for (const line of lines) {
              if (!line.trim()) continue;
              const msg = JSON.parse(line);
              if (msg.type === "status") {
                setDiagBusy(true, msg.message, completed, msg.total || 8);
              } else if (msg.type === "report") {
                completed += 1;
                appendReportCard(msg.report, false);
                setDiagBusy(true, `Completed ${completed}/8: ${msg.report.title}`, completed, 8);
              } else if (msg.type === "hop") {
                updateHopUI(msg.hop);
              }
            }
          }
          announce("Completed all 8 network diagnostic checks.");
        } catch (err) {
          showNotice(`Diagnostic stream interrupted: ${err.message}`, "error");
        } finally {
          setDiagBusy(false);
        }
      }

      async function executeInlineAction(act, btn) {
        btn.disabled = true;
        try {
          const selectedSvc = document.getElementById("service-select").value || null;
          const res = await api("/api/action", "POST", { ...act, service: selectedSvc });
          if (res.ok) {
            if (res.state) Object.assign(state, res.state);
            renderAllFromState();
            showNotice(res.message || `Applied: ${act.label}`, "ok");
          } else {
            showNotice(res.error || "Action cancelled or failed.", "error");
          }
        } finally {
          btn.disabled = false;
        }
      }

      // --- Quick Fixes ---
      function renderServices() {
        const select = document.getElementById("service-select");
        const summary = document.getElementById("selected-service-summary");
        const orderPreview = document.getElementById("service-order-preview");
        const services = state.services || [];

        const prev = select.value;
        select.replaceChildren();
        for (const svc of services) {
          const devPart = svc.device ? ` (${svc.device})` : "";
          const statePart = svc.active ? " · Connected" : "";
          select.append(el("option", {
            value: svc.name,
            textContent: `${svc.name}${devPart}${statePart}`
          }));
        }
        if (services.some((s) => s.name === prev)) {
          select.value = prev;
        } else {
          const preferred = services.find((s) => s.primary) || services.find((s) => s.active) || services[0];
          if (preferred) select.value = preferred.name;
        }

        orderPreview.textContent = services.length
          ? `Current priority: ${services.map((s, i) => `${i + 1}. ${s.name}${s.device ? ` (${s.device})` : ""}`).join(" → ")}`
          : "No enabled network services detected.";

        updateSelectedServiceSummary();
      }

      function updateSelectedServiceSummary() {
        const select = document.getElementById("service-select");
        const summary = document.getElementById("selected-service-summary");
        summary.replaceChildren();
        const svc = (state.services || []).find((s) => s.name === select.value);
        if (!svc) {
          summary.append(el("div", { className: "field-hint", textContent: "No service selected." }));
          return;
        }
        const pairs = [
          ["Hardware device", svc.device || "Virtual"],
          ["Configured DNS", svc.dns || "DHCP automatic"],
          ["Interface MTU", svc.mtu || "Standard (1500)"]
        ];
        for (const [k, v] of pairs) {
          summary.append(
            el("div", { className: "finding-item" }, [
              el("div", { className: "finding-key", textContent: k }),
              el("div", { className: "finding-val", textContent: v })
            ])
          );
        }
      }

      // --- Kernel Tuning (Presets, Per-Key Editor, Persistence) ---
      function renderPresets() {
        const grid = document.getElementById("preset-cards-grid");
        grid.replaceChildren();
        const presets = state.presets || {};

        for (const name of Object.keys(presets)) {
          const isSelected = selectedPresetPreview === name;
          const previewBtn = el("button", {
            type: "button",
            className: "btn btn-sm",
            textContent: "Preview diff"
          });
          previewBtn.addEventListener("click", () => {
            selectedPresetPreview = name;
            renderPresets();
            renderPresetDiff(name);
          });

          const applyBtn = el("button", {
            type: "button",
            className: "btn btn-primary btn-sm",
            textContent: "Apply profile"
          });
          applyBtn.addEventListener("click", async () => {
            applyBtn.disabled = true;
            try {
              const res = await api("/api/preset", "POST", { name });
              if (res.ok) {
                if (res.state) Object.assign(state, res.state);
                renderAllFromState();
                showNotice(res.message || `Applied profile '${name}'.`, "ok");
              } else {
                showNotice(res.error || `Failed to apply '${name}'.`, "error");
              }
            } finally {
              applyBtn.disabled = false;
            }
          });

          const card = el("div", {
            className: "preset-card",
            dataset: { selected: isSelected ? "true" : "false" }
          }, [
            el("div", {}, [
              el("h3", { className: "card-title", textContent: name }),
              el("p", { className: "card-desc", textContent: PRESET_DESCRIPTIONS[name] || "" })
            ]),
            el("div", { className: "btn-row" }, [previewBtn, applyBtn])
          ]);
          grid.append(card);
        }
        renderPresetDiff(selectedPresetPreview);
      }

      function renderPresetDiff(name) {
        const box = document.getElementById("preset-diff-box");
        const tbody = document.getElementById("preset-diff-tbody");
        tbody.replaceChildren();
        const targetMap = (state.presets && state.presets[name]) || state.macos_defaults || {};
        const current = state.sysctls || {};

        let count = 0;
        for (const [k, targetVal] of Object.entries(targetMap)) {
          const curVal = current[k];
          if (curVal !== null && curVal !== undefined && String(curVal) === String(targetVal)) continue;
          count += 1;
          tbody.append(
            el("tr", {}, [
              el("td", {}, [
                el("div", { textContent: state.tcp_keys?.[k]?.label || k }),
                el("code", { className: "sysctl-key", textContent: k })
              ]),
              el("td", { className: "num-col mono", textContent: formatBytesHuman(k, curVal) }),
              el("td", { className: "num-col mono", textContent: formatBytesHuman(k, targetVal) })
            ])
          );
        }
        if (count === 0) {
          tbody.append(
            el("tr", {}, [
              el("td", { colspan: "3", className: "field-hint", textContent: `All parameters in '${name}' already match live kernel values.` })
            ])
          );
        }
        box.hidden = false;
      }

      function renderSysctlEditor() {
        const list = document.getElementById("sysctl-editor-list");
        list.replaceChildren();
        const keys = state.tcp_keys || {};
        const current = state.sysctls || {};

        for (const [key, meta] of Object.entries(keys)) {
          const inputId = `sysctl-${key.replace(/\./g, "-")}`;
          const hintId = `${inputId}-hint`;
          const curVal = current[key] ?? "";

          const input = el("input", {
            type: "number",
            id: inputId,
            className: "text-input num-input",
            min: meta.min,
            max: meta.max,
            value: curVal,
            "aria-describedby": hintId,
            dataset: { key, orig: curVal === null ? "" : String(curVal) }
          });
          input.addEventListener("input", updateSysctlDirtyState);

          const row = el("div", { className: "sysctl-row" }, [
            el("div", { className: "field-group" }, [
              el("label", { className: "field-label", for: inputId, textContent: meta.label }),
              el("code", { className: "sysctl-key", textContent: key }),
              el("span", {
                id: hintId,
                className: "field-hint",
                textContent: `${meta.help} Safe range: ${meta.min.toLocaleString()}–${meta.max.toLocaleString()}.`
              })
            ]),
            input
          ]);
          list.append(row);
        }
        updateSysctlDirtyState();
      }

      function getDirtySysctlValues() {
        const dirty = {};
        for (const inp of document.querySelectorAll("#sysctl-editor-list input[data-key]")) {
          const raw = inp.value.trim();
          const orig = inp.dataset.orig || "";
          const isDirty = raw !== "" && raw !== orig;
          inp.dataset.dirty = isDirty ? "true" : "false";
          if (isDirty) {
            dirty[inp.dataset.key] = Number(raw);
          }
        }
        return dirty;
      }

      function updateSysctlDirtyState() {
        const dirty = getDirtySysctlValues();
        const count = Object.keys(dirty).length;
        const resetBtn = document.getElementById("reset-sysctl-edits-btn");
        const applyBtn = document.getElementById("apply-sysctl-edits-btn");
        resetBtn.disabled = count === 0;
        applyBtn.disabled = count === 0;
        applyBtn.textContent = count > 0 ? `Apply ${count} changed parameter${count === 1 ? "" : "s"}` : "Apply changes";
      }

      function renderPersistence() {
        const pill = document.getElementById("persistence-pill");
        const select = document.getElementById("persist-preset-select");
        const p = state.persistence || {};

        select.replaceChildren();
        for (const name of Object.keys(state.presets || {})) {
          select.append(el("option", { value: name, textContent: name }));
        }
        if (state.presets && "Balanced Gigabit" in state.presets) {
          select.value = "Balanced Gigabit";
        }

        if (p.installed) {
          pill.className = "pill pill-ok";
          pill.textContent = p.legacy ? "Legacy daemon installed" : "Installed at boot";
        } else {
          pill.className = "pill pill-info";
          pill.textContent = "Not installed";
        }
      }

      // --- Benchmark ---
      function renderBenchmarkState() {
        const base = state.baseline_findings || [];
        const baseBox = document.getElementById("baseline-summary-box");
        const baseGrid = document.getElementById("baseline-findings-grid");
        const cmpBtn = document.getElementById("run-compare-btn");

        if (base.length) {
          baseBox.hidden = false;
          cmpBtn.disabled = false;
          baseGrid.replaceChildren();
          for (const item of base) {
            baseGrid.append(
              el("div", { className: "finding-item" }, [
                el("div", { className: "finding-key", textContent: item.key }),
                el("div", { className: "finding-val", textContent: item.value })
              ])
            );
          }
        } else {
          baseBox.hidden = true;
          cmpBtn.disabled = true;
        }
      }

      function renderComparisonReport(rep) {
        const card = document.getElementById("comparison-card");
        const summary = document.getElementById("comparison-summary-text");
        const pill = document.getElementById("comparison-verdict-pill");
        const bars = document.getElementById("comparison-bars");
        const tbody = document.getElementById("comparison-tbody");

        card.hidden = false;
        summary.textContent = rep.summary;
        const tone = statusClass(rep.status);
        pill.className = `pill pill-${tone}`;
        pill.textContent = statusLabel(rep.status);

        bars.replaceChildren();
        tbody.replaceChildren();

        const deltas = rep.meta?.deltas || [];
        for (const d of deltas) {
          const maxVal = Math.max(d.before, d.after, 0.01);
          const beforeW = Math.max(4, Math.round((d.before / maxVal) * 320));
          const afterW = Math.max(4, Math.round((d.after / maxVal) * 320));
          const barColor = d.status === "improved" ? "var(--ok)" : (d.status === "regressed" ? "var(--warn)" : "var(--ink-secondary)");

          const svgNS = "http://www.w3.org/2000/svg";
          const svg = document.createElementNS(svgNS, "svg");
          svg.setAttribute("class", "delta-bars-svg");
          svg.setAttribute("viewBox", "0 0 340 26");
          svg.setAttribute("preserveAspectRatio", "none");
          svg.setAttribute("aria-hidden", "true");

          const r1 = document.createElementNS(svgNS, "rect");
          r1.setAttribute("x", "0");
          r1.setAttribute("y", "2");
          r1.setAttribute("width", String(beforeW));
          r1.setAttribute("height", "9");
          r1.setAttribute("rx", "2");
          r1.setAttribute("fill", "var(--ink-muted)");
          r1.setAttribute("fill-opacity", "0.45");

          const r2 = document.createElementNS(svgNS, "rect");
          r2.setAttribute("x", "0");
          r2.setAttribute("y", "14");
          r2.setAttribute("width", String(afterW));
          r2.setAttribute("height", "9");
          r2.setAttribute("rx", "2");
          r2.setAttribute("fill", barColor);

          svg.append(r1, r2);

          const sign = d.delta > 0 ? "+" : "";
          const pctPart = d.pct !== null ? ` (${d.pct > 0 ? "+" : ""}${d.pct}%)` : "";

          bars.append(
            el("div", { className: "delta-row" }, [
              el("span", { textContent: d.label }),
              svg,
              el("span", { className: "mono num-col", textContent: `${sign}${d.delta} ${d.unit}${pctPart}` })
            ])
          );

          const resTone = d.status === "improved" ? "ok" : (d.status === "regressed" ? "warning" : "info");
          const resText = d.status === "improved" ? "Improved" : (d.status === "regressed" ? "Regressed" : "Unchanged");
          tbody.append(
            el("tr", {}, [
              el("td", { textContent: d.label }),
              el("td", { className: "num-col mono", textContent: `${d.before} ${d.unit}` }),
              el("td", { className: "num-col mono", textContent: `${d.after} ${d.unit}` }),
              el("td", { className: "num-col mono", textContent: `${sign}${d.delta} ${d.unit}${pctPart}` }),
              el("td", {}, [el("span", { className: `pill pill-${resTone}`, textContent: resText })])
            ])
          );
        }
      }

      function renderAllFromState() {
        if (state.platform_version) {
          document.getElementById("os-badge").textContent = `macOS ${state.platform_version}`;
        }
        renderSnapshotBanner();
        renderOverviewSysctls();
        renderServices();
        renderPresets();
        renderSysctlEditor();
        renderPersistence();
        renderBenchmarkState();
      }

      // --- Wire Event Listeners ---
      function bindEvents() {
        for (const btn of document.querySelectorAll(".nav-btn[data-view]")) {
          btn.addEventListener("click", () => switchView(btn.dataset.view));
        }

        document.getElementById("notice-dismiss-btn").addEventListener("click", () => {
          document.getElementById("notice-bar").hidden = true;
        });

        document.getElementById("top-probe-btn").addEventListener("click", () => runPathProbe(false));
        document.getElementById("top-run-all-btn").addEventListener("click", runAllChecks);

        document.getElementById("refresh-sysctls-btn").addEventListener("click", async () => {
          const res = await api("/api/state");
          if (res.ok && res.state) {
            Object.assign(state, res.state);
            renderAllFromState();
            announce("Refreshed kernel sysctl values.");
          }
        });

        for (const btn of document.querySelectorAll("#diag-check-buttons button[data-check]")) {
          btn.addEventListener("click", () => runSingleCheck(btn.dataset.check));
        }

        document.getElementById("expand-all-raw-btn").addEventListener("click", () => {
          const disclosures = [...document.querySelectorAll("#diag-results details.raw-disclosure")];
          const target = !allRawExpanded;
          allRawExpanded = target;
          for (const d of disclosures) d.open = target;
          syncExpandAllButtonState();
        });

        document.getElementById("clear-diag-btn").addEventListener("click", () => {
          if (diagBusy) return;
          const container = document.getElementById("diag-results");
          container.replaceChildren(
            el("div", { className: "empty-state", textContent: "Diagnostic results cleared. Select a check above or press Run all checks (⌘R)." })
          );
          syncExpandAllButtonState();
        });

        // Quick Fixes events
        document.getElementById("service-select").addEventListener("change", updateSelectedServiceSummary);
        document.getElementById("refresh-services-btn").addEventListener("click", async () => {
          const res = await api("/api/state");
          if (res.ok && res.state) {
            Object.assign(state, res.state);
            renderServices();
            announce("Refreshed network services.");
          }
        });

        for (const btn of document.querySelectorAll("[data-dns-preset]")) {
          btn.addEventListener("click", async () => {
            const servers = DNS_PRESETS[btn.dataset.dnsPreset];
            const service = document.getElementById("service-select").value;
            btn.disabled = true;
            try {
              const res = await api("/api/fix/dns", "POST", { service, servers });
              if (res.ok) {
                if (res.state) Object.assign(state, res.state);
                renderAllFromState();
                showNotice(res.message, "ok");
              } else {
                showNotice(res.error || "Failed to update DNS.", "error");
              }
            } finally {
              btn.disabled = false;
            }
          });
        }

        document.getElementById("flush-dns-btn").addEventListener("click", async (e) => {
          const btn = e.currentTarget;
          btn.disabled = true;
          try {
            const res = await api("/api/fix/flush-dns", "POST", {});
            showNotice(res.ok ? res.message : (res.error || "Failed to flush DNS cache."), res.ok ? "ok" : "error");
          } finally {
            btn.disabled = false;
          }
        });

        document.getElementById("prioritize-eth-btn").addEventListener("click", async (e) => {
          const btn = e.currentTarget;
          btn.disabled = true;
          try {
            const res = await api("/api/fix/prioritize-ethernet", "POST", {});
            if (res.ok) {
              if (res.state) Object.assign(state, res.state);
              renderAllFromState();
              showNotice(res.message, "ok");
            } else {
              showNotice(res.error || "Unable to reorder services.", "warning");
            }
          } finally {
            btn.disabled = false;
          }
        });

        for (const btn of document.querySelectorAll("[data-mtu-preset]")) {
          btn.addEventListener("click", () => applyMtu(Number(btn.dataset.mtuPreset), btn));
        }

        document.getElementById("apply-custom-mtu-btn").addEventListener("click", (e) => {
          const mtu = Number(document.getElementById("custom-mtu-input").value.trim());
          applyMtu(mtu, e.currentTarget);
        });

        document.getElementById("renew-dhcp-btn").addEventListener("click", async (e) => {
          const btn = e.currentTarget;
          const service = document.getElementById("service-select").value;
          btn.disabled = true;
          try {
            const res = await api("/api/fix/renew-dhcp", "POST", { service });
            if (res.ok) {
              if (res.state) Object.assign(state, res.state);
              renderAllFromState();
              showNotice(res.message, "ok");
            } else {
              showNotice(res.error || "DHCP renewal failed.", "error");
            }
          } finally {
            btn.disabled = false;
          }
        });

        // Kernel Tuning manual editor
        document.getElementById("reset-sysctl-edits-btn").addEventListener("click", () => {
          renderSysctlEditor();
        });

        document.getElementById("apply-sysctl-edits-btn").addEventListener("click", async (e) => {
          const btn = e.currentTarget;
          const values = getDirtySysctlValues();
          if (!Object.keys(values).length) return;
          btn.disabled = true;
          try {
            const res = await api("/api/sysctls", "POST", { values });
            if (res.ok) {
              if (res.state) Object.assign(state, res.state);
              renderAllFromState();
              showNotice(res.message, "ok");
            } else {
              showNotice(res.error || "Failed to apply sysctl parameters.", "error");
            }
          } finally {
            updateSysctlDirtyState();
          }
        });

        // Persistence
        document.getElementById("install-persist-btn").addEventListener("click", async (e) => {
          const btn = e.currentTarget;
          const preset = document.getElementById("persist-preset-select").value;
          btn.disabled = true;
          try {
            const res = await api("/api/persistence/install", "POST", { preset });
            if (res.ok) {
              if (res.state) Object.assign(state, res.state);
              renderAllFromState();
              showNotice(res.message, "ok");
            } else {
              showNotice(res.error || "Persistence install failed.", "error");
            }
          } finally {
            btn.disabled = false;
          }
        });

        document.getElementById("uninstall-persist-btn").addEventListener("click", async (e) => {
          const btn = e.currentTarget;
          btn.disabled = true;
          try {
            const res = await api("/api/persistence/uninstall", "POST", {});
            if (res.ok) {
              if (res.state) Object.assign(state, res.state);
              renderAllFromState();
              showNotice(res.message, "ok");
            } else {
              showNotice(res.error || "Persistence removal failed.", "error");
            }
          } finally {
            btn.disabled = false;
          }
        });

        // Benchmark
        document.getElementById("capture-baseline-btn").addEventListener("click", async (e) => {
          const btn = e.currentTarget;
          const prog = document.getElementById("benchmark-progress");
          btn.disabled = true;
          prog.hidden = false;
          document.getElementById("benchmark-progress-label").textContent = "Capturing baseline across DNS, ping, and networkQuality (~25s)...";
          try {
            const res = await api("/api/benchmark/baseline", "POST", {});
            if (res.ok) {
              if (res.state) Object.assign(state, res.state);
              renderBenchmarkState();
              showNotice("Baseline benchmark captured. Apply your fixes or tuning profile, then run comparison.", "ok");
            } else {
              showNotice(res.error || "Baseline capture failed.", "error");
            }
          } finally {
            prog.hidden = true;
            btn.disabled = false;
          }
        });

        document.getElementById("run-compare-btn").addEventListener("click", async (e) => {
          const btn = e.currentTarget;
          const prog = document.getElementById("benchmark-progress");
          btn.disabled = true;
          prog.hidden = false;
          document.getElementById("benchmark-progress-label").textContent = "Measuring post-change throughput and responsiveness (~25s)...";
          try {
            const res = await api("/api/benchmark/compare", "POST", {});
            if (res.ok && res.report) {
              renderComparisonReport(res.report);
              announce(res.report.summary);
            } else {
              showNotice(res.error || "Comparison run failed.", "error");
            }
          } finally {
            prog.hidden = true;
            btn.disabled = false;
          }
        });

        // Keyboard shortcuts: Cmd+1..5 for views, Cmd+R for Run All Checks, Cmd+P for Probe Path
        document.addEventListener("keydown", (e) => {
          if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey) return;
          const map = { "1": "overview", "2": "diagnostics", "3": "fixes", "4": "tuning", "5": "benchmark" };
          if (map[e.key]) {
            e.preventDefault();
            switchView(map[e.key]);
          } else if (e.key.toLowerCase() === "r") {
            e.preventDefault();
            runAllChecks();
          } else if (e.key.toLowerCase() === "p") {
            e.preventDefault();
            runPathProbe(false);
          }
        });
      }

      async function applyMtu(mtu, btn) {
        if (!Number.isInteger(mtu) || mtu < 576 || mtu > 9000) {
          showNotice("MTU must be an integer between 576 and 9000 bytes.", "error");
          return;
        }
        const service = document.getElementById("service-select").value;
        const syncMss = document.getElementById("sync-mss-checkbox").checked;
        btn.disabled = true;
        try {
          const res = await api("/api/fix/mtu", "POST", { service, mtu, sync_mss: syncMss });
          if (res.ok) {
            if (res.state) Object.assign(state, res.state);
            renderAllFromState();
            showNotice(res.message, "ok");
          } else {
            showNotice(res.error || "Failed to update MTU.", "error");
          }
        } finally {
          btn.disabled = false;
        }
      }

      // Initialize UI immediately from embedded initial state (zero extra round-trip)
      initTheme();
      initRestoreDialog();
      initLiveMonitor();
      bindEvents();
      renderAllFromState();
      runPathProbe(true);
    })();
  </script>
</body>
</html>
"""


def render_app_html(session_token, initial_state):
    """Render the self-contained HTML application with escaped token and JSON state."""
    safe_token = html.escape(session_token, quote=True)
    raw_json = json.dumps(initial_state).replace("</", "<\\/")
    return (
        APP_TEMPLATE
        .replace("__SESSION_TOKEN__", safe_token)
        .replace("__INITIAL_STATE_JSON__", raw_json)
    )
