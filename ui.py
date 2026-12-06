"""
Native macOS WKWebView host and zero-dependency web UI for TCP Optimizer.

Provides:
- `render_app_html(session_token, initial_state)`: Complete single-page UI
  built with semantic HTML, layered CSS (`milkweed.app` green + graphite
  telemetry palette, FOUC-free light/dark support), and vanilla JS.
- `launch_ui(url, prefer_browser=False)`: Compiles and caches a small native
  macOS Cocoa/WKWebView window host via `/usr/bin/swiftc` when available,
  falling back cleanly to the system web browser.
"""

import hashlib
import html
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import webbrowser

CACHE_DIR = Path.home() / "Library" / "Caches" / "com.cwmoriarty.tcpoptimizer"

MACOS_HOST_SWIFT = r"""
import Cocoa
import Network
import UserNotifications
import WebKit

struct AlertItemPayload: Decodable {
    let id: String?
    let severity: String?
    let headline: String?
    let detail: String?
    let timestamp: String?
}

struct MenuStatusPayload: Decodable {
    let ok: Bool?
    let status: String?
    let badge: String?
    let headline: String?
    let network_label: String?
    let matched_profile: String?
    let outages_24h: Int?
    let latest_alert: AlertItemPayload?
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate {
    var window: NSWindow!
    var webView: WKWebView!
    var statusItem: NSStatusItem!
    var headlineMenuItem: NSMenuItem!
    var networkMenuItem: NSMenuItem!
    var keepInMenuBarItem: NSMenuItem!
    var notifyDropoutsItem: NSMenuItem?
    var pollTimer: Timer?
    var backendProcess: Process?

    let targetURL: URL
    let sessionToken: String
    let canUseUserNotifications: Bool
    var keepInMenuBar: Bool
    var notifyOnDropouts: Bool
    var lastSeenAlertId: String?
    var hasSeededAlertId = false

    let pathMonitor = NWPathMonitor()
    let pathQueue = DispatchQueue(label: "com.cwmoriarty.tcpoptimizer.pathmonitor")
    var pathInitialized = false
    var routeDebounceWork: DispatchWorkItem?

    init(url: URL, token: String, defaultKeepInMenuBar: Bool, canUseNotifications: Bool) {
        self.targetURL = url
        self.sessionToken = token
        self.canUseUserNotifications = canUseNotifications
        if UserDefaults.standard.object(forKey: "KeepInMenuBar") != nil {
            self.keepInMenuBar = UserDefaults.standard.bool(forKey: "KeepInMenuBar")
        } else {
            self.keepInMenuBar = defaultKeepInMenuBar
        }
        if UserDefaults.standard.object(forKey: "NotifyOnDropouts") != nil {
            self.notifyOnDropouts = UserDefaults.standard.bool(forKey: "NotifyOnDropouts")
        } else {
            self.notifyOnDropouts = true
        }
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenu()
        setupStatusBarItem()
        if canUseUserNotifications && notifyOnDropouts {
            requestNotificationPermission()
        }

        let config = WKWebViewConfiguration()
        config.preferences.setValue(true, forKey: "developerExtrasEnabled")

        let rect = NSRect(x: 0, y: 0, width: 1240, height: 820)
        window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "TCP Optimizer"
        window.minSize = NSSize(width: 920, height: 600)
        window.delegate = self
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
        startRouteWatcher()
        pollMenuStatus()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 12.0, repeats: true) { [weak self] _ in
            self?.pollMenuStatus()
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if keepInMenuBar {
            window.orderOut(nil)
            return false
        }
        return true
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            showMainWindow(nil)
        }
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return !keepInMenuBar
    }

    func applicationWillTerminate(_ notification: Notification) {
        pollTimer?.invalidate()
        routeDebounceWork?.cancel()
        pathMonitor.cancel()
        if let proc = backendProcess, proc.isRunning {
            proc.terminate()
        }
    }

    @objc func showMainWindow(_ sender: Any?) {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc func runDiagnosticsFromMenu(_ sender: Any?) {
        showMainWindow(nil)
        webView.evaluateJavaScript("window.__tcpRunAllChecks && window.__tcpRunAllChecks();", completionHandler: nil)
    }

    @objc func refreshMenuStatus(_ sender: Any?) {
        pollMenuStatus()
    }

    @objc func toggleKeepInMenuBar(_ sender: Any?) {
        keepInMenuBar.toggle()
        UserDefaults.standard.set(keepInMenuBar, forKey: "KeepInMenuBar")
        keepInMenuBarItem.state = keepInMenuBar ? .on : .off
    }

    @objc func toggleNotifyOnDropouts(_ sender: Any?) {
        notifyOnDropouts.toggle()
        UserDefaults.standard.set(notifyOnDropouts, forKey: "NotifyOnDropouts")
        notifyDropoutsItem?.state = notifyOnDropouts ? .on : .off
        if canUseUserNotifications && notifyOnDropouts {
            requestNotificationPermission()
        }
    }

    @objc func reloadPage(_ sender: Any?) {
        webView.reload()
    }

    private func requestNotificationPermission() {
        guard canUseUserNotifications else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    private func deliverNotification(alert: AlertItemPayload) {
        guard canUseUserNotifications, notifyOnDropouts else { return }
        let content = UNMutableNotificationContent()
        content.title = alert.headline ?? "Network status changed"
        content.body = alert.detail ?? ""
        content.sound = .default
        let reqId = alert.id ?? UUID().uuidString
        let req = UNNotificationRequest(identifier: reqId, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req, withCompletionHandler: nil)
    }

    private func startRouteWatcher() {
        pathMonitor.pathUpdateHandler = { [weak self] _ in
            guard let self = self else { return }
            if !self.pathInitialized {
                self.pathInitialized = true
                return
            }
            self.routeDebounceWork?.cancel()
            let work = DispatchWorkItem { [weak self] in
                self?.notifyBackendRouteChanged()
            }
            self.routeDebounceWork = work
            self.pathQueue.asyncAfter(deadline: .now() + 1.5, execute: work)
        }
        pathMonitor.start(queue: pathQueue)
    }

    private func notifyBackendRouteChanged() {
        guard !sessionToken.isEmpty,
              let routeURL = URL(string: "/api/network/route-changed", relativeTo: targetURL) else {
            return
        }
        var req = URLRequest(url: routeURL, timeoutInterval: 8.0)
        req.httpMethod = "POST"
        req.setValue(sessionToken, forHTTPHeaderField: "X-Session-Token")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = Data("{\"trigger\":\"nwpath\"}".utf8)

        URLSession.shared.dataTask(with: req) { [weak self] _, _, _ in
            DispatchQueue.main.async {
                self?.pollMenuStatus()
                self?.webView?.evaluateJavaScript("window.__tcpRefreshState && window.__tcpRefreshState();", completionHandler: nil)
            }
        }.resume()
    }

    private func pollMenuStatus() {
        guard !sessionToken.isEmpty,
              let statusURL = URL(string: "/api/menu-status", relativeTo: targetURL) else {
            return
        }
        var req = URLRequest(url: statusURL, timeoutInterval: 4.0)
        req.setValue(sessionToken, forHTTPHeaderField: "X-Session-Token")

        URLSession.shared.dataTask(with: req) { [weak self] data, resp, _ in
            guard let self = self,
                  let http = resp as? HTTPURLResponse, http.statusCode == 200,
                  let data = data,
                  let decoded = try? JSONDecoder().decode(MenuStatusPayload.self, from: data) else {
                return
            }
            DispatchQueue.main.async {
                if let button = self.statusItem.button {
                    let badgeText = decoded.badge ?? ""
                    button.title = badgeText.isEmpty ? "" : " \(badgeText)"
                }
                let outageCount = decoded.outages_24h ?? 0
                let baseHead = decoded.headline ?? "TCP Optimizer"
                self.headlineMenuItem.title = outageCount > 0 ? "\(baseHead) · \(outageCount) outage\(outageCount == 1 ? "" : "s")/24h" : baseHead
                if let net = decoded.network_label, !net.isEmpty {
                    if let prof = decoded.matched_profile, !prof.isEmpty {
                        self.networkMenuItem.title = "\(net) · \(prof)"
                    } else {
                        self.networkMenuItem.title = net
                    }
                }
                if let alert = decoded.latest_alert, let aid = alert.id, !aid.isEmpty {
                    if !self.hasSeededAlertId {
                        self.lastSeenAlertId = aid
                        self.hasSeededAlertId = true
                    } else if self.lastSeenAlertId != aid {
                        self.lastSeenAlertId = aid
                        self.deliverNotification(alert: alert)
                    }
                } else if !self.hasSeededAlertId {
                    self.hasSeededAlertId = true
                }
            }
        }.resume()
    }

    private func setupStatusBarItem() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            if let img = NSImage(systemSymbolName: "waveform.path.ecg", accessibilityDescription: "TCP Optimizer") {
                img.isTemplate = true
                button.image = img
                button.imagePosition = .imageLeading
            } else {
                button.title = "TCP"
            }
            button.font = NSFont.monospacedDigitSystemFont(ofSize: 11.5, weight: .regular)
        }

        let menu = NSMenu()
        headlineMenuItem = NSMenuItem(title: "TCP Optimizer", action: nil, keyEquivalent: "")
        headlineMenuItem.isEnabled = false
        menu.addItem(headlineMenuItem)

        networkMenuItem = NSMenuItem(title: "Checking active route…", action: nil, keyEquivalent: "")
        networkMenuItem.isEnabled = false
        menu.addItem(networkMenuItem)

        menu.addItem(NSMenuItem.separator())
        menu.addItem(withTitle: "Open TCP Optimizer", action: #selector(showMainWindow(_:)), keyEquivalent: "o")
        menu.addItem(withTitle: "Run All Diagnostic Checks", action: #selector(runDiagnosticsFromMenu(_:)), keyEquivalent: "")
        menu.addItem(withTitle: "Refresh Menu Status", action: #selector(refreshMenuStatus(_:)), keyEquivalent: "")

        menu.addItem(NSMenuItem.separator())
        keepInMenuBarItem = NSMenuItem(
            title: "Keep in Menu Bar When Window Closes",
            action: #selector(toggleKeepInMenuBar(_:)),
            keyEquivalent: ""
        )
        keepInMenuBarItem.state = keepInMenuBar ? .on : .off
        menu.addItem(keepInMenuBarItem)

        if canUseUserNotifications {
            let item = NSMenuItem(
                title: "Notify on Network Dropouts",
                action: #selector(toggleNotifyOnDropouts(_:)),
                keyEquivalent: ""
            )
            item.state = notifyOnDropouts ? .on : .off
            notifyDropoutsItem = item
            menu.addItem(item)
        }

        menu.addItem(NSMenuItem.separator())
        menu.addItem(withTitle: "Quit TCP Optimizer", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        statusItem.menu = menu
    }

    private func setupMainMenu() {
        let mainMenu = NSMenu()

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

        let editMenuItem = NSMenuItem()
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu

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

func resolveSafePythonExecutable(resourceURL: URL) -> String? {
    let fm = FileManager.default
    // 1. Standalone bundled Python runtime (CLT-free)
    let bundled = resourceURL.appendingPathComponent("python/bin/python3").path
    if fm.isExecutableFile(atPath: bundled) {
        return bundled
    }
    // 2. Homebrew or python.org frameworks (never trigger Xcode CLT prompt)
    let safePaths = [
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
    ]
    for path in safePaths where fm.isExecutableFile(atPath: path) {
        return path
    }
    // 3. Only invoke /usr/bin/python3 when Xcode or CLT is already installed
    let cltReal = [
        "/Library/Developer/CommandLineTools/usr/bin/python3",
        "/Applications/Xcode.app/Contents/Developer/usr/bin/python3",
    ]
    if cltReal.contains(where: { fm.isExecutableFile(atPath: $0) }) && fm.isExecutableFile(atPath: "/usr/bin/python3") {
        return "/usr/bin/python3"
    }
    return nil
}

func startEmbeddedPythonBackend() -> (URL, String, Process)? {
    guard let resURL = Bundle.main.resourceURL else { return nil }
    let scriptURL = resURL.appendingPathComponent("app/tcp_optimizer.py")
    guard FileManager.default.fileExists(atPath: scriptURL.path) else { return nil }
    guard let chosenPy = resolveSafePythonExecutable(resourceURL: resURL) else { return nil }

    let token = UUID().uuidString.replacingOccurrences(of: "-", with: "") + UUID().uuidString.replacingOccurrences(of: "-", with: "")
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: chosenPy)
    proc.arguments = [scriptURL.path, "--no-open"]

    var env = ProcessInfo.processInfo.environment
    env["TCP_OPTIMIZER_TOKEN"] = token
    env["PYTHONUNBUFFERED"] = "1"
    if chosenPy.hasPrefix(resURL.path) {
        env["PYTHONNOUSERSITE"] = "1"
    }
    proc.environment = env

    let pipe = Pipe()
    proc.standardOutput = pipe
    proc.standardError = FileHandle.nullDevice

    do {
        try proc.run()
    } catch {
        return nil
    }

    let handle = pipe.fileHandleForReading
    var accumulated = ""
    let deadline = Date().addingTimeInterval(8.0)
    while Date() < deadline {
        let chunk = handle.availableData
        if chunk.isEmpty {
            Thread.sleep(forTimeInterval: 0.05)
            continue
        }
        if let text = String(data: chunk, encoding: .utf8) {
            accumulated += text
            if let range = accumulated.range(of: #"http://127\.0\.0\.1:\d+/"#, options: .regularExpression),
               let url = URL(string: String(accumulated[range])) {
                return (url, token, proc)
            }
        }
    }
    proc.terminate()
    return nil
}

let isAppBundle = Bundle.main.bundlePath.hasSuffix(".app")
let canUseNotifications = isAppBundle && (Bundle.main.bundleIdentifier != nil)
var resolvedURL: URL?
var resolvedToken = ProcessInfo.processInfo.environment["TCP_OPTIMIZER_TOKEN"] ?? ""
var managedProc: Process?

let cliArgs = CommandLine.arguments.dropFirst().filter { !$0.hasPrefix("-psn_") }
if let firstArg = cliArgs.first, let explicitURL = URL(string: firstArg) {
    resolvedURL = explicitURL
} else if let started = startEmbeddedPythonBackend() {
    resolvedURL = started.0
    resolvedToken = started.1
    managedProc = started.2
}

guard let finalURL = resolvedURL else {
    if isAppBundle {
        let alertApp = NSApplication.shared
        alertApp.setActivationPolicy(.regular)
        let alert = NSAlert()
        alert.messageText = "Python 3 Runtime Not Found"
        alert.informativeText = "This app bundle was built without an embedded Python runtime, and no local Python 3 installation was detected. Install Homebrew Python (brew install python3) or use a standalone release build."
        alert.alertStyle = .critical
        alert.addButton(withTitle: "Quit")
        alert.runModal()
    } else {
        fputs("Usage: TCPOptimizerHost <url> (or run inside TCP Optimizer.app)\n", stderr)
    }
    exit(2)
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate(
    url: finalURL,
    token: resolvedToken,
    defaultKeepInMenuBar: isAppBundle,
    canUseNotifications: canUseNotifications
)
delegate.backendProcess = managedProc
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
                [
                    swiftc,
                    "-O",
                    "-framework", "Cocoa",
                    "-framework", "WebKit",
                    "-framework", "Network",
                    "-framework", "UserNotifications",
                    src_path,
                    "-o", tmp_bin,
                ],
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


def launch_ui(url, prefer_browser=False, session_token=None):
    """
    Open the UI either in the native macOS WKWebView + menu bar host or in the
    user's default browser. Returns `(mode, popen_or_none)`.
    """
    if not prefer_browser:
        host_bin = ensure_native_host_binary()
        if host_bin:
            try:
                env = dict(os.environ)
                if session_token:
                    env["TCP_OPTIMIZER_TOKEN"] = session_token
                proc = subprocess.Popen(
                    [host_bin, url],
                    env=env,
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
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="color-scheme" content="light dark">
  <script>
    try {
      const savedScheme = localStorage.getItem("color-scheme");
      if (savedScheme === "light" || savedScheme === "dark") {
        document.querySelector('meta[name="color-scheme"]').content = savedScheme;
      }
    } catch {}
  </script>
  <meta name="session-token" content="__SESSION_TOKEN__">
  <title>Overview — TCP Optimizer</title>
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
        div, section, article, aside, header, footer, nav, main, form, search,
        button, input, select, details, summary, table, caption, thead, tbody, tr, th, td,
        pre, code, span, label, ul, li, dl, dt, dd, svg
      ) {
        box-sizing: border-box;
      }
      nav ul {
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

        &:has(> head > meta[name="color-scheme"][content="dark"]) {
          color-scheme: dark;
        }
        &:has(> head > meta[name="color-scheme"][content="light"]) {
          color-scheme: light;
        }

        /* Fallback light tokens (graphite ramp + milkweed.app green) */
        --bg: #f4f4f5;
        --surface: #ffffff;
        --surface-subtle: #fafafa;
        --surface-raised: #ececef;
        --ink: #141416;
        --ink-secondary: #52525b;
        --ink-muted: #686870;
        --border: rgba(20, 20, 22, 0.08);
        --border-strong: rgba(20, 20, 22, 0.16);
        --control-border: #767676;

        --accent: #2d6a4f;
        --accent-hover: #23533d;
        --accent-tint: rgba(45, 106, 79, 0.11);
        --accent-ink: #ffffff;

        --ok: #2d6a4f;
        --ok-tint: rgba(45, 106, 79, 0.11);
        --warn: #b45309;
        --warn-tint: rgba(180, 83, 9, 0.11);
        --err: #b91c1c;
        --err-tint: rgba(185, 28, 28, 0.10);
        --info: #52525b;
        --info-tint: rgba(82, 82, 91, 0.10);

        --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.04);
        --shadow-lg: 0 16px 40px rgba(0, 0, 0, 0.16);

        --radius-sm: 6px;
        --radius-md: 8px;
        --radius-lg: 12px;

        --ease-out: cubic-bezier(0.22, 1, 0.36, 1);
        --font-sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", system-ui, sans-serif;
        --font-mono: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
      }

      @media (prefers-color-scheme: dark) {
        :root {
          --bg: #141415;
          --surface: #19191b;
          --surface-subtle: #0f0f10;
          --surface-raised: #232326;
          --ink: #ededef;
          --ink-secondary: #a1a1aa;
          --ink-muted: #8b8b93;
          --border: rgba(255, 255, 255, 0.08);
          --border-strong: rgba(255, 255, 255, 0.15);
          --control-border: #5c5c66;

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

          --shadow-sm: none;
          --shadow-lg: 0 20px 48px rgba(0, 0, 0, 0.56);
        }
      }

      @supports (color: light-dark(white, black)) {
        :root {
          --bg: light-dark(#f4f4f5, #141415);
          --surface: light-dark(#ffffff, #19191b);
          --surface-subtle: light-dark(#fafafa, #0f0f10);
          --surface-raised: light-dark(#ececef, #232326);
          --ink: light-dark(#141416, #ededef);
          --ink-secondary: light-dark(#52525b, #a1a1aa);
          --ink-muted: light-dark(#686870, #8b8b93);
          --border: light-dark(rgba(20, 20, 22, 0.08), rgba(255, 255, 255, 0.08));
          --border-strong: light-dark(rgba(20, 20, 22, 0.16), rgba(255, 255, 255, 0.15));
          --control-border: light-dark(#767676, #5c5c66);

          --accent: light-dark(#2d6a4f, #74c69d);
          --accent-hover: light-dark(#23533d, #8fd4b2);
          --accent-tint: light-dark(rgba(45, 106, 79, 0.11), rgba(116, 198, 157, 0.14));
          --accent-ink: light-dark(#ffffff, #0c1f17);

          --ok: light-dark(#2d6a4f, #74c69d);
          --ok-tint: light-dark(rgba(45, 106, 79, 0.11), rgba(116, 198, 157, 0.14));
          --warn: light-dark(#b45309, #f59e0b);
          --warn-tint: light-dark(rgba(180, 83, 9, 0.11), rgba(245, 158, 11, 0.14));
          --err: light-dark(#b91c1c, #f87171);
          --err-tint: light-dark(rgba(185, 28, 28, 0.10), rgba(248, 113, 113, 0.14));
          --info: light-dark(#52525b, #a1a1aa);
          --info-tint: light-dark(rgba(82, 82, 91, 0.10), rgba(161, 161, 170, 0.12));
        }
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

      h1:focus {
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
          border: 1.5px solid var(--control-border);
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
        grid-template-columns: 248px minmax(0, 1fr);
        min-height: 100vh;
      }

      .sidebar {
        background-color: var(--surface-subtle);
        border-inline-end: 1px solid var(--border);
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
        max-width: 1280px;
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
        font-size: 22px;
        font-weight: 500;
        letter-spacing: -0.015em;
        line-height: 1.2;
      }

      .topbar-subtitle {
        color: var(--ink-secondary);
        font-size: 13.5px;
        margin-top: 4px;
        max-width: 68ch;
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

      .grid-3 {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 12px;
      }

      @media (max-width: 960px) {
        .app-shell {
          grid-template-columns: 1fr;
        }
        .sidebar {
          position: static;
          height: auto;
          border-inline-end: none;
          border-bottom: 1px solid var(--border);
        }
        .workspace {
          padding: 20px 16px 40px;
        }
        .grid-2, .grid-3 {
          grid-template-columns: 1fr;
        }
      }
    }

    @layer components {
      /* Brand Header */
      .brand {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 4px 8px 16px;
      }

      .brand-mark {
        width: 28px;
        height: 28px;
        border-radius: var(--radius-sm);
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
        line-height: 1.2;
      }

      .brand-meta {
        font-size: 12px;
        color: var(--ink-muted);
        font-variant-numeric: tabular-nums;
      }

      /* Primary Navigation */
      .nav-list {
        display: flex;
        flex-direction: column;
        gap: 4px;
      }

      .nav-btn {
        width: 100%;
        min-block-size: 36px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        padding: 0 12px;
        border-radius: var(--radius-md);
        border: 1px solid transparent;
        background: transparent;
        color: var(--ink-secondary);
        cursor: pointer;
        text-align: start;
        font-size: 13.5px;
        font-weight: 500;
        transition: background-color 150ms var(--ease-out), color 150ms var(--ease-out);
      }

      .nav-btn:not([aria-current="page"]):hover:not(:disabled) {
        background-color: var(--surface-raised);
        color: var(--ink);
      }

      .nav-btn[aria-current="page"] {
        background-color: var(--accent-tint);
        color: var(--accent);
        font-weight: 600;
        box-shadow: inset 3px 0 0 var(--accent);
      }

      .nav-btn-label {
        display: inline-flex;
        align-items: center;
        gap: 8px;
      }

      .kbd {
        font-family: var(--font-mono);
        font-size: 11px;
        font-variant-numeric: tabular-nums;
        color: var(--ink-muted);
        background-color: var(--surface);
        border: 1px solid var(--border);
        border-radius: 4px;
        padding: 2px 6px;
        line-height: 1.2;
      }

      .sidebar-footer {
        display: flex;
        flex-direction: column;
        gap: 12px;
        padding-top: 12px;
        border-top: 1px solid var(--border);
      }

      .sidebar-status {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 4px 8px;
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
        border: 1px solid var(--control-border);
        border-radius: var(--radius-sm);
        padding: 4px 8px;
        min-block-size: 28px;
        font-size: 12px;
        color: var(--ink);
      }

      /* Signal Dots & Technical Tags (nested 6px radius, not bubble pills) */
      .dot {
        width: 8px;
        height: 8px;
        border-radius: 50%;
        display: inline-block;
        flex-shrink: 0;
        background-color: var(--info);
      }
      .dot-ok { background-color: var(--ok); }
      .dot-warning { background-color: var(--warn); }
      .dot-error { background-color: var(--err); }
      .dot-info { background-color: var(--info); }

      .tag {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 2px 8px;
        border-radius: var(--radius-sm);
        font-size: 12px;
        font-weight: 500;
        line-height: 1.4;
        font-variant-numeric: tabular-nums;
      }
      .tag-ok { background-color: var(--ok-tint); color: var(--ok); }
      .tag-warning { background-color: var(--warn-tint); color: var(--warn); }
      .tag-error { background-color: var(--err-tint); color: var(--err); }
      .tag-info { background-color: var(--info-tint); color: var(--ink-secondary); }

      .state-muted {
        font-size: 12px;
        color: var(--ink-muted);
      }

      /* Cards (12px outer radius -> 8px inner radius with 4px+ padding delta) */
      .card {
        background-color: var(--surface);
        border: 1px solid var(--border);
        border-radius: var(--radius-lg);
        padding: 20px 24px;
        box-shadow: var(--shadow-sm);
      }

      .card-header {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 16px;
        margin-bottom: 16px;
      }

      .card-header > .btn-row,
      .card-header > search.btn-row {
        flex-shrink: 0;
        flex-wrap: nowrap;
      }

      @media (max-width: 1040px) {
        .card-header {
          flex-direction: column;
        }
        .card-header > .btn-row,
        .card-header > search.btn-row {
          flex-wrap: wrap;
        }
      }

      .card-title {
        font-size: 15px;
        font-weight: 500;
        line-height: 1.3;
      }

      .card-desc {
        font-size: 13px;
        color: var(--ink-secondary);
        margin-top: 4px;
        max-width: 68ch;
      }

      /* Executive Synthesis Banner */
      .synthesis-card {
        background-color: var(--surface);
        border: 1px solid var(--border-strong);
        border-inline-start: 3px solid var(--ok);
        border-radius: var(--radius-lg);
        padding: 16px 20px;
        display: flex;
        flex-direction: column;
        gap: 12px;
      }
      .synthesis-card[data-status="WARNING"] { border-inline-start-color: var(--warn); }
      .synthesis-card[data-status="ERROR"] { border-inline-start-color: var(--err); }

      .synthesis-top {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 12px;
      }

      .synthesis-eyebrow {
        font-size: 12px;
        font-weight: 500;
        color: var(--ink-muted);
        margin-bottom: 4px;
      }

      .synthesis-counts {
        font-family: var(--font-mono);
        font-size: 12px;
        color: var(--ink-muted);
        font-variant-numeric: tabular-nums;
        white-space: nowrap;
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

      /* Feedback Notice */
      .notice-bar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        padding: 12px 16px;
        border-radius: var(--radius-md);
        border: 1px solid var(--border-strong);
        border-inline-start: 3px solid var(--ok);
        background-color: var(--surface);
        margin-bottom: 16px;
        font-size: 13px;
      }
      .notice-bar[data-tone="warning"] { border-inline-start-color: var(--warn); }
      .notice-bar[data-tone="error"] { border-inline-start-color: var(--err); }

      /* Buttons */
      .btn {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 8px;
        min-block-size: 36px;
        padding: 0 12px;
        border-radius: var(--radius-md);
        font-size: 13px;
        font-weight: 500;
        line-height: 1.2;
        cursor: pointer;
        border: 1px solid var(--border-strong);
        background-color: var(--surface);
        color: var(--ink);
        transition: background-color 150ms var(--ease-out), border-color 150ms var(--ease-out), color 150ms var(--ease-out), transform 120ms var(--ease-out);
        white-space: nowrap;
      }

      .btn:hover:not(:disabled) {
        background-color: var(--surface-raised);
      }

      .btn:active:not(:disabled) {
        transform: scale(0.98);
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
        min-block-size: 32px;
        padding: 0 10px;
        font-size: 12.5px;
        border-radius: var(--radius-sm);
      }

      .btn-sm[aria-pressed="true"] {
        background-color: var(--accent-tint);
        border-color: var(--accent);
        color: var(--accent);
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
        gap: 12px;
      }

      .hop-card {
        background-color: var(--surface-subtle);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        padding: 12px 16px;
        display: flex;
        flex-direction: column;
        gap: 4px;
      }

      .hop-top {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        font-size: 12px;
        color: var(--ink-secondary);
      }

      .hop-metric {
        font-family: var(--font-mono);
        font-size: 20px;
        font-weight: 500;
        letter-spacing: -0.02em;
        font-variant-numeric: tabular-nums;
        color: var(--ink);
        line-height: 1.25;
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
        padding: 12px 16px;
      }

      .waveform-legend {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        margin-bottom: 12px;
        font-size: 12px;
        color: var(--ink-secondary);
      }

      .legend-items {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 16px;
      }

      .legend-swatch {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        font-variant-numeric: tabular-nums;
      }

      .swatch-line {
        width: 12px;
        height: 3px;
        border-radius: 2px;
        display: inline-block;
      }
      .swatch-inet { background-color: var(--accent); }
      .swatch-gw { background-color: var(--ink-muted); }

      .waveform-svg {
        width: 100%;
        height: 156px;
        display: block;
      }

      .wave-axis-text {
        font-family: var(--font-mono);
        font-size: 10.5px;
        fill: var(--ink-muted);
        font-variant-numeric: tabular-nums;
      }

      /* Tables (per modern-web-guidance `responsive-table`) */
      .table-wrap {
        overflow: auto;
        max-inline-size: 100%;
        max-block-size: min(460px, 75vh);
        container-type: inline-size;
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
      }

      .data-table {
        width: 100%;
        border-collapse: separate;
        border-spacing: 0;
        font-size: 13px;
      }

      .data-table thead {
        position: sticky;
        inset-block-start: 0;
        z-index: 1;
      }

      .data-table th {
        text-align: start;
        font-weight: 500;
        font-size: 12px;
        color: var(--ink-secondary);
        background-color: var(--surface-subtle);
        padding: 8px 12px;
        border-bottom: 1px solid var(--border);
      }

      .data-table th.num-col,
      .data-table td.num-col {
        text-align: end;
        font-variant-numeric: tabular-nums;
      }

      .data-table td {
        padding: 8px 12px;
        vertical-align: middle;
      }

      .data-table tbody tr:not(:last-child) td {
        border-bottom: 1px solid var(--border);
      }

      /* Progress Bar */
      .progress-strip {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        padding: 12px 16px;
        background-color: var(--surface-subtle);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        font-size: 13px;
      }

      .progress-left {
        display: flex;
        align-items: center;
        gap: 12px;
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
        padding: 20px 24px;
        display: flex;
        flex-direction: column;
        gap: 16px;
      }

      .diag-card-pending {
        background-color: var(--surface-subtle);
        border: 1px dashed var(--border-strong);
        color: var(--ink-muted);
        padding: 16px 24px;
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
        gap: 8px;
      }

      .diag-summary {
        color: var(--ink-secondary);
        font-size: 13.5px;
        margin-top: 4px;
      }

      .findings-grid {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(240px, 1fr));
        gap: 8px 16px;
        padding: 12px 16px;
        background-color: var(--surface-subtle);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
      }

      .finding-item {
        display: flex;
        flex-direction: column;
        gap: 2px;
        min-width: 0;
      }

      .finding-item[data-wide="true"] {
        grid-column: 1 / -1;
      }

      .finding-key {
        font-size: 12px;
        color: var(--ink-muted);
      }

      .finding-val {
        font-size: 13px;
        font-weight: 500;
        font-variant-numeric: tabular-nums;
        color: var(--ink);
        overflow-wrap: break-word;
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
        gap: 12px;
        padding: 12px 16px;
        border-radius: var(--radius-md);
        font-size: 13px;
        background-color: var(--surface-subtle);
        border: 1px solid var(--border);
      }

      .issue-item[data-sev="ERROR"] {
        background-color: var(--err-tint);
      }

      .issue-item[data-sev="WARNING"] {
        background-color: var(--warn-tint);
      }

      .rec-list {
        padding-inline-start: 20px;
        color: var(--ink-secondary);
        font-size: 13px;
        display: flex;
        flex-direction: column;
        gap: 4px;
      }

      /* Accordion (<details> + <summary>) */
      .raw-disclosure {
        border-top: 1px solid var(--border);
        padding-top: 12px;
      }

      .raw-summary {
        list-style: none;
        cursor: pointer;
        display: inline-flex;
        align-items: center;
        gap: 8px;
        font-size: 12.5px;
        font-weight: 500;
        color: var(--ink-secondary);
        padding: 4px 8px;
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
        inline-size: 12px;
        block-size: 12px;
        flex-shrink: 0;
        background-color: currentColor;
        -webkit-mask: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='none' stroke='black' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M4 6l4 4 4-4'/%3E%3C/svg%3E") no-repeat center / contain;
        mask: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='none' stroke='black' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M4 6l4 4 4-4'/%3E%3C/svg%3E") no-repeat center / contain;
        rotate: -90deg;
      }

      .raw-disclosure[open] > .raw-summary::before {
        rotate: 0deg;
      }

      @media (prefers-reduced-motion: no-preference) {
        .raw-summary::before {
          transition: rotate 160ms var(--ease-out);
        }
        .raw-disclosure::details-content {
          interpolate-size: allow-keywords;
          overflow: clip;
          contain: layout;
          transition: block-size 220ms var(--ease-out), content-visibility 220ms var(--ease-out), display 220ms var(--ease-out);
          transition-behavior: allow-discrete;
        }
        .raw-disclosure:not([open])::details-content {
          block-size: 0;
        }
      }

      .raw-panel {
        margin-top: 8px;
      }

      .cli-pre {
        background-color: var(--surface-subtle);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        padding: 12px 16px;
        font-size: 12px;
        line-height: 1.5;
        overflow-x: auto;
        max-height: 300px;
        color: var(--ink-secondary);
      }

      /* Form Fields & Post-Interaction Validation (:user-invalid) */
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
        border: 1px solid var(--control-border);
        border-radius: var(--radius-md);
        padding: 6px 12px;
        font-size: 14px;
        color: var(--ink);
        min-block-size: 36px;
      }

      .text-input.num-input {
        font-family: var(--font-mono);
        font-variant-numeric: tabular-nums;
        width: 156px;
      }

      .text-input[data-dirty="true"] {
        border-color: var(--accent);
        background-color: var(--accent-tint);
      }

      .error-msg {
        display: none;
        color: var(--err);
        font-size: 12px;
        margin-top: 4px;
      }

      :is(input:user-invalid, input.user-invalid-fallback) {
        border-color: var(--err);
        background-color: var(--err-tint);
      }

      .sysctl-input-col:has(:is(input:user-invalid, input.user-invalid-fallback)) .error-msg,
      .mtu-input-wrap:has(:is(input:user-invalid, input.user-invalid-fallback)) .error-msg,
      .profile-input-wrap:has(:is(input:user-invalid, input.user-invalid-fallback)) .error-msg {
        display: block;
      }

      .profile-list {
        display: flex;
        flex-direction: column;
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        overflow: hidden;
      }

      .profile-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 16px;
        padding: 12px 16px;
        background-color: var(--surface-subtle);
      }

      .profile-row:not(:last-child) {
        border-bottom: 1px solid var(--border);
      }

      .incident-list {
        max-height: 280px;
        overflow-y: auto;
      }

      .incident-time {
        font-family: var(--font-mono);
        font-size: 12px;
        color: var(--ink-muted);
        white-space: nowrap;
      }

      .hop-bar-svg {
        width: 104px;
        height: 12px;
        display: block;
      }

      .check-field {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        cursor: pointer;
        font-size: 13px;
        color: var(--ink-secondary);
        user-select: none;
        min-block-size: 32px;
      }

      /* BDP Advisor */
      .bdp-result {
        background-color: var(--surface-subtle);
        border: 1px solid var(--border);
        border-radius: var(--radius-md);
        padding: 12px 16px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 16px;
        flex-wrap: wrap;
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
        padding: 16px;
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
        align-items: start;
        padding: 12px 16px;
        background-color: var(--surface);
      }

      .sysctl-row:not(:last-child) {
        border-bottom: 1px solid var(--border);
      }

      .sysctl-input-col {
        display: flex;
        flex-direction: column;
        align-items: flex-end;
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
        gap: 12px;
      }

      .delta-row {
        display: grid;
        grid-template-columns: 160px minmax(0, 1fr) 176px;
        gap: 16px;
        align-items: center;
        font-size: 13px;
      }

      .delta-bars-svg {
        width: 100%;
        height: 28px;
        display: block;
      }

      /* Modal Dialog */
      dialog {
        margin: auto;
        border: 1px solid var(--border-strong);
        border-radius: var(--radius-lg);
        background-color: var(--surface);
        color: var(--ink);
        padding: 24px;
        max-width: 480px;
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
        font-size: 18px;
        font-weight: 500;
        margin-bottom: 8px;
      }

      .dialog-body {
        font-size: 13.5px;
        color: var(--ink-secondary);
        margin-bottom: 16px;
      }

      .dialog-actions {
        display: flex;
        justify-content: flex-end;
        gap: 8px;
        margin-top: 20px;
      }

      .empty-state {
        padding: 32px 20px;
        text-align: center;
        color: var(--ink-muted);
        border: 1px dashed var(--border-strong);
        border-radius: var(--radius-md);
        font-size: 13.5px;
      }

      @media (forced-colors: active) {
        .nav-btn[aria-current="page"] {
          outline: 2px solid Highlight;
        }
        .dot {
          forced-color-adjust: none;
        }
      }
    }

    @layer utilities {
      .visually-hidden:where(:not(:focus-within, :active)) {
        position: absolute !important;
        clip-path: inset(50%) !important;
        overflow: hidden !important;
        width: 1px !important;
        height: 1px !important;
        margin: -1px !important;
        padding: 0 !important;
        border: 0 !important;
        white-space: nowrap !important;
      }

      .skip-link:focus,
      .skip-link:active {
        position: fixed;
        top: 12px;
        left: 12px;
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
  <a class="skip-link visually-hidden" href="#view-title">Skip to main content</a>
  <div id="live-announcer" class="visually-hidden" aria-live="polite" aria-atomic="true"></div>

  <div class="app-shell">
    <aside class="sidebar">
      <div>
        <div class="brand">
          <span class="brand-mark" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
              <path d="M2 12h4l3-7 4 14 3-7h6"/>
            </svg>
          </span>
          <div>
            <div class="brand-name">TCP Optimizer</div>
            <div class="brand-meta" id="os-badge">macOS Telemetry</div>
          </div>
        </div>

        <nav aria-label="Primary">
          <ul class="nav-list">
            <li>
              <button type="button" class="nav-btn" data-view="overview" aria-current="page">
                <span class="nav-btn-label">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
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
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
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
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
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
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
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
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">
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
            <option value="system" id="theme-system-opt">System</option>
            <option value="light">Light</option>
            <option value="dark">Dark</option>
          </select>
        </div>
      </div>
    </aside>

    <main id="main-content" class="workspace">
      <header class="topbar">
        <div>
          <h1 id="view-title" class="topbar-title" tabindex="-1">Overview</h1>
          <p id="view-subtitle" class="topbar-subtitle">
            Active link hops, live round-trip latency, and macOS TCP/UDP socket buffer ceilings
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
            <strong id="snapshot-headline">Previous settings backed up</strong>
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
                Separates local Wi-Fi or Ethernet hops from upstream ISP routing and DNS lookup latency
              </p>
            </div>
            <div class="btn-row">
              <button type="button" id="overview-trace-btn" class="btn btn-sm">Trace route hops</button>
              <span id="path-updated-tag" class="tag tag-info">Probing</span>
            </div>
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
                Samples ICMP round-trip time every 2 seconds to distinguish local wireless spikes from upstream ISP congestion
              </p>
            </div>
            <label class="check-field" for="live-monitor-toggle">
              <input type="checkbox" id="live-monitor-toggle" name="live_monitor">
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
                <span id="legend-jitter-text" class="mono">Jitter: —</span>
                <span id="legend-loss-text" class="mono">Loss: 0%</span>
              </div>
              <span id="legend-scale-text" class="mono">60-sample window</span>
            </div>
            <svg id="waveform-svg" class="waveform-svg" viewBox="0 0 760 156" preserveAspectRatio="none" aria-hidden="true" focusable="false">
              <line x1="0" y1="24" x2="712" y2="24" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="3 3"/>
              <line x1="0" y1="84" x2="712" y2="84" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="3 3"/>
              <line x1="0" y1="144" x2="712" y2="144" stroke="currentColor" stroke-opacity="0.12"/>
              <text id="wave-y-top" class="wave-axis-text" x="756" y="28" text-anchor="end">30 ms</text>
              <text id="wave-y-mid" class="wave-axis-text" x="756" y="88" text-anchor="end">15 ms</text>
              <text class="wave-axis-text" x="756" y="146" text-anchor="end">0 ms</text>
              <polygon id="wave-inet-area" fill="var(--accent)" fill-opacity="0.10" points=""/>
              <polyline id="wave-gw-line" fill="none" stroke="var(--ink-muted)" stroke-width="1.5" points=""/>
              <polyline id="wave-inet-line" fill="none" stroke="var(--accent)" stroke-width="2" points=""/>
              <circle id="wave-inet-dot" cx="-10" cy="-10" r="3.5" fill="var(--accent)"/>
            </svg>
          </div>
        </div>

        <div class="card stack-md" id="incident-log-card">
          <div class="card-header">
            <div>
              <h2 class="card-title">24-hour outage &amp; quality log</h2>
              <p class="card-desc">
                Records dropouts, latency spikes, captive portals, and automatic profile switches for ISP support
              </p>
            </div>
            <div class="btn-row">
              <span id="incident-summary-tag" class="tag tag-ok">0 outages · 24h</span>
              <button type="button" id="export-incidents-btn" class="btn btn-sm" disabled>Export ISP log</button>
              <button type="button" id="clear-incidents-btn" class="btn btn-quiet btn-sm" hidden>Clear</button>
            </div>
          </div>

          <div id="incident-empty" class="empty-state">
            No dropouts or latency spikes recorded in the last 24 hours — enable the live 2s monitor or menu bar companion to log outages automatically
          </div>
          <div id="incident-list-host" hidden></div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Kernel TCP/UDP stack parameters</h2>
              <p class="card-desc">
                macOS auto-tunes socket windows for most connections; parameters differing from stock macOS defaults are marked below
              </p>
            </div>
            <div class="btn-row">
              <button type="button" id="jump-tuning-btn" class="btn btn-sm">Tune parameters</button>
              <button type="button" id="refresh-sysctls-btn" class="btn btn-sm">Refresh</button>
            </div>
          </div>

          <div class="table-wrap" tabindex="0" role="region" aria-labelledby="overview-sysctl-caption">
            <table class="data-table">
              <caption id="overview-sysctl-caption" class="visually-hidden">Live macOS kernel TCP and UDP sysctl values compared against defaults</caption>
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
        <div class="card stack-md">
          <div class="card-header">
            <div>
              <h2 class="card-title">Diagnostic checks</h2>
              <p class="card-desc">
                Fast local, routing, DNS, and MTU checks run concurrently first; saturation testing runs afterward so latency stays accurate
              </p>
            </div>
            <search aria-label="Filter and export diagnostics" class="btn-row">
              <button type="button" id="filter-issues-btn" class="btn btn-sm" aria-pressed="false">Issues only</button>
              <button type="button" id="expand-all-raw-btn" class="btn btn-sm" aria-expanded="false">Expand raw</button>
              <button type="button" id="export-report-btn" class="btn btn-sm" disabled>Export report</button>
              <button type="button" id="clear-diag-btn" class="btn btn-quiet btn-sm">Clear</button>
            </search>
          </div>

          <div class="btn-row" id="diag-check-buttons">
            <button type="button" class="btn btn-sm" data-check="wifi">Wi-Fi link</button>
            <button type="button" class="btn btn-sm" data-check="ifconfig">Interfaces &amp; MTU</button>
            <button type="button" class="btn btn-sm" data-check="services">Service priority</button>
            <button type="button" class="btn btn-sm" data-check="ping">Gateway &amp; ping</button>
            <button type="button" class="btn btn-sm" data-check="nettop">Local app traffic</button>
            <button type="button" class="btn btn-sm" data-check="traceroute">Route hops</button>
            <button type="button" class="btn btn-sm" data-check="captive">Captive portal</button>
            <button type="button" class="btn btn-sm" data-check="dns">DNS latency</button>
            <button type="button" class="btn btn-sm" data-check="pmtud">Path MTU</button>
            <button type="button" class="btn btn-sm" data-check="tcp_stats">TCP &amp; sockets</button>
            <button type="button" class="btn btn-sm" data-check="networkquality">Network quality</button>
          </div>
        </div>

        <div id="diag-progress" class="progress-strip" hidden>
          <div class="progress-left">
            <progress id="diag-progress-bar" max="10" value="0"></progress>
            <span id="diag-progress-label" class="num">Running checks</span>
          </div>
          <button type="button" id="cancel-diag-btn" class="btn btn-sm">Stop</button>
        </div>

        <section id="diag-synthesis-card" class="synthesis-card" aria-label="Path diagnosis" hidden>
          <div class="synthesis-top">
            <div>
              <div class="synthesis-eyebrow">Path diagnosis</div>
              <div class="diag-title-row">
                <span id="syn-dot" class="dot dot-ok" aria-hidden="true"></span>
                <h2 id="syn-headline" class="card-title"></h2>
              </div>
              <p id="syn-detail" class="card-desc"></p>
            </div>
            <span id="syn-counts" class="synthesis-counts"></span>
          </div>
          <div id="syn-actions" class="btn-row" hidden></div>
        </section>

        <div id="diag-results" class="stack-md">
          <div class="empty-state">
            Select an individual check above or press <strong>Run all checks</strong> (<span class="mono">⌘R</span>) to inspect your network path
          </div>
        </div>
      </section>

      <!-- VIEW 3: QUICK FIXES -->
      <section id="view-fixes" class="stack-lg" hidden>
        <div class="card stack-md">
          <div class="card-header">
            <div>
              <h2 class="card-title">Automatic profile switching &amp; scoped helper</h2>
              <p class="card-desc">
                Optional root-owned LaunchDaemon listening on a peer-UID-verified UNIX socket with a strict command allowlist so tuning and route switches run without repeated password prompts
              </p>
            </div>
            <span id="helper-status-tag" class="tag tag-info">Not installed</span>
          </div>

          <div class="bdp-result">
            <label class="check-field" for="auto-switch-checkbox">
              <input type="checkbox" id="auto-switch-checkbox" name="auto_switch_profiles" checked>
              <span>Auto-switch matched profiles on network change (pauses static DNS on captive portals)</span>
            </label>
            <div class="btn-row">
              <button type="button" id="install-helper-btn" class="btn btn-primary btn-sm">Install helper</button>
              <button type="button" id="uninstall-helper-btn" class="btn btn-sm">Remove helper</button>
            </div>
          </div>
        </div>

        <div class="card stack-md">
          <div class="card-header">
            <div>
              <h2 class="card-title">Per-network profiles</h2>
              <p class="card-desc">
                Save DNS, MTU, and socket tuning presets for specific networks (home fiber, office dock, hotel Wi-Fi, or VPN)
              </p>
            </div>
            <span id="current-network-tag" class="tag tag-info">Detecting route</span>
          </div>

          <form id="network-profile-form" class="stack-md" aria-label="Save network profile" novalidate>
            <div class="grid-2">
              <div class="field-group">
                <label class="field-label" for="profile-name-input">Profile name</label>
                <span id="profile-name-hint" class="field-hint">Example: Home Fiber, Office Ethernet, Travel Wi-Fi</span>
                <div class="profile-input-wrap">
                  <input
                    type="text"
                    id="profile-name-input"
                    name="profile_name"
                    class="text-input"
                    maxlength="64"
                    required
                    placeholder="Home Fiber"
                    aria-invalid="false"
                    aria-describedby="profile-name-hint"
                    data-error="profile-name-error"
                  >
                  <div id="profile-name-error" class="error-msg">Enter a profile name (1 to 64 characters).</div>
                </div>
              </div>
              <div class="field-group">
                <label class="field-label" for="profile-preset-select">Kernel tuning preset</label>
                <span id="profile-preset-hint" class="field-hint">Applied alongside DNS and MTU in one batch</span>
                <select id="profile-preset-select" name="profile_preset" class="select-input" aria-describedby="profile-preset-hint"></select>
              </div>
            </div>

            <div class="grid-2">
              <div class="field-group">
                <label class="field-label" for="profile-dns-select">DNS resolver mode</label>
                <span id="profile-dns-hint" class="field-hint">Choose DHCP automatic for hotel or café captive portals</span>
                <select id="profile-dns-select" name="profile_dns" class="select-input" aria-describedby="profile-dns-hint">
                  <option value="current">Capture current service DNS</option>
                  <option value="cloudflare">Cloudflare (1.1.1.1)</option>
                  <option value="google">Google (8.8.8.8)</option>
                  <option value="quad9">Quad9 (9.9.9.9)</option>
                  <option value="dhcp">DHCP automatic (captive-portal safe)</option>
                  <option value="keep">Leave DNS unchanged</option>
                </select>
              </div>
              <div class="field-group">
                <label class="field-label" for="profile-mtu-select">Interface MTU</label>
                <span id="profile-mtu-hint" class="field-hint">Standard 1500 for LAN/Wi-Fi; 1420 for WireGuard/VPN</span>
                <select id="profile-mtu-select" name="profile_mtu" class="select-input" aria-describedby="profile-mtu-hint">
                  <option value="keep">Leave MTU unchanged</option>
                  <option value="1500">1500 bytes (Standard)</option>
                  <option value="1420">1420 bytes (VPN / WireGuard)</option>
                  <option value="current">Capture current service MTU</option>
                </select>
              </div>
            </div>

            <div class="bdp-result">
              <div class="btn-row">
                <label class="check-field" for="profile-bind-checkbox">
                  <input type="checkbox" id="profile-bind-checkbox" name="bind_current" checked>
                  <span>Bind to current route signature</span>
                </label>
                <label class="check-field" for="profile-auto-apply-checkbox">
                  <input type="checkbox" id="profile-auto-apply-checkbox" name="auto_apply" checked>
                  <span>Auto-apply when matched</span>
                </label>
              </div>
              <button type="submit" id="save-profile-btn" class="btn btn-primary btn-sm">Save network profile</button>
            </div>
          </form>

          <div id="saved-profiles-list"></div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Target network service</h2>
              <p class="card-desc">
                Connected services are prioritized automatically; privileged updates record a rollback snapshot before applying
              </p>
            </div>
            <button type="button" id="refresh-services-btn" class="btn btn-sm">Refresh services</button>
          </div>

          <div class="grid-2">
            <div class="field-group">
              <label class="field-label" for="service-select">Active macOS service</label>
              <span id="service-select-hint" class="field-hint">Applies to DNS resolver, MTU, and DHCP controls below</span>
              <select id="service-select" name="service" class="select-input" aria-describedby="service-select-hint"></select>
            </div>
            <dl class="findings-grid" id="selected-service-summary"></dl>
          </div>
        </div>

        <div class="grid-2">
          <div class="card stack-md">
            <div>
              <h2 class="card-title">DNS resolvers &amp; cache</h2>
              <p class="card-desc">
                Replace slow router DNS forwarders with public anycast resolvers and flush <code>mDNSResponder</code>
              </p>
            </div>
            <div class="btn-row">
              <button type="button" class="btn btn-sm" data-dns-preset="cloudflare">Cloudflare (1.1.1.1)</button>
              <button type="button" class="btn btn-sm" data-dns-preset="google">Google (8.8.8.8)</button>
              <button type="button" class="btn btn-sm" data-dns-preset="quad9">Quad9 (9.9.9.9)</button>
              <button type="button" class="btn btn-sm" data-dns-preset="dhcp">DHCP automatic (portal-safe)</button>
            </div>
            <div class="btn-row">
              <button type="button" id="flush-dns-btn" class="btn btn-sm">Flush macOS DNS cache</button>
            </div>
          </div>

          <div class="card stack-md">
            <div>
              <h2 class="card-title">Service routing priority</h2>
              <p class="card-desc">
                macOS routes default traffic over the highest-ordered active service; keep wired Ethernet ahead of Wi-Fi when docked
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
              Align packet size on VPN, PPPoE, or cellular links where standard 1500-byte frames fragment, or renew a stalled DHCP lease
            </p>
          </div>

          <div class="btn-row">
            <button type="button" class="btn btn-sm" data-mtu-preset="1500">Set MTU 1500 (Standard)</button>
            <button type="button" class="btn btn-sm" data-mtu-preset="1420">Set MTU 1420 (VPN / WireGuard)</button>
            <button type="button" id="renew-dhcp-btn" class="btn btn-sm">Renew DHCP lease</button>
          </div>

          <div class="grid-2">
            <form id="custom-mtu-form" class="field-group" aria-label="Custom MTU" novalidate>
              <label class="field-label" for="custom-mtu-input">Custom MTU (bytes)</label>
              <span id="custom-mtu-hint" class="field-hint">Allowed range: 576 to 9,000 bytes</span>
              <div class="mtu-input-wrap">
                <div class="btn-row">
                  <input
                    type="number"
                    id="custom-mtu-input"
                    name="mtu"
                    class="text-input num-input"
                    min="576"
                    max="9000"
                    step="1"
                    required
                    value="1500"
                    aria-invalid="false"
                    aria-describedby="custom-mtu-hint"
                    data-error="custom-mtu-error"
                  >
                  <button type="submit" id="apply-custom-mtu-btn" class="btn btn-sm">Apply custom MTU</button>
                </div>
                <div id="custom-mtu-error" class="error-msg">Enter a whole number between 576 and 9,000 bytes.</div>
              </div>
            </form>
            <div class="field-group">
              <span class="field-label">TCP segment alignment</span>
              <span class="field-hint">Keeps un-probed TCP SYN segments inside the interface frame ceiling</span>
              <label class="check-field" for="sync-mss-checkbox">
                <input type="checkbox" id="sync-mss-checkbox" name="sync_mss" checked>
                <span>Sync <code>net.inet.tcp.mssdflt</code> to MTU − 40</span>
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
              <h2 class="card-title">Bandwidth-delay product (BDP) advisor</h2>
              <p class="card-desc">
                Computes exact socket buffer ceilings required to fill your link pipe based on speed and round-trip latency
              </p>
            </div>
          </div>

          <div class="grid-2">
            <div class="field-group">
              <label class="field-label" for="bdp-bw-input">Link speed (Mbps)</label>
              <span id="bdp-bw-hint" class="field-hint">Measured downlink or subscribed ISP speed</span>
              <input type="number" id="bdp-bw-input" name="bdp_bw" class="text-input num-input" min="1" max="100000" value="1000" aria-describedby="bdp-bw-hint">
            </div>
            <div class="field-group">
              <label class="field-label" for="bdp-rtt-input">Round-trip latency (ms)</label>
              <span id="bdp-rtt-hint" class="field-hint">Typical RTT to target servers (15–80 ms)</span>
              <input type="number" id="bdp-rtt-input" name="bdp_rtt" class="text-input num-input" min="1" max="2000" step="0.5" value="25" aria-describedby="bdp-rtt-hint">
            </div>
          </div>

          <div class="bdp-result">
            <div id="bdp-summary-text" class="card-desc"></div>
            <button type="button" id="stage-bdp-btn" class="btn btn-sm">Stage in parameter editor</button>
          </div>
        </div>

        <div class="card stack-md">
          <div class="card-header">
            <div>
              <h2 class="card-title">Router SQM / bufferbloat calculator</h2>
              <p class="card-desc">
                Mac socket buffers cannot fix upstream router queue bloat; configure CAKE or FQ-CoDel shaper limits on your router to keep latency flat under load
              </p>
            </div>
            <span id="sqm-grade-tag" class="tag tag-info">90% rule</span>
          </div>

          <div class="grid-3">
            <div class="field-group">
              <label class="field-label" for="sqm-dl-input">Measured downlink (Mbps)</label>
              <span id="sqm-dl-hint" class="field-hint">Auto-filled after Network Quality runs</span>
              <input type="number" id="sqm-dl-input" name="sqm_dl" class="text-input num-input" min="1" max="100000" value="500" aria-describedby="sqm-dl-hint">
            </div>
            <div class="field-group">
              <label class="field-label" for="sqm-ul-input">Measured uplink (Mbps)</label>
              <span id="sqm-ul-hint" class="field-hint">Upstream queues saturate first on asymmetric links</span>
              <input type="number" id="sqm-ul-input" name="sqm_ul" class="text-input num-input" min="1" max="100000" value="40" aria-describedby="sqm-ul-hint">
            </div>
            <div class="field-group">
              <label class="field-label" for="sqm-link-select">Access link framing</label>
              <span id="sqm-link-hint" class="field-hint">Sets CAKE per-packet overhead bytes</span>
              <select id="sqm-link-select" name="sqm_link" class="select-input" aria-describedby="sqm-link-hint">
                <option value="ethernet">Fiber / Ethernet ONT (44 B)</option>
                <option value="docsis">Cable Modem DOCSIS (18 B)</option>
                <option value="pppoe">PPPoE Fiber / VDSL (34 B)</option>
                <option value="wireless">Fixed Wireless / 5G / Satellite (0 B)</option>
              </select>
            </div>
          </div>

          <div class="bdp-result">
            <div id="sqm-summary-text" class="card-desc"></div>
            <button type="button" id="copy-sqm-btn" class="btn btn-sm">Copy SQM values</button>
          </div>
        </div>

        <div class="card stack-md">
          <div class="card-header">
            <div>
              <h2 class="card-title">Tuning profiles</h2>
              <p class="card-desc">
                Apply a validated bundle of <code>sysctl</code> socket buffer, window scaling, and congestion signaling parameters
              </p>
            </div>
          </div>
          <div class="preset-grid" id="preset-cards-grid"></div>
          <div id="preset-diff-box" class="table-wrap" tabindex="0" role="region" aria-labelledby="preset-diff-caption" hidden>
            <table class="data-table">
              <caption id="preset-diff-caption" class="visually-hidden">Selected tuning profile parameter changes compared to live kernel values</caption>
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

        <form id="sysctl-form" class="card stack-md" aria-labelledby="sysctl-editor-heading" novalidate>
          <div class="card-header">
            <div>
              <h2 id="sysctl-editor-heading" class="card-title">Per-parameter editor</h2>
              <p class="card-desc">
                Writes only modified keys to <code>sysctl -w</code> and sequences <code>kern.ipc.maxsockbuf</code> automatically in both directions
              </p>
            </div>
            <div class="btn-row">
              <button type="button" id="reset-sysctl-edits-btn" class="btn btn-sm" disabled>Reset edits</button>
              <button type="submit" id="apply-sysctl-edits-btn" class="btn btn-primary btn-sm" disabled>Apply changes</button>
            </div>
          </div>

          <div id="sysctl-editor-list" class="sysctl-list"></div>
        </form>

        <div class="card stack-md">
          <div class="card-header">
            <div>
              <h2 class="card-title">Boot persistence (LaunchDaemon)</h2>
              <p class="card-desc">
                Kernel <code>sysctl -w</code> settings reset on reboot; install a root-owned LaunchDaemon (<code>com.cwmoriarty.tcpoptimizer</code>) to re-apply at startup
              </p>
            </div>
            <span id="persistence-tag" class="tag tag-info">Checking</span>
          </div>

          <div class="grid-2">
            <div class="field-group">
              <label class="field-label" for="persist-preset-select">Configuration to apply at boot</label>
              <span id="persist-preset-hint" class="field-hint">Writes <code>/usr/local/sbin/tcpoptimizer-apply.sh</code> and loads <code>/Library/LaunchDaemons/com.cwmoriarty.tcpoptimizer.plist</code></span>
              <select id="persist-preset-select" name="persist_preset" class="select-input" aria-describedby="persist-preset-hint"></select>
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
                Capture a baseline across DNS, ping, throughput, and loaded responsiveness (persisted across reboots), apply changes, then compare
              </p>
            </div>
            <div class="btn-row">
              <button type="button" id="capture-baseline-btn" class="btn btn-sm">1. Capture baseline</button>
              <button type="button" id="run-compare-btn" class="btn btn-primary btn-sm" disabled>2. Compare to baseline</button>
              <button type="button" id="clear-baseline-btn" class="btn btn-quiet btn-sm" hidden>Clear</button>
            </div>
          </div>

          <div id="benchmark-progress" class="progress-strip" hidden>
            <div class="progress-left">
              <progress></progress>
              <span id="benchmark-progress-label">Measuring DNS, ping, and networkQuality (~25s)</span>
            </div>
            <button type="button" id="cancel-bench-btn" class="btn btn-sm">Stop</button>
          </div>

          <div id="baseline-summary-box" class="stack-md" hidden>
            <div class="diag-title-row">
              <h3 class="card-title">Baseline snapshot</h3>
              <span id="baseline-ts-tag" class="state-muted mono"></span>
            </div>
            <dl id="baseline-findings-grid" class="findings-grid"></dl>
          </div>
        </div>

        <div id="comparison-card" class="card stack-md" hidden>
          <div class="card-header">
            <div>
              <h2 class="card-title">Measured delta</h2>
              <p id="comparison-summary-text" class="card-desc"></p>
            </div>
            <span id="comparison-verdict-tag" class="tag tag-info"></span>
          </div>

          <div id="comparison-bars" class="delta-chart"></div>

          <div class="table-wrap" tabindex="0" role="region" aria-labelledby="comparison-caption">
            <table class="data-table">
              <caption id="comparison-caption" class="visually-hidden">Before and after network benchmark metrics comparison</caption>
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

        <div class="card stack-md">
          <div class="card-header">
            <div>
              <h2 class="card-title">Benchmark history</h2>
              <p class="card-desc">
                Timestamped throughput, responsiveness, and DNS runs saved across sessions by network route
              </p>
            </div>
            <div class="btn-row">
              <button type="button" id="clear-history-btn" class="btn btn-quiet btn-sm" hidden>Clear history</button>
            </div>
          </div>

          <div id="bench-history-empty" class="empty-state">
            No benchmark runs recorded yet — capture a baseline above to start tracking network performance over time
          </div>

          <div id="bench-history-wrap" class="table-wrap" tabindex="0" role="region" aria-labelledby="bench-history-caption" hidden>
            <table class="data-table">
              <caption id="bench-history-caption" class="visually-hidden">Historical network benchmark runs by timestamp and network</caption>
              <thead>
                <tr>
                  <th scope="col">Captured</th>
                  <th scope="col">Run</th>
                  <th scope="col">Network</th>
                  <th scope="col" class="num-col">Downlink</th>
                  <th scope="col" class="num-col">Uplink</th>
                  <th scope="col" class="num-col">Responsiveness</th>
                  <th scope="col" class="num-col">DNS</th>
                  <th scope="col">Baseline</th>
                </tr>
              </thead>
              <tbody id="bench-history-tbody"></tbody>
            </table>
          </div>
        </div>
      </section>
    </main>
  </div>

  <dialog id="restore-dialog" closedby="any" aria-labelledby="restore-dialog-title">
    <h1 id="restore-dialog-title" class="dialog-title">Restore previous network settings?</h1>
    <p id="restore-dialog-desc" class="dialog-body">
      Reverts sysctl parameters, DNS resolvers, MTU, and service routing priority to the selected pre-change snapshot.
    </p>
    <div id="restore-history-group" class="field-group">
      <label class="field-label" for="restore-snapshot-select">Snapshot to restore</label>
      <select id="restore-snapshot-select" name="snapshot_id" class="select-input"></select>
    </div>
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
          subtitle: "Active link hops, live round-trip latency, and macOS TCP/UDP socket buffer ceilings"
        },
        diagnostics: {
          title: "Diagnostics",
          subtitle: "Isolate Wi-Fi, Ethernet cable, DNS, MTU, or bufferbloat bottlenecks before tuning kernel buffers"
        },
        fixes: {
          title: "Quick Fixes",
          subtitle: "macOS network remediations for DNS resolvers, MTU alignment, DHCP leases, and Ethernet routing priority"
        },
        tuning: {
          title: "Kernel Tuning",
          subtitle: "Bandwidth-delay calculator, validated TCP/UDP profiles, per-key sysctl editor, and boot persistence"
        },
        benchmark: {
          title: "Benchmark",
          subtitle: "Measure whether changes improved throughput, idle ping, DNS speed, or loaded responsiveness"
        }
      };

      const CHECK_ORDER = [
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
        "networkquality"
      ];

      const RUN_ALL_SEQUENCE = [
        "wifi",
        "ifconfig",
        "services",
        "ping",
        "nettop",
        "captive",
        "dns",
        "pmtud",
        "tcp_stats",
        "networkquality"
      ];

      const CHECK_LABELS = {
        wifi: "Wi-Fi Link Info",
        ifconfig: "Interfaces + MTU",
        services: "Service Order + Proxies",
        ping: "Gateway + Internet Ping",
        nettop: "Local App Traffic (nettop)",
        traceroute: "Route Hops (Traceroute)",
        captive: "Captive Portal Check",
        dns: "DNS Lookup",
        pmtud: "Path MTU Discovery",
        tcp_stats: "TCP Stack + Interface Stats",
        networkquality: "Network Quality Test"
      };

      const PRESET_DESCRIPTIONS = {
        "Balanced Gigabit": "Raises auto-tuning socket buffers to 8 MB with window scale 6 and ECN enabled for fiber and Wi-Fi 6/6E.",
        "High-Throughput / Large Downloads": "Expands TCP auto-buffers to 16 MB and UDP/QUIC receive buffers to 4 MB for high bandwidth-delay paths.",
        "Low-Latency / Gaming": "Disables delayed ACKs (delayed_ack=0) and enables ECN + L4S congestion signaling for interactive traffic.",
        "macOS Default (reset)": "Restores stock macOS kernel buffer sizes, window scaling, and heuristic delayed ACKs."
      };

      const DNS_PRESETS = {
        cloudflare: ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
        google: ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
        quad9: ["9.9.9.9", "149.112.112.112"],
        dhcp: ["Empty"]
      };

      let activeView = "overview";
      let diagBusy = false;
      let diagAbortController = null;
      let collectedReports = [];
      let currentSynthesis = null;
      let filterIssuesOnly = false;
      let selectedPresetPreview = "Balanced Gigabit";
      let waveSamples = [];
      let liveMonitorTimer = null;
      let liveProbeInFlight = false;
      let allRawExpanded = false;
      let latestBdpRecommended = null;
      let latestSqmCopyText = "";
      let measuredIdleMs = null;
      let measuredLoadedMs = null;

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
        if (status === "WARNING") return "Warning";
        if (status === "ERROR") return "Fault";
        return "Note";
      }

      function statusClass(status) {
        const s = (status || "INFO").toLowerCase();
        if (s === "ok") return "ok";
        if (s === "warning") return "warning";
        if (s === "error") return "error";
        return "info";
      }

      async function api(path, method = "GET", body = null, signal = undefined) {
        const headers = { "X-Session-Token": TOKEN };
        const opts = { method, headers, signal };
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
        document.title = `${VIEW_META[view].title} — TCP Optimizer`;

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

      // --- Theme (per modern-web-guidance `dark-mode-toggle`: sync <meta name="color-scheme">) ---
      function updateSystemOptionLabel() {
        const opt = document.getElementById("theme-system-opt");
        if (!opt) return;
        const sysDark = window.matchMedia?.("(prefers-color-scheme: dark)").matches;
        opt.textContent = `System (${sysDark ? "dark" : "light"})`;
      }

      function applyColorScheme(mode) {
        const meta = document.querySelector('meta[name="color-scheme"]');
        if (!meta) return;
        if (mode === "light" || mode === "dark") {
          meta.content = mode;
        } else {
          meta.content = "light dark";
        }
      }

      function initTheme() {
        const select = document.getElementById("theme-select");
        updateSystemOptionLabel();
        window.matchMedia?.("(prefers-color-scheme: dark)").addEventListener("change", updateSystemOptionLabel);

        let saved = null;
        try { saved = localStorage.getItem("color-scheme"); } catch {}
        select.value = (saved === "light" || saved === "dark") ? saved : "system";
        applyColorScheme(select.value);

        select.addEventListener("change", () => {
          const val = select.value;
          try {
            if (val === "light" || val === "dark") {
              localStorage.setItem("color-scheme", val);
            } else {
              localStorage.removeItem("color-scheme");
            }
          } catch {}
          applyColorScheme(val);
        });

        window.addEventListener("storage", (e) => {
          if (e.key !== "color-scheme") return;
          const next = (e.newValue === "light" || e.newValue === "dark") ? e.newValue : "system";
          select.value = next;
          applyColorScheme(next);
        });
      }

      // --- Accessible Post-Interaction Validation (`validate-input-after-interaction`) ---
      const flaggedInvalid = new WeakSet();
      const supportsUserInvalid = typeof CSS !== "undefined" && CSS.supports?.("selector(:user-invalid)");

      function linkFieldError(input, shown) {
        const errorId = input.dataset?.error;
        if (!errorId) return;
        const ids = (input.getAttribute("aria-describedby") || "")
          .split(/\s+/)
          .filter((id) => id && id !== errorId);
        if (shown) ids.push(errorId);
        if (ids.length) input.setAttribute("aria-describedby", ids.join(" "));
        else input.removeAttribute("aria-describedby");
      }

      function syncFieldValidity(input, forceCheck = false) {
        if (!input?.matches?.("input, select, textarea")) return true;
        const isNativeUserInvalid = supportsUserInvalid ? input.matches(":user-invalid") : false;
        const isInvalid = forceCheck ? !input.validity.valid : isNativeUserInvalid;

        if (!supportsUserInvalid && forceCheck) {
          input.classList.toggle("user-invalid-fallback", !input.validity.valid);
        } else if (!supportsUserInvalid && input.validity.valid) {
          input.classList.remove("user-invalid-fallback");
        }

        if (isInvalid) {
          input.setAttribute("aria-invalid", "true");
          linkFieldError(input, true);
          flaggedInvalid.add(input);
          return false;
        }
        if (flaggedInvalid.has(input) || input.getAttribute("aria-invalid") !== "true") {
          input.setAttribute("aria-invalid", "false");
          linkFieldError(input, false);
          flaggedInvalid.delete(input);
        }
        return true;
      }

      function initFormValidation() {
        document.addEventListener("blur", (e) => syncFieldValidity(e.target), true);
        document.addEventListener("input", (e) => {
          if (e.target?.hasAttribute?.("aria-invalid")) syncFieldValidity(e.target);
        });
        document.addEventListener("invalid", (e) => {
          if (!supportsUserInvalid) e.target.classList.add("user-invalid-fallback");
          syncFieldValidity(e.target, true);
        }, true);
      }

      // --- Snapshot Banner & Multi-Point Restore Dialog ---
      function renderSnapshotBanner() {
        const banner = document.getElementById("snapshot-banner");
        const headline = document.getElementById("snapshot-headline");
        const meta = document.getElementById("snapshot-meta");
        const snap = state.snapshot;
        if (snap && snap.timestamp) {
          const countNote = snap.count > 1 ? ` (${snap.count} restore points saved)` : "";
          headline.textContent = `Previous settings backed up${countNote}`;
          meta.textContent = `Latest: ${snap.timestamp} before "${snap.reason || "configuration change"}"`;
          banner.hidden = false;
        } else {
          banner.hidden = true;
        }
      }

      function initRestoreDialog() {
        const dialog = document.getElementById("restore-dialog");
        const openBtn = document.getElementById("open-restore-btn");
        const select = document.getElementById("restore-snapshot-select");

        openBtn.addEventListener("click", () => {
          const snap = state.snapshot;
          const history = snap?.history || (snap ? [snap] : []);
          select.replaceChildren();
          history.forEach((item, idx) => {
            const prefix = idx === 0 ? "Latest — " : (idx === history.length - 1 && history.length > 1 ? "Earliest — " : "");
            select.append(el("option", {
              value: item.id || item.timestamp,
              textContent: `${prefix}${item.timestamp} (before "${item.reason}")`
            }));
          });
          dialog.showModal();
        });

        dialog.addEventListener("close", async () => {
          const choice = dialog.returnValue;
          dialog.returnValue = "";
          if (choice === "confirm") {
            const chosenId = select.value || null;
            const res = await api("/api/snapshot/restore", "POST", { id: chosenId });
            if (res.ok) {
              if (res.state) Object.assign(state, res.state);
              renderAllFromState();
              showNotice(res.message || "Restored previous network settings.", "ok");
            } else {
              showNotice(res.error || "Failed to restore snapshot.", "error");
            }
          }
        });

        if (!("closedBy" in HTMLDialogElement.prototype)) {
          const outside = (e) => {
            const r = dialog.getBoundingClientRect();
            return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
          };
          let pressedOutside = false;
          dialog.addEventListener("pointerdown", (e) => { pressedOutside = outside(e); });
          dialog.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e)) dialog.close(); });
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
          const unsupported = curVal === null || curVal === undefined;
          const isModified = !unsupported && defVal !== undefined && String(curVal) !== String(defVal);

          const stateCell = isModified
            ? el("span", { className: "tag tag-ok", textContent: "Tuned" })
            : el("span", { className: "state-muted", textContent: unsupported ? "Unsupported" : "Default" });

          tbody.append(
            el("tr", {}, [
              el("td", { textContent: meta.label }),
              el("td", {}, [el("code", { textContent: key })]),
              el("td", { className: "num-col mono", textContent: formatBytesHuman(key, curVal) }),
              el("td", { className: "num-col mono", textContent: formatBytesHuman(key, defVal) }),
              el("td", {}, [stateCell])
            ])
          );
        }
      }

      // --- Network Path Telemetry & Waveform ---
      function updateHopUI(hop) {
        if (!hop) return;

        if (hop.link) {
          document.getElementById("hop-mac-metric").textContent = hop.link.headline || "Active";
          document.getElementById("hop-mac-sub").textContent = hop.link.detail || "";
          document.getElementById("hop-mac-dot").className = `dot dot-${statusClass(hop.link.status)}`;
        }

        if (hop.gateway) {
          document.getElementById("hop-gw-metric").textContent =
            typeof hop.gateway.rtt_ms === "number"
              ? `${hop.gateway.rtt_ms.toFixed(1)} ms`
              : (hop.gateway.ip ? "Filtered" : "None");
          document.getElementById("hop-gw-sub").textContent = hop.gateway.detail || "Default gateway";
          document.getElementById("hop-gw-dot").className = `dot dot-${statusClass(hop.gateway.status)}`;
        }

        if (hop.internet) {
          document.getElementById("hop-inet-metric").textContent =
            typeof hop.internet.rtt_ms === "number"
              ? `${hop.internet.rtt_ms.toFixed(1)} ms`
              : "Unreachable";
          document.getElementById("hop-inet-sub").textContent = hop.internet.detail || "1.1.1.1";
          document.getElementById("hop-inet-dot").className = `dot dot-${statusClass(hop.internet.status)}`;
        }

        if (hop.dns) {
          document.getElementById("hop-dns-metric").textContent =
            typeof hop.dns.ms === "number" ? `${Math.round(hop.dns.ms)} ms` : "Failed";
          document.getElementById("hop-dns-sub").textContent = hop.dns.detail || "System resolver";
          document.getElementById("hop-dns-dot").className = `dot dot-${statusClass(hop.dns.status)}`;
        }

        const statuses = [hop.link?.status, hop.gateway?.status, hop.internet?.status, hop.dns?.status];
        let overall = "OK";
        if (statuses.includes("ERROR")) overall = "ERROR";
        else if (statuses.includes("WARNING")) overall = "WARNING";

        document.getElementById("link-health-dot").className = `dot dot-${statusClass(overall)}`;
        document.getElementById("link-health-text").textContent =
          overall === "OK" ? "Path healthy" : (overall === "WARNING" ? "Attention needed" : "Link fault");

        const tag = document.getElementById("path-updated-tag");
        tag.className = `tag tag-${statusClass(overall)}`;
        tag.textContent = statusLabel(overall);

        if (hop.gateway?.rtt_ms !== undefined || hop.internet?.rtt_ms !== undefined) {
          pushWaveSample(hop.gateway?.rtt_ms ?? null, hop.internet?.rtt_ms ?? null, hop.internet?.rtt_ms === null);
        }
      }

      function pushWaveSample(gwMs, inetMs, inetLost = false) {
        waveSamples.push({ gw: gwMs, inet: inetMs, lost: Boolean(inetLost) });
        if (waveSamples.length > 60) waveSamples.shift();
        renderWaveform();
      }

      function computeStddev(nums) {
        if (nums.length < 2) return 0;
        const mean = nums.reduce((a, b) => a + b, 0) / nums.length;
        const variance = nums.reduce((acc, v) => acc + (v - mean) ** 2, 0) / nums.length;
        return Math.sqrt(variance);
      }

      function renderWaveform() {
        const gwLine = document.getElementById("wave-gw-line");
        const inetLine = document.getElementById("wave-inet-line");
        const inetArea = document.getElementById("wave-inet-area");
        const inetDot = document.getElementById("wave-inet-dot");

        if (!waveSamples.length) {
          gwLine.setAttribute("points", "");
          inetLine.setAttribute("points", "");
          inetArea.setAttribute("points", "");
          inetDot.setAttribute("cx", "-10");
          return;
        }

        const inetVals = waveSamples.map((s) => s.inet).filter((v) => typeof v === "number");
        const allVals = [
          ...inetVals,
          ...waveSamples.map((s) => s.gw).filter((v) => typeof v === "number")
        ];
        const rawMax = Math.max(20, ...(allVals.length ? allVals : [20]));
        const ceiling = Math.ceil((rawMax * 1.2) / 10) * 10;

        document.getElementById("wave-y-top").textContent = `${ceiling} ms`;
        document.getElementById("wave-y-mid").textContent = `${Math.round(ceiling / 2)} ms`;
        document.getElementById("legend-scale-text").textContent = `${waveSamples.length}/60 samples`;

        const last = waveSamples[waveSamples.length - 1];
        document.getElementById("legend-gw-text").textContent =
          typeof last.gw === "number" ? `Gateway RTT: ${last.gw.toFixed(1)} ms` : "Gateway RTT: —";
        document.getElementById("legend-inet-text").textContent =
          typeof last.inet === "number" ? `Internet RTT: ${last.inet.toFixed(1)} ms` : "Internet RTT: —";

        const jitter = computeStddev(inetVals);
        const lostCount = waveSamples.filter((s) => s.lost).length;
        const lossPct = Math.round((lostCount / waveSamples.length) * 100);
        document.getElementById("legend-jitter-text").textContent =
          inetVals.length >= 2 ? `Jitter: ${jitter.toFixed(1)} ms` : "Jitter: —";
        document.getElementById("legend-loss-text").textContent = `Loss: ${lossPct}%`;

        const plotW = 712;
        const topY = 24;
        const botY = 144;
        const spanY = botY - topY;
        const stepX = plotW / 59;

        const coordsFor = (field) => {
          const pts = [];
          waveSamples.forEach((s, idx) => {
            const v = s[field];
            if (typeof v !== "number") return;
            const x = idx * stepX;
            const y = botY - (Math.min(v, ceiling) / ceiling) * spanY;
            pts.push([x, y]);
          });
          return pts;
        };

        const gwCoords = coordsFor("gw");
        const inetCoords = coordsFor("inet");

        gwLine.setAttribute("points", gwCoords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" "));
        inetLine.setAttribute("points", inetCoords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" "));

        if (inetCoords.length >= 2) {
          const firstX = inetCoords[0][0].toFixed(1);
          const lastX = inetCoords[inetCoords.length - 1][0].toFixed(1);
          const poly = [
            `${firstX},${botY}`,
            ...inetCoords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`),
            `${lastX},${botY}`
          ].join(" ");
          inetArea.setAttribute("points", poly);
        } else {
          inetArea.setAttribute("points", "");
        }

        if (inetCoords.length) {
          const [lx, ly] = inetCoords[inetCoords.length - 1];
          inetDot.setAttribute("cx", lx.toFixed(1));
          inetDot.setAttribute("cy", ly.toFixed(1));
        }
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
        if (liveProbeInFlight || diagBusy) return;
        liveProbeInFlight = true;
        try {
          const res = await api("/api/pulse");
          if (res.ok && !res.skipped) {
            pushWaveSample(res.gw_ms, res.inet_ms, res.inet_lost);
            if (typeof res.gw_ms === "number") {
              document.getElementById("hop-gw-metric").textContent = `${res.gw_ms.toFixed(1)} ms`;
            }
            if (typeof res.inet_ms === "number") {
              document.getElementById("hop-inet-metric").textContent = `${res.inet_ms.toFixed(1)} ms`;
            }
            if (res.incident) {
              const incRes = await api("/api/incidents").catch(() => null);
              if (incRes && incRes.ok) {
                state.incidents = incRes.incidents || [];
                state.incident_summary = incRes.summary || {};
                renderIncidentLog();
              }
            }
          }
        } finally {
          liveProbeInFlight = false;
        }
      }

      // --- 24-Hour Incident Log ---
      function renderIncidentLog() {
        const incidents = state.incidents || [];
        const summary = state.incident_summary || {};
        const tag = document.getElementById("incident-summary-tag");
        const emptyEl = document.getElementById("incident-empty");
        const host = document.getElementById("incident-list-host");
        const exportBtn = document.getElementById("export-incidents-btn");
        const clearBtn = document.getElementById("clear-incidents-btn");

        const outages = Number(summary.outages || 0);
        const warnings = Number(summary.warnings || 0);
        if (outages > 0) {
          tag.className = "tag tag-error";
          tag.textContent = `${outages} outage${outages === 1 ? "" : "s"} · 24h`;
        } else if (warnings > 0) {
          tag.className = "tag tag-warning";
          tag.textContent = `${warnings} warning${warnings === 1 ? "" : "s"} · 24h`;
        } else {
          tag.className = "tag tag-ok";
          tag.textContent = "0 outages · 24h";
        }

        exportBtn.disabled = incidents.length === 0;
        clearBtn.hidden = incidents.length === 0;
        host.replaceChildren();

        if (!incidents.length) {
          emptyEl.hidden = false;
          host.hidden = true;
          return;
        }

        emptyEl.hidden = true;
        host.hidden = false;

        const listEl = el("div", { className: "profile-list incident-list" });
        for (const item of incidents) {
          const sev = statusClass(item.severity);
          const timeText = (item.timestamp || "").slice(11, 19) || item.timestamp || "";
          listEl.append(
            el("div", { className: "profile-row" }, [
              el("div", {}, [
                el("div", { className: "diag-title-row" }, [
                  el("span", { className: `tag tag-${sev}`, textContent: statusLabel(item.severity) }),
                  el("strong", { textContent: item.headline || "Network event" })
                ]),
                el("div", {
                  className: "field-hint",
                  textContent: item.network ? `${item.detail || ""} · ${item.network}` : (item.detail || "")
                })
              ]),
              el("span", { className: "incident-time", textContent: timeText })
            ])
          );
        }
        host.append(listEl);
      }

      function exportIncidentLog() {
        const incidents = state.incidents || [];
        if (!incidents.length) return;
        const now = new Date().toISOString().replace("T", " ").slice(0, 19);
        const summary = state.incident_summary || {};
        const lines = [
          "# TCP Optimizer 24-Hour Outage & Quality Log",
          `Generated: ${now} · macOS ${state.platform_version || ""}`,
          `Summary (last 24h): ${summary.outages || 0} outages, ${summary.warnings || 0} warnings, ${summary.total || incidents.length} total events`,
          ""
        ];
        for (const inc of incidents) {
          const netPart = inc.network ? ` [${inc.network}]` : "";
          lines.push(`- **${inc.timestamp || ""}** [${inc.severity || "INFO"}]${netPart} ${inc.headline || ""}: ${inc.detail || ""}`);
        }
        const blob = new Blob([lines.join("\n")], { type: "text/markdown;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = el("a", { href: url, download: `tcp-optimizer-incidents-${now.slice(0, 10)}.md` });
        document.body.append(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showNotice("Exported 24-hour ISP incident log.", "ok");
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

      // --- BDP Calculator ---
      function computeBdpLocal(bwMbps, rttMs) {
        const bw = Math.max(1, Math.min(100000, Number(bwMbps) || 500));
        const rtt = Math.max(0.5, Math.min(2000, Number(rttMs) || 20));
        const bdpBytes = Math.round(bw * rtt * 125);
        const target = Math.max(4194304, bdpBytes * 2);
        const autoMax = target <= 4194304 ? 4194304 : (target <= 8388608 ? 8388608 : 16777216);
        const maxsockbuf = Math.min(33554432, Math.max(8388608, autoMax * 2));
        let winScale = 3;
        while (winScale < 8 && (65535 << winScale) < autoMax) winScale += 1;
        const initBuf = bw <= 250 ? 131072 : (bw <= 1000 ? 262144 : 524288);
        const udpRecv = bw <= 250 ? 786896 : (bw <= 1000 ? 2097152 : 4194304);
        const bdpDisp = bdpBytes >= 1048576
          ? `${(bdpBytes / 1048576).toFixed(2)} MB`
          : `${Math.round(bdpBytes / 1024)} KB`;

        return {
          bdpDisp,
          autoMb: autoMax / 1048576,
          winScale,
          recommended: {
            "kern.ipc.maxsockbuf": maxsockbuf,
            "net.inet.tcp.autorcvbufmax": autoMax,
            "net.inet.tcp.autosndbufmax": autoMax,
            "net.inet.tcp.sendspace": initBuf,
            "net.inet.tcp.recvspace": initBuf,
            "net.inet.tcp.win_scale_factor": winScale,
            "net.inet.udp.recvspace": udpRecv
          }
        };
      }

      function renderBdpAdvisor() {
        const bw = document.getElementById("bdp-bw-input").value;
        const rtt = document.getElementById("bdp-rtt-input").value;
        const res = computeBdpLocal(bw, rtt);
        latestBdpRecommended = res.recommended;
        document.getElementById("bdp-summary-text").textContent =
          `In-flight BDP: ${res.bdpDisp} — recommends ${res.autoMb} MB auto-buffers (scale factor ${res.winScale}, maxsockbuf ${res.recommended["kern.ipc.maxsockbuf"] / 1048576} MB)`;
      }

      // --- Router SQM / Bufferbloat Calculator ---
      function renderSqmAdvisor() {
        const dl = Math.max(1, Math.min(100000, Number(document.getElementById("sqm-dl-input").value) || 500));
        const ul = Math.max(0.5, Math.min(100000, Number(document.getElementById("sqm-ul-input").value) || 40));
        const linkType = document.getElementById("sqm-link-select").value || "ethernet";

        const framingMap = {
          ethernet: { overhead: 44, keyword: "ethernet" },
          docsis: { overhead: 18, keyword: "docsis" },
          pppoe: { overhead: 34, keyword: "pppoe-ptm" },
          wireless: { overhead: 0, keyword: "raw" }
        };
        const framing = framingMap[linkType] || framingMap.ethernet;

        let bloatMs = null;
        if (typeof measuredIdleMs === "number" && typeof measuredLoadedMs === "number") {
          bloatMs = Math.max(0, measuredLoadedMs - measuredIdleMs);
        }
        const severe = bloatMs !== null && bloatMs >= 200;
        const factor = severe ? 0.85 : 0.90;
        const dlShaper = Math.round(dl * factor * 10) / 10;
        const ulShaper = Math.round(ul * factor * 10) / 10;
        const dlKbps = Math.round(dlShaper * 1000);
        const ulKbps = Math.round(ulShaper * 1000);

        const tag = document.getElementById("sqm-grade-tag");
        if (bloatMs === null) {
          tag.className = "tag tag-info";
          tag.textContent = `${Math.round(factor * 100)}% shaper target`;
        } else if (bloatMs < 15) {
          tag.className = "tag tag-ok";
          tag.textContent = `Grade A (+${bloatMs.toFixed(0)} ms)`;
        } else if (bloatMs < 60) {
          tag.className = "tag tag-info";
          tag.textContent = `Grade B (+${bloatMs.toFixed(0)} ms)`;
        } else {
          tag.className = "tag tag-warning";
          tag.textContent = severe ? `Grade D (+${bloatMs.toFixed(0)} ms)` : `Grade C (+${bloatMs.toFixed(0)} ms)`;
        }

        const summary =
          `Router SQM target: ${dlShaper} Mbps (${dlKbps.toLocaleString()} kbps) down · ` +
          `${ulShaper} Mbps (${ulKbps.toLocaleString()} kbps) up · ` +
          `CAKE overhead ${framing.overhead} B (${framing.keyword})`;
        document.getElementById("sqm-summary-text").textContent = summary;
        latestSqmCopyText =
          `SQM Download: ${dlShaper} Mbps (${dlKbps} kbps)\n` +
          `SQM Upload: ${ulShaper} Mbps (${ulKbps} kbps)\n` +
          `Queue Discipline: CAKE / fq_codel (overhead ${framing.overhead} bytes, ${framing.keyword})`;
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
          diagAbortController = null;
        }
      }

      function renderSynthesisBanner(syn) {
        currentSynthesis = syn;
        const card = document.getElementById("diag-synthesis-card");
        if (!syn) {
          card.hidden = true;
          return;
        }
        card.hidden = false;
        card.dataset.status = syn.status || "OK";
        document.getElementById("syn-dot").className = `dot dot-${statusClass(syn.status)}`;
        document.getElementById("syn-headline").textContent = syn.headline || "";
        document.getElementById("syn-detail").textContent = syn.detail || "";
        const c = syn.counts || {};
        document.getElementById("syn-counts").textContent =
          `${c.ok || 0} healthy · ${c.warning || 0} warning · ${c.error || 0} fault`;

        const actBox = document.getElementById("syn-actions");
        actBox.replaceChildren();
        if (syn.actions && syn.actions.length) {
          actBox.hidden = false;
          for (const act of syn.actions) {
            const btn = el("button", { type: "button", className: "btn btn-primary btn-sm", textContent: act.label });
            btn.addEventListener("click", () => executeInlineAction(act, btn));
            actBox.append(btn);
          }
        } else {
          actBox.hidden = true;
        }

        // Pre-populate BDP & Router SQM Advisors with live measured bandwidth/RTT when available
        if (typeof syn.measured_downlink_mbps === "number" && syn.measured_downlink_mbps > 1) {
          document.getElementById("bdp-bw-input").value = String(Math.round(syn.measured_downlink_mbps));
          document.getElementById("sqm-dl-input").value = String(Math.round(syn.measured_downlink_mbps));
        }
        if (typeof syn.measured_uplink_mbps === "number" && syn.measured_uplink_mbps > 0.5) {
          document.getElementById("sqm-ul-input").value = String(Math.round(syn.measured_uplink_mbps * 10) / 10);
        }
        if (typeof syn.measured_rtt_ms === "number" && syn.measured_rtt_ms > 0.5) {
          document.getElementById("bdp-rtt-input").value = String(Math.round(syn.measured_rtt_ms * 10) / 10);
          measuredIdleMs = syn.measured_rtt_ms;
        }
        if (typeof syn.measured_loaded_ms === "number") {
          measuredLoadedMs = syn.measured_loaded_ms;
        }
        renderBdpAdvisor();
        renderSqmAdvisor();
      }

      function createHopTable(hops) {
        const maxRtt = Math.max(10, ...hops.map((h) => h.avg_ms || 0));
        const svgNS = "http://www.w3.org/2000/svg";
        const tbody = el("tbody");

        for (const h of hops) {
          const lossTone = h.ip === "*" ? "info" : (h.loss_pct >= 34 ? "error" : (h.loss_pct > 0 ? "warning" : "ok"));
          const rttStr = typeof h.avg_ms === "number" ? `${h.avg_ms.toFixed(1)} ms` : "—";
          const deltaStr = typeof h.delta_ms === "number"
            ? `${h.delta_ms >= 0 ? "+" : ""}${h.delta_ms.toFixed(1)} ms`
            : "—";

          const svg = document.createElementNS(svgNS, "svg");
          svg.setAttribute("class", "hop-bar-svg");
          svg.setAttribute("viewBox", "0 0 104 12");
          svg.setAttribute("aria-hidden", "true");
          if (typeof h.avg_ms === "number") {
            const w = Math.max(3, Math.round((Math.min(h.avg_ms, maxRtt) / maxRtt) * 100));
            const rect = document.createElementNS(svgNS, "rect");
            rect.setAttribute("x", "0");
            rect.setAttribute("y", "2");
            rect.setAttribute("width", String(w));
            rect.setAttribute("height", "8");
            rect.setAttribute("rx", "2");
            rect.setAttribute("fill", h.delta_ms >= 35 ? "var(--warn)" : "var(--accent)");
            svg.append(rect);
          }

          tbody.append(
            el("tr", {}, [
              el("td", { className: "num-col mono", textContent: String(h.hop) }),
              el("td", { className: "mono", textContent: h.ip === "*" ? "* (ICMP filtered)" : h.ip }),
              el("td", { textContent: h.zone || "" }),
              el("td", { className: "num-col mono" }, [
                el("span", {
                  className: h.loss_pct > 0 && h.ip !== "*" ? `tag tag-${lossTone}` : "state-muted",
                  textContent: `${h.loss_pct.toFixed(0)}%`
                })
              ]),
              el("td", { className: "num-col mono", textContent: rttStr }),
              el("td", { className: "num-col mono", textContent: deltaStr }),
              el("td", {}, [svg])
            ])
          );
        }

        const capId = `hop-cap-${Math.random().toString(36).slice(2, 8)}`;
        return el("div", {
          className: "table-wrap",
          tabindex: "0",
          role: "region",
          "aria-labelledby": capId
        }, [
          el("table", { className: "data-table" }, [
            el("caption", { id: capId, className: "visually-hidden", textContent: "Hop-by-hop traceroute latency and packet loss" }),
            el("thead", {}, [
              el("tr", {}, [
                el("th", { scope: "col", className: "num-col", textContent: "Hop" }),
                el("th", { scope: "col", textContent: "Responder IP" }),
                el("th", { scope: "col", textContent: "Segment" }),
                el("th", { scope: "col", className: "num-col", textContent: "Loss" }),
                el("th", { scope: "col", className: "num-col", textContent: "Avg RTT" }),
                el("th", { scope: "col", className: "num-col", textContent: "Step Δ" }),
                el("th", { scope: "col", textContent: "Profile" })
              ])
            ]),
            tbody
          ])
        ]);
      }

      function createProcessTable(processes) {
        const tbody = el("tbody");
        for (const p of processes) {
          const upTone = p.up_mbps >= 5.0 ? "warning" : null;
          const dlTone = p.down_mbps >= 25.0 ? "warning" : null;
          const retxTone = p.retx_pct >= 5.0 ? "warning" : null;
          const sessionStr = (p.total_in_str || p.total_out_str)
            ? `${p.total_in_str || "0 B"} / ${p.total_out_str || "0 B"}`
            : "—";

          tbody.append(
            el("tr", {}, [
              el("td", { textContent: p.name || "process" }),
              el("td", { className: "num-col mono", textContent: p.pid !== null && p.pid !== undefined ? String(p.pid) : "—" }),
              el("td", { className: "num-col mono" }, [
                dlTone
                  ? el("span", { className: `tag tag-${dlTone}`, textContent: p.down_rate_str || "0 B/s" })
                  : document.createTextNode(p.down_rate_str || "0 B/s")
              ]),
              el("td", { className: "num-col mono" }, [
                upTone
                  ? el("span", { className: `tag tag-${upTone}`, textContent: p.up_rate_str || "0 B/s" })
                  : document.createTextNode(p.up_rate_str || "0 B/s")
              ]),
              el("td", { className: "num-col mono", textContent: sessionStr }),
              el("td", { className: "num-col mono" }, [
                retxTone
                  ? el("span", { className: `tag tag-${retxTone}`, textContent: `${p.retx_pct.toFixed(1)}%` })
                  : document.createTextNode(typeof p.retx_pct === "number" ? `${p.retx_pct.toFixed(1)}%` : "—")
              ])
            ])
          );
        }

        const capId = `proc-cap-${Math.random().toString(36).slice(2, 8)}`;
        return el("div", {
          className: "table-wrap",
          tabindex: "0",
          role: "region",
          "aria-labelledby": capId
        }, [
          el("table", { className: "data-table" }, [
            el("caption", { id: capId, className: "visually-hidden", textContent: "Local processes ranked by live network throughput and TCP retransmissions" }),
            el("thead", {}, [
              el("tr", {}, [
                el("th", { scope: "col", textContent: "Process" }),
                el("th", { scope: "col", className: "num-col", textContent: "PID" }),
                el("th", { scope: "col", className: "num-col", textContent: "Live Down" }),
                el("th", { scope: "col", className: "num-col", textContent: "Live Up" }),
                el("th", { scope: "col", className: "num-col", textContent: "Session Total" }),
                el("th", { scope: "col", className: "num-col", textContent: "TCP Retx" })
              ])
            ]),
            tbody
          ])
        ]);
      }

      function createReportCard(rep) {
        const stClass = statusClass(rep.status);

        const headLeft = el("div", {}, [
          el("div", { className: "diag-title-row" }, [
            el("span", { className: `dot dot-${stClass}`, "aria-hidden": "true" }),
            el("h3", { className: "card-title", textContent: rep.title }),
            el("span", { className: `tag tag-${stClass}`, textContent: statusLabel(rep.status) })
          ]),
          el("p", { className: "diag-summary", textContent: rep.summary })
        ]);

        const cmdCode = rep.cmd ? el("code", { className: "kbd", textContent: rep.cmd }) : null;
        const header = el("div", { className: "diag-head" }, [headLeft, cmdCode]);

        const cardChildren = [header];

        if (rep.findings && rep.findings.length) {
          const dl = el("dl", { className: "findings-grid" });
          for (const item of rep.findings) {
            const valStr = String(item.value ?? "");
            dl.append(
              el("div", {
                className: "finding-item",
                dataset: valStr.length > 44 ? { wide: "true" } : {}
              }, [
                el("dt", { className: "finding-key", textContent: item.key }),
                el("dd", { className: "finding-val", textContent: valStr })
              ])
            );
          }
          cardChildren.push(dl);
        }

        if (Array.isArray(rep.meta?.hops) && rep.meta.hops.length) {
          cardChildren.push(createHopTable(rep.meta.hops));
        }

        if (Array.isArray(rep.meta?.processes) && rep.meta.processes.length) {
          cardChildren.push(createProcessTable(rep.meta.processes));
        }

        if (rep.issues && rep.issues.length) {
          const ul = el("ul", { className: "issue-list", role: "list" });
          for (const iss of rep.issues) {
            const sevTone = statusClass(iss.severity);
            ul.append(
              el("li", { className: "issue-item", dataset: { sev: iss.severity } }, [
                el("span", { className: `tag tag-${sevTone}`, textContent: statusLabel(iss.severity) }),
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

        const hasActionableIssue = (rep.issues || []).some((i) => i.severity === "ERROR" || i.severity === "WARNING");
        const slotIdx = rep.check_id ? CHECK_ORDER.indexOf(rep.check_id) : 99;
        const article = el("article", {
          className: "diag-card",
          dataset: {
            hasIssue: hasActionableIssue ? "true" : "false",
            slotIndex: String(slotIdx >= 0 ? slotIdx : 99)
          }
        }, cardChildren);
        if (filterIssuesOnly && !hasActionableIssue) {
          article.hidden = true;
        }
        return article;
      }

      function synthesizeReportsLocal(reports) {
        if (!reports || !reports.length) return null;
        const byTitle = {};
        for (const r of reports) {
          if (r && r.title) byTitle[r.title] = r;
        }
        const pingRep = byTitle["Gateway + Internet Ping"];
        const wifiRep = byTitle["Wi-Fi Link Info"];
        let wiredActive = false;
        if (pingRep && pingRep.status === "OK" && wifiRep) {
          const ws = (wifiRep.summary || "").toLowerCase();
          if (ws.includes("not connected") || ws.includes("off") || ws.includes("disconnected")) {
            wiredActive = true;
          }
        }

        const counts = { ok: 0, warning: 0, error: 0, info: 0 };
        for (const r of reports) {
          let st = (r.status || "INFO").toLowerCase();
          if (wiredActive && r.title === "Wi-Fi Link Info" && st === "warning") st = "info";
          counts[st in counts ? st : "info"] += 1;
        }

        const priorityTitles = [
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
          "TCP Stack + Interface Stats"
        ];
        const ordered = [];
        const seen = new Set();
        for (const t of priorityTitles) {
          if (byTitle[t]) {
            ordered.push(byTitle[t]);
            seen.add(t);
          }
        }
        for (const r of reports) {
          if (!seen.has(r.title)) ordered.push(r);
        }

        let primaryIssue = null;
        let primaryTitle = null;
        let primarySeverity = null;
        for (const sev of ["ERROR", "WARNING"]) {
          for (const r of ordered) {
            if (wiredActive && r.title === "Wi-Fi Link Info") continue;
            for (const iss of r.issues || []) {
              if (iss.severity === sev) {
                primaryIssue = iss.description;
                primaryTitle = r.title;
                primarySeverity = sev;
                break;
              }
            }
            if (primaryIssue) break;
          }
          if (primaryIssue) break;
        }

        const actions = [];
        const seenLabels = new Set();
        for (const r of ordered) {
          if (wiredActive && r.title === "Wi-Fi Link Info") continue;
          for (const act of r.actions || []) {
            if (act.label && !seenLabels.has(act.label)) {
              seenLabels.add(act.label);
              actions.push(act);
            }
          }
        }

        const nqMeta = byTitle["Network Quality Test"]?.meta || {};
        const pingMeta = byTitle["Gateway + Internet Ping"]?.meta || {};
        const measuredBw = nqMeta.downlink_mbps;
        const measuredUl = nqMeta.uplink_mbps;
        const measuredRtt = nqMeta.idle_ms || pingMeta.inet_stats?.avg;
        const measuredLoaded = nqMeta.resp_ms;

        let status = "OK";
        let headline = "";
        let detail = "";
        if (primaryIssue) {
          const shortIssue = primaryIssue.split(". ", 1)[0].replace(/\.$/, "");
          status = primarySeverity;
          headline = `Primary bottleneck in ${primaryTitle}: ${shortIssue}`;
          detail = primaryIssue;
        } else {
          const bits = [];
          if (typeof measuredBw === "number") bits.push(`${Math.round(measuredBw)} Mbps downlink`);
          if (nqMeta.resp_rating) bits.push(`${String(nqMeta.resp_rating).toLowerCase()} responsiveness`);
          if (typeof measuredRtt === "number") bits.push(`${measuredRtt.toFixed(1)} ms base RTT`);
          const suffix = bits.length ? ` (${bits.join(", ")})` : "";
          headline = `No misconfigurations or physical bottlenecks detected across ${reports.length} check${reports.length === 1 ? "" : "s"}${suffix}`;
          detail = "Link negotiation, routing order, captive portal check, MTU, DNS lookup, and ICMP reachability are healthy.";
        }

        return {
          status,
          headline,
          detail,
          counts,
          actions: actions.slice(0, 4),
          measured_downlink_mbps: measuredBw,
          measured_uplink_mbps: measuredUl,
          measured_rtt_ms: measuredRtt,
          measured_loaded_ms: measuredLoaded
        };
      }

      function applyIssueFilter() {
        const container = document.getElementById("diag-results");
        const cards = [...container.querySelectorAll("article.diag-card")];
        let visibleCount = 0;
        for (const card of cards) {
          const hide = filterIssuesOnly && card.dataset.hasIssue !== "true";
          card.hidden = hide;
          if (!hide) visibleCount += 1;
        }
        const existingFilterEmpty = document.getElementById("diag-filter-empty");
        const hasPending = Boolean(container.querySelector(".diag-card-pending"));
        if (filterIssuesOnly && cards.length > 0 && visibleCount === 0 && !hasPending) {
          if (!existingFilterEmpty) {
            container.append(
              el("div", {
                id: "diag-filter-empty",
                className: "empty-state",
                textContent: "No warnings or faults detected in the completed checks — turn off Issues only to view all healthy reports"
              })
            );
          }
        } else if (existingFilterEmpty) {
          existingFilterEmpty.remove();
        }
      }

      function upsertReportCard(rep) {
        const slotIdx = rep.check_id ? CHECK_ORDER.indexOf(rep.check_id) : 99;
        const normSlot = slotIdx >= 0 ? slotIdx : 99;

        const idx = collectedReports.findIndex((r) => r.title === rep.title);
        const nextReports = idx >= 0 ? collectedReports.with(idx, rep) : [...collectedReports, rep];
        collectedReports = nextReports.toSorted((a, b) => {
          const ai = a.check_id ? CHECK_ORDER.indexOf(a.check_id) : 99;
          const bi = b.check_id ? CHECK_ORDER.indexOf(b.check_id) : 99;
          return (ai >= 0 ? ai : 99) - (bi >= 0 ? bi : 99);
        });
        document.getElementById("export-report-btn").disabled = collectedReports.length === 0;

        const container = document.getElementById("diag-results");
        for (const initialEmpty of container.querySelectorAll(".empty-state:not(#diag-filter-empty)")) {
          initialEmpty.remove();
        }

        const slotId = rep.check_id ? `diag-slot-${rep.check_id}` : null;
        const existingSlot = slotId ? document.getElementById(slotId) : null;
        const newCard = createReportCard(rep);
        if (slotId) newCard.id = slotId;

        if (existingSlot) {
          existingSlot.replaceWith(newCard);
        } else {
          const nextSibling = [...container.querySelectorAll(".diag-card")].find(
            (elNode) => Number(elNode.dataset.slotIndex ?? 99) > normSlot
          );
          if (nextSibling) container.insertBefore(newCard, nextSibling);
          else container.append(newCard);
        }

        renderSynthesisBanner(synthesizeReportsLocal(collectedReports));
        applyIssueFilter();
      }

      function syncExpandAllButtonState() {
        const disclosures = [...document.querySelectorAll("#diag-results details.raw-disclosure")];
        const expandBtn = document.getElementById("expand-all-raw-btn");
        if (!disclosures.length) {
          allRawExpanded = false;
          expandBtn.setAttribute("aria-expanded", "false");
          expandBtn.textContent = "Expand raw";
          return;
        }
        const everyOpen = disclosures.every((d) => d.open);
        allRawExpanded = everyOpen;
        expandBtn.setAttribute("aria-expanded", String(everyOpen));
        expandBtn.textContent = everyOpen ? "Collapse raw" : "Expand raw";
      }

      async function cancelActiveDiagnostics() {
        if (diagAbortController) {
          diagAbortController.abort();
        }
        await api("/api/diag/cancel", "POST", {}).catch(() => {});
      }

      async function runSingleCheck(checkName) {
        if (diagBusy) return;
        switchView("diagnostics");
        diagAbortController = new AbortController();
        const isSlow = checkName === "networkquality";
        setDiagBusy(
          true,
          isSlow ? "Running networkQuality saturation test (~20–30s)" : `Running ${CHECK_LABELS[checkName] || checkName}`,
          0,
          1
        );
        try {
          const res = await api(`/api/diag/${encodeURIComponent(checkName)}`, "POST", {}, diagAbortController.signal);
          if (res.ok && res.report) {
            upsertReportCard(res.report);
            announce(`Completed ${res.report.title}: ${res.report.status}`);
          } else if (res.error !== "Cancelled") {
            showNotice(res.error || "Diagnostic check failed.", "error");
          }
        } catch (err) {
          if (err.name !== "AbortError") {
            showNotice(`Check interrupted: ${err.message}`, "error");
          }
        } finally {
          setDiagBusy(false);
        }
      }

      async function runAllChecks() {
        if (diagBusy) return;
        switchView("diagnostics");
        collectedReports = [];
        renderSynthesisBanner(null);
        document.getElementById("export-report-btn").disabled = true;

        const container = document.getElementById("diag-results");
        container.replaceChildren();
        const totalChecks = RUN_ALL_SEQUENCE.length;
        for (const cid of RUN_ALL_SEQUENCE) {
          const idx = CHECK_ORDER.indexOf(cid);
          const label = CHECK_LABELS[cid] || cid;
          container.append(
            el("div", {
              id: `diag-slot-${cid}`,
              className: "diag-card diag-card-pending",
              dataset: { slotIndex: String(idx >= 0 ? idx : 99) },
              textContent: `Pending: ${label}`
            })
          );
        }

        diagAbortController = new AbortController();
        setDiagBusy(true, `Running parallel link, portal, DNS, and MTU checks (0/${totalChecks})`, 0, totalChecks);

        try {
          const res = await fetch("/api/diag-all", {
            method: "POST",
            headers: { "X-Session-Token": TOKEN },
            signal: diagAbortController.signal
          });
          if (!res.ok || !res.body) {
            showNotice(`Failed to start diagnostics (${res.status})`, "error");
            return;
          }
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";
          let completed = 0;

          const processStreamLine = (line) => {
            if (!line.trim()) return false;
            const msg = JSON.parse(line);
            if (msg.type === "status") {
              setDiagBusy(true, msg.message, completed, msg.total || totalChecks);
            } else if (msg.type === "report") {
              completed += 1;
              upsertReportCard(msg.report);
              setDiagBusy(true, `Completed ${completed}/${totalChecks}: ${msg.report.title}`, completed, totalChecks);
            } else if (msg.type === "synthesis") {
              renderSynthesisBanner(msg.synthesis);
            } else if (msg.type === "hop") {
              updateHopUI(msg.hop);
            } else if (msg.type === "cancelled") {
              return true;
            }
            return false;
          };

          while (true) {
            const { value, done } = await reader.read();
            if (done) {
              buffer += decoder.decode();
              if (buffer.trim()) processStreamLine(buffer);
              break;
            }
            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split("\n");
            buffer = lines.pop() || "";

            let shouldStop = false;
            for (const line of lines) {
              if (processStreamLine(line)) {
                shouldStop = true;
                break;
              }
            }
            if (shouldStop) break;
          }
          // Remove any remaining pending placeholders if stopped early
          for (const pending of container.querySelectorAll(".diag-card-pending")) {
            pending.remove();
          }
          applyIssueFilter();
          announce("Completed network diagnostic checks.");
        } catch (err) {
          for (const pending of container.querySelectorAll(".diag-card-pending")) {
            pending.remove();
          }
          applyIssueFilter();
          if (err.name === "AbortError") {
            announce("Diagnostic checks stopped.");
          } else {
            showNotice(`Diagnostic stream interrupted: ${err.message}`, "error");
          }
        } finally {
          setDiagBusy(false);
        }
      }

      function exportMarkdownReport() {
        if (!collectedReports.length) return;
        const now = new Date().toISOString().replace("T", " ").slice(0, 19);
        const lines = [
          "# TCP Optimizer Diagnostic Report",
          `Generated: ${now} · macOS ${state.platform_version || ""}`,
          ""
        ];
        if (currentSynthesis) {
          lines.push("## Path Diagnosis");
          lines.push(`- **Status**: ${currentSynthesis.status}`);
          lines.push(`- **Summary**: ${currentSynthesis.headline}`);
          lines.push(`- **Detail**: ${currentSynthesis.detail}`);
          lines.push("");
        }
        lines.push("## Kernel TCP/UDP Parameters");
        for (const [k, v] of Object.entries(state.sysctls || {})) {
          lines.push(`- \`${k}\`: ${v ?? "unavailable"}`);
        }
        lines.push("");
        for (const rep of collectedReports) {
          lines.push(`## ${rep.title} [${rep.status}]`);
          lines.push(rep.summary);
          lines.push("");
          if (rep.findings?.length) {
            for (const f of rep.findings) lines.push(`- **${f.key}**: ${f.value}`);
            lines.push("");
          }
          if (rep.issues?.length) {
            lines.push("### Detected Issues");
            for (const iss of rep.issues) lines.push(`- [${iss.severity}] ${iss.description}`);
            lines.push("");
          }
        }
        const md = lines.join("\n");
        const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = el("a", {
          href: url,
          download: `tcp-optimizer-report-${now.slice(0, 10)}.md`
        });
        document.body.append(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showNotice("Exported Markdown diagnostic report.", "ok");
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
          : "No enabled network services detected";

        updateSelectedServiceSummary();
      }

      function updateSelectedServiceSummary() {
        const select = document.getElementById("service-select");
        const summary = document.getElementById("selected-service-summary");
        summary.replaceChildren();
        const svc = (state.services || []).find((s) => s.name === select.value);
        if (!svc) {
          summary.append(el("div", { className: "field-hint", textContent: "No service selected" }));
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
              el("dt", { className: "finding-key", textContent: k }),
              el("dd", { className: "finding-val", textContent: v })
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

          grid.append(
            el("div", {
              className: "preset-card",
              dataset: { selected: isSelected ? "true" : "false" }
            }, [
              el("div", {}, [
                el("h3", { className: "card-title", textContent: name }),
                el("p", { className: "card-desc", textContent: PRESET_DESCRIPTIONS[name] || "" })
              ]),
              el("div", { className: "btn-row" }, [previewBtn, applyBtn])
            ])
          );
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
              el("td", { colspan: "3", className: "field-hint", textContent: `All parameters in '${name}' already match live kernel values` })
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
          const errorId = `${inputId}-error`;
          const curVal = current[key] ?? "";

          const input = el("input", {
            type: "number",
            id: inputId,
            name: key,
            className: "text-input num-input",
            min: meta.min,
            max: meta.max,
            step: "1",
            value: curVal,
            "aria-invalid": "false",
            "aria-describedby": hintId,
            dataset: { key, orig: curVal === null ? "" : String(curVal), error: errorId }
          });
          input.addEventListener("input", updateSysctlDirtyState);

          const errorDiv = el("div", {
            id: errorId,
            className: "error-msg",
            textContent: `Enter an integer from ${meta.min.toLocaleString()} to ${meta.max.toLocaleString()}.`
          });

          list.append(
            el("div", { className: "sysctl-row" }, [
              el("div", { className: "field-group" }, [
                el("label", { className: "field-label", for: inputId, textContent: meta.label }),
                el("code", { className: "sysctl-key", textContent: key }),
                el("span", {
                  id: hintId,
                  className: "field-hint",
                  textContent: `${meta.help} Range: ${meta.min.toLocaleString()}–${meta.max.toLocaleString()}`
                })
              ]),
              el("div", { className: "sysctl-input-col" }, [input, errorDiv])
            ])
          );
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
        const tag = document.getElementById("persistence-tag");
        const select = document.getElementById("persist-preset-select");
        const p = state.persistence || {};

        select.replaceChildren();
        select.append(el("option", { value: "Current live values", textContent: "Current live kernel values" }));
        for (const name of Object.keys(state.presets || {})) {
          if (name.includes("reset")) continue;
          select.append(el("option", { value: name, textContent: name }));
        }

        if (p.profile && [...select.options].some((o) => o.value === p.profile)) {
          select.value = p.profile;
        } else if (state.presets && "Balanced Gigabit" in state.presets) {
          select.value = "Balanced Gigabit";
        }

        if (p.installed) {
          tag.className = "tag tag-ok";
          tag.textContent = p.profile ? `Installed: ${p.profile}` : (p.legacy ? "Legacy daemon installed" : "Installed at boot");
        } else {
          tag.className = "tag tag-info";
          tag.textContent = "Not installed";
        }
      }

      // --- Scoped Privileged Helper & Auto-Switch Settings ---
      function renderHelperAndSettings() {
        const h = state.helper || {};
        const tag = document.getElementById("helper-status-tag");
        const installBtn = document.getElementById("install-helper-btn");
        const uninstallBtn = document.getElementById("uninstall-helper-btn");
        const autoSwitchBox = document.getElementById("auto-switch-checkbox");

        if (h.active) {
          tag.className = "tag tag-ok";
          tag.textContent = h.version ? `Active v${h.version} · zero prompts` : "Active · zero prompts";
          installBtn.textContent = "Reinstall helper";
          uninstallBtn.disabled = false;
        } else if (h.installed) {
          tag.className = "tag tag-warning";
          tag.textContent = "Installed (starting)";
          installBtn.textContent = "Reinstall helper";
          uninstallBtn.disabled = false;
        } else {
          tag.className = "tag tag-info";
          tag.textContent = "Not installed";
          installBtn.textContent = "Install helper";
          uninstallBtn.disabled = true;
        }

        autoSwitchBox.checked = Boolean(state.settings?.auto_switch_profiles ?? true);
      }

      // --- Per-Network Profiles ---
      function renderNetworkProfiles() {
        const net = state.network || {};
        const profiles = state.network_profiles || [];
        const netTag = document.getElementById("current-network-tag");
        if (net.matched_profile) {
          netTag.className = "tag tag-ok";
          netTag.textContent = `${net.label || "Active"} · ${net.matched_profile}`;
        } else {
          netTag.className = "tag tag-info";
          netTag.textContent = net.label || "Offline";
        }

        const presetSel = document.getElementById("profile-preset-select");
        const prevPreset = presetSel.value;
        presetSel.replaceChildren();
        presetSel.append(el("option", { value: "Balanced Gigabit", textContent: "Balanced Gigabit" }));
        for (const name of Object.keys(state.presets || {})) {
          if (name === "Balanced Gigabit") continue;
          presetSel.append(el("option", { value: name, textContent: name }));
        }
        presetSel.append(el("option", { value: "current", textContent: "Capture live sysctl values" }));
        presetSel.append(el("option", { value: "keep", textContent: "Leave sysctls unchanged" }));
        if ([...presetSel.options].some((o) => o.value === prevPreset)) {
          presetSel.value = prevPreset;
        }

        const listHost = document.getElementById("saved-profiles-list");
        listHost.replaceChildren();
        if (!profiles.length) {
          listHost.append(
            el("div", {
              className: "field-hint",
              textContent: "No saved network profiles yet — save a profile above for quick switching between home, travel Wi-Fi, and VPN"
            })
          );
          return;
        }

        const listEl = el("div", { className: "profile-list" });
        for (const prof of profiles) {
          const isMatched = Boolean(net.fingerprint && prof.fingerprint && net.fingerprint === prof.fingerprint);
          const summaryBits = [];
          if (prof.preset) summaryBits.push(prof.preset);
          else if (prof.sysctls) summaryBits.push("Custom sysctls");
          if (Array.isArray(prof.dns_servers) && prof.dns_servers.length) {
            summaryBits.push(prof.dns_servers[0] === "Empty" ? "DHCP DNS" : `DNS ${prof.dns_servers[0]}`);
          }
          if (prof.mtu) summaryBits.push(`MTU ${prof.mtu}`);

          const applyBtn = el("button", { type: "button", className: "btn btn-primary btn-sm", textContent: "Apply" });
          applyBtn.addEventListener("click", async () => {
            applyBtn.disabled = true;
            try {
              const res = await api("/api/profiles/apply", "POST", { id: prof.id });
              if (res.ok) {
                if (res.state) Object.assign(state, res.state);
                renderAllFromState();
                showNotice(res.message || `Applied '${prof.name}'.`, "ok");
              } else {
                showNotice(res.error || "Failed to apply network profile.", "error");
              }
            } finally {
              applyBtn.disabled = false;
            }
          });

          const delBtn = el("button", { type: "button", className: "btn btn-quiet btn-sm", textContent: "Delete" });
          delBtn.addEventListener("click", async () => {
            delBtn.disabled = true;
            try {
              const res = await api("/api/profiles/delete", "POST", { id: prof.id });
              if (res.ok) {
                if (res.state) Object.assign(state, res.state);
                renderNetworkProfiles();
                announce(`Deleted network profile ${prof.name}.`);
              }
            } finally {
              delBtn.disabled = false;
            }
          });

          listEl.append(
            el("div", { className: "profile-row" }, [
              el("div", {}, [
                el("div", { className: "diag-title-row" }, [
                  el("strong", { textContent: prof.name }),
                  isMatched ? el("span", { className: "tag tag-ok", textContent: "Matched route" }) : null,
                  prof.auto_apply ? el("span", { className: "tag tag-info", textContent: "Auto-switch" }) : null
                ]),
                el("div", {
                  className: "field-hint",
                  textContent: `${prof.network_label || "Any network"} · ${summaryBits.join(" · ") || "No overrides"}`
                })
              ]),
              el("div", { className: "btn-row" }, [applyBtn, delBtn])
            ])
          );
        }
        listHost.append(listEl);
      }

      // --- Benchmark & Benchmark History ---
      function renderBenchmarkState() {
        const base = state.baseline_findings || [];
        const baseBox = document.getElementById("baseline-summary-box");
        const baseGrid = document.getElementById("baseline-findings-grid");
        const baseTs = document.getElementById("baseline-ts-tag");
        const cmpBtn = document.getElementById("run-compare-btn");
        const clrBtn = document.getElementById("clear-baseline-btn");

        if (base.length) {
          baseBox.hidden = false;
          cmpBtn.disabled = false;
          clrBtn.hidden = false;
          const netPart = state.baseline_network ? ` · ${state.baseline_network}` : "";
          baseTs.textContent = state.baseline_timestamp ? `Captured ${state.baseline_timestamp}${netPart}` : "";
          baseGrid.replaceChildren();
          for (const item of base) {
            baseGrid.append(
              el("div", { className: "finding-item" }, [
                el("dt", { className: "finding-key", textContent: item.key }),
                el("dd", { className: "finding-val", textContent: item.value })
              ])
            );
          }
        } else {
          baseBox.hidden = true;
          cmpBtn.disabled = true;
          clrBtn.hidden = true;
        }
        renderBenchmarkHistory();
      }

      function renderBenchmarkHistory() {
        const entries = state.benchmark_history || [];
        const emptyEl = document.getElementById("bench-history-empty");
        const wrapEl = document.getElementById("bench-history-wrap");
        const clrHistBtn = document.getElementById("clear-history-btn");
        const tbody = document.getElementById("bench-history-tbody");

        tbody.replaceChildren();
        if (!entries.length) {
          emptyEl.hidden = false;
          wrapEl.hidden = true;
          clrHistBtn.hidden = true;
          return;
        }

        emptyEl.hidden = true;
        wrapEl.hidden = false;
        clrHistBtn.hidden = false;

        for (const entry of entries) {
          const m = entry.metrics || {};
          const dlStr = typeof m.downlink_mbps === "number" ? `${m.downlink_mbps.toFixed(1)} Mbps` : "—";
          const ulStr = typeof m.uplink_mbps === "number" ? `${m.uplink_mbps.toFixed(1)} Mbps` : "—";
          const respStr = typeof m.resp_rpm === "number" ? `${Math.round(m.resp_rpm)} RPM` : "—";
          const dnsStr = typeof m.dns_ms === "number" ? `${m.dns_ms.toFixed(0)} ms` : "—";
          const isActiveBase = Boolean(state.baseline_timestamp && entry.timestamp === state.baseline_timestamp);

          let actionNode;
          if (isActiveBase) {
            actionNode = el("span", { className: "tag tag-ok", textContent: "Active baseline" });
          } else {
            const useBtn = el("button", { type: "button", className: "btn btn-sm", textContent: "Use as baseline" });
            useBtn.addEventListener("click", async () => {
              useBtn.disabled = true;
              try {
                const res = await api("/api/benchmark/select-baseline", "POST", { id: entry.id });
                if (res.ok) {
                  if (res.state) Object.assign(state, res.state);
                  renderBenchmarkState();
                  showNotice(res.message || "Updated active baseline.", "ok");
                }
              } finally {
                useBtn.disabled = false;
              }
            });
            actionNode = useBtn;
          }

          tbody.append(
            el("tr", {}, [
              el("td", { className: "mono", textContent: entry.timestamp || "" }),
              el("td", { textContent: entry.label || "Run" }),
              el("td", { textContent: entry.network || "Local Mac" }),
              el("td", { className: "num-col mono", textContent: dlStr }),
              el("td", { className: "num-col mono", textContent: ulStr }),
              el("td", { className: "num-col mono", textContent: respStr }),
              el("td", { className: "num-col mono", textContent: dnsStr }),
              el("td", {}, [actionNode])
            ])
          );
        }
      }

      function renderComparisonReport(rep) {
        const card = document.getElementById("comparison-card");
        const summary = document.getElementById("comparison-summary-text");
        const tag = document.getElementById("comparison-verdict-tag");
        const bars = document.getElementById("comparison-bars");
        const tbody = document.getElementById("comparison-tbody");

        card.hidden = false;
        summary.textContent = rep.summary;
        const tone = statusClass(rep.status);
        tag.className = `tag tag-${tone}`;
        tag.textContent = statusLabel(rep.status);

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
          svg.setAttribute("viewBox", "0 0 340 28");
          svg.setAttribute("preserveAspectRatio", "none");
          svg.setAttribute("aria-hidden", "true");

          const r1 = document.createElementNS(svgNS, "rect");
          r1.setAttribute("x", "0");
          r1.setAttribute("y", "2");
          r1.setAttribute("width", String(beforeW));
          r1.setAttribute("height", "10");
          r1.setAttribute("rx", "2");
          r1.setAttribute("fill", "var(--ink-muted)");
          r1.setAttribute("fill-opacity", "0.45");

          const r2 = document.createElementNS(svgNS, "rect");
          r2.setAttribute("x", "0");
          r2.setAttribute("y", "16");
          r2.setAttribute("width", String(afterW));
          r2.setAttribute("height", "10");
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
              el("td", {}, [el("span", { className: `tag tag-${resTone}`, textContent: resText })])
            ])
          );
        }
      }

      function renderAllFromState() {
        const ver = state.app_version ? `v${state.app_version}` : "";
        const osPart = state.platform_version ? `macOS ${state.platform_version}` : "macOS";
        document.getElementById("os-badge").textContent = ver ? `${ver} · ${osPart}` : osPart;
        renderSnapshotBanner();
        renderIncidentLog();
        renderOverviewSysctls();
        renderServices();
        renderHelperAndSettings();
        renderNetworkProfiles();
        renderPresets();
        renderSysctlEditor();
        renderPersistence();
        renderBenchmarkState();
        renderBdpAdvisor();
        renderSqmAdvisor();
      }

      // --- Wire Event Listeners ---
      function bindEvents() {
        for (const btn of document.querySelectorAll(".nav-btn[data-view]")) {
          btn.addEventListener("click", () => switchView(btn.dataset.view));
        }

        document.getElementById("jump-tuning-btn").addEventListener("click", () => switchView("tuning"));
        document.getElementById("overview-trace-btn").addEventListener("click", () => runSingleCheck("traceroute"));
        document.getElementById("export-incidents-btn").addEventListener("click", exportIncidentLog);
        document.getElementById("clear-incidents-btn").addEventListener("click", async () => {
          const res = await api("/api/incidents/clear", "POST", {});
          if (res.ok) {
            if (res.state) Object.assign(state, res.state);
            renderIncidentLog();
            announce("Cleared 24-hour incident log.");
          }
        });

        document.getElementById("install-helper-btn").addEventListener("click", async (e) => {
          const btn = e.currentTarget;
          btn.disabled = true;
          try {
            const res = await api("/api/helper/install", "POST", {});
            if (res.ok) {
              if (res.state) Object.assign(state, res.state);
              renderAllFromState();
              showNotice(res.message || "Installed scoped privileged helper.", "ok");
            } else {
              showNotice(res.error || "Helper installation cancelled or failed.", "error");
            }
          } finally {
            btn.disabled = false;
          }
        });

        document.getElementById("uninstall-helper-btn").addEventListener("click", async (e) => {
          const btn = e.currentTarget;
          btn.disabled = true;
          try {
            const res = await api("/api/helper/uninstall", "POST", {});
            if (res.ok) {
              if (res.state) Object.assign(state, res.state);
              renderAllFromState();
              showNotice(res.message || "Removed scoped privileged helper.", "ok");
            } else {
              showNotice(res.error || "Failed to remove helper.", "error");
            }
          } finally {
            renderHelperAndSettings();
          }
        });

        document.getElementById("auto-switch-checkbox").addEventListener("change", async (e) => {
          const enabled = e.currentTarget.checked;
          const res = await api("/api/settings", "POST", { auto_switch_profiles: enabled });
          if (res.ok) {
            if (res.state) Object.assign(state, res.state);
            renderHelperAndSettings();
            announce(enabled ? "Automatic profile switching enabled." : "Automatic profile switching paused.");
          }
        });

        document.getElementById("notice-dismiss-btn").addEventListener("click", () => {
          document.getElementById("notice-bar").hidden = true;
        });

        document.getElementById("top-probe-btn").addEventListener("click", () => runPathProbe(false));
        document.getElementById("top-run-all-btn").addEventListener("click", runAllChecks);
        document.getElementById("cancel-diag-btn").addEventListener("click", cancelActiveDiagnostics);
        document.getElementById("cancel-bench-btn").addEventListener("click", cancelActiveDiagnostics);

        document.getElementById("refresh-sysctls-btn").addEventListener("click", async () => {
          const res = await api("/api/state?fresh=1");
          if (res.ok && res.state) {
            Object.assign(state, res.state);
            renderAllFromState();
            announce("Refreshed kernel sysctl values.");
          }
        });

        for (const btn of document.querySelectorAll("#diag-check-buttons button[data-check]")) {
          btn.addEventListener("click", () => runSingleCheck(btn.dataset.check));
        }

        document.getElementById("filter-issues-btn").addEventListener("click", (e) => {
          filterIssuesOnly = !filterIssuesOnly;
          e.currentTarget.setAttribute("aria-pressed", String(filterIssuesOnly));
          applyIssueFilter();
        });

        document.getElementById("expand-all-raw-btn").addEventListener("click", () => {
          const disclosures = [...document.querySelectorAll("#diag-results details.raw-disclosure")];
          const target = !allRawExpanded;
          allRawExpanded = target;
          for (const d of disclosures) d.open = target;
          syncExpandAllButtonState();
        });

        document.getElementById("export-report-btn").addEventListener("click", exportMarkdownReport);

        document.getElementById("clear-diag-btn").addEventListener("click", () => {
          if (diagBusy) return;
          collectedReports = [];
          renderSynthesisBanner(null);
          document.getElementById("export-report-btn").disabled = true;
          const container = document.getElementById("diag-results");
          container.replaceChildren(
            el("div", { className: "empty-state", textContent: "Diagnostic results cleared — select a check above or press Run all checks (⌘R)" })
          );
          syncExpandAllButtonState();
        });

        // Per-Network Profile form
        document.getElementById("network-profile-form").addEventListener("submit", async (e) => {
          e.preventDefault();
          const nameInput = document.getElementById("profile-name-input");
          if (!syncFieldValidity(nameInput, true)) {
            nameInput.focus();
            return;
          }
          const dnsSel = document.getElementById("profile-dns-select").value;
          const payload = {
            name: nameInput.value.trim(),
            service: document.getElementById("service-select").value,
            preset: document.getElementById("profile-preset-select").value,
            dns_mode: DNS_PRESETS[dnsSel] ? "preset" : dnsSel,
            dns_servers: DNS_PRESETS[dnsSel] || null,
            mtu: document.getElementById("profile-mtu-select").value,
            bind_current: document.getElementById("profile-bind-checkbox").checked,
            auto_apply: document.getElementById("profile-auto-apply-checkbox").checked
          };
          const saveBtn = document.getElementById("save-profile-btn");
          saveBtn.disabled = true;
          try {
            const res = await api("/api/profiles/save", "POST", payload);
            if (res.ok) {
              if (res.state) Object.assign(state, res.state);
              nameInput.value = "";
              syncFieldValidity(nameInput);
              renderNetworkProfiles();
              showNotice(res.message || "Saved network profile.", "ok");
            } else {
              showNotice(res.error || "Failed to save network profile.", "error");
            }
          } finally {
            saveBtn.disabled = false;
          }
        });

        // Quick Fixes events
        document.getElementById("service-select").addEventListener("change", updateSelectedServiceSummary);
        document.getElementById("refresh-services-btn").addEventListener("click", async () => {
          const res = await api("/api/state?fresh=1");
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

        document.getElementById("custom-mtu-form").addEventListener("submit", (e) => {
          e.preventDefault();
          const inp = document.getElementById("custom-mtu-input");
          if (!syncFieldValidity(inp, true)) {
            inp.focus();
            return;
          }
          applyMtu(Number(inp.value.trim()), document.getElementById("apply-custom-mtu-btn"));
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

        // BDP & Router SQM Advisor events
        document.getElementById("bdp-bw-input").addEventListener("input", renderBdpAdvisor);
        document.getElementById("bdp-rtt-input").addEventListener("input", renderBdpAdvisor);
        document.getElementById("sqm-dl-input").addEventListener("input", renderSqmAdvisor);
        document.getElementById("sqm-ul-input").addEventListener("input", renderSqmAdvisor);
        document.getElementById("sqm-link-select").addEventListener("change", renderSqmAdvisor);
        document.getElementById("copy-sqm-btn").addEventListener("click", async (e) => {
          const btn = e.currentTarget;
          try {
            await navigator.clipboard.writeText(latestSqmCopyText);
            btn.textContent = "Copied";
            setTimeout(() => { btn.textContent = "Copy SQM values"; }, 1500);
          } catch {
            showNotice("Clipboard access unavailable.", "warning");
          }
        });
        document.getElementById("stage-bdp-btn").addEventListener("click", () => {
          if (!latestBdpRecommended) return;
          for (const [k, v] of Object.entries(latestBdpRecommended)) {
            const inp = document.querySelector(`#sysctl-editor-list input[data-key="${k}"]`);
            if (inp) {
              inp.value = String(v);
              syncFieldValidity(inp);
            }
          }
          updateSysctlDirtyState();
          document.getElementById("sysctl-form").scrollIntoView({ behavior: "smooth", block: "nearest" });
          announce("Staged BDP recommended socket buffer values in the parameter editor.");
        });

        // Kernel Tuning manual editor
        document.getElementById("reset-sysctl-edits-btn").addEventListener("click", () => {
          renderSysctlEditor();
        });

        document.getElementById("sysctl-form").addEventListener("submit", async (e) => {
          e.preventDefault();
          const inputs = [...document.querySelectorAll("#sysctl-editor-list input[data-key]")];
          let firstInvalid = null;
          for (const inp of inputs) {
            if (inp.value.trim() !== "" && !syncFieldValidity(inp, true) && !firstInvalid) {
              firstInvalid = inp;
            }
          }
          if (firstInvalid) {
            firstInvalid.focus();
            return;
          }

          const values = getDirtySysctlValues();
          if (!Object.keys(values).length) return;
          const btn = document.getElementById("apply-sysctl-edits-btn");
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
          diagAbortController = new AbortController();
          diagBusy = true;
          btn.disabled = true;
          prog.hidden = false;
          document.getElementById("benchmark-progress-label").textContent = "Capturing baseline across DNS, ping, and networkQuality (~25s)";
          try {
            const res = await api("/api/benchmark/baseline", "POST", {}, diagAbortController.signal);
            if (res.ok && res.report?.title !== "Baseline Cancelled") {
              if (res.state) Object.assign(state, res.state);
              renderBenchmarkState();
              showNotice("Baseline benchmark captured and saved to disk.", "ok");
            } else if (!res.ok) {
              showNotice(res.error || "Baseline capture failed.", "error");
            }
          } catch (err) {
            if (err.name !== "AbortError") showNotice(err.message, "error");
          } finally {
            prog.hidden = true;
            btn.disabled = false;
            diagBusy = false;
            diagAbortController = null;
          }
        });

        document.getElementById("clear-baseline-btn").addEventListener("click", async () => {
          const res = await api("/api/benchmark/clear", "POST", {});
          if (res.ok) {
            if (res.state) Object.assign(state, res.state);
            document.getElementById("comparison-card").hidden = true;
            renderBenchmarkState();
            announce("Cleared saved benchmark baseline.");
          }
        });

        document.getElementById("clear-history-btn").addEventListener("click", async () => {
          const res = await api("/api/benchmark/clear-history", "POST", {});
          if (res.ok) {
            if (res.state) Object.assign(state, res.state);
            renderBenchmarkHistory();
            announce("Cleared benchmark history.");
          }
        });

        document.getElementById("run-compare-btn").addEventListener("click", async (e) => {
          const btn = e.currentTarget;
          const prog = document.getElementById("benchmark-progress");
          diagAbortController = new AbortController();
          diagBusy = true;
          btn.disabled = true;
          prog.hidden = false;
          document.getElementById("benchmark-progress-label").textContent = "Measuring post-change throughput and responsiveness (~25s)";
          try {
            const res = await api("/api/benchmark/compare", "POST", {}, diagAbortController.signal);
            if (res.ok && res.report) {
              if (res.state) Object.assign(state, res.state);
              renderBenchmarkState();
              renderComparisonReport(res.report);
              announce(res.report.summary);
            } else if (res.error && !res.error.includes("cancelled")) {
              showNotice(res.error || "Comparison run failed.", "error");
            }
          } catch (err) {
            if (err.name !== "AbortError") showNotice(err.message, "error");
          } finally {
            prog.hidden = true;
            btn.disabled = false;
            diagBusy = false;
            diagAbortController = null;
          }
        });

        // Keyboard shortcuts: Cmd+1..5 for views, Cmd+R for Run All Checks, Cmd+P for Probe Path
        document.addEventListener("keydown", (e) => {
          if (e.isComposing) return;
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
          showNotice("MTU must be an integer between 576 and 9,000 bytes.", "error");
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

      window.__tcpSwitchView = switchView;
      window.__tcpRunAllChecks = runAllChecks;
      window.__tcpRefreshState = async () => {
        const res = await api("/api/state?fresh=1").catch(() => null);
        if (res && res.ok && res.state) {
          Object.assign(state, res.state);
          renderAllFromState();
        }
      };

      initTheme();
      initFormValidation();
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
