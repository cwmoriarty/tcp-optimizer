"""
Optional py2app build script.

On a Mac with py2app installed (`pip3 install py2app`), run:

    python3 setup.py py2app

to produce a double-clickable `TCP Optimizer.app` in `dist/`.
"""

from setuptools import setup

APP = ["tcp_optimizer.py"]
OPTIONS = {
    "argv_emulation": False,
    "includes": ["diagnostics", "ui"],
    "plist": {
        "CFBundleName": "TCP Optimizer",
        "CFBundleDisplayName": "TCP Optimizer",
        "CFBundleIdentifier": "com.cwmoriarty.tcpoptimizer",
        "CFBundleShortVersionString": "2.0.0",
        "NSHumanReadableCopyright": "MIT License",
        "NSLocationUsageDescription": (
            "TCP Optimizer uses Location Services only when macOS requires it "
            "to display the active Wi-Fi network name (SSID) in Diagnostics."
        ),
        "NSLocationWhenInUseUsageDescription": (
            "TCP Optimizer uses Location Services only when macOS requires it "
            "to display the active Wi-Fi network name (SSID) in Diagnostics."
        ),
    },
}

setup(
    app=APP,
    name="TCP Optimizer",
    version="2.0.0",
    py_modules=["diagnostics", "ui"],
    options={"py2app": OPTIONS},
    setup_requires=["py2app"],
)
