#!/usr/bin/env python3
"""Exercise pending power operations against delayed service responses."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import tempfile
import tomllib

project = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix="dns-power-", dir="/private/tmp") as folder:
    binary = Path(folder) / "power-checks"
    sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
    subprocess.run([
        "swiftc", "-parse-as-library", "-D", "POWER_CHECKS", "-target", "arm64-apple-macosx26.0",
        "-sdk", sdk, "-module-cache-path", project / "target/swift-module-cache",
        project / "app/DNSPersonnelApp.swift", project / "app/Localization.swift", project / "app/DoHTrust.swift", project / "app/KorbenBrand.swift", project / "app/SettingsView.swift", project / "app/AppearanceChecks.swift",
        project / "scripts/power_checks.swift", "-o", binary,
        "-framework", "SwiftUI", "-framework", "AppKit", "-framework", "Security"
    ], check=True, cwd=project)
    for language in ("en", "fr"):
        shutil.copytree(project / "resources" / f"{language}.lproj", Path(folder) / f"{language}.lproj")
    version = tomllib.loads((project / "Cargo.toml").read_text())["package"]["version"]
    result = json.loads(subprocess.check_output([binary, "-AppleLanguages", "(fr)"], text=True, timeout=20,
                                              env={**os.environ, "KORBEN_DNS_TEST_VERSION": version}))
    evidence = project / "evidence/power-integration.json"
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
