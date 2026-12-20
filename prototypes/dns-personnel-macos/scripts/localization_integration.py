#!/usr/bin/env python3
"""Check OS language selection in fresh packaged app processes, without changing OS preferences."""
import argparse
import json
import os
from pathlib import Path
import plistlib
import signal
import subprocess
import tempfile
import time

project = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("app", type=Path)
app = parser.parse_args().app.resolve()
info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
assert info["CFBundleDevelopmentRegion"] == "en"
assert set(info["CFBundleLocalizations"]) == {"en", "fr"}
subprocess.run(["plutil", "-lint", *(app / f"Contents/Resources/{language}.lproj/{name}.strings"
                for language in ("fr", "en") for name in ("Localizable", "InfoPlist"))], check=True, capture_output=True)
before = subprocess.check_output(["/usr/sbin/scutil", "--dns"])
results = []
with tempfile.TemporaryDirectory(prefix="korben-language-", dir="/private/tmp") as temporary:
    for index, (languages, expected) in enumerate([
        (["fr-FR"], "fr"), (["fr-CA"], "fr"), (["en-US"], "en"),
        (["de-DE", "fr-FR"], "en"), (["ja-JP"], "en"),
    ]):
        receipt = Path(temporary) / f"language-{index}.json"
        startup = Path(temporary) / f"startup-{index}.json"
        argument = "(" + ",".join(languages) + ")"
        subprocess.run(["open", "-n", "-g", app, "--args", "-AppleLanguages", argument,
                        "--launch-check", startup, "--localization-check", receipt], check=True, timeout=20)
        result = None
        try:
            end = time.monotonic() + 15
            while not receipt.exists() and time.monotonic() < end: time.sleep(.1)
            assert receipt.exists(), languages
            result = json.loads(receipt.read_text())
            assert Path(result["app_path"]).resolve() == app
            assert result["language"] == expected, result
            assert result["language_cases"] == ["fr", "fr", "en", "en", "en", "fr"], result
            assert result["empty_languages"] == "en"
            assert result["pages"] == (["Général", "Domaines privés", "Filtres", "Activité", "À propos et aide", "Soutenir"]
                    if expected == "fr" else ["General", "Private domains", "Filters", "Activity", "About and help", "Support"]), result
            assert result["copy_label"] == ("Copier 127.0.0.1" if expected == "fr" else "Copy 127.0.0.1")
            assert result["connecting"] == ("Activation en cours…" if expected == "fr" else "Connecting…")
            if expected == "en":
                assert result["service_error"] == "This private extension already exists.", result
                assert result["public_extension_error"] == ".com is a public extension and cannot be replaced here.", result
                assert result["nested_service_error"] == "Component failed (exit status: 1): This private extension already exists.", result
            result["requested_languages"] = languages
            results.append(result)
        finally:
            source = result or (json.loads(startup.read_text()) if startup.exists() else None)
            if source:
                pid = source["pid"]
                command = subprocess.check_output(["ps", "-p", str(pid), "-o", "comm="], text=True).strip()
                if command == str(app / "Contents/MacOS/DNSPersonnel"): os.kill(pid, signal.SIGTERM)
assert before == subprocess.check_output(["/usr/sbin/scutil", "--dns"])
evidence = {"version": info["CFBundleShortVersionString"], "tests": results, "system_dns_unchanged": True,
            "scope": "Packaged native app launched with per-process AppleLanguages. No OS preferences, DNS or certificate changes."}
(project / "evidence/localization-integration.json").write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n")
print(json.dumps(evidence, indent=2, ensure_ascii=False))
