#!/usr/bin/env python3
"""Render native branded UI states without activating DNS or certificate trust."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time

project = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("app", type=Path)
parser.add_argument("--language", choices=["fr", "en"], default="fr")
args = parser.parse_args()
app = args.app.resolve()
folder = project / "evidence/appearance" / args.language
folder.mkdir(parents=True, exist_ok=True)
receipt = folder / "appearance.json"
if receipt.exists(): receipt.unlink()
before = subprocess.check_output(["/usr/sbin/scutil", "--dns"])
result = None
with tempfile.TemporaryDirectory(prefix="korben-appearance-", dir="/private/tmp") as temporary:
    startup = Path(temporary) / "startup.json"
    subprocess.run(["/usr/bin/open", "-n", "-g", app, "--args", "-AppleLanguages", f"({args.language})", "--launch-check", startup, "--appearance-check", folder], check=True, timeout=20)
    try:
        end = time.monotonic() + 20
        while not receipt.exists() and time.monotonic() < end: time.sleep(.1)
        assert receipt.exists(), "Native UI previews were not produced"
        result = json.loads(receipt.read_text())
        assert Path(result["app_path"]).resolve() == app
        assert result["language"] == args.language, result
        assert len(result["previews"]) == 16
        for item in result["previews"]:
            assert item["mascot_loaded"] is True, item
            assert item["width"] == 360 and 400 <= item["height"] <= 820, item
            assert (folder / (item["name"] + ".png")).stat().st_size > 5000
        assert next(item for item in result["previews"] if item["name"] == "pending-light")["pending"] is True
        for name in ["authority-refused-light", "authority-unreachable-light"]:
            item = next(item for item in result["previews"] if item["name"] == name)
            assert item["active"] is True and item["network_failure"].startswith("AUTHORITATIVE_DNS_"), item
            assert "reconnexion" not in item["connection_detail"].lower() and "reconnecting" not in item["connection_detail"].lower(), item
        # resolution describes the configured path. A failing direct path still
        # has resolution=sovereign, but badge=none and the half-filled shield
        # withhold any visible sovereignty claim until the health check passes.
        # An unread or external route cannot describe a local path at all.
        expected = {"inactive-light": ("none", "shield"), "active-light": ("sovereign", "checkmark.shield.fill"),
                    "delegated-dns-light": ("delegated:Quad9", "lock.shield"), "carrier-dns-light": ("carrier", "exclamationmark.shield"),
                    "checking-dns-light": ("none", "shield.lefthalf.filled"), "recursive-degraded-light": ("sovereign", "shield.lefthalf.filled"),
                    "authority-refused-light": ("sovereign", "shield.lefthalf.filled"), "authority-unreachable-light": ("sovereign", "shield.lefthalf.filled"),
                    "healthy-external-dns-light": ("none", "shield.lefthalf.filled")}
        for name, (resolution, symbol) in expected.items():
            item = next(item for item in result["previews"] if item["name"] == name)
            assert (item["resolution"], item["menu_bar_symbol"]) == (resolution, symbol), item
        assert "Quad9" in next(item for item in result["previews"] if item["name"] == "delegated-dns-light")["connection_detail"]
        # Language-independent: the carrier and delegated lines are neither the checking nor the healthy line.
        details = {item["name"]: item["connection_detail"] for item in result["previews"]}
        assert details["active-light"] != details["checking-dns-light"], details
        for name in ["carrier-dns-light", "delegated-dns-light"]:
            assert details[name] not in (details["checking-dns-light"], details["active-light"]), (name, details)
        # The badge never claims more than the health allows: sovereign only once a check confirmed it
        # and only while macOS sends its DNS to the engine, delegated and carrier always, nothing while
        # a power operation is pending.
        badges = {item["name"]: item["badge"] for item in result["previews"]}
        assert badges["active-light"] == badges["active-dark"] == badges["lan-light"] == "sovereign", badges
        assert badges["delegated-dns-light"] == "delegated:Quad9" and badges["carrier-dns-light"] == "carrier", badges
        for name in ["inactive-light", "pending-light", "checking-dns-light", "recursive-degraded-light", "authority-refused-light", "authority-unreachable-light", "external-dns-light", "healthy-external-dns-light"]:
            assert badges[name] == "none", (name, badges[name])
        assert len(result["settings_previews"]) == 11
        for item in result["settings_previews"]:
            assert (folder / (item["name"] + ".png")).stat().st_size > 5000
            assert item["width"] == (440 if item["name"].endswith("editor") else 900), item
            assert item["height"] >= (230 if item["name"].endswith("editor") else 600), item
        assert before == subprocess.check_output(["/usr/sbin/scutil", "--dns"])
        result["system_dns_unchanged"] = True
        receipt.write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, indent=2))
    finally:
        source = result or (json.loads(startup.read_text()) if startup.exists() else None)
        if source:
            pid = source["pid"]
            command = subprocess.check_output(["/bin/ps", "-p", str(pid), "-o", "comm="], text=True).strip()
            if command == str(app / "Contents/MacOS/DNSPersonnel"): os.kill(pid, signal.SIGTERM)
