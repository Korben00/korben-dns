#!/usr/bin/env python3
"""Launch the packaged GUI and exercise its native settings presentation.

Only the explicit diagnostic argument opens test windows. No DNS activation.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    args = parser.parse_args()
    app = args.app.resolve()
    before = subprocess.check_output(["/usr/sbin/scutil", "--dns"])
    with tempfile.TemporaryDirectory(prefix="dns-settings-", dir="/private/tmp") as folder:
        receipt = Path(folder) / "settings.json"
        startup = Path(folder) / "startup.json"
        subprocess.run(["/usr/bin/open", "-n", app, "--args", "--launch-check", startup, "--settings-check", receipt], check=True, timeout=20)
        end = time.monotonic() + 20
        result = None
        try:
            while not receipt.exists() and time.monotonic() < end:
                time.sleep(.1)
            assert receipt.exists(), "Settings window did not produce a receipt"
            result = json.loads(receipt.read_text())
            assert Path(result["app_path"]).resolve() == app
            # App activation is a cooperative request on macOS, and this
            # launch-only probe has no human click. Record focus, do not turn
            # it into a false guarantee about foreground interaction.
            for key in ["settings_visible", "settings_can_become_key", "one_window_on_repeated_open", "settings_closed", "settings_reopened", "same_window_reused", "dock_icon_hidden", "filters_selected", "doh_hidden",
                        "popover_visible_before_settings", "popover_window_captured", "popover_closed_for_settings", "popover_reopened", "popover_closed_on_repeated_open", "popover_closed_for_filters", "popover_closed_for_activity"]:
                assert result[key] is True, (key, result)
            assert result["content_width"] >= 840 and result["content_height"] >= 600, result
            assert before == subprocess.check_output(["/usr/sbin/scutil", "--dns"])
            result["system_dns_unchanged"] = True
            result["scope"] = "Native floating panel hosting the real popover view; settings, filters and activity handoffs; DoH absent from settings. No DNS operations."
            evidence = Path(__file__).resolve().parents[1] / "evidence/settings-integration.json"
            evidence.write_text(json.dumps(result, indent=2) + "\n")
            print(json.dumps(result, indent=2))
        finally:
            source = result or (json.loads(startup.read_text()) if startup.exists() else None)
            if source:
                pid = source["pid"]
                command = subprocess.check_output(["/bin/ps", "-p", str(pid), "-o", "comm="], text=True).strip()
                if command == str(app / "Contents/MacOS/DNSPersonnel"):
                    os.kill(pid, signal.SIGTERM)


if __name__ == "__main__":
    main()
