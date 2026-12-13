#!/usr/bin/env python3
"""Build a read-only macOS image and test the GUI from it and an installed copy.

The transport ZIP contains a single filesystem image instead of an app tree.
Smoke tests launch only the interface, without activating the DNS service.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import signal
import subprocess
import tempfile
import time
import zipfile

from package import inventory, signature_info


def run(*args, **kwargs):
    return subprocess.run(list(map(str, args)), check=True, **kwargs)


def verify(app, expected):
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    executable = app / "Contents/MacOS" / info["CFBundleExecutable"]
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise RuntimeError(f"Missing GUI executable: {executable}")
    if inventory(app) != expected:
        raise RuntimeError("The app contents or permissions differ from the build")
    run("/usr/bin/codesign", "--verify", "--deep", "--strict", app)
    return info


def gui_smoke(app, receipt):
    # Select diagnostic startup before opening the interface so that the
    # launch receipt cannot also attach to or activate an installed service.
    run("/usr/bin/open", "-n", "-g", app, "--args", "--startup-receipt", receipt, "--launch-check", receipt, timeout=20)
    end = time.monotonic() + 20
    while not receipt.exists() and time.monotonic() < end:
        time.sleep(.1)
    if not receipt.exists():
        raise RuntimeError(f"GUI did not confirm applicationDidFinishLaunching: {app}")
    result = json.loads(receipt.read_text())
    executable = app / "Contents/MacOS/DNSPersonnel"
    if Path(result["app_path"]).resolve() != app.resolve() or Path(result["executable_path"]).resolve() != executable.resolve():
        raise RuntimeError(f"macOS launched another app: {result}")
    pid = result["pid"]
    try:
        time.sleep(2)
        os.kill(pid, 0)
        result["alive_after_launch"] = True
        return result
    finally:
        # Terminate only the process for which this launch wrote a receipt.
        process = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "comm="], capture_output=True, text=True)
        if process.stdout.strip() == str(executable):
            os.kill(pid, signal.SIGTERM)
            for _ in range(50):
                try: os.kill(pid, 0)
                except ProcessLookupError: break
                time.sleep(.1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("image", type=Path)
    parser.add_argument("--skip-gui-smoke", action="store_true", help="Verify package contents without launching UI; GUI QA must be recorded separately")
    args = parser.parse_args()
    app, image = args.app.resolve(), args.image.resolve()
    if image.exists():
        raise RuntimeError("Refusing to overwrite a release image")
    expected = inventory(app)
    info = verify(app, expected)
    version = info["CFBundleShortVersionString"]
    before = subprocess.check_output(["/usr/sbin/scutil", "--dns"])
    # Keep the guide in the ZIP and mounted disk identical to the source guide.
    instructions = (Path(__file__).resolve().parents[1] / "INSTALLATION.txt").read_text()
    if not instructions.startswith(f"KORBEN DNS {version} —"):
        raise RuntimeError("Installation guide version does not match the app")
    english = (Path(__file__).resolve().parents[1] / "INSTALLATION.en.txt").read_text()
    if not english.startswith(f"KORBEN DNS {version} —"):
        raise RuntimeError("English installation guide version does not match the app")
    with tempfile.TemporaryDirectory(prefix="dns-image-", dir="/private/tmp") as folder:
        temporary = Path(folder)
        stage = temporary / "stage"; stage.mkdir()
        staged_app = stage / app.name
        run("/usr/bin/ditto", "--norsrc", app, staged_app)
        verify(staged_app, expected)
        (stage / "Applications").symlink_to("/Applications", target_is_directory=True)
        (stage / "LISEZ-MOI.txt").write_text(instructions)
        (stage / "README.txt").write_text(english)
        run("/usr/bin/hdiutil", "create", "-fs", "HFS+", "-format", "UDZO", "-volname", f"KORBEN DNS {version}", "-srcfolder", stage, image, timeout=90)
        identity = os.environ.get("KORBEN_DNS_SIGNING_IDENTITY", "-")
        if identity != "-":
            run("/usr/bin/codesign", "--force", "--timestamp", "--sign", identity, image, timeout=60)
            run("/usr/bin/codesign", "--verify", "--strict", image)
        run("/usr/bin/hdiutil", "verify", image, timeout=45)
        mount = temporary / "mounted"; mount.mkdir()
        mounted = False
        receipts = []
        try:
            run("/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, image, timeout=30)
            mounted = True
            mounted_app = mount / app.name
            verify(mounted_app, expected)
            if not args.skip_gui_smoke:
                receipts.append(gui_smoke(mounted_app, temporary / "source-startup.json"))
            installed = temporary / "Applications" / app.name
            installed.parent.mkdir()
            run("/usr/bin/ditto", "--norsrc", mounted_app, installed)
            verify(installed, expected)
            if not args.skip_gui_smoke:
                receipts.append(gui_smoke(installed, temporary / "copy-startup.json"))
        finally:
            if mounted: run("/usr/bin/hdiutil", "detach", mount, timeout=30)
    if subprocess.check_output(["/usr/sbin/scutil", "--dns"]) != before:
        raise RuntimeError("DNS system configuration changed during the smoke test")
    archive = image.with_name(f"KORBEN-DNS-{version}-installation.zip")
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_STORED) as z:
        z.write(image, image.name)
        z.writestr("LISEZ-MOI.txt", instructions)
        z.writestr("README.txt", english)
    with zipfile.ZipFile(archive) as z:
        if hashlib.sha256(z.read(image.name)).digest() != hashlib.sha256(image.read_bytes()).digest():
            raise RuntimeError("Image bytes changed in ZIP")
    evidence = {
        "version": version, "files_verified": len(expected),
        "image_sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
        "zip_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "image_checksum_verified": True,
        "mounted_app_and_installed_copy_match_bytes_and_permissions": True,
        "gui_startup_receipts": receipts,
        "gui_smoke_skipped": args.skip_gui_smoke,
        "system_dns_unchanged": True,
        "target_macos_26_execution": "not verified by this package check",
        "signature": signature_info(app),
        "image_signature": signature_info(image) if identity != "-" else {"kind": "unsigned", "notarization": "not checked"}
    }
    image.with_suffix(".verification.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__": main()
