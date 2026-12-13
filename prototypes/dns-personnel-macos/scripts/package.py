#!/usr/bin/env python3
"""Archive a signed app; prove that extraction preserves contents and modes."""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import stat
import subprocess
import tempfile


def inventory(app):
    result = {}
    for p in sorted(app.rglob("*")):
        if p.is_symlink():
            raise ValueError(f"Unexpected symbolic link: {p}")
        if p.is_file():
            result[str(p.relative_to(app))] = {
                "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                "mode": stat.S_IMODE(p.stat().st_mode),
            }
    return result


def signature_info(target):
    result = subprocess.run(["/usr/bin/codesign", "--display", "--verbose=4", str(target)],
                            capture_output=True, text=True, check=True)
    details = result.stdout + result.stderr
    authorities = [line.split("=", 1)[1] for line in details.splitlines() if line.startswith("Authority=")]
    team = next((line.split("=", 1)[1] for line in details.splitlines() if line.startswith("TeamIdentifier=")), None)
    kind = "Developer ID" if any(a.startswith("Developer ID Application:") for a in authorities) else ("ad hoc" if "Signature=adhoc" in details else "other")
    return {"kind": kind, "authorities": authorities, "team_identifier": team,
            "notarization": "not checked by this package verification"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    app, archive = args.app.resolve(), args.archive.resolve()
    if archive.exists():
        raise ValueError("Refusing to overwrite an existing release archive")
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    executable = app / "Contents/MacOS" / info["CFBundleExecutable"]
    if executable.stat().st_mode & 0o111 == 0:
        raise ValueError("Missing executable permission")
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app)], check=True)
    original = inventory(app)
    archive.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["/usr/bin/ditto", "-c", "-k", "--norsrc", "--keepParent", str(app), str(archive)], check=True)
    with tempfile.TemporaryDirectory(prefix="dns-package-check-") as folder:
        subprocess.run(["/usr/bin/ditto", "-x", "-k", str(archive), folder], check=True)
        extracted = Path(folder) / app.name
        if inventory(extracted) != original:
            raise ValueError("Extracted package differs from original")
        subprocess.run(["codesign", "--verify", "--deep", "--strict", str(extracted)], check=True)
        subprocess.run([str(extracted / "Contents/Resources/dns-personnel"), "--help"], check=True, stdout=subprocess.DEVNULL)
    evidence = {
        "version": info["CFBundleShortVersionString"],
        "minimum_macos": info["LSMinimumSystemVersion"],
        "archive": archive.name,
        "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "files_verified": len(original),
        "byte_contents_and_permissions_preserved": True,
        "signature_after_extraction": signature_info(app),
        "controller_after_extraction": "executed --help successfully",
        "gui_launch_on_target_mac": "not verified",
    }
    archive.with_suffix(".verification.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
