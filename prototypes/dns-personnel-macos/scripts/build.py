#!/usr/bin/env python3
"""Build the native .app and relocate its Homebrew runtime libraries."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import platform
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
from brand_assets import build_brand

PROJECT = Path(__file__).resolve().parents[1]
APP = PROJECT / "dist/KORBEN DNS.app"
sys.path.insert(0, str(PROJECT.parent))
from korben_dns_version import check_versions
import unbound_patches


def run(*args):
    subprocess.run(list(map(str, args)), cwd=PROJECT, check=True)


def dependencies(binary):
    output = subprocess.check_output(["otool", "-L", str(binary)], text=True)
    return [line.strip().split(" (", 1)[0] for line in output.splitlines()[1:]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=["arm64", "x86_64"], default=platform.machine())
    parser.add_argument("--target")
    args = parser.parse_args()
    arch = args.arch
    target = args.target or ("14.0" if arch == "x86_64" else "26.0")
    max_target = tuple(map(int, target.split(".")))
    runtime = PROJECT / (".runtime" if arch == "arm64" else f".runtime-{arch}")
    app = APP if arch == "arm64" else PROJECT / f"dist-{arch}/KORBEN DNS.app"
    release = check_versions()
    provenance = json.loads((runtime / 'provenance.json').read_text())
    unbound_patches.verify_runtime(provenance['unbound'], runtime / 'unbound/sbin')
    # Do not distribute developer home paths through panic/debug locations.
    # Keep caller flags while using Cargo's unambiguous argument separator.
    encoded = os.environ.get("CARGO_ENCODED_RUSTFLAGS")
    rust_flags = encoded.split("\x1f") if encoded else shlex.split(os.environ.get("RUSTFLAGS", ""))
    source_root = PROJECT.parent.parent
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    # rustc gives the last matching mapping priority: put specific roots last.
    for original, replacement in [(Path.home(), "/usr/src/user"), (cargo_home, "/usr/src/cargo"), (source_root, "/usr/src/korben-dns")]:
        rust_flags.append(f"--remap-path-prefix={original}={replacement}")
    os.environ["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rust_flags)
    os.environ["MACOSX_DEPLOYMENT_TARGET"] = target
    # Strip only the distributed executable below. Stripping host-side proc
    # macros through rustc can produce an invalid LINKEDIT string pool with
    # newer Apple linkers, before the application is even linked.
    os.environ.setdefault("CARGO_PROFILE_RELEASE_STRIP", "none")
    cargo_target = Path(os.environ.get("CARGO_TARGET_DIR", PROJECT / "target"))
    if arch == platform.machine():
        run("cargo", "build", "--release", "--offline", "--locked")
        controller_bin = cargo_target / "release/dns-personnel"
    else:
        rust_target = "x86_64-apple-darwin" if arch == "x86_64" else "aarch64-apple-darwin"
        run("cargo", "build", "--release", "--offline", "--locked", "--target", rust_target)
        controller_bin = cargo_target / rust_target / "release/dns-personnel"
    if app.exists(): shutil.rmtree(app)
    mac = app / "Contents/MacOS"
    resources = app / "Contents/Resources"
    frameworks = app / "Contents/Frameworks"
    for folder in (mac, resources, frameworks):
        folder.mkdir(parents=True, exist_ok=True)
    build_brand(PROJECT, resources)
    for language in ("en", "fr"):
        shutil.copytree(PROJECT / "resources" / f"{language}.lproj", resources / f"{language}.lproj")
    shutil.copy2(controller_bin, resources / "dns-personnel")
    # Remove linker object paths as well as debug symbols, then sign normally.
    # Source-path remapping does not cover the linker's N_OSO/STABS entries.
    run("/usr/bin/strip", "-S", "-x", resources / "dns-personnel")
    (resources / "resources").mkdir(exist_ok=True)
    shutil.copy2(PROJECT / "resources/root.ds", resources / "resources/root.ds")
    binaries = [resources / "dns-personnel"]
    for tool in ["unbound/sbin/unbound", "unbound/sbin/unbound-control", "unbound/sbin/unbound-checkconf", "ldns/bin/ldns-verify-zone"]:
        destination = resources / ".runtime" / tool
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(runtime / tool, destination)
        binaries.append(destination)
    shutil.copy2(runtime / "provenance.json", resources / "provenance.json")
    notices = resources / "Licenses"
    notices.mkdir(exist_ok=True)
    import importlib.util
    bridge_script = PROJECT.parent / "shared/relay-bridge/build.py"
    spec = importlib.util.spec_from_file_location("korben_build_bridge", bridge_script)
    bridge_builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bridge_builder)
    bridge = resources / "tools/korben-dns-bridge"
    bridge_builder.build(bridge, notices, system="darwin", machine=arch)
    binaries.append(bridge)
    shutil.copytree(unbound_patches.PATCHES, notices / 'Unbound-patches')
    for name in ['LICENSE', 'NOTICE', 'LICENSING.md']:
        shutil.copy2(PROJECT / name, notices / ('KORBEN-DNS-' + name))
    for package in ["unbound-1.26.3", "ldns-1.9.2"]:
        candidates = [PROJECT / "vendor-build" / package / name for name in ["LICENSE", "LICENSE.txt", "COPYING"]]
        source = next((f for f in candidates if f.exists()), None)
        if source is None: raise RuntimeError(f"Missing license: {package}")
        shutil.copy2(source, notices / f"{package}.txt")
    for package in ["openssl", "event", "http2"]:
        source = runtime / "deps" / package / "LICENSE.txt"
        if not source.exists(): raise RuntimeError(f"Missing library license: {package}")
        shutil.copy2(source, notices / f"{package}.txt")
    metadata = json.loads(subprocess.check_output(["cargo", "metadata", "--offline", "--locked", "--format-version", "1"], cwd=PROJECT))
    inventory = []
    for package in metadata["packages"]:
        directory = Path(package["manifest_path"]).parent
        inventory.append({"name": package["name"], "version": package["version"], "license": package["license"], "source": package["source"]})
        for source in directory.iterdir():
            if source.is_file() and source.name.upper().startswith(("LICENSE", "COPYING", "NOTICE")):
                target_dir = notices / "Rust" / f'{package["name"]}-{package["version"]}'
                target_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target_dir / source.name)
    (resources / "rust-dependencies.json").write_text(json.dumps(inventory, indent=2) + "\n")
    shutil.copy2(runtime / "deps/provenance.json", resources / "native-dependencies.json")
    sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
    module_cache = PROJECT / "target/swift-module-cache"
    module_cache.mkdir(parents=True, exist_ok=True)
    swift_paths = ["-file-prefix-map", f"{Path.home()}=/usr/src/user",
                   "-debug-prefix-map", f"{Path.home()}=/usr/src/user",
                   "-file-prefix-map", f"{source_root}=/usr/src/korben-dns",
                   "-debug-prefix-map", f"{source_root}=/usr/src/korben-dns"]
    app_arch = "arm64e" if arch == "arm64" else arch
    run("swiftc", "-parse-as-library", "-O", "-target", f"{app_arch}-apple-macosx{target}", "-sdk", sdk,
        "-module-cache-path", module_cache, *swift_paths,
        PROJECT / "app/DNSPersonnelApp.swift", PROJECT / "app/Localization.swift", PROJECT / "app/DoHTrust.swift", PROJECT / "app/KorbenBrand.swift", PROJECT / "app/SettingsView.swift", PROJECT / "app/AppearanceChecks.swift", "-o", mac / "DNSPersonnel", "-framework", "SwiftUI", "-framework", "AppKit", "-framework", "Security")
    binaries.append(mac / "DNSPersonnel")
    run("swiftc", "-O", "-target", f"{arch}-apple-macosx{target}", "-sdk", sdk, "-module-cache-path", module_cache, *swift_paths,
        PROJECT / "app/DNSNetwork.swift", "-o", resources / "dns-network", "-framework", "SystemConfiguration")
    binaries.append(resources / "dns-network")
    library_hashes = {}
    index = 0
    while index < len(binaries):
        binary = binaries[index]
        for dependency in dependencies(binary):
            if not dependency.startswith("/opt/homebrew/"): continue
            source = Path(dependency)
            target_lib = frameworks / source.name
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            if source.name in library_hashes and library_hashes[source.name] != digest:
                raise RuntimeError(f"Conflicting library {source.name}")
            if source.name not in library_hashes:
                library_hashes[source.name] = digest
                shutil.copy2(source, target_lib)
                os.chmod(target_lib, 0o755)
                binaries.append(target_lib)
                run("install_name_tool", "-id", "@rpath/" + source.name, target_lib)
            run("install_name_tool", "-change", dependency, "@rpath/" + source.name, binary)
        relative = os.path.relpath(frameworks, binary.parent)
        # Statically linked tools have no private dylib to locate. Adding an
        # unused load command can exhaust the header space of a Rust binary.
        private_dependencies = [name for name in dependencies(binary)
                                if name.startswith("@rpath/") and (frameworks / Path(name).name).is_file()]
        if private_dependencies:
            run("install_name_tool", "-add_rpath", "@loader_path/" + relative, binary)
        index += 1
    # The UI deployment target alone does not describe the bundled C libraries.
    # Advertise the strictest actual Mach-O minimum, never a false lower target.
    minimum = (14, 0)
    for binary in binaries:
        details = subprocess.check_output(["vtool", "-show-build", str(binary)], text=True)
        for version in re.findall(r"\bminos\s+(\d+(?:\.\d+)+)", details):
            minimum = max(minimum, tuple(map(int, version.split("."))))
    minimum_text = ".".join(map(str, minimum))
    if minimum > max_target: raise RuntimeError(f"A bundled dependency requires macOS {minimum_text}; refuse an incompatible release")
    version = release["version"]
    info = {"CFBundleIdentifier": "info.korben.dnspersonnel.prototype", "CFBundleName": "KORBEN DNS", "CFBundleDisplayName": "KORBEN DNS", "CFBundleExecutable": "DNSPersonnel", "CFBundleIconFile": "KorbenDNS", "CFBundlePackageType": "APPL", "CFBundleShortVersionString": version, "CFBundleVersion": str(release["macos_build"]), "LSMinimumSystemVersion": minimum_text, "NSHighResolutionCapable": True, "LSUIElement": True}
    info["CFBundleDevelopmentRegion"] = "en"
    info["CFBundleLocalizations"] = ["en", "fr"]
    info["NSLocalNetworkUsageDescription"] = "Allows devices on your private network to use your DNS server when you enable local sharing."
    with (app / "Contents/Info.plist").open("wb") as f: plistlib.dump(info, f)
    # Ad hoc unless KORBEN_DNS_SIGNING_IDENTITY names a Developer ID Application
    # certificate present in the keychain; notarization then follows separately.
    identity = os.environ.get("KORBEN_DNS_SIGNING_IDENTITY", "-")
    options = [] if identity == "-" else ["--options", "runtime", "--timestamp"]
    helper = resources / "dns-personnel"
    helper_id = info["CFBundleIdentifier"] + ".controller"
    gui_binary = mac / info["CFBundleExecutable"]
    app_entitlements = PROJECT / "resources/entitlements/DNSPersonnel.entitlements"
    launch_constraint_parent = PROJECT / "resources/entitlements/LaunchConstraintParent.plist"
    app_hardening = ["--entitlements", app_entitlements, "--launch-constraint-parent", launch_constraint_parent]
    for binary in reversed(binaries):
        if binary == gui_binary:
            continue
        identifier = ["--identifier", helper_id] if binary == helper else []
        run("codesign", "--force", *options, *identifier, "--sign", identity, binary)
    run("codesign", "--force", *options, *app_hardening, "--sign", identity, app)
    run("codesign", "--verify", "--deep", "--strict", app)
    if identity != "-":
        for sign_target, identifier, pin_build in [(app, info["CFBundleIdentifier"], True), (helper, helper_id, False)]:
            build_clause = f' and info[CFBundleVersion] = "{release["macos_build"]}"' if pin_build else ""
            requirement = (f'identifier "{identifier}" and anchor apple generic and '
                           'certificate 1[field.1.2.840.113635.100.6.2.6] exists and '
                           'certificate leaf[field.1.2.840.113635.100.6.1.13] exists and '
                           f'certificate leaf[subject.OU] = "7V4Q9TGYG6"{build_clause}')
            run("/usr/bin/codesign", "--verify", "--strict", "-R=" + requirement, sign_target)
    expected = mac / info["CFBundleExecutable"]
    if not expected.is_file() or not os.access(expected, os.X_OK):
        raise RuntimeError("The GUI executable is missing or not executable")
    print(app)
    print(f"Architecture: {arch}, minimum bundled macOS version: {minimum_text}")


if __name__ == "__main__": main()
