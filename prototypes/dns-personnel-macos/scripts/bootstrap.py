#!/usr/bin/env python3
"""Build private, signature-verified DNS tools. Never changes Homebrew or DNS settings."""
import argparse
import html
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import portable_deps
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import release_signatures
import unbound_patches

MAX_DOWNLOAD = 20 * 1024 * 1024


def download(url):
    """Body of an HTTPS download, kept in memory until it has been checked."""
    with urllib.request.urlopen(url, timeout=45) as response:
        if response.geturl().split(":", 1)[0] != "https":
            raise RuntimeError("Redirect outside HTTPS")
        data = response.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise RuntimeError("Download exceeds limit")
    return data


def release_archive(name, version, cache, private, gpg):
    """Return the URL and a private copy of a pinned, signed NLnet Labs archive.

    A cached copy is used only if it matches its pin; otherwise the archive is
    downloaded again, checked in memory and only then cached. gpg and the
    extraction read copies of the checked bytes in private, which only the
    current user can write. The signature is always downloaded again and
    cached once verified, for the Windows/Linux builder.
    """
    filename = f"{name}-{version}.tar.gz"
    url = f"https://www.nlnetlabs.nl/downloads/{name}/{filename}"
    cached = cache / filename
    data = cached.read_bytes() if cached.is_file() else b""
    if not release_signatures.archive_matches(filename, data):
        data = release_signatures.check_archive(filename, download(url))
        cached.write_bytes(data)
    archive = private / filename
    signature = private / (filename + ".asc")
    archive.write_bytes(data)
    signed = download(url + ".asc")
    signature.write_bytes(signed)
    release_signatures.verify(gpg, signature, archive, release_signatures.NLNET_LABS_KEY)
    (cache / signature.name).write_bytes(signed)
    return url, archive


def run(args, cwd=None, output=None):
    subprocess.run(args, cwd=cwd, check=True, stdout=output, stderr=output, timeout=600)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--arch", choices=["arm64", "x86_64"], default="arm64")
    parser.add_argument("--target")
    parser.add_argument("--force", action="store_true", help="Rebuild even matching private dependency stamps")
    args = parser.parse_args()
    arch = args.arch
    target = args.target or portable_deps.default_target(arch)
    cross_args = [f"--host={arch}-apple-darwin", f"--build={platform.machine()}-apple-darwin"] if arch != platform.machine() else []
    project = args.project.resolve()
    runtime = portable_deps.runtime_dir(project, arch)
    runtime.mkdir(parents=True, exist_ok=True)
    build = project / "vendor-build"
    build.mkdir(exist_ok=True)
    # All compiler inputs and staged prefixes stay outside a user's home.
    # Compiled configure/OpenSSL metadata must not retain a developer's path.
    with tempfile.TemporaryDirectory(prefix="korben-dns-native-", dir="/private/tmp") as temporary:
        work = portable_deps.anonymous_workspace(Path(temporary))
        prefixes = portable_deps.build_dependencies(project, work, force=args.force, arch=arch, target=target)
        env = portable_deps.environment(work, arch=arch, target=target)
        # Unbound records its configure arguments in the executable. Xcode
        # can be installed in a home directory; use an anonymous SDK alias.
        sdk = work / "MacOSX.sdk"
        sdk.symlink_to(subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip())
        home = work / "signatures"
        home.mkdir()
        os.chmod(home, 0o700)
        page = download("https://www.nlnetlabs.nl/signing-keys/").decode()
        match = re.search(r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----", html.unescape(re.sub(r"<[^>]+>", "", page)), re.S)
        if not match:
            raise RuntimeError("Signing key missing")
        key = home / "release.asc"
        key.write_text(match.group(0) + "\n")
        gpg = [shutil.which("gpg") or "gpg", "--batch", "--homedir", str(home)]
        run(gpg + ["--import", str(key)])
        archives = work / "archives"
        archives.mkdir(mode=0o700)
        metadata = {}
        for name, (version, _) in release_signatures.NLNET_LABS_RELEASES.items():
            url, archive = release_archive(name, version, build, archives, gpg)
            source = portable_deps.extract(archive, work / "sources" / name)
            patches = unbound_patches.apply(name, source)
            neutral = portable_deps.NEUTRAL_PREFIX / name
            prefix = work / "stage" / str(neutral).lstrip("/")
            log = build / f"{name}-{arch}-build.log"
            with log.open("w") as output:
                configure = ["./configure", *cross_args, f"--prefix={neutral}", f"--with-ssl={prefixes['openssl']}", "--disable-shared", "--enable-static"]
                if name == "unbound":
                    configure += [f"--with-libevent={prefixes['event']}", f"--with-libexpat={sdk}/usr", f"--with-libnghttp2={prefixes['http2']}"]
                else:
                    configure += ["--with-examples"]
                for command in [configure, ["make", "-j4"], ["make", f"DESTDIR={work / 'stage'}", "install"]]:
                    subprocess.run(command, cwd=source, env=env, stdout=output, stderr=output, check=True, timeout=900)
            portable_deps.copy_tree(prefix, runtime / name)
            # build.py consumes the upstream notices here, not the build tree.
            notices = build / f"{name}-{version}"
            notices.mkdir(exist_ok=True)
            licenses = {}
            for notice in source.iterdir():
                if notice.is_file() and notice.name.upper().startswith(("LICENSE", "COPYING", "NOTICE")):
                    shutil.copy2(notice, notices / notice.name)
                    licenses[notice.name] = portable_deps.digest(notice)
            folder = runtime / name / ("sbin" if name == "unbound" else "bin")
            binaries = {}
            for binary in sorted(folder.iterdir()):
                if binary.is_file() and binary.read_bytes()[:4] in (bytes.fromhex("cffaedfe"), bytes.fromhex("feedfacf")):
                    info = portable_deps.validate_native(binary, arch=arch, target=target)
                    linked = subprocess.check_output(["/usr/bin/otool", "-L", str(binary)], text=True).splitlines()[1:]
                    if any(not line.strip().startswith(("/usr/lib/", "/System/Library/")) for line in linked):
                        raise RuntimeError(f"Private tool has an external dynamic dependency: {binary.name}")
                    binaries[binary.name] = info
            if not binaries or not licenses:
                raise RuntimeError(f"Native tools or upstream license missing: {name}")
            metadata[name] = {"version": version, "url": url, "sha256": portable_deps.digest(archive),
                              "signing_fingerprint": release_signatures.NLNET_LABS_KEY, "deployment_target": target,
                              "architecture": arch, "static_private_dependencies": True,
                              "build_policy": portable_deps.BUILD_POLICY, "prefix": str(neutral),
                              "binaries": binaries, "licenses": licenses,
                              "patches": patches}
            print(f"Verified and built {name} {version} ({arch}, macOS {target})", flush=True)
        (runtime / "provenance.json").write_text(json.dumps(metadata, indent=2) + "\n")


if __name__ == "__main__":
    main()
