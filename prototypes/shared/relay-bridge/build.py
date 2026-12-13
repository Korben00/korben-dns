"""Build the vendored loopback relay bridge for the packaged engine."""
from pathlib import Path
import os
import platform
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent
RELAY_SOURCE = ROOT / "vendor/github.com/Korben00/korben-dns-relay"


def build(output: Path, notices: Path, system=None, machine=None):
    system = system or platform.system().lower()
    machine = (machine or platform.machine()).lower()
    arch = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(machine)
    if system not in {"darwin", "linux", "windows"} or arch is None:
        raise RuntimeError(f"Unsupported relay bridge target: {system}/{machine}")
    env = {**os.environ, "CGO_ENABLED": "0", "GOOS": system, "GOARCH": arch,
           "GOTOOLCHAIN": os.environ.get("KORBEN_RELAY_GOTOOLCHAIN", "go1.27.3")}
    output.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["go", "build", "-mod=vendor", "-trimpath", "-buildvcs=false", "-ldflags=-s -w",
                    "-o", str(output.resolve()), "."], cwd=ROOT, env=env, check=True)
    goroot = Path(subprocess.check_output(["go", "env", "GOROOT"], cwd=ROOT, env=env, text=True).strip())
    notices.mkdir(parents=True, exist_ok=True)
    for src, dest in [(goroot / "LICENSE", "Go-LICENSE"),
                      (goroot / "PATENTS", "Go-PATENTS"),
                      (RELAY_SOURCE / "LICENSE", "KORBEN-DNS-Relay-LICENSE"),
                      (RELAY_SOURCE / "NOTICE", "KORBEN-DNS-Relay-NOTICE")]:
        shutil.copy2(src, notices / dest)
