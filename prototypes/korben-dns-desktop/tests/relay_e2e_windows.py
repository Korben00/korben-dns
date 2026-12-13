#!/usr/bin/env python3
"""Native Windows transport smoke. Run as Administrator in a disposable VM.

Internet default routes are temporarily removed only inside the guest.
Direct TCP and UDP 53 are checked before and after isolation. The actual
Unbound and bridge exchange DNS packets with a local HTTPS fixture; it is
not a test of a public relay or a signed authoritative hierarchy.
"""
import argparse
from contextlib import contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

# Windows' embeddable Python uses a ._pth file and omits the script directory.
sys.path.insert(0, str(Path(__file__).parent))
from relay_e2e import exchange, wait_for


PUBLIC_NAME = "example.com."
ROOT = "198.41.0.4"


def ps(script):
    result = subprocess.run(
        ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
         "$ErrorActionPreference='Stop'; " + script],
        capture_output=True, text=True, check=True, timeout=25,
    )
    return result.stdout.strip()


def quoted(value):
    return "'" + str(value).replace("'", "''") + "'"


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=5)


@contextmanager
def child(argv, log, env=None):
    with log.open("wb") as out:
        p = subprocess.Popen(
            [str(a) for a in argv], env=env,
            stdin=subprocess.DEVNULL, stdout=out, stderr=out,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        try:
            yield p
        finally:
            stop(p)


def local_port():
    for _ in range(16):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                try:
                    udp.bind(("127.0.0.1", port))
                except OSError:
                    continue
                return port
    raise RuntimeError("no paired DNS port available")


def default_routes():
    return json.loads(ps(
        "$r=@(Get-NetRoute -PolicyStore ActiveStore | "
        "Where-Object {$_.DestinationPrefix -in @('0.0.0.0/0','::/0')} | "
        "Select-Object DestinationPrefix,InterfaceIndex,NextHop,RouteMetric); "
        "ConvertTo-Json -InputObject $r -Compress"
    ))


def route_args(route):
    return (" -DestinationPrefix " + quoted(route["DestinationPrefix"])
            + " -InterfaceIndex " + str(int(route["InterfaceIndex"]))
            + " -NextHop " + quoted(route["NextHop"]) + " -PolicyStore ActiveStore")


@contextmanager
def isolate_guest():
    original = default_routes()
    assert original, "no original default route to isolate"
    try:
        for route in original:
            ps("Remove-NetRoute" + route_args(route) + " -Confirm:$false")
        assert not default_routes(), "guest still has a default route"
        yield len(original)
    finally:
        active = default_routes()
        for route in original:
            if route not in active:
                ps("New-NetRoute" + route_args(route)
                   + " -RouteMetric " + str(int(route["RouteMetric"])) + " | Out-Null")
        assert all(route in default_routes() for route in original), "default route restoration failed"


def private_ready(port):
    answer = wait_for(
        lambda: exchange("127.0.0.1", port, "device.private.lan-lab.", timeout=.3),
        "Unbound not ready", timeout=12,
    )
    assert answer["records"] == ["192.0.2.8"], answer
    return answer


def expect_unavailable(port, name):
    try:
        reply = exchange("127.0.0.1", port, name, timeout=7)
    except socket.timeout:
        return {"timeout": True}
    assert reply["rcode"] == 2 and not reply["records"], reply
    return reply


def validate(args):
    if (sys.platform != "win32" or not __debug__ or not args.disposable_vm
            or not ctypes.windll.shell32.IsUserAnAdmin()):
        raise SystemExit("Requires Windows Administrator, assertions, and --disposable-vm.")
    with tempfile.TemporaryDirectory(prefix="kdrelay-win-") as temp:
        path = Path(temp)
        for tool in ("unbound", "bridge", "fixture"):
            shutil.copy2(getattr(args, tool), path / (tool + ".exe"))
        engine, bridge, fixture = (path / (tool + ".exe")
                                    for tool in ("unbound", "bridge", "fixture"))
        anchor = path / "root.ds"
        shutil.copy2(args.root_ds, anchor)
        dns_port = local_port()
        cfg = path / "unbound.conf"
        cfg.write_text(f'''
server:
    username: ""
    chroot: ""
    directory: "{path.as_posix()}"
    pidfile: "{(path / 'unbound.pid').as_posix()}"
    use-syslog: no
    interface: 127.0.0.1
    port: {dns_port}
    do-ip6: no
    do-not-query-localhost: yes
    trust-anchor-file: "{anchor.as_posix()}"
    module-config: "validator iterator"
    val-permissive-mode: no
    qname-minimisation: yes
    local-zone: "private.lan-lab." static
    local-data: "device.private.lan-lab. IN A 192.0.2.8"
''', encoding="ascii")
        engine_args = (engine, "-d", "-c", cfg)
        direct_env = {k: v for k, v in os.environ.items() if not k.startswith("KORBEN_RELAY_")}
        try:
            for tcp in (False, True):
                root = exchange(ROOT, 53, ".", 6, tcp=tcp, timeout=3)
                assert root["aa"] and root["rcode"] == 0 and root["answers"] > 0, root
            with child(engine_args, path / "direct-ok.log", env=direct_env):
                private_ready(dns_port)
                baseline = exchange("127.0.0.1", dns_port, PUBLIC_NAME, timeout=20)
                assert baseline["rcode"] == 0 and baseline["ad"] and baseline["records"], baseline
            print("PASS: direct baseline reaches signed public DNS before isolation", flush=True)
            with isolate_guest() as removed:
                for tcp in (False, True):
                    try:
                        exchange(ROOT, 53, ".", 6, tcp=tcp, timeout=1)
                    except OSError:
                        pass
                    else:
                        raise AssertionError("direct root port 53 still accessible in guest")
                with child(engine_args, path / "direct-blocked.log", env=direct_env):
                    private_ready(dns_port)
                    blocked = expect_unavailable(dns_port, PUBLIC_NAME)
                print("PASS: direct Unbound and TCP/UDP 53 fail in isolated Windows guest", flush=True)
                test = subprocess.run(
                    [str(fixture), str(engine), str(bridge)], env=direct_env,
                    capture_output=True, text=True, timeout=35,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                assert test.returncode == 0, test.stderr[-2000:]
                assert "actual-bridge-tls: correct answer" in test.stdout, test.stdout
                assert "invalid-env: refused at startup" in test.stdout, test.stdout
                assert not default_routes(), "guest default route reappeared during test"
                print("PASS: Windows Unbound + bridge TLS with no Internet routes", flush=True)
            return {"success": True, "guest_default_routes_removed": removed,
                    "guest_default_routes_restored": True,
                    "direct_baseline": baseline, "direct_blocked": blocked,
                    "udp_tcp_direct_controls_rejected": True,
                    "local_https_fixture": test.stdout.splitlines(),
                    "scope": "Native Windows x64 engine and bridge; local TLS fixture, not public DNSSEC via relay",
                    "sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                               for p in (engine, bridge, fixture, anchor)}}
        except Exception:
            for file in path.glob("*.log"):
                print(f"{file.name}: {file.read_text(errors='replace')[-2000:]}", file=sys.stderr)
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("unbound", "bridge", "fixture", "root-ds"):
        parser.add_argument("--" + item, type=lambda x: Path(x).resolve(), required=True)
    parser.add_argument("--disposable-vm", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = json.dumps(validate(args), indent=2, sort_keys=True)
    if args.report:
        args.report.write_text(result + "\n", encoding="utf-8")
    print(result)
