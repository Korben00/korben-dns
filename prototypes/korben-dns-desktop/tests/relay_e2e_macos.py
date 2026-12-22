#!/usr/bin/env python3
"""Native macOS relay smoke using public DNSSEC, no host DNS or firewall changes.

Unbound and its bridge are sandboxed to localhost. A separate temporary
relay, bound only to localhost with a randomly generated access token,
reaches public authoritative servers. A temporary CA is given only to
the bridge. No certificate is imported into macOS.
"""
import argparse
from contextlib import ExitStack
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import subprocess
import sys
import tempfile

from relay_e2e import exchange, process, run, stop, wait_for


POLICY = '(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote ip "localhost:*"))'
SANDBOX = ("/usr/bin/sandbox-exec", "-p", POLICY)
TLS_NAME = "relay-korben-smoke.invalid"


def local_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        tcp.bind(("127.0.0.1", 0))
        return tcp.getsockname()[1]


def resolver_port():
    for _ in range(16):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                try:
                    udp.bind(("127.0.0.1", port))
                    return port
                except OSError as exc:
                    if exc.errno != errno.EADDRINUSE:
                        raise
    raise RuntimeError("no free loopback port pair")


def verify_block():
    # If the sandbox fails to apply, do not try any real authority. A
    # TEST-NET address is sufficient to verify the kernel denies access.
    script = """
import errno, socket
for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.settimeout(1)
        try:
            if kind == socket.SOCK_DGRAM:
                s.sendto(b'x', ('192.0.2.53', 53))
            else:
                s.connect(('192.0.2.53', 53))
        except OSError as exc:
            assert exc.errno in {errno.EPERM, errno.EACCES}, exc
        else:
            raise AssertionError('direct external port 53 was not blocked')
print('UDP/TCP 53 rejected by process sandbox')
"""
    return run(*SANDBOX, sys.executable, "-c", script)


def validate(args):
    if sys.platform != "darwin" or not __debug__:
        raise SystemExit("Run with assertions enabled on macOS.")
    control = verify_block()
    print("PASS:", control, flush=True)
    with tempfile.TemporaryDirectory(prefix="kdrelay-macos-") as temp, ExitStack() as stack:
        path = Path(temp)
        cert, key = path / "cert.pem", path / "key.pem"
        # macOS's system LibreSSL can emit explicit EC parameters that Go
        # rightly rejects in X.509. RSA keeps this lab CA portable.
        run("openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-nodes", "-days", 1, "-subj", f"/CN={TLS_NAME}", "-addext",
            f"subjectAltName=DNS:{TLS_NAME}", "-keyout", key, "-out", cert)
        token = secrets.token_hex(32)
        token_file = path / "token.hex"
        with os.fdopen(os.open(token_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
            f.write(token + "\n")
        https_port, dns_port = local_port(), resolver_port()
        relay = process(stack, (args.relay, "serve", "--listen", f"127.0.0.1:{https_port}",
                                "--cert", cert, "--key", key, "--token-file", token_file,
                                "--allow-any-public"), log=path / "relay.log")
        bridge = process(stack, (*SANDBOX, args.bridge), log=path / "bridge.log",
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        bridge.stdin.write((json.dumps({"url": f"https://{TLS_NAME}:{https_port}",
                                        "bootstrap_ip": "127.0.0.1", "token": token,
                                        "ca_file": str(cert)}) + "\n").encode())
        bridge.stdin.flush()
        assert select.select([bridge.stdout], [], [], 8)[0], "bridge readiness timeout"
        receipt = bridge.stdout.readline(256).decode("ascii", errors="replace").strip()
        match = re.fullmatch(r"PORT ([1-9][0-9]{0,4}) ([a-fA-F0-9]{64})", receipt)
        assert match and int(match[1]) < 65536, (
            f"invalid bridge readiness receipt ({len(receipt)} chars, exit={bridge.poll()}): "
            + (path / "bridge.log").read_text(errors="replace")[-500:]
        )
        cfg = path / "unbound.conf"
        cfg.write_text(f'''
server:
    username: ""
    chroot: ""
    directory: "{path}"
    pidfile: "{path}/unbound.pid"
    use-syslog: no
    interface: 127.0.0.1
    port: {dns_port}
    do-ip6: no
    do-not-query-localhost: yes
    trust-anchor-file: "{args.root_ds}"
    module-config: "validator iterator"
    val-permissive-mode: no
    qname-minimisation: yes
    local-zone: "private.lan-lab." static
    local-data: "device.private.lan-lab. IN A 192.0.2.8"
''')
        env = dict(os.environ, KORBEN_RELAY_PORT=match[1], KORBEN_RELAY_TOKEN=match[2])
        engine = process(stack, (*SANDBOX, args.unbound, "-d", "-c", cfg),
                         log=path / "unbound.log", env=env)
        try:
            private = wait_for(lambda: exchange("127.0.0.1", dns_port, "device.private.lan-lab.",
                                                timeout=.3), "Unbound not ready")
            assert private["records"] == ["192.0.2.8"]
            assert engine.poll() is None and relay.poll() is None
            verified = {}
            for name in ("example.com.", "iana.org."):
                answer = exchange("127.0.0.1", dns_port, name, timeout=20)
                assert answer["rcode"] == 0 and answer["ad"] and answer["records"], (name, answer)
                verified[name] = answer
                print(f"PASS: native cold DNSSEC query for {name}", flush=True)
            warm = exchange("127.0.0.1", dns_port, "example.com.", timeout=1)
            # Unbound rotates the addresses of a cached RRset with each query ID.
            same = lambda a: {**a, "records": sorted(a["records"])}
            assert same(warm) == same(verified["example.com."]), (warm, verified["example.com."])
            stop(relay)
            try:
                unavailable = exchange("127.0.0.1", dns_port, "example.net.", timeout=7)
            except socket.timeout:
                unavailable = {"timeout": True}
            else:
                assert unavailable["rcode"] == 2 and not unavailable["records"], unavailable
            assert not (path / "relay.log").stat().st_size, "unexpected relay output"
            return {"success": True, "firewall": control, "cold_dnssec": verified,
                    "private": private, "warm_cache": warm, "relay_down": unavailable,
                    "relay_runtime_log_bytes": (path / "relay.log").stat().st_size,
                    "sha256": {tool: hashlib.sha256(getattr(args, tool).read_bytes()).hexdigest()
                               for tool in ("unbound", "bridge", "relay", "root_ds")}}
        except Exception:
            for file in path.glob("*.log"):
                print(f"{file.name}: {file.read_text(errors='replace')[-2000:]}", file=sys.stderr)
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("unbound", "bridge", "relay", "root-ds"):
        parser.add_argument("--" + tool, type=lambda x: Path(x).resolve(), required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = json.dumps(validate(args), indent=2, sort_keys=True)
    if args.report:
        args.report.write_text(result + "\n")
    print(result)
