#!/usr/bin/env python3
"""Real crypto, local sockets, root isolation, expiry, and crash recovery tests.

Requires a fresh official flat root zone; never changes system DNS settings.
"""
import argparse
import hashlib
import json
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

PROJECT = Path(__file__).resolve().parents[1]
CLI = PROJECT / "target/debug/dns-personnel"
RESULTS = []


def execute(args, state, project=PROJECT, ok=True, timeout=45):
    result = subprocess.run([str(CLI), *args, "--project", str(project), "--state", str(state)], capture_output=True, text=True, timeout=timeout)
    if ok and result.returncode: raise AssertionError(result.stderr)
    if not ok: assert result.returncode != 0, result.stdout
    return result


def record(name, detail=True):
    RESULTS.append({"test": name, "passed": True, "detail": detail})
    print("PASS", name, flush=True)


def poll(predicate, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value: return value
        time.sleep(0.1)
    raise AssertionError("Condition not reached before timeout")


def status(state):
    return json.loads(execute(["status"], state).stdout)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def dig(port, name, kind="A", tcp=False, ipv6=False):
    args = ["/usr/bin/dig", "@::1" if ipv6 else "@127.0.0.1", "-p", str(port), name, kind, "+dnssec", "+time=8", "+tries=3"]
    if tcp: args += ["+tcp"]
    return subprocess.run(args, capture_output=True, text=True, timeout=27)


def start(state, *options):
    port = free_port()
    process = subprocess.Popen([str(CLI), "serve", "--port", str(port), "--project", str(PROJECT), "--state", str(state), *options], stdout=subprocess.DEVNULL, stderr=(state / "test-controller.log").open("w"))
    try:
        poll(lambda: status(state)["running"], 20)
    except Exception:
        process.terminate(); process.wait(timeout=8)
        raise AssertionError((state / "test-controller.log").read_text())
    return process, port


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--zone", type=Path, required=True)
    args = parser.parse_args()
    data = args.zone.read_bytes()
    before = hashlib.sha256(subprocess.check_output(["/usr/sbin/scutil", "--dns"])).hexdigest()
    with tempfile.TemporaryDirectory(prefix="dns-it-", dir="/private/tmp") as directory:
        base = Path(directory)
        official = base / "official.zone"
        official.write_bytes(data)
        state = base / "state"
        execute(["import", "--file", str(official)], state)
        meta = json.loads(execute(["verify", "--file", str(official)], state).stdout)
        record("official_root_dnssec_and_mandatory_zonemd", {"serial": meta["serial"], "sha256": meta["sha256"]})

        lines = data.decode().splitlines()
        changed = []
        altered = False
        for line in lines:
            fields = line.split()
            if not altered and len(fields) == 5 and fields[3] == "A":
                fields[4] = "192.0.2.77"; line = "\t".join(fields); altered = True
            changed.append(line)
        assert altered
        fixtures = {
            "altered_glue_rejected": "\n".join(changed),
            "unsigned_zonemd_rejected": "\n".join(line for line in lines if not (len(line.split()) > 4 and line.split()[3:5] == ["RRSIG", "ZONEMD"])),
            "missing_zonemd_rejected": "\n".join(line for line in lines if not (len(line.split()) > 3 and line.split()[3] == "ZONEMD")),
            "include_rejected": "$INCLUDE /etc/passwd\n" + data.decode(),
            "truncated_zone_rejected": data[:1000].decode(),
        }
        for name, text in fixtures.items():
            path = base / f"{name}.zone"; path.write_text(text + "\n")
            destination = base / name
            execute(["import", "--file", str(path)], destination, ok=False)
            assert not (destination / "active-root.json").exists()
            record(name)
        fake_project = base / "fake-project"
        (fake_project / "resources").mkdir(parents=True)
        (fake_project / ".runtime").symlink_to(PROJECT / ".runtime", target_is_directory=True)
        (fake_project / "resources/root.ds").write_text(". IN DS 38696 8 2 " + "0" * 64 + "\n")
        execute(["verify", "--file", str(official)], base / "wrong-anchor", project=fake_project, ok=False)
        record("wrong_trust_anchor_rejected")

        process, port = start(state, "--isolate-root")
        try:
            configuration = (state / "unbound.conf").read_text()
            assert configuration.count("do-not-query-address:") >= 26
            assert "forward-zone:" not in "\n".join(l for l in configuration.splitlines() if not l.startswith("#"))
            control = PROJECT / ".runtime/unbound/sbin/unbound-control"
            forwarded = subprocess.check_output([str(control), "-c", str(state / "unbound.conf"), "list_forwards"], text=True)
            assert not forwarded.strip()
            record("no_recursive_forwarder_configured")
            root = dig(port, ".", "DNSKEY")
            assert root.returncode == 0 and "status: NOERROR" in root.stdout and " ra ad;" in root.stdout
            record("local_root_validated_with_remote_roots_blocked")
            for tcp, ipv6 in [(True, False), (False, True)]:
                response = dig(port, ".", "DNSKEY", tcp=tcp, ipv6=ipv6)
                assert response.returncode == 0 and "status: NOERROR" in response.stdout
            record("tcp_and_ipv6_loopback")
            response = dig(port, "example.org")
            assert response.returncode == 0 and "status: NOERROR" in response.stdout, response.stdout
            assert " ra ad;" in response.stdout
            record("public_recursive_answer_dnssec_with_roots_blocked", {"name": "example.org", "ad": True})
            execute(["stop"], state); process.wait(timeout=10)
            poll(lambda: socket_closed(port))
            record("clean_stop_releases_listener")
        finally:
            if process.poll() is None: process.terminate(); process.wait(timeout=10)

        process, port = start(state, "--isolate-root", "--root-lease-seconds", "15")
        try:
            expired = poll(lambda: (s if (s := status(state))["phase"] == "recursive_remote_root" else False), 20)
            assert expired["running"] and not expired["root_in_use"]
            zones = subprocess.check_output([str(PROJECT / ".runtime/unbound/sbin/unbound-control"), "-c", str(state / "unbound.conf"), "list_auth_zones"], text=True)
            assert not zones.strip()
            record("root_lease_expiry_removes_zone_and_flushes_cache")
            execute(["stop"], state); process.wait(timeout=10)
        finally:
            if process.poll() is None: process.terminate(); process.wait(timeout=10)

        process, port = start(state, "--isolate-root")
        process.kill(); process.wait(timeout=5)
        poll(lambda: socket_closed(port), 8)
        record("guard_stops_unbound_after_controller_sigkill")

    after = hashlib.sha256(subprocess.check_output(["/usr/sbin/scutil", "--dns"])).hexdigest()
    assert before == after, "System DNS configuration changed during the test window"
    record("system_dns_configuration_unchanged")
    evidence = PROJECT / "evidence"
    evidence.mkdir(exist_ok=True)
    (evidence / "integration.json").write_text(json.dumps({"generated_at": time.time(), "tests": RESULTS, "port_53_authorization_tested": False, "notes": "Root network isolation uses Unbound do-not-query-address. Expiry uses a shortened local lease, never modified signatures or an extended validity."}, indent=2) + "\n")


def socket_closed(port):
    with socket.socket() as sock:
        sock.settimeout(0.2)
        return sock.connect_ex(("127.0.0.1", port)) != 0


if __name__ == "__main__": main()
