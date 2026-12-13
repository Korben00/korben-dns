#!/usr/bin/env python3
"""Exercise warm-cache continuity, verified root refresh and real prefetch/TTL.

Only temporary high-port resolvers are used; system DNS and keychains are untouched.
The deterministic authority is an isolated unsigned fixture, never production config.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import signal
import socket
import statistics
import struct
import subprocess
import tempfile
import threading
import time
import tomllib

PROJECT = Path(__file__).resolve().parents[1]
CLI = PROJECT / "target/debug/dns-personnel"
CONTROL = PROJECT / ".runtime/unbound/sbin/unbound-control"
RESULTS = []


def run(args, state):
    r = subprocess.run([str(CLI), *args, "--project", str(PROJECT), "--state", str(state)], capture_output=True, text=True, timeout=35)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def poll(fn, seconds=25):
    end = time.monotonic() + seconds
    last_error = None
    while time.monotonic() < end:
        try:
            value = fn()
            if value:
                return value
        except (AssertionError, OSError) as error:
            last_error = error
        time.sleep(.1)
    raise AssertionError(f"Condition timed out: {last_error}")


def record(name, detail=True):
    RESULTS.append({"test": name, "passed": True, "detail": detail})
    print("PASS", name, flush=True)


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def control(state, *args):
    return subprocess.check_output([str(CONTROL), "-c", str(state / "unbound.conf"), *args], text=True, timeout=5)


def wire_query(dns_port, name):
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
    request = struct.pack("!6H", 789, 0x0120, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        start = time.perf_counter()
        s.sendto(request, ("127.0.0.1", dns_port))
        data, _ = s.recvfrom(65535)
        elapsed = (time.perf_counter() - start) * 1000
    assert data[:2] == request[:2] and data[2] & 0x80 and not data[3] & 15, data.hex()
    return data, elapsed


def terminate(process):
    if process.poll() is None:
        process.send_signal(signal.SIGTERM)
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


class Authority:
    def __init__(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(.1)
        self.port = self.socket.getsockname()[1]
        self.count = Counter()
        self.address = "192.0.2.10"
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.done.is_set():
            try:
                request, peer = self.socket.recvfrom(4096)
            except socket.timeout:
                continue
            position, labels = 12, []
            while request[position]:
                length = request[position]
                labels.append(request[position + 1:position + 1 + length].decode())
                position += length + 1
            name = ".".join(labels)
            kind = struct.unpack_from("!H", request, position + 1)[0]
            self.count[(name, kind)] += 1
            question = request[12:position + 5]
            # Fixed authority delay makes the cold/warm contrast reproducible.
            time.sleep(.12)
            ttl = 2 if name.startswith("expire.") else 20
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(self.address)
            header = request[:2] + struct.pack("!5H", 0x8400, 1, 1 if kind == 1 else 0, 0, 0)
            self.socket.sendto(header + question + (answer if kind == 1 else b""), peer)

    def close(self):
        self.done.set()
        self.thread.join(timeout=2)
        self.socket.close()


def deterministic_prefetch(base):
    state = base / "controlled"
    state.mkdir(mode=0o700)
    authority = Authority()
    dns_port = port()
    config = f"""server:
    interface: 127.0.0.1@{dns_port}
    username: ""
    chroot: ""
    directory: "{state}"
    pidfile: "{state}/unbound.pid"
    use-syslog: no
    do-daemonize: no
    prefetch: yes
    prefetch-key: yes
    serve-expired: no
    extended-statistics: yes
    do-not-query-localhost: no
    domain-insecure: "speed.test."
    local-zone: "test." transparent
remote-control:
    control-enable: yes
    control-interface: "{state}/u.sock"
    control-use-cert: no
stub-zone:
    name: "speed.test."
    stub-addr: 127.0.0.1@{authority.port}
"""
    (state / "unbound.conf").write_text(config)
    with (state / "test.log").open("w") as log:
        process = subprocess.Popen([str(PROJECT / ".runtime/unbound/sbin/unbound"), "-d", "-c", str(state / "unbound.conf")], stdout=log, stderr=log)
    try:
        poll(lambda: (state / "u.sock").exists())
        _, cold = wire_query(dns_port, "popular.speed.test")
        started = time.monotonic()
        count = authority.count[("popular.speed.test", 1)]
        warm = [wire_query(dns_port, "popular.speed.test")[1] for _ in range(20)]
        assert authority.count[("popular.speed.test", 1)] == count
        assert cold > 100 and statistics.median(warm) < cold / 5, (cold, warm)
        record("controlled_cold_and_warm_latency", {"authority_delay_ms": 120, "first_ms": cold, "warm_median_ms": statistics.median(warm), "warm_p95_ms": sorted(warm)[18], "samples": len(warm)})
        first, _ = wire_query(dns_port, "expire.speed.test")
        assert socket.inet_aton("192.0.2.10") in first
        authority.address = "192.0.2.11"
        time.sleep(2.2)
        after, _ = wire_query(dns_port, "expire.speed.test")
        assert socket.inet_aton("192.0.2.11") in after
        record("ttl_expiry_fetches_new_data_without_serving_stale")
        remaining = 18.1 - (time.monotonic() - started)
        if remaining > 0:
            time.sleep(remaining)
        _, elapsed = wire_query(dns_port, "popular.speed.test")
        poll(lambda: authority.count[("popular.speed.test", 1)] > count, 3)
        poll(lambda: re.search(r"total.num.prefetch=[1-9]", control(state, "stats_noreset")), 3)
        assert elapsed < cold / 2, elapsed
        # Wait for the delayed refresh, then prove the cache contains new data.
        poll(lambda: socket.inet_aton("192.0.2.11") in wire_query(dns_port, "popular.speed.test")[0], 3)
        record("late_ttl_hit_returns_immediately_and_refreshes_in_background", {"client_ms": elapsed})
    finally:
        terminate(process)
        authority.close()


def managed_continuity(base, zone):
    state = base / "managed"
    run(["import", "--file", str(zone)], state)
    dns_port = port()
    with (state / "test.log").open("w") as log:
        process = subprocess.Popen([str(CLI), "manage", "--port", str(dns_port), "--project", str(PROJECT), "--state", str(state)], stdout=log, stderr=log)
    try:
        poll(lambda: run(["status"], state)["running"])
        def refresh():
            old = run(["status"], state)["root"]["verified_at"]
            time.sleep(1.05)
            run(["refresh-root"], state)
            return poll(lambda: (s if (s := run(["status"], state))["root"]["verified_at"] > old else False), 30)
        # First fetch allows the online root to have advanced since the fixture.
        refresh()
        initial = run(["status"], state)
        native_pid = re.search(r"\(pid (\d+)\)", control(state, "status")).group(1)
        prefs = run(["inspect"], state)["preferences"]
        prefs["activity_until"] = int(time.time()) + 300
        def configure():
            file = state / "preferences-test.json"
            file.write_text(json.dumps(prefs))
            run(["configure", "--file", str(file)], state)
        configure()
        control(state, "flush", "example.org")
        public = run(["probe", "--port", str(dns_port), "--name", "example.org"], state)
        assert "status: NOERROR" in public["output"] and " ad;" in public["output"], public
        assert isinstance(public["duration_ms"], int)
        poll(lambda: any(e["domain"] == "example.org" and e["source"] == "recursive" for e in run(["inspect"], state)["activity"]))
        run(["probe", "--port", str(dns_port), "--name", "example.org"], state)
        poll(lambda: any(e["domain"] == "example.org" and e["source"] == "cache_or_local" for e in run(["inspect"], state)["activity"]))
        prefs["zones"] = [{"suffix": "private-test", "records": [{"host": "nas", "ip": "192.168.1.10"}]}]
        configure()
        poll(lambda: socket.inet_aton("192.168.1.10") in wire_query(dns_port, "nas.private-test")[0])
        assert re.search(r"\(pid (\d+)\)", control(state, "status")).group(1) == native_pid
        assert "example.org." in control(state, "cache_lookup", "example.org")
        wire_query(dns_port, "example.org")
        prefs["zones"][0]["records"][0]["ip"] = "192.168.1.11"
        configure()
        poll(lambda: socket.inet_aton("192.168.1.11") in wire_query(dns_port, "nas.private-test")[0])
        assert "example.org." in control(state, "cache_lookup", "example.org")
        prefs["zones"] = []
        configure()
        poll(lambda: "private-test." not in control(state, "list_local_zones"))
        assert "example.org." in control(state, "cache_lookup", "example.org")
        record("private_zone_add_edit_remove_preserve_public_cache_and_engine_pid")
        new = refresh()
        assert new["root"]["sha256"] == initial["root"]["sha256"], "Root changed during test; repeat in a stable root interval"
        assert "example.org." in control(state, "cache_lookup", "example.org")
        assert re.search(r"\(pid (\d+)\)", control(state, "status")).group(1) == native_pid
        record("fresh_dnssec_zonemd_check_of_identical_root_preserves_public_cache")
        entries = run(["inspect"], state)["activity"]
        assert all(e["duration_ms"] is not None and e["duration_ms"] >= 0 for e in entries), entries
        assert any(e["domain"] == "example.org" and e["source"] == "recursive" for e in entries), entries
        assert any(e["domain"] == "example.org" and e["source"] == "cache_or_local" for e in entries), entries
        record("actual_reply_events_distinguish_recursion_from_immediate_answers_with_duration")
        assert not any("example.org" in f.read_text() for f in state.glob("*.log"))
        record("observed_domains_not_written_to_logs")
    finally:
        terminate(process)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--zone", type=Path, required=True)
    args = parser.parse_args()
    before = hashlib.sha256(subprocess.check_output(["/usr/sbin/scutil", "--dns"])).hexdigest()
    with tempfile.TemporaryDirectory(prefix="dns-speed-", dir="/private/tmp") as directory:
        base = Path(directory)
        deterministic_prefetch(base)
        managed_continuity(base, args.zone)
    assert before == hashlib.sha256(subprocess.check_output(["/usr/sbin/scutil", "--dns"])).hexdigest()
    record("system_dns_unchanged")
    version = tomllib.loads((PROJECT / "Cargo.toml").read_text())["package"]["version"]
    (PROJECT / "evidence/performance-integration.json").write_text(json.dumps({"version": version, "generated_at": time.time(), "tests": RESULTS, "limitations": "Controlled latency fixture is unsigned test-only data with 120 ms authority delay. It is not a prediction of public Internet cold resolution or a before/after benchmark."}, indent=2) + "\n")


if __name__ == "__main__":
    main()
