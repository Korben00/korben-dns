#!/usr/bin/env python3
"""Real authoritative transport regressions on disposable loopback ports.

The Rust driver exists only in a ``cargo test`` binary. It runs the production
health monitor with loopback diagnostic targets. Six raw DNS proxies forward
packets to real authorities; their UDP and TCP paths can fail independently.
DNSSEC validation still uses the authentic root and ordinary public chains.
No host DNS, firewall, routes, certificates or production target is changed.

This exercises the actual monitor and Unbound, not a complete installed service
or a physical mobile network. A route-change case injects the monitor's event;
it does not claim to change the computer's real route.
"""
import argparse
from collections import Counter
import concurrent.futures
import errno
import hashlib
import json
import os
from pathlib import Path
import queue
import socket
import struct
import subprocess
import tempfile
import threading
import time
import traceback

HEALTH_NAMES = ["example.com", "iana.org", "ripe.net", "nlnetlabs.nl"]
DIRECT_AUTHORITIES = {"com": "192.5.6.30", "org": "199.19.56.1"}
CASES = ["normal", "udp_blocked", "udp_refused", "both_blocked", "both_refused", "rollback", "cancel_trial",
         "tcp_blocked_udp_works", "tcp_udp_probe_loss", "udp_trial_rollback", "udp_trial_cancel"]
SYMMETRY_CASES = ["udp_trial_rollback", "udp_trial_cancel"]


def read_exact(stream, length):
    chunks = bytearray()
    while len(chunks) < length:
        chunk = stream.recv(length - len(chunks))
        if not chunk:
            raise OSError("DNS stream closed")
        chunks.extend(chunk)
    return bytes(chunks)


def read_name(packet, offset):
    labels, resume, visited = [], None, set()
    while True:
        if offset >= len(packet) or offset in visited or len(visited) >= 128:
            raise ValueError("Invalid DNS name")
        visited.add(offset)
        size = packet[offset]
        offset += 1
        if size & 0xC0 == 0xC0:
            if offset >= len(packet):
                raise ValueError("Truncated DNS pointer")
            if resume is None:
                resume = offset + 1
            offset = ((size & 63) << 8) | packet[offset]
        elif size == 0:
            return ".".join(labels) or ".", resume or offset
        elif size <= 63 and offset + size <= len(packet):
            labels.append(packet[offset:offset + size].decode("ascii").lower())
            offset += size
        else:
            raise ValueError("Invalid DNS label")


def parse(packet):
    if len(packet) < 12:
        raise ValueError("Truncated DNS packet")
    _, flags, questions, answers, authority, additional = struct.unpack("!6H", packet[:12])
    offset = 12
    for _ in range(questions):
        _, offset = read_name(packet, offset)
        offset += 4
    records = []
    for index in range(answers + authority + additional):
        owner, offset = read_name(packet, offset)
        kind, dns_class, ttl, size = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        end = offset + size
        if end > len(packet):
            raise ValueError("Truncated DNS record")
        value = None
        if kind == 1 and size == 4:
            value = socket.inet_ntop(socket.AF_INET, packet[offset:end])
        elif kind == 28 and size == 16:
            value = socket.inet_ntop(socket.AF_INET6, packet[offset:end])
        elif kind in (2, 5):
            value, _ = read_name(packet, offset)
        records.append({"name": owner, "type": kind, "ttl": ttl, "value": value,
                        "section": "answer" if index < answers else
                                   "authority" if index < answers + authority else "additional"})
        offset = end
    return {"rcode": flags & 15, "ad": bool(flags & 32), "aa": bool(flags & 1024),
            "truncated": bool(flags & 512), "answers": answers, "records": records}


def question(name, kind):
    transaction = int.from_bytes(os.urandom(2), "big")
    labels = b"" if name == "." else b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split("."))
    return (struct.pack("!6H", transaction, 0x0120, 1, 0, 0, 1) + labels + b"\0" +
            struct.pack("!HH", kind, 1) + bytes.fromhex("00002904d0000080000000"))


def query(port, name, kind=1, family="ipv4", timeout=15):
    packet = question(name, kind)
    address = ("::1" if family == "ipv6" else "127.0.0.1", port)
    af = socket.AF_INET6 if family == "ipv6" else socket.AF_INET
    start = time.monotonic()
    with socket.socket(af, socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        client.connect(address)
        client.send(packet)
        reply = client.recv(65535)
    if reply[:2] != packet[:2]:
        raise ValueError("DNS transaction mismatch")
    result = parse(reply)
    if result["truncated"]:
        with socket.socket(af, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            client.connect(address)
            client.sendall(struct.pack("!H", len(packet)) + packet)
            reply = read_exact(client, struct.unpack("!H", read_exact(client, 2))[0])
        if reply[:2] != packet[:2]:
            raise ValueError("DNS transaction mismatch")
        result = parse(reply)
    result["elapsed_ms"] = round((time.monotonic() - start) * 1000)
    return result


def refused_reply(packet):
    """A complete matching DNS refusal, not a closed TCP socket or timeout."""
    _, end = read_name(packet, 12)
    flags = 0x8005 | (struct.unpack("!H", packet[2:4])[0] & 0x0100)
    return packet[:2] + struct.pack("!5H", flags, 1, 0, 0, 0) + packet[12:end + 4]


class AuthorityProxy:
    """Forward authoritative DNS bytes unmodified; never resolve recursively."""
    def __init__(self, name, upstream):
        self.name, self.upstream = name, upstream
        self.udp_enabled = self.tcp_enabled = True
        self.udp_refused = self.tcp_refused = False
        self.udp_probe_drops = self.udp_deliberate_drops = 0
        self.udp_calls = self.tcp_calls = 0
        self.tcp_connections = 0
        self.stop = threading.Event()
        # UDP's ephemeral allocator does not know about occupied TCP ports.
        # Reserve both sockets before exposing this proxy and retry the pair if
        # another isolated case already owns that number in the other protocol.
        for _ in range(32):
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.tcp = socket.socket()
            self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                self.tcp.bind(("127.0.0.1", 0))
                self.tcp.listen()
                self.port = self.tcp.getsockname()[1]
                self.udp.bind(("127.0.0.1", self.port))
                break
            except OSError as error:
                self.udp.close()
                self.tcp.close()
                if error.errno != errno.EADDRINUSE:
                    raise
        else:
            raise OSError(errno.EADDRINUSE, "No free paired loopback DNS port")
        self.udp.settimeout(.2)
        self.tcp.settimeout(.2)
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=16)
        self.threads = [threading.Thread(target=fn, daemon=True) for fn in (self.udp_loop, self.tcp_loop)]
        for thread in self.threads:
            thread.start()

    def udp_loop(self):
        while not self.stop.is_set():
            try:
                packet, peer = self.udp.recvfrom(65535)
                self.udp_calls += 1
                if self.udp_probe_drops:
                    name, end = read_name(packet, 12)
                    kind = struct.unpack("!H", packet[end:end + 2])[0]
                    if name == self.name and kind == 48:
                        self.udp_probe_drops -= 1
                        self.udp_deliberate_drops += 1
                        continue
                if self.udp_refused:
                    # Model an interception/filter returning an unusable DNS
                    # refusal rather than silently dropping the datagram.
                    self.udp.sendto(refused_reply(packet), peer)
                elif self.udp_enabled:
                    self.pool.submit(self.udp_exchange, packet, peer)
            except socket.timeout:
                pass
            except OSError:
                return

    def udp_exchange(self, packet, peer):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as remote:
                remote.settimeout(3)
                remote.connect((self.upstream, 53))
                remote.send(packet)
                reply = remote.recv(65535)
            if self.udp_enabled and not self.stop.is_set():
                self.udp.sendto(reply, peer)
        except OSError:
            pass

    def tcp_loop(self):
        while not self.stop.is_set():
            try:
                connection, _ = self.tcp.accept()
                self.tcp_connections += 1
                self.pool.submit(self.tcp_exchange, connection)
            except socket.timeout:
                pass
            except OSError:
                return

    def tcp_exchange(self, connection):
        with connection:
            try:
                connection.settimeout(.5)
                while not self.stop.is_set():
                    try:
                        size = read_exact(connection, 2)
                    except socket.timeout:
                        continue
                    packet = read_exact(connection, struct.unpack("!H", size)[0])
                    self.tcp_calls += 1
                    if not self.tcp_enabled:
                        # A TCP connection can succeed while DNS bytes vanish.
                        # Keep reading without replying until the client times
                        # out; a mere successful handshake is not usable DNS.
                        continue
                    if self.tcp_refused:
                        refusal = refused_reply(packet)
                        connection.sendall(struct.pack("!H", len(refusal)) + refusal)
                        continue
                    with socket.create_connection((self.upstream, 53), timeout=3) as remote:
                        remote.settimeout(3)
                        remote.sendall(size + packet)
                        length = read_exact(remote, 2)
                        reply = read_exact(remote, struct.unpack("!H", length)[0])
                    if self.tcp_enabled:
                        connection.sendall(length + reply)
            except OSError:
                pass

    def counts(self):
        return {"name": self.name, "upstream": self.upstream,
                "udp": self.udp_calls, "tcp": self.tcp_calls,
                "udp_deliberate_dnskey_drops": self.udp_deliberate_drops,
                "tcp_connections": self.tcp_connections}

    def close(self):
        self.stop.set()
        self.udp.close()
        self.tcp.close()
        for thread in self.threads:
            thread.join(timeout=1)
        self.pool.shutdown(wait=True, cancel_futures=True)


class Driver:
    def __init__(self, args, state):
        self.sha256 = hashlib.sha256(args.driver.read_bytes()).hexdigest()
        self.operations = Counter()
        environment = dict(os.environ, KORBEN_DNS_UPSTREAM_LAB=str(state),
                           KORBEN_DNS_UPSTREAM_ENGINE=str(args.engine.resolve()))
        self.child = subprocess.Popen(
            [str(args.driver.resolve()), "--exact", "health::tests::upstream_transport_driver", "--ignored", "--nocapture"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=environment)
        self.lines, self.errors = queue.Queue(), []
        self.reader = threading.Thread(target=self.read_stdout, daemon=True)
        self.reader.start()
        self.stderr = threading.Thread(target=self.read_stderr, daemon=True)
        self.stderr.start()

    def read_stdout(self):
        for line in self.child.stdout:
            if "KDNS_UPSTREAM " in line:
                self.lines.put(line.split("KDNS_UPSTREAM ", 1)[1])
        self.lines.put(None)

    def read_stderr(self):
        for line in self.child.stderr:
            self.errors.append(line.rstrip())

    def call(self, operation, **values):
        self.operations[operation] += 1
        self.child.stdin.write(json.dumps(dict(op=operation, **values)) + "\n")
        self.child.stdin.flush()
        line = self.lines.get(timeout=45)
        if line is None:
            raise AssertionError("Test driver exited: " + "\n".join(self.errors[-20:]))
        answer = json.loads(line)
        if "error" in answer:
            raise AssertionError(answer["error"])
        return answer

    def close(self):
        if self.child.poll() is None:
            try:
                self.call("quit")
                self.child.wait(timeout=5)
            except (OSError, AssertionError, subprocess.TimeoutExpired, queue.Empty):
                self.child.terminate()
                self.child.wait(timeout=5)
        self.reader.join(timeout=1)
        self.stderr.join(timeout=1)


class Lab:
    def __init__(self, args, state):
        self.args, self.state = args, state
        self.proxies, self.child = [], None
        self.driver = None
        self.log = None
        self.driver = Driver(args, state)
        self.config = state / "unbound.conf"
        self.log = (state / "unbound.log").open("w")
        self.port = self.free_port()
        self.engine = args.engine.resolve()
        suffix = ".exe" if os.name == "nt" else ""
        self.unbound = self.engine / (".runtime/unbound/sbin/unbound" + suffix)
        self.control = self.unbound.with_name("unbound-control" + suffix)
        generation = json.loads((args.root_state / "active-root.json").read_text())
        self.root_file = args.root_state.resolve() / "roots" / generation / "root.zone"
        self.observations, self.restarts, self.timings = [], 0, {}
        preferences = {"enabled": True, "share_lan": False, "manage_system_dns": False,
                       "activity_until": 0, "zones": [],
                       "filtering": {"enabled": False, "sources": [], "allow": [], "block": []}}
        (state / "preferences.json").write_text(json.dumps(preferences))
        rendered = self.driver.call("render", port=self.port, root_file=str(self.root_file))
        self.compiled_version = rendered.get("version")
        self.base = rendered["config"]
        # The shared portable core normally uses mutual TLS for control. This
        # test-only listener uses a private Unix socket (or ephemeral Windows
        # loopback port), so no test certificate is installed on the computer.
        endpoint = ('    control-interface: "127.0.0.1"\n    control-port: ' + str(self.free_port())
                    if os.name == "nt" else '    control-interface: ' + json.dumps(str(state / "u.sock")))
        start = self.base.index("remote-control:\n")
        end = self.base.find("\nauth-zone:", start)
        assert end > start, "Authentic root auth-zone missing"
        self.base = self.base[:start] + "remote-control:\n    control-enable: yes\n" + endpoint + "\n    control-use-cert: no\n" + self.base[end:]
        self.control_configuration = "remote-control:\n    control-enable: yes\n" + endpoint + "\n    control-use-cert: no\n"
        self.start(self.base)
        # Resolve the authoritative endpoints through this private recursive
        # Unbound instance. No system/public recursive resolver bootstraps us.
        children = {}
        for name in HEALTH_NAMES:
            nameservers = query(self.port, name, 2)
            assert nameservers["rcode"] == 0, nameservers
            names = [r["value"] for r in nameservers["records"]
                     if r["type"] == 2 and r["section"] == "answer"]
            for nameserver in names:
                addresses = query(self.port, nameserver, 1)
                candidates = [r["value"] for r in addresses["records"]
                              if r["type"] == 1 and r["section"] == "answer"]
                if candidates:
                    children[name] = candidates[0]
                    break
            assert name in children, "No IPv4 authoritative endpoint for " + name
        self.stop_engine()
        for name, address in {**DIRECT_AUTHORITIES, **children}.items():
            # Keep each completed proxy reachable for cleanup if a later
            # fixture fails to initialize.
            self.proxies.append(AuthorityProxy(name, address))
        extras = ('\nserver:\n    do-not-query-localhost: no\n'
                  '    local-zone: "nas.transport-lab." static\n'
                  '    local-data: "nas.transport-lab. 60 IN A 192.168.17.8"\n')
        for proxy in self.proxies:
            extras += ('\nstub-zone:\n    name: ' + json.dumps(proxy.name + ".") +
                       '\n    stub-addr: 127.0.0.1@' + str(proxy.port) +
                       '\n    stub-first: no\n    stub-prime: no\n')
        self.fixture = extras
        self.start(self.base + extras)
        direct = [{"name": p.name, "address": "127.0.0.1:" + str(p.port)}
                  for p in self.proxies if p.name in DIRECT_AUTHORITIES]
        self.driver.call("init", port=self.port, authorities=direct)
        self.initial_pid = self.child.pid

    @staticmethod
    def free_port():
        for _ in range(32):
            with socket.socket() as client, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
                client.bind(("127.0.0.1", 0))
                port = client.getsockname()[1]
                try:
                    datagram.bind(("127.0.0.1", port))
                    return port
                except OSError as error:
                    if error.errno != errno.EADDRINUSE:
                        raise
        raise OSError(errno.EADDRINUSE, "No free paired loopback DNS port")

    def ctl(self, *arguments):
        result = subprocess.run([str(self.control), "-c", str(self.config), *arguments],
                                text=True, capture_output=True, timeout=6)
        assert result.returncode == 0, result.stdout + result.stderr
        return result.stdout.strip()

    def start(self, config):
        self.config.write_text(config)
        self.child = subprocess.Popen([str(self.unbound), "-d", "-c", str(self.config)],
                                      stdout=self.log, stderr=self.log)
        end = time.monotonic() + 12
        while time.monotonic() < end:
            assert self.child.poll() is None, (self.state / "unbound.log").read_text()
            try:
                self.ctl("status")
                return
            except (AssertionError, subprocess.TimeoutExpired):
                time.sleep(.1)
        raise AssertionError("Unbound did not start")

    def stop_engine(self):
        if self.child and self.child.poll() is None:
            try:
                self.ctl("stop")
                self.child.wait(timeout=5)
            except (AssertionError, subprocess.TimeoutExpired):
                self.child.terminate()
                self.child.wait(timeout=5)

    def tick(self):
        assert self.child.poll() is None, "Unbound exited unexpectedly"
        result = self.driver.call("tick")
        result["actual_tcp_upstream"] = self.ctl("get_option", "tcp-upstream")
        self.restarts += int(result.get("restart_requested", False))
        self.observations.append(result)
        return result

    def wait(self, predicate, timeout=100):
        end, last = time.monotonic() + timeout, None
        while time.monotonic() < end:
            last = self.tick()
            if predicate(last):
                return last
            time.sleep(.1)
        raise AssertionError("Monitor deadline exceeded: " + json.dumps(last))

    def paths(self, udp=True, tcp=True, names=None):
        for proxy in self.proxies:
            if names is None or proxy.name in names:
                proxy.udp_enabled, proxy.tcp_enabled = udp, tcp
                proxy.udp_refused = proxy.tcp_refused = False

    def reconfigure(self):
        self.driver.call("reconfigured")
        config = self.driver.call("render", port=self.port, root_file=str(self.root_file))["config"]
        start = config.index("remote-control:\n")
        end = config.find("\nauth-zone:", start)
        assert end > start
        self.config.write_text(config[:start] + self.control_configuration + config[end:] + self.fixture)
        self.ctl("fast_reload")

    def same_engine(self):
        assert self.child.pid == self.initial_pid and self.child.poll() is None

    def close(self):
        if self.child:
            self.stop_engine()
        if self.driver:
            self.driver.close()
        for proxy in self.proxies:
            proxy.close()
        if self.log:
            self.log.close()


def mode(value):
    return value.get("upstream_mode", value.get("health", {}).get("upstream_mode", "udp"))


def positive(answer):
    assert answer["rcode"] == 0 and answer["ad"] and answer["answers"], answer


def ttl(answer, name, kind=1):
    return next(r["ttl"] for r in answer["records"] if r["name"] == name and r["type"] == kind)


def aged_cache(answer, name, before, warmed_at):
    positive(answer)
    elapsed = int(time.monotonic() - warmed_at)
    assert before > elapsed + 3, "Fixture TTL expired before cache preservation could be checked"
    remaining = ttl(answer, name)
    assert max(0, before - elapsed - 2) <= remaining <= before - max(1, elapsed - 2), {
        "before": before, "remaining": remaining, "elapsed": elapsed}


def scenario(lab, case):
    passed = []
    def mark(text):
        passed.append(text)
        print("PASS " + case + ": " + text, flush=True)
    lab.driver.call("check_now")
    healthy = lab.wait(lambda result: result["health"]["state"] == "healthy")
    assert mode(healthy) == "udp"
    lab.same_engine()
    assert lab.restarts == 0
    mark("A healthy UDP path stays in UDP mode")
    if case == "normal":
        for family in ("ipv4", "ipv6"):
            positive(query(lab.port, "ripe.net", 1, family))
            positive(query(lab.port, "ripe.net", 28, family))
        mark("IPv4 and IPv6 local clients retain validated A and AAAA answers")
        return passed
    warm = query(lab.port, "nlnetlabs.nl", 1)
    positive(warm)
    before = ttl(warm, "nlnetlabs.nl")
    warmed_at = time.monotonic()
    child_connections = sum(p.tcp_connections for p in lab.proxies if p.name in HEALTH_NAMES)
    # Keep a warm record outside every health SOA. The monitor may clear failed
    # or bogus answers, but must preserve this independently validated A RRset.
    lab.paths(udp=False, tcp=case != "both_blocked")
    if case in ("udp_refused", "both_refused"):
        for proxy in lab.proxies:
            proxy.udp_refused = True
            if case == "both_refused":
                proxy.tcp_refused = True
    if case == "rollback":
        # Direct TLD probes can reach TCP, but the four delegated authorities
        # cannot. A TCP socket is insufficient evidence of working recursion.
        lab.paths(udp=False, tcp=False, names=HEALTH_NAMES)
    lab.driver.call("check_now")
    if case == "cancel_trial":
        lab.wait(lambda result: result["health"].get("upstream_mode") == "tcp" and
                 not result["health"].get("upstream_verified") and result["actual_tcp_upstream"] == "yes",
                 timeout=125)
        lab.driver.call("reconfigured")
        cancelled = lab.wait(lambda result: result["actual_tcp_upstream"] == "no" and
                             (result["health"].get("upstream_attempt_reason") or "").endswith("_TRIAL_CANCELLED_BY_RECONFIGURATION"),
                             timeout=15)
        assert mode(cancelled) == "udp" and lab.restarts == 0, cancelled
        aged_cache(query(lab.port, "nlnetlabs.nl", 1), "nlnetlabs.nl", before, warmed_at)
        lab.paths(udp=True, tcp=True)
        lab.driver.call("check_now")
        lab.wait(lambda result: result["health"]["state"] == "healthy" and mode(result) == "udp")
        lab.same_engine()
        assert lab.restarts == 0
        mark("Reconfiguration cancels a provisional TCP trial, restores UDP and preserves positive cache")
        return passed
    if case in ("both_blocked", "both_refused"):
        expected = "AUTHORITATIVE_DNS_REFUSED" if case == "both_refused" else "AUTHORITATIVE_DNS_UNREACHABLE"
        failed = lab.wait(lambda result: result["health"]["state"] == "degraded" and
                          result["health"].get("network_failure") == expected, timeout=125)
        assert mode(failed) == "udp" and failed["actual_tcp_upstream"] == "no", failed
        assert lab.restarts == 0, lab.restarts
        mark("Complete authoritative " + ("UDP/TCP REFUSED replies" if case == "both_refused" else
             "UDP/TCP failure") + " are identified as " + expected)
        start = time.monotonic()
        while time.monotonic() - start < 20:
            result = lab.tick()
            assert result["health"]["state"] != "healthy", result
            assert result["health"].get("network_failure") == expected, result
            assert lab.restarts == 0, lab.restarts
            time.sleep(.2)
        aged_cache(query(lab.port, "nlnetlabs.nl", 1), "nlnetlabs.nl", before, warmed_at)
        for family in ("ipv4", "ipv6"):
            private = query(lab.port, "nas.transport-lab", 1, family)
            assert private["rcode"] == 0 and any(r["value"] == "192.168.17.8" for r in private["records"]), private
        lab.same_engine()
        mark("A blocked network causes no false healthy result or engine restart; validated cache and private names remain usable")
        # Restore packet forwarding at precisely the same proxy addresses and
        # ports. Do not inject a route event, restart or immediate-check request:
        # ordinary production checks must notice recovery on their own.
        operations_before = dict(lab.driver.operations)
        addresses_before = [(proxy.name, proxy.port, proxy.upstream) for proxy in lab.proxies]
        lab.paths(udp=True, tcp=True)
        path_restored_at = time.monotonic()
        returned = lab.wait(lambda result: result["health"]["state"] == "healthy" and
                            result["health"].get("network_failure") is None, timeout=100)
        lab.timings["same_path_automatic_recovery_seconds"] = round(time.monotonic() - path_restored_at, 3)
        for operation in ("check_now", "transport_check_now", "network_changed", "engine_changed", "reconfigured"):
            assert lab.driver.operations[operation] == operations_before.get(operation, 0), operation
        assert addresses_before == [(proxy.name, proxy.port, proxy.upstream) for proxy in lab.proxies]
        assert mode(returned) == "udp" and returned["actual_tcp_upstream"] == "no", returned
        assert returned["health"]["recoveries"] == 0 and lab.restarts == 0, returned
        aged_cache(query(lab.port, "nlnetlabs.nl", 1), "nlnetlabs.nl", before, warmed_at)
        for family in ("ipv4", "ipv6"):
            positive(query(lab.port, "iana.org", 6, family))
        lab.same_engine()
        mark("Fresh DNSSEC resolution recovers automatically when the same network path returns, without an event or process replacement")
        return passed
    if case == "rollback":
        failed = lab.wait(lambda result: result["health"]["state"] == "degraded" and
                          (mode(result) == "udp" and
                           result["actual_tcp_upstream"] == "no" and
                           sum(p.tcp_connections for p in lab.proxies if p.name in HEALTH_NAMES) > child_connections),
                          timeout=125)
        assert mode(failed) == "udp", failed
        start = time.monotonic()
        while time.monotonic() - start < 20:
            result = lab.tick()
            assert result["health"]["state"] != "healthy", result
            time.sleep(.2)
        assert lab.restarts <= 1, lab.restarts
        cached = query(lab.port, "nlnetlabs.nl", 1)
        aged_cache(cached, "nlnetlabs.nl", before, warmed_at)
        lab.same_engine()
        mark("TCP reachability without fresh validated delegated answers rolls back to UDP")
        return passed
    recovered = lab.wait(lambda result: result["health"]["state"] == "healthy" and mode(result) == "tcp", timeout=125)
    assert recovered["health"]["recoveries"] == 0 and lab.restarts == 0, recovered
    lab.same_engine()
    assert sum(proxy.tcp_calls for proxy in lab.proxies) > 0
    cached = query(lab.port, "nlnetlabs.nl", 1)
    aged_cache(cached, "nlnetlabs.nl", before, warmed_at)
    assert cached["elapsed_ms"] < 100, cached
    mark(("Unusable UDP REFUSED replies" if case == "udp_refused" else "UDP blackholes") +
         " recover through authoritative TCP without replacing Unbound or clearing positive cache")
    for family in ("ipv4", "ipv6"):
        for name in HEALTH_NAMES:
            positive(query(lab.port, name, 6, family))
        positive(query(lab.port, "ripe.net", 28, family))
    private = query(lab.port, "nas.transport-lab", 1)
    assert private["rcode"] == 0 and any(r["value"] == "192.168.17.8" for r in private["records"])
    mark("Public DNSSEC, local UDP over both families, AAAA records and private names survive the switch")
    lab.reconfigure()
    assert lab.ctl("get_option", "tcp-upstream") == "yes"
    lab.driver.call("check_now")
    reloaded = lab.wait(lambda result: result["health"]["state"] == "healthy" and mode(result) == "tcp")
    assert reloaded["health"]["recoveries"] == 0 and lab.restarts == 0
    lab.same_engine()
    mark("An ordinary configuration reload preserves the verified TCP transport and the same process")
    if case in SYMMETRY_CASES:
        lab.paths(udp=True, tcp=False)
        if case == "udp_trial_rollback":
            # UDP reaches both measured parent zones, but the delegated
            # authorities remain unreachable through either transport.
            lab.paths(udp=False, tcp=False, names=HEALTH_NAMES)
        lab.driver.call("check_now")
        lab.wait(lambda result: result["health"].get("upstream_mode") == "udp" and
                 not result["health"].get("upstream_verified") and result["actual_tcp_upstream"] == "no",
                 timeout=125)
        if case == "udp_trial_cancel":
            lab.driver.call("reconfigured")
        restored = lab.wait(lambda result: mode(result) == "tcp" and result["actual_tcp_upstream"] == "yes" and
                            result["health"]["state"] != "healthy" and
                            (result["health"].get("upstream_attempt_reason") or "").endswith(
                                "_TRIAL_CANCELLED_BY_RECONFIGURATION" if case == "udp_trial_cancel" else
                                "_RECURSION_NOT_CONFIRMED"), timeout=90)
        assert lab.restarts <= 1 and restored["upstream_mode"] == "tcp", restored
        aged_cache(query(lab.port, "nlnetlabs.nl", 1), "nlnetlabs.nl", before, warmed_at)
        # Restore only the previously verified TCP path. A new healthy status
        # must come from signed fresh responses through that restored mode.
        lab.paths(udp=False, tcp=True)
        lab.driver.call("check_now")
        lab.wait(lambda result: result["health"]["state"] == "healthy" and mode(result) == "tcp")
        for family in ("ipv4", "ipv6"):
            positive(query(lab.port, "iana.org", 6, family))
        lab.same_engine()
        assert "tcp-upstream: yes" in lab.driver.call("render", port=lab.port, root_file=str(lab.root_file))["config"]
        mark(("A cancelled" if case == "udp_trial_cancel" else "A failed") +
             " provisional UDP trial restores the previously verified TCP mode and preserves positive cache")
        return passed
    if case in ("tcp_blocked_udp_works", "tcp_udp_probe_loss"):
        previous_udp = sum(proxy.udp_calls for proxy in lab.proxies)
        lab.paths(udp=True, tcp=False)
        if case == "tcp_udp_probe_loss":
            next(proxy for proxy in lab.proxies if proxy.name == "org").udp_probe_drops = 1
        # Schedule a normal health check only. The previously unused UDP
        # direction must remain eligible under the real production cooldown.
        lab.driver.call("check_now")
        returned = lab.wait(lambda result: result["health"]["state"] == "healthy" and
                            mode(result) == "udp" and result["actual_tcp_upstream"] == "no", timeout=125)
        assert returned["health"]["recoveries"] == 0 and lab.restarts == 0
        assert sum(proxy.udp_calls for proxy in lab.proxies) > previous_udp
        if case == "tcp_udp_probe_loss":
            assert sum(proxy.udp_deliberate_drops for proxy in lab.proxies) == 1
            partial_measurement = False
            for observation in lab.observations:
                probes = (observation["health"].get("upstream_observations") or {}).get("probes", [])
                partial_measurement |= (any(probe["name"] == "com" and probe["transport"] == "udp"
                    and probe["response_received"] and probe.get("rcode") == 0 for probe in probes)
                    and any(probe["name"] == "org" and probe["transport"] == "udp"
                        and probe.get("error") == "diagnostic UDP timeout" for probe in probes))
            assert partial_measurement, "The deliberately lost DNSKEY request was not the authority measurement"
            assert returned["health"]["upstream_attempts"] >= 3, returned
            mark("One missing authority diagnostic response is remeasured promptly without a restart or a five-minute transport cooldown")
        aged_cache(query(lab.port, "nlnetlabs.nl", 1), "nlnetlabs.nl", before, warmed_at)
        for family in ("ipv4", "ipv6"):
            positive(query(lab.port, "iana.org", 6, family))
        lab.same_engine()
        mark("TCP failure with working UDP recovers to verified UDP without a route event or process replacement")
        return passed
    lab.paths(udp=True, tcp=True)
    lab.driver.call("network_changed")
    lab.driver.call("check_now")
    returned = lab.wait(lambda result: result["health"]["state"] == "healthy" and mode(result) == "udp", timeout=90)
    assert returned["health"]["recoveries"] == 0 and lab.restarts == 0
    lab.same_engine()
    mark("A simulated new-network event restores UDP after the UDP path returns")
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True, help="Rust cargo-test binary, never a release CLI")
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--root-state", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--case", choices=CASES + ["all", "symmetry"], default="all")
    args = parser.parse_args()
    prototypes = Path(__file__).resolve().parents[2]
    source_files = [prototypes / "dns-personnel-macos/src" / name
                    for name in ("health.rs", "config.rs", "network_diagnostics.rs")]
    source_files.append(Path(__file__).resolve())
    def source_hashes():
        return {str(path.relative_to(prototypes)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in source_files}
    initial_hashes = source_hashes()
    initial_driver_hash = hashlib.sha256(args.driver.read_bytes()).hexdigest()
    version = json.loads((prototypes / "korben-dns-version.json").read_text())
    results, errors = [], []
    before = subprocess.check_output(["/usr/sbin/scutil", "--dns"]) if __import__("sys").platform == "darwin" else None
    selected = CASES if args.case == "all" else SYMMETRY_CASES if args.case == "symmetry" else [args.case]
    for case in selected:
        lab = None
        with tempfile.TemporaryDirectory(prefix="kdut-", dir="/private/tmp" if before is not None else None) as temporary:
            state = Path(temporary)
            try:
                # Retain the partly initialized object too, so a bootstrap or
                # assertion failure still terminates every disposable process.
                lab = Lab.__new__(Lab)
                lab.__init__(args, state)
                checks = scenario(lab, case)
                results.append({"case": case, "passed": checks, "initial_pid": lab.initial_pid,
                                "final_pid": lab.child.pid, "restart_requests": lab.restarts,
                                "compiled_version": lab.compiled_version, "driver_sha256": lab.driver.sha256,
                                "driver_operation_counts": dict(lab.driver.operations),
                                "timings": lab.timings,
                                "proxies": [proxy.counts() for proxy in lab.proxies],
                                "last_monitor": lab.observations[-1]})
            except Exception as error:
                errors.append({"case": case, "error": str(error), "traceback": traceback.format_exc(),
                               "restart_requests": lab.restarts if lab and hasattr(lab, "restarts") else None,
                               "recent_monitor": lab.observations[-8:] if lab and hasattr(lab, "observations") else [],
                               "proxies": [proxy.counts() for proxy in lab.proxies] if lab else [],
                               "unbound_log": (state / "unbound.log").read_text(errors="replace")[-6000:]
                                              if (state / "unbound.log").exists() else ""})
                print(traceback.format_exc(), flush=True)
            finally:
                if lab:
                    lab.close()
    if before is not None:
        assert subprocess.check_output(["/usr/sbin/scutil", "--dns"]) == before, "Host DNS changed during test"
    final_hashes = source_hashes()
    report = {"scope": __doc__, "source_version": version,
              "source_sha256_at_start": initial_hashes, "source_sha256_at_end": final_hashes,
              "source_stable_during_run": initial_hashes == final_hashes,
              "driver_sha256_at_start": initial_driver_hash,
              "driver_sha256_at_end": hashlib.sha256(args.driver.read_bytes()).hexdigest(),
              "unbound_sha256": hashlib.sha256((args.engine / ".runtime/unbound/sbin" /
                  ("unbound.exe" if os.name == "nt" else "unbound")).read_bytes()).hexdigest(),
              "cases": results, "errors": errors, "host_dns_unchanged": before is not None}
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    args.evidence.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report), flush=True)
    if errors:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
