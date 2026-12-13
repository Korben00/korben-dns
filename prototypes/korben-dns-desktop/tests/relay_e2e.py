#!/usr/bin/env python3
"""Real Unbound -> local bridge -> HTTPS relay -> signed lab authorities.

Run as root in a disposable Linux VM. Creates three anonymous network namespaces
with no default routes. Every address assignment and firewall change stays
inside them; no global routes, DNS, firewall, or trust settings are changed.
Only ephemeral, generated lab keys and synthetic domains are used.
"""
import argparse
from collections import Counter
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


AUTH = {"root": "198.41.0.4", "tld": "192.5.6.30", "zone": "199.43.135.53"}
RELAY_IP = "10.243.18.1"
CLIENT_IP = "10.243.18.2"
TLS_NAME = "relay-dns.lab.invalid"
DNS_PORT = 11553
TLD = "relay-lab."
ZONE = "signed." + TLD


def run(*args, env=None, cwd=None, data=None):
    return subprocess.run(
        [str(arg) for arg in args], env=env, cwd=cwd, input=data, text=True,
        capture_output=True, check=True, timeout=15,
    ).stdout.strip()


def stop(proc):
    if proc.poll() is not None:
        return
    os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=3)


def process(stack, args, log=None, stdin=None, stdout=None, env=None):
    output = stack.enter_context(log.open("wb")) if log else subprocess.DEVNULL
    proc = subprocess.Popen(
        [str(a) for a in args], stdin=stdin or subprocess.DEVNULL,
        stdout=stdout or output, stderr=output, env=env, start_new_session=True,
    )
    stack.callback(stop, proc)
    return proc


def wait_for(check, message, timeout=8):
    deadline = time.monotonic() + timeout
    error = None
    while time.monotonic() < deadline:
        try:
            result = check()
            if result:
                return result
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            error = exc
        time.sleep(.05)
    raise AssertionError(f"{message}: {error or 'timeout'}")


def enter(pid):
    return ("nsenter", "--target", str(pid), "--net", "--")


def namespace(stack):
    holder = process(stack, ("unshare", "--net", "--", "sleep", "180"))
    parent = os.readlink("/proc/self/ns/net")
    wait_for(lambda: os.readlink(f"/proc/{holder.pid}/ns/net") != parent,
             "namespace not isolated")
    run(*enter(holder.pid), "ip", "link", "set", "lo", "up")
    return holder.pid


def setup_network(stack):
    client = namespace(stack)
    relay = namespace(stack)
    authority = namespace(stack)
    rc, rr, ra = enter(client), enter(relay), enter(authority)
    # Create the veth pairs directly inside the isolated namespaces. The VM's
    # default network never sees them. A separate authority namespace means
    # the production relay's self-address protection remains enabled.
    links = (
        (relay, "relay0", RELAY_IP, client, "client0", CLIENT_IP),
        (relay, "auth0", "10.243.19.1", authority, "dns0", "10.243.19.2"),
        (client, "control0", "10.243.20.1", authority, "control1", "10.243.20.2"),
    )
    for a, iface, addr, b, peer, peer_addr in links:
        run(*enter(a), "ip", "link", "add", iface, "type", "veth", "peer",
            "name", peer, "netns", b)
        for pid, dev, ip in ((a, iface, addr), (b, peer, peer_addr)):
            run(*enter(pid), "ip", "address", "add", ip + "/30", "dev", dev)
            run(*enter(pid), "ip", "link", "set", dev, "up")
    for ns in (rc, rr, ra):
        assert not run(*ns, "ip", "route", "show", "default")
        assert not run(*ns, "ip", "-6", "route", "show", "default")
    for ip in AUTH.values():
        run(*ra, "ip", "address", "add", ip + "/32", "dev", "lo")
        run(*rr, "ip", "route", "add", ip + "/32", "via", "10.243.19.2")
        # Deliberately give the client a valid route: the test must prove
        # firewall blocking rather than merely fail for lack of a route.
        run(*rc, "ip", "route", "add", ip + "/32", "via", "10.243.20.2")
    return rc, rr, ra


def firewall(rc):
    run(*rc, "nft", "-f", "-", data=f'''
table inet kdrelay {{
  chain out {{
    type filter hook output priority 0; policy drop;
    meta l4proto {{ tcp, udp }} th dport 53 counter reject comment "direct-dns"
    oifname "lo" accept
    oifname "client0" ip daddr {RELAY_IP} tcp dport 443 counter accept comment "relay-https"
    counter comment "other-egress"
  }}
}}
''')


def counts(rc):
    table = json.loads(run(*rc, "nft", "-j", "list", "table", "inet", "kdrelay"))
    return {
        rule["comment"]: next(x["counter"]["packets"] for x in rule["expr"] if "counter" in x)
        for item in table["nftables"] if (rule := item.get("rule")) and "comment" in rule
    }


def make_zones(stack, path, tools, ra):
    usr = tools / "usr"
    env = dict(os.environ, LD_LIBRARY_PATH=":".join(
        str(p) for p in (usr / "lib").glob("*-linux-gnu")
    ))
    def key(name):
        return run(usr / "bin/ldns-keygen", "-a", "ECDSAP256SHA256", "-k", name,
                   env=env, cwd=path)
    keys = {name: key(name) for name in (".", TLD, ZONE)}
    ds = {name: (path / (k + ".ds")).read_text() for name, k in keys.items()}
    root = AUTH["root"]
    tld = AUTH["tld"]
    zone = AUTH["zone"]
    # A signed TXT RR larger than the advertised UDP limit. The HTTPS
    # bridge must retry TCP at the relay instead of returning truncation.
    long_txt = " ".join('"' + chr(97 + i) * 200 + '"' for i in range(10))
    zone_data = [
        (".", root, "ns0.", f'''
{TLD} IN NS ns.{TLD}
ns.{TLD} IN A {tld}
{ds[TLD]}
'''),
        (TLD, tld, "ns." + TLD, f'''
{ZONE} IN NS ns.{ZONE}
ns.{ZONE} IN A {zone}
{ds[ZONE]}
'''),
        (ZONE, zone, "ns." + ZONE, f'''
www.{ZONE} IN A 203.0.113.101
www.{ZONE} IN AAAA 2001:db8::101
alias.{ZONE} IN CNAME www.{ZONE}
big.{ZONE} IN TXT {long_txt}
bogus.{ZONE} IN A 203.0.113.102
offline.{ZONE} IN A 203.0.113.103
'''),
    ]
    for idx, (name, ip, ns, extra) in enumerate(zone_data):
        unsigned = path / f"{idx}.zone"
        signed = path / f"{idx}.signed"
        unsigned.write_text(f'''
$ORIGIN {name}
$TTL 600
@ IN SOA {ns} hostmaster.invalid. 1 60 60 3600 600
@ IN NS {ns}
{ns} IN A {ip}
{extra}
''')
        run(usr / "bin/ldns-signzone", "-f", signed, unsigned, keys[name], cwd=path, env=env)
        if name == ZONE:
            # Leave the original RRSIG in place but change exactly one A RR.
            text = signed.read_text()
            assert text.count("203.0.113.102") == 1
            signed.write_text(text.replace("203.0.113.102", "203.0.113.199"))
        conf = path / f"nsd-{idx}.conf"
        conf.write_text(f'''
server:
    ip-address: {ip}@53
    do-ip6: no
    database: ""
    chroot: ""
    username: ""
    pidfile: "{path}/nsd-{idx}.pid"
    xfrdfile: "{path}/nsd-{idx}.xfrd"
    zonelistfile: "{path}/nsd-{idx}.list"
    zonesdir: "{path}"
remote-control:
    control-enable: no
zone:
    name: "{name}"
    zonefile: "{signed}"
''')
        process(stack, (*ra, usr / "sbin/nsd", "-d", "-c", conf),
                log=path / f"nsd-{idx}.log", env=env)
    anchor = path / "root.ds"
    anchor.write_text(ds["."])
    hints = path / "root.hints"
    hints.write_text(f". 600 IN NS ns0.\nns0. 600 IN A {root}\n")
    return anchor, hints


def read_name(packet, offset):
    seen = set()
    labels, end = [], None
    while True:
        if offset in seen or offset >= len(packet) or len(seen) >= 128:
            raise ValueError("invalid DNS name")
        seen.add(offset)
        n = packet[offset]
        offset += 1
        if n == 0:
            return ".".join(labels).lower() + ".", end or offset
        if n & 192 == 192:
            end = end or offset + 1
            offset = (n & 63) << 8 | packet[offset]
        elif n <= 63 and offset + n <= len(packet):
            labels.append(packet[offset:offset+n].decode("ascii"))
            offset += n
        else:
            raise ValueError("invalid DNS label")


def exchange(ip, port, name, kind=1, tcp=False, timeout=8, cd=False):
    ident = secrets.randbits(16)
    labels = b"".join(bytes([len(x)]) + x.encode("ascii")
                      for x in name.rstrip(".").split(".") if x)
    flags = 0x0130 if cd else 0x0120  # RD, AD interest, optional CD
    wire = (struct.pack("!6H", ident, flags, 1, 0, 0, 1) + labels + b"\0" +
            struct.pack("!HH", kind, 1) + bytes.fromhex("00002904d0000080000000"))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((ip, port))
        if tcp:
            sock.sendall(struct.pack("!H", len(wire)) + wire)
            with sock.makefile("rb") as src:
                packet = src.read(struct.unpack("!H", src.read(2))[0])
        else:
            sock.send(wire)
            packet = sock.recv(65535)
    got, flags, qd, an, _, _ = struct.unpack_from("!6H", packet)
    assert got == ident and qd == 1 and flags & 0x8000
    _, off = read_name(packet, 12)
    off += 4
    records = []
    for _ in range(an):
        owner, off = read_name(packet, off)
        rrtype, _, _, length = struct.unpack_from("!HHIH", packet, off)
        off += 10
        if rrtype in (1, 28):
            records.append(str(ipaddress.ip_address(packet[off:off+length])))
        elif rrtype == 5:
            records.append(read_name(packet, off)[0])
        elif rrtype == 16:
            txt = []
            start, end = off, off + length
            while start < end:
                part = packet[start]
                start += 1
                assert start + part <= end
                txt.append(packet[start:start+part].decode("ascii"))
                start += part
            records.append("".join(txt))
        off += length
    return {"rcode": flags & 15, "ad": bool(flags & 32),
            "aa": bool(flags & 1024), "answers": an, "records": records}


def capture(path):
    # This process lives only in the isolated relay namespace. Capture counts
    # on its private authority link, without preserving packets.
    counts = Counter()
    alive = True
    def finish(*_):
        nonlocal alive
        alive = False
    signal.signal(signal.SIGTERM, finish)
    def write():
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(dict(counts), sort_keys=True))
        temp.replace(path)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)) as sock:
        sock.bind(("auth0", 0))
        sock.settimeout(.15)
        write()
        while alive:
            try:
                pkt, address = sock.recvfrom(65535)
                if address[2] != 4 or len(pkt) < 42 or pkt[12:14] != b"\x08\x00":
                    continue
                ihl, proto = (pkt[14] & 15) * 4, pkt[23]
                dst = socket.inet_ntoa(pkt[30:34])
                off = 14 + ihl
                if dst not in AUTH.values() or struct.unpack_from("!H", pkt, off + 2)[0] != 53:
                    continue
                if proto == 6:
                    off += (pkt[off+12] >> 4) * 4
                    if len(pkt) < off + 14:
                        continue
                    length = struct.unpack_from("!H", pkt, off)[0]
                    msg = pkt[off+2:off+2+length]
                    if len(msg) != length:
                        continue
                elif proto == 17:
                    msg = pkt[off+8:]
                else:
                    continue
                if len(msg) < 17 or msg[2] & 128:
                    continue
                name, end = read_name(msg, 12)
                kind = struct.unpack_from("!H", msg, end)[0]
                transport = "TCP" if proto == 6 else "UDP"
                counts[f"{dst}|{transport}|{name}|{kind}"] += 1
            except socket.timeout:
                write()
            except (IndexError, ValueError, struct.error):
                continue
    write()


def ns_query(ns, ip, port, name, kind=1, tcp=False, timeout=8, cd=False):
    return json.loads(run(*ns, sys.executable, __file__, "--query", ip, port, name,
                          kind, int(tcp), timeout, int(cd)))


def validate(args):
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        raise SystemExit("Run inside a disposable Linux VM as root.")
    with tempfile.TemporaryDirectory(prefix="kdrelay-e2e-") as temp, ExitStack() as stack:
        path = Path(temp)
        rc, rr, ra = setup_network(stack)
        anchor, hints = make_zones(stack, path, args.tools, ra)
        root_probe = wait_for(
            lambda: ns_query(rr, AUTH["root"], 53, ".", 2, timeout=.3),
            "lab authority not ready",
        )
        assert root_probe["aa"] and root_probe["answers"] > 0
        for tcp in (False, True):
            assert ns_query(rc, AUTH["root"], 53, ".", 2, tcp=tcp, timeout=.5)["aa"]
        firewall(rc)
        for tcp in (False, True):
            try:
                ns_query(rc, AUTH["root"], 53, ".", 2, tcp=tcp, timeout=.6)
            except subprocess.CalledProcessError:
                pass
            else:
                raise AssertionError("client direct port 53 was not blocked")
        blocked = counts(rc)["direct-dns"]
        assert blocked >= 2, "firewall did not observe both negative controls"
        print("PASS: actual UDP and TCP/53 negative controls inside client namespace", flush=True)

        cert = path / "cert.pem"
        key = path / "key.pem"
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", 1, "-subj", f"/CN={TLS_NAME}", "-addext",
            f"subjectAltName=DNS:{TLS_NAME}", "-keyout", key, "-out", cert)
        token = secrets.token_hex(32)
        token_path = path / "token.hex"
        with os.fdopen(os.open(token_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as out:
            out.write(token + "\n")
        relay = process(stack, (*rr, args.relay, "serve", "--listen", RELAY_IP + ":443",
                                "--cert", cert, "--key", key, "--token-file", token_path,
                                "--allow", ",".join(AUTH.values())), log=path / "relay.log")
        capture_path = path / "counts.json"
        process(stack, (*rr, sys.executable, __file__, "--capture", capture_path),
                log=path / "capture.log")
        wait_for(capture_path.is_file, "capture not ready")
        bridge = process(stack, (*rc, args.bridge), log=path / "bridge.log",
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        bridge.stdin.write((json.dumps({"url": f"https://{TLS_NAME}",
                                        "bootstrap_ip": RELAY_IP, "token": token,
                                        "ca_file": str(cert)}) + "\n").encode())
        bridge.stdin.flush()
        assert select.select([bridge.stdout], [], [], 8)[0], "bridge readiness timeout"
        receipt = bridge.stdout.readline(256).decode("ascii", errors="replace").strip()
        match = re.fullmatch(r"PORT ([1-9][0-9]{0,4}) ([a-fA-F0-9]{64})", receipt)
        assert match and int(match[1]) < 65536, "invalid bridge readiness receipt"

        conf = path / "unbound.conf"
        conf.write_text(f'''
server:
    username: ""
    chroot: ""
    directory: "{path}"
    pidfile: "{path}/unbound.pid"
    use-syslog: no
    interface: 127.0.0.1
    port: {DNS_PORT}
    do-ip6: no
    do-not-query-localhost: yes
    root-hints: "{hints}"
    trust-anchor-file: "{anchor}"
    module-config: "validator iterator"
    val-permissive-mode: no
    qname-minimisation: yes
    local-zone: "private.lan-lab." static
    local-data: "device.private.lan-lab. IN A 192.0.2.8"
''')
        env = dict(os.environ, KORBEN_RELAY_PORT=match[1], KORBEN_RELAY_TOKEN=match[2])
        engine = process(stack, (*rc, args.unbound, "-d", "-c", conf),
                         log=path / "unbound.log", env=env)
        try:
            wait_for(lambda: ns_query(rc, "127.0.0.1", DNS_PORT, "device.private.lan-lab.",
                                     timeout=.25)["rcode"] == 0, "Unbound not ready")
            assert engine.poll() is None and relay.poll() is None
            good = ns_query(rc, "127.0.0.1", DNS_PORT, "www." + ZONE)
            assert good["rcode"] == 0 and good["ad"] and good["records"] == ["203.0.113.101"], good
            v6 = ns_query(rc, "127.0.0.1", DNS_PORT, "www." + ZONE, 28)
            assert v6["rcode"] == 0 and v6["ad"] and v6["records"] == ["2001:db8::101"], v6
            alias = ns_query(rc, "127.0.0.1", DNS_PORT, "alias." + ZONE)
            assert alias["rcode"] == 0 and alias["ad"] and "203.0.113.101" in alias["records"], alias
            big = ns_query(rc, "127.0.0.1", DNS_PORT, "big." + ZONE, 16, tcp=True)
            assert big["rcode"] == 0 and big["ad"], big
            assert big["records"] == ["".join(chr(97 + i) * 200 for i in range(10))]
            bad = ns_query(rc, "127.0.0.1", DNS_PORT, "bogus." + ZONE)
            assert bad["rcode"] == 2 and not bad["ad"] and not bad["records"], bad
            raw = ns_query(rc, "127.0.0.1", DNS_PORT, "bogus." + ZONE, cd=True)
            assert raw["rcode"] == 0 and not raw["ad"] and raw["records"] == ["203.0.113.199"], raw
            time.sleep(.35)
            observed = json.loads(capture_path.read_text())
            assert all(any(k.startswith(ip + "|") for k in observed) for ip in AUTH.values()), observed
            dnskeys = {k.split("|")[2] for k in observed if k.endswith("|48")}
            assert {".", TLD, ZONE} <= dnskeys, dnskeys
            assert not any("private.lan-lab." in k for k in observed), observed
            assert all(observed.get(f"{AUTH['zone']}|{t}|big.{ZONE}|16", 0) >= 1
                       for t in ("UDP", "TCP")), observed
            warm = ns_query(rc, "127.0.0.1", DNS_PORT, "www." + ZONE)
            assert warm == good
            time.sleep(.35)
            assert json.loads(capture_path.read_text()) == observed, "warm cache sent more queries"
            active = counts(rc)
            assert active["direct-dns"] == blocked and active["relay-https"] > 0, active
            print("PASS: cold DNSSEC chain, UDP truncation retried in TCP, bogus rejected, warm cache, private name not forwarded", flush=True)

            stop(relay)
            try:
                failed = ns_query(rc, "127.0.0.1", DNS_PORT, "offline." + ZONE, timeout=5)
            except subprocess.CalledProcessError:
                failed = {"timeout": True}
            else:
                assert failed["rcode"] == 2 and not failed["records"], failed
            final = counts(rc)
            assert final["direct-dns"] == blocked, final
            assert not (path / "relay.log").stat().st_size, "unexpected relay output"
            print("PASS: relay failure does not fall back to direct port 53", flush=True)
            return {"success": True, "dnssec_a": good, "dnssec_aaaa": v6, "alias": alias,
                    "truncated_udp_retry_tcp": {"ad": big["ad"], "txt_bytes": len(big["records"][0])},
                    "bogus": bad, "bogus_check_disabled": raw, "relay_down": failed,
                    "warm_cache_no_upstream": True, "authoritative_capture": observed,
                    "negative_control_direct_53_packets": blocked,
                    "active_firewall_counters": active, "final_firewall_counters": final,
                    "relay_runtime_log_bytes": (path / "relay.log").stat().st_size}
        except Exception:
            # These logs only contain test process messages and synthetic names.
            for name in ("unbound.log", "bridge.log", "relay.log", "capture.log",
                         "nsd-0.log", "nsd-1.log", "nsd-2.log"):
                file = path / name
                if file.exists():
                    print(f"{name}: {file.read_text(errors='replace')[-2000:]}", file=sys.stderr)
            raise


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--capture":
        capture(Path(sys.argv[2]))
    elif len(sys.argv) > 1 and sys.argv[1] == "--query":
        ip, port, name, kind, tcp, timeout, cd = sys.argv[2:]
        print(json.dumps(exchange(ip, int(port), name, int(kind), bool(int(tcp)),
                                  float(timeout), bool(int(cd)))))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        for tool in ("unbound", "bridge", "relay", "tools"):
            parser.add_argument("--" + tool, type=lambda x: Path(x).resolve(), required=True)
        parser.add_argument("--report", type=Path)
        args = parser.parse_args()
        result = json.dumps(validate(args), indent=2, sort_keys=True)
        if args.report:
            args.report.write_text(result + "\n")
        print(result)


if __name__ == "__main__":
    main()
