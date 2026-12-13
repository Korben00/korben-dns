#!/usr/bin/env python3
"""Actual controller/Unbound health regressions on disposable high ports.

The injected local zones belong only to the temporary test engine. They model
domain-specific DNS failures; they are not represented as packet loss or a
failure of every public authority. No host DNS, network or trust is changed.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import traceback

from filter_policy_matrix import Authority, question, read_exact
from ipc_client import rpc

PROBES = ['example.com', 'iana.org', 'ripe.net', 'nlnetlabs.nl']
LEGACY_PROBES = ['example.com', 'example.org', 'example.net']
CASES = ['authority', 'single', 'policy', 'outage', 'lifecycle', 'cache', 'late_udp']


class Engine:
    def __init__(self, args, state, late_fixture=False):
        self.args, self.state = args, state
        self.engine, self.cli = args.engine.resolve(), args.cli.resolve()
        self.authority = None
        self.fixture_zone = 'late-udp-fixture.invalid'
        if late_fixture:
            assert os.name != 'nt', 'The isolated checker wrapper currently requires a Unix host'
            self.authority = Authority()
            original = self.engine
            self.engine = state / 'engine'
            self.engine.mkdir()
            (self.engine / 'resources').symlink_to(original / 'resources', target_is_directory=True)
            runtime = self.engine / '.runtime'
            runtime.mkdir()
            for item in (original / '.runtime').iterdir():
                if item.name != 'unbound':
                    (runtime / item.name).symlink_to(item, target_is_directory=item.is_dir())
            root = runtime / 'unbound'
            root.mkdir()
            for item in (original / '.runtime/unbound').iterdir():
                if item.name != 'sbin':
                    (root / item.name).symlink_to(item, target_is_directory=item.is_dir())
            tools = root / 'sbin'
            tools.mkdir()
            for item in (original / '.runtime/unbound/sbin').iterdir():
                if item.name != 'unbound-checkconf':
                    (tools / item.name).symlink_to(item)
            fixture = ('\n# isolated slow-authority fixture\nserver:\n'
                       '    do-not-query-localhost: no\n'
                       '    qname-minimisation: no\n'
                       '    local-zone: "invalid." nodefault\n'
                       '    local-zone: "' + self.fixture_zone + '." transparent\n'
                       '    domain-insecure: "' + self.fixture_zone + '."\n'
                       'stub-zone:\n    name: "' + self.fixture_zone + '."\n'
                       '    stub-addr: 127.0.0.1@' + str(self.authority.port) + '\n'
                       '    stub-first: no\n    stub-prime: no\n')
            checker = tools / 'unbound-checkconf'
            checker.write_text('#!/usr/bin/env python3\nimport os,sys\nfrom pathlib import Path\n'
                               'config=Path(sys.argv[-1])\nbody=config.read_text()\n'
                               'if "# isolated slow-authority fixture" not in body:\n'
                               ' config.write_text(body+' + repr(fixture) + ')\n'
                               'os.execv(' + repr(str(original / '.runtime/unbound/sbin/unbound-checkconf'))
                               + ',["unbound-checkconf",*sys.argv[1:]])\n')
            checker.chmod(0o755)
        self.latencies, self.ipc_errors, self.samples = [], [], []
        self.observations = []
        self.poll_stop, self.fault_stop = threading.Event(), threading.Event()
        self.poller = self.injector = None
        self.queries = 0
        with socket.socket() as free:
            free.bind(('127.0.0.1', 0))
            self.port = free.getsockname()[1]
        generation = json.loads((args.root_state / 'active-root.json').read_text())
        shutil.copy2(args.root_state / 'active-root.json', state / 'active-root.json')
        shutil.copytree(args.root_state / 'roots' / generation, state / 'roots' / generation)
        self.prefs = {'enabled': True, 'share_lan': False, 'manage_system_dns': False,
                      'activity_until': 0,
                      'zones': [{'suffix': 'health-lab', 'records': [{'host': 'nas', 'ip': '192.168.17.8'}]}],
                      'filtering': {'enabled': True, 'sources': [], 'allow': [], 'block': ['||doubleclick.net^']}}
        (state / 'preferences.json').write_text(json.dumps(self.prefs))
        self.control = self.engine / ('tools/unbound-control.exe' if os.name == 'nt'
                                     else '.runtime/unbound/sbin/unbound-control')
        self.log = (state / 'controller.log').open('w')
        command = [self.cli, 'manage' if args.macos else 'run', '--project', self.engine,
                   '--state', state, '--port', str(self.port)]
        if not args.macos:
            # The portable core requires an explicit internal DoH port even
            # though the public UI no longer exposes its legacy endpoint.
            with socket.socket() as free:
                free.bind(('127.0.0.1', 0))
                command.extend(['--doh-port', str(free.getsockname()[1])])
        self.child = subprocess.Popen(command, stdout=self.log, stderr=self.log)

    def status(self):
        return json.loads((self.state / 'status.json').read_text())

    def health(self):
        return self.status().get('health', {})

    def pid(self):
        matches = re.findall(r'unbound(?:\.exe)?\[(\d+):',
                             (self.state / 'unbound.log').read_text(errors='replace'))
        return int(matches[-1]) if matches else None

    def ctl(self, *args):
        result = subprocess.run([self.control, '-c', self.state / 'unbound.conf', *args],
                                capture_output=True, text=True, timeout=6)
        assert result.returncode == 0, result.stdout + result.stderr
        return result.stdout

    def call(self, value):
        began = time.monotonic()
        if self.args.macos:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(5)
                client.connect(str(self.state / 'm.sock'))
                client.sendall(json.dumps(value).encode())
                client.shutdown(socket.SHUT_WR)
                data = b''
                while block := client.recv(65536):
                    data += block
            result = json.loads(data)
            assert 'error' not in result, result
        else:
            result = rpc(self.state / 'control.json', value, timeout=5)
        self.latencies.append(round(time.monotonic() - began, 3))
        return result

    def wait(self, check, seconds=100):
        end, last = time.monotonic() + seconds, None
        while time.monotonic() < end:
            assert self.child.poll() is None, 'Controller exited: ' + self.logs()['controller']
            try:
                value = check()
                if value:
                    return value
            except (OSError, ValueError, KeyError, AssertionError) as error:
                last = str(error)
            time.sleep(.15)
        raise AssertionError('Deadline exceeded: ' + str(last) + ' ' + str(self.status()))

    def query(self, name, kind=1, transport='udp4', timeout=8):
        self.queries += 1
        wire = bytearray(question(name, kind))
        # Ask for DNSSEC data; AD must describe actual validation, never an
        # unsigned local fixture mistaken for authenticated public recursion.
        wire[11] = 1
        wire.extend(bytes.fromhex('00002904d0000080000000'))
        ipv6, tcp = transport.endswith('6'), transport.startswith('tcp')
        with socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET,
                           socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as client:
            client.settimeout(timeout)
            peer = ('::1' if ipv6 else '127.0.0.1', self.port)
            if tcp:
                client.connect(peer)
                client.sendall(struct.pack('!H', len(wire)) + wire)
                size = struct.unpack('!H', read_exact(client, 2))[0]
                data = read_exact(client, size)
            else:
                client.sendto(wire, peer)
                data = client.recv(65535)
        assert len(data) >= 12 and data[:2] == wire[:2], 'Invalid DNS reply'
        return {'rcode': data[3] & 15, 'ad': bool(data[3] & 32),
                'answers': struct.unpack('!H', data[6:8])[0], 'bytes': len(data)}

    def fresh(self, name, transport='udp4'):
        self.ctl('flush_type', name, 'SOA')
        answer = self.query(name, 6, transport)
        assert answer['rcode'] == 0 and answer['ad'] and answer['answers'], answer
        return answer

    def baseline(self):
        health = self.health()
        return {'pid': self.pid(), 'controller': self.status()['controller_pid'],
                'recoveries': health['recoveries'], 'repairs': health['cache_repairs'],
                'checked': health['checked_at']}

    def stable(self, baseline):
        health = self.health()
        assert self.pid() == baseline['pid'] and self.status()['controller_pid'] == baseline['controller']
        assert health['recoveries'] == baseline['recoveries'], health
        assert health['cache_repairs'] == baseline['repairs'], health

    def policy(self):
        self.call({'op': 'configure', 'preferences': self.prefs})

    def reconnect(self):
        old = self.pid()
        self.call({'op': 'reconnect'})
        self.wait(lambda: self.status()['running'] and self.pid() != old, 45)

    def inject(self, names, mode='always_refuse'):
        for name in names:
            self.ctl('local_zone', name.rstrip('.') + '.', mode)

    def remove(self, names):
        for name in names:
            self.ctl('local_zone_remove', name.rstrip('.') + '.')

    def hold(self, names):
        self.fault_stop.clear()
        def repeat():
            while not self.fault_stop.wait(.15):
                for name in names:
                    if self.fault_stop.is_set():
                        return
                    try:
                        self.inject([name])
                    except (AssertionError, OSError, subprocess.TimeoutExpired):
                        pass
        self.injector = threading.Thread(target=repeat, daemon=True)
        self.injector.start()

    def stop_fault(self):
        self.fault_stop.set()
        if self.injector:
            self.injector.join(timeout=10)
            assert not self.injector.is_alive(), 'Fault injector did not stop'
            self.injector = None

    def start_polling(self):
        def inspect():
            while not self.poll_stop.wait(.5):
                try:
                    result = self.call({'op': 'inspect'})
                    self.samples.append(result.get('status', {}).get('health', {}))
                except Exception as error:
                    self.ipc_errors.append(str(error))
                    return
        self.poller = threading.Thread(target=inspect, daemon=True)
        self.poller.start()

    def logs(self):
        def tail(name):
            path = self.state / name
            return path.read_text(errors='replace')[-3500:] if path.exists() else ''
        return {'controller': tail('controller.log'), 'unbound': tail('unbound.log')}

    def close(self):
        self.stop_fault()
        self.poll_stop.set()
        if self.poller:
            self.poller.join(timeout=7)
        if self.child.poll() is None:
            try:
                self.call({'op': 'shutdown'})
                self.child.wait(timeout=20)
            except (OSError, AssertionError, ValueError, subprocess.TimeoutExpired):
                self.child.terminate()
                try:
                    self.child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.child.kill()
                    self.child.wait()
        self.log.close()


def authority(engine, passed):
    baseline = engine.baseline()
    # Model the reported correlated-example incident, not a global outage.
    engine.inject(LEGACY_PROBES, 'always_deny')
    engine.wait(lambda: engine.health()['checked_at'] > baseline['checked']
                and engine.health()['state'] == 'partial')
    engine.stable(baseline)
    checked_names = {probe['name']: probe['result'] for probe in engine.health()['probes']}
    assert checked_names.get('example.com') == 'dns_failure', checked_names
    assert any(value == 'validated' for name, value in checked_names.items() if name not in LEGACY_PROBES)
    for transport in ['udp4', 'tcp4', 'udp6', 'tcp6']:
        engine.fresh('iana.org', transport)
    passed('Failure of all three former example probes does not cause a global restart; unrelated fresh DNS works over IPv4/IPv6 UDP/TCP')
    engine.remove(LEGACY_PROBES)
    engine.wait(lambda: engine.health()['state'] == 'healthy', 90)
    engine.stable(baseline)


def single(engine, passed):
    baseline = engine.baseline()
    engine.inject([PROBES[-1]])
    engine.wait(lambda: engine.health()['checked_at'] > baseline['checked']
                and engine.health()['state'] == 'partial')
    engine.stable(baseline)
    assert any(p['name'] == PROBES[-1] and p['result'] == 'dns_failure' for p in engine.health()['probes'])
    engine.fresh(PROBES[1])
    checked = engine.health()['checked_at']
    engine.wait(lambda: engine.health()['checked_at'] > checked)
    engine.stable(baseline)
    passed('Repeated failure of one independent authority never clears global caches or restarts the working resolver')
    engine.remove([PROBES[-1]])
    engine.wait(lambda: engine.health()['state'] == 'healthy', 90)


def policy(engine, passed):
    url = 'https://lists.example.org/health-fixture.txt'
    folder = engine.state / 'filters'
    folder.mkdir(exist_ok=True)
    path = folder / (hashlib.sha256(url.encode()).hexdigest() + '.json')
    rules = [{'domain': name, 'subtree': True, 'allow': False} for name in [*PROBES, 'nas.health-lab']]
    path.write_text(json.dumps({'url': url, 'updated_at': int(time.time()), 'rules': rules, 'ignored': 0}))
    original = copy.deepcopy(engine.prefs)
    engine.prefs['filtering'] = {'enabled': True, 'sources': [{'name': 'Health fixture', 'url': url, 'enabled': True}],
                                 'allow': [], 'block': []}
    engine.policy()
    # Explicit user reconnection schedules the first monitor check promptly;
    # its one intentional restart is excluded from automatic-recovery counts.
    engine.reconnect()
    baseline = engine.baseline()
    engine.wait(lambda: engine.health()['state'] == 'policy_limited', 45)
    for name in PROBES:
        for transport in ['udp4', 'tcp4']:
            assert engine.query(name, 6, transport)['rcode'] == 3
        assert engine.call({'op': 'check_filter', 'domain': name})['blocked']
    assert engine.query('nas.health-lab')['rcode'] == 0
    engine.stable(baseline)
    passed('A list blocking every health probe is honored without bypass or false outage; private names remain owned by the user')
    engine.prefs['filtering']['allow'] = [PROBES[1]]
    engine.policy()
    engine.reconnect()
    baseline = engine.baseline()
    engine.wait(lambda: engine.health()['state'] == 'healthy', 45)
    assert [p['name'] for p in engine.health()['probes']] == [PROBES[1]]
    engine.fresh(PROBES[1])
    assert engine.query(PROBES[0], 6)['rcode'] == 3
    engine.stable(baseline)
    passed('A manual allow overrides the probe block list and monitoring uses only the authorized authority')
    checked = engine.health()['checked_at']
    engine.inject([PROBES[1]])
    engine.wait(lambda: engine.health()['checked_at'] > checked
                and engine.health()['state'] == 'inconclusive')
    engine.stable(baseline)
    passed('Failure of the only user-authorized probe is inconclusive and cannot trigger a global restart')
    engine.remove([PROBES[1]])
    engine.wait(lambda: engine.health()['state'] == 'healthy', 45)
    # Public suffixes cannot be turned into private overrides. Failed edits
    # must preserve both the running engine and its previous preferences.
    rejected = copy.deepcopy(engine.prefs)
    rejected['zones'] = [{'suffix': 'org', 'records': [{'host': 'iana', 'ip': '192.168.17.9'}]}]
    try:
        engine.call({'op': 'configure', 'preferences': rejected})
    except AssertionError:
        pass
    else:
        raise AssertionError('A public extension was accepted as a private override')
    assert engine.call({'op': 'inspect'})['preferences'] == engine.prefs
    engine.stable(baseline)
    passed('A rejected public/private namespace collision does not damage the working DNS configuration')
    engine.prefs = original
    engine.policy()
    engine.reconnect()
    engine.wait(lambda: engine.health()['state'] == 'healthy', 45)


def outage(engine, passed):
    baseline = engine.baseline()
    engine.inject(PROBES)
    engine.hold(PROBES)
    engine.wait(lambda: engine.health()['recoveries'] == baseline['recoveries'] + 1
                and engine.status()['running'] and engine.pid() != baseline['pid'], 110)
    engine.wait(lambda: engine.health()['state'] == 'degraded', 50)
    assert all(p['result'] == 'dns_failure' for p in engine.health()['probes'])
    after = engine.pid()
    # Two more complete probe rounds must not immediately repeat a restart.
    for _ in range(2):
        checked = engine.health()['checked_at']
        engine.wait(lambda: engine.health()['checked_at'] > checked, 40)
        assert engine.pid() == after
        assert engine.health()['recoveries'] == baseline['recoveries'] + 1
    assert engine.status()['controller_pid'] == baseline['controller']
    assert engine.query('nas.health-lab')['rcode'] == 0
    assert engine.query('doubleclick.net')['rcode'] == 3
    passed('Failure across every independent probe triggers one bounded repair while private DNS and filtering keep working')
    engine.stop_fault()
    engine.remove(PROBES)
    engine.wait(lambda: engine.health()['state'] == 'healthy', 45)
    engine.fresh(PROBES[1])
    assert engine.pid() == after and engine.health()['recoveries'] == baseline['recoveries'] + 1
    assert engine.call({'op': 'inspect'})['preferences'] == engine.prefs
    passed('Network-like failure removal restores fresh DNS without a second restart or loss of saved policy')


def lifecycle(engine, passed):
    # Pause while a timeout-based public check is in flight. Its late failure
    # must not reactivate the resolver or overwrite the saved paused intent.
    # The temporary macOS IPC socket is replaced when entering/leaving Pause.
    # Measure the explicit requests here; continuous sampling remains enabled
    # throughout all fault/recovery cases where the endpoint must stay live.
    engine.poll_stop.set()
    if engine.poller:
        engine.poller.join(timeout=7)
    engine.reconnect()
    engine.inject(PROBES, 'always_deny')
    # Reconnect schedules a monitor check five seconds after engine readiness.
    # Confirm Unbound received the four SOA requests, rather than assuming a
    # sleeping test thread necessarily overlaps the production monitor.
    def soa_count():
        stats = engine.ctl('stats_noreset')
        # Unbound omits zero-valued query-type counters after a fresh start.
        return int(next((line.split('=', 1)[1] for line in stats.splitlines()
                         if line.startswith('num.query.type.SOA=')), '0'))
    before = soa_count()
    engine.wait(lambda: soa_count() >= before + len(PROBES), 20)
    engine.call({'op': 'stop'})
    engine.wait(lambda: engine.status()['phase'] == 'paused', 25)
    last = engine.pid()
    for _ in range(3):
        engine.call({'op': 'reconnect'})
    time.sleep(15)
    assert not engine.status()['running'] and engine.pid() == last
    assert not engine.call({'op': 'inspect'})['preferences']['enabled']
    passed('Pause wins over delayed checks and queued wake requests; DNS never reactivates itself')
    engine.call({'op': 'start'})
    engine.wait(lambda: engine.status()['running'] and engine.pid() != last, 40)
    engine.wait(lambda: engine.health()['state'] == 'healthy', 45)
    engine.fresh(PROBES[1])
    assert engine.query('nas.health-lab')['rcode'] == 0 and engine.query('doubleclick.net')['rcode'] == 3
    # Closing IPC is expected during an explicit Quit, so stop the background
    # responsiveness sampler before asking the controller to release sockets.
    engine.poll_stop.set()
    if engine.poller:
        engine.poller.join(timeout=7)
    engine.call({'op': 'shutdown'})
    engine.child.wait(timeout=20)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind(('127.0.0.1', engine.port))
    with socket.socket() as client:
        client.bind(('127.0.0.1', engine.port))
    passed('Manual restart restores saved policy and Quit releases both local UDP/TCP listeners')


def cache(engine, passed):
    name = PROBES[1]
    assert engine.query(name)['rcode'] == 0

    def entry():
        # Only inspect this disposable engine's fixed test name. Never retain
        # a dump of the installed resolver or of the user's browsing cache.
        entries = []
        for line in engine.ctl('dump_cache').splitlines():
            fields = line.split()
            if len(fields) >= 5 and fields[0].rstrip('.') == name and fields[2:4] == ['IN', 'A']:
                entries.append((int(fields[1]), fields[4]))
        return entries

    before = entry()
    assert before and min(ttl for ttl, _ in before) >= 150, ('Insufficient fixture TTL', before)
    began = time.monotonic()
    checked = engine.health()['checked_at']
    baseline = engine.baseline()
    engine.wait(lambda: engine.health()['checked_at'] > checked
                and any(p['name'] == name and p['result'] == 'validated' for p in engine.health()['probes']), 100)
    after = entry()
    assert after and {address for _, address in after} == {address for _, address in before}
    elapsed = time.monotonic() - began
    old_ttl = min(ttl for ttl, _ in before)
    new_ttl = min(ttl for ttl, _ in after)
    # An ordinary TTL counts down; a refill has a fresh TTL or disappears from
    # the old RRset. Compare before sending another A query to avoid refilling
    # precisely the entry whose preservation is being tested.
    assert old_ttl - elapsed - 5 <= new_ttl <= old_ttl - max(0, elapsed - 5), (before, after, elapsed)
    def hits():
        return int(next(line.split('=', 1)[1] for line in engine.ctl('stats_noreset').splitlines()
                        if line.startswith('total.num.cachehits=')))
    hit_count = hits()
    assert engine.query(name)['rcode'] == 0 and hits() > hit_count
    engine.observations.append({'name': name, 'type': 'A', 'ttl_before': old_ttl,
                                'ttl_after': new_ttl, 'elapsed_seconds': round(elapsed, 3),
                                'cache_hits_before': hit_count, 'cache_hits_after': hits()})
    engine.stable(baseline)
    passed('A fresh SOA monitor probe preserves the same domain A RRset, its decreasing TTL and subsequent cache hits without restarting or clearing caches')


def late_udp(engine, passed):
    authority, zone = engine.authority, engine.fixture_zone
    # This unsigned local authority is intentionally limited to the temporary
    # stub zone. Public DNSSEC validation and the host DNS remain unchanged.
    def discarded():
        return int(next((line.split('=', 1)[1] for line in engine.ctl('stats_noreset').splitlines()
                         if line.startswith('total.num.queries_discard_timeout=')), '0'))
    stop, releaser = threading.Event(), None
    try:
        for index, (transport, kind, delay) in enumerate([
                ('udp4', 1, 2.5), ('udp6', 1, 4),
                ('udp4', 28, 4), ('udp6', 28, 2.5)]):
            name = 'delayed-' + str(index) + '.' + zone
            authority.delay_name = name
            authority.pending.clear()
            authority.release.clear()
            def release_late_answer():
                if authority.pending.wait(5) and not stop.wait(delay):
                    authority.release.set()
            releaser = threading.Thread(target=release_late_answer, daemon=True)
            releaser.start()
            before = discarded()
            began = time.monotonic()
            try:
                reply = engine.query(name, kind, transport, timeout=8)
            except TimeoutError as error:
                # Diagnostic only on the known old failure path. A TCP/cache
                # answer must never turn a failed original UDP query into PASS.
                try:
                    cached = engine.query(name, kind, 'tcp4', timeout=2)
                except OSError:
                    cached = None
                raise AssertionError('A valid authoritative answer delayed beyond 1.9 seconds was silently lost: '
                                     + str({'transport': transport, 'kind': kind,
                                            'authority_received': authority.calls,
                                            'discarded_before': before, 'discarded_after': discarded(),
                                            'subsequent_tcp_answer': cached})) from error
            elapsed = time.monotonic() - began
            assert authority.pending.is_set() and elapsed >= delay - .1, (
                'Delayed fixture was not exercised', elapsed, reply, authority.calls,
                engine.ctl('list_stubs'))
            assert reply['rcode'] == 0 and reply['answers'] > 0, reply
            assert discarded() == before, 'Unbound discarded the delayed UDP client query'
            engine.observations.append({'transport': transport, 'kind': kind,
                                        'authority_delay_seconds': delay, 'elapsed_seconds': round(elapsed, 3),
                                        'discarded_before': before, 'discarded_after': discarded()})
            releaser.join(timeout=2)
            passed('A positive ' + str(kind) + ' answer delayed ' + str(delay)
                   + ' seconds reaches the original ' + transport + ' client without TCP fallback or discard-timeout drops')
    finally:
        stop.set()
        authority.release.set()
        if releaser:
            releaser.join(timeout=7)
        authority.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['engine', 'cli', 'root-state', 'evidence']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--macos', action='store_true')
    parser.add_argument('--case', choices=['all', *CASES], default='all')
    args = parser.parse_args()
    def dns_settings():
        if args.macos:
            return subprocess.check_output(['/usr/sbin/scutil', '--dns'])
        path = Path('/etc/resolv.conf')
        return path.read_bytes() if os.name != 'nt' and path.exists() else None
    before = dns_settings()
    report = {'platform': os.name, 'scope': __doc__, 'probes': PROBES,
              'cli_sha256': hashlib.sha256(args.cli.read_bytes()).hexdigest(),
              'passed': [], 'errors': [], 'cases': [], 'system_dns_unchanged': None}
    selected = CASES if args.case == 'all' else [args.case]
    for name in selected:
        began = time.monotonic()
        with tempfile.TemporaryDirectory(prefix='khs-', dir='/private/tmp' if args.macos else None) as temporary:
            engine = Engine(args, Path(temporary), late_fixture=name == 'late_udp')
            case = {'name': name, 'passed': []}
            def passed(message):
                case['passed'].append(message)
                report['passed'].append(message)
                print('PASS ' + name + ': ' + message, flush=True)
            try:
                if name == 'late_udp':
                    # Transport regression is also runnable with an older
                    # released CLI, independently of its former probe set.
                    engine.wait(lambda: engine.status().get('running'), 45)
                else:
                    engine.wait(lambda: engine.health().get('state') == 'healthy', 60)
                    assert {p['name'] for p in engine.health()['probes']} == set(PROBES), engine.health()
                engine.start_polling()
                globals()[name](engine, passed)
                assert not engine.ipc_errors, engine.ipc_errors
                assert max(engine.latencies, default=0) < 5
                case['last_health'] = engine.health()
            except Exception as error:
                details = {'case': name, 'message': str(error), 'trace': traceback.format_exc(), 'logs': engine.logs()}
                report['errors'].append(details)
                print('FAIL ' + name + ': ' + str(error), flush=True)
            finally:
                engine.close()
                case.update(seconds=round(time.monotonic() - began, 3), queries=engine.queries,
                            max_ipc_seconds=max(engine.latencies, default=0), ipc_errors=engine.ipc_errors,
                            observations=engine.observations)
                report['cases'].append(case)
    if before is not None:
        report['system_dns_unchanged'] = dns_settings() == before
        if not report['system_dns_unchanged']:
            report['errors'].append({'message': 'Host DNS changed during isolated tests'})
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    args.evidence.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'passed': len(report['passed']), 'errors': len(report['errors']), 'cases': selected}), flush=True)
    if report['errors']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
