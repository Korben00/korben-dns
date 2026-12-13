#!/usr/bin/env python3
"""Exercise the portable controller's HTTPS-independent DNS bootstrap.

Uses real Unbound, DNSSEC, authenticated IPC and root-zone verification on
unprivileged ports. Only the root-download subprocess is fault-injected in a
temporary engine tree. No installed service, system DNS, firewall, certificate
trust, clock or Windows revocation cache is modified. Windows Schannel itself
must also be tested in a disposable Windows VM.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import traceback

from ipc_client import rpc


def save(path, value):
    temporary = path.with_suffix('.new')
    temporary.write_text(json.dumps(value))
    temporary.replace(path)


def free_port():
    with socket.socket() as stream:
        stream.bind(('127.0.0.1', 0))
        return stream.getsockname()[1]


class Fixture:
    def __init__(self, cli, engine, enabled=True, root_state=None):
        self.temporary = tempfile.TemporaryDirectory(prefix='kdboot-')
        self.base = Path(self.temporary.name)
        self.state = self.base / 'state'
        self.state.mkdir()
        self.engine = self.base / 'engine'
        self.engine.mkdir()
        for name in ['.runtime', 'resources']:
            (self.engine / name).symlink_to(engine / name, target_is_directory=True)
        helpers = self.engine / 'helpers'
        helpers.mkdir()
        # Read-only network inspection for a development runtime. A mutation
        # fails loudly, so this harness cannot change the host's DNS by accident.
        (helpers / 'network.py').write_text(
            'import json,sys\n'
            'assert sys.argv[1] == "inspect", "Network mutation in bootstrap test"\n'
            'print(json.dumps({"lan":[],"route":{}}))\n')
        tools = self.engine / 'tools'
        tools.mkdir()
        self.mode = self.base / 'download-mode.json'
        self.marker = self.base / 'download-started'
        save(self.mode, {'fail': True, 'delay': 0})
        # Faults are confined to this subprocess wrapper; production TLS flags
        # and Windows certificate validation are never relaxed.
        (tools / 'curl').write_text(
            '#!/usr/bin/env python3\n'
            'import json,os,sys,time\n'
            'from pathlib import Path\n'
            f'mode=json.loads(Path({str(self.mode)!r}).read_text())\n'
            f'Path({str(self.marker)!r}).write_text("started")\n'
            'time.sleep(mode.get("delay",0))\n'
            'if mode.get("fail",False):\n'
            ' print("http-status:000")\n'
            ' print("curl: (35) schannel: CRYPT_E_REVOCATION_OFFLINE (injected)",file=sys.stderr)\n'
            ' sys.exit(35)\n'
            'os.execv("/usr/bin/curl",["/usr/bin/curl",*sys.argv[1:]])\n')
        (tools / 'curl').chmod(0o755)
        if root_state:
            generation = json.loads((root_state / 'active-root.json').read_text())
            shutil.copy2(root_state / 'active-root.json', self.state / 'active-root.json')
            shutil.copytree(root_state / 'roots' / generation, self.state / 'roots' / generation)
        self.prefs = {'enabled': enabled, 'manage_system_dns': False,
                      'share_lan': False, 'activity_until': 0, 'zones': [],
                      'filtering': {'enabled': False, 'sources': [], 'allow': [], 'block': []}}
        save(self.state / 'preferences.json', self.prefs)
        self.cli = cli
        self.port, self.doh = free_port(), free_port()
        self.log = (self.base / 'controller.log').open('w')
        self.child = subprocess.Popen(
            [cli, 'run', '--project', self.engine, '--state', self.state,
             '--port', str(self.port), '--doh-port', str(self.doh)],
            stdout=self.log, stderr=self.log)

    def status(self):
        return json.loads((self.state / 'status.json').read_text())

    def wait(self, check, seconds=65):
        deadline = time.monotonic() + seconds
        error = None
        while time.monotonic() < deadline:
            assert self.child.poll() is None, (self.base / 'controller.log').read_text()[-2500:]
            try:
                result = check()
                if result:
                    return result
            except (OSError, ValueError, KeyError, AssertionError) as exc:
                error = str(exc)
            time.sleep(.1)
        raise AssertionError('Timed out: ' + str(error) + ' ' + str(self.status()))

    def call(self, request):
        return rpc(self.state / 'control.json', request)

    def probe(self, name='example.com', kind='A'):
        result = subprocess.run(
            [self.cli, 'probe', '--port', str(self.port), '--name', name, '--type', kind],
            capture_output=True, text=True, timeout=12)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    def engine_pid(self):
        # The guard also has the controller as parent. Identify the actual
        # Unbound child by its executable rather than counting processes.
        rows = subprocess.check_output(['ps', '-axo', 'pid=,ppid=,command='], text=True)
        return next(int(row.split(maxsplit=2)[0]) for row in rows.splitlines()
                    if len(row.split(maxsplit=2)) == 3
                    and int(row.split(maxsplit=2)[1]) == self.child.pid
                    and '/sbin/unbound ' in row.split(maxsplit=2)[2])

    def assert_direct(self):
        assert self.status()['running'] and not self.status()['root_in_use']
        assert self.status()['phase'] == 'recursive_remote_root'
        answer = self.probe('.', 'SOA')
        assert answer['rcode'] == 0 and answer['ad'], answer
        answer = self.probe()
        assert answer['rcode'] == 0 and answer['addresses'], answer
        configuration = (self.state / 'unbound.conf').read_text()
        assert 'forward-zone:' not in configuration and 'auth-zone:' not in configuration
        assert 'validator iterator' in configuration

    def close(self):
        if self.child.poll() is None:
            try:
                self.call({'op': 'shutdown'})
                self.child.wait(timeout=20)
            except (OSError, ValueError, AssertionError, subprocess.TimeoutExpired):
                self.child.terminate()
                try:
                    self.child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self.child.kill()
                    self.child.wait()
        self.log.close()
        self.temporary.cleanup()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['engine', 'cli', 'evidence']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    if os.name == 'nt':
        parser.error('Run this Unix harness with native Unbound; qualify Windows SCM separately in a disposable VM.')
    args.engine, args.cli = args.engine.resolve(), args.cli.resolve()
    report = {'passed': [], 'failures': [], 'measurements': {}, 'scope': __doc__}
    fixture = None

    def passed(name):
        report['passed'].append(name)
        print('PASS ' + name, flush=True)

    try:
        fixture = Fixture(args.cli, args.engine)
        started = time.monotonic()
        fixture.wait(lambda: fixture.status()['running'])
        report['measurements']['first_direct_start_seconds'] = round(time.monotonic() - started, 3)
        fixture.wait(lambda: fixture.status().get('last_refresh_error'))
        fixture.assert_direct()
        first_pid = fixture.engine_pid()
        passed('No root cache and injected Schannel error 35 still give real DNSSEC recursion')
        fixture.wait(lambda: fixture.status()['running'] and fixture.marker.exists())
        time.sleep(32)  # Exercise the actual first root-download backoff.
        fixture.assert_direct()
        assert fixture.engine_pid() == first_pid
        passed('Repeated HTTPS failure does not restart or mark healthy direct DNS as failed')

        save(fixture.mode, {'fail': False, 'delay': 0})
        fixture.call({'op': 'refresh_root'})
        fixture.wait(lambda: fixture.status()['root_in_use'], 70)
        assert fixture.status()['running'] and not fixture.status().get('last_refresh_error')
        assert fixture.engine_pid() == first_pid
        answer = fixture.probe('.', 'SOA')
        assert answer['rcode'] == 0 and answer['ad']
        passed('Restored HTTPS promotes a genuinely verified root without replacing the live engine')

        fixture.marker.unlink()
        save(fixture.mode, {'fail': False, 'delay': 5})
        fixture.call({'op': 'refresh_root'})
        fixture.wait(lambda: fixture.marker.exists())
        fixture.call({'op': 'stop'})
        fixture.wait(lambda: fixture.status()['phase'] == 'paused')
        time.sleep(7)
        assert not fixture.status()['running'] and not fixture.status()['root_in_use']
        assert not any('/sbin/unbound ' in row and int(row.split(maxsplit=2)[1]) == fixture.child.pid
                       for row in subprocess.check_output(['ps', '-axo', 'pid=,ppid=,command='], text=True).splitlines()
                       if len(row.split(maxsplit=2)) == 3)
        passed('A root download finishing after Stop cannot resurrect the DNS engine')

        save(fixture.mode, {'fail': True, 'delay': 0})
        fixture.call({'op': 'start'})
        fixture.wait(lambda: fixture.status()['running'])
        assert fixture.status()['root_in_use']
        assert fixture.probe()['rcode'] == 0
        passed('A verified cached root starts normally even when HTTPS fails again')
        fixture.close()
        fixture = None

        fixture = Fixture(args.cli, args.engine, enabled=False)
        fixture.wait(lambda: (fixture.state / 'control.json').exists())
        time.sleep(2)
        assert not fixture.status()['running'] and not fixture.marker.exists()
        passed('Opening in pause neither starts DNS nor downloads the root')
        fixture.call({'op': 'start'})
        fixture.wait(lambda: fixture.status()['running'])
        fixture.assert_direct()
        passed('Explicit activation after paused first launch works with empty root cache and HTTPS failure')
    except Exception as exc:
        report['failures'].append({'message': str(exc), 'trace': traceback.format_exc()})
        if fixture:
            report['failures'][-1]['controller_log'] = (fixture.base / 'controller.log').read_text()[-3000:]
        print('FAIL ' + str(exc), flush=True)
    finally:
        if fixture:
            fixture.close()
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(json.dumps(report, indent=2) + '\n')
    return bool(report['failures'])


if __name__ == '__main__':
    raise SystemExit(main())
