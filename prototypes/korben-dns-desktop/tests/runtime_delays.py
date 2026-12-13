#!/usr/bin/env python3
"""macOS production runtime fault tests on isolated, unprivileged DNS ports.

Uses the real controller, Unbound, DNSSEC and authenticated root downloads.
No installed service, system DNS, host clock, firewall or certificate changes.
Process suspension below is not a physical Mac sleep/wake test.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import traceback

from filter_policy_matrix import question


def atomic_json(path, value):
    temporary = path.with_suffix('.new')
    temporary.write_text(json.dumps(value))
    temporary.replace(path)


def live(pid):
    result = subprocess.run(['ps', '-o', 'stat=', '-p', str(pid)], capture_output=True, text=True)
    return result.returncode == 0 and result.stdout.strip() and not result.stdout.lstrip().startswith('Z')


class Fixture:
    def __init__(self, args, lease=None, logging=False):
        self.args = args
        self.temporary = tempfile.TemporaryDirectory(prefix='kdr-', dir='/private/tmp')
        self.state = Path(self.temporary.name)
        self.original = args.engine.resolve()
        self.cli = args.cli.resolve()
        self.engine = self.state / 'engine'
        tools = self.engine / '.runtime/unbound/sbin'
        tools.mkdir(parents=True)
        self.flag = self.state / 'delays.json'
        for name in ['ldns', 'deps']:
            (self.engine / '.runtime' / name).symlink_to(self.original / '.runtime' / name)
        (self.engine / 'resources').symlink_to(self.original / 'resources')
        (tools / 'unbound').symlink_to(self.original / '.runtime/unbound/sbin/unbound')
        # Delay queues are consumed before sleeping, including when capture()
        # kills the wrapper. The next retry therefore has a deterministic delay.
        wrapper = '''#!/usr/bin/env python3
import fcntl,json,os,sys,time
from pathlib import Path
flag=Path(FLAG)
tool=Path(sys.argv[0]).name
key=sys.argv[3] if tool=="unbound-control" and len(sys.argv)>3 else tool
delay=0
# Several health controls can run concurrently. Pop a delay while holding a
# fixture-local lock, then release it before waiting or invoking the tool.
with flag.with_suffix(".lock").open("a") as lock:
 fcntl.flock(lock,fcntl.LOCK_EX)
 if flag.exists():
  info=json.loads(flag.read_text())
  queue=info.get(key,[])
  if queue:
   delay=queue.pop(0)
   temporary=flag.with_suffix(".next-"+str(os.getpid()))
   temporary.write_text(json.dumps(info));temporary.replace(flag)
 fcntl.flock(lock,fcntl.LOCK_UN)
if delay:time.sleep(delay)
actual=Path(ORIGINAL)/".runtime/unbound/sbin"/tool
os.execv(str(actual),[str(actual),*sys.argv[1:]])
'''.replace('FLAG', repr(str(self.flag))).replace('ORIGINAL', repr(str(self.original)))
        for name in ['unbound-control', 'unbound-checkconf']:
            path = tools / name
            path.write_text(wrapper)
            path.chmod(0o755)
        generation = json.loads((args.root_state / 'active-root.json').read_text())
        shutil.copy2(args.root_state / 'active-root.json', self.state / 'active-root.json')
        shutil.copytree(args.root_state / 'roots' / generation, self.state / 'roots' / generation)
        self.preferences = {
            'enabled': True, 'manage_system_dns': False, 'share_lan': False,
            'activity_until': int(time.time()) + 300 if logging else 0,
            'zones': [{'suffix': 'runtime-lab', 'records': [{'host': 'nas', 'ip': '192.168.17.8'}]}],
            'filtering': {'enabled': True, 'sources': [], 'allow': [], 'block': ['||doubleclick.net^']},
        }
        atomic_json(self.state / 'preferences.json', self.preferences)
        with socket.socket() as free:
            free.bind(('127.0.0.1', 0))
            self.port = free.getsockname()[1]
        self.log = (self.state / 'controller.log').open('w')
        command = [self.cli, 'manage' if lease is None else 'serve', '--project', self.engine,
                   '--state', self.state, '--port', str(self.port)]
        if lease is not None:
            command += ['--root-lease-seconds', str(lease)]
        self.child = subprocess.Popen(command, stdout=self.log, stderr=self.log)
        self.frozen = set()

    def status(self):
        return json.loads((self.state / 'status.json').read_text())

    def wait(self, check, seconds=45):
        end = time.monotonic() + seconds
        last = ''
        while time.monotonic() < end:
            assert self.child.poll() is None, (self.state / 'controller.log').read_text()[-1500:]
            try:
                result = check()
                if result:
                    return result
            except (OSError, ValueError, KeyError, AssertionError) as error:
                last = str(error)
            time.sleep(.1)
        raise AssertionError('Timed out: ' + last + ' ' + str(self.status()))

    def pid(self):
        return int(re.findall(r'unbound\[(\d+):', (self.state / 'unbound.log').read_text())[-1])

    def guard(self):
        rows = subprocess.check_output(['ps', '-axo', 'pid=,ppid=,command='], text=True).splitlines()
        return next(int(row.split(maxsplit=2)[0]) for row in rows
                    if len(row.split(maxsplit=2)) == 3
                    and int(row.split(maxsplit=2)[1]) == self.child.pid
                    and ' guard ' in row.split(maxsplit=2)[2])

    def rpc(self, value):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(6)
            stream.connect(str(self.state / 'm.sock'))
            stream.sendall(json.dumps(value).encode())
            stream.shutdown(socket.SHUT_WR)
            data = b''
            while block := stream.recv(65536):
                data += block
        result = json.loads(data)
        assert 'error' not in result, result
        return result

    def query(self, name, timeout=3):
        wire = question(name)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
            stream.settimeout(timeout)
            stream.sendto(wire, ('127.0.0.1', self.port))
            data = stream.recv(65535)
        assert data[:2] == wire[:2]
        return data[3] & 15

    def validate(self):
        assert self.query('nas.runtime-lab') == 0
        assert self.query('doubleclick.net') == 3
        assert self.query('korben.info', timeout=10) == 0

    def pause(self, pid):
        os.kill(pid, signal.SIGSTOP)
        self.frozen.add(pid)

    def resume(self, pid):
        if live(pid):
            os.kill(pid, signal.SIGCONT)
        self.frozen.discard(pid)

    def close(self):
        for pid in list(self.frozen):
            self.resume(pid)
        if self.child.poll() is None:
            try:
                self.rpc({'op': 'shutdown'})
                self.child.wait(timeout=10)
            except Exception:
                self.child.terminate()
                try:
                    self.child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.child.kill()
                    self.child.wait()
        self.log.close()
        self.temporary.cleanup()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['engine', 'cli', 'root-state', 'evidence']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--part', choices=['all', 'runtime', 'root'], default='all')
    args = parser.parse_args()
    report = {'scope': __doc__, 'passed': [], 'failures': [], 'measurements': {},
              'part': args.part,
              'not_covered': ['Physical hardware sleep/wake and installed launchd automatic restart are not exercised.']}
    before = subprocess.check_output(['/usr/sbin/scutil', '--dns'])
    fixture = None

    def mark(message):
        report['passed'].append(message)
        print('PASS ' + message, flush=True)

    try:
        if args.part != 'root':
            fixture = Fixture(args, logging=True)
            fixture.wait(lambda: fixture.status()['running'])
            fixture.validate()
            first = fixture.pid()
            atomic_json(fixture.flag, {'set_option': [4.2]})
            fixture.preferences['activity_until'] = 0
            atomic_json(fixture.state / 'preferences.json', fixture.preferences)
            fixture.wait(lambda: (fixture.state / 'logging-warning.txt').exists(), 15)
            fixture.validate()
            assert fixture.pid() == first
            assert fixture.rpc({'op': 'inspect'})['activity'] == []
            fixture.wait(lambda: not (fixture.state / 'logging-warning.txt').exists(), 15)
            assert fixture.pid() == first
            mark('Expiring query logging survives a delayed set_option, clears activity and retries without restarting DNS')

            began = time.monotonic()
            os.kill(first, signal.SIGTERM)
            fixture.wait(lambda: fixture.status()['running'] and fixture.pid() != first, 12)
            report['measurements']['engine_exit_recovery_seconds'] = round(time.monotonic() - began, 3)
            fixture.validate()
            mark('Terminating only Unbound rapidly recreates it while preserving the controller, private names and filtering')

            first = fixture.pid()
            guard = fixture.guard()
            fixture.pause(guard)
            time.sleep(17)
            fixture.validate()
            fixture.resume(guard)
            time.sleep(1)
            assert fixture.pid() == first and fixture.child.poll() is None
            mark('Suspending only the guard beyond its heartbeat window does not interrupt DNS or trigger a false restart after resume')

            began = time.monotonic()
            fixture.pause(first)
            fixture.wait(lambda: fixture.status()['running'] and fixture.pid() != first, 35)
            fixture.frozen.discard(first)  # The old guard reaped this owned, stopped child.
            report['measurements']['engine_suspend_recovery_seconds'] = round(time.monotonic() - began, 3)
            fixture.validate()
            mark('Suspending only Unbound is detected and repaired without a manual off/on cycle')

            engine = fixture.pid()
            fixture.pause(fixture.child.pid)
            fixture.child.wait(timeout=24)
            fixture.frozen.discard(fixture.child.pid)
            end = time.monotonic() + 4
            while live(engine) and time.monotonic() < end:
                time.sleep(.1)
            assert not live(engine)
            mark('A controller suspended alone is terminated by its guard and leaves no orphaned resolver')
            fixture.close()
            fixture = None

        # Force only a test lease expiry. The actual signed root zone, clock,
        # metadata on disk and DNSSEC validation remain authentic and unchanged.
        for mode in ([] if args.part == 'runtime' else ['transient', 'rollback_local', 'expiry']):
            fixture = Fixture(args, lease=20 if mode == 'expiry' else None)
            fixture.wait(lambda: fixture.status()['running'])
            fixture.validate()
            if mode == 'expiry':
                fixture.wait(lambda: fixture.status()['running'] and not fixture.status()['root_in_use'], 35)
                fixture.validate()
                mark('A bounded test-root lease expiry removes the local root and establishes actual direct-root DNSSEC recursion')
                fixture.close()
                fixture = None
                continue
            original_serial = fixture.status()['root']['serial']
            original_generation = json.loads((fixture.state / 'active-root.json').read_text())
            first, guard = fixture.pid(), fixture.guard()
            if mode == 'transient':
                fault = {'unbound-checkconf': [4.5], 'fast_reload': [8.6, 7.2], 'flush_zone': [2.4]}
            else:
                fault = {'fast_reload': [8.6, 8.6, 8.6]}
            atomic_json(fixture.flag, fault)
            began = time.monotonic()
            fixture.rpc({'op': 'refresh_root'})
            if mode == 'transient':
                fixture.wait(lambda: fixture.status()['root_in_use']
                             and fixture.status()['root']['serial'] != original_serial
                             and fixture.status()['last_refresh_error'] is None, 95)
                elapsed = time.monotonic() - began
                assert elapsed > 20
                assert fixture.status()['root']['serial'] != original_serial, 'Needs an authentic newer root generation'
                report['measurements']['root_reload_with_retry_seconds'] = round(elapsed, 3)
                assert fixture.pid() == first and fixture.guard() == guard
                fixture.validate()
                mark('An authentic root refresh lasting over 20 seconds survives a reload timeout and keeps the same controller, guard and resolver')
            else:
                fixture.wait(lambda: fixture.status()['last_refresh_error'] is not None, 100)
                assert not json.loads(fixture.flag.read_text())['fast_reload']
                assert 'fast_reload' in fixture.status()['last_refresh_error']
                assert fixture.status()['running'] and fixture.status()['root_in_use']
                assert fixture.pid() == first and fixture.guard() == guard
                assert fixture.status()['root']['serial'] == original_serial
                assert json.loads((fixture.state / 'active-root.json').read_text()) == original_generation
                zones = subprocess.check_output([fixture.original / '.runtime/unbound/sbin/unbound-control',
                                                '-c', fixture.state / 'unbound.conf', 'list_auth_zones'], text=True)
                assert any(line.split()[:3] == ['.', 'serial', str(original_serial)] for line in zones.splitlines())
                fixture.validate()
                report['measurements']['root_rollback_local_seconds'] = round(time.monotonic() - began, 3)
                mark('Three root reload timeouts restore the confirmed previous local-root serial and generation marker without restarting DNS')
            fixture.close()
            fixture = None
    except Exception as error:
        item = {'error': str(error), 'trace': traceback.format_exc()}
        if fixture is not None:
            item['controller_log'] = (fixture.state / 'controller.log').read_text(errors='replace')[-2500:]
            if (fixture.state / 'unbound.log').exists():
                item['unbound_log'] = (fixture.state / 'unbound.log').read_text(errors='replace')[-2500:]
            try:
                item['status'] = fixture.status()
            except Exception:
                pass
            item['control_diagnostics'] = {}
            for action in ['status', 'stats_noreset', 'dump_infra', 'dump_requestlist']:
                try:
                    result = subprocess.run([fixture.original / '.runtime/unbound/sbin/unbound-control',
                                             '-c', fixture.state / 'unbound.conf', action],
                                            capture_output=True, text=True, timeout=3)
                    item['control_diagnostics'][action] = (result.stdout + result.stderr)[-12000:]
                except Exception as diagnostic_error:
                    item['control_diagnostics'][action] = str(diagnostic_error)
        report['failures'].append(item)
        print('FAIL ' + str(error), flush=True)
    finally:
        if fixture is not None:
            fixture.close()
        report['system_dns_unchanged'] = subprocess.check_output(['/usr/sbin/scutil', '--dns']) == before
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(json.dumps(report, indent=2) + '\n')
    assert report['system_dns_unchanged']
    if report['failures']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
