#!/usr/bin/env python3
"""Delay only this test engine's control commands while real DNS stays available.

No host DNS, installed service, firewall or certificate trust changes.
"""
import argparse
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
from filter_policy_matrix import question

PROBES = ['example.com', 'iana.org', 'ripe.net', 'nlnetlabs.nl']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['engine', 'cli', 'root-state', 'evidence']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    passed = []
    before = subprocess.check_output(['/usr/sbin/scutil', '--dns'])
    with tempfile.TemporaryDirectory(prefix='kdc-', dir='/private/tmp') as temporary:
        state = Path(temporary)
        original = args.engine.resolve()
        engine = state / 'engine'
        tools = engine / '.runtime/unbound/sbin'
        tools.mkdir(parents=True)
        for name in ['unbound', 'unbound-checkconf']:
            (tools / name).symlink_to(original / '.runtime/unbound/sbin' / name)
        for name in ['ldns', 'deps']:
            (engine / '.runtime' / name).symlink_to(original / '.runtime' / name)
        (engine / 'resources').symlink_to(original / 'resources')
        flag = state / 'delayed-command.json'
        flag.write_text(json.dumps({'actions': ['list_forwards'], 'once': True}))
        wrapper = tools / 'unbound-control'
        wrapper.write_text('#!/usr/bin/env python3\nimport json,os,sys,time\nfrom pathlib import Path\n'
            + 'flag=Path(' + repr(str(flag)) + ')\n'
            + 'if flag.exists():\n info=json.loads(flag.read_text())\n'
            + ' if len(sys.argv)>3 and sys.argv[3] in info["actions"]:\n'
            + '  if info.get("once"):flag.unlink(missing_ok=True)\n  time.sleep(4.2)\n'
            + 'os.execv(' + repr(str(original / '.runtime/unbound/sbin/unbound-control'))
            + ',["unbound-control",*sys.argv[1:]])\n')
        wrapper.chmod(0o755)
        generation = json.loads((args.root_state / 'active-root.json').read_text())
        shutil.copy2(args.root_state / 'active-root.json', state / 'active-root.json')
        shutil.copytree(args.root_state / 'roots' / generation, state / 'roots' / generation)
        prefs = {'enabled': True, 'manage_system_dns': False, 'share_lan': False, 'activity_until': 0,
                 'zones': [{'suffix': 'control-lab', 'records': [{'host': 'nas', 'ip': '192.168.17.8'}]}],
                 'filtering': {'enabled': True, 'sources': [], 'allow': [], 'block': ['||doubleclick.net^']}}
        (state / 'preferences.json').write_text(json.dumps(prefs))
        with socket.socket() as free:
            free.bind(('127.0.0.1', 0))
            port = free.getsockname()[1]
        cli = args.cli.resolve()
        log = (state / 'controller.log').open('w')
        child = subprocess.Popen([cli, 'manage', '--project', engine, '--state', state, '--port', str(port)], stdout=log, stderr=log)
        def status():
            return json.loads((state / 'status.json').read_text())
        def wait(check, seconds=45):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                assert child.poll() is None, (state / 'controller.log').read_text()[-1200:]
                try:
                    if check(): return
                except (OSError, ValueError, KeyError): pass
                time.sleep(.1)
            raise AssertionError('Timed out: ' + str(status()))
        def pid():
            return re.findall(r'unbound\[(\d+):', (state / 'unbound.log').read_text())[-1]
        def query(name):
            wire = question(name)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(8); s.sendto(wire, ('127.0.0.1', port)); data = s.recv(4096)
            assert data[:2] == wire[:2]
            return data[3] & 15
        def mark(name):
            passed.append(name); print('PASS ' + name, flush=True)
        try:
            wait(lambda: status().get('health', {}).get('state') == 'healthy')
            assert not flag.exists()
            mark('A readiness control command exceeding its 3-second budget is retried without exiting the controller')
            first = pid(); checked = status()['health']['checked_at']
            assert query('example.org') == 0
            def cache_hits():
                stats = subprocess.check_output([original / '.runtime/unbound/sbin/unbound-control', '-c', state / 'unbound.conf', 'stats_noreset'], text=True)
                return int(next(line.split('=', 1)[1] for line in stats.splitlines() if line.startswith('total.num.cachehits=')))
            hits = cache_hits()
            flag.write_text(json.dumps({'actions': ['flush_type'], 'once': False}))
            # Bring the next monitor check forward without injecting any DNS failure.
            # Its normal period is one minute.
            wait(lambda: status()['health']['checked_at'] > checked and status()['health']['state'] == 'inconclusive', 85)
            info = status()['health']
            assert len(info['probes']) == len(PROBES)
            assert all(p['result'] == 'control_unavailable' and p['error'] == 'CACHE_CONTROL_UNAVAILABLE' for p in info['probes'])
            assert query('example.org') == 0 and cache_hits() > hits
            assert query('nas.control-lab') == 0 and query('doubleclick.net') == 3
            assert pid() == first and info['recoveries'] == 0 and info['cache_repairs'] == 0
            mark('Unavailable cache controls are diagnosed precisely while public DNS, private names and filters keep working')
            checked = info['checked_at']
            wait(lambda: status()['health']['checked_at'] > checked)
            assert pid() == first and status()['health']['recoveries'] == 0
            mark('Repeated control timeouts neither restart the engine nor clear its valid caches')
            flag.unlink()
            wait(lambda: status()['health']['state'] == 'healthy')
            assert pid() == first and status()['health']['last_failure']['probes']
            assert json.loads((state / 'preferences.json').read_text()) == prefs
            mark('Successful monitoring clears the warning and preserves the previous failure details for diagnosis')
            flag.write_text(json.dumps({'actions': ['flush_type'], 'once': False}))
            for domain in [name+'.' for name in PROBES]:
                subprocess.run([original / '.runtime/unbound/sbin/unbound-control', '-c', state / 'unbound.conf',
                                'local_zone', domain, 'always_refuse'], check=True, capture_output=True)
            wait(lambda: status()['health']['state'] == 'degraded', 85)
            assert all(p['result'] == 'dns_failure' for p in status()['health']['probes'])
            wait(lambda: status()['running'] and pid() != first)
            assert status()['controller_pid'] == child.pid
            assert query('example.org') == 0
            flag.unlink()
            wait(lambda: status()['health']['state'] == 'healthy')
            mark('A real DNS outage is still detected and repaired when cache control is also unavailable')
        finally:
            subprocess.run([cli, 'stop', '--project', engine, '--state', state], capture_output=True, timeout=10)
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=15); log.close()
    assert subprocess.check_output(['/usr/sbin/scutil', '--dns']) == before
    report = {'passed': passed, 'system_dns_unchanged': True, 'scope': __doc__}
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    args.evidence.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
