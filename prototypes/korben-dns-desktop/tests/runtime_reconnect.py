#!/usr/bin/env python3
"""macOS reconnect regressions with the real controller, Unbound and DNSSEC.

Use isolated high ports, a copied verified root and local synthetic subscriptions.
No installed-service, system DNS, trust, firewall or host clock changes.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
import traceback

from runtime_delays import Fixture, atomic_json


def rpc(fixture, value):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(15)
        stream.connect(str(fixture.state / 'm.sock'))
        stream.sendall(json.dumps(value).encode())
        stream.shutdown(socket.SHUT_WR)
        data = b''
        while block := stream.recv(65536):
            data += block
    result = json.loads(data)
    if 'error' in result:
        raise AssertionError(result['error'])
    return result


def recover(fixture, old, seconds=95, preserve=None):
    started = time.monotonic()
    samples = []
    while time.monotonic() - started < seconds:
        assert fixture.child.poll() is None, 'The controller terminated during a reconnect'
        current = fixture.pid()
        if current != old and fixture.status()['running']:
            return {'seconds': round(time.monotonic() - started, 3), 'samples': samples}
        sample = {'elapsed': round(time.monotonic() - started, 3), 'engine': current}
        try:
            sample['private_rcode'] = fixture.query('nas.runtime-lab', timeout=.5)
        except socket.timeout:
            # A short interruption is possible when a checked configuration is
            # committed and the replacement child binds. Failed preparation,
            # before that commit, must keep the old child answering.
            sample['private_timeout'] = True
        if preserve and current == old and fixture.pid() == old:
            preserve(sample)
        samples.append(sample)
        time.sleep(.15)
    raise AssertionError('Reconnect retry did not complete: ' + str(fixture.status()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['engine', 'cli', 'root-state', 'evidence']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--scenario', choices=['all', 'retry', 'filters', 'rollback', 'root'], default='all')
    args = parser.parse_args()
    report = {'scope': __doc__, 'passed': [], 'failures': [], 'measurements': {},
              'scenario': args.scenario, 'not_covered': ['Physical hardware sleep/wake.']}
    before = subprocess.check_output(['/usr/sbin/scutil', '--dns'])
    fixture = None
    try:
        fixture = Fixture(args)
        fixture.wait(lambda: fixture.status()['running'], 70)
        fixture.validate()
        time.sleep(2)  # Let the initial empty subscription worker finish.
        controller = fixture.child.pid
        if args.scenario in ['all', 'retry']:
            engine = fixture.pid()
            original = (fixture.state / 'unbound.conf').read_bytes()
            atomic_json(fixture.flag, {'unbound-checkconf': [6.5, 6.5, 6.5]})
            rpc(fixture, {'op': 'reconnect'})

            def unchanged(sample):
                assert (fixture.state / 'unbound.conf').read_bytes() == original
                # Before an actual restart, a retained resolver answers local
                # names independently of the unavailable Internet connection.
                if sample.get('private_timeout'):
                    assert not fixture.status()['running'], sample

            report['measurements']['repeated_checker_timeouts'] = recover(fixture, engine, preserve=unchanged)
            assert not json.loads(fixture.flag.read_text())['unbound-checkconf']
            fixture.validate()
            assert fixture.child.pid == controller
            report['passed'].append('Three checker timeouts preserve the active configuration and controller, then retry automatically')

            atomic_json(fixture.flag, {'unbound-checkconf': [6.5] * 8})
            rpc(fixture, {'op': 'reconnect'})
            fixture.wait(lambda: len(json.loads(fixture.flag.read_text())['unbound-checkconf']) < 8, 12)
            time.sleep(5.5)
            began = time.monotonic()
            rpc(fixture, {'op': 'stop'})
            fixture.wait(lambda: fixture.status()['phase'] == 'paused', 15)
            time.sleep(12)
            assert not fixture.status()['running'] and fixture.status()['phase'] == 'paused'
            assert not json.loads((fixture.state / 'preferences.json').read_text())['enabled']
            report['measurements']['stop_during_retry_seconds'] = round(time.monotonic() - began - 12, 3)
            report['passed'].append('Stopping during pending recovery cancels all automatic restarts')
            atomic_json(fixture.flag, {})
            rpc(fixture, {'op': 'start'})
            fixture.wait(lambda: fixture.status()['running'], 55)
            fixture.validate()
            report['passed'].append('Manual reactivation after a cancelled retry still works')

        if args.scenario in ['all', 'filters']:
            source = 'https://lists.example.org/local-synthetic-outage.txt'
            cache = fixture.state / 'filters' / (hashlib.sha256(source.encode()).hexdigest() + '.json')
            rules = [{'domain': f'ads-{index:05d}.synthetic.example.net', 'subtree': True, 'allow': False}
                     for index in range(50_000)]

            def cache_for(blocked):
                atomic_json(cache, {'url': source, 'updated_at': int(time.time()), 'ignored': 0,
                                   'rules': [*rules, {'domain': blocked, 'subtree': True, 'allow': False}]})

            cache_for('example.org')
            fixture.preferences['filtering']['sources'] = [{'name': 'Local synthetic list', 'url': source, 'enabled': True}]
            began = time.monotonic()
            rpc(fixture, {'op': 'configure', 'preferences': fixture.preferences})
            report['measurements']['configure_50001_rules_seconds'] = round(time.monotonic() - began, 3)
            fixture.wait(lambda: fixture.query('example.org') == 3)
            fixture.wait(lambda: fixture.query('example.com', timeout=5) == 0, 30)
            assert rpc(fixture, {'op': 'check_filter', 'domain': 'example.org'})['blocked']
            assert not rpc(fixture, {'op': 'check_filter', 'domain': 'example.com'})['blocked']
            time.sleep(2)
            for name, command in [('full_checker', [fixture.original / '.runtime/unbound/sbin/unbound-checkconf', fixture.state / 'unbound.conf']),
                                  ('preflight_checker', [fixture.original / '.runtime/unbound/sbin/unbound-checkconf', fixture.state / 'unbound-check.conf']),
                                  ('control_status', [fixture.original / '.runtime/unbound/sbin/unbound-control', '-c', fixture.state / 'unbound.conf', 'status'])]:
                began = time.monotonic()
                result = subprocess.run(command, capture_output=True, text=True, timeout=20)
                assert result.returncode == 0, result.stderr
                report['measurements'][name + '_50001_rules_ms'] = round((time.monotonic() - began) * 1000, 3)
            old = fixture.pid()
            # Both generations are trusted local test data. No list is fetched.
            cache_for('example.com')
            atomic_json(fixture.flag, {'unbound-checkconf': [6.5]})
            rpc(fixture, {'op': 'reconnect'})
            fixture.wait(lambda: not json.loads(fixture.flag.read_text())['unbound-checkconf'], 15)
            time.sleep(5.5)
            assert fixture.child.poll() is None and fixture.pid() == old
            assert fixture.query('example.org') == 3 and fixture.query('example.com') == 0
            assert rpc(fixture, {'op': 'check_filter', 'domain': 'example.org'})['blocked']
            assert not rpc(fixture, {'op': 'check_filter', 'domain': 'example.com'})['blocked']
            report['passed'].append('With 50,001 cached rules, rejected preparation preserves the old DNS policy and its diagnostic')
            report['measurements']['large_policy_retry'] = recover(fixture, old)
            fixture.wait(lambda: fixture.query('example.com') == 3)
            fixture.wait(lambda: fixture.query('example.org', timeout=5) == 0, 30)
            assert not rpc(fixture, {'op': 'check_filter', 'domain': 'example.org'})['blocked']
            assert rpc(fixture, {'op': 'check_filter', 'domain': 'example.com'})['blocked']
            assert fixture.query('nas.runtime-lab') == 0 and fixture.query('doubleclick.net') == 3
            report['passed'].append('Automatic retry applies all 50,001 new rules consistently to actual DNS and filter diagnostics')
        if args.scenario in ['all', 'rollback']:
            fixture.preferences['filtering'] = {'enabled': True, 'sources': [], 'allow': [],
                                               'block': ['example.org', 'doubleclick.net']}
            rpc(fixture, {'op': 'configure', 'preferences': fixture.preferences})
            fixture.wait(lambda: fixture.query('example.org') == 3)
            time.sleep(2)
            original_filtering = json.loads((fixture.state / 'preferences.json').read_text())['filtering']
            actions = fixture.state / 'control-actions.json'
            atomic_json(actions, ['apply_then_delay', 'fail', 'fail', 'fail'])
            actual = fixture.original / '.runtime/unbound/sbin/unbound-control'
            wrapper = fixture.engine / '.runtime/unbound/sbin/unbound-control'
            wrapper.write_text('''#!/usr/bin/env python3
import json,os,subprocess,sys,time
from pathlib import Path
queue=Path(QUEUE)
actual=ACTUAL
action=None
if len(sys.argv)>3 and sys.argv[3]=='fast_reload' and queue.exists():
 actions=json.loads(queue.read_text())
 if actions:
  action=actions.pop(0)
  temporary=queue.with_suffix('.next');temporary.write_text(json.dumps(actions));temporary.replace(queue)
if action=='fail':
 print('Injected rollback control failure',flush=True);sys.exit(1)
if action=='apply_then_delay':
 result=subprocess.run([actual,*sys.argv[1:]],capture_output=True,text=True)
 print(result.stdout+result.stderr,flush=True)
 time.sleep(9.5)
 sys.exit(result.returncode)
os.execv(actual,[actual,*sys.argv[1:]])
'''.replace('QUEUE', repr(str(actions))).replace('ACTUAL', repr(str(actual))))
            wrapper.chmod(0o755)
            old = fixture.pid()
            requested = json.loads(json.dumps(fixture.preferences))
            requested['filtering']['block'] = ['example.com', 'doubleclick.net']
            try:
                rpc(fixture, {'op': 'configure', 'preferences': requested})
                raise AssertionError('An unconfirmed applied policy was acknowledged as successful')
            except AssertionError as error:
                assert 'politique précédente' in str(error), error
            assert fixture.child.poll() is None
            assert not fixture.status()['running'] and fixture.status()['phase'] == 'recovering'
            assert json.loads((fixture.state / 'preferences.json').read_text())['filtering'] == original_filtering
            assert json.loads(actions.read_text()) == []
            report['measurements']['unconfirmed_rollback_retry'] = recover(fixture, old, seconds=40)
            fixture.wait(lambda: fixture.query('example.org') == 3)
            fixture.wait(lambda: fixture.query('example.com', timeout=5) == 0, 30)
            assert rpc(fixture, {'op': 'check_filter', 'domain': 'example.org'})['blocked']
            assert not rpc(fixture, {'op': 'check_filter', 'domain': 'example.com'})['blocked']
            report['passed'].append('An applied reload followed by timed-out control and failed rollback is reported unconfirmed and repaired automatically')
        if args.scenario in ['all', 'root']:
            original_engine = fixture.pid()
            original_root = fixture.status()['root']['serial']
            atomic_json(fixture.flag, {'unbound-checkconf': [6.5]})
            rpc(fixture, {'op': 'refresh_root'})
            fixture.wait(lambda: fixture.status().get('last_refresh_error') is not None, 55)
            assert not json.loads(fixture.flag.read_text())['unbound-checkconf'], 'The authentic root refresh never reached configuration validation'
            assert fixture.status()['running'] and fixture.status()['root_in_use']
            assert fixture.status()['root']['serial'] == original_root
            assert fixture.pid() == original_engine
            fixture.validate()
            report['passed'].append('A checker timeout during an authentic root refresh preserves the previous root and running resolver')
            rpc(fixture, {'op': 'refresh_root'})
            fixture.wait(lambda: fixture.status().get('last_refresh_error') is None, 55)
            assert fixture.pid() == original_engine and fixture.status()['root_in_use']
            fixture.validate()
            report['passed'].append('Retrying the authenticated root update succeeds without restarting the resolver')
        report['status'] = 'passed'
    except Exception as error:
        report['status'] = 'failed'
        report['failures'].append({'error': str(error), 'trace': traceback.format_exc()})
    finally:
        if fixture:
            for name in ['controller.log', 'unbound.log', 'status.json', 'recovery-events.jsonl', 'guard-last-stop.txt', 'control-actions.json']:
                path = fixture.state / name
                if path.exists():
                    destination = args.evidence.parent / (args.evidence.stem + '-' + name)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(path, destination)
            fixture.close()
        report['system_dns_unchanged'] = before == subprocess.check_output(['/usr/sbin/scutil', '--dns'])
        if not report['system_dns_unchanged']:
            report['status'] = 'failed'
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps({key: report[key] for key in ['status', 'passed', 'failures', 'system_dns_unchanged']}, indent=2), flush=True)
    if report['status'] != 'passed':
        raise SystemExit(1)


if __name__ == '__main__':
    main()
