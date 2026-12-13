#!/usr/bin/env python3
"""Regression tests inside the dedicated disposable macOS VM only.

Run baseline before replacing the shared dist app, then candidate after build.
Exercises real SCPreferences, owner IPC, recursive DNS and stopped behavior.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

assert os.environ.get('KORBEN_DNS_VM_TEST') == '1', 'Dedicated VM only'
assert subprocess.check_output(['sysctl', '-n', 'kern.hv_vmm_present'], text=True).strip() == '1', 'Virtual machine required'
app = Path('/Applications/KORBEN DNS.app')
ctl = app / 'Contents/Resources/dns-personnel'
helper = Path('/Library/Application Support/DNSPersonnel/Engine.app/Contents/Resources/dns-network')
state = Path('/Library/Application Support/DNSPersonnel/state')
lab = Path('/tmp/kdns-route-build25')
lab.mkdir(exist_ok=True)
checks = []

def run(*args):
    try:
        return subprocess.check_output(list(map(str, args)), text=True, stderr=subprocess.STDOUT).strip()
    except subprocess.CalledProcessError as error:
        raise RuntimeError(error.output) from error

def command(*args):
    return json.loads(run(ctl, *args))

def wait(test, seconds=45):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        try:
            value = test()
            if value:
                return value
        except (subprocess.CalledProcessError, RuntimeError, KeyError, ValueError):
            pass
        time.sleep(.25)
    raise AssertionError('Timed out: ' + str(test))

def local():
    return command('route')['local_default']

def external():
    return command('route')['default_servers'] == ['172.20.10.1']

def pid():
    return run('sudo', 'cat', state / 'unbound.pid')

def prefs():
    value = json.loads(run('sudo', 'cat', state / 'preferences.json'))
    return {k: v for k, v in value.items() if k != 'enabled'}

def ca_hash():
    return hashlib.sha256(subprocess.check_output(['sudo', 'cat', str(state / 'tls/ca.pem')])).hexdigest()

def listening():
    return subprocess.run(['sudo', 'lsof', '-nP', '-iUDP:53', '-iTCP:53', '-iTCP:8443'], stdout=subprocess.PIPE).stdout

mode = sys.argv[1]
services = run('/usr/sbin/networksetup', '-listallnetworkservices').splitlines()[1:]
assert services == ['Ethernet'], 'Expected isolated VM Ethernet only'
if mode == 'baseline':
    original = run('/usr/sbin/networksetup', '-getdnsservers', 'Ethernet')
    (lab / 'original-dns.json').write_text(json.dumps(original))
else:
    assert mode == 'candidate' and (lab / 'baseline.json').is_file()
command('service-shutdown')
run('sudo', ctl, 'install-service-root', '--source-app', app, '--owner', os.getuid(), '--source-state', Path.home() / 'Library/Application Support/DNSPersonnel')
owner = subprocess.Popen(['sleep', '300'])
try:
    command('service-attach', '--pid', str(owner.pid), '--start-enabled', 'true')
    wait(lambda: '127.0.0.53' in run('/usr/bin/dig', '+time=1', '+tries=1', '@127.0.0.1', 'health.dns-personnel.test', 'A'))
    wait(local)
    run('sudo', '/usr/sbin/networksetup', '-setdnsservers', 'Ethernet', '172.20.10.1')
    wait(external)
    passive = json.loads(run('sudo', helper, 'activate'))
    assert passive['skipped_user_changes'] == 1 and passive['changed'] == 0
    assert external(), 'Passive recovery overrode an operator DNS change'
    checks.append('Passive activation preserves a recorded network service changed to 172.20.10.1')
    old_pid = pid()
    before_ca, before_prefs = ca_hash(), prefs()
    command('start', '--system')
    if mode == 'baseline':
        assert external() and pid() == old_pid
        checks.append('Build 24 reproduces the bug: explicit Start leaves the external default DNS')
        result = {'build': command('service-info').get('build'), 'ca_sha256': before_ca, 'preferences': before_prefs, 'checks': checks}
        (lab / 'baseline.json').write_text(json.dumps(result, indent=2))
    else:
        assert command('service-info')['build'] == '25'
        wait(local)
        assert pid() == old_pid, 'Repair restarted Unbound and lost its cache'
        assert ca_hash() == before_ca and prefs() == before_prefs
        previous = json.loads((lab / 'baseline.json').read_text())
        assert previous['ca_sha256'] == before_ca and previous['preferences'] == before_prefs
        checks.append('Migration and explicit repair keep the same CA and saved preferences; active repair keeps the Unbound PID')
        system = run('/usr/bin/dscacheutil', '-q', 'host', '-a', 'name', 'route-build25.dns-personnel.test')
        assert '127.0.0.53' in system
        checks.append('The actual macOS system resolver reaches the app after repair')
        for name in ['korben.info', 'example.org']:
            answer = run('/usr/bin/dig', '+time=8', '+tries=2', '@127.0.0.1', name, 'A', '+dnssec')
            assert 'status: NOERROR' in answer and ' ad;' in answer, answer
        checks.append('Recursive public-domain answers validate DNSSEC after repair')
        assert 'HTTP/2' in run(ctl, 'doh-test', '--project', app / 'Contents/Resources', '--state', lab / 'client-state', '--port', '8443', '--ca-file', state / 'tls/ca.pem', '--name', 'korben.info')
        checks.append('DoH still works using the existing local CA')
        # A second repair is a no-op; no unnecessary DNS or resolver churn.
        same = json.loads(run('sudo', helper, 'claim'))
        assert same['changed'] == 0 and pid() == old_pid
        checks.append('Repeated claim is idempotent')
        # Pause and reconnect must leave localhost configured with no listener.
        command('stop', '--system')
        wait(lambda: not listening())
        assert local()
        command('reconnect', '--system')
        time.sleep(2)
        assert not listening() and not command('inspect', '--system')['preferences']['enabled']
        checks.append('Stop keeps localhost; wake/reconnect while paused never activates DNS')
        # Clearing the explicit DNS simulates DHCP taking over on a known service.
        run('sudo', '/usr/sbin/networksetup', '-setdnsservers', 'Ethernet', 'Empty')
        command('start', '--system')
        wait(local)
        wait(lambda: '127.0.0.53' in run('/usr/bin/dig', '+time=1', '+tries=1', '@127.0.0.1', 'health.dns-personnel.test', 'A'))
        checks.append('Reactivation also reclaims a known service returned to automatic DNS')
        # Plan must work unprivileged even when the snapshot is root-only.
        plan = json.loads(run(helper, 'plan'))
        assert plan['eligible_interfaces'] >= 1 and len(plan['interfaces']) == plan['eligible_interfaces'] and not plan['system_changed']
        ethernet = next(item for item in plan['interfaces'] if item['name'] == 'Ethernet')
        assert ethernet['interface'].startswith('en') and set(ethernet['configured_servers']) == {'127.0.0.1', '::1'}
        checks.append('Read-only diagnosis enumerates physical DNS configuration without reading protected snapshots')
        result = {'version': '0.8.3', 'build': 25, 'os': run('/usr/bin/sw_vers', '-productVersion'), 'checks': checks}
finally:
    command('service-shutdown')
    owner.terminate()
    owner.wait()
    wait(lambda: not listening())
    if mode == 'candidate':
        assert local(), 'Quit restored a previous DNS'
        original = json.loads((lab / 'original-dns.json').read_text())
        # Explicit test cleanup only, not application behavior.
        addresses = ['Empty'] if "aren't any DNS Servers" in original else original.splitlines()
        run('sudo', '/usr/sbin/networksetup', '-setdnsservers', 'Ethernet', *addresses)
if mode == 'candidate':
    checks.append('Quit leaves localhost and removes all DNS and DoH listeners; VM-only cleanup is explicit')
    (lab / 'candidate.json').write_text(json.dumps(result, indent=2))
print(json.dumps(result, indent=2), flush=True)
