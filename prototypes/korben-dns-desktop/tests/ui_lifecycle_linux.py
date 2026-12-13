#!/usr/bin/env python3
"""Dedicated VM only. A same-owner sleep process stands in for the UI.

Exercises real installed systemd/Polkit/Unbound and the same attach/shutdown
entry points used by Tauri. Does not claim a native graphical UI test.
"""
import json
import os
from pathlib import Path
import pwd
import subprocess
import time

assert os.geteuid() == 0, 'Run only in the dedicated Linux test VM as root'
state = Path('/var/lib/korben-dns')
uid = int(json.loads((state/'installation.json').read_text())['owner'])
user = pwd.getpwuid(uid)
ctl = '/opt/korben-dns/bin/dns-personnel'
results = []
ui = None

def command(args, check=True):
    return subprocess.run(args, text=True, capture_output=True, check=check)

def cli(*args):
    result = command(['runuser', '-u', user.pw_name, '--', ctl, *map(str, args)])
    return json.loads(result.stdout)

def stopped():
    service = command(['systemctl', 'show', 'korben-dns', '-p', 'MainPID', '--value']).stdout.strip()
    engine = command(['pgrep', '-x', 'unbound'], check=False).returncode == 0
    guard = command(['pgrep', '-f', '/opt/korben-dns/bin/dns-personnel guard'], check=False).returncode == 0
    return service == '0' and not engine and not guard

def wait(predicate, seconds=75):
    deadline = time.monotonic()+seconds
    last = None
    while time.monotonic() < deadline:
        try:
            if predicate(): return
        except (subprocess.CalledProcessError, ValueError, KeyError) as error:
            last = str(error)
        time.sleep(.25)
    raise AssertionError(f'Timed out: {last}')

def dns():
    return cli('probe', '--port', 53, '--name', 'health.dns-personnel.test')['rcode'] == 0

def passed(label):
    results.append(label)
    print('PASS', label, flush=True)

try:
    wait(stopped)
    assert command(['systemctl', 'is-enabled', 'korben-dns'], check=False).stdout.strip() == 'disabled'
    before = Path('/etc/resolv.conf').read_bytes()
    def assert_local():
        route = json.loads(command(['python3','/opt/korben-dns/helpers/network.py','inspect','--state',str(state)]).stdout)['route']
        assert route['local_default'] and all(s in ('127.0.0.1','::1') for s in route['default_servers'])
    assert_local()
    passed('Installation is disabled at boot and becomes completely idle without an app session')
    ui = subprocess.Popen(['/bin/sleep', '300'], user=uid, group=user.pw_gid)
    cli('attach-ui', '--pid', ui.pid, '--start-enabled', 'false')
    assert not cli('info')['status']['running']
    assert command(['pgrep','-x','unbound'],check=False).returncode != 0
    passed('Paused startup keeps localhost without starting Unbound')
    cli('start')
    wait(dns)
    passed('Non-root installed owner wakes service through scoped Polkit permission; DNS works')
    # Regression suite uses the real installed service, DNS, DoH and official list.
    Path('evidence').mkdir(exist_ok=True)
    subprocess.run(['python3', 'tests/filtering_service_linux.py'], check=True)
    passed('Installed filtering, personal blocks and DoH regression checks pass within the app session')
    cli('shutdown-ui')
    wait(stopped)
    assert ui.poll() is None
    assert Path('/etc/resolv.conf').read_bytes() == before
    assert_local()
    passed('Quit stops controller, guard and resolver and keeps localhost without restoring previous network DNS')
    time.sleep(6)
    assert stopped()
    passed('systemd failure recovery does not restart after Quit')
    cli('attach-ui', '--pid', ui.pid, '--start-enabled', 'true')
    wait(dns)
    passed('Active startup starts DNS automatically without a separate Start command')
    ui.kill(); ui.wait(); ui = None
    wait(stopped)
    assert Path('/etc/resolv.conf').read_bytes() == before
    assert_local()
    passed('Forced UI exit stops every DNS component and keeps localhost configured')
    time.sleep(6)
    assert stopped()
    passed('No background restart after forced exit')
    version = json.loads((Path(__file__).resolve().parents[2]/'korben-dns-version.json').read_text())['version']
    Path('evidence/ui-lifecycle-linux.json').write_text(json.dumps({'version':version, 'platform':'Ubuntu 24.04 ARM64 dedicated VM', 'scope':'Real installed service, unprivileged CLI and same-owner test process standing in for UI', 'passed':results},indent=2)+'\n')
finally:
    if ui is not None:
        ui.terminate(); ui.wait()
    command(['systemctl', 'stop', 'korben-dns'], check=False)
