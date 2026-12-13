#!/usr/bin/env python3
"""Certificate enrollment, removal and reinstall, ONLY in our disposable VM."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import time

def run(*args,env=None):
    p=subprocess.run([str(v) for v in args],text=True,capture_output=True,timeout=90,env=env)
    assert p.returncode==0,p.stderr or p.stdout
    return p.stdout.strip()
assert 'colima-korben-dns' in run('hostname')
cli=Path('/opt/korben-dns/bin/dns-personnel');payload=Path('/usr/lib/KORBEN DNS/engine');package=Path('/tmp/korben-target/release/bundle/deb/KORBEN DNS_0.5.0_arm64.deb')
def info():return json.loads(run(cli,'info'))
def ready():
    end=time.monotonic()+60
    while time.monotonic()<end:
        if info()['status']['running']:return
        time.sleep(.3)
    raise AssertionError('Service did not restart')
sys.path.insert(0,str(Path(__file__).resolve().parent))
from ipc_client import rpc as control
def certificate():return control('/run/korben-dns/control-'+str(os.getuid())+'.json',{'op':'certificate'},timeout=30)['ca_pem']
run(cli,'start');ready()
assert json.loads(run('sudo',cli,'trust-system'))['trusted']
assert run('curl','--silent','--show-error','--http2','--noproxy','*','--max-time','10','--output','/dev/null','--write-out','%{http_code} %{http_version}','https://127.0.0.1:8443/dns-query')=='400 2'
print('PASS System certificate enrollment validates local TLS',flush=True)
with tempfile.TemporaryDirectory(prefix='korben-nss-test-') as tmp:
    tmp=Path(tmp);profile=tmp/'.mozilla/firefox/test-profile';profile.mkdir(parents=True)
    run('certutil','-N','--empty-password','-d','sql:'+str(profile))
    ca=tmp/'public-ca.pem';ca.write_text(certificate());cache=tmp/'cache'
    driver=Path('/tmp/korben-target/release/examples/trust_user')
    env={**os.environ,'HOME':str(tmp)}
    run(driver,payload,cache,ca,'enable',env=env)
    assert 'KORBEN DNS local' in run('certutil','-L','-d','sql:'+str(profile))
    run(driver,payload,cache,ca,'disable',env=env)
    assert 'KORBEN DNS local' not in run('certutil','-L','-d','sql:'+str(profile))
    print('PASS Firefox NSS user certificate import and precise removal',flush=True)
run('sudo',cli,'remove-package')
assert not info()['installed']
assert not Path('/usr/local/share/ca-certificates/korben-dns-local.crt').exists()
print('PASS Service removal restores DNS and removes its trusted system CA',flush=True)
run('sudo',cli,'remove-package');print('PASS Repeated service removal is harmless',flush=True)
run('sudo','apt-get','remove','-y','korben-dns');assert not Path('/usr/bin/korben-dns-desktop').exists()
print('PASS Package removal succeeds after service removal',flush=True)
run('sudo','apt-get','install','-y',package)
run('sudo',payload/'bin/dns-personnel','install-service','--owner',str(os.getuid()))
deadline=time.monotonic()+15
while info()['status']['phase']=='unavailable' and time.monotonic()<deadline:
    time.sleep(.2)
run(cli,'start');ready();assert json.loads(run(cli,'system-test'))['system_uses_app']
print('PASS Fresh installation restores a working persistent service',flush=True)
