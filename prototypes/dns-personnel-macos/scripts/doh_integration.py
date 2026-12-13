#!/usr/bin/env python3
"""Native DoH + real launchd recovery, without root or system trust changes."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import signal
import socket
import subprocess
import tempfile
import time

PROJECT = Path(__file__).resolve().parents[1]
CLI = PROJECT / 'target/debug/dns-personnel'
RESULTS = []

def record(name, detail=True):
    RESULTS.append({'test': name, 'passed': True, 'detail': detail})
    print('PASS', name, flush=True)

def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0)); return s.getsockname()[1]

def run(args, state, timeout=35):
    r = subprocess.run([str(CLI), *args, '--project', str(PROJECT), '--state', str(state)], capture_output=True, text=True, timeout=timeout)
    if r.returncode: raise AssertionError(r.stderr)
    return r.stdout

def poll(fn, seconds=35):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = fn()
        if value: return value
        time.sleep(.2)
    raise AssertionError('Timed out waiting for service')

def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--zone', type=Path, required=True)
    zone = parser.parse_args().zone
    before = hashlib.sha256(subprocess.check_output(['/usr/sbin/scutil', '--dns'])).hexdigest()
    with tempfile.TemporaryDirectory(prefix='dns-doh-it-', dir='/private/tmp') as tmp:
        base = Path(tmp); state = base/'state'
        run(['import', '--file', str(zone)], state)
        run(['tls-prepare'], state)
        assert not (state/'tls/issuer').exists()
        record('per_installation_ca_signing_key_removed')
        p, doh = port(), port()
        # Actual user launchd job, independent of the GUI. Same foreground
        # controller and watchdog used by the system daemon, nonprivileged ports.
        label = f'info.korben.dnspersonnel.test.{os.getpid()}'
        domain = f'gui/{os.getuid()}'
        target = f'{domain}/{label}'
        plist = base/'test.plist'
        plist.write_bytes(plistlib.dumps({'Label':label, 'ProgramArguments':[str(CLI), 'serve', '--project', str(PROJECT), '--state', str(state), '--port',str(p),'--doh-port',str(doh),'--isolate-root'], 'RunAtLoad':True,'KeepAlive':{'SuccessfulExit':False},'ThrottleInterval':1,'StandardOutPath':str(base/'out.log'),'StandardErrorPath':str(base/'err.log')}))
        def status(): return json.loads(run(['status'],state))
        def pid():
            out = subprocess.check_output(['/bin/launchctl','print',target],text=True)
            match = re.search(r'\bpid = (\d+)',out)
            return int(match.group(1)) if match else None
        subprocess.run(['/bin/launchctl','bootstrap',domain,str(plist)],check=True)
        try:
            poll(lambda: status()['running'])
            record('launchd_starts_dns_and_doh_without_gui')
            out = json.loads(run(['doh-test','--port',str(doh),'--name','.','--type','DNSKEY'],state))['output']
            assert 'HTTP/2' in out and 'DNSSEC AD : true' in out, out
            record('doh_post_http2_dnssec_with_remote_roots_blocked')
            wire = bytes.fromhex('4450012000010000000000000000300001')
            encoded = base64.urlsafe_b64encode(wire).rstrip(b'=').decode()
            ca = str(state/'tls/ca.pem')
            for host in ['127.0.0.1','[::1]']:
                r = subprocess.run(['/usr/bin/curl','-sS','--fail','--http2','--noproxy','*','--cacert',ca,'-H','Accept: application/dns-message',f'https://{host}:{doh}/dns-query?dns={encoded}'],capture_output=True,timeout=15)
                assert r.returncode == 0, r.stderr
                assert len(r.stdout)>12 and r.stdout[:2]==wire[:2] and r.stdout[3]&0x20
            record('doh_get_base64url_ipv4_and_ipv6')
            r = subprocess.run(['/usr/bin/curl','-sS','--http2','--noproxy','*','--cacert',ca,'--resolve',f'wrong.invalid:{doh}:127.0.0.1',f'https://wrong.invalid:{doh}/dns-query?dns={encoded}'],capture_output=True,timeout=15)
            assert r.returncode == 60, r.stderr
            record('tls_hostname_mismatch_rejected')
            other=base/'other'; run(['tls-prepare'],other)
            r=subprocess.run(['/usr/bin/curl','-sS','--http2','--noproxy','*','--cacert',str(other/'tls/ca.pem'),f'https://127.0.0.1:{doh}/dns-query?dns={encoded}'],capture_output=True,timeout=15)
            assert r.returncode == 60, r.stderr
            record('unrelated_ca_rejected')
            r = subprocess.run(['/usr/bin/curl','-sS','--http2','--noproxy','*','--cacert',ca,'-o','/dev/null','-w','%{http_code}',f'https://127.0.0.1:{doh}/wrong-path?dns={encoded}'],capture_output=True,text=True,timeout=15)
            assert r.returncode==0 and r.stdout != '200', r
            record('non_doh_endpoint_rejected')
            observed=poll(lambda: (s if (s:=status())['doh_queries']>=4 else None))
            assert observed['queries']>=observed['doh_queries']
            record('live_dns_and_doh_counters',{'queries':observed['queries'],'doh_queries':observed['doh_queries']})
            original=pid(); os.kill(original,signal.SIGKILL)
            restarted=poll(lambda: (n if (n:=pid()) and n!=original and (s:=status())['running'] and s['controller_pid']==n else None))
            run(['doh-test','--port',str(doh),'--name','.','--type','DNSKEY'],state)
            record('launchd_restarts_after_controller_sigkill',{'old_pid':original,'new_pid':restarted})
            os.kill(restarted,signal.SIGSTOP)
            recovered=poll(lambda: (n if (n:=pid()) and n!=restarted and (s:=status())['running'] and s['controller_pid']==n else None),40)
            run(['doh-test','--port',str(doh),'--name','.','--type','DNSKEY'],state)
            record('watchdog_and_launchd_recover_frozen_controller',{'old_pid':restarted,'new_pid':recovered})
            run(['stop'],state)
            poll(lambda: not status()['running'])
            time.sleep(3)
            assert pid() is None
            record('intentional_stop_not_restarted')
        finally:
            subprocess.run(['/bin/launchctl','bootout',target],capture_output=True)
            # A SIGSTOP controller can survive a failed test until resumed.
            subprocess.run([str(CLI),'stop','--project',str(PROJECT),'--state',str(state)],capture_output=True)
    after=hashlib.sha256(subprocess.check_output(['/usr/sbin/scutil','--dns'])).hexdigest()
    assert before==after
    record('system_dns_unchanged_no_system_trust_install')
    evidence=PROJECT/'evidence'; evidence.mkdir(exist_ok=True)
    (evidence/'doh-integration.json').write_text(json.dumps({'generated_at':time.time(),'tests':RESULTS,'system_daemon_install_tested':False,'system_keychain_trust_tested':False,'notes':'Actual launchd user job; native Unbound HTTP/2; explicitly supplied per-test CA, never insecure TLS; no system DNS changes.'},indent=2)+'\n')

if __name__=='__main__': main()
