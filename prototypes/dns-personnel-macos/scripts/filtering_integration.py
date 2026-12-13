#!/usr/bin/env python3
"""Real Unbound policy tests on high ports; never changes the system DNS/CA."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time

PROJECT = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--zone', type=Path, required=True)
p.add_argument('--fetch-adguard', action='store_true')
p.add_argument('--engine', type=Path, help='Packaged Contents/Resources directory; defaults to development runtime')
a = p.parse_args()
ENGINE = a.engine.resolve() if a.engine else PROJECT
CLI = ENGINE / 'dns-personnel' if a.engine else PROJECT / 'target/debug/dns-personnel'
results = []
before = subprocess.check_output(['/usr/sbin/scutil', '--dns'])

def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]

with tempfile.TemporaryDirectory(prefix='kd-filter-', dir='/private/tmp') as tmp:
    state = Path(tmp)
    def cli(*args):
        r = subprocess.run([CLI, *args, '--project', ENGINE, '--state', state], capture_output=True, text=True, timeout=35)
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout) if r.stdout.strip() else None
    def wait(fn, seconds=40):
        end = time.monotonic()+seconds
        while time.monotonic() < end:
            try:
                value = fn()
                if value: return value
            except (AssertionError, FileNotFoundError): pass
            time.sleep(.2)
        raise AssertionError('Timed out: '+(state/'controller.log').read_text())
    def passed(name):
        results.append(name)
        print('PASS', name, flush=True)
    cli('import', '--file', str(a.zone.resolve()))
    cli('tls-prepare')
    source = 'https://lists.example.org/dns.txt'
    rules = [
        {'domain': 'example.org', 'subtree': True, 'allow': False},
        {'domain': 'www.example.org', 'subtree': True, 'allow': True},
        {'domain': 'ads.www.example.org', 'subtree': True, 'allow': False},
        {'domain': 'example.net', 'subtree': False, 'allow': False},
        {'domain': 'nas.private-filter', 'subtree': True, 'allow': False},
        {'domain': 'dns-personnel.test', 'subtree': True, 'allow': False},
    ]
    cache = state/'filters'/(hashlib.sha256(source.encode()).hexdigest()+'.json')
    cache.parent.mkdir()
    cache.write_text(json.dumps({'url':source,'updated_at':int(time.time()),'ignored':3,'rules':rules}))
    cache.chmod(0o600)
    prefs = {'enabled':True,'share_lan':False,'manage_system_dns':False,'activity_until':int(time.time())+299,
             'zones':[{'suffix':'private-filter','records':[{'host':'nas','ip':'192.168.9.8'}]}],
             'filtering':{'enabled':False,'sources':[{'name':'Fixture DNS','url':source,'enabled':True}],'allow':[]}}
    (state/'preferences.json').write_text(json.dumps(prefs))
    dns, doh = port(), port()
    log = (state/'controller.log').open('w')
    child = subprocess.Popen([CLI,'serve','--project',ENGINE,'--state',state,'--port',str(dns),'--doh-port',str(doh)],stdout=log,stderr=log,umask=0o077)
    try:
        wait(lambda: cli('status')['running'])
        def configure():
            file=state/'ui.json';file.write_text(json.dumps(prefs));cli('configure','--file',str(file))
        def query(name, kind='A', tcp=False, ipv6=False):
            output = subprocess.check_output(['/usr/bin/dig','@::1' if ipv6 else '@127.0.0.1','-p',str(dns),name,kind,'+dnssec','+time=8','+tries=2',*(['+tcp'] if tcp else [])],text=True,timeout=19)
            return output
        assert 'status: NOERROR' in query('example.org')
        prefs['filtering']['enabled']=True;configure()
        wait(lambda:'status: NXDOMAIN' in query('example.org'))
        passed('Filtering can be enabled live after an unfiltered cold start')
        # Unbound runs as this account here and has just applied the policies.
        assert cache.parent.stat().st_mode & 0o777 == 0o700
        for name in ['policy.zone','exceptions.zone','personal.zone','list-exceptions.zone']:
            assert (cache.parent/name).stat().st_mode & 0o777 == 0o600
        assert cache.stat().st_mode & 0o077 == 0
        passed('Generated policies and downloaded caches stay private to the account running Unbound')
        for kind in ['A','AAAA','HTTPS','TXT']:
            assert 'status: NXDOMAIN' in query('example.org',kind)
        assert 'status: NXDOMAIN' in query('ads.example.org')
        assert 'status: NXDOMAIN' in query('example.org',tcp=True)
        assert 'status: NXDOMAIN' in query('example.org',ipv6=True)
        passed('DNS policy blocks A, AAAA, HTTPS, TXT, descendants, TCP and IPv6')
        assert 'status: NOERROR' in query('www.example.org')
        assert cli('check-filter','--name','ads.www.example.org')['blocked'] is False
        assert 'status: NXDOMAIN' in query('example.net')
        assert cli('check-filter','--name','www.example.net')['blocked'] is False
        passed('List exception wins; hosts/domain entries remain exact')
        assert '192.168.9.8' in query('nas.private-filter')
        assert '127.0.0.53' in query('dns-personnel.test')
        passed('Private zones and system routing probe cannot be filtered')
        wire = struct.pack('!HHHHHH',123,0x100,1,0,0,0)+b'\x07example\x03org\0'+struct.pack('!HH',1,1)
        request=state/'query';reply=state/'reply';request.write_bytes(wire)
        for method in ['GET','POST']:
            url=f'https://127.0.0.1:{doh}/dns-query'
            args=['/usr/bin/curl','--disable','--fail','--silent','--show-error','--http2','--noproxy','*','--max-time','8','--cacert',str(state/'tls/ca.pem'),'--output',str(reply),'--write-out','%{http_version}']
            if method=='GET':url+='?dns='+base64.urlsafe_b64encode(wire).decode().rstrip('=')
            else:args+=['--header','Content-Type: application/dns-message','--data-binary','@'+str(request)]
            assert subprocess.check_output(args+[url],text=True).strip()=='2'
            assert reply.read_bytes()[3]&15==3
        passed('Same block policy over verified TLS and HTTP/2 DoH GET/POST')
        prefs['filtering']['allow']=['example.org','example.net'];configure()
        wait(lambda:'status: NOERROR' in query('example.org'))
        assert 'status: NOERROR' in query('example.net')
        assert cli('check-filter','--name','ads.example.org')['reason']=='user_exception'
        passed('User exceptions immediately override every source')
        prefs['filtering']['allow']=[];configure()
        wait(lambda:'status: NXDOMAIN' in query('example.org'))
        prefs['filtering']['sources'][0]['enabled']=False;configure()
        wait(lambda:'status: NOERROR' in query('example.org'))
        prefs['filtering']['sources'][0]['enabled']=True;configure()
        wait(lambda:'status: NXDOMAIN' in query('example.org'))
        prefs['filtering']['enabled']=False;configure()
        wait(lambda:'status: NOERROR' in query('example.org'))
        passed('Removing exceptions, disabling sources and disabling filtering apply live')
        # Personal rules work without any subscription, through the same engine.
        prefs['filtering']={'enabled':True,'sources':[],'allow':[],'block':['example.org']};configure()
        wait(lambda:'status: NXDOMAIN' in query('example.org'))
        assert 'status: NOERROR' in query('www.example.org')
        passed('Personal exact block works without lists and leaves subdomains accessible')
        prefs['filtering']['block']=['*.example.org'];configure()
        wait(lambda:'status: NOERROR' in query('example.org'))
        assert 'status: NXDOMAIN' in query('www.example.org')
        assert not cli('check-filter','--name','example.org')['blocked']
        passed('Personal wildcard blocks descendants but preserves the parent domain')
        prefs['filtering']['block']=['||example.org^','exact.deep.example.org','||nas.private-filter^','||dns-personnel.test^']
        prefs['filtering']['sources']=[{'name':'Fixture DNS','url':source,'enabled':True}];configure()
        wait(lambda:'status: NXDOMAIN' in query('example.org'))
        assert 'status: NXDOMAIN' in query('www.example.org')
        assert cli('check-filter','--name','www.example.org')['reason']=='user_block'
        assert '192.168.9.8' in query('nas.private-filter')
        assert '127.0.0.53' in query('dns-personnel.test')
        passed('Personal Adblock rule overrides a list exception; private names and routing probe stay protected')
        request.write_bytes(wire)
        args=['/usr/bin/curl','--disable','--fail','--silent','--show-error','--http2','--noproxy','*','--max-time','8','--cacert',str(state/'tls/ca.pem'),'--header','Content-Type: application/dns-message','--data-binary','@'+str(request),'--output',str(reply),'--write-out','%{http_version}']
        assert subprocess.check_output(args+[f'https://127.0.0.1:{doh}/dns-query'],text=True).strip()=='2'
        assert reply.read_bytes()[3]&15==3
        passed('Personal block applies over verified HTTP/2 DoH')
        prefs['filtering']['allow']=['example.org'];configure()
        wait(lambda:'status: NOERROR' in query('example.org'))
        assert 'status: NOERROR' in query('www.example.org')
        prefs['filtering']['allow']=[];prefs['filtering']['block']=[];prefs['filtering']['sources']=[];configure()
        assert 'status: NOERROR' in query('example.org')
        passed('Always allow overrides personal blocks; removing the rule unblocks live')
        if a.fetch_adguard:
            url='https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt'
            prefs['filtering']={'enabled':True,'sources':[{'name':'AdGuard DNS','url':url,'enabled':True}],'allow':[]};configure()
            info=wait(lambda: next((v for v in cli('inspect')['filtering']['sources'] if v['updated_at']>0),None),50)
            assert info['rules']>1000,info
            print('AdGuard DNS:', json.dumps(info), flush=True)
            wait(lambda:cli('check-filter','--name','doubleclick.net')['blocked'])
            assert 'status: NXDOMAIN' in query('doubleclick.net')
            passed('Official AdGuard DNS list downloads and blocks a real listed domain')
        prefs['filtering']={'enabled':True,'sources':[{'name':'Fixture DNS','url':source,'enabled':True}],'allow':[]};configure()
        wait(lambda:'status: NXDOMAIN' in query('example.org'))
        cli('refresh-filters')
        wait(lambda:any(s['error'] for s in cli('inspect')['filtering']['sources']),45)
        assert 'status: NXDOMAIN' in query('example.org')
        assert child.poll() is None
        passed('Failed list refresh retains the last good rules and the running controller')
        assert before == subprocess.check_output(['/usr/sbin/scutil','--dns'])
        passed('System DNS settings unchanged')
    finally:
        child.terminate()
        try: child.wait(timeout=10)
        except subprocess.TimeoutExpired: child.kill();child.wait()
        log.close()
evidence={'version':json.loads((PROJECT.parent/'korben-dns-version.json').read_text())['version'],'passed':results,'scope':'macOS user-mode Unbound on high ports; no system DNS or certificate trust changed; Windows/Linux package tests separate'}
(PROJECT/'evidence/filtering-integration.json').write_text(json.dumps(evidence,indent=2)+'\n')
