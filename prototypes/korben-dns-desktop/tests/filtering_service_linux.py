#!/usr/bin/env python3
"""Dedicated Linux VM only: real installed service, restore original preferences."""
import copy
import json
import os
from pathlib import Path
import struct
import subprocess
import time
from ipc_client import rpc

assert os.geteuid() == 0, 'Run only as root inside the dedicated test VM'
state = Path('/var/lib/korben-dns')
owner = json.loads((state/'installation.json').read_text())['owner']
hint = Path('/run/korben-dns')/f'control-{owner}.json'
cli = '/opt/korben-dns/bin/dns-personnel'
results = []
def call(request): return rpc(hint, request)
def probe(name, kind='A'):
    return json.loads(subprocess.check_output([cli,'probe','--port','53','--name',name,'--type',kind],text=True))
def wait(predicate):
    end = time.monotonic()+90
    while time.monotonic()<end:
        if predicate(): return
        time.sleep(.5)
    raise AssertionError('Condition timed out')
def passed(name): results.append(name); print('PASS',name,flush=True)
wait(lambda: call({'op':'inspect'})['status']['running'])
initial = call({'op':'inspect'})
version = json.loads((Path(__file__).resolve().parents[2]/'korben-dns-version.json').read_text())['version']
assert initial['version']==version and initial['status']['running']
original = initial['preferences']
pid = initial['status']['controller_pid']
preferences = copy.deepcopy(original)
try:
    preferences['filtering']={'enabled':True,'sources':[],'allow':[],'block':['example.org']}
    call({'op':'configure','preferences':preferences})
    assert probe('example.org')['rcode']==3 and probe('www.example.org')['rcode']==0
    passed('Installed personal exact rule works without lists and preserves subdomains')
    preferences['filtering']['block']=['*.example.org'];call({'op':'configure','preferences':preferences})
    assert probe('example.org')['rcode']==0 and probe('www.example.org')['rcode']==3
    passed('Installed personal wildcard preserves apex and blocks descendants')
    preferences['filtering']['block']=['||example.org^'];call({'op':'configure','preferences':preferences})
    assert probe('example.org')['rcode']==3 and probe('www.example.org')['rcode']==3
    assert call({'op':'check_filter','domain':'www.example.org'})['reason']=='user_block'
    preferences['filtering']['allow']=['example.org'];call({'op':'configure','preferences':preferences})
    assert probe('example.org')['rcode']==0 and probe('www.example.org')['rcode']==0
    preferences['filtering']['allow']=[];preferences['filtering']['block']=[];call({'op':'configure','preferences':preferences})
    assert probe('example.org')['rcode']==0
    passed('Installed Adblock, always-allow and rule removal work live')
    preferences['filtering']={'enabled':True,'sources':[{'name':'AdGuard DNS','url':'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt','enabled':True}],'allow':[]}
    call({'op':'configure','preferences':preferences})
    wait(lambda: call({'op':'check_filter','domain':'doubleclick.net'})['blocked'])
    for kind in ['A','AAAA','HTTPS']: assert probe('doubleclick.net',kind)['rcode']==3
    passed('Installed Linux service blocks real AdGuard domains for A/AAAA/HTTPS')
    for name in ['policy.zone','exceptions.zone','personal.zone','list-exceptions.zone']:
        subprocess.run(['runuser','-u','korben-dns','--','test','-r',str(state/'filters'/name)],check=True)
        subprocess.run(['runuser','-u','korben-dns','--','test','!','-w',str(state/'filters'/name)],check=True)
    passed('Dedicated resolver account can read but cannot write generated policies')
    query=state/'filter-test-query';reply=state/'filter-test-reply'
    try:
        query.write_bytes(struct.pack('!HHHHHH',0x4b44,0x100,1,0,0,0)+b'\x0bdoubleclick\x03net\0'+struct.pack('!HH',1,1))
        http=subprocess.check_output(['curl','--disable','--fail','--silent','--show-error','--http2','--noproxy','*','--max-time','10','--cacert',str(state/'tls/ca.pem'),'--header','Content-Type: application/dns-message','--data-binary','@'+str(query),'--output',str(reply),'--write-out','%{http_code} %{http_version}','https://127.0.0.1:8443/dns-query'],text=True)
        assert http=='200 2' and reply.read_bytes()[3]&15==3
        passed('Installed Linux service applies identical filtering over verified TLS and HTTP/2 DoH')
    finally:
        query.unlink(missing_ok=True);reply.unlink(missing_ok=True)
    preferences['filtering']['allow']=['DOUBLECLICK.NET.']
    call({'op':'configure','preferences':preferences})
    assert probe('doubleclick.net')['rcode']==0
    assert not call({'op':'check_filter','domain':'ads.doubleclick.net'})['blocked']
    passed('User exception overrides the list and its descendants without restarting')
    preferences['filtering']['allow']=[]
    call({'op':'configure','preferences':preferences})
    assert probe('doubleclick.net')['rcode']==3
    assert probe('dns-personnel.test')['rcode']==0
    preferences['filtering']['enabled']=False
    call({'op':'configure','preferences':preferences})
    assert probe('doubleclick.net')['rcode']==0
    passed('Exception removal, protected routing probe and disabling filtering work live')
    assert call({'op':'inspect'})['status']['controller_pid']==pid
    passed('Installed controller remains stable during all filtering changes')
finally:
    call({'op':'configure','preferences':original})
Path('evidence/filtering-linux-service.json').write_text(json.dumps({'version':version,'platform':'Ubuntu 24.04 ARM64 dedicated VM','mode':'installed DEB, real systemd service; original preferences restored','passed':results},indent=2)+'\n')
