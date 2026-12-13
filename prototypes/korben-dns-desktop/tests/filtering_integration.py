#!/usr/bin/env python3
"""Shared-core filtering on a separate Linux instance; no system DNS mutation."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from ipc_client import rpc

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--engine',type=Path,required=True)
p.add_argument('--root-state',type=Path,required=True)
p.add_argument('--evidence',type=Path,required=True)
p.add_argument('--platform',default='Linux ARM64, Ubuntu 24.04 VM')
a=p.parse_args()
results=[]
def free():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
with tempfile.TemporaryDirectory(prefix='korben-filter-') as tmp:
    state=Path(tmp);dns,doh=free(),free()
    shutil.copy(a.root_state/'active-root.json',state/'active-root.json')
    digest=json.loads((state/'active-root.json').read_text())
    shutil.copytree(a.root_state/'roots'/digest,state/'roots'/digest)
    source='https://lists.example.org/test.txt'
    folder=state/'filters';folder.mkdir()
    (folder/(hashlib.sha256(source.encode()).hexdigest()+'.json')).write_text(json.dumps({'url':source,'updated_at':int(time.time()),'ignored':0,'rules':[{'domain':'example.org','subtree':True,'allow':False},{'domain':'dns-personnel.test','subtree':True,'allow':False}]}))
    prefs={'enabled':True,'manage_system_dns':False,'share_lan':False,'activity_until':int(time.time())+299,'zones':[], 'filtering':{'enabled':False,'sources':[{'name':'Fixture','url':source,'enabled':True}],'allow':[]}}
    (state/'preferences.json').write_text(json.dumps(prefs))
    cli=a.engine/'bin/dns-personnel'
    log=(state/'run.log').open('w')
    proc=subprocess.Popen([cli,'run','--project',a.engine,'--state',state,'--port',str(dns),'--doh-port',str(doh)],stdout=log,stderr=log)
    def control(op):return rpc(state/'control.json',op)
    def wait(fn):
        end=time.monotonic()+60
        while time.monotonic()<end:
            try:
                value=fn()
                if value:return value
            except (OSError,AssertionError,ValueError):pass
            if proc.poll() is not None:raise AssertionError((state/'run.log').read_text()[-2000:])
            time.sleep(.2)
        raise AssertionError('Condition timed out: '+(state/'run.log').read_text()[-3000:]+' '+json.dumps(control({'op':'inspect'})['status']))
    def query(name,kind=1):
        wire=struct.pack('!HHHHHH',0x4b44,0x100,1,0,0,0)+b''.join(bytes([len(s)])+s.encode() for s in name.split('.'))+b'\0'+struct.pack('!HH',kind,1)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.settimeout(10);s.sendto(wire,('127.0.0.1',dns));return s.recv(4096)
    def passed(name):results.append(name);print('PASS',name,flush=True)
    try:
        initial=wait(lambda:(i if (i:=control({'op':'inspect'}))['status']['running'] else None))
        pid=initial['status']['controller_pid']
        assert query('example.org')[3]&15==0
        prefs['filtering']['enabled']=True;control({'op':'configure','preferences':prefs})
        wait(lambda:query('example.org')[3]&15==3)
        passed('Filtering enables live after an unfiltered cold start')
        for kind in [1,28,65,16]:assert query('example.org',kind)[3]&15==3
        assert control({'op':'check_filter','domain':'ads.example.org'})['blocked']
        passed('Linux real Unbound RPZ blocks A/AAAA/HTTPS/TXT and descendants')
        assert query('dns-personnel.test')[3]&15==0
        passed('Protected system probe still resolves')
        prefs['filtering']['allow']=['EXAMPLE.ORG.']
        control({'op':'configure','preferences':prefs})
        wait(lambda:not control({'op':'check_filter','domain':'ads.example.org'})['blocked'])
        assert query('example.org')[3]&15==0
        passed('User exception applies through authenticated IPC v2 without restart')
        prefs['filtering']['allow']=[];control({'op':'configure','preferences':prefs})
        wait(lambda:query('example.org')[3]&15==3)
        wire=state/'q';wire.write_bytes(struct.pack('!HHHHHH',0x4b44,0x100,1,0,0,0)+b'\x07example\x03org\0'+struct.pack('!HH',1,1))
        reply=state/'reply';cert=state/'ca.pem';cert.write_text(control({'op':'certificate'})['ca_pem'])
        output=subprocess.check_output(['curl','--disable','--fail','--silent','--show-error','--http2','--noproxy','*','--max-time','10','--cacert',cert,'--header','Content-Type: application/dns-message','--data-binary','@'+str(wire),'--output',reply,'--write-out','%{http_version}',f'https://127.0.0.1:{doh}/dns-query'],text=True)
        assert output=='2' and reply.read_bytes()[3]&15==3
        passed('Same Linux block through verified HTTP/2 DoH')
        info=control({'op':'inspect'})
        assert info['status']['controller_pid']==pid
        assert any(e['blocked_by']=='Fixture' for e in info['activity'])
        passed('Activity identifies the blocking source; controller stays stable')
        prefs['filtering']={'enabled':True,'sources':[],'allow':[],'block':['example.org']}
        control({'op':'configure','preferences':prefs})
        wait(lambda:query('example.org')[3]&15==3)
        assert query('www.example.org')[3]&15==0
        passed('Personal exact block works without subscriptions, preserves subdomains')
        prefs['filtering']['block']=['*.example.org'];control({'op':'configure','preferences':prefs})
        wait(lambda:query('example.org')[3]&15==0)
        assert query('www.example.org')[3]&15==3
        passed('Personal wildcard preserves apex and blocks descendants')
        prefs['filtering']['block']=['||example.org^'];control({'op':'configure','preferences':prefs})
        wait(lambda:query('example.org')[3]&15==3)
        assert control({'op':'check_filter','domain':'www.example.org'})['reason']=='user_block'
        assert query('www.example.org')[3]&15==3
        output=subprocess.check_output(['curl','--disable','--fail','--silent','--show-error','--http2','--noproxy','*','--max-time','10','--cacert',cert,'--header','Content-Type: application/dns-message','--data-binary','@'+str(wire),'--output',reply,'--write-out','%{http_version}',f'https://127.0.0.1:{doh}/dns-query'],text=True)
        assert output=='2' and reply.read_bytes()[3]&15==3
        passed('Personal Adblock blocks apex and descendants through DNS and verified DoH')
        prefs['filtering']['allow']=['example.org'];control({'op':'configure','preferences':prefs})
        wait(lambda:query('example.org')[3]&15==0)
        assert query('www.example.org')[3]&15==0
        prefs['filtering']['allow']=[];prefs['filtering']['block']=[];control({'op':'configure','preferences':prefs})
        assert query('example.org')[3]&15==0
        assert control({'op':'inspect'})['status']['controller_pid']==pid
        passed('Always-allow and personal-rule removal apply without controller restart')

    finally:
        proc.terminate()
        try:proc.wait(timeout=12)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()
        log.close()
a.evidence.parent.mkdir(parents=True,exist_ok=True)
version=json.loads((Path(__file__).resolve().parents[2]/'korben-dns-version.json').read_text())['version']
a.evidence.write_text(json.dumps({'version':version,'platform':a.platform,'mode':'high ports, no system DNS or trust changes','passed':results},indent=2)+'\n')
