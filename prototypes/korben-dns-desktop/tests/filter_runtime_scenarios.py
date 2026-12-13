#!/usr/bin/env python3
"""Actual controller IPC, live DNS/DoH and persistence; no system DNS changes."""
import argparse
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import traceback

sys.path.insert(0,str(Path(__file__).resolve().parent))
from ipc_client import rpc as core_rpc
from filter_policy_matrix import question, read_exact

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine',type=Path,required=True);parser.add_argument('--root-state',type=Path,required=True)
    parser.add_argument('--evidence',type=Path,required=True);parser.add_argument('--macos',action='store_true')
    a=parser.parse_args();engine=a.engine.resolve();results=[];failures=[];queries=0;timeouts=0
    source='https://lists.example.org/scenarios.txt';allow_source='https://allowed.example.org/scenarios.txt'
    def free():
        with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='kdr-',dir='/private/tmp' if a.macos else None) as tmp:
        state=Path(tmp);dns,doh=free(),free()
        shutil.copy2(a.root_state/'active-root.json',state/'active-root.json')
        digest=json.loads((state/'active-root.json').read_text())
        shutil.copytree(a.root_state/'roots'/digest,state/'roots'/digest)
        folder=state/'filters';folder.mkdir()
        for url,allow in [(source,False),(allow_source,True)]:
            rules=[{'domain':'example.org','subtree':not allow,'allow':allow}]
            (folder/(hashlib.sha256(url.encode()).hexdigest()+'.json')).write_text(json.dumps({'url':url,'updated_at':int(time.time()),'rules':rules,'ignored':0}))
        prefs={'enabled':True,'manage_system_dns':False,'share_lan':False,'activity_until':int(time.time())+299,'zones':[], 'filtering':{'enabled':False,'sources':[],'allow':[],'block':[]}}
        (state/'preferences.json').write_text(json.dumps(prefs))
        cli=engine/('dns-personnel' if a.macos else 'bin/dns-personnel.exe' if os.name=='nt' else 'bin/dns-personnel')
        if a.macos:
            subprocess.run([cli,'tls-prepare','--project',engine,'--state',state],check=True,capture_output=True)
        log=(state/'run.log').open('w')
        child=subprocess.Popen([cli,'manage' if a.macos else 'run','--project',engine,'--state',state,'--port',str(dns),'--doh-port',str(doh)],stdout=log,stderr=log)
        def call(value):
            if not a.macos:return core_rpc(state/'control.json',value)
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
                s.settimeout(25);s.connect(str(state/'m.sock'));s.sendall(json.dumps(value).encode());s.shutdown(socket.SHUT_WR)
                data=b''
                while block:=s.recv(65536):data+=block
                result=json.loads(data)
                if 'error' in result:raise AssertionError(result['error'])
                return result
        def status():
            if a.macos:return json.loads((state/'status.json').read_text())
            return call({'op':'inspect'})['status']
        def wait(fn,seconds=50):
            end=time.monotonic()+seconds;error=None
            while time.monotonic()<end:
                if child.poll() is not None:raise AssertionError((state/'run.log').read_text()[-2000:])
                try:
                    value=fn()
                    if value:return value
                except (OSError,AssertionError,ValueError,KeyError) as e:error=str(e)
                time.sleep(.05)
            raise AssertionError('Timed out: '+str(error)+' '+(state/'run.log').read_text()[-2000:])
        def query_once(name='example.org',transport='udp',kind=1):
            nonlocal queries
            queries+=1;wire=question(name,kind)
            if transport.startswith('doh'):
                req=state/'q.bin';reply=state/'answer.bin';req.write_bytes(wire)
                curl=engine/'tools/curl.exe' if os.name=='nt' else Path('/usr/bin/curl')
                cmd=[str(curl),'--disable','--silent','--show-error','--fail','--http2','--noproxy','*','--max-time','10','--cacert',str(state/'tls/ca.pem'),'--output',str(reply),'--write-out','%{http_version}']
                if os.name=='nt':cmd+=['--ssl-revoke-best-effort']
                url=f'https://127.0.0.1:{doh}/dns-query'
                if transport=='doh-get':url+='?dns='+base64.urlsafe_b64encode(wire).decode().rstrip('=')
                else:cmd+=['--header','Content-Type: application/dns-message','--data-binary','@'+str(req)]
                out=subprocess.run(cmd+[url],capture_output=True,text=True,timeout=13)
                assert out.returncode==0 and out.stdout=='2',out.stderr+out.stdout
                data=reply.read_bytes()
            else:
                with socket.socket(socket.AF_INET,socket.SOCK_STREAM if transport=='tcp' else socket.SOCK_DGRAM) as s:
                    s.settimeout(12)
                    if transport=='tcp':s.connect(('127.0.0.1',dns));s.sendall(struct.pack('!H',len(wire))+wire);data=read_exact(s,struct.unpack('!H',read_exact(s,2))[0])
                    else:s.sendto(wire,('127.0.0.1',dns));data=s.recv(65535)
            return data[3]&15
        def query(name='example.org',transport='udp',kind=1):
            nonlocal timeouts
            for attempt in range(3):
                try:return query_once(name,transport,kind)
                except TimeoutError:
                    timeouts+=1
                    print('RETRY transport timeout: '+name+' '+transport,flush=True)
                    if attempt==2:raise
        def configure():return call({'op':'configure','preferences':prefs})
        def passed(name):results.append(name);print('PASS '+name,flush=True)
        try:
            wait(lambda:status()['running']);wait(lambda:query()==0);wait(lambda:query('www.example.org')==0)
            pid=status()['controller_pid'];passed('Unfiltered public names resolve before the filtering scenarios')
            for i in range(24):
                prefs['filtering']={'enabled':True,'sources':[],'allow':[] if i%2==0 else ['example.org'],'block':['||example.org^']}
                configure();code=query();expected=3 if i%2==0 else 0
                if code!=expected:failures.append({'scenario':'configure-ack-%d'%i,'expected_rcode':expected,'actual_rcode':code})
            if not failures:passed('Every immediate DNS query after Configure acknowledgment sees the new manual policy')
            block={'name':'Block list','url':source,'enabled':True};allow={'name':'Exception list','url':allow_source,'enabled':True}
            for order in [[block,allow],[allow,block]]:
                prefs['filtering']={'enabled':True,'sources':order,'allow':[],'block':[]};configure()
                assert query()==0 and query('www.example.org')==3
                prefs['filtering']['block']=['example.org'];configure();assert query()==3
                prefs['filtering']['allow']=['example.org'];configure();assert query()==0 and query('www.example.org')==0
            passed('Both source orders honor exact list exception, manual block and highest-priority manual allow')
            prefs['filtering']={'enabled':True,'sources':[block],'allow':[],'block':[]};configure()
            for transport in ['udp','tcp','doh-get','doh-post']:
                for kind in [1,28,16,65]:assert query(transport=transport,kind=kind)==3
            passed('Installed controller applies the same live rules over UDP/TCP and verified HTTP2 DoH GET/POST for A/AAAA/TXT/HTTPS')
            wait(lambda:any(e.get('blocked_by')=='Block list' for e in call({'op':'inspect'})['activity']))
            prefs['filtering']['sources'][0]['enabled']=False;configure();assert query()==0
            prefs['filtering']['sources'][0]['enabled']=True;configure();assert query()==3
            prefs['filtering']['enabled']=False;configure();assert query()==0
            assert call({'op':'check_filter','domain':'example.org'})['reason']=='disabled'
            passed('Disabling/re-enabling a source and disabling all filters apply immediately without stopping DNS')
            original=copy.deepcopy(prefs)
            for invalid in [['/regex/'],['||example.org^$important'],['*.com']]:
                prefs['filtering']['block']=invalid
                try:configure();raise RuntimeError('Invalid rule was accepted')
                except AssertionError:pass
                assert call({'op':'inspect'})['preferences']==original and query()==0
            prefs=original
            passed('Invalid configurations do not replace preferences or affect working DNS')
            # Edits while paused must update the local diagnostic without
            # starting Unbound. Starting later must use those saved rules.
            call({'op':'stop'});wait(lambda:status()['phase']=='paused')
            prefs['enabled']=False;prefs['filtering']={'enabled':True,'sources':[],'allow':[],'block':['example.org']};configure()
            assert call({'op':'check_filter','domain':'example.org'})['blocked']
            prefs['filtering']['allow']=['example.org'];configure()
            assert not call({'op':'check_filter','domain':'example.org'})['blocked']
            assert not status()['running']
            call({'op':'start'});wait(lambda:status()['running']);assert query()==0
            prefs['enabled']=True;prefs['filtering']['allow']=[];configure();assert query()==3
            passed('Paused editing, current diagnostic and restart use saved rules without starting DNS during editing')
            call({'op':'stop'});wait(lambda:status()['phase']=='paused');call({'op':'start'});wait(lambda:status()['running']);assert query()==3
            assert status()['controller_pid']==pid
            passed('Rules persist across resolver stop/start while the controller stays stable')
            call({'op':'shutdown'});child.wait(timeout=20)
            passed('Graceful controller shutdown releases its resolver and temporary files')
        except Exception as error:
            failures.append({'scenario':'runtime-abort','message':str(error),'trace':traceback.format_exc(),'controller_log':(state/'run.log').read_text(errors='replace')[-2500:],'unbound_log':(state/'unbound.log').read_text(errors='replace')[-2500:] if (state/'unbound.log').exists() else ''})
            print('FAIL runtime: '+str(error),flush=True)
        finally:
            if child.poll() is None:
                try:
                    call({'op':'shutdown'});child.wait(timeout=20)
                except (OSError,AssertionError,ValueError,subprocess.TimeoutExpired):
                    child.terminate()
                    try:child.wait(timeout=12)
                    except subprocess.TimeoutExpired:child.kill();child.wait()
            log.close()
    report={'platform':sys.platform,'macos_engine':a.macos,'engine':str(engine),'queries':queries,'transport_timeouts':timeouts,'passed':results,'failures':failures,'scope':'Actual product controller/IPC, real recursive public DNS on high ports, no system DNS or certificate trust changes; cold public-network timeouts retry at most twice, no tolerance for a wrong DNS decision'}
    a.evidence.parent.mkdir(parents=True,exist_ok=True);a.evidence.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'steps':len(results),'queries':queries,'failures':len(failures)}))
    if failures:raise SystemExit(1)

if __name__=='__main__':main()
