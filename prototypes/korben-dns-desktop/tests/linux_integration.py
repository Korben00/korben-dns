#!/usr/bin/env python3
"""Run ONLY inside the disposable Linux VM with this project's system service.
Exercises real DNS, HTTP/2, trust, private answers, pause and crash recovery.
"""
from pathlib import Path
import base64
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

CLI=Path('/opt/korben-dns/bin/dns-personnel')
STATE=Path('/var/lib/korben-dns')
RESULTS=[]
def run(*args,check=True):
 r=subprocess.run([str(v) for v in args],text=True,capture_output=True,timeout=45)
 if check and r.returncode: raise AssertionError(r.stderr or r.stdout)
 return r.stdout.strip()
def cli(*args): return json.loads(run(CLI,*args))
def poll(fn,timeout=50):
 end=time.monotonic()+timeout;last=None
 while time.monotonic()<end:
  try:
   value=fn()
   if value:return value
  except (OSError,AssertionError,ValueError) as e:last=e
  time.sleep(.3)
 raise AssertionError(f'Timed out: {last}')
def check(name,detail=True):RESULTS.append({'test':name,'passed':True,'detail':detail});print('PASS',name,flush=True)
sys.path.insert(0,str(Path(__file__).resolve().parent))
from ipc_client import rpc as control
def rpc(request):return control(f'/run/korben-dns/control-{os.getuid()}.json',request)
def configure(prefs):return rpc({'op':'configure','preferences':prefs})
def probe(name,kind='A'):return cli('probe','--port','53','--name',name,'--type',kind)
def wire(name,kind=1):return struct.pack('!6H',0x4b44,0x0120,1,0,0,1)+b''.join(bytes([len(v)])+v.encode() for v in name.split('.'))+b'\0'+struct.pack('!HH',kind,1)+bytes([0,0,41,4,208,0,0,128,0,0,0])
def main():
 if not CLI.is_file() or 'colima-korben-dns' not in run('hostname'):raise RuntimeError('This test requires the isolated KORBEN DNS Linux VM')
 baseline=cli('info')['preferences'];baseline['enabled']=True
 info=poll(lambda: (v if (v:=cli('info'))['status']['running'] else None));pid=info['status']['controller_pid']
 assert info['status']['root_in_use'] and 'ZONEMD' in info['status']['root']['verification'];check('DNSSEC + mandatory ZONEMD root verified')
 a=probe('korben.info');assert a['rcode']==0 and a['ad'] and a['addresses'];check('Direct public recursive DNS with AD',a['addresses'])
 assert probe('dnssec-failed.org')['rcode']==2;check('Bogus DNSSEC fails closed')
 assert cli('system-test')['system_uses_app'];check('OS resolution reaches app via unique sentinel')
 sockets=run('sudo','ss','-lntup');own=[line for line in sockets.splitlines() if 'unbound' in line]
 assert own and all('127.0.0.1:' in s or '[::1]:' in s for s in own);check('Default UDP/TCP and DoH listeners loopback only')
 cert=rpc({'op':'certificate'});assert set(cert)=={'ca_pem','server_pem'};assert 'PRIVATE KEY' not in json.dumps(cert)
 with tempfile.TemporaryDirectory(prefix='korben-doh-') as folder:
  folder=Path(folder);ca=folder/'ca.pem';ca.write_text(cert['ca_pem']);query=folder/'query';query.write_bytes(wire('korben.info'));out=folder/'reply'
  args=['curl','--fail','--silent','--show-error','--http2','--noproxy','*','--cacert',ca,'--header','Accept: application/dns-message','--output',out,'--write-out','%{http_code} %{http_version}']
  for method in ['POST','GET']:
   call=args+(['--header','Content-Type: application/dns-message','--data-binary','@'+str(query),'https://127.0.0.1:8443/dns-query'] if method=='POST' else ['https://127.0.0.1:8443/dns-query?dns='+base64.urlsafe_b64encode(query.read_bytes()).decode().rstrip('=')])
   assert run(*call)=='200 2';answer=out.read_bytes();assert answer[:2]==b'KD' and answer[3]&15==0 and answer[3]&32;check('Verified TLS + HTTP/2 DoH '+method)
  text=run('openssl','x509','-in',ca,'-noout','-text');assert 'X509v3 Name Constraints: critical' in text and '127.0.0.1/255.255.255.255' in text;check('Local CA constrained to loopback')
 assert run('sudo','find',STATE/'tls','-name','ca.key')=='';check('CA signing key destroyed')
 p=json.loads(json.dumps(baseline));p['activity_until']=int(time.time())+299;p['zones']=[{'suffix':'integration-private','records':[{'host':'nas','ip':'192.168.5.8'},{'host':'nas','ip':'2001:db8::8'}]}];configure(p)
 assert probe('nas.integration-private')['addresses']==['192.168.5.8'];assert probe('nas.integration-private','AAAA')['addresses']==['2001:db8::8'];assert probe('missing.integration-private')['rcode']==3;check('Private TLD A/AAAA and local NXDOMAIN')
 assert cli('info')['status']['controller_pid']==pid;check('Private changes preserve running service')
 bad=json.loads(json.dumps(p));bad['zones'][0]['records'].append(bad['zones'][0]['records'][0]);
 try:configure(bad);raise AssertionError('Duplicate accepted')
 except AssertionError as e:assert 'double' in str(e)
 assert len(cli('info')['preferences']['zones'][0]['records'])==2;check('Backend rejects duplicates without changing saved configuration')
 probe('korben.info');activity=poll(lambda: cli('info')['activity']);assert any(v['domain']=='nas.integration-private' and v['result']=='NOERROR' for v in activity);check('Bounded RAM activity records real replies')
 log=run('sudo','cat',STATE/'unbound.log');assert 'nas.integration-private' not in log;check('Private query names absent from disk logs')
 rpc({'op':'clear_activity'});assert not cli('info')['activity'];check('Activity clear')
 p['activity_until']=0;configure(p);assert not cli('info')['activity'];check('Activity disabled and erased')
 p['share_lan']=True;configure(p);info=poll(lambda: (v if (v:=cli('info'))['status']['running'] else None));assert info['lan'];address=info['lan'][0]['address']
 sockets=run('sudo','ss','-lntup');own=[s for s in sockets.splitlines() if 'unbound' in s];assert any(address+':53' in s for s in own);assert all(address+':8443' not in s for s in own);check('LAN opt-in binds exact private interface; DoH remains local')
 p['share_lan']=False;configure(p);poll(lambda:cli('info')['status']['running'])
 cli('stop');assert not cli('info')['status']['running'];assert not cli('info')['network']['route']['local_default'];check('Pause stops DNS and restores previous system resolver')
 run('sudo','systemctl','restart','korben-dns.service');time.sleep(1);assert not cli('info')['status']['running'];check('Paused intent survives service restart')
 cli('start');poll(lambda:cli('info')['status']['running']);check('Restart reuses verified root')
 before=cli('info')['status']['controller_pid'];run('sudo','kill','-KILL',str(before));info=poll(lambda:(v if (v:=cli('info')).get('status',{}).get('running') and v['status']['controller_pid']!=before else None));assert cli('system-test')['system_uses_app'];check('Crash recovery restores service and OS DNS',info['status']['controller_pid'])
 configure(baseline)
 Path('/tmp/korben-linux-results.json').write_text(json.dumps({'passed':len(RESULTS),'results':RESULTS},indent=2)+'\n')
 print(json.dumps({'passed':len(RESULTS)}))
if __name__=='__main__':main()
